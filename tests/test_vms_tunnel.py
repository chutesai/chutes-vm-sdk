"""The tunnel in user space (``vms_tunnel``): the vms-tunnel program and its file, the pinned
known_hosts, ssh's options and the detached ssh master; ``chutes ssh`` through it by default."""

import base64
import json
import os
import shlex
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from chutes import cli_contract
from chutes.entrypoint import confidential, doctor, vms_tunnel
from runtime_statement_support import WG_SERVER_KEY, attest_fixture  # noqa: F401 - registers "attest"
from tests.test_confidential_placement_identity import Harness

HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def _session(tmp_path):
    return {
        "wg": {
            "private_key": vms_tunnel.keypair()[0],
            "server_pubkey": WG_SERVER_KEY,
            "endpoint_host": "203.0.113.10",
            "endpoint_port": 40001,
            "overlay_client_ip": "10.66.0.2",
            "overlay_server_ip": "10.66.0.1",
            "overlay_cidr": "10.66.0.0/24",
        },
        "ssh": {"port": 2202, "user": "root", "host_keys": [HOST_KEY], "identity": str(tmp_path / "id")},
    }


def test_keys_are_wireguard_keys():
    private, public = vms_tunnel.keypair()
    assert len(base64.b64decode(private)) == 32 and len(base64.b64decode(public)) == 32
    assert vms_tunnel.public_key(private) == public
    other_private, other_public = confidential._wg_genkey()
    assert confidential._wg_pubkey(other_private) == other_public


def test_the_tunnel_file(tmp_path):
    session = _session(tmp_path)
    config = json.loads(vms_tunnel.config_text(session["wg"]))
    assert config == {
        "schema": "chutes.vms-tunnel.v1",
        "private_key": session["wg"]["private_key"],
        "peer_public_key": WG_SERVER_KEY,
        "endpoint": "203.0.113.10:40001",
        "address": "10.66.0.2",
        "allowed_ips": "10.66.0.0/24",
        "mtu": 1200,
        "persistent_keepalive": 25,
    }
    assert vms_tunnel.endpoint_text("2001:db8::1", 51820) == "[2001:db8::1]:51820"


def test_known_hosts_keeps_only_host_keys():
    lines = vms_tunnel.host_key_lines(
        "10.66.0.1", 2202,
        [{"public_key": HOST_KEY + " comment here"}, {"public_key": "not-a-type AAAA"},
         {"public_key": "ssh-ed25519 !!!notbase64"}, {"public_key": "ssh-ed25519"}, {"other": 1}, HOST_KEY],
    )
    assert lines == [f"[10.66.0.1]:2202 {HOST_KEY}", f"[10.66.0.1]:2202 {HOST_KEY}"]
    assert vms_tunnel.host_key_lines("10.66.0.1", 22, [HOST_KEY]) == [f"10.66.0.1 {HOST_KEY}"]


def test_files_are_private_and_need_a_host_key(tmp_path):
    folder = vms_tunnel.private_directory(tmp_path / "s")
    paths = vms_tunnel.Paths(folder, "abc")
    session = _session(tmp_path)
    vms_tunnel.write_files(session, paths)
    for path in (paths.tunnel, paths.known_hosts):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert paths.known_hosts.read_text() == f"[10.66.0.1]:2202 {HOST_KEY}\n"
    session["ssh"]["host_keys"] = []
    with pytest.raises(cli_contract.CliError) as raised:
        vms_tunnel.write_files(session, paths)
    assert raised.value.code == "tunnel_unavailable"


def test_the_proxy_command_quotes_and_escapes(tmp_path):
    command = vms_tunnel.proxy_command("/opt/vms tunnel/bin/vms-tunnel", Path("/home/a%b/c.json"), "10.66.0.1", 2202)
    assert not command.startswith("exec ")  # ssh adds it
    words = shlex.split(command.replace("%%", "%"))
    assert words == ["/opt/vms tunnel/bin/vms-tunnel", "proxy", "--config", "/home/a%b/c.json",
                     "--target", "10.66.0.1:2202", "--timeout", str(vms_tunnel.DIAL_SECONDS)]
    assert "%b" not in command.replace("%%", "")


def test_ssh_options_pin_everything(tmp_path):
    paths = vms_tunnel.Paths(vms_tunnel.private_directory(tmp_path / "s"), "abc")
    options = vms_tunnel.ssh_options(_session(tmp_path), paths, "/bin/vms-tunnel")
    pairs = dict(options[i + 1].split("=", 1) for i, value in enumerate(options) if value == "-o")
    assert options[:2] == ["-F", "/dev/null"]
    assert pairs["UserKnownHostsFile"] == str(paths.known_hosts)
    assert pairs["GlobalKnownHostsFile"] == "/dev/null" and pairs["StrictHostKeyChecking"] == "yes"
    assert pairs["IdentitiesOnly"] == "yes" and pairs["IdentityAgent"] == "none"
    assert pairs["PasswordAuthentication"] == "no" and pairs["ForwardAgent"] == "no"
    assert pairs["BatchMode"] == "yes" and pairs["ControlPath"] == str(paths.socket)
    assert options[options.index("-i") + 1] == str(tmp_path / "id")
    assert "BatchMode" not in " ".join(vms_tunnel.ssh_options(_session(tmp_path), paths, "/x", batch=False))


def test_a_deep_session_directory_puts_the_socket_in_a_private_tmp_directory(tmp_path):
    deep = tmp_path / ("d" * 120)
    paths = vms_tunnel.Paths(deep, "abcdef0123456789")
    short = Path("/tmp") / f"vms-{os.getuid()}"
    assert paths.socket.parent == short and len(str(paths.socket)) <= vms_tunnel.MAX_SOCKET_PATH
    info = short.lstat()
    assert stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()
    assert vms_tunnel.Paths(tmp_path / ("e" * 120), "abcdef0123456789").socket != paths.socket
    assert paths.tunnel.parent == deep


def test_a_shared_tmp_socket_directory_is_refused(tmp_path, monkeypatch):
    def refuse(path):
        raise ValueError(f"{path} must be a directory owned by you with mode 0700.")

    monkeypatch.setattr(vms_tunnel, "private_directory", refuse)
    with pytest.raises(cli_contract.CliError) as raised:
        vms_tunnel.Paths(tmp_path / ("d" * 120), "abcdef0123456789")
    assert "CHUTES_SESSION_DIR" in raised.value.hint


def test_the_master_is_detached_from_the_command(tmp_path, monkeypatch):
    paths = vms_tunnel.Paths(vms_tunnel.private_directory(tmp_path / "s"), "abc")
    seen = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(vms_tunnel.subprocess, "run", run)
    monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")
    vms_tunnel.start_master(_session(tmp_path), paths, 300)
    argv, kwargs = seen[0]
    assert kwargs["stdin"] is vms_tunnel.subprocess.DEVNULL and kwargs["stdout"] is vms_tunnel.subprocess.DEVNULL
    assert isinstance(kwargs["stderr"], int) and kwargs["start_new_session"] is True
    assert kwargs["env"]["SHELL"] == "/bin/sh"
    assert "ControlMaster=yes" in argv and "ControlPersist=300" in argv and "-N" in argv and "-f" in argv
    assert argv[-2:] == ["--", "root@10.66.0.1"]
    assert stat.S_IMODE(paths.log.stat().st_mode) == 0o600


def test_the_end_of_a_session_leaves_what_runs_over_its_master(tmp_path, monkeypatch):
    """``-O exit`` ends ssh at once, with every command that runs over it. ``-O stop`` only takes no new ones."""
    paths, seen = vms_tunnel.Paths(vms_tunnel.private_directory(tmp_path / "s"), "abc"), []
    monkeypatch.setattr(vms_tunnel.subprocess, "run", lambda argv, **kwargs: seen.append(argv) or SimpleNamespace(returncode=0))
    monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")
    vms_tunnel.stop_master(_session(tmp_path), paths)
    assert seen == []
    paths.socket.touch()
    vms_tunnel.stop_master(_session(tmp_path), paths)
    (argv,) = seen
    assert argv[argv.index("-O") + 1] == "stop" and f"ControlPath={paths.socket}" in argv


def test_a_master_that_fails_names_ssh_s_reason(tmp_path, monkeypatch):
    paths = vms_tunnel.Paths(vms_tunnel.private_directory(tmp_path / "s"), "abc")

    def run(argv, **kwargs):
        os.write(kwargs["stderr"], b"Host key verification failed.\x1b[31m\n")
        return SimpleNamespace(returncode=255)

    monkeypatch.setattr(vms_tunnel.subprocess, "run", run)
    monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")
    with pytest.raises(cli_contract.CliError) as raised:
        vms_tunnel.start_master(_session(tmp_path), paths, 300)
    assert "Host key verification failed." in raised.value.message and "\x1b" not in raised.value.message


def test_the_helper_is_found_beside_the_archive_python(tmp_path, monkeypatch):
    root = tmp_path / "chutes-vms"
    (root / "python" / "bin").mkdir(parents=True)
    (root / "bin").mkdir()
    python = root / "python" / "bin" / "python3.12"
    python.write_text("")
    helper = root / "bin" / "vms-tunnel"
    helper.write_text("#!/bin/sh\n")
    helper.chmod(0o755)
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.sys, "executable", str(python))
    assert vms_tunnel.helper_path() == str(helper)


def test_the_helper_is_found_in_a_virtual_environments_bin(tmp_path, monkeypatch):
    """A virtual environment's python is a link to another interpreter: its own bin/ counts."""
    interpreter = tmp_path / "base" / "bin" / "python3.12"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text("")
    venv = tmp_path / "venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to(interpreter)
    helper = venv / "vms-tunnel"
    helper.write_text("#!/bin/sh\n")
    helper.chmod(0o755)
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", str(venv / "python"))
    assert vms_tunnel.helper_path() == str(helper)


def test_a_relative_or_missing_configured_helper_is_refused(tmp_path, monkeypatch):
    for value in ("vms-tunnel", str(tmp_path / "missing")):
        monkeypatch.setenv(vms_tunnel.HELPER_ENV, value)
        with pytest.raises(cli_contract.CliError):
            vms_tunnel.helper_path()


# --- chutes ssh through the user-space tunnel --------------------------------------------------------


def test_chutes_ssh_uses_the_user_space_tunnel_by_default(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path)
    wgquick, seen = [], []
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
    monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")

    def run(argv, **kwargs):
        proxy = next(value for value in argv if value.startswith("ProxyCommand="))
        words = shlex.split(proxy.removeprefix("ProxyCommand="))
        config = Path(words[words.index("--config") + 1])
        seen.append((argv, kwargs, config, stat.S_IMODE(config.stat().st_mode), json.loads(config.read_text()), words))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(confidential.subprocess, "run", run)
    result = harness.run("ssh", "--command", "id")
    assert result.exit_code == 0, result.output
    argv, kwargs, config, mode, content, words = seen[0]
    assert wgquick == [] and mode == 0o600 and not config.exists()
    assert words[0] == os.environ[vms_tunnel.HELPER_ENV] and words[words.index("--target") + 1] == "10.66.0.1:2202"
    assert content["peer_public_key"] == WG_SERVER_KEY and content["allowed_ips"] == "10.66.0.0/24"
    assert kwargs["env"]["SHELL"] == "/bin/sh" and argv[-1] == "id"
    assert "ControlMaster=no" in argv and "ControlPath=none" in argv
    assert "UserKnownHostsFile=" in " ".join(argv) and "StrictHostKeyChecking=yes" in argv


def test_chutes_ssh_wg_quick_keeps_the_interface(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path)
    wgquick, seen = [], []
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args[1]) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
    monkeypatch.setattr(confidential.subprocess, "run", lambda argv, **kwargs: seen.append(argv) or SimpleNamespace(returncode=0))
    result = harness.run("ssh", "--wg-quick", "--command", "id")
    assert result.exit_code == 0, result.output
    assert wgquick == ["up"]
    assert not any(value.startswith("ProxyCommand=") for value in seen[0])


def test_chutes_ssh_without_the_tunnel_program_keeps_the_interface(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path)
    wgquick, seen = [], []
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", "/nonexistent/python/bin/python3.12")
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args[1]) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
    monkeypatch.setattr(confidential.subprocess, "run", lambda argv, **kwargs: seen.append(argv) or SimpleNamespace(returncode=0))
    result = harness.run("ssh", "--command", "id")
    assert result.exit_code == 0, result.output
    assert "vms-tunnel is not installed" in result.output and wgquick == ["up"]
    assert not any(value.startswith("ProxyCommand=") for value in seen[0])


def test_chutes_ssh_with_a_wrong_configured_tunnel_program_sends_nothing(monkeypatch, tmp_path):
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setenv(vms_tunnel.HELPER_ENV, "relative/vms-tunnel")
    result = harness.run("ssh", "--command", "id")
    assert result.exit_code == 1 and "CHUTES_VMS_TUNNEL" in result.output
    assert harness.requests == [] and harness.verify_calls == []


# --- doctor ----------------------------------------------------------------------------------------


def test_doctor_runs_the_tunnel_program():
    check = doctor.check_tunnel()
    assert check["status"] == "ok" and check["detail"] == "vms-tunnel 1 (stand-in)"


def test_doctor_warns_without_it(monkeypatch):
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", "/nonexistent/python/bin/python3.12")
    check = doctor.check_tunnel()
    assert check["status"] == "warn" and "install.sh" in check["fix"]


def test_doctor_warns_when_it_does_not_run():
    check = doctor.check_tunnel(run=lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=""))
    assert check["status"] == "warn"


# --- chutes connect through the user-space tunnel ----------------------------------------------------


@pytest.fixture
def connect_site(monkeypatch, tmp_path, attest):
    from runtime_statement_support import Site

    site = Site(monkeypatch, tmp_path, attest)
    site.wgquick = []
    monkeypatch.setattr(site.c, "_wgquick", lambda *args: site.wgquick.append(args[1]) or 0)
    monkeypatch.setattr(site.c, "wgquick_look", lambda *args: False)
    return site


def _ssh_words(outcome):
    (line,) = [line for line in outcome.output.splitlines() if line.startswith("SSH: ")]
    return shlex.split(line[len("SSH: "):])


def test_chutes_connect_needs_no_root_through_the_user_space_tunnel(connect_site, tmp_path):
    outcome = connect_site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert connect_site.wgquick == [] and not (tmp_path / "chutes0.conf").exists()
    tunnel_file = tmp_path / "chutes0.tunnel.json"
    content = json.loads(tunnel_file.read_text())
    assert stat.S_IMODE(tunnel_file.stat().st_mode) == 0o600
    assert content["schema"] == vms_tunnel.SCHEMA and content["address"] == "10.66.0.2"
    assert content["allowed_ips"] == "10.66.0.0/24" and content["private_key"] == "client-priv"
    # No other tunnel file is left behind (the attested channel's own is renamed into place).
    assert sorted(path.name for path in tmp_path.glob("*.json") if path.name.startswith("tunnel-")) == []
    words = _ssh_words(outcome)
    known_hosts = tmp_path / "chutes0.known_hosts"
    assert f"UserKnownHostsFile={known_hosts}" in words and "StrictHostKeyChecking=yes" in words
    assert "ControlPath=none" in words and words[-1].endswith("@10.66.0.1")
    proxy = shlex.split(next(word for word in words if word.startswith("ProxyCommand=")).removeprefix("ProxyCommand="))
    assert proxy[0] == os.environ[vms_tunnel.HELPER_ENV]
    assert proxy[1:] == ["proxy", "--config", str(tunnel_file), "--target", "10.66.0.1:2202", "--timeout", "20"]
    assert "Tunnel: in user space" in outcome.output
    assert "Disconnect: chutes connect --iface chutes0 --down" in outcome.output


def test_chutes_connect_down_removes_the_user_space_tunnel(connect_site, tmp_path):
    assert connect_site.run("connect").exit_code == 0
    outcome = CliRunnerApp().invoke("connect", "--iface", "chutes0", "--down")
    assert outcome.exit_code == 0, outcome.output
    assert not (tmp_path / "chutes0.tunnel.json").exists() and not (tmp_path / "chutes0.known_hosts").exists()
    assert connect_site.wgquick == [] and "Removed the user-space tunnel chutes0." in outcome.output
    again = CliRunnerApp().invoke("connect", "--iface", "chutes0", "--down")
    assert again.exit_code == 0 and "no tunnel config" in again.output


def test_chutes_connect_wg_quick_keeps_the_interface(connect_site, tmp_path):
    outcome = connect_site.run("connect", "--wg-quick")
    assert outcome.exit_code == 0, outcome.output
    assert connect_site.wgquick == ["up"] and (tmp_path / "chutes0.conf").exists()
    assert not (tmp_path / "chutes0.tunnel.json").exists()
    assert not any(word.startswith("ProxyCommand=") for word in _ssh_words(outcome))


def test_the_gateways_connect_keeps_the_interface(connect_site, tmp_path, monkeypatch):
    """The SSH gateway's own connect (--overlay ssh, --refresh) runs wg-quick in its namespace."""
    from chutes.entrypoint import website_auth as auth
    from test_connect_overlay import OverlayGuest

    OverlayGuest(connect_site)
    broker = auth._request

    def echoing(profile, operation, body, token=None):
        answer = broker(profile, operation, body, token)
        if operation == "connect" and body.get("overlay"):
            answer = {**answer, "connection": {**answer["connection"], "overlay": body["overlay"]}}
        return answer

    monkeypatch.setattr(auth, "_request", echoing)
    outcome = connect_site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code == 0, outcome.output
    assert connect_site.wgquick == ["up"] and not (tmp_path / "chutes0.tunnel.json").exists()


def test_chutes_connect_without_the_tunnel_program_keeps_the_interface(connect_site, monkeypatch, tmp_path):
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", "/nonexistent/python/bin/python3.12")
    outcome = connect_site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert "vms-tunnel is not installed" in outcome.output and connect_site.wgquick == ["up"]


class CliRunnerApp:
    """``chutes connect`` alone, as the command line runs it."""

    def invoke(self, *args):
        import typer
        from typer.testing import CliRunner

        app = typer.Typer()
        app.callback()(lambda: None)
        app.command(name="connect")(confidential.instance_connect)
        return CliRunner().invoke(app, list(args))


def test_a_path_with_a_space_is_one_path_for_ssh(tmp_path):
    """A home may have one. ssh splits an option's value at its spaces; quoted, it reads the path as it is."""
    import shutil
    import subprocess

    assert vms_tunnel.path_option("ControlPath", "/x/y") == "ControlPath=/x/y"
    path = tmp_path / "my home" / "known hosts"
    for name in ("UserKnownHostsFile", "ControlPath"):
        done = subprocess.run([shutil.which("ssh"), "-F", "/dev/null", "-G", "-o", vms_tunnel.path_option(name, path), "x"], capture_output=True, text=True)
        assert done.returncode == 0 and f"{name.lower()} {path}\n" in done.stdout, done.stderr
