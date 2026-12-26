"""``vms exec``, ``vms cp``, ``vms logs`` and ``vms container ssh``: a running container over the
client's own verified tunnel in user space, with the verified-session cache; and ``--via gateway``
(Easy connect)."""

import io
import json
import os
import shlex
import stat
import tarfile
import threading
import time
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract, vms_api
from chutes.entrypoint import vms_access, vms_containers, vms_session, vms_tunnel

CONTAINER = "3f2b1c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
# A bare-metal container is its own job.
JOB = CONTAINER
SERVER = "srv-0001"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
WG_KEY = "c" * 43 + "="
OWNER = "c00fcd19-a647-559f-a4e0-6466853840d7"


def _ended(data):
    """A pipe's read end holding ``data`` (at most what a pipe buffers), its write end closed: ssh's
    output, ended."""
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return os.fdopen(read, "rb")


def _facts(server=SERVER, token_exp=None):
    return {
        "job_id": JOB,
        "server_id": server,
        "instance_id": "inst-1",
        "token_exp": token_exp,
        "wg": {
            "private_key": "a" * 43 + "=",
            "server_pubkey": WG_KEY,
            "endpoint_host": "203.0.113.10",
            "endpoint_port": 51820,
            "overlay_client_ip": "10.66.0.2",
            "overlay_server_ip": "10.66.0.1",
            "overlay_cidr": "10.66.0.0/24",
        },
        "ssh": {"port": 2202, "user": "chutes", "host_keys": [HOST_KEY], "identity": "/keys/id"},
        "verification": {"verified": True, "tee": "tdx", "trust": "Your trust file saved at review",
                         "runtime_statement": True, "attested_tls_spki_sha256": "b" * 64},
    }


class World:
    """The vms API, the verification and ssh, stubbed; records what ran."""

    def __init__(self, monkeypatch, tmp_path):
        self.trust = tmp_path / "trust.json"
        self.trust.write_text('{"trust": 1}')
        self.phase, self.server, self.extra = "running", SERVER, {}
        self.established, self.masters, self.stopped, self.ran = [], [], [], []
        self.alive = True
        self.code = 0
        self.facts = _facts
        monkeypatch.setenv("CHUTES_VMS_API_KEY", "cvk_0123456789abcdef_" + "A" * 43)
        monkeypatch.setattr(
            vms_containers, "read",
            lambda profile, identifier, runtime=None: {
                "kind": "container", "id": CONTAINER, "phase": self.phase, "state": self.phase,
                "job_id": JOB, "server_id": self.server, "trust_file": str(self.trust), "runtime": "job",
                **self.extra,
            },
        )
        monkeypatch.setattr(vms_api, "owner_of", lambda credential: (OWNER, "owner"))
        self.bound = []
        monkeypatch.setattr(vms_access, "_bound_to_trust_file", lambda *args: self.bound.append(args))
        monkeypatch.setattr(vms_access, "_identity_public", lambda profile, identity: "ssh-ed25519 AAAAprofile")
        monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")

        def establish(**kwargs):
            self.established.append(kwargs)
            print("verification text for people")
            return self.facts(server=self.server)

        monkeypatch.setattr(vms_access, "establish", establish)
        monkeypatch.setattr(vms_tunnel, "start_master", lambda session, paths, persist: self.masters.append(persist))
        monkeypatch.setattr(vms_tunnel, "master_alive", lambda session, paths: self.alive and bool(self.masters))
        monkeypatch.setattr(vms_tunnel, "stop_master", lambda session, paths: self.stopped.append(paths.socket))

        def run(argv, **kwargs):
            self.ran.append((argv, kwargs))
            return SimpleNamespace(returncode=self.code)

        monkeypatch.setattr(vms_tunnel, "run", run)

        def popen(argv, **kwargs):
            # No real ssh in the tests: a process with no output and the world's exit status.
            self.ran.append((argv, kwargs))
            process = FakeProcess(b"", code=self.code)
            process.stdout, process.stderr = _ended(b""), _ended(b"")
            return process

        monkeypatch.setattr(vms_tunnel, "popen", popen)


@pytest.fixture
def world(monkeypatch, tmp_path):
    return World(monkeypatch, tmp_path)


def _invoke(*args):
    return CliRunner().invoke(cli.app, list(args))


def _error(outcome):
    return json.loads(outcome.stderr.strip().splitlines()[-1])["error"]


# --- exec -----------------------------------------------------------------------------------------


def test_exec_verifies_once_then_reuses_the_session(world):
    first = _invoke("exec", CONTAINER, "--", "ls", "-la", "/tmp dir")
    assert first.exit_code == 0, first.output
    assert "verification text for people" not in first.stdout
    second = _invoke("exec", CONTAINER, "--", "true")
    assert second.exit_code == 0, second.output
    assert len(world.established) == 1 and len(world.masters) == 1
    assert world.established[0]["server_id"] == world.server
    argv, kwargs = world.ran[0]
    assert argv[-1] == shlex.join(["ls", "-la", "/tmp dir"]) and argv[-2] == "chutes@10.66.0.1"
    assert argv[-3] == "--" and world.bound
    assert kwargs["stdin"] is vms_access.subprocess.DEVNULL and "-n" in argv and "-T" in argv
    text = " ".join(argv)
    assert "StrictHostKeyChecking=yes" in text and "UserKnownHostsFile=" in text and "-F /dev/null" in text
    assert "BatchMode=yes" in text and "IdentitiesOnly=yes" in text and "ControlMaster=no" in text
    proxy = next(value for value in argv if value.startswith("ProxyCommand="))
    words = shlex.split(proxy.removeprefix("ProxyCommand="))
    assert words[0] == os.environ["CHUTES_VMS_TUNNEL"] and words[1] == "proxy"
    assert words[words.index("--target") + 1] == "10.66.0.1:2202"
    tunnel_file = words[words.index("--config") + 1]
    assert stat.S_IMODE(os.stat(tunnel_file).st_mode) == 0o600
    config = json.loads(open(tunnel_file).read())
    assert config["peer_public_key"] == WG_KEY and config["endpoint"] == "203.0.113.10:51820"
    assert config["allowed_ips"] == "10.66.0.0/24" and config["address"] == "10.66.0.2"


def test_exec_passes_the_remote_exit_status(world):
    world.code = 7
    outcome = _invoke("exec", CONTAINER, "--", "false")
    assert outcome.exit_code == 7


def test_exec_json_result(world, monkeypatch):
    class Process:
        returncode = 3

        def __init__(self):
            self.stdout, self.stderr = _ended(b"out\n"), _ended(b"err\n")

        def wait(self, timeout=None):
            waits.append(timeout)
            return self.returncode

    seen, waits = [], []
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: seen.append(kwargs) or Process())
    outcome = _invoke("exec", "--json", CONTAINER, "--", "sh", "-c", "exit 3")
    assert outcome.exit_code == 3, outcome.output
    document = json.loads(outcome.stdout)
    assert document["kind"] == "exec" and document["id"] == CONTAINER and document["ok"] is False
    assert document["exit_code"] == 3 and document["stdout"] == "out\n" and document["stderr"] == "err\n"
    assert document["verified"] is True and document["session"] == "new" and document["via"] == "client"
    assert isinstance(document["duration_ms"], int) and document["timed_out"] is False
    assert seen[0]["stdin"] is vms_access.subprocess.DEVNULL and waits == [None]
    # A command that ends within its --timeout: waited for with what is left of it.
    outcome = _invoke("exec", "--json", "--timeout", "2m", CONTAINER, "--", "sh", "-c", "exit 3")
    assert outcome.exit_code == 3 and json.loads(outcome.stdout)["timed_out"] is False
    assert 110 < waits[1] <= 120


def test_exec_workdir_and_env_run_the_command_through_sh(world):
    outcome = _invoke("exec", "-w", "/srv/app", "-e", "A=1 2", "--env", "B=x=y", CONTAINER, "--", "ls", "-la")
    assert outcome.exit_code == 0, outcome.output
    argv, _ = world.ran[0]
    assert shlex.split(argv[-1]) == [
        "sh", "-c", vms_access.EXEC_SCRIPT, "vms", "/srv/app", "A=1 2", "B=x=y", "--", "ls", "-la",
    ]
    assert _invoke("exec", "-e", "C=3", CONTAINER, "--", "env").exit_code == 0
    assert shlex.split(world.ran[1][0][-1])[4:] == ["", "C=3", "--", "env"]


@pytest.mark.parametrize("option", [["-e", "1A=x"], ["-e", "A-B=x"], ["-e", "NOVALUE"], ["-w", ""],
                                    ["--timeout", "soon"], ["--timeout", "0"]])
def test_exec_refuses_a_bad_option_before_anything_runs(world, option):
    outcome = _invoke("exec", "--json", *option, CONTAINER, "--", "true")
    assert outcome.exit_code == 125, outcome.output
    assert _error(outcome)["details"]["exit_code"] == cli_contract.EXIT_USAGE
    assert world.ran == [] and world.established == []


def test_the_exec_script_runs_in_the_directory_with_the_variables(tmp_path):
    import subprocess

    (tmp_path / "work").mkdir()

    def run(directory, *words):
        return subprocess.run(["sh", "-c", vms_access.EXEC_SCRIPT, "vms", directory, *words], cwd=tmp_path,
                              capture_output=True, text=True, check=False)

    ran = run(str(tmp_path / "work"), "A=two words", "B=x=y", "--", "sh", "-c", 'pwd; printf "%s|%s" "$A" "$B"')
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout == f"{tmp_path / 'work'}\ntwo words|x=y"
    assert run("", "--", "sh", "-c", "pwd").stdout.strip() == str(tmp_path)
    assert run(str(tmp_path / "missing"), "--", "true").returncode == 126
    assert run("", "--", "no-such-command-here").returncode == 127
    assert run("", "--", "sh", "-c", "exit 7").returncode == 7


class _Hanging:
    """ssh through the session's master, running until it is killed, having written some output.
    As the master does while the remote command runs on, something else holds the write ends of
    its pipes, killed or not."""

    def __init__(self):
        self.held, pipes = [], []
        for data in (b"partial", b"partial error"):
            read, write = os.pipe()
            os.write(write, data)
            self.held.append(write)
            pipes.append(os.fdopen(read, "rb"))
        self.stdout, self.stderr = pipes
        self.returncode, self.killed, self.waits = None, False, []
        self.started = time.monotonic()

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if not self.killed and timeout is not None:
            raise vms_access.subprocess.TimeoutExpired("ssh", timeout)
        return self.returncode

    def kill(self):
        self.killed, self.returncode = True, -9

    def let_go(self) -> bool:
        """Whether nothing reads either pipe any more (a write finds no reader); ends the pipes."""
        unread = []
        for write in self.held:
            try:
                os.write(write, b"more")
            except BrokenPipeError:
                unread.append(write)
        let_go = bool(self.held) and unread == self.held
        self.end()
        return let_go

    def end(self):
        for write in self.held:
            os.close(write)
        self.held = []


@pytest.fixture
def hanging(world, monkeypatch):
    """Each ssh a command starts hangs (:class:`_Hanging`); their pipes end after the test."""
    started = []

    def popen(argv, **kwargs):
        world.ran.append((argv, kwargs))
        started.append(_Hanging())
        return started[-1]

    monkeypatch.setattr(vms_tunnel, "popen", popen)
    yield started
    for process in started:
        process.end()


def test_exec_timeout_with_json_keeps_the_output_so_far(world, hanging):
    outcome = _invoke("exec", "--json", "--timeout", "1", CONTAINER, "--", "sleep", "1000")
    assert outcome.exit_code == vms_access.EXIT_TIMED_OUT, outcome.output
    document = json.loads(outcome.stdout)
    assert document["timed_out"] is True and document["exit_code"] == 124 and document["ok"] is False
    assert document["stdout"] == "partial" and document["stderr"] == "partial error" and hanging[0].killed
    assert "may still run in the container" in outcome.stderr


def test_exec_timeout_without_json(world, hanging):
    outcome = _invoke("exec", "--timeout", "1", CONTAINER, "--", "sleep", "1000")
    assert outcome.exit_code == vms_access.EXIT_TIMED_OUT and hanging[0].killed
    # The output is passed on through pipes of the command's own, not handed to ssh.
    assert outcome.stdout == "partial" and outcome.stderr.startswith("partial error")
    assert "may still run in the container" in outcome.stderr
    _, kwargs = world.ran[0]
    assert kwargs["stdout"] is vms_access.subprocess.PIPE and kwargs["stderr"] is vms_access.subprocess.PIPE
    assert kwargs["stdin"] is vms_access.subprocess.DEVNULL
    # Without --timeout ssh writes to the command's own standard output and error.
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert world.ran[1][1] == {"stdin": vms_access.subprocess.DEVNULL}


@pytest.mark.parametrize("output", [["--json"], []], ids=["json", "text"])
def test_exec_answers_within_a_second_of_its_timeout(world, hanging, output):
    """The session's ssh master keeps ssh's pipes open while the remote command runs on after the
    timeout: the answer does not wait for them."""
    outcome = _invoke("exec", *output, "--timeout", "1", CONTAINER, "--", "sleep", "1000")
    answered = time.monotonic() - hanging[0].started
    assert outcome.exit_code == vms_access.EXIT_TIMED_OUT, outcome.output
    assert 1 <= answered < 2


@pytest.mark.parametrize("output", [["--json"], []], ids=["json", "text"])
def test_exec_timeout_leaves_no_thread_and_lets_go_of_the_pipes(world, hanging, output):
    before = set(threading.enumerate())
    outcome = _invoke("exec", *output, "--timeout", "1", CONTAINER, "--", "sleep", "1000")
    assert outcome.exit_code == vms_access.EXIT_TIMED_OUT, outcome.output
    assert [thread for thread in threading.enumerate() if thread not in before] == []
    assert hanging[0].let_go()


def test_exec_interactive_passes_standard_input(world):
    outcome = _invoke("exec", "-i", "-t", CONTAINER, "--", "bash")
    assert outcome.exit_code == 0, outcome.output
    argv, kwargs = world.ran[0]
    assert "stdin" not in kwargs and "-n" not in argv and "-tt" in argv


@pytest.mark.parametrize(
    "change",
    [
        lambda world: world.trust.write_text('{"trust": 2}'),
        lambda world: setattr(world, "server", "srv-0002"),
    ],
    ids=["trust file", "server"],
)
def test_any_change_verifies_again(world, change):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    change(world)
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2 and world.stopped


GPU = {"trust_file": None, "gpu": {"model": "NVIDIA H200", "count": 8}}


@pytest.mark.parametrize("arguments", [
    ("exec", CONTAINER, "--", "nvidia-smi"),
    ("logs", CONTAINER),
    ("container", "ssh", CONTAINER),
])
def test_a_container_on_a_gpu_machine_is_verified_without_a_trust_file(world, arguments):
    world.extra = GPU
    for _ in range(2):
        assert _invoke(*arguments).exit_code == 0
    # One verification, against no file, serves both.
    (asked,) = world.established
    assert asked["trust_file"] is None and "login_user" not in asked and world.bound == []


def test_cp_reaches_a_container_on_a_gpu_machine(world, tmp_path):
    world.extra = GPU
    (tmp_path / "model.txt").write_text("weights")
    assert _invoke("cp", str(tmp_path / "model.txt"), f"{CONTAINER}:/tmp/model.txt").exit_code == 0
    assert world.established[0]["trust_file"] is None


def test_root_inside_a_gpu_container_logs_in_as_root(world):
    world.extra = {**GPU, "container_root": True}
    assert _invoke("exec", CONTAINER, "--", "id").exit_code == 0
    assert world.established[0]["login_user"] == "root"


def test_a_saved_trust_file_is_always_used(world):
    """Also on a GPU machine: the saved file is never replaced by the published reference."""
    world.extra = {"gpu": GPU["gpu"], "container_root": True}
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    (asked,) = world.established
    assert asked["trust_file"] == str(world.trust) and "login_user" not in asked
    assert len(world.bound) == 1


def test_every_other_container_needs_its_trust_file(world, monkeypatch, tmp_path):
    world.extra = {"trust_file": None}
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "chutes" / "trust"))
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125 and world.established == [] and world.ran == []
    assert _error(outcome)["code"] == "trust_file_required"
    # What its owner can do on this computer: in the message, the only thing that a terminal shows.
    for words in (f"~/.chutes/trust/{JOB}.json", "vms.ssh-ed25519", "--identity", f"vms container ssh {CONTAINER} --via gateway"):
        assert words in _error(outcome)["message"]
    assert "Copy ~/.chutes/trust" in _invoke("exec", CONTAINER, "--", "true").output
    # The folder that the file is copied into.
    assert stat.S_IMODE((tmp_path / "chutes" / "trust").stat().st_mode) == 0o700


def test_vms_ssh_with_a_containers_id_names_the_command_that_takes_it(monkeypatch):
    from chutes.entrypoint import confidential, website_auth
    from chutes.exception import NotConfigured

    def lookup(*args, **kwargs):
        raise NotConfigured("Please set either populate config.ini")

    monkeypatch.setattr(confidential, "_resolve_target", lookup)
    monkeypatch.setattr(website_auth, "default_profile", lambda: "vms")
    outcome = _invoke("ssh", CONTAINER)
    assert outcome.exit_code == 2 and "--job JOB_ID" in outcome.output and "vms container ssh ID" in outcome.output and "For a VM: vms vm connect ID" in " ".join(outcome.output.split())
    monkeypatch.setattr(website_auth, "default_profile", lambda: None)
    assert isinstance(_invoke("ssh", CONTAINER).exception, NotConfigured)


def test_a_copy_of_the_profiles_key_is_enough_on_another_computer(monkeypatch, tmp_path):
    """The profile's key has no .pub file, so ``--identity COPY`` works its public half out."""
    from chutes.entrypoint import confidential, website_auth
    from cryptography.hazmat.primitives import serialization

    (tmp_path / "profiles").mkdir(mode=0o700)
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    public, path = website_auth.profile_ssh_identity("vms")
    copy = tmp_path / "copy"
    copy.write_bytes(open(path, "rb").read())
    assert not os.path.exists(f"{path}.pub") and confidential._read_user_pubkey(str(copy)) == (public, str(copy))
    for named in (tmp_path / "copy.pub", tmp_path / "none", tmp_path):
        with pytest.raises(cli_contract.CliExit):
            confidential._read_user_pubkey(str(named))

    def locked(data, password):
        raise TypeError("Password was not given but private key is encrypted")

    # A key with a passphrase needs its .pub beside it, and one that is there counts.
    monkeypatch.setattr(serialization, "load_ssh_private_key", locked)
    with pytest.raises(cli_contract.CliExit):
        confidential._read_user_pubkey(str(copy))
    (tmp_path / "copy.pub").write_text("ssh-ed25519 AAAA beside\n")
    assert confidential._read_user_pubkey(str(copy))[0] == "ssh-ed25519 AAAA beside"


def test_a_session_of_a_trust_file_is_not_one_of_the_published_reference(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    world.extra = GPU
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert [asked["trust_file"] for asked in world.established] == [str(world.trust), None]


def test_another_identity_verifies_again(world, monkeypatch):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    monkeypatch.setattr(vms_access, "_identity_public", lambda profile, identity: "ssh-ed25519 AAAAother")
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2


def test_fresh_verifies_again(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert _invoke("exec", "--fresh", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2


def test_an_expired_session_verifies_again(world, monkeypatch):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    later = time.time() + vms_session.MAX_TTL + 1
    monkeypatch.setattr(vms_session.time, "time", lambda: later)
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2


def test_a_token_near_its_end_is_not_cached(world):
    world.facts = lambda server: _facts(server=server, token_exp=int(time.time()) + 45)
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2
    assert not list(vms_session.directory("vms").glob("*.json"))


def test_the_cache_can_be_turned_off(world, monkeypatch):
    monkeypatch.setenv(vms_session.TTL_ENV, "0")
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2
    assert all(path.suffix == ".lock" for path in vms_session.directory("vms").iterdir())


def test_a_dead_master_is_started_again_from_the_cache(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    world.alive = False
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 1 and len(world.masters) == 2


def test_a_cached_session_that_cannot_reach_the_machine_verifies_again(world, monkeypatch):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    world.alive = False
    calls = []

    def start(session, paths, persist):
        calls.append(persist)
        if len(calls) == 1:
            raise vms_tunnel.unavailable("no route")

    monkeypatch.setattr(vms_tunnel, "start_master", start)
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    assert len(world.established) == 2 and len(calls) == 2


def test_the_session_files_are_private(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    folder = vms_session.directory("vms")
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(folder.parent.stat().st_mode) == 0o700
    files = [path for path in folder.iterdir() if path.suffix != ".lock"]
    assert files and all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in files)
    session = json.loads((folder / (vms_session.session_key("vms", JOB) + ".json")).read_text())
    assert session["schema"] == vms_session.SCHEMA and session["binding"]["job_id"] == JOB
    assert session["expires_at"] - session["created_at"] <= vms_session.MAX_TTL
    assert "token" not in json.dumps(session).replace("token_exp", "")


def test_a_failed_verification_exits_125_naming_it(world, monkeypatch):
    def refuse(**kwargs):
        raise cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed", "NOT VERIFIED")

    monkeypatch.setattr(vms_access, "establish", refuse)
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125, outcome.output
    error = _error(outcome)
    assert error["code"] == "verification_failed" and error["details"]["exit_code"] == 10
    assert error["exit_code"] == 125 and world.ran == [] and world.masters == []


def test_a_stopped_container_exits_125_and_ends_its_session(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    world.phase = "stopped"
    world.established.clear()
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125
    error = _error(outcome)
    assert error["code"] == "not_running" and error["details"]["exit_code"] == cli_contract.EXIT_CONFLICT
    assert world.established == [] and world.stopped
    assert not (vms_session.directory("vms") / (vms_session.session_key("vms", JOB) + ".json")).exists()


def test_no_command_exits_125(world):
    outcome = _invoke("exec", "--json", CONTAINER)
    assert outcome.exit_code == 125 and _error(outcome)["details"]["exit_code"] == 2


def test_without_the_tunnel_program_nothing_is_sent(world, monkeypatch):
    monkeypatch.delenv("CHUTES_VMS_TUNNEL")
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", "/nonexistent/python/bin/python3.12")
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125
    error = _error(outcome)
    assert error["code"] == "tunnel_unavailable" and "install.sh" in error["hint"]
    assert world.established == []


def test_a_lost_tunnel_exits_125_and_drops_the_session(world):
    assert _invoke("exec", CONTAINER, "--", "true").exit_code == 0
    world.code, world.alive = 255, False
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125 and _error(outcome)["code"] == "tunnel_unavailable"
    assert not (vms_session.directory("vms") / (vms_session.session_key("vms", JOB) + ".json")).exists()


def test_255_from_the_command_itself_passes_through(world):
    world.code = 255
    assert _invoke("exec", CONTAINER, "--", "exit-255").exit_code == 255


# --- the session cache ------------------------------------------------------------------------------


def _binding(trust):
    return vms_session.binding(
        profile="vms", owner_id=OWNER, key_id="0123456789abcdef", job_id=JOB, trust_file=str(trust),
        identity_public="ssh-ed25519 AAAA", client_version="1",
    )


def test_usable_needs_every_binding_field(tmp_path):
    trust = tmp_path / "t.json"
    trust.write_text("x")
    expected = _binding(trust)
    now = time.time()
    session = {"created_at": now - 10, "expires_at": now + 300, "binding": expected, "server_id": SERVER}
    assert vms_session.usable(session, expected, server_id=SERVER, now=now)
    for key in expected:
        changed = {**expected, key: "other"}
        assert not vms_session.usable(session, changed, server_id=SERVER, now=now), key
    assert not vms_session.usable(session, expected, server_id="srv-other", now=now)
    assert vms_session.usable(session, expected, server_id=None, now=now)
    assert not vms_session.usable({**session, "expires_at": now + 30}, expected, server_id=SERVER, now=now)
    assert not vms_session.usable({**session, "created_at": now + 600}, expected, server_id=SERVER, now=now)
    trust.unlink()
    gone = _binding(trust)
    assert gone["trust_sha256"] is None
    assert not vms_session.usable({**session, "binding": gone}, gone, server_id=SERVER, now=now)


def test_a_session_file_with_open_permissions_is_not_read(tmp_path, monkeypatch):
    trust = tmp_path / "t.json"
    trust.write_text("x")
    now = time.time()
    session = {"created_at": now, "expires_at": now + 300, "binding": _binding(trust), "server_id": SERVER,
               "wg": _facts()["wg"], "ssh": _facts()["ssh"], "profile": "vms", "job_id": JOB}
    vms_session.save("vms", JOB, session)
    assert vms_session.load("vms", JOB, _binding(trust), server_id=SERVER) is not None
    path = vms_session.directory("vms") / (vms_session.session_key("vms", JOB) + ".json")
    os.chmod(path, 0o644)
    monkeypatch.setattr(vms_tunnel, "stop_master", lambda session, paths: None)
    assert vms_session.load("vms", JOB, _binding(trust), server_id=SERVER) is None
    assert not path.exists()


def test_a_shared_session_directory_is_refused(tmp_path, monkeypatch):
    base = tmp_path / "shared"
    base.mkdir(mode=0o755)
    os.chmod(base, 0o755)
    monkeypatch.setenv(vms_session.DIR_ENV, str(base))
    with pytest.raises(ValueError):
        vms_session.directory("vms")


def test_the_cache_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(vms_tunnel, "stop_master", lambda session, paths: None)
    now = time.time()
    for index in range(vms_session.MAX_SESSIONS + 5):
        job = f"job-{index:03d}"
        vms_session.save("vms", job, {"created_at": now - 100 + index, "expires_at": now + 300, "job_id": job})
    vms_session.save("vms", "expired", {"created_at": now - 50, "expires_at": now - 1, "job_id": "expired"})
    left = [path for path in vms_session.directory("vms").glob("*.json") if path.name.count(".") == 1]
    assert len(left) <= vms_session.MAX_SESSIONS


def test_ttl_is_capped(monkeypatch):
    monkeypatch.setenv(vms_session.TTL_ENV, "100000")
    assert vms_session.ttl() == vms_session.MAX_TTL
    monkeypatch.setenv(vms_session.TTL_ENV, "-5")
    assert vms_session.ttl() == 0
    monkeypatch.setenv(vms_session.TTL_ENV, "junk")
    assert vms_session.ttl() == vms_session.MAX_TTL


def test_expiry_follows_the_token():
    now = 1_000_000.0
    assert vms_session.expiry(now, None) == now + vms_session.ttl()
    assert vms_session.expiry(now, int(now) + 120) == now + 90


# --- cp -------------------------------------------------------------------------------------------


class FakeProcess:
    def __init__(self, stdout=b"", code=0):
        self.stdout = io.BytesIO(stdout)
        self.returncode = code
        self.sent = io.BytesIO()
        self.stdin = self

    def write(self, data):
        return self.sent.write(data)

    def flush(self):
        pass

    def close(self):
        pass

    def wait(self):
        return self.returncode

    def kill(self):
        pass


def _tar(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, kind, value in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, value
                archive.addfile(info)
    return raw.getvalue()


def test_cp_upload_sends_a_tar_to_the_remote_script(world, monkeypatch, tmp_path):
    source = tmp_path / "project"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "a.txt").write_text("hello")
    process = FakeProcess()
    calls = []
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: calls.append((argv, kwargs)) or process)
    outcome = _invoke("cp", "--json", str(source), f"{CONTAINER}:/srv/app")
    assert outcome.exit_code == 0, outcome.output
    document = json.loads(outcome.stdout)
    assert document["kind"] == "copy" and document["direction"] == "upload" and document["bytes"] > 0
    argv, kwargs = calls[0]
    remote = shlex.split(argv[-1])
    assert remote[:2] == ["sh", "-c"] and remote[2] == vms_access.UPLOAD_SCRIPT
    assert remote[3:] == ["vms", "/srv/app", "project"] and "-n" not in argv
    with tarfile.open(fileobj=io.BytesIO(process.sent.getvalue())) as archive:
        members = {member.name: member for member in archive.getmembers()}
    assert set(members) == {"project", "project/sub", "project/sub/a.txt"}
    assert all(member.uid == 0 and member.uname == "" for member in members.values())


def test_cp_download_into_a_directory(world, monkeypatch, tmp_path):
    data = _tar([("./out", "dir", None), ("./out/r.txt", "file", b"result"), ("./out/link", "symlink", "r.txt")])
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(data))
    target = tmp_path / "here"
    target.mkdir()
    outcome = _invoke("cp", f"{CONTAINER}:/work/out", str(target))
    assert outcome.exit_code == 0, outcome.output
    assert (target / "out" / "r.txt").read_text() == "result"
    assert os.readlink(target / "out" / "link") == "r.txt"
    assert [path.name for path in target.iterdir()] == ["out"]


def test_cp_download_to_a_new_name(world, monkeypatch, tmp_path):
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(_tar([("./r.txt", "file", b"x")])))
    outcome = _invoke("cp", f"{CONTAINER}:/work/r.txt", str(tmp_path / "copy.txt"))
    assert outcome.exit_code == 0, outcome.output
    assert (tmp_path / "copy.txt").read_text() == "x"


@pytest.mark.parametrize(
    "entries",
    [
        [("./out", "dir", None), ("./out/../../escape.txt", "file", b"x")],
        [("./out", "dir", None), ("./.bashrc", "file", b"x")],
        [("/etc/out", "file", b"x")],
        [("./out", "dir", None), ("./out/in", "symlink", "sub"), ("./out/in/escape.txt", "file", b"x")],
        [("./out", "dir", None), ("./out/in", "symlink", "sub"), ("./out/in", "file", b"x")],
        [("./out", "dir", None), ("./out/a", "file", b"1"), ("./out/a", "file", b"2")],
        [("./out", "symlink", "/etc")],
        [("./out", "symlink", ".ssh/id_ed25519")],
    ],
    ids=["dot-dot", "another top entry", "absolute", "through a link", "over a link", "twice", "absolute link",
         "a link as the top entry"],
)
def test_cp_download_refuses_what_was_not_asked_for(world, monkeypatch, tmp_path, entries):
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(_tar(entries)))
    home = tmp_path / "home"
    home.mkdir()
    outcome = _invoke("cp", "--json", f"{CONTAINER}:/work/out", str(home))
    assert outcome.exit_code != 0, outcome.output
    assert list(home.iterdir()) == []
    assert not (tmp_path / "escape.txt").exists()


def test_cp_download_skips_links_that_point_up_or_out(world, monkeypatch, tmp_path):
    entries = [
        ("./out", "dir", None),
        ("./out/up", "symlink", "../../.."),
        ("./out/abs", "symlink", "/etc/passwd"),
        ("./out/up/inside.txt", "file", b"x"),
        ("./out/ok", "symlink", "sub/file"),
    ]
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(_tar(entries)))
    outcome = _invoke("cp", "--json", f"{CONTAINER}:/work/out", str(tmp_path))
    assert outcome.exit_code == 0, outcome.output
    document = json.loads(outcome.stdout)
    assert document["skipped_links"] == ["out/up -> ../../..", "out/abs -> /etc/passwd"]
    assert (tmp_path / "out" / "up").is_dir() and not (tmp_path / "out" / "up").is_symlink()
    assert (tmp_path / "out" / "up" / "inside.txt").read_text() == "x"
    assert os.readlink(tmp_path / "out" / "ok") == "sub/file" and not (tmp_path / "out" / "abs").exists()


def test_cp_download_keeps_hard_links_to_earlier_files_only(world, monkeypatch, tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        directory = tarfile.TarInfo("./out")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        first = tarfile.TarInfo("./out/a")
        first.size = 1
        archive.addfile(first, io.BytesIO(b"a"))
        for name, target in (("./out/b", "./out/a"), ("./out/c", "out/missing")):
            link = tarfile.TarInfo(name)
            link.type, link.linkname = tarfile.LNKTYPE, target
            archive.addfile(link)
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(raw.getvalue()))
    outcome = _invoke("cp", "--json", f"{CONTAINER}:/work/out", str(tmp_path))
    assert outcome.exit_code == 0, outcome.output
    assert (tmp_path / "out" / "b").read_text() == "a" and not (tmp_path / "out" / "c").exists()
    assert json.loads(outcome.stdout)["skipped_links"] == ["out/c (hard link to out/missing)"]


def test_cp_does_not_merge_into_an_existing_directory(world, monkeypatch, tmp_path):
    (tmp_path / "out").mkdir()
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(_tar([("./out", "dir", None)])))
    outcome = _invoke("cp", "--json", f"{CONTAINER}:/work/out", str(tmp_path))
    assert outcome.exit_code == cli_contract.EXIT_CONFLICT
    assert _error(outcome)["code"] == "destination_exists"


def test_cp_missing_remote_path_is_not_found(world, monkeypatch, tmp_path):
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(b"", code=3))
    outcome = _invoke("cp", "--json", f"{CONTAINER}:/nope", str(tmp_path / "x"))
    assert outcome.exit_code == cli_contract.EXIT_NOT_FOUND


def test_cp_needs_exactly_one_container_side(world, tmp_path):
    for source, destination in (("a", "b"), (f"{CONTAINER}:/a", f"{CONTAINER}:/b")):
        outcome = _invoke("cp", "--json", source, destination)
        assert outcome.exit_code == 2


def test_location_parses_container_paths():
    assert vms_access.location(f"{CONTAINER}:/a/b") == (CONTAINER, "/a/b")
    assert vms_access.location("./file:with:colons") == (None, "./file:with:colons")
    assert vms_access.location("/tmp/x") == (None, "/tmp/x")


# --- logs ------------------------------------------------------------------------------------------


def test_logs_reads_the_log_files_over_the_session(world):
    outcome = _invoke("logs", "--tail", "20", CONTAINER)
    assert outcome.exit_code == 0, outcome.output
    argv, _ = world.ran[0]
    remote = shlex.split(argv[-1])
    assert remote[2] == vms_access.LOGS_SCRIPT and remote[3:] == ["vms", vms_access.LOG_DIRECTORY, "20", "0"]


def test_logs_follow(world):
    assert _invoke("logs", "-f", CONTAINER).exit_code == 0
    remote = shlex.split(world.ran[0][0][-1])
    assert remote[4:] == [vms_access.LOG_DIRECTORY, "all", "1"]


def test_logs_json(world, monkeypatch):
    class Process:
        returncode = 0
        stdout = io.BytesIO(b"line one\nline two\n")

        def wait(self):
            return 0

    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: Process())
    outcome = _invoke("logs", "--json", CONTAINER)
    assert outcome.exit_code == 0, outcome.output
    document = json.loads(outcome.stdout)
    assert document["kind"] == "container_logs" and document["text"] == "line one\nline two\n"
    assert _invoke("logs", "--json", "-f", CONTAINER).exit_code == 2


def test_logs_without_a_log_is_not_found(world, monkeypatch):
    monkeypatch.setattr(vms_tunnel, "popen", lambda argv, **kwargs: FakeProcess(b"", code=3))
    outcome = _invoke("logs", "--json", CONTAINER)
    assert outcome.exit_code == cli_contract.EXIT_NOT_FOUND
    assert _error(outcome)["code"] == "log_unavailable"


# --- Easy connect -----------------------------------------------------------------------------------


def _easy(world, monkeypatch, block):
    monkeypatch.setattr(vms_api, "request", lambda profile, method, path, **kwargs: {"id": JOB, "easy_connect": block})


def test_exec_via_gateway(world, monkeypatch):
    host = f"{JOB}.ssh.chutes.ai"
    _easy(world, monkeypatch, {"state": "verified", "host": host, "ssh_user": "root",
                               "known_hosts": [f"{host} {HOST_KEY}"]})
    seen = {}

    def popen(argv, **kwargs):
        proxy = next(value for value in argv if value.startswith("ProxyCommand="))
        known = argv[argv.index("-o", argv.index("/dev/null")) + 1].removeprefix("UserKnownHostsFile=")
        seen.update(argv=argv, proxy=proxy, known=open(known).read())
        process = FakeProcess()
        process.stdout, process.stderr = _ended(b"uid=0(root)\n"), _ended(b"")
        return process

    monkeypatch.setattr(vms_tunnel, "popen", popen)
    outcome = _invoke("exec", "--json", "--via", "gateway", "--identity", "/keys/chosen", CONTAINER, "--", "id")
    assert outcome.exit_code == 0, outcome.output
    assert world.established == []
    argv = seen["argv"]
    assert argv[-3:] == ["--", f"root@{host}", "id"]
    assert f"-T -- gw@ssh.chutes.ai {host}" in seen["proxy"] and "StrictHostKeyChecking=yes" in seen["proxy"]
    assert not seen["proxy"].startswith("ProxyCommand=exec")
    assert seen["known"].splitlines() == [vms_access.GATEWAY_KNOWN_HOSTS, f"{host} {HOST_KEY}"]
    document = json.loads(outcome.stdout)
    assert document["verified_by"] == "chutes" and document["via"] == "gateway"


@pytest.fixture
def clock(monkeypatch):
    """The gateway wait's clock: each sleep moves it on, at once."""
    now, sleeps = {"t": 1000.0}, []
    monkeypatch.setattr(vms_access.time, "monotonic", lambda: now["t"])

    def sleep(seconds):
        sleeps.append(seconds)
        now["t"] += seconds

    monkeypatch.setattr(vms_access.time, "sleep", sleep)
    return sleeps


@pytest.mark.parametrize(
    "block, code, waited",
    [(None, "easy_connect_off", 0), ({"state": "failed", "host": "x", "known_hosts": []}, "easy_connect_not_ready", 0),
     ({"state": "waiting", "host": "x", "known_hosts": []}, "easy_connect_not_ready", 300)],
)
def test_gateway_needs_a_verified_easy_connect(world, monkeypatch, clock, block, code, waited):
    """A state that does not come up by itself is refused at once; one still coming up is asked
    again for up to GATEWAY_WAIT_SECONDS without --timeout."""
    _easy(world, monkeypatch, block)
    outcome = _invoke("exec", "--json", "--via", "gateway", CONTAINER, "--", "id")
    assert outcome.exit_code == 125 and _error(outcome)["code"] == code
    assert world.ran == [] and sum(clock) == waited


def test_exec_via_gateway_waits_while_the_route_comes_up(world, monkeypatch, clock):
    host = f"{JOB}.ssh.chutes.ai"
    blocks = [{"state": "saving_trust", "host": host, "known_hosts": []},
              {"state": "waiting", "host": host, "known_hosts": []},
              {"state": "verified", "host": host, "ssh_user": "root", "known_hosts": [f"{host} {HOST_KEY}"]}]
    monkeypatch.setattr(vms_api, "request", lambda profile, method, path, **kwargs: {"id": JOB, "easy_connect": blocks.pop(0)})
    outcome = _invoke("exec", "--json", "--via", "gateway", CONTAINER, "--", "id")
    assert outcome.exit_code == 0, outcome.output
    assert clock == [vms_access.GATEWAY_POLL_SECONDS] * 2 and len(world.ran) == 1
    assert "is saving_trust: asking again" in outcome.stderr
    assert json.loads(outcome.stdout)["via"] == "gateway"


def test_exec_via_gateway_waits_no_longer_than_its_timeout(world, monkeypatch, clock):
    _easy(world, monkeypatch, {"state": "saving_trust", "host": "x", "known_hosts": []})
    outcome = _invoke("exec", "--json", "--via", "gateway", "--timeout", "35", CONTAINER, "--", "id")
    assert outcome.exit_code == 125 and _error(outcome)["code"] == "easy_connect_not_ready"
    assert sum(clock) == 30 and world.ran == []


def test_gateway_refuses_another_host(world, monkeypatch):
    _easy(world, monkeypatch, {"state": "verified", "host": "other.ssh.chutes.ai", "ssh_user": "root",
                               "known_hosts": [f"other.ssh.chutes.ai {HOST_KEY}"]})
    outcome = _invoke("exec", "--json", "--via", "gateway", CONTAINER, "--", "id")
    assert outcome.exit_code == 125 and _error(outcome)["code"] == "easy_connect_invalid"


def test_gateway_refuses_a_job_id_that_is_not_a_uuid(world, monkeypatch):
    hostile = "-oProxyCommand=touch${IFS}/tmp/pwned;:"
    real_read = vms_containers.read
    monkeypatch.setattr(
        vms_containers, "read",
        lambda profile, identifier, runtime=None: {**real_read(profile, identifier), "job_id": hostile},
    )
    _easy(world, monkeypatch, {"state": "verified", "host": f"{hostile}.ssh.chutes.ai", "ssh_user": "root",
                               "known_hosts": [f"{hostile}.ssh.chutes.ai {HOST_KEY}"]})
    outcome = _invoke("exec", "--json", "--via", "gateway", CONTAINER, "--", "id")
    assert outcome.exit_code == 125 and world.ran == []


@pytest.mark.parametrize("user", ["-F", "ro ot", "", "x" * 40])
def test_gateway_refuses_a_user_name_of_another_shape(world, monkeypatch, user):
    host = f"{JOB}.ssh.chutes.ai"
    _easy(world, monkeypatch, {"state": "verified", "host": host, "ssh_user": user,
                               "known_hosts": [f"{host} {HOST_KEY}"]})
    outcome = _invoke("exec", "--json", "--via", "gateway", CONTAINER, "--", "id")
    assert outcome.exit_code == 125 and _error(outcome)["code"] == "easy_connect_invalid"


@pytest.mark.parametrize(
    "change",
    [{"id": "11111111-2222-4333-8444-555555555555"}, {"job_id": "11111111-2222-4333-8444-555555555555"},
     {"job_id": "not-a-uuid"}],
    ids=["another container", "another job", "a job id that is not a uuid"],
)
def test_the_website_must_name_the_container_asked_for(world, monkeypatch, change):
    real_read = vms_containers.read
    monkeypatch.setattr(
        vms_containers, "read",
        lambda profile, identifier, runtime=None: {**real_read(profile, identifier), **change},
    )
    outcome = _invoke("exec", "--json", CONTAINER, "--", "true")
    assert outcome.exit_code == 125
    error = _error(outcome)
    assert error["code"] == "verification_failed" and error["details"]["exit_code"] == 10
    assert world.established == []


def _trust(monkeypatch, *, job=JOB, owner=OWNER, review="6dc46564-9729-40d2-ab7a-7f62b7886ec2", owner_vm=False):
    from chutes.entrypoint import owner_trust

    trust = SimpleNamespace(job_id=job, owner=owner, review_id=review, owner_vm=owner_vm)
    monkeypatch.setattr(owner_trust, "load", lambda path: trust)
    return trust


def test_the_trust_file_must_name_the_job_and_the_account(monkeypatch):
    resource = {"id": JOB, "job_id": JOB, "runtime": "job"}
    _trust(monkeypatch)
    vms_access._bound_to_trust_file(resource, "/t.json", OWNER)
    for changes in ({"job": "11111111-2222-4333-8444-555555555555"}, {"owner": "someone-else"}, {"owner_vm": True}):
        _trust(monkeypatch, **changes)
        with pytest.raises(cli_contract.CliError) as raised:
            vms_access._bound_to_trust_file(resource, "/t.json", OWNER)
        assert raised.value.exit_code == cli_contract.EXIT_VERIFICATION


def test_a_cloud_container_must_be_the_trust_file_review_s(monkeypatch):
    review = "6dc46564-9729-40d2-ab7a-7f62b7886ec2"
    deployment, job = vms_containers.deployment_ids(OWNER, review, "cloud")
    _trust(monkeypatch, job=job, review=review)
    vms_access._bound_to_trust_file({"id": deployment, "job_id": job, "runtime": "gcp"}, "/t.json", OWNER)
    with pytest.raises(cli_contract.CliError):
        vms_access._bound_to_trust_file({"id": CONTAINER, "job_id": job, "runtime": "gcp"}, "/t.json", OWNER)


def test_the_download_script_follows_a_named_link_to_a_file_only(tmp_path):
    import subprocess

    (tmp_path / "dir" / "real").mkdir(parents=True)
    (tmp_path / "dir" / "file.txt").write_text("content")
    (tmp_path / "dir" / "link").symlink_to("file.txt")
    (tmp_path / "dir" / "dirlink").symlink_to("real")

    def run(source):
        return subprocess.run(["sh", "-c", vms_access.DOWNLOAD_SCRIPT, "vms", source], cwd=tmp_path,
                              capture_output=True, check=False)

    followed = run("dir/link")
    assert followed.returncode == 0, followed.stderr
    with tarfile.open(fileobj=io.BytesIO(followed.stdout)) as archive:
        (member,) = archive.getmembers()
    assert member.name == "./link" and member.isfile()
    refused = run("dir/dirlink")
    assert refused.returncode == vms_access.REMOTE_MISSING and b"link to a directory" in refused.stderr
    assert run("dir/missing").returncode == vms_access.REMOTE_MISSING
