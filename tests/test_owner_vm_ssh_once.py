"""``chutes vm connect <id> -- <command>`` runs the command at most once. ssh exits 255 both
when it never connected and when an established session drops, so a 255 is never retried. The
only retry is the wait for the VM's sshd: a TCP probe that must read an SSH server's
identification line at 10.66.0.1:22, which sends nothing and starts no session."""

import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from chutes.entrypoint import owner_vm as ovm

HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyForTheOwnerVmSshOnceTests0000000000"
RESCUE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRescueKeyForTheOwnerVmSshOnceTests000000000"


def _state(rescue=False):
    return {
        "boot": {"rescue": rescue, "overlay_server_ip": "10.66.0.1"},
        "ssh": {"host_key": HOST_KEY, "rescue_host_key": RESCUE_KEY if rescue else None},
    }


class Recorder:
    """The ssh client, the probe and the clock, recorded in one order."""

    def __init__(self, answers=(), codes=(0,)):
        self.events, self.argvs, self.known_hosts = [], [], []
        self._answers, self._codes = list(answers), list(codes)

    def answers(self, host, port):
        self.events.append(("probe", host, port))
        return self._answers.pop(0) if self._answers else True

    def run(self, argv, check):
        assert check is False
        self.events.append(("ssh",))
        self.argvs.append(list(argv))
        path = Path(next(a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile=")))
        self.known_hosts.append((path, path.read_text()))
        return SimpleNamespace(returncode=self._codes.pop(0))

    def sleep(self, seconds):
        self.events.append(("sleep", seconds))

    def notice(self, text):
        self.events.append(("notice", text))

    def ssh_run(self, state=None, command="docker run --name web nginx", **kwargs):
        return ovm.ssh_run(
            state or _state(), command, run=self.run, sleep=self.sleep, answers=self.answers,
            notice=self.notice, **kwargs,
        )


# --- ssh_run -------------------------------------------------------------------------------------


def test_a_dropped_session_s_255_is_returned_and_never_reruns_the_command():
    """The session ran (sshd answered), then dropped; ssh's 255 is the command's end."""
    recorder = Recorder(codes=[255])
    assert recorder.ssh_run() == 255
    assert recorder.events == [("probe", "10.66.0.1", 22), ("ssh",)]
    (argv,) = recorder.argvs
    assert argv[-2:] == ["root@10.66.0.1", "docker run --name web nginx"]


@pytest.mark.parametrize("code", [0, 1, 125, 255])
def test_ssh_runs_exactly_once_whatever_it_returns(code):
    recorder = Recorder(codes=[code])
    assert recorder.ssh_run() == code
    assert [event for event in recorder.events if event[0] == "ssh"] == [("ssh",)]


def test_only_the_wait_for_the_vm_s_sshd_is_retried():
    recorder = Recorder(answers=[False, False, True], codes=[0])
    assert recorder.ssh_run() == 0
    assert recorder.events == [
        ("probe", "10.66.0.1", 22),
        ("notice", "Waiting for the VM's SSH server at 10.66.0.1:22…"),
        ("sleep", ovm.SSH_RETRY_SECONDS),
        ("probe", "10.66.0.1", 22),
        ("sleep", ovm.SSH_RETRY_SECONDS),
        ("probe", "10.66.0.1", 22),
        ("ssh",),
    ]


def test_after_each_try_without_an_answer_the_client_looks_again():
    looks = []
    recorder = Recorder(answers=[False, False, True], codes=[0])
    assert recorder.ssh_run(look_again=lambda: looks.append(len(recorder.events))) == 0
    assert looks == [2, 4]  # after the notice and after the second try, before each wait
    recorder = Recorder(answers=[True], codes=[0])
    assert recorder.ssh_run(look_again=lambda: looks.append("never")) == 0 and "never" not in looks


def test_a_vm_unlocked_again_ends_the_wait_with_nothing_run():
    recorder = Recorder(answers=[False, False])
    answers = iter([None, ovm.UnlockedAgain("the new boot")])

    def look_again():
        answer = next(answers)
        if answer is not None:
            raise answer

    with pytest.raises(ovm.UnlockedAgain) as again:
        recorder.ssh_run(look_again=look_again)
    assert again.value.outcome == "the new boot" and recorder.argvs == []


def test_no_ssh_server_after_every_try_runs_nothing(monkeypatch):
    made = []
    real_mkstemp = ovm.tempfile.mkstemp
    monkeypatch.setattr(
        ovm.tempfile, "mkstemp", lambda *a, **kw: made.append(1) or real_mkstemp(*a, **kw)
    )
    recorder = Recorder(answers=[False] * ovm.SSH_ATTEMPTS)
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        recorder.ssh_run()
    assert refused.value.code == "ssh_unreachable"
    assert str(refused.value) == (
        "Owner VM refused (ssh_unreachable): no SSH server answered at 10.66.0.1:22 after 12 "
        "tries; nothing was run on the VM"
    )
    assert recorder.argvs == [] and made == []
    probes = [event for event in recorder.events if event[0] == "probe"]
    sleeps = [event for event in recorder.events if event[0] == "sleep"]
    assert len(probes) == ovm.SSH_ATTEMPTS and len(sleeps) == ovm.SSH_ATTEMPTS - 1


@pytest.mark.parametrize("rescue", [False, True])
def test_ssh_pins_the_boot_s_host_key_on_the_probed_port_and_removes_the_file(rescue):
    recorder = Recorder()
    assert recorder.ssh_run(_state(rescue)) == 0
    ((path, content),) = recorder.known_hosts
    assert content == f"10.66.0.1 {RESCUE_KEY if rescue else HOST_KEY}\n"
    assert not path.exists()
    (argv,) = recorder.argvs
    assert argv[argv.index("-p") + 1] == str(ovm.SSH_PORT) == "22"
    assert "StrictHostKeyChecking=yes" in argv and "GlobalKnownHostsFile=/dev/null" in argv


def test_a_boot_without_a_pinned_host_key_probes_nothing():
    state = _state()
    state["ssh"]["host_key"] = None
    recorder = Recorder()
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        recorder.ssh_run(state)
    assert refused.value.code == "host_key_missing" and recorder.events == []


# --- the probe -----------------------------------------------------------------------------------


@pytest.fixture
def server():
    """A local TCP server: each connection gets ``reply`` and is then held until the client
    closes; ``received`` collects what each client sent."""
    listener = socket.create_server(("127.0.0.1", 0))
    state = SimpleNamespace(port=listener.getsockname()[1], reply=b"", close=False, received=[])
    stop = threading.Event()

    def serve():
        listener.settimeout(0.1)
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except (socket.timeout, OSError):
                continue
            with connection:
                if state.reply:
                    connection.sendall(state.reply)
                if state.close:
                    continue
                connection.settimeout(2)
                data = b""
                try:
                    while chunk := connection.recv(512):
                        data += chunk
                except OSError:
                    pass
                state.received.append(data)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield state
    stop.set()
    thread.join(timeout=2)
    listener.close()


def _wait_received(server, count=1):
    for _ in range(100):
        if len(server.received) >= count:
            return
        threading.Event().wait(0.02)
    raise AssertionError("the server saw no closed connection")


@pytest.mark.parametrize(
    "reply",
    [
        b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
        b"SSH-2.0-dropbear_2022.83\r\n",
        b"a banner line before the version\r\nSSH-2.0-OpenSSH_10.0p2 Debian-7\r\n",
    ],
    ids=["openssh", "dropbear", "lines-before-the-version"],
)
def test_the_probe_reads_an_ssh_identification_and_sends_nothing(server, reply):
    server.reply = reply
    assert ovm.ssh_server_answers("127.0.0.1", server.port, timeout=2) is True
    _wait_received(server)
    assert server.received == [b""]  # no identification, no key exchange: no session


def test_a_version_line_split_across_reads_still_answers(server):
    pieces = iter([b"SSH-2.0-Open", b"SSH_9.6\r\n"])

    class Split:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            pass

        def recv(self, size):
            return next(pieces, b"")

    assert ovm.ssh_server_answers("h", 22, connect=lambda *a, **kw: Split()) is True


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"SSH-2.0-incomplete",
        b"x" * (ovm.SSH_PROBE_MAX_BYTES + 512),
    ],
    ids=["not-ssh", "no-line-end", "no-version-within-the-bound"],
)
def test_a_listener_that_is_not_an_ssh_server_does_not_answer(server, reply):
    server.reply, server.close = reply, True
    assert ovm.ssh_server_answers("127.0.0.1", server.port, timeout=2) is False


def test_a_silent_listener_does_not_answer_within_the_timeout(server):
    assert ovm.ssh_server_answers("127.0.0.1", server.port, timeout=0.2) is False


def test_nothing_listening_does_not_answer():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    assert ovm.ssh_server_answers("127.0.0.1", port, timeout=1) is False


# --- through the tunnel in user space -------------------------------------------------------------


@pytest.fixture
def shared(tmp_path, monkeypatch):
    """``ssh_run`` through the tunnel in user space, with the ssh client faked."""
    from owner_vm_support import FakeSsh

    tunnel = tmp_path / "ovm-vm.tunnel.json"
    tunnel.write_text("{}")
    state = {**_state(), "vm_id": "vm"}
    state["ssh"]["authorized_keys"] = {"root": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey me@laptop"]}
    monkeypatch.setattr(ovm, "_can_ask", lambda: False)
    monkeypatch.setattr(ovm.subprocess, "run", FakeSsh().run)

    def start(*logins, codes=(), alive=True):
        ovm.end_shared("vm", tmp_path)
        ssh = FakeSsh(logins, codes, alive)
        monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
        said = []

        def run(command="id -u", **more):
            return ovm.ssh_run(state, command, "/home/me/.ssh/key", tunnel=tunnel, notice=said.append,
                               **{"sleep": lambda seconds: ssh.events.append(("sleep", seconds)), **more})

        return ssh, run, said

    return start


def test_every_command_goes_through_one_connection(shared):
    """The VM answers the tunnel used last: a second one would silence the first. So there is only one."""
    import os
    import shlex

    from chutes.entrypoint import vms_tunnel

    ssh, run, said = shared(codes=[0, 7, 0])
    assert [run("id -u"), run("exit 7"), run(None)] == [0, 7, 0]
    assert ssh.events == [("master", "quiet"), ("ssh", "id -u"), ("ssh", "exit 7"), ("ssh", None)] and said == []
    master, *sessions = ssh.argvs
    proxy = shlex.split(ssh.option(master, "ProxyCommand"))
    assert proxy[0] == os.environ[vms_tunnel.HELPER_ENV] and proxy[1] == "proxy"
    assert proxy[proxy.index("--target") + 1] == "10.66.0.1:22"
    assert {"-N", "-f", "ControlMaster=yes", "HostKeyAlgorithms=ssh-ed25519", "StrictHostKeyChecking=yes"} <= set(master)
    assert master[-1] == "root@10.66.0.1" and "/home/me/.ssh/key" in master
    assert "ServerAliveInterval=15" in master and "ServerAliveCountMax=4" in master  # a dead one ends after a minute
    sockets = {ssh.option(argv, "ControlPath") for argv in ssh.argvs}
    assert len(sockets) == 1 and all("ControlMaster=no" in argv for argv in sessions)
    assert all(environment["SHELL"] == "/bin/sh" for environment in ssh.environments)


def test_a_new_boot_has_a_connection_of_its_own(tmp_path):
    state = {**_state(), "vm_id": "vm"}
    first = ovm.shared_paths(state, tmp_path / "t.json").socket
    state["boot"]["server_public_key"] = "another"
    assert ovm.shared_paths(state, tmp_path / "t.json").socket != first


def test_a_connection_that_no_longer_answers_is_replaced_and_not_cut(shared):
    ssh, run, _ = shared()
    assert run() == 0
    ssh.alive = False
    assert run() == 0
    # "stop" takes nothing new; what still runs over it goes on to its own end.
    assert ssh.events == [("master", "quiet"), ("ssh", "id -u"), "stop", ("master", "quiet"), ("ssh", "id -u")]


def test_the_wait_for_sshd_opens_no_second_tunnel(shared):
    ssh, run, said = shared("silent", "silent", "ok")
    looks = []
    assert run(look_again=lambda: looks.append(1)) == 0
    wait = ("sleep", ovm.SSH_RETRY_SECONDS)
    assert ssh.events == [("master", "quiet"), wait, ("master", "quiet"), wait, ("master", "quiet"), ("ssh", "id -u")]
    assert said == ["Waiting for the VM's SSH server at 10.66.0.1:22…"] and looks == [1, 1]
    ssh, run, _ = shared(*["silent"] * 3)
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        run(attempts=3)
    assert refused.value.code == "ssh_unreachable" and "after 3 tries; nothing was run" in str(refused.value)


def test_a_refused_key_ends_it_at_once_and_says_what_to_do(shared):
    ssh, run, _ = shared("refused")
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        run()
    text = str(refused.value)
    expected = ovm.fingerprint("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey")
    assert refused.value.code == "ssh_key_refused" and ssh.events == [("master", "quiet")]
    assert f"It takes the key {expected} (me@laptop)" in text and "/home/me/.ssh/key (SHA256:offered)" in text
    assert "vms vm connect vm --identity KEY_FILE" in text


def test_without_a_key_here_the_vm_is_offered_its_own_only(shared, monkeypatch, tmp_path):
    """No sweep through ~/.ssh or the agent: ssh may use the agent's key for the VM's public key, and nothing else;
    and it never asks for the passphrase of a key that the VM doesn't take."""
    ssh, run, _ = shared("refused", "ok")
    monkeypatch.setattr(ovm, "_can_ask", lambda: True)
    with pytest.raises(ovm.OwnerVmRefusal):
        ovm.ssh_run({**_state(), "vm_id": "vm", "ssh": {**_state()["ssh"], "authorized_keys": {"root": ["ssh-ed25519 AAAAmine me", "ssh-rsa AAAAtwo"]}}},
                    "id", tunnel=tmp_path / "ovm-vm.tunnel.json", sleep=lambda seconds: None)
    assert ssh.events == [("master", "quiet")]
    (argv,) = ssh.argvs
    files = [argv[index + 1] for index, value in enumerate(argv) if value == "-i"]
    assert "IdentitiesOnly=yes" in argv and [ovm.Path(path).read_text() for path in files] == ["ssh-ed25519 AAAAmine\n", "ssh-rsa AAAAtwo\n"]


def test_another_user_of_this_computer_cannot_reach_the_connection(shared, tmp_path):
    ssh, run, _ = shared()
    assert run() == 0
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError):
        run()
    assert ssh.events == [("master", "quiet"), ("ssh", "id -u")]
    tmp_path.chmod(0o700)


@pytest.mark.parametrize("terminal", [True, False])
def test_a_key_with_a_passphrase_is_asked_for_on_a_terminal_only(shared, monkeypatch, terminal):
    ssh, run, _ = shared("passphrase", "ok")
    monkeypatch.setattr(ovm, "_can_ask", lambda: terminal)
    if terminal:
        assert run() == 0
        assert ssh.events == [("master", "quiet"), ("master", "asks"), ("ssh", "id -u")]
        # Only its tunnel is out of the terminal's reach: Ctrl+C in one command must not end the others.
        assert "os.setsid()" in ssh.option(ssh.argvs[1], "ProxyCommand")
    else:
        with pytest.raises(ovm.OwnerVmRefusal) as refused:
            run()
        assert "needs its passphrase" in str(refused.value) and "ssh-add" in str(refused.value)


def test_another_host_key_ends_it(shared):
    ssh, run, _ = shared("other host")
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        run()
    assert refused.value.code == "host_key_mismatch" and ssh.events == [("master", "quiet")]


def test_a_session_that_breaks_says_how_to_go_on(shared):
    closed = "Shared connection to 10.66.0.1 closed."
    _, run, said = shared(codes=[(255, "Timeout, server 10.66.0.1 not responding."), (255, closed, "gone"), (255, "debug1: Exit status 255"), (0, closed)])
    for text in ("Timeout, server 10.66.0.1 not responding.", closed):
        said.clear()
        assert run() == 255 and said == [text, ovm.BROKEN.format(vm_id="vm")]
    said.clear()
    assert run("exit 255") == 255 and said == []  # the command's own
    assert run() == 0 and said == ["Shared connection to 10.66.0.1 closed."]


def test_more_sessions_than_the_vm_takes(shared):
    _, run, _ = shared(codes=[(255, "mux_client_request_session: session request failed: Session open refused by peer")])
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        run()
    assert refused.value.code == "ssh_sessions_full" and "nothing was run" in str(refused.value)


def test_root_s_key_is_found_by_the_vm_s_public_key(tmp_path, monkeypatch):
    """Its name doesn't matter: the one named at the order, else the one in ~/.ssh whose public key the VM has."""
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "state"))
    state = {"vm_id": "vm", "ssh": {"authorized_keys": {"root": ["ssh-ed25519 AAAAmine me@laptop"]}}}
    keys = tmp_path / ".ssh"
    assert ovm.find_identity(state) is None
    keys.mkdir()
    (keys / "id_ed25519.pub").write_text("ssh-ed25519 AAAAother x\n")
    (keys / "id_ed25519").write_text("private")
    (keys / "work-laptop-2026.pub").write_text("ssh-ed25519 AAAAmine another comment\n")
    assert ovm.find_identity(state) is None  # the private key isn't here
    (keys / "work-laptop-2026").write_text("private")
    assert ovm.find_identity(state) == keys / "work-laptop-2026"
    note = ovm.identity_note("vm")
    note.parent.mkdir()
    note.write_text(f"{tmp_path / 'elsewhere'}\n")
    assert ovm.find_identity(state) == keys / "work-laptop-2026"  # it is gone from there
    (tmp_path / "elsewhere").write_text("private")
    assert ovm.find_identity(state) == tmp_path / "elsewhere"


@pytest.mark.parametrize("passphrase", ["", "secret"])
def test_a_usual_key_without_its_public_half_beside_it_is_found(tmp_path, monkeypatch, passphrase):
    import shutil
    import subprocess

    if shutil.which("ssh-keygen") is None:
        pytest.fail("ssh-keygen is needed")
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "state"))
    (tmp_path / ".ssh").mkdir()
    key = tmp_path / ".ssh" / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-f", str(key)], check=True)
    public = key.with_suffix(".pub")
    state = {"vm_id": "vm", "ssh": {"authorized_keys": {"root": [public.read_text()]}}}
    public.unlink()
    assert ovm.find_identity(state) == key
    key.write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
    assert ovm.find_identity(state) is None


def test_the_fingerprint_is_the_one_that_ssh_prints():
    line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl github"
    assert ovm.fingerprint(line) == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"


def _helper(tmp_path, script):
    path = tmp_path / "vms-tunnel"
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    return str(path)


def test_the_probe_through_the_tunnel_reads_the_servers_identification(tmp_path):
    record = tmp_path / "argv"
    helper = _helper(tmp_path, f'echo "$@" > {record}\nprintf "SSH-2.0-OpenSSH_9.9\\r\\n"\nexec sleep 30\n')
    assert ovm.tunnel_ssh_answers(helper, tmp_path / "t.json", "10.66.0.1", 22, timeout=5) is True
    assert record.read_text().split() == [
        "proxy", "--config", str(tmp_path / "t.json"), "--target", "10.66.0.1:22", "--timeout", "5",
    ]


@pytest.mark.parametrize("script", ["exit 1\n", 'printf "HTTP/1.1 400\\r\\n"\nexit 0\n', "exec sleep 30\n"],
                         ids=["fails", "not-ssh", "silent"])
def test_the_probe_through_the_tunnel_is_false_without_an_ssh_server(tmp_path, script):
    helper = _helper(tmp_path, script)
    assert ovm.tunnel_ssh_answers(helper, tmp_path / "t.json", "10.66.0.1", 22, timeout=1) is False


def test_the_tunnel_network_holds_both_addresses():
    assert ovm._tunnel_network("10.66.0.2", "10.66.0.1") == "10.66.0.0/30"
    assert ovm._tunnel_network("10.66.0.9", "10.66.0.1") == "10.66.0.0/28"
    assert ovm._tunnel_network("10.66.0.1", "10.66.0.1") == "10.66.0.1/32"
