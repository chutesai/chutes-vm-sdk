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


def test_ssh_through_the_user_space_tunnel_runs_vms_tunnel_as_its_proxy(tmp_path):
    import os
    import shlex

    from chutes.entrypoint import vms_tunnel

    tunnel = tmp_path / "ovm-vm.tunnel.json"
    tunnel.write_text("{}")
    seen = []

    def run(argv, check, **kwargs):
        seen.append((list(argv), kwargs))
        return SimpleNamespace(returncode=0)

    code = ovm.ssh_run(_state(), "id -u", run=run, sleep=lambda s: None, answers=lambda h, p: True,
                       tunnel=tunnel)
    assert code == 0
    ((argv, kwargs),) = seen
    proxy = next(value for value in argv if value.startswith("ProxyCommand="))
    words = shlex.split(proxy.removeprefix("ProxyCommand="))
    assert words[0] == os.environ[vms_tunnel.HELPER_ENV] and words[1] == "proxy"
    assert words[words.index("--config") + 1] == str(tunnel) and words[words.index("--target") + 1] == "10.66.0.1:22"
    assert "ControlMaster=no" in argv and "ControlPath=none" in argv and "HostKeyAlgorithms=ssh-ed25519" in argv
    assert argv[-2:] == ["root@10.66.0.1", "id -u"] and kwargs["env"]["SHELL"] == "/bin/sh"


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
