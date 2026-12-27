"""One ssh connection to an own VM for every command of this computer: a second tunnel would end what runs in the first."""

import contextlib
import fcntl
import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_shared as shared
from owner_vm_support import FakeMaster

MINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey me@laptop"
KEY = "/keys/mine"
WAIT = ("sleep", ovm.SSH_RETRY_SECONDS)


@pytest.fixture
def vm(tmp_path, monkeypatch):
    """An unlocked VM's state, with a socket folder of its own for the test."""
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: tmp_path))
    place = Path(f"/tmp/vms-test-{uuid.uuid4().hex[:8]}")
    monkeypatch.setattr(shared, "folder", lambda: shared.vms_tunnel.private_directory(place))
    monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0.6)
    monkeypatch.setattr(shared, "can_ask", lambda: False)
    vm_id = str(uuid.uuid4())
    known_hosts = ovm.userspace_tunnel_paths(vm_id)[1]
    known_hosts.parent.mkdir(parents=True)
    known_hosts.write_text("10.66.0.1 ssh-ed25519 AAAAhost\n")
    yield {
        "vm_id": vm_id,
        "boot": {"rescue": False, "overlay_server_ip": "10.66.0.1", "server_public_key": "peer", "result_sha256": "a" * 64},
        "ssh": {"host_key": "ssh-ed25519 AAAAhost", "rescue_host_key": None, "authorized_keys": {"root": [MINE]}},
    }
    for path in place.glob("*"):
        path.unlink()
    if place.exists():
        place.rmdir()


@pytest.fixture
def ssh(monkeypatch):
    def install(*starts, **more):
        client = FakeMaster(*starts, **more)
        monkeypatch.setattr(shared.subprocess, "run", client.run)
        return client

    return install


def connect(vm, client, identity=KEY, **more):
    said = []
    at = shared.start(vm, "/t/ovm.tunnel.json", identity, status=said.append, sleep=lambda seconds: client.events.append(("sleep", seconds)), **more)
    return at, said


def refused(call):
    with pytest.raises(ovm.OwnerVmRefusal) as error:
        call()
    return error.value


def test_every_shell_and_command_goes_through_one_connection(vm, ssh):
    client = ssh(sessions=[0, 7, 0])
    at, said = connect(vm, client)
    assert [shared.session(vm, at, command) for command in ("id -u", "exit 7", None)] == [0, 7, 0]
    assert connect(vm, client)[0] == at  # it is there already
    assert client.events == [("master", "quiet"), ("session", "id -u"), ("session", "exit 7"), ("session", None)] and said == []
    (master,), sessions = client.masters, client.argvs[1:]
    assert {"-N", "-f", "BatchMode=yes", "HostKeyAlgorithms=ssh-ed25519", "StrictHostKeyChecking=yes", "ServerAliveInterval=15", "ServerAliveCountMax=4"} <= set(master)
    assert "tunnel_keeper.py --lock" in client.option(master, "ProxyCommand") and f"{vm['vm_id']}.tunnel.lock" in client.option(master, "ProxyCommand")
    assert {client.option(argv, "ControlPath") for argv in (master, *sessions)} == {str(at.socket)}
    assert all("ControlMaster=no" in argv for argv in sessions)


def test_the_socket_s_path_is_short_for_everybody(vm):
    """ssh makes it as PATH, a dot and 16 letters first, and macOS takes 104 bytes: 86 for PATH. No home is part of it."""
    at = shared.files({**vm, "vm_id": "x" * 200})
    longest = f"/tmp/vms-{2**32 - 1}/{at.socket.name}"
    assert len(longest) <= 86 and str(Path.home()) not in str(at.socket)


def test_a_new_boot_and_another_vm_have_connections_of_their_own(vm):
    first = shared.files(vm).socket
    assert shared.files({**vm, "vm_id": str(uuid.uuid4())}).socket != first
    assert shared.files({**vm, "boot": {**vm["boot"], "server_public_key": "another"}}).socket != first


def test_only_this_user_can_reach_it(vm, ssh, monkeypatch):
    client = ssh()
    at, _ = connect(vm, client)
    assert at.socket.parent.stat().st_mode & 0o777 == 0o700 and at.log.stat().st_mode & 0o777 == 0o600
    at.socket.parent.chmod(0o755)
    assert shared.possible() is False
    with pytest.raises(ValueError):
        shared.running(vm)
    at.socket.parent.chmod(0o700)
    assert shared.running(vm) == at


def test_a_busy_vm_keeps_its_connection(vm, ssh):
    """While its ssh runs, nothing takes its place, however slow the VM is."""
    client = ssh()
    connect(vm, client)
    client.vm = "busy"
    error = refused(lambda: connect(vm, client))
    assert error.code == "vm_connection_busy" and f"vms vm connect {vm['vm_id']} --take-over" in str(error)
    assert client.events == [("master", "quiet")]
    assert shared.ANSWER_SECONDS > 15 * 5  # longer than ssh itself waits for the VM
    said = shared.cli_contract.classify(error)
    assert (said.exit_code, said.retryable, said.hint) == (8, True, None)


def test_a_master_that_does_not_even_say_so_is_there(vm, ssh, monkeypatch):
    client = ssh()
    at, _ = connect(vm, client)
    monkeypatch.setattr(shared, "_control", lambda *args: (_ for _ in ()).throw(subprocess.TimeoutExpired("ssh", 15)))
    assert shared.runs(vm, at) is True


@pytest.mark.parametrize("how", ["gone", "crashed"])
def test_a_connection_that_has_ended_is_made_again(vm, ssh, how):
    """Its ssh gave up on a VM that didn't answer for a minute, or a crash left only a file behind."""
    client = ssh()
    at, _ = connect(vm, client)
    if how == "gone":
        client.vm = "gone"
    else:
        at.socket.unlink()
        at.socket.touch()
    assert connect(vm, client)[0] == at and client.events == [("master", "quiet")] * 2


def test_only_ssh_s_own_exit_means_that_nothing_answered(vm, ssh):
    client = ssh(vm="forced")
    connect(vm, client)
    assert shared.running(vm) is not None and connect(vm, client) and client.events == [("master", "quiet")]


def test_the_wait_for_sshd_makes_no_second_tunnel(vm, ssh):
    looks = []
    client = ssh("silent", "silent", "ok")
    _, said = connect(vm, client, look_again=lambda: looks.append(1))
    assert client.events == [("master", "quiet"), WAIT, ("master", "quiet"), WAIT, ("master", "quiet")] and looks == [1, 1]
    assert said == ["Waiting for the VM's SSH server at 10.66.0.1:22…"]
    shared.files(vm).socket.unlink()
    error = refused(lambda: connect(vm, ssh(*["silent"] * 3), attempts=3))
    # ssh's own last words, so that a mistake outside of the VM can be found.
    assert error.code == "ssh_unreachable" and "after 3 tries (ssh: Connection to UNKNOWN port 65535 timed out); nothing was run" in str(error)


@pytest.mark.parametrize("start, code", [
    ("refused", "ssh_key_refused"), ("not here", "ssh_key_refused"), ("locked out", "ssh_locked_out"), ("other host", "host_key_mismatch"),
    ("configuration", "ssh_config_invalid"), ("no socket", "vm_connection_open"),
])
def test_what_waiting_does_not_change_ends_it_at_once(vm, ssh, start, code):
    client = ssh(start, "ok")
    error = refused(lambda: connect(vm, client, identity=None))
    assert error.code == code and client.events == [("master", "quiet")]
    if start == "not here":
        assert "Tried: none, neither ~/.ssh nor your ssh agent has it" in str(error) and "passphrase" not in str(error)
    if start == "configuration":
        assert "Bad configuration option: controlmastr" in str(error) and "Nothing was run" in str(error)
    if start == "locked out":
        said = shared.cli_contract.classify(error)
        assert (said.exit_code, said.retryable) == (11, True)


@pytest.mark.parametrize("somebody", [True, False])
def test_a_passphrase_is_asked_for_only_where_somebody_can_type_it(vm, ssh, monkeypatch, somebody):
    client = ssh("passphrase", "ok")
    monkeypatch.setattr(shared, "can_ask", lambda: somebody)
    if somebody:
        _, said = connect(vm, client)
        assert client.events == [("master", "quiet"), ("master", "asks")] and said == [f"ssh asks for the passphrase of {KEY} (for 2 minutes)."]
        assert "PreferredAuthentications=publickey" in client.masters[1]  # nor for a password that nobody has
    else:
        error = refused(lambda: connect(vm, client))
        assert "it needs its passphrase" in str(error) and f"ssh-add {KEY}" in str(error)


def test_nobody_is_asked_for_the_passphrase_of_a_key_that_is_not_here(vm, ssh, monkeypatch):
    client = ssh("not here")
    monkeypatch.setattr(shared, "can_ask", lambda: True)
    assert "passphrase" not in str(refused(lambda: connect(vm, client, identity=None))) and client.events == [("master", "quiet")]


def test_who_can_be_asked(monkeypatch):
    monkeypatch.undo()
    terminal = type("Terminal", (), {"isatty": lambda self: True})()
    monkeypatch.setattr(shared.sys, "stdin", terminal)
    monkeypatch.setattr(shared.sys, "stderr", terminal)
    assert shared.can_ask() is True
    monkeypatch.setattr(shared.cli_contract, "json_mode", lambda: True)
    assert shared.can_ask() is False


# --- sessions ------------------------------------------------------------------------------------


def test_a_session_that_breaks_says_how_to_go_on(vm, ssh):
    client, said = ssh(sessions=[(255, "client_loop: send disconnect: Broken pipe"), 255, (0, "Shared connection to 10.66.0.1 closed.")]), []
    at, _ = connect(vm, client)
    assert shared.session(vm, at, "one", notice=said.append) == 255
    assert said == ["client_loop: send disconnect: Broken pipe", ovm.BROKEN.format(vm_id=vm["vm_id"])]
    at, _ = connect(vm, client)
    said.clear()
    assert shared.session(vm, at, "exit 255", notice=said.append) == 255 and said == []  # the command's own
    assert shared.session(vm, at, None, notice=said.append) == 0 and said == ["Shared connection to 10.66.0.1 closed."]


def test_a_session_that_never_began_has_run_nothing(vm, ssh):
    """Only where ssh says so. Without a word in its log, e.g. on a full disk, the command may have run."""
    client = ssh(sessions=["lost", "no log"])
    at, _ = connect(vm, client)
    assert shared.session(vm, at, "one") is None
    at, _ = connect(vm, client)
    assert shared.session(vm, at, "one") == 255


def test_who_waits_for_a_silent_vm_is_told_so(vm, ssh, monkeypatch):
    client = ssh()
    at, _ = connect(vm, client)
    said, told = [], threading.Event()
    monkeypatch.setattr(shared, "SAY_SECONDS", 0.05)
    run = client.run

    def slow(argv, **options):
        if argv[-1] == "true":
            told.wait(5)
        return run(argv, **options)

    monkeypatch.setattr(shared.subprocess, "run", slow)
    assert shared.running(vm, lambda text: said.append(text) or told.set()) == at
    assert said == ["The VM doesn't answer yet over this computer's open connection: waiting for it, up to 80 seconds."]
    said.clear()
    monkeypatch.setattr(shared.subprocess, "run", run)
    assert shared.running(vm, said.append) == at and said == []


def test_more_sessions_than_the_vm_takes(vm, ssh):
    client = ssh(sessions=["full"])
    at, _ = connect(vm, client)
    error = refused(lambda: shared.session(vm, at, "one"))
    assert error.code == "ssh_sessions_full" and "nothing was run" in str(error)


# --- one at a time makes it ------------------------------------------------------------------------


def test_who_finds_another_command_at_it_waits_for_its_connection(vm, monkeypatch):
    made, said = iter([None, None, "the connection"]), []
    monkeypatch.setattr(shared.time, "sleep", lambda seconds: None)
    with ovm.connection_lock(vm["vm_id"], "making") as holder:
        assert holder is None
        with shared.turn(vm["vm_id"], said.append, lambda: next(made)) as found:
            assert found == "the connection"
    assert said == [f"Another command is connecting to this VM (process {os.getpid()}): waiting for it."]


def test_whose_turn_it_is_looks_once_more(vm):
    made = iter([None, "made just before"])
    with shared.turn(vm["vm_id"], None, lambda: next(made)) as found:
        assert found == "made just before"
    with shared.turn(vm["vm_id"], None, lambda: None) as found:
        assert found is None


def test_a_command_with_a_connection_of_its_own_is_not_waited_for(vm):
    with ovm.only_connection(vm["vm_id"]):
        def wait():
            with shared.turn(vm["vm_id"], None, lambda: None):
                pytest.fail("a second connection")

        error = refused(wait)
    assert error.code == "vm_connection_open" and f"(process {os.getpid()})" in str(error)


def _process(words, tmp_path):
    process = subprocess.Popen([words[0], "-c", "while :; do sleep 1; done", *words[1:]], executable="/bin/sh")
    for _ in range(100):
        if any(pid == process.pid and words[-1] in text for pid, text in ovm.commands()):
            return process
        threading.Event().wait(0.05)
    raise AssertionError("it isn't in the process list")


def test_beside_an_older_version_s_shell_nothing_is_made(vm, ssh, tmp_path):
    process = _process(["vms-tunnel", "proxy", "--config", f"/other/ovm-{vm['vm_id']}.tunnel.json"], tmp_path)
    client = ssh()
    try:
        error = refused(lambda: connect(vm, client))
        assert error.code == "vm_connection_open" and f"(process {process.pid})" in str(error) and client.events == []
        assert process.poll() is None
        threading.Thread(target=process.wait).start()
        ovm.take_over(vm)
        assert connect(vm, client)[1] == [] and process.returncode is not None
    finally:
        process.kill()
        process.wait()


def test_the_connection_of_an_earlier_boot_is_over(vm, ssh, tmp_path):
    """The VM has started anew and was unlocked: the old connection would only stand for its last minute, in the way."""
    client = ssh()
    process = _process(["ssh", "-o", "ControlMaster=yes", "-o", "ControlPath=/tmp/old.sock", "-o", f"ProxyCommand=x proxy --config /w/ovm-{vm['vm_id']}.tunnel.json"], tmp_path)
    another = _process(["ssh", "-o", "ControlMaster=yes", "-o", "ControlPath=/tmp/old.sock", "-o", "ProxyCommand=x proxy --config /w/ovm-another.tunnel.json"], tmp_path)
    try:
        connect(vm, client)
        assert process.wait(timeout=5) != 0 and another.poll() is None
    finally:
        for each in (process, another):
            each.kill()
            each.wait()


HOLD = "import fcntl, sys, time; from chutes.entrypoint import tunnel_keeper as k; f = open(sys.argv[1], 'wb'); fcntl.flock(f, fcntl.LOCK_EX); f.write(k.mark(sys.argv[2])); f.flush(); print('held', flush=True); time.sleep(60)"


@pytest.mark.parametrize("name, what", [("tunnel", "tunnel"), ("connect", "open")])
def test_whatever_holds_the_vm_is_named_and_can_be_ended(vm, ssh, name, what):
    """No tunnel is in the process list, but the lock is held: the number is read from the lock. --take-over ends that process,
    also a suspended one, by its number."""
    import signal

    lock = ovm.st.ensure_dir() / f"{vm['vm_id']}.{name}.lock"
    process = subprocess.Popen([sys.executable, "-c", HOLD, str(lock), what], stdout=subprocess.PIPE)
    client = ssh()
    try:
        assert process.stdout.readline() == b"held\n"

        def attempt():
            with shared.turn(vm["vm_id"], None, lambda: None):
                connect(vm, client)

        error = refused(attempt)
        assert error.code == "vm_connection_open" and f"(process {process.pid})" in str(error) and client.events == []
        os.kill(process.pid, signal.SIGSTOP)
        threading.Thread(target=process.wait).start()
        ovm.take_over(vm)
        attempt()
        assert client.events == [("master", "quiet")]
    finally:
        process.kill()
        process.wait()


@pytest.mark.parametrize("name", ["tunnel", "connect"])
@pytest.mark.parametrize("computer", ["", "0b1c-of-another-boot laptop of a team"])
def test_a_number_that_may_be_another_process_s_is_never_ended(vm, ssh, name, computer):
    """A home folder shared between computers carries the lock over, but the number means another process here."""
    innocent, client = subprocess.Popen(["sleep", "60"]), ssh()
    lock = ovm.st.ensure_dir() / f"{vm['vm_id']}.{name}.lock"
    try:
        with open(lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            held.write(f"{innocent.pid} {'open' if name == 'connect' else name} {computer}".strip())
            held.flush()

            def attempt():
                with shared.turn(vm["vm_id"], None, lambda: None):
                    connect(vm, client)

            error = refused(attempt)
            assert error.code == "vm_connection_open" and client.events == []
            if computer:
                assert f"(process {innocent.pid} on laptop of a team)" in str(error) and "--take-over" not in str(error)
                assert refused(lambda: ovm.take_over(vm)).code == "vm_connection_open"
            else:
                ovm.take_over(vm)
        assert innocent.poll() is None and client.events == []
    finally:
        innocent.kill()
        innocent.wait()


def test_the_number_of_a_predecessor_is_not_taken_for_the_holder_s(vm, monkeypatch):
    """Between taking the lock and writing its number, the old one stands there."""
    from chutes.entrypoint import tunnel_keeper

    reads = iter([b"111 tunnel", b"", tunnel_keeper.mark("tunnel"), tunnel_keeper.mark("tunnel")])
    monkeypatch.setattr(ovm.os, "pread", lambda *args: next(reads))
    monkeypatch.setattr(ovm.time, "sleep", lambda seconds: None)
    found = ovm._read_holder(0)
    assert (found.pid, found.what, found.computer, found.sure) == (str(os.getpid()), "tunnel", "", True)


def test_a_command_s_own_ssh_ends_with_it(vm):
    """With --wg-quick the ssh is no tunnel of its own and holds no lock: it would go on beside the new connection."""
    import signal

    code = ("import subprocess, sys\nfrom chutes.entrypoint import owner_vm\n"
            f"with owner_vm.only_connection({vm['vm_id']!r}):\n"
            "    child = subprocess.Popen(['ssh', '-c', 'while :; do sleep 1; done'], executable='/bin/sh')\n"
            "    print(child.pid, flush=True)\n    child.wait()\n    child.wait()\n")
    holder = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    child = int(holder.stdout.readline())
    try:
        os.kill(holder.pid, signal.SIGSTOP)
        threading.Thread(target=holder.wait).start()
        ovm.take_over(vm)
        for _ in range(100):
            if child not in [pid for pid, text in ovm.commands() if text]:
                break
            threading.Event().wait(0.05)
        assert child not in [pid for pid, text in ovm.commands() if text] and ovm.lock_holder(vm["vm_id"], "connect") is None
    finally:
        holder.kill()
        with contextlib.suppress(OSError):
            os.kill(child, signal.SIGKILL)


@pytest.mark.parametrize("system", ["linux", "macos", "macos after a crash"])
def test_the_interface_of_wg_quick_counts_as_a_tunnel(vm, ssh, tmp_path, monkeypatch, system):
    vm["keys"] = {"wireguard_private_key": "this VM's"}
    places = tmp_path / "net", tmp_path / "chutesovm0.name"
    places[0 if system == "linux" else 1].write_text("")
    config = tmp_path / "a home" / "chutesovm0.conf"
    config.parent.mkdir(mode=0o700)
    client = ssh()
    at, _ = connect(vm, client)
    monkeypatch.setattr(ovm, "INTERFACE_PLACES", places)
    monkeypatch.setattr(ovm, "wireguard_config_path", lambda: config)
    monkeypatch.setattr(ovm, "commands", lambda: [(7, "/opt/homebrew/bin/wireguard-go utun")] if system == "macos" else [(7, "grep wireguard-go")])
    ovm.refuse_beside_interface(vm)  # no file: not this VM's

    def key(value):
        config.unlink(missing_ok=True)
        config.touch(mode=0o600)
        config.write_text(f"[Interface]\nPrivateKey = {value}\n")

    key("another VM's")
    ovm.refuse_beside_interface(vm)
    key(vm["keys"]["wireguard_private_key"])
    if system == "macos after a crash":
        return ovm.refuse_beside_interface(vm)
    error = refused(lambda: ovm.refuse_beside_interface(vm))
    assert error.code == "vm_connection_open" and f"sudo wg-quick down '{config}'" in str(error) and "nothing was done" in str(error)
    assert "(then connect again). To connect" in str(error)
    with ovm.only_connection(vm["vm_id"]):  # a session of --wg-quick still runs over it
        error = refused(lambda: ovm.refuse_beside_interface(vm))
        assert "(then connect again with --take-over, because a session still runs over it)" in str(error)
    rule = tmp_path / "wg-quick"
    rule.write_text("")
    monkeypatch.setattr("chutes.entrypoint.confidential.WG_QUICK_RULE", rule)
    assert "sudo wg-quick down chutesovm0; sudo rm -f /etc/wireguard/chutesovm0.conf (" in str(refused(lambda: ovm.refuse_beside_interface(vm)))
    assert refused(lambda: ovm.take_over(vm)).code == "vm_connection_open"
    assert "exit" not in client.events and at.socket.exists()  # refused before anything is ended
    monkeypatch.setattr("chutes.entrypoint.confidential.wgquick_look", lambda *args: True)
    ovm.take_over(vm, interface=True)  # --wg-quick makes the interface anew
    assert client.events[-1] == "exit"


def test_an_interface_that_cannot_be_looked_for_refuses_nobody(vm, tmp_path, monkeypatch):
    closed = tmp_path / "wireguard"
    closed.mkdir()
    (closed / "chutesovm0.name").write_text("")
    closed.chmod(0)
    monkeypatch.setattr(ovm, "INTERFACE_PLACES", (tmp_path / "no such interface", closed / "chutesovm0.name"))
    try:
        ovm.refuse_beside_interface(vm)
    finally:
        closed.chmod(0o700)


def test_a_connection_whose_log_is_gone_is_left_alone(vm, ssh, tmp_path, monkeypatch):
    """/tmp was cleaned while a command runs: nothing says that its ssh has not signed in."""
    at = shared.files(vm)
    process = _process(["ssh", "-o", "ControlMaster=yes", "-o", f"ControlPath={at.socket}"], tmp_path)
    try:
        monkeypatch.setattr(ovm, "vm_tunnels", lambda vm_id: [process.pid])
        monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0)
        error = refused(lambda: connect(vm, ssh()))
        assert process.poll() is None and f"(process {process.pid})" in str(error) and "files in /tmp were removed" in str(error)
    finally:
        process.kill()
        process.wait()


@pytest.mark.parametrize("signed_in", [False, True])
def test_what_a_killed_command_left_behind(vm, ssh, tmp_path, signed_in):
    """Its ssh goes on alone: ended before a new start while it hasn't signed in; one that has is a connection."""
    at = shared.files(vm)
    process = _process(["ssh", "-o", "ControlMaster=yes", "-o", f"ControlPath={at.socket}"], tmp_path)
    at.log.write_text(FakeMaster.IN if signed_in else "debug1: Connecting\n")
    try:
        connect(vm, ssh())
        assert (process.poll() is None) is signed_in
    finally:
        process.kill()
        process.wait()


def test_a_killed_command_s_start_that_signs_in_just_then_is_used(vm, ssh, monkeypatch):
    client, found = ssh(), iter([False, True])
    monkeypatch.setattr(shared, "answers", lambda *args: next(found))
    monkeypatch.setattr(ovm, "vm_tunnels", lambda vm_id: [4711])
    monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0)
    assert connect(vm, client)[0] == shared.files(vm) and client.events == []
    found = iter([False, False])
    assert refused(lambda: connect(vm, client)).code == "vm_connection_open" and client.events == []


def test_the_end_of_it(vm, ssh):
    client = ssh()
    at, _ = connect(vm, client)
    shared.end(vm)
    assert client.events[-1] == "exit" and not at.socket.exists() and not at.log.exists()


# --- the tunnel's own lock --------------------------------------------------------------------------


def test_a_second_tunnel_does_not_start(tmp_path, monkeypatch):
    """Whatever was killed or crashed: the tunnel itself holds the lock, for as long as it lives."""
    from chutes.entrypoint import tunnel_keeper

    lock = tmp_path / "vm.tunnel.lock"
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path))
    tmp_path.chmod(0o700)
    code = f"import runpy, sys; m = runpy.run_path({tunnel_keeper.__file__!r}); m['main'].__globals__.update(LOCK_SECONDS=0.5, LINGER_SECONDS=0.3); sys.exit(m['main'](sys.argv[1:]))"

    def start(script):
        return subprocess.Popen([sys.executable, "-I", "-c", code, "--lock", str(lock), "/bin/sh", "-c", script],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    first = start("echo up; exec sleep 60")
    assert first.stdout.readline() == b"up\n"
    second = start("echo never")
    out, err = second.communicate(timeout=20)
    assert second.returncode == 75 and out == b"" and f"(process {first.pid})" in err.decode()
    found = ovm.lock_holder("vm", "tunnel")
    assert found == ovm.other_tunnel("vm", 0) == ovm.Holder(str(first.pid), "tunnel", "", True) and str(found) == f"process {first.pid}"
    first.stdin.close()
    first.wait(timeout=20)
    assert ovm.lock_holder("vm", "tunnel") is None
    third = start("echo up")
    assert third.communicate(timeout=20)[0] == b"up\n"
