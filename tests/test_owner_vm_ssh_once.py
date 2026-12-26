"""``vms vm connect <id> -- <command>`` runs the command at most once: ssh's log says whether the login happened, and only a
start without one is tried again. No connection is opened to look for the VM's SSH server: an unfinished login counts there
as a failed one. One connection of this computer to a VM at a time: a second tunnel would end what runs in the first."""

import errno
import os
import shlex
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from chutes.entrypoint import owner_vm as ovm
from owner_vm_support import FakeSsh

HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyForTheOwnerVmSshOnceTests0000000000"
RESCUE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRescueKeyForTheOwnerVmSshOnceTests000000000"
MINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey me@laptop"
KEY = "/keys/mine"


def _state(rescue=False, root=(MINE,)):
    return {
        "vm_id": "vm",
        "boot": {"rescue": rescue, "overlay_server_ip": "10.66.0.1"},
        "ssh": {"host_key": HOST_KEY, "rescue_host_key": RESCUE_KEY if rescue else None, "authorized_keys": {"root": list(root)}},
    }


def start(*starts, state=None, command="docker run --name web nginx", identity=KEY, **more):
    """One ``ssh_run`` over ``starts``: its outcome (the exit code or the refusal), the ssh client and what was said."""
    ssh, said = FakeSsh(*starts), []
    try:
        outcome = ovm.ssh_run(state or _state(), command, identity, run=ssh.run, notice=said.append,
                              sleep=lambda seconds: ssh.events.append(("sleep", seconds)), **more)
    except ovm.OwnerVmRefusal as exc:
        outcome = exc
    return outcome, ssh, said


# --- ssh_run -------------------------------------------------------------------------------------


@pytest.mark.parametrize("code", [0, 1, 125, 255])
def test_after_a_login_ssh_runs_exactly_once_whatever_it_returns(code):
    """The session ran, then perhaps dropped; ssh's 255 is the command's end too."""
    outcome, ssh, said = start((code, FakeSsh.IN))
    assert outcome == code and ssh.events == [("ssh", "docker run --name web nginx")] and said == []
    assert ssh.argvs[0][-2:] == ["root@10.66.0.1", "docker run --name web nginx"]


@pytest.mark.parametrize("said", ["", "OpenSSH_9.6p1\ndebug1: Connecting"])
def test_without_ssh_s_word_that_nothing_was_run_nothing_starts_again(said):
    """Its log couldn't be written, e.g. on a full disk: the command may have run."""
    outcome, ssh, _ = start((255, said), "ok")
    assert outcome == 255 and len(ssh.events) == 1


def test_a_mistake_in_ssh_s_configuration_is_said_at_once():
    outcome, ssh, _ = start("configuration", "ok")
    assert outcome.code == "ssh_config_invalid" and "line 3: Bad configuration option: controlmastr" in str(outcome) and len(ssh.events) == 1


def test_only_a_start_without_a_login_is_tried_again():
    wait, run = ("sleep", ovm.SSH_RETRY_SECONDS), ("ssh", "docker run --name web nginx")
    looks = []
    outcome, ssh, said = start("silent", "silent", "ok", look_again=lambda: looks.append(1))
    assert outcome == 0 and ssh.events == [run, wait, run, wait, run]
    assert said == ["Waiting for the VM's SSH server at 10.66.0.1:22…"] and looks == [1, 1]


def test_no_ssh_server_after_every_try_runs_nothing():
    outcome, ssh, _ = start(*["silent"] * ovm.SSH_ATTEMPTS)
    assert str(outcome) == (
        "Owner VM refused (ssh_unreachable): no SSH server answered at 10.66.0.1:22 after 12 "
        "tries (ssh: Connection to UNKNOWN port 65535 timed out); nothing was run on the VM"
    )
    assert [event[0] for event in ssh.events].count("sleep") == ovm.SSH_ATTEMPTS - 1


def test_a_vm_unlocked_again_ends_the_wait_with_nothing_run():
    def look_again():
        raise ovm.UnlockedAgain("the new boot")

    with pytest.raises(ovm.UnlockedAgain) as again:
        start("silent", look_again=look_again)
    assert again.value.outcome == "the new boot"


@pytest.mark.parametrize("rescue", [False, True])
def test_ssh_pins_the_boot_s_host_key_and_leaves_no_file(rescue):
    outcome, ssh, _ = start(state=_state(rescue))
    (argv,) = ssh.argvs
    assert outcome == 0 and ssh.known_hosts == f"10.66.0.1 {RESCUE_KEY if rescue else HOST_KEY}\n"
    assert argv[argv.index("-p") + 1] == str(ovm.SSH_PORT) == "22"
    assert "StrictHostKeyChecking=yes" in argv and "GlobalKnownHostsFile=/dev/null" in argv
    assert not Path(argv[argv.index("-E") + 1]).parent.exists()


def test_a_boot_without_a_pinned_host_key_starts_nothing():
    state = _state()
    state["ssh"]["host_key"] = None
    outcome, ssh, _ = start(state=state)
    assert outcome.code == "host_key_missing" and ssh.events == []
    outcome, ssh, _ = start("other host")
    assert outcome.code == "host_key_mismatch" and len(ssh.events) == 1


def test_a_lockout_is_named_and_not_tried_into():
    outcome, ssh, _ = start("locked out", "ok")
    assert outcome.code == "ssh_locked_out" and "Wait a minute" in str(outcome) and len(ssh.events) == 1


def test_a_connection_that_dies_ends_after_a_minute_and_says_how_to_go_on():
    outcome, ssh, said = start((255, FakeSsh.IN + "\nTimeout, server 10.66.0.1 not responding."))
    assert outcome == 255 and said == ["Timeout, server 10.66.0.1 not responding.", ovm.BROKEN.format(vm_id="vm")]
    assert "ServerAliveInterval=15" in ssh.argvs[0] and "ServerAliveCountMax=4" in ssh.argvs[0]
    outcome, _, said = start((0, FakeSsh.IN + "\nConnection to 10.66.0.1 closed."))
    assert outcome == 0 and said == ["Connection to 10.66.0.1 closed."]


# --- root's key ----------------------------------------------------------------------------------


def test_a_refused_key_ends_it_at_once_and_says_what_to_do():
    outcome, ssh, _ = start("refused")
    text = str(outcome)
    assert outcome.code == "ssh_key_refused" and len(ssh.events) == 1
    assert f"It takes the key {ovm.fingerprint(MINE)} (me@laptop)" in text and f"Tried: {KEY} (SHA256:offered)" in text
    assert "vms vm connect vm --identity KEY_FILE" in text


def test_without_a_key_here_the_vm_is_offered_its_own_only():
    """No sweep through ~/.ssh or the agent. The VM takes the public key that it was given itself; its private half isn't on
    this computer, and no passphrase would help."""
    outcome, ssh, _ = start("not here", identity=None, state=_state(root=(MINE, "ssh-rsa AAAAtwo")))
    text = str(outcome)
    assert "IdentitiesOnly=yes" in ssh.argvs[0]
    assert ssh.keys == [" ".join(MINE.split()[:2]) + "\n", "ssh-rsa AAAAtwo\n"]
    assert outcome.code == "ssh_key_refused" and "Tried: none, neither ~/.ssh nor your ssh agent has it" in text
    assert "passphrase" not in text and "--identity KEY_FILE" in text


def test_a_key_that_needs_its_passphrase_says_so():
    outcome, _, _ = start("passphrase")
    text = str(outcome)
    assert outcome.code == "ssh_key_refused" and f"the VM takes your SSH key {KEY}, but ssh could not use it" in text
    assert f"ssh-add {KEY}" in text


def test_a_key_of_the_agent_is_named_as_tried():
    said = f"debug1: Offering public key: me@laptop ED25519 SHA256:agents explicit agent\n{FakeSsh.DENIED}"
    outcome, _, _ = start((255, said), identity=None)
    assert "Tried: me@laptop (SHA256:agents)" in str(outcome)


def test_root_s_key_is_found_by_the_vm_s_public_key(tmp_path, monkeypatch):
    """Its name doesn't matter: the one named at the order, else the one in ~/.ssh whose public half the VM has."""
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "state"))
    state = _state(root=("ssh-ed25519 AAAAmine me@laptop",))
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
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "state"))
    (tmp_path / ".ssh").mkdir()
    key = tmp_path / ".ssh" / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-f", str(key)], check=True)
    public = key.with_suffix(".pub")
    state = _state(root=(public.read_text(),))
    public.unlink()
    assert ovm.find_identity(state) == key
    key.write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
    assert ovm.find_identity(state) is None


def test_the_fingerprint_is_the_one_that_ssh_prints():
    line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl github"
    assert ovm.fingerprint(line) == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"


# --- through the tunnel in user space -------------------------------------------------------------


def test_ssh_through_the_user_space_tunnel_runs_vms_tunnel_as_its_proxy(tmp_path, quick):
    from chutes.entrypoint import vms_tunnel

    tunnel = tmp_path / "ovm-vm.tunnel.json"
    tunnel.write_text("{}")
    outcome, ssh, _ = start(command="id -u", tunnel=tunnel)
    (argv,), (environment,) = ssh.argvs, ssh.environments
    proxy = next(value for value in argv if value.startswith("ProxyCommand="))
    _, isolated, keeper, option, lock, *words = shlex.split(proxy.removeprefix("ProxyCommand="))
    assert option == "--lock" and lock.endswith("/vm.tunnel.lock")
    assert outcome == 0 and isolated == "-I" and Path(keeper).is_file() and Path(keeper).name == "tunnel_keeper.py"
    assert words[0] == os.environ[vms_tunnel.HELPER_ENV] and words[1] == "proxy"
    assert words[words.index("--config") + 1] == str(tunnel) and words[words.index("--target") + 1] == "10.66.0.1:22"
    assert "ControlMaster=no" in argv and "ControlPath=none" in argv and "HostKeyAlgorithms=ssh-ed25519" in argv
    assert argv[-2:] == ["root@10.66.0.1", "id -u"] and environment["SHELL"] == "/bin/sh"


def test_the_tunnel_network_holds_both_addresses():
    assert ovm._tunnel_network("10.66.0.2", "10.66.0.1") == "10.66.0.0/30"
    assert ovm._tunnel_network("10.66.0.9", "10.66.0.1") == "10.66.0.0/28"
    assert ovm._tunnel_network("10.66.0.1", "10.66.0.1") == "10.66.0.1/32"


# --- one connection at a time ----------------------------------------------------------------------


def _wait_for(condition):
    for _ in range(100):
        if condition():
            return True
        threading.Event().wait(0.05)
    return False


@pytest.fixture
def tunnel(tmp_path):
    """A running ``vms-tunnel`` as the process list shows it, also one of another user or an older version."""
    started = []

    def start(vm_id):
        words = ["vms-tunnel", "-c", "while :; do sleep 1; done", "proxy", "--config", f"/other/wg/ovm-{vm_id}.tunnel.json", "--target", "10.66.0.1:22"]
        process = subprocess.Popen(words, executable="/bin/sh")
        started.append(process)
        assert _wait_for(lambda: process.pid in ovm.vm_tunnels(vm_id))
        return process

    yield start
    for process in started:
        process.kill()
        process.wait()


@pytest.fixture
def quick(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0.6)


def refused(vm_id="one"):
    with pytest.raises(ovm.OwnerVmRefusal) as error:
        with ovm.only_connection(vm_id):
            pytest.fail("a second connection")
    assert error.value.code == "vm_connection_open"
    return str(error.value)


HOLD = """
import sys, time
from chutes.entrypoint import owner_vm
with owner_vm.only_connection("one"):
    print("held", flush=True)
    time.sleep(60)
"""


@pytest.mark.parametrize("end", [signal.SIGTERM, signal.SIGKILL])
def test_the_lock_names_its_command_and_ends_with_it(quick, end):
    other = subprocess.Popen([sys.executable, "-c", HOLD], stdout=subprocess.PIPE)
    try:
        assert other.stdout.readline() == b"held\n"
        text = refused()
        assert f"(process {other.pid})" in text and "exit in its shell, or fg if it is suspended" in text and "can't be shared" in text
        assert "vms vm connect one --take-over" in text and "would end what runs in it" in text
        with ovm.only_connection("two"):  # another VM, though every VM is 10.66.0.1
            pass
    finally:
        other.send_signal(end)
        other.wait()
    with ovm.only_connection("one"):
        pass


def test_a_tunnel_without_a_lock_counts_too(quick, tunnel):
    """An open shell of an older version, or what a killed command left behind."""
    process = tunnel("one")
    assert f"(process {process.pid})" in refused()
    with ovm.only_connection("two"):
        pass
    assert process.poll() is None


def test_a_tunnel_that_is_just_ending_is_waited_for(quick, tunnel):
    process = tunnel("one")
    threading.Timer(0.2, process.kill).start()
    threading.Thread(target=process.wait).start()
    with ovm.only_connection("one"):
        pass


def test_a_look_that_cannot_be_made_refuses_nobody(quick, monkeypatch):
    def no_locks(*args):
        raise OSError(errno.ENOLCK, "No locks available")

    def no_list(path):
        raise PermissionError(path)

    monkeypatch.setattr(ovm.fcntl, "flock", no_locks)
    monkeypatch.setattr(ovm.os, "scandir", no_list)
    monkeypatch.setattr(ovm.subprocess, "run", lambda *args, **options: (_ for _ in ()).throw(FileNotFoundError("ps")))
    assert ovm.commands() == []
    with ovm.only_connection("one"), ovm.only_connection("one"):
        pass


def test_the_process_list_of_a_mac(monkeypatch):
    said = """  101   102 /opt/chutes vms/bin/vms-tunnel proxy --config /opt/wg/ovm-one.tunnel.json --target 10.66.0.1:22
  102     1 /opt/python3.12 -I /x/tunnel_keeper.py /x/vms-tunnel proxy --config /y/ovm-one.tunnel.json --target 10.66.0.1:22
  103     1 vms-tunnel proxy --config /y/ovm-two.tunnel.json --target 10.66.0.1:22
  104 45678 grep vms-tunnel proxy ovm-one.tunnel.json
  105     1
"""
    monkeypatch.setattr(ovm.os, "scandir", lambda path: (_ for _ in ()).throw(FileNotFoundError(path)))
    monkeypatch.setattr(ovm.subprocess, "run", lambda *args, **options: type("Done", (), {"stdout": said})())
    assert ovm.vm_tunnels("one") == [101] and ovm.vm_tunnels("two") == [103]
    assert [(pid, parent) for pid, parent, _ in ovm.processes()] == [(101, 102), (102, 1), (103, 1), (104, 45678), (105, 1)]


def test_the_computer_is_known_by_its_boot_not_by_its_name(monkeypatch):
    """A laptop's name may change with its network; the numbers in its locks stay its own."""
    from chutes.entrypoint import tunnel_keeper as keeper

    monkeypatch.setattr(keeper.socket, "gethostname", lambda: "laptop.home")
    here = keeper.this_computer()
    monkeypatch.setattr(keeper.socket, "gethostname", lambda: "laptop.office")
    assert keeper.this_computer() == (here[0], "laptop.office") and here[1] == "laptop.home" and " " not in here[0]
    # without either source, the name stands for it
    monkeypatch.setattr("builtins.open", lambda *args: (_ for _ in ()).throw(FileNotFoundError()))
    monkeypatch.setattr(keeper.subprocess, "run", lambda *args, **options: (_ for _ in ()).throw(FileNotFoundError()))
    monkeypatch.setattr(keeper.socket, "gethostname", lambda: "my laptop")
    assert keeper.this_computer() == ("my-laptop", "my laptop")


# --- the tunnel's keeper ---------------------------------------------------------------------------


def test_the_keeper_does_not_spin_when_poll_comes_back_at_once(tmp_path):
    """macOS wakes poll for data that waits unread, too: each time at once, with nothing that was asked for."""
    from chutes.entrypoint import tunnel_keeper

    code = f"""
import runpy, sys
m = runpy.run_path({tunnel_keeper.__file__!r}); used = m['main'].__globals__; asked = []
class Watch:
    def register(self, *args): pass
    def poll(self, wait): asked.append(wait); return []
class Select:
    POLLHUP = 16
    poll = Watch
used['select'] = Select
code = m['main'](sys.argv[1:])
print(len(asked), file=sys.stderr); sys.exit(code)
"""
    done = subprocess.run([sys.executable, "-I", "-c", code, "/bin/sh", "-c", "sleep 1; exit 3"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    assert done.returncode == 3 and int(done.stderr) < 10


def _keeper(tmp_path, script, linger=5):
    """``tunnel_keeper`` running ``script`` as the tunnel, as ssh runs a ProxyCommand."""
    from chutes.entrypoint import tunnel_keeper

    program = tmp_path / "tunnel.sh"
    program.write_text("#!/bin/sh\n" + script)
    program.chmod(0o755)
    code = f"import runpy, sys; m = runpy.run_path({tunnel_keeper.__file__!r}); m['main'].__globals__['LINGER_SECONDS'] = {linger}; sys.exit(m['main'](sys.argv[1:]))"
    return subprocess.Popen([sys.executable, "-I", "-c", code, str(program)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def test_a_tunnel_says_goodbye_when_ssh_is_gone(tmp_path):
    """ssh ends its ProxyCommand with a hangup and closes its pipes: the tunnel still ends its connection in order."""
    goodbye = tmp_path / "goodbye"
    keeper = _keeper(tmp_path, f"echo up; cat > /dev/null; echo said > {goodbye}\n")
    assert keeper.stdout.readline() == b"up\n"
    keeper.send_signal(signal.SIGHUP)
    keeper.send_signal(signal.SIGINT)
    threading.Event().wait(0.3)
    assert keeper.poll() is None and not goodbye.exists()
    keeper.stdin.close()
    assert keeper.wait(timeout=10) == 0 and goodbye.read_text() == "said\n"


@pytest.mark.parametrize("how", ["closed", "hangup only"])
def test_a_tunnel_never_stays_without_ssh(tmp_path, how):
    """The VM is out of reach, so nothing answers the goodbye: a tunnel that stayed would silence the next one."""
    keeper = _keeper(tmp_path, "echo $$; exec sleep 60\n", linger=0.3)
    pid = int(keeper.stdout.readline())
    if how == "closed":
        keeper.stdin.close()
    else:
        keeper.send_signal(signal.SIGHUP)
    assert keeper.wait(timeout=10) != 0
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    # The next command waits longer than that for it.
    assert ovm.GOODBYE_SECONDS > __import__("chutes.entrypoint.tunnel_keeper", fromlist=["x"]).LINGER_SECONDS


@pytest.mark.parametrize("poll", ["as macOS's without a mask", "never a word"])
def test_the_keeper_never_outlives_its_tunnel(tmp_path, poll):
    """It holds the VM's lock: one that stayed would lock its owner out. macOS's poll reports nothing that isn't asked for."""
    from chutes.entrypoint import tunnel_keeper

    kind = "mask" if poll.startswith("as") else "nothing"
    code = f"""
import runpy, select, sys, time
real = select.poll
class Poll:
    def __init__(self): self.real, self.masks = real(), {{}}
    def register(self, fd, mask): self.masks[fd] = mask; self.real.register(fd, mask)
    def unregister(self, fd): self.real.unregister(fd)
    def poll(self, timeout=None):
        assert timeout is not None  # it would wait for ever
        if {kind!r} == "nothing": time.sleep(min(timeout, 200) / 1000); return []
        assert all(self.masks.values()); return self.real.poll(timeout)
select.poll = Poll
m = runpy.run_path({tunnel_keeper.__file__!r}); m['main'].__globals__['LINGER_SECONDS'] = 0.3
sys.exit(m['main'](sys.argv[1:]))"""
    keeper = subprocess.Popen([sys.executable, "-I", "-c", code, "/bin/sh", "-c", "echo up; read line; exit 3"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert keeper.stdout.readline() == b"up\n"
    keeper.stdin.close()  # the tunnel ends by itself
    assert keeper.wait(timeout=10) != 75


def test_a_keeper_that_is_ended_ends_its_tunnel(tmp_path):
    keeper = _keeper(tmp_path, "echo $$; exec sleep 60\n")
    pid = int(keeper.stdout.readline())
    keeper.terminate()
    keeper.wait(timeout=10)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_ssh_learns_that_the_tunnel_has_ended(tmp_path):
    keeper = _keeper(tmp_path, "exit 3\n")
    assert keeper.stdout.read() == b"" and keeper.wait(timeout=10) == 3
