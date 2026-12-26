"""One ssh connection to an own VM for every ``vms vm connect`` of this computer.

The VM knows one WireGuard key of this computer and answers whoever used it last, so a second tunnel would take
the way back from the first, and the VM would end the first one's sessions with what runs in them. So there is
one tunnel per VM: an ssh master (OpenSSH ``ControlMaster``) holds it in the background, and every shell and
command is a session of that master. It ends ten minutes after the last one.

What keeps it at one tunnel, whatever is killed or crashes:

- the tunnel itself holds a lock per VM (``tunnel_keeper``); a second one does not start;
- a master is started only while its ssh does not run, however slow the VM answers, and only when no other
  tunnel to the VM is left on this computer (a shell of a version before 0.7.1-vms.16 has one of its own);
- a session never opens a way of its own (its ProxyCommand fails).

Where that can't be, the command is refused with ``vm_connection_open`` and the way on: never the other one.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import signal
import subprocess  # nosec B404 - the user's own ssh client with fixed argv
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from chutes import cli_contract
from chutes.entrypoint import owner_vm, vms_tunnel
from chutes.entrypoint.owner_vm import OwnerVmRefusal, canonical, sha256_hex

PERSIST_SECONDS = 600  # the master stays this long after its last session
START_SECONDS = 60  # one start: the VM's answer and the login
ASK_SECONDS = 120  # a passphrase typed on this terminal
ANSWER_SECONDS = 80  # longer than ssh itself waits for a VM that no longer answers (15 s, four times)
CHECK_SECONDS = 15
SAY_SECONDS = 5  # without an answer before it is said that this command waits
WAIT_SECONDS = 600  # for another command that is making the connection

BUSY = (
    "this computer's connection to the VM is still there, but the VM did not answer over it in {seconds} s: it may be very "
    "busy. Nothing was run, and what runs over the connection was left alone. Try again later. To end that connection with "
    "everything in it: vms vm connect {vm_id} --take-over"
)
SESSIONS_FULL = (
    "the VM takes no more sessions at once over this computer's connection (its sshd's MaxSessions, 10 unless you changed "
    "it); nothing was run. End one, or raise MaxSessions in the VM's sshd_config"
)


@dataclass(frozen=True)
class Files:
    """A boot's shared connection: its socket and log in a short folder of this user's own, and its pinned host key.
    A Unix socket's path has room for about 90 characters, so names are hashes and the home isn't part of it."""

    socket: Path
    log: Path
    known_hosts: Path


def folder() -> Path:
    """``/tmp/vms-<uid>``: this user's, mode 0700, no link; checked at each use. OSError or ValueError otherwise."""
    return vms_tunnel.private_directory(Path("/tmp") / f"vms-{os.getuid()}")  # nosec B108 - checked: owned, 0700, no link


def possible() -> bool:
    try:
        folder()
    except (OSError, ValueError):
        return False
    return True


def files(state) -> Files:
    boot = state["boot"]
    name = sha256_hex(canonical({"vm": state["vm_id"], "boot": boot.get("result_sha256"), "peer": boot.get("server_public_key")}))[:16]
    return Files(folder() / f"{name}.sock", folder() / f"{name}.log", owner_vm.userspace_tunnel_paths(state["vm_id"])[1])


def _environment() -> dict:
    # ssh runs the ProxyCommand with $SHELL; a POSIX shell reads its quoting.
    return {**os.environ, "SHELL": "/bin/sh"}


def _destination(state) -> str:
    return f"root@{state['boot']['overlay_server_ip']}"


def _control(state, at: Files, verb: str) -> int:
    done = subprocess.run(  # nosec B603 B607 - fixed argv
        ["ssh", "-F", "/dev/null", "-o", f"ControlPath={at.socket}", "-O", verb, _destination(state)], timeout=CHECK_SECONDS,
        check=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=_environment(),
    )
    return done.returncode


def _through(state, at: Files, command=None, log=None) -> list:
    """ssh through the shared connection, and never by a way of its own."""
    argv = owner_vm.ssh_argv(state, str(at.known_hosts), command, proxy="false", log=log)
    return [f"ControlPath={at.socket}" if value == "ControlPath=none" else value for value in argv]


def runs(state, at: Files) -> bool:
    """Whether the master is there. One that doesn't say so in time is: nothing may take its place."""
    if not at.socket.exists():
        return False
    try:
        return _control(state, at, "check") == 0
    except subprocess.TimeoutExpired:
        return True
    except OSError:
        return False


def answers(state, at: Files, status=None) -> bool:
    """Whether the VM answers over the master. False only when the master is gone, by itself or because the VM did not
    answer it for a minute; while it runs, a VM too slow to answer is ``vm_connection_busy``."""
    if not runs(state, at):
        return False
    code, said = 255, b""
    waiting = threading.Timer(SAY_SECONDS, status or (lambda text: None), [
        f"The VM doesn't answer yet over this computer's open connection: waiting for it, up to {ANSWER_SECONDS} seconds."])
    waiting.daemon = True
    waiting.start()
    try:
        done = subprocess.run(  # nosec B603 - fixed argv
            _through(state, at, "true"), timeout=ANSWER_SECONDS, check=False, env=_environment(),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        code, said = done.returncode, done.stderr or b""
    except subprocess.TimeoutExpired:
        pass
    finally:
        waiting.cancel()
    if code != 255 or b"refused by peer" in said:
        return True  # reached: 255 alone is ssh's own; and it may have no room for one more session
    if runs(state, at):
        raise OwnerVmRefusal("vm_connection_busy", BUSY.format(vm_id=state["vm_id"], seconds=ANSWER_SECONDS))
    return False


def running(state, status=None) -> Optional[Files]:
    """The shared connection to the VM's present boot, when it is there and the VM answers; else None. It was made after
    that boot was verified and unlocked, against the host key that its boot stage reported."""
    if not state.get("boot"):
        return None
    at = files(state)
    return at if answers(state, at, status) else None


def _masters() -> list:
    """``(process id, command line)`` of the ssh masters on this computer."""
    return [(pid, text) for pid, text in owner_vm.commands()
            if owner_vm.program_of(text) == "ssh" and "ControlMaster=yes" in text]


def _end_masters(which) -> None:
    for pid, text in _masters():
        if which(text):
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGTERM)


def _end_unfinished(at: Files) -> None:
    """End the start that a killed command left behind: an ssh whose log has no login yet. One that has signed in is a
    connection; and one whose log is gone may be (a cleaned ``/tmp``), so it is left alone."""
    try:
        said = at.log.read_text(errors="replace")
    except OSError:
        return
    if not owner_vm.login_log(said)[2]:
        _end_masters(lambda text: f"ControlPath={at.socket}" in text)


def _start(state, at: Files, keys, way: str, *, ask: bool) -> tuple:
    """One start of the master: ``(ssh's exit, its log)``. Without a question it runs out of this terminal's reach, so that
    neither Ctrl+C nor closing it ends the others' connection. ``ask``: ssh may ask for a passphrase here, for
    ``ASK_SECONDS``; its tunnel is out of reach either way."""
    argv = owner_vm.ssh_argv(state, str(at.known_hosts), None, keys, proxy=way, log=at.log)
    argv = [{"ControlPath=none": f"ControlPath={at.socket}", "ControlMaster=no": "ControlMaster=yes"}.get(value, value) for value in argv]
    argv[-1:-1] = ["-o", f"ControlPersist={PERSIST_SECONDS}", "-o", "PreferredAuthentications=publickey", "-N", "-f"]
    if not ask:
        argv[-1:-1] = ["-o", "BatchMode=yes"]
    vms_tunnel.write_private(at.log, "")
    # What a crash left: beside it, ssh would run without its socket.
    at.socket.unlink(missing_ok=True)
    with _terminal_kept(ask):
        try:
            code = subprocess.run(  # nosec B603 - the user's own ssh client with fixed argv
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=_environment(),
                start_new_session=not ask, timeout=ASK_SECONDS if ask else START_SECONDS, check=False,
            ).returncode
        except subprocess.TimeoutExpired:
            code = 255
    return code, at.log.read_text(errors="replace")


@contextlib.contextmanager
def _terminal_kept(ask: bool):
    """ssh hides what is typed; ended while it asks, it would leave the terminal like that."""
    import termios

    terminal, before = None, None
    if ask:
        with contextlib.suppress(OSError, termios.error):
            terminal = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
            before = termios.tcgetattr(terminal)
    try:
        yield
    finally:
        if before is not None:
            with contextlib.suppress(OSError, termios.error):
                termios.tcsetattr(terminal, termios.TCSANOW, before)
        if terminal is not None:
            os.close(terminal)


def can_ask() -> bool:
    """Whether somebody is there to type a passphrase."""
    return not cli_contract.json_mode() and sys.stdin.isatty() and sys.stderr.isatty()


def start(state, tunnel, identity, *, status, look_again=None, attempts=None, sleep=None) -> Files:
    """The boot's shared connection, made when there is none; its caller holds the VM's lock (:func:`turn`). Only the wait
    for the VM's sshd is retried; a refused key, a lockout or another host key ends it at once."""
    at, sleep, attempts = files(state), sleep or time.sleep, attempts or owner_vm.SSH_ATTEMPTS
    vm_id, host = state["vm_id"], state["boot"]["overlay_server_ip"]
    if answers(state, at, status):
        return at
    vms_tunnel.ssh_path()  # says how to install ssh when there is none
    _end_unfinished(at)
    # The VM has started anew since: what an earlier boot's connection carried has ended with it.
    _end_masters(lambda text: f"ovm-{vm_id}.tunnel.json" in text and f"ControlPath={at.socket}" not in text)
    way = owner_vm.tunnel_proxy(state, tunnel)
    with tempfile.TemporaryDirectory(prefix="chutes_owner_vm_") as keys:  # mode 0700
        expected = [] if identity else owner_vm.expected_key_files(state, Path(keys))
        for attempt in range(attempts):
            try:
                owner_vm.refuse_beside_another(vm_id)
            except OwnerVmRefusal:
                if answers(state, at, status):  # a killed command's start, which has signed in meanwhile
                    return at
                raise
            code, said = _start(state, at, identity or expected, way, ask=False)
            wanted = owner_vm.accepted_key(said, expected)
            if code != 0 and "Permission denied" in said and wanted is not None and can_ask():
                status(f"ssh asks for the passphrase of {wanted} (for {ASK_SECONDS // 60} minutes).")
                code, said = _start(state, at, identity or expected, way, ask=True)
            if code == 0 and "disabling multiplexing" not in said:
                return at
            if code == 0:  # another master took the socket meanwhile; this one has no way for a session
                _end_masters(lambda text: f"ControlPath={at.socket}" in text)
                raise owner_vm.connection_open(vm_id, owner_vm.Holder("unknown"))
            owner_vm.explain_refused_login(state, said, expected)
            if attempt + 1 == attempts:
                raise owner_vm.unreachable(host, attempts, said)
            if attempt == 0:
                status(f"Waiting for the VM's SSH server at {host}:{owner_vm.SSH_PORT}…")
            if look_again is not None:
                look_again()
            sleep(owner_vm.SSH_RETRY_SECONDS)
    raise AssertionError("unreachable")


_NEVER_ASKED = re.compile(r"Control socket (\".*\" does not exist|connect\(.*\): )|master hello exchange failed")


def session(state, at: Files, command=None, *, run=None, notice=None) -> Optional[int]:
    """One shell or command through the shared connection: ssh's exit status. None: ssh says that it did not reach the
    connection, so nothing was run. Whatever else ends with 255, also without a word in the log, may have run."""
    descriptor, log = tempfile.mkstemp(prefix="chutes_owner_vm_ssh_")
    os.close(descriptor)
    try:
        code = (run or subprocess.run)(_through(state, at, command, log), check=False, env=_environment()).returncode
        said = Path(log).read_text(errors="replace")
    finally:
        os.unlink(log)
    lines, _, _ = owner_vm.login_log(said)
    if code == 255 and "session request failed" in said:
        raise OwnerVmRefusal("ssh_sessions_full", SESSIONS_FULL)
    if code == 255 and "master session id" not in said and _NEVER_ASKED.search(said):
        return None
    if notice is not None:
        for line in lines:
            notice(line)
        if code == 255 and not runs(state, at):
            notice(owner_vm.BROKEN.format(vm_id=state["vm_id"]))
    return code


def ssh_line(state, tunnel, identity) -> str:
    """The ``ssh`` line of ``--tunnel-only``: it joins the shared connection, or becomes it."""
    shared = [] if not possible() else [
        "-o", "ControlMaster=auto", "-o", f"ControlPath={files(state).socket}", "-o", f"ControlPersist={PERSIST_SECONDS}",
    ]
    return shlex.join([
        "ssh", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", vms_tunnel.path_option("UserKnownHostsFile", owner_vm.userspace_tunnel_paths(state["vm_id"], Path(tunnel).parent)[1]),
        "-o", "StrictHostKeyChecking=yes", "-o", "ProxyCommand=" + owner_vm.tunnel_proxy(state, tunnel),
        *(shared or ["-o", "ControlPath=none"]),
        *(["-o", "IdentitiesOnly=yes", "-i", str(identity)] if identity is not None else []),
        _destination(state),
    ])


@contextlib.contextmanager
def turn(vm_id: str, status, ready):
    """The VM's lock while its connection is made: yields None once it is this command's turn, or the answer of
    ``ready()`` as soon as another command has made one. Who waits is told for whom; a command that holds the VM for its
    whole session (``--wg-quick``) is ``vm_connection_open`` at once."""
    deadline, said = time.monotonic() + WAIT_SECONDS, False
    while True:
        made = ready()
        if made is not None:
            yield made
            return
        with owner_vm.connection_lock(vm_id, "making") as holder:
            if holder is None:
                yield ready()  # another command may have made it just before
                return
        if holder.what == "open" or time.monotonic() > deadline:
            raise owner_vm.connection_open(vm_id, holder)
        if not said:
            status(f"Another command is connecting to this VM ({holder}): waiting for it.")
            said = True
        time.sleep(1)


def end(state) -> None:
    """End the VM's shared connection of this computer, with everything in it."""
    if state.get("boot") and possible():
        at = files(state)
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            if at.socket.exists():
                _control(state, at, "exit")
        _end_masters(lambda text: f"ControlPath={at.socket}" in text)
        for path in (at.socket, at.log):
            with contextlib.suppress(OSError):
                path.unlink()
