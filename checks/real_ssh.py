#!/usr/bin/env python3
"""``vms vm connect`` against real OpenSSH, on Linux and macOS.

    python checks/real_ssh.py              every case, with an sshd that runs as you
    python checks/real_ssh.py --sudo       the same with sshd as root, so that the login is root's, as on a VM
    python checks/real_ssh.py CASE...      only these; --list names them

Run it with a Python that has the client's requirements, and with a C compiler (``cc``). Exit status 1: a case failed.

What is real: this computer's ``ssh`` and ``sshd``, the shared connection, the keeper of its tunnel, the locks, the
process list and what the program says. What stands in: the website, the unlock, the VM's state, and ``vms-tunnel``,
which here is a relay to the sshd on 127.0.0.1. WireGuard, a VM's answers to two tunnels at once, a restart of the VM
and a lost network are seen with a real VM only.

Everything lies in a new folder under /tmp, and nothing in ~/.ssh is read. A process is ended by its number, and only
when its command line names that folder.
"""

import contextlib
import fcntl
import getpass
import json
import os
import platform
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

VM = os.environ.get("REAL_SSH_VM") or str(uuid.uuid4())  # a new one each time: its connection has a place of its own
ADDRESS = "10.66.0.1"
SCRIPT = os.path.abspath(__file__)
SOURCE = os.path.dirname(os.path.dirname(SCRIPT))
WORDS = "a passphrase"
# The user's own keys stay out of it, and what is said is read as plain text.
DROPPED = ("SSH_AUTH_SOCK", "SSH_ASKPASS", "DISPLAY", "GITHUB_ACTIONS", "FORCE_COLOR", "PY_COLORS")

# Stands in for vms-tunnel. A program of its own, so that the process list shows it by its name, as the real one.
RELAY = r"""
#include <arpa/inet.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
  struct sockaddr_in to = {0};
  struct pollfd on[2] = {{0, POLLIN, 0}, {-1, POLLIN, 0}};
  static char data[65536];
  const char *slow = getenv("REAL_SSH_SLOW_MS");
  int peer = socket(AF_INET, SOCK_STREAM, 0);
  to.sin_family = AF_INET;
  to.sin_port = htons((unsigned short)atoi(getenv("REAL_SSH_PORT")));
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(peer, (struct sockaddr *)&to, sizeof to)) return 1;
  if (slow) poll(NULL, 0, atoi(slow));
  on[1].fd = peer;
  for (;;) {
    if (poll(on, 2, -1) < 0) return 1;
    for (int i = 0; i < 2; i++) {
      ssize_t got, at = 0, put;
      if (on[i].fd < 0 || !on[i].revents) continue;
      got = read(on[i].fd, data, sizeof data);
      if (got <= 0 && i == 1) return 0;
      if (got <= 0) { shutdown(peer, SHUT_WR); on[0].fd = -1; continue; }
      while (at < got) {
        put = write(i ? 1 : peer, data + at, (size_t)(got - at));
        if (put < 0) return 1;
        at += put;
      }
    }
  }
}
"""


# --- the program's side: runs as `real_ssh.py client [COMMAND]`, with the check's folder in REAL_SSH_BASE ---------------


def made_up_vm(base: Path) -> dict:
    key = (base / f"{os.environ.get('REAL_SSH_VM_KEY', 'right')}.pub").read_text().strip()
    return {
        "vm_id": VM, "profile": None, "volume": {"state": "new"}, "keys": {},
        "boot": {"boot_id": "1", "result_sha256": "1" * 64, "server_public_key": "k", "overlay_server_ip": ADDRESS,
                 "client_address": "10.66.0.2/32", "rescue": False},
        "ssh": {"host_key": " ".join((base / "host.pub").read_text().split()[:2]), "rescue_host_key": None,
                "authorized_keys": {"root": [key]}},
    }


def client(base: Path, command: list) -> int:
    """One ``vms vm connect``, from the unlock on."""
    import typer

    from chutes import cli_contract
    from chutes.entrypoint import confidential, owner_vm, owner_vm_state, vm, vms_tunnel

    state = made_up_vm(base)

    class Unlocked:
        vm_id = VM

        def __init__(self, *_, **__):
            pass

        def run(self, **_):
            return owner_vm.Outcome("already_unlocked", state, {})

        def look_again(self):
            return None

    def tunnel_files(*_):
        tunnel, known_hosts = owner_vm.userspace_tunnel_paths(VM)
        tunnel.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        vms_tunnel.write_private(tunnel, "{}\n")
        vms_tunnel.write_private(known_hosts, f"{ADDRESS} {state['ssh']['host_key']}\n")
        return tunnel

    owner_vm.SSH_RETRY_SECONDS, owner_vm.SSH_ATTEMPTS = 1, int(os.environ.get("REAL_SSH_TRIES", "12"))
    owner_vm.OwnerVmClient, owner_vm.userspace_tunnel, owner_vm_state.load = Unlocked, tunnel_files, lambda *_: state
    owner_vm_state.backup_current = lambda _: True
    vm._owner_state, vm._describe_outcome, vm._volumes_current_or_refuse = lambda *_: state, lambda *a, **k: None, lambda *a, **k: None
    confidential.userspace_tunnel_helper = lambda: os.environ["CHUTES_VMS_TUNNEL"]
    owner_vm.tunnel_up = lambda *_, **__: None  # --wg-quick: the wrapper of ssh leads to the sshd instead of an interface
    identity = os.environ.get("REAL_SSH_IDENTITY")
    try:
        vm._owner_connect(VM, command or None, False, False, 30, identity=str(base / identity) if identity else None,
                          take_over="REAL_SSH_TAKE_OVER" in os.environ, wg_quick="REAL_SSH_WG_QUICK" in os.environ)
    except typer.Exit as ended:
        return ended.exit_code
    except cli_contract.CliExit as ended:
        return ended.error.exit_code
    return 0


def program_sees(base: Path) -> dict:
    """The program's own view: the VM's tunnels and shared ssh in the process list, read in both ways, and its socket."""
    from chutes.entrypoint import owner_vm, owner_vm_shared

    at = owner_vm_shared.files(made_up_vm(base))

    def shared() -> list:
        return sorted(pid for pid, text in owner_vm_shared._masters() if f"ControlPath={at.socket}" in text)

    seen = {"socket": str(at.socket), "tunnels": owner_vm.vm_tunnels(VM), "ssh": shared()}
    scan = os.scandir

    def no_proc(path="."):
        if str(path) == "/proc":
            raise OSError("no /proc")
        return scan(path)

    owner_vm.os.scandir = no_proc  # as on macOS, where the list comes from ps
    return {**seen, "tunnels_ps": owner_vm.vm_tunnels(VM), "ssh_ps": shared()}


# --- the check's side -----------------------------------------------------------------------------------------------------


class Check:
    def __init__(self, sudo: bool):
        self.base = Path(tempfile.mkdtemp(prefix="real-ssh-", dir="/tmp")).resolve()
        self.sudo, self.ssh, self.sshd = sudo, shutil.which("ssh"), shutil.which("sshd") or "/usr/sbin/sshd"
        self.user = "root" if sudo else getpass.getuser()
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        # The home of a user with a long name, and a client installed in "Application Support".
        self.home = self.base / ("a-long-name-" + "x" * 90)
        self.helper = self.base / "a folder" / "vms-tunnel"
        for folder in (self.home, self.helper.parent, self.base / "bin"):
            folder.mkdir(mode=0o700)
        for name, words in (("host", ""), ("right", ""), ("other", ""), ("locked", WORDS)):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", words, "-C", f"{name}@check", "-f", str(self.base / name)], check=True)
        (self.base / "authorized").write_text((self.base / "right.pub").read_text() + (self.base / "locked.pub").read_text())
        (self.base / "ssh_config").write_text("")
        (self.base / "relay.c").write_text(RELAY)
        subprocess.run(["cc", "-O1", "-o", str(self.helper), str(self.base / "relay.c")], check=True)
        # The program runs `ssh` by its name. This one reads no configuration of the user, and signs in as whom the sshd serves.
        wrapper = self.base / "bin/ssh"
        wrapper.write_text(f"""#!/bin/sh
for value do
  shift
  case $value in
    root@{ADDRESS}) value={shlex.quote(self.user)}@{ADDRESS} ;;
    */chutes_owner_vm_ssh_*) [ -z "$REAL_SSH_NO_LOG" ] || value=/dev/null ;;
    22) [ -z "$REAL_SSH_WG_QUICK" ] || value=$REAL_SSH_PORT ;;
  esac
  set -- "$@" "$value"
done
[ -z "$REAL_SSH_WG_QUICK" ] || set -- -o HostName=127.0.0.1 -o HostKeyAlias={ADDRESS} "$@"
exec {shlex.quote(self.ssh)} -F {shlex.quote(str(self.base / "ssh_config"))} "$@"
""")
        wrapper.chmod(0o755)
        self.log = self.base / "sshd.log"
        # Newer versions refuse a computer for a while after refused keys; only a_lockout wants that.
        self.quiet = ["PerSourcePenalties no"] if self.takes("PerSourcePenalties no") else []

    # sshd

    def server(self, *options: str, penalties: str = "") -> None:
        """Start the sshd, instead of the one before."""
        self.no_server()
        config = [
            f"Port {self.port}", "ListenAddress 127.0.0.1", f"HostKey {self.base}/host", f"PidFile {self.base}/sshd.pid",
            f"AuthorizedKeysFile {self.base}/authorized", "UsePAM no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "StrictModes no", "PermitRootLogin prohibit-password", "MaxStartups 100", "LogLevel VERBOSE", *options,
            *([penalties] if penalties else self.quiet),
        ]
        (self.base / "sshd_config").write_text("\n".join(config) + "\n")
        self.log.write_text("")
        if self.sudo and platform.system() == "Linux":
            subprocess.run(["sudo", "-n", "mkdir", "-p", "/run/sshd"], check=True)
        subprocess.run([*self.root(), self.sshd, "-f", str(self.base / "sshd_config"), "-E", str(self.log)], check=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", self.port), 1) as line:
                line.settimeout(2)
                if line.recv(4) == b"SSH-":
                    return
            time.sleep(0.2)
        raise RuntimeError(f"sshd does not answer: {self.log.read_text()[-400:]}")

    def root(self) -> list:
        return ["sudo", "-n"] if self.sudo else []

    def no_server(self) -> None:
        pid = self.base / "sshd.pid"
        if pid.exists():
            number = int(pid.read_text())
            if any(number == other and str(self.base / "sshd_config") in text for other, text in self.processes()):
                subprocess.run([*self.root(), "kill", str(number)], check=False)
            until(lambda: not pid.exists(), 5)

    def takes(self, option: str) -> bool:
        """Whether this sshd knows a setting."""
        config = self.base / "sshd_try"
        config.write_text(f"HostKey {self.base}/host\n{option}\n")
        return subprocess.run([*self.root(), self.sshd, "-t", "-f", str(config)], capture_output=True, check=False).returncode == 0

    # processes

    def processes(self) -> list:
        """``(process id, command line)`` of what runs for this check."""
        said = subprocess.run(["ps", "-ww", "-axo", "pid=,args="], capture_output=True, text=True, check=True).stdout
        found = []
        for line in said.splitlines():
            pid, _, text = line.strip().partition(" ")
            if str(self.base) in text and int(pid) != os.getpid():
                found.append((int(pid), text.strip()))
        return found

    def of(self, what: str) -> list:
        """The process ids of the shared ``ssh``, its ``keeper``, the ``tunnel``, or the check's ``client`` commands."""
        test = {
            "ssh": lambda t: t.startswith(f"{self.ssh} -F ") and "ControlMaster=yes" in t,
            "keeper": lambda t: "tunnel_keeper.py" in t and "ControlMaster" not in t and not re.match(r"(\S*/)?(ba|z|da)?sh ", t),
            "tunnel": lambda t: t.startswith(f"{self.helper} proxy"),
            "client": lambda t: f"{SCRIPT} client" in t,
        }[what]
        return [pid for pid, text in self.processes() if test(text)]

    def one_way(self) -> bool:
        return [len(self.of(what)) for what in ("ssh", "keeper", "tunnel")] == [1, 1, 1]

    def ways(self) -> str:
        return ", ".join(f"{what} {len(self.of(what))}" for what in ("ssh", "keeper", "tunnel"))

    def clean(self) -> None:
        """Nothing of the case before is left."""
        for what in ("client", "ssh", "tunnel", "keeper"):
            end(*self.of(what), how=signal.SIGKILL)
        until(lambda: self.ways() == "ssh 0, keeper 0, tunnel 0", 5)

    # the program

    def environment(self, **more) -> dict:
        kept = {name: value for name, value in os.environ.items() if name not in DROPPED}
        return {**kept, "REAL_SSH_VM": VM, "REAL_SSH_BASE": str(self.base), "REAL_SSH_PORT": str(self.port), "HOME": str(self.home),
                "CHUTES_OWNER_VM_DIR": str(self.home / "state"), "CHUTES_VMS_TUNNEL": str(self.helper), "PYTHONPATH": SOURCE,
                "PATH": f"{self.base}/bin:/usr/bin:/bin:/usr/sbin:/sbin", "REAL_SSH_IDENTITY": "right", **more}

    def begin(self, command: str, stdin=subprocess.DEVNULL, **more) -> subprocess.Popen:
        return subprocess.Popen([sys.executable, SCRIPT, "client", command], stdin=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=self.environment(**more), start_new_session=True)

    def connect(self, command: str, limit=60, data=None, **more) -> tuple:
        """One command: its exit status, output, messages, and seconds."""
        started = time.monotonic()
        process = self.begin(command, subprocess.PIPE if data is not None else subprocess.DEVNULL, **more)
        try:
            out, err = process.communicate(data, timeout=limit)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
            err += f"[still waiting after {limit} s]".encode()
        return process.returncode, out.decode(errors="replace"), err.decode(errors="replace"), time.monotonic() - started

    def program_sees(self) -> dict:
        said = subprocess.run([sys.executable, SCRIPT, "sees"], env=self.environment(), capture_output=True, text=True, check=False)
        if said.returncode:
            raise subprocess.SubprocessError(said.stderr.strip()[-300:])
        return json.loads(said.stdout)


class Terminal:
    """A command of the program at a terminal of its own."""

    def __init__(self, check: Check, *command: str, **more):
        environment = check.environment(TERM="xterm", **more)
        self.text = ""
        self.pid, self.file = pty.fork()
        if self.pid == 0:
            os.execve(sys.executable, [sys.executable, SCRIPT, "client", *command], environment)

    def says(self, words: str, seconds: float) -> bool:
        """Whether ``words`` appear; what is read stays in ``text``."""
        start, deadline = len(self.text), time.monotonic() + seconds
        while words not in self.text[start:]:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.file], [], [], left)[0]:
                return False
            try:
                data = os.read(self.file, 65536)
            except OSError:  # Linux: the last one has closed the terminal
                return False
            if not data:
                return False
            self.text += data.decode(errors="replace")
        return True

    def type(self, text: str) -> None:
        os.write(self.file, text.encode())

    def close(self) -> None:
        """The window is closed: everything at this terminal is told so."""
        with contextlib.suppress(OSError):
            os.close(self.file)
        until(lambda: os.waitpid(self.pid, os.WNOHANG)[0] == self.pid, 10)


def until(test, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while not test():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


def end(*pids: int, how=signal.SIGTERM) -> None:
    for pid in pids:
        with contextlib.suppress(OSError):
            os.kill(pid, how)


CASES: dict = {}


def case(function):
    CASES[function.__name__] = function
    return function


@case
def first_and_second(check):
    """Two commands, one after the other, over one connection."""
    first, ways = check.connect("echo one"), check.of("tunnel")
    second = check.connect("echo two")
    return (first[:2], second[:2]) == ((0, "one\n"), (0, "two\n")) and check.one_way() and check.of("tunnel") == ways, (
        f"{first[3]:.1f} s and {second[3]:.1f} s; {check.ways()} {first[2][-200:] if first[0] else ''}")


@case
def beside_it(check):
    """Commands beside one that runs and prints."""
    long = check.begin("for i in 1 2 3 4 5 6 7 8 9 10 11 12; do echo $i; sleep 0.5; done")
    until(lambda: len(check.of("ssh")) == 1, 20)
    beside = [check.connect(f"echo {number}")[:2] == (0, f"{number}\n") for number in range(4)]
    crowd = [check.begin(f"echo {number}") for number in range(4)]
    beside += [process.communicate(timeout=60)[0] == f"{number}\n".encode() for number, process in enumerate(crowd)]
    out, _ = long.communicate(timeout=60)
    return all(beside) and out.split() == [str(i).encode() for i in range(1, 13)] and check.one_way(), (
        f"{sum(beside)} of {len(beside)} beside it; the first printed {len(out.split())} of 12; {check.ways()}")


@case
def after_the_end(check):
    """The connection ends: its keeper, tunnel and lock go with it, and the next command makes a new one."""
    first = check.connect("echo one")
    end(*check.of("ssh"))
    gone = until(lambda: check.ways() == "ssh 0, keeper 0, tunnel 0", 9)
    free = lock_is_free(check)
    second = check.connect("echo two", REAL_SSH_TRIES="3")
    return first[0] == second[0] == 0 and gone and free, f"all gone: {gone}, the lock is free: {free}, the next one: {second[0]} in {second[3]:.1f} s {second[2][-200:] if second[0] else ''}"


def lock_is_free(check) -> bool:
    with open(check.home / "state" / f"{VM}.tunnel.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
    return True


@case
def killed_while_connecting(check):
    """The command that makes the connection is killed; the next one, at once, gets in, with one tunnel."""
    bad, most = [], 0
    for how in (signal.SIGTERM, signal.SIGHUP, signal.SIGKILL):
        for wait in (0.5, 1.0, 1.6):
            check.clean()
            first = check.begin("sleep 1", REAL_SSH_SLOW_MS="700")
            time.sleep(wait)
            end(first.pid, how=how)
            code, out, err, _ = check.connect("echo second", REAL_SSH_SLOW_MS="700")
            first.communicate()
            most = max(most, len(check.of("tunnel")))
            if (code, out) != (0, "second\n") or not check.one_way():
                bad.append(f"{how.name} after {wait} s: {code} {err[-160:]!r} {check.ways()}")
    return not bad and most == 1, "; ".join(bad) or "9 of 9"


@case
def interrupted_or_closed(check):
    """Ctrl+C, or a closed window, where the connection was made: another session goes on."""
    bad = []
    for how in ("Ctrl+C", "a closed window"):
        check.clean()
        opener = Terminal(check, "echo here; sleep 30")
        begun = opener.says("here", 30)
        other = check.begin("for i in 1 2 3 4 5 6 7 8; do echo $i; sleep 0.5; done")
        time.sleep(1.5)
        if how == "Ctrl+C":
            opener.type("\x03")
            time.sleep(1)
        opener.close()
        out, err = other.communicate(timeout=60)
        if not begun or other.returncode != 0 or len(out.split()) != 8 or not check.one_way():
            bad.append(f"{how}: begun {begun}, the other {other.returncode} with {len(out.split())} of 8 lines, {check.ways()} {err[-160:]!r}")
    return not bad, "; ".join(bad) or "both"


@case
def key_with_a_passphrase(check):
    """Without a terminal it is said; at a terminal ssh asks for it, once for the whole connection."""
    more = {"REAL_SSH_VM_KEY": "locked", "REAL_SSH_IDENTITY": "locked"}
    without = check.connect("echo in", **more)
    terminal = Terminal(check, "echo in", **more)
    asked = terminal.says("assphrase for", 30)
    terminal.type(WORDS + "\n")
    inside = asked and terminal.says("in\r\n", 30)
    terminal.close()
    after = check.connect("echo again", **more)
    return "needs its passphrase" in without[2] and without[0] != 0 and inside and after[:2] == (0, "again\n") and check.one_way(), (
        f"without a terminal: {without[0]} {without[2][-160:]!r}; asked: {asked}, inside: {inside} {'' if inside else repr(terminal.text[-300:])}; without asking again: {after[0]}")


@case
def keys_that_do_not_fit(check):
    """A key that is not on this computer, and a wrong one: refused soon, with the way on."""
    missing, wrong = check.connect("true", REAL_SSH_IDENTITY=""), check.connect("true", REAL_SSH_IDENTITY="other")
    good = ["neither ~/.ssh nor your ssh agent has it" in missing[2], "Tried: " in wrong[2] and "/other" in wrong[2]]
    return all(good) and 0 not in (missing[0], wrong[0]) and max(missing[3], wrong[3]) < 20, (
        f"missing: {good[0]} in {missing[3]:.1f} s, wrong: {good[1]} in {wrong[3]:.1f} s {'' if all(good) else (missing[2] + wrong[2])[-400:]!r}")


@case
def another_tunnel(check):
    """A tunnel that is not the shared one's: the command refuses with its number, and --take-over ends it and gets in."""
    check.connect("true")
    end(*check.of("ssh"))
    until(lambda: check.ways() == "ssh 0, keeper 0, tunnel 0", 9)
    tunnel = next(path for path in check.home.rglob(f"ovm-{VM}.tunnel.json"))
    old = subprocess.Popen([str(check.helper), "proxy", "--config", str(tunnel), "--target", f"{ADDRESS}:22"], stdin=subprocess.PIPE,
                           stdout=subprocess.DEVNULL, env=check.environment())
    refused = check.connect("echo x", limit=40)
    alive = old.poll() is None
    taken = check.connect("echo in", limit=40, REAL_SSH_TAKE_OVER="1")
    ended = until(lambda: old.poll() is not None, 5)
    old.kill()
    named = "--take-over" in refused[2] and f"process {old.pid}" in refused[2]
    return named and alive and refused[0] != 0 and taken[:2] == (0, "in\n") and ended and check.one_way(), (
        f"refused {refused[0]} in {refused[3]:.0f} s, names it: {named}, left it alone: {alive}; --take-over: {taken[0]}, ended it: {ended}; {check.ways()} {taken[2][-160:] if taken[0] else ''}")


@case
def the_lock_is_held(check):
    """Another process has the tunnel's lock: the refusal names it."""
    lock = check.home / "state" / f"{VM}.tunnel.lock"
    lock.parent.mkdir(mode=0o700, exist_ok=True)
    with open(lock, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        held.write(str(os.getpid()))
        held.flush()
        refused = check.connect("echo x", limit=60)
    after = check.connect("echo in")
    return "can't be shared" in refused[2] and str(os.getpid()) in refused[2] and after[:2] == (0, "in\n"), (
        f"refused {refused[0]} in {refused[3]:.0f} s {'' if refused[0] else repr(refused[1])}; once it is free: {after[0]}")


@case
def process_list(check):
    """The program finds its tunnel and its ssh in the process list, in /proc and with ps, with spaces in the paths."""
    check.connect("true")
    seen, tunnel, ssh = check.program_sees(), check.of("tunnel"), check.of("ssh")
    good = len(tunnel) == len(ssh) == 1 and [seen[name] for name in ("tunnels", "tunnels_ps")] == [tunnel] * 2 and [seen[name] for name in ("ssh", "ssh_ps")] == [ssh] * 2
    return good, f"tunnel {tunnel}, ssh {ssh}, the program: {seen}"


@case
def a_space_in_the_home(check):
    """A home folder with a space in its path."""
    home = check.base / "First Last"
    home.mkdir(mode=0o700, exist_ok=True)
    code, out, err, _ = check.connect("echo in", HOME=str(home), CHUTES_OWNER_VM_DIR=str(home / "state"))
    return (code, out) == (0, "in\n"), f"exit {code} {err.strip()[-160:]!r}"


@case
def sshd_comes_later(check):
    """The VM's sshd is not up yet: the command waits for it, and no try leaves anything behind."""
    check.no_server()
    waiting = check.begin("echo late")
    time.sleep(5)
    check.server()
    out, err = waiting.communicate(timeout=60)
    return out == b"late\n" and check.one_way(), f"exit {waiting.returncode}, {check.ways()} {err.decode()[-200:] if waiting.returncode else ''}"


@case
def much_data(check):
    """Data that waits on the way in does not end the tunnel, and a quiet command does not either."""
    sent = b"x" * 6_000_000
    _, out, err, took = check.connect("wc -c", data=sent, REAL_SSH_SLOW_MS="1000")
    quiet = check.connect("sleep 9; echo still there")
    return out.strip() == str(len(sent)) and quiet[1] == "still there\n" and check.one_way(), (
        f"{out.strip()} of {len(sent)} bytes in {took:.1f} s; then a quiet command: {quiet[1]!r} {err[-160:] if not out else ''}")


@case
def exit_statuses(check):
    """A command's exit status is its own, 255 too, and it runs once."""
    ran = check.base / "ran"
    check.connect("true")
    got = [check.connect(f"echo {status} >>{ran}; exit {status}")[0] for status in (0, 3, 255)]
    check.connect(f"echo lost >>{ran}; exit 255", REAL_SSH_NO_LOG="1")
    return got == [0, 3, 255] and ran.read_text().split() == ["0", "3", "255", "lost"], f"{got}, ran: {ran.read_text().split()}"


@case
def take_over_from_wg_quick(check):
    """--take-over beside a command with --wg-quick: its ssh is over with it, before the new one begins."""
    ran = check.base / "ran-wg"
    held = check.begin(f"for i in $(seq 60); do echo $i && echo $i >>{shlex.quote(str(ran))}; sleep 0.5; done", REAL_SSH_WG_QUICK="1")

    def its_ssh() -> list:
        return [pid for pid, text in check.processes() if text.startswith(f"{check.ssh} -F ") and "HostName=127.0.0.1" in text]

    try:
        begun = until(ran.exists, 20) and len(its_ssh()) == 1
        refused = check.connect("echo x", limit=40)
        taken = check.connect("echo in", limit=40, REAL_SSH_TAKE_OVER="1")
        left, before = len(its_ssh()), len(ran.read_text().split())
        time.sleep(3)
        after = len(ran.read_text().split())
    finally:
        held.kill()
        held.wait()
    return begun and refused[0] == 6 and taken[:2] == (0, "in\n") and left == 0 and after <= before + 1 < 60, (
        f"refused {refused[0]}; --take-over: {taken[0]}; the other one's ssh: {left}, its lines: {before} then, {after} three seconds later")


@case
def a_number_of_another_process(check):
    """The lock is held elsewhere (a home folder shared between computers): its number means another process here, which is left alone."""
    lock = check.home / "state" / f"{VM}.tunnel.lock"
    lock.parent.mkdir(mode=0o700, exist_ok=True)
    innocent = subprocess.Popen(["sleep", "90"])
    got = []
    try:
        for where in ("", " tunnel another-boot another computer"):
            with open(lock, "w") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                held.write(f"{innocent.pid}{where}")
                held.flush()
                taken = check.connect("echo in", limit=40, REAL_SSH_TAKE_OVER="1")
            got.append((taken[0] == 6 and innocent.poll() is None and (not where or "on another computer)" in taken[2]), taken[0]))
    finally:
        innocent.kill()
        innocent.wait()
    return all(good for good, _ in got), f"exits {[code for _, code in got]}, the other process went on: {all(good for good, _ in got)}"


@case
def the_files_in_tmp_are_gone(check):
    """/tmp is cleaned while a command runs through the connection: the next command does not end it."""
    socket_file = Path(check.program_sees()["socket"])
    long = check.begin("for i in $(seq 40); do echo $i; sleep 0.5; done")
    begun = until(lambda: check.one_way() and socket_file.exists(), 20)
    time.sleep(1)
    for file in (socket_file, socket_file.with_suffix(".log")):
        file.rename(check.base / f"gone{file.suffix}")
    beside = check.connect("echo x", limit=40)
    out, _ = long.communicate(timeout=60)
    taken = check.connect("echo in", limit=40, REAL_SSH_TAKE_OVER="1")
    return begun and long.returncode == 0 and len(out.split()) == 40 and beside[0] == 6 and taken[:2] == (0, "in\n"), (
        f"the running one: {long.returncode} with {len(out.split())} of 40 lines; the next: {beside[0]}; --take-over: {taken[0]}")


def fill(process) -> None:
    """Write to a command until nothing more goes in, so that data waits on the whole way to the tunnel."""
    os.set_blocking(process.stdin.fileno(), False)
    for _ in range(100):
        try:
            os.write(process.stdin.fileno(), b"x" * 65536)
        except BlockingIOError:
            time.sleep(0.02)


@case
def ssh_killed_beside_a_hanging_tunnel(check):
    """ssh is killed without a word and the tunnel hangs: the keeper notices by itself, and ends both."""
    got = []
    for waits in (False, True):
        check.clean()
        check.connect("true")
        sending = check.begin("cat >/dev/null", subprocess.PIPE) if waits else None
        time.sleep(1.5)
        end(*check.of("tunnel"), how=signal.SIGSTOP)
        if sending:
            fill(sending)
        started = time.monotonic()
        end(*check.of("ssh"), how=signal.SIGKILL)
        gone = until(lambda: check.ways() == "ssh 0, keeper 0, tunnel 0", 9)
        got.append((gone, f"{'with' if waits else 'without'} data that waits: gone {gone} after {time.monotonic() - started:.1f} s"))
        if sending:
            sending.kill()
            sending.wait()
    return all(gone for gone, _ in got), "; ".join(text for _, text in got)


@case
def keeper_at_rest(check):
    """The keeper uses no processor time while data waits that the tunnel does not read."""
    def used() -> float:
        said = subprocess.run(["ps", "-o", "time=", "-p", str(check.of("keeper")[0])], capture_output=True, text=True, check=True).stdout
        parts = said.strip().replace("-", ":").split(":")
        return sum(float(part) * 60 ** place for place, part in enumerate(reversed(parts)))

    check.connect("true")
    sending = check.begin("cat >/dev/null", subprocess.PIPE)
    time.sleep(1.5)
    end(*check.of("tunnel"), how=signal.SIGSTOP)
    fill(sending)
    before = used()
    time.sleep(10)
    took = used() - before
    end(*check.of("tunnel"), how=signal.SIGCONT)
    sending.kill()
    sending.wait()
    return took < 1.5, f"{took:.2f} s of 10 s; {poll_says()}"


def poll_says() -> str:
    """What this system's poll reports for a pipe whose other end is closed or that has data, without asking for data."""
    said = []
    for name, data, closed in (("closed", False, True), ("data", True, False)):
        reader, writer = os.pipe()
        if data:
            os.write(writer, b"x")
        if closed:
            os.close(writer)
        watch = select.poll()
        watch.register(reader, select.POLLHUP)
        said.append(f"{name}: {[event for _, event in watch.poll(500)]}")
        os.close(reader)
        if not closed:
            os.close(writer)
    return f"poll with POLLHUP ({select.POLLHUP}) says " + ", ".join(said)


@case
def a_key_only_in_the_agent(check):
    """The key is in the ssh agent and not in ~/.ssh, as with a Mac's keychain; before that, an agent without a key."""
    place = check.base / "agent"
    agent = subprocess.Popen(["ssh-agent", "-D", "-a", str(place)], stdout=subprocess.DEVNULL)
    try:
        until(place.exists, 5)
        more = {"REAL_SSH_IDENTITY": "", "SSH_AUTH_SOCK": str(place)}
        empty = check.connect("true", **more)
        subprocess.run(["ssh-add", "-q", str(check.base / "right")], env=check.environment(**more), check=True)
        full = check.connect("echo in", **more)
    finally:
        agent.kill()
        agent.wait()
    return "neither ~/.ssh nor your ssh agent has it" in empty[2] and full[:2] == (0, "in\n"), (
        f"an empty agent: {empty[0]}; with the key: {full[0]} {full[2][-200:] if full[0] else ''}")


@case
def asleep(check):
    """The computer sleeps for 20 s while a command runs, and wakes up."""
    process = check.begin("sleep 3; echo awake")
    until(lambda: check.one_way(), 20)
    time.sleep(1)
    held = [*check.of("ssh"), *check.of("keeper"), *check.of("tunnel")]
    end(*held, how=signal.SIGSTOP)
    time.sleep(20)
    end(*held, how=signal.SIGCONT)
    out, _ = process.communicate(timeout=60)
    return out == b"awake\n" and check.one_way(), f"{out!r}, {check.ways()}"


@case
def no_half_open_logins(check):
    """Refused keys, killed commands and new connections leave no login open that nobody finishes."""
    check.server("LoginGraceTime 4")
    for _ in range(3):
        check.connect("true", REAL_SSH_IDENTITY="other")
    for wait in (0.6, 0.9, 1.2):
        check.clean_softly()
        process = check.begin("true", REAL_SSH_SLOW_MS="700")
        time.sleep(wait)
        end(process.pid, how=signal.SIGKILL)
        process.communicate()
    for _ in range(3):
        check.clean_softly()
        check.connect("true")
    time.sleep(10)  # newer versions add up to four seconds to the time a login has
    said = check.log.read_text()
    counted = len(re.findall(r"Timeout before authentication|exceeded LoginGraceTime", said))
    logins = said.count("Accepted publickey")
    check.server()
    return counted == 0 and logins >= 3, f"{counted} left open, {logins} finished"


@case
def a_lockout(check):
    """The sshd refuses this computer for a while: the command says so at once, and does not try on."""
    penalties = "PerSourcePenalties noauth:40s authfail:40s grace-exceeded:40s min:5s max:60s"
    if not check.takes(penalties):
        return None, "this sshd has no PerSourcePenalties"
    check.server(penalties=penalties)
    for _ in range(2):  # connections without a login
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", check.port), 5) as line:
            line.recv(4)
        time.sleep(0.5)
    if not until(lambda: "penalty" in check.log.read_text(), 10):
        return False, "the sshd did not lock this computer out"
    refused = check.connect("echo x", limit=60)
    check.server()
    after = check.connect("echo in")
    return refused[0] != 0 and "ssh_locked_out" in refused[2] and refused[3] < 15 and after[:2] == (0, "in\n"), (
        f"exit {refused[0]} in {refused[3]:.1f} s: {refused[2].strip()[-300:]!r}; afterwards: {after[0]}")


def clean_softly(self) -> None:
    """End the connection as ssh itself does, so that the tunnel can say goodbye."""
    end(*self.of("ssh"))
    until(lambda: self.ways() == "ssh 0, keeper 0, tunnel 0", 9)


Check.clean_softly = clean_softly


def main(words: list) -> int:
    if words[:1] == ["client"]:
        return client(Path(os.environ["REAL_SSH_BASE"]), words[1:])
    if words[:1] == ["sees"]:
        print(json.dumps(program_sees(Path(os.environ["REAL_SSH_BASE"]))))
        return 0
    if "--list" in words:
        for name, function in CASES.items():
            print(f"{name:26} {function.__doc__}")
        return 0
    names = [word for word in words if word != "--sudo"] or list(CASES)
    unknown = [name for name in names if name not in CASES]
    if unknown:
        print(f"no such case: {', '.join(unknown)} (--list names them)", file=sys.stderr)
        return 2
    check = Check("--sudo" in words)
    version = subprocess.run([check.ssh, "-V"], capture_output=True, text=True, check=False).stderr.strip()
    print(f"{platform.platform()}, Python {platform.python_version()}, {version}, signing in as {check.user}", flush=True)
    bad, skipped = [], 0
    try:
        check.server()
        for name in names:
            check.clean()
            try:
                good, text = CASES[name](check)
            except Exception as error:  # noqa: BLE001 - one case does not stop the others
                good, text = False, f"{type(error).__name__}: {error}"
            skipped += good is None
            if good is False:
                bad.append(name)
                text += "\n     sshd: " + " | ".join(check.log.read_text().splitlines()[-6:])
            print(f"{ {True: 'ok     ', None: 'skipped', False: 'FAILED '}[good]} {name}: {text}", flush=True)
    finally:
        check.clean()
        check.no_server()
        with contextlib.suppress(subprocess.SubprocessError):
            socket_file = Path(check.program_sees()["socket"])
            for path in (socket_file, socket_file.with_suffix(".log")):
                path.unlink(missing_ok=True)
        if not bad:
            shutil.rmtree(check.base, ignore_errors=True)
    print(f"{len(names) - len(bad) - skipped} passed, {len(bad)} failed, {skipped} skipped" + (f"; failed: {', '.join(bad)}; files in {check.base}" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
