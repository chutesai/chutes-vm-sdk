"""Runs ``vms-tunnel`` as the ProxyCommand of ssh to an own VM: ``tunnel_keeper.py [--lock FILE] VMS_TUNNEL ARGS...``.

It lets the tunnel say goodbye. ssh ends its ProxyCommand with a signal the moment it gives up. Killed like that,
the tunnel leaves the VM without a word: its sshd keeps a login open that nobody finishes, counts it as a failed
one two minutes later, and after a few of them refuses this computer for up to ten minutes. So the tunnel runs out
of reach of that signal, and of the terminal's (Ctrl+C, a closed window). When ssh is gone, its input ends, the
tunnel closes the connection, and the VM does the same. At most ``LINGER_SECONDS`` later it is ended in any case.

And it keeps the tunnel the only one: it holds the lock for as long as the tunnel lives, so a second tunnel to the
VM, which would take the VM's answers away from the first, does not start (exit 75).
"""

import contextlib
import fcntl
import os
import select
import signal
import socket
import subprocess  # nosec B404 - runs the program it is given as its arguments, no shell
import sys
import time

LINGER_SECONDS = 5
# For a predecessor that is just saying goodbye.
LOCK_SECONDS = 7


def this_computer() -> tuple:
    """``(id, name)`` of this computer. Process numbers mean something only where the id is the same: it is this boot's,
    with this container's process list. The name is for people; a laptop's may change with its network."""
    name = " ".join(socket.gethostname().split())[:100] or "unknown"
    with contextlib.suppress(OSError):
        with open("/proc/sys/kernel/random/boot_id") as stream:
            return f"{stream.read().strip()}/{os.readlink('/proc/self/ns/pid')}".replace(" ", ""), name
    with contextlib.suppress(OSError, subprocess.SubprocessError):  # macOS
        said = subprocess.run(  # nosec B603 - fixed argv
            ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], capture_output=True, text=True, timeout=5, check=False
        ).stdout.strip()
        if said:
            return said, name
    return name.replace(" ", "-"), name


def mark(what) -> bytes:
    """What the holder of a lock writes into it: its process number, ``what`` it does, and on which computer."""
    return " ".join((str(os.getpid()), what, *this_computer())).encode()


def lock(path) -> bool:
    """Hold ``path`` until this process ends. False: another tunnel does. A file system without locks holds nobody up."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        return True
    mine, deadline = mark("tunnel"), time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.truncate(descriptor, 0)
            os.pwrite(descriptor, mine, 0)
            return True
        except BlockingIOError:
            if time.monotonic() > deadline:
                holder = os.pread(descriptor, 20, 0).decode(errors="replace").partition(" ")[0] or "unknown"
                print(f"tunnel_keeper: another tunnel to this VM is open (process {holder})", file=sys.stderr)
                return False
            time.sleep(0.2)
        except OSError:
            return True


def main(argv) -> int:
    try:
        os.setsid()
    except OSError:  # it leads a session already
        pass
    for name in (signal.SIGHUP, signal.SIGINT):
        signal.signal(name, signal.SIG_IGN)  # the tunnel inherits this
    gone = []  # since when ssh is gone
    if argv[:1] == ["--lock"]:
        if not lock(argv[1]):
            return 75
        argv = argv[2:]
    ended, tunnels_end = os.pipe()  # closed by the kernel when the tunnel ends
    tunnel = subprocess.Popen(argv, pass_fds=(tunnels_end,))  # nosec B603
    os.close(tunnels_end)
    os.close(1)  # or ssh would not see the tunnel's end
    # In a session of its own, only ssh sends this: as it ends its ProxyCommand.
    signal.signal(signal.SIGHUP, lambda *_: gone.append(time.monotonic()))
    signal.signal(signal.SIGTERM, lambda *_: tunnel.terminate())
    # POLLHUP is asked for by name: macOS reports nothing that isn't. No reading here, only that ssh has closed its
    # side. And the tunnel itself is looked at every second, whatever poll says: this process never outlives it.
    watch = select.poll()
    watch.register(0, select.POLLHUP)
    watch.register(ended, select.POLLHUP)
    while tunnel.poll() is None:
        asked = time.monotonic()
        if any(fd == 0 for fd, _ in watch.poll(200 if gone else 1000)):
            watch.unregister(0)
            gone.append(time.monotonic())
        elif time.monotonic() - asked < 0.1:
            # Back at once, but not because ssh is gone: the tunnel ends, or this system's poll also wakes for data that
            # waits unread. Without a pause, that would take a whole core for as long as it waits.
            with contextlib.suppress(subprocess.TimeoutExpired):
                tunnel.wait(0.2)
        if gone and time.monotonic() - gone[0] > LINGER_SECONDS:
            tunnel.kill()
            tunnel.wait()
    return tunnel.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
