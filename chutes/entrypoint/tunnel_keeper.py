"""Runs ``vms-tunnel`` as the ProxyCommand of ssh to an own VM: ``tunnel_keeper.py [--lock FILE] VMS_TUNNEL ARGS...``.

It lets the tunnel say goodbye. ssh ends its ProxyCommand with a signal the moment it gives up. Killed like that,
the tunnel leaves the VM without a word: its sshd keeps a login open that nobody finishes, counts it as a failed
one two minutes later, and after a few of them refuses this computer for up to ten minutes. So the tunnel runs out
of reach of that signal, and of the terminal's (Ctrl+C, a closed window). When ssh is gone, its input ends, the
tunnel closes the connection, and the VM does the same. At most ``LINGER_SECONDS`` later it is ended in any case.

And it keeps the tunnel the only one: it holds the lock for as long as the tunnel lives, so a second tunnel to the
VM, which would take the VM's answers away from the first, does not start (exit 75).
"""

import fcntl
import os
import select
import signal
import subprocess  # nosec B404 - runs the program it is given as its arguments, no shell
import sys
import time

LINGER_SECONDS = 5
# For a predecessor that is just saying goodbye.
LOCK_SECONDS = 7


def lock(path) -> bool:
    """Hold ``path`` until this process ends. False: another tunnel does. A file system without locks holds nobody up."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        return True
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.truncate(descriptor, 0)
            os.pwrite(descriptor, str(os.getpid()).encode(), 0)
            return True
        except BlockingIOError:
            if time.monotonic() > deadline:
                holder = os.pread(descriptor, 20, 0).decode(errors="replace").strip() or "unknown"
                print(f"tunnel_keeper: another tunnel to this VM runs on this computer (process {holder})", file=sys.stderr)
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
        if any(fd == 0 for fd, _ in watch.poll(200 if gone else 1000)):
            watch.unregister(0)
            gone.append(time.monotonic())
        if gone and time.monotonic() - gone[0] > LINGER_SECONDS:
            tunnel.kill()
            tunnel.wait()
    return tunnel.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
