"""The tunnel in user space: ssh to a verified machine through ``vms-tunnel``, without root.

``vms-tunnel`` (the ``tunnel/`` directory of this repository; the client's archives ship it in
``bin/``) is wireguard-go with its gVisor network stack. It needs no tun device, no root and no
kernel module, and carries one TCP connection to an address inside the tunnel on its standard input
and output: ssh runs it as a ``ProxyCommand``. Its file holds this side's private key and the
machine's public key, which the client read over the machine's attested channel after it verified
the machine, so the tunnel only comes up to that machine.

One ssh master connection (OpenSSH ``ControlMaster``) per verified session carries every later ssh
of ``vms exec``, ``vms cp`` and ``vms logs``: they share its one tunnel, run at once, and need no
new handshake. The master keeps no terminal or pipe of the command that started it. It ends once it is
idle for ``ControlPersist`` seconds; once its session has ended it takes no new command, and ends with
the last one that runs.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import shlex
import shutil
import stat
import subprocess  # nosec B404 - the user's own ssh client and this client's helper, fixed argv
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from chutes import cli_contract

HELPER = "vms-tunnel"
HELPER_ENV = "CHUTES_VMS_TUNNEL"
SCHEMA = "chutes.vms-tunnel.v1"
# The size of a packet inside the tunnel, for every WireGuard configuration this client writes. WireGuard
# adds up to 80 bytes, and a path may drop full-size packets: a GCP VPC carries 1460, and a machine behind a
# router's own tunnel as little as 1280 in all. The value also caps the TCP segments of both sides. Only IPv4
# runs inside, so it may be below 1280.
MTU = 1200
KEEPALIVE_SECONDS = 25
DIAL_SECONDS = 20
CONNECT_SECONDS = 30
# A Unix socket path is at most 104 bytes on macOS (108 on Linux), with its terminating NUL.
MAX_SOCKET_PATH = 100
MAX_LOG_READ = 4096
INSTALL_HINT = (
    "Install the self-contained client, which ships it: curl -fsSL https://vms.chutes.ai/install.sh "
    "| sh (or set CHUTES_VMS_TUNNEL to the vms-tunnel program)."
)
SSH_HINT = "Install OpenSSH's ssh client (Debian and Ubuntu: apt-get install openssh-client)."
# Host key types written into the pinned known_hosts file.
HOST_KEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)


def unavailable(message: str, hint: Optional[str] = None) -> cli_contract.CliError:
    return cli_contract.CliError(
        "tunnel_unavailable", message, exit_code=cli_contract.EXIT_ERROR, hint=hint
    )


def helper_path() -> str:
    """The ``vms-tunnel`` program: ``CHUTES_VMS_TUNNEL`` when set, else the one beside this
    client's Python (the archive's ``bin/``, or a virtual environment's), else on ``PATH``."""
    configured = os.environ.get(HELPER_ENV, "").strip()
    if configured:
        path = Path(configured)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise unavailable(f"{HELPER_ENV} is not the absolute path of an executable file.")
        return str(path)
    executable = Path(sys.executable).resolve()
    # A virtual environment's bin/ (its python is a link to the interpreter it was made from).
    candidates = [Path(sys.executable).absolute().parent / HELPER, executable.parent / HELPER]
    if len(executable.parents) > 2:
        # The archive: <root>/python/bin/python3.12 beside <root>/bin/vms-tunnel.
        candidates.insert(0, executable.parents[2] / "bin" / HELPER)
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    found = shutil.which(HELPER)
    if found:
        return found
    raise unavailable(f"{HELPER}, the client's tunnel in user space, is not installed.", INSTALL_HINT)


def ssh_path() -> str:
    found = shutil.which("ssh")
    if not found:
        raise unavailable("OpenSSH's ssh client is not installed.", SSH_HINT)
    return found


def keypair() -> tuple:
    """A new WireGuard key pair, ``(private, public)``, each base64 of 32 bytes."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    key = X25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(private).decode("ascii"), base64.b64encode(public).decode("ascii")


def public_key(private: str) -> str:
    """The WireGuard public key of ``private`` (base64)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    raw = base64.b64decode(private, validate=True)
    key = X25519PrivateKey.from_private_bytes(raw)
    return base64.b64encode(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")


def endpoint_text(host: str, port: int) -> str:
    """``HOST:PORT``, an IPv6 literal in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def write_private(path: Path, text: str) -> None:
    """``text`` into ``path`` (mode 0600), replacing it in one rename."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "w") as stream:
            stream.write(text)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def config_text(wg: dict) -> str:
    """The ``vms-tunnel`` file of a session's ``wg`` block."""
    return json.dumps(
        {
            "schema": SCHEMA,
            "private_key": wg["private_key"],
            "peer_public_key": wg["server_pubkey"],
            "endpoint": endpoint_text(wg["endpoint_host"], wg["endpoint_port"]),
            "address": wg["overlay_client_ip"],
            "allowed_ips": wg["overlay_cidr"],
            "mtu": MTU,
            "persistent_keepalive": KEEPALIVE_SECONDS,
        },
        separators=(",", ":"),
    ) + "\n"


def host_key_lines(host: str, port: int, keys) -> list:
    """The known_hosts lines of the attested host keys (``type base64`` each; anything else in a
    key is dropped and a key of another shape is skipped)."""
    spec = host if port == 22 else f"[{host}]:{port}"
    lines = []
    for key in keys or ():
        text = key.get("public_key") if isinstance(key, dict) else key
        parts = text.split() if isinstance(text, str) else []
        if len(parts) < 2 or parts[0] not in HOST_KEY_TYPES:
            continue
        try:
            base64.b64decode(parts[1], validate=True)
        except ValueError:
            continue
        lines.append(f"{spec} {parts[0]} {parts[1]}")
    return lines


def path_option(name: str, path) -> str:
    """``NAME=PATH`` for ssh's ``-o``, which splits a value at its spaces unless it is quoted."""
    text = str(path)
    return f'{name}="{text}"' if any(char.isspace() for char in text) else f"{name}={text}"


def proxy_command(helper: str, config: Path, address: str, port: int) -> str:
    """The ``ProxyCommand`` running ``vms-tunnel proxy`` (shell-quoted; ``%`` doubled, since ssh
    expands ``%`` tokens in it; ssh itself runs it as ``exec COMMAND`` with ``$SHELL``)."""
    words = [helper, "proxy", "--config", str(config), "--target", f"{address}:{port}",
             "--timeout", str(DIAL_SECONDS)]
    return shlex.join(words).replace("%", "%%")


class Paths:
    """A session's files: the tunnel file, the pinned known_hosts, the master's socket, its log
    and the lock that orders the session's set-up."""

    def __init__(self, directory: Path, key: str):
        self.directory = directory
        self.tunnel = directory / f"{key}.tunnel.json"
        self.known_hosts = directory / f"{key}.known_hosts"
        self.socket = directory / f"{key}.sock"
        self.log = directory / f"{key}.log"
        self.lock = directory / f"{key}.lock"
        if len(os.fsencode(str(self.socket))) > MAX_SOCKET_PATH:
            # Too deep for a socket: one under /tmp/vms-<uid> (owned by this user, mode 0700),
            # named by the path it stands for.
            import hashlib

            short = Path("/tmp") / f"vms-{os.getuid()}"  # nosec B108 - checked: owned, 0700, no link
            name = hashlib.sha256(os.fsencode(str(self.socket))).hexdigest()[:16]
            try:
                self.socket = private_directory(short) / f"{name}.sock"
            except (OSError, ValueError) as exc:
                raise unavailable(
                    f"The session directory {directory} is too deep for an ssh control socket, and "
                    f"{short} is not usable: {cli_contract._inert(exc)}",
                    "Set CHUTES_SESSION_DIR to a shorter directory you own (mode 0700).",
                ) from None

    def all(self) -> tuple:
        return (self.tunnel, self.known_hosts, self.socket, self.log)


@contextmanager
def locked(paths: Paths) -> Iterator[None]:
    """Hold the session's lock (one set-up at a time; others wait for it)."""
    descriptor = os.open(paths.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def write_files(session: dict, paths: Paths) -> None:
    """The session's tunnel file and pinned known_hosts file (both mode 0600)."""
    ssh = session["ssh"]
    lines = host_key_lines(session["wg"]["overlay_server_ip"], ssh["port"], ssh["host_keys"])
    if not lines:
        raise unavailable("The machine returned no attested SSH host key to pin.")
    write_private(paths.tunnel, config_text(session["wg"]))
    write_private(paths.known_hosts, "\n".join(lines) + "\n")


def ssh_options(session: dict, paths: Paths, helper: str, *, batch: bool = True) -> list:
    """ssh's options for the session: no user or system configuration, the attested host keys
    only, the session's identity only, and the tunnel as the ProxyCommand."""
    ssh, wg = session["ssh"], session["wg"]
    options = [
        "-F", "/dev/null",
        "-o", path_option("UserKnownHostsFile", paths.known_hosts),
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "CheckHostIP=no",
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-i", ssh["identity"],
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", f"ConnectTimeout={CONNECT_SECONDS}",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=4",
        "-o", "LogLevel=ERROR",
        "-o", path_option("ControlPath", paths.socket),
        "-o", f"ProxyCommand={proxy_command(helper, paths.tunnel, wg['overlay_server_ip'], ssh['port'])}",
        "-p", str(ssh["port"]),
    ]
    if batch:
        options += ["-o", "BatchMode=yes"]
    return options


def destination(session: dict) -> str:
    return f"{session['ssh']['user']}@{session['wg']['overlay_server_ip']}"


def _environment() -> dict:
    # ssh runs the ProxyCommand with $SHELL: a POSIX shell reads the quoting above.
    return {**os.environ, "SHELL": "/bin/sh"}


def master_alive(session: dict, paths: Paths) -> bool:
    """Whether the session's ssh master answers on its socket."""
    if not paths.socket.exists():
        return False
    argv = [ssh_path(), "-F", "/dev/null", "-o", path_option("ControlPath", paths.socket), "-O", "check", "--",
            destination(session)]
    completed = subprocess.run(  # nosec B603 - fixed argv
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=_environment(), timeout=15, check=False,
    )
    return completed.returncode == 0


def stop_master(session: dict, paths: Paths) -> None:
    """End the session's ssh master, if one runs (never raises): it takes no new command from now on, and what
    still runs over it (a long ``vms exec``, a shell) goes on to its own end."""
    try:
        if paths.socket.exists():
            subprocess.run(  # nosec B603 - fixed argv
                [ssh_path(), "-F", "/dev/null", "-o", path_option("ControlPath", paths.socket), "-O", "stop", "--",
                 destination(session)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=_environment(), timeout=15, check=False,
            )
    except (OSError, subprocess.SubprocessError, cli_contract.CliError, KeyError, TypeError):
        pass


def _log_tail(paths: Paths) -> str:
    try:
        with open(paths.log, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - MAX_LOG_READ))
            text = stream.read().decode("utf-8", "replace")
    except OSError:
        return ""
    lines = [line for line in text.splitlines() if line.strip()]
    return cli_contract._inert(lines[-1]) if lines else ""


def start_master(session: dict, paths: Paths, persist: int) -> None:
    """Start the session's ssh master (authenticated against the pinned host keys through the
    tunnel), detached: its output goes to the session's log, not to this command's."""
    helper = helper_path()
    argv = [ssh_path(), *ssh_options(session, paths, helper), "-o", "ControlMaster=yes",
            "-o", f"ControlPersist={max(1, int(persist))}", "-N", "-f", "--", destination(session)]
    descriptor = os.open(paths.log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        completed = subprocess.run(  # nosec B603 - fixed argv
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=descriptor,
            env=_environment(), start_new_session=True, timeout=CONNECT_SECONDS + DIAL_SECONDS + 15,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise unavailable("ssh did not reach the machine through the tunnel in time.") from None
    finally:
        os.close(descriptor)
    if completed.returncode != 0:
        detail = _log_tail(paths)
        raise unavailable(
            "ssh could not reach the verified machine through the tunnel"
            + (f": {detail}" if detail else ".")
        )


def ssh_argv(session: dict, paths: Paths, remote: Optional[str], *, tty: bool = False,
             stdin: bool = False, batch: bool = True) -> list:
    """The ssh command line of one remote command (``remote`` None: a login shell) through the
    session's master; without the master it connects through the same tunnel and pins."""
    argv = [ssh_path(), *ssh_options(session, paths, helper_path(), batch=batch),
            "-o", "ControlMaster=no"]
    argv.append("-tt" if tty else "-T")
    if not stdin:
        argv.append("-n")
    argv += ["--", destination(session)]
    if remote is not None:
        argv.append(remote)
    return argv


def run(argv: list, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, env=_environment(), check=False, **kwargs)  # nosec B603


def popen(argv: list, **kwargs) -> subprocess.Popen:
    return subprocess.Popen(argv, env=_environment(), **kwargs)  # nosec B603


def private_directory(path: Path) -> Path:
    """``path`` as a directory owned by this user with mode 0700 (made when missing)."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"{path} must be a directory owned by you with mode 0700.")
    return path
