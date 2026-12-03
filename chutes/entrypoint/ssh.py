import os
import pwd
import re
import stat
import subprocess
import tempfile
from loguru import logger

# A Container-kind image runs the runtime bundle's SDK (/chutes/python) and its static OpenSSH, so
# the job sshd needs nothing from the base image; a chute image keeps the image's own OpenSSH.
BUNDLE_PYTHON = "/chutes/python"
BUNDLE_OPENSSH = {
    "sshd": "/chutes/sbin/sshd",
    "sftp_server": "/chutes/libexec/sftp-server",
    "ssh_keygen": "/chutes/bin/ssh-keygen",
}
IMAGE_OPENSSH = {
    "sshd": "/usr/sbin/sshd",
    "sftp_server": "/usr/lib/openssh/sftp-server",
    "ssh_keygen": "ssh-keygen",
}


def _bundle_runtime(module_path: str = __file__) -> bool:
    """True when this SDK runs from the runtime bundle (``/chutes/python``)."""
    return os.path.realpath(module_path).startswith(BUNDLE_PYTHON + "/")


def _openssh() -> dict[str, str]:
    """The OpenSSH programs of the job sshd: the bundle's under the bundle, else the image's."""
    return BUNDLE_OPENSSH if _bundle_runtime() else IMAGE_OPENSSH

# The agent's guest<->container bridge for owner-connect SSH (@chute.job(ssh=True)): the harness
# writes its host keys here (the owner pins them over the attested channel) and chutes-provision
# writes the owner's authorized_keys. Without it, both live in the private state directory.
_JOBSSH_DIR = "/run/chutes-jobssh"
# sshd's own files live in a private 0700 directory, never directly in the shared /tmp (another
# container user could plant symlinks there): /run/chutes-ssh when possible, else mkdtemp.
STATE_DIR = "/run/chutes-ssh"
_USER_TMP = "/tmp"
_SAFE_PATH_COMPONENT = re.compile(
    r"^/(?:[A-Za-z0-9._+@%=-]+(?:/[A-Za-z0-9._+@%=-]+)*)?$"
)
# The PATH ssh-keygen and sshd get when the container's PATH is not a safe image PATH: the PATH an
# OCI runtime (podman, Docker) gives a container whose image sets none.
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# The image's PATH and TZ, read at import, before `chutes run` installs launch-answer entries
# (which may be named PATH or TZ) in os.environ.
_IMAGE_ENVIRONMENT = {
    name: os.environ[name] for name in ("PATH", "TZ") if name in os.environ
}


def _spawn_environment(image_path: str | None, *, sshd: bool = False) -> dict[str, str]:
    """The whole environment of the job's ssh-keygen (``sshd=False``) or sshd: an allow-list.

    os.environ holds launch secrets by now and the job's UID can read a child's /proc/<pid>/environ,
    so a child gets only PATH (the image's, else the default) and sshd also the image's TZ, which
    OpenSSH copies into each session.
    """
    env = {"PATH": image_path or _DEFAULT_PATH}
    if sshd and "TZ" in _IMAGE_ENVIRONMENT:
        env["TZ"] = _IMAGE_ENVIRONMENT["TZ"]
    return env


def _key_dir() -> str | None:
    """The agent's bridge when it is mounted, else None (the private state directory)."""
    return _JOBSSH_DIR if os.path.isdir(_JOBSSH_DIR) else None


def _private_dir(path: str) -> bool:
    """``path`` is (or is now) a real directory owned by this user, closed to group and others."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return False
    info = os.lstat(path)
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and not stat.S_IMODE(info.st_mode) & 0o077
    )


def _is_root() -> bool:
    return os.getuid() == 0


def _state_dir() -> str:
    """The private directory of this sshd's files (see :data:`STATE_DIR`)."""
    if _private_dir(STATE_DIR):
        return STATE_DIR
    parent = os.path.dirname(STATE_DIR) if _is_root() else _USER_TMP
    return tempfile.mkdtemp(prefix=os.path.basename(STATE_DIR) + "-", dir=parent)


def _write_private(directory: str, name: str, text: str) -> str:
    """Write ``directory/name`` as a new mode-0600 file renamed into place, so an existing name
    (even a symlink) is replaced, never followed. Returns the path."""
    path = os.path.join(directory, name)
    fd, temporary = tempfile.mkstemp(prefix=f".{name}.", dir=directory)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise
    return path


def _validated_image_path(value: str | None) -> str | None:
    """Return a PATH that is safe to embed as one OpenSSH ``SetEnv`` token."""
    if not value:
        return None
    components = value.split(":")
    if any(
        not component or not _SAFE_PATH_COMPONENT.fullmatch(component)
        for component in components
    ):
        return None
    return value


def _sshd_config(
    key_dir: str,
    uid: int,
    image_path: str | None = None,
    sftp_server: str | None = None,
    state_dir: str | None = None,
) -> str:
    """The job sshd's config; its pid file is in ``state_dir`` (default ``key_dir``)."""
    sftp_server = sftp_server or _openssh()["sftp_server"]
    state_dir = state_dir or key_dir
    config = f"""
Port 2202
ListenAddress 0.0.0.0
HostKey {key_dir}/ssh_host_rsa_key
HostKey {key_dir}/ssh_host_ecdsa_key
HostKey {key_dir}/ssh_host_ed25519_key
AuthorizedKeysFile {key_dir}/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM no
X11Forwarding no
PrintMotd no
AcceptEnv LANG LC_*
{f"SetEnv PATH={image_path}" if image_path else ""}
Subsystem sftp {sftp_server}
PidFile {state_dir}/sshd.pid
# The bridge dir is agent-created (shared mount) and authorized_keys is written by chutes-provision
# (root), so the file/dir ownership won't match the connecting user; the TEE filesystem is not
# host-accessible, so relaxing StrictModes here does not expose anything to the untrusted host.
StrictModes no
"""
    return config if uid != 0 else f"{config}\nPermitRootLogin prohibit-password"


async def setup_ssh_access(ssh_public_key=None):
    """Start the job sshd on :2202 for an @chute.job(ssh=True) job.

    Keys live in the agent's bridge when it is mounted, so the owner pins the keys this sshd serves.
    A key passed with `chutes jobs run --ssh` is appended unless the agent manages authorized_keys.
    Returns the sshd Popen handle, or None on failure.
    """
    try:
        uid = os.getuid()
        username = pwd.getpwuid(uid).pw_name
        openssh = _openssh()
        state_dir = _state_dir()
        key_dir = _key_dir() or state_dir
        image_path = _validated_image_path(_IMAGE_ENVIRONMENT.get("PATH"))
        if not image_path:
            logger.warning(
                "Container PATH is unsafe for sshd SetEnv; using the OpenSSH default"
            )
        os.makedirs(key_dir, exist_ok=True)
        logger.info(
            f"Setting up SSH access for user: {username} (uid: {uid}); host-key dir: {key_dir}"
        )

        # Host keys are generated inside the TEE (only missing ones), never baked into the image.
        for keytype in ("rsa", "ecdsa", "ed25519"):
            key_path = os.path.join(key_dir, f"ssh_host_{keytype}_key")
            if not os.path.exists(key_path):
                subprocess.run(
                    [openssh["ssh_keygen"], "-t", keytype, "-f", key_path, "-N", ""],
                    check=True,
                    env=_spawn_environment(image_path),
                )

        authorized_keys_path = os.path.join(key_dir, "authorized_keys")
        managed_keys = os.environ.get("CHUTES_SSH_AUTHORIZED_KEYS_MANAGED") == "1"
        if managed_keys:
            # The measured agent installs the signed initial key, or an empty file for later
            # owner provisioning. Its inode is mounted read-only: never append or chmod it.
            info = os.stat(authorized_keys_path, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError("managed SSH authorized_keys must be a regular file")
        elif ssh_public_key:
            with open(authorized_keys_path, "a") as f:
                f.write(f"{ssh_public_key}\n")
            os.chmod(authorized_keys_path, 0o644)
        elif not os.path.exists(authorized_keys_path):
            # Empty until chutes-provision adds the owner's key (`chutes ssh`); sshd starts
            # without one.
            open(authorized_keys_path, "a").close()
            os.chmod(authorized_keys_path, 0o644)

        sshd_config_path = _write_private(
            state_dir,
            "sshd_config",
            _sshd_config(key_dir, uid, image_path, openssh["sftp_server"], state_dir),
        )

        proc = subprocess.Popen(
            [openssh["sshd"], "-D", "-f", sshd_config_path],
            env=_spawn_environment(image_path, sshd=True),
        )
        logger.info(
            f"SSH server started on :2202 for user {username} "
            f"(host keys + authorized_keys in {key_dir})"
        )
        return proc

    except Exception as e:
        logger.error(f"Failed to setup SSH access: {e}")
        return None
