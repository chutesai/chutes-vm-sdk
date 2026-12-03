"""Publish a secret from a running job to its owner over the attested provisioning channel.

The job drops the value (e.g. a per-launch JupyterLab token) in the agent's job bridge directory
``/run/chutes-jobssh``; the guest's provisioning service returns it to the owner from
``GET /provision/owner-secrets`` and ``chutes connect`` prints it. Without the bridge nothing is
written.
"""

import os
import tempfile
from loguru import logger

_BRIDGE_DIR = "/run/chutes-jobssh"
_SECRETS_SUBDIR = "owner-secrets"
MAX_SECRET_BYTES = 4096


def _valid_secret_name(name: object) -> bool:
    """Identical to the guest's rule: no traversal, separators, hidden names or NULs."""
    return (
        isinstance(name, str)
        and bool(name)
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and not name.startswith(".")
        and "\x00" not in name
    )


def publish_owner_secret(name: str, value: str) -> bool:
    """Write ``value`` to ``<bridge>/owner-secrets/<name>`` (dir 0700, file 0600, atomic rename).

    Returns True when written, False (with a warning) when the bridge directory is absent, the name
    is unsafe, or the value exceeds the guest's read limit. Never raises for a missing bridge.
    """
    if not _valid_secret_name(name):
        logger.warning(
            f"owner secret name {name!r} is not a safe file name; not published"
        )
        return False
    if not isinstance(value, str):
        logger.warning(f"owner secret {name!r} must be a string; not published")
        return False
    payload = value.encode("utf-8")
    if len(payload) > MAX_SECRET_BYTES:
        logger.warning(
            f"owner secret {name!r} exceeds {MAX_SECRET_BYTES} bytes; not published"
        )
        return False
    if not os.path.isdir(_BRIDGE_DIR):
        logger.warning(
            f"owner-secrets channel unavailable: {_BRIDGE_DIR} is not a directory (this is not a "
            "Chutes job that declares a port); the secret was not published"
        )
        return False
    secrets_dir = os.path.join(_BRIDGE_DIR, _SECRETS_SUBDIR)
    os.makedirs(secrets_dir, mode=0o700, exist_ok=True)
    os.chmod(secrets_dir, 0o700)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{name}.", dir=secrets_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, os.path.join(secrets_dir, name))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return True
