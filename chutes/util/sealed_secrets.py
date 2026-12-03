"""Read only the signed launch's selected secret names from the managed mount."""
import os
import re
import stat
import hashlib


def verify_private_source(code, launch):
    expected = launch.get("code_sha256")
    if expected is None:
        if launch.get("custody_context") or launch.get("mount_declarations"):
            raise RuntimeError("private launch is missing its signed source identity")
        return
    if not isinstance(code, str) or hashlib.sha256(code.encode("utf-8")).hexdigest() != expected:
        raise RuntimeError("workload source differs from signed launch code identity")


def install_sealed_secrets(context, *, directory=None):
    directory = directory or os.environ.get("CHUTES_SEALED_SECRETS_DIR")
    if not directory:
        raise RuntimeError("sealed secret mount is unavailable")
    records = context.get("secrets")
    if (not isinstance(records, list) or len(records) > 128
            or sorted(item["secret_id"] for item in records) != sorted(context["sealed_secret_ids"])):
        raise RuntimeError("invalid sealed secret selection")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    values = {}
    try:
        for item in records:
            name = item["name"]
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name) or name in values:
                raise RuntimeError("invalid sealed secret name")
            source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(source, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077 or not 1 <= info.st_size <= 65536:
                    raise RuntimeError("unsafe sealed secret file")
                raw = stream.read(65537)
                if len(raw) != info.st_size or b"\x00" in raw:
                    raise RuntimeError("invalid sealed secret value")
                values[name] = raw.decode("utf-8")
        # No partial environment mutation on a malformed/missing secret.
        os.environ.update(values)
    finally:
        os.close(fd)
