"""Customer code must not run before the agent's exact private-mount acknowledgment."""
from __future__ import annotations
import json
import os
import stat
from pathlib import Path
from chutes.util.private_mounts import MountSessionV1, validate_mounts

READINESS = Path("/run/chutes-mounts/ready.json")


def _read_regular(path):
    if not path.is_absolute():
        raise RuntimeError("Mount readiness path must be absolute")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16384 or info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("Mount readiness is not an immutable agent-owned regular file")
            raw = os.read(file_fd, 16385)
            if len(raw) > 16384:
                raise RuntimeError("Mount readiness exceeds its bound")
            return json.loads(raw)
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)


def require_private_mounts(token_data, response):
    declarations = validate_mounts(token_data.get("mount_declarations") or [])
    sessions = [MountSessionV1.model_validate(value) for value in response.get("mount_sessions", [])]
    if not declarations:
        if sessions:
            raise RuntimeError("Validator supplied mounts outside the signed launch")
        return
    import hashlib
    from chutes.util.private_mounts import source_mount_manifest
    source = response.get("code")
    if not isinstance(source, str) or hashlib.sha256(source.encode()).hexdigest() != token_data.get("code_sha256"):
        raise RuntimeError("Private mount source digest changed")
    if source_mount_manifest(source, method=response.get("job_method")) != [d.model_dump() for d in declarations]:
        raise RuntimeError("Private mounts differ from the owner source manifest")
    names = {d.name: d for d in declarations}
    if len({s.name for s in sessions}) != len(sessions) or any(s.name not in names for s in sessions):
        raise RuntimeError("Validator changed the signed mount selection")
    if not {d.name for d in declarations if d.required}.issubset({s.name for s in sessions}):
        raise RuntimeError("Required private mount session is missing")
    for session in sessions:
        declaration = names[session.name]
        if (session.volume_id, session.path, session.mode, session.custody_policy_id) != (declaration.volume_id, declaration.path, declaration.mode, declaration.custody_policy_id):
            raise RuntimeError("Private mount session differs from the signed launch")
    expected = {"config_id": token_data["sub"], "instance_id": response["instance_id"], "mounts": [{"name": s.name, "mount_session_id": s.mount_session_id, "path": s.path, "volume_id": s.volume_id, "mode": s.mode} for s in sessions]}
    if _read_regular(READINESS) != expected:
        raise RuntimeError("Required private mounts are not ready for this placement")
