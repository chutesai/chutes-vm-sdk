"""The verified-session cache: one verification of a container serves the ``vms exec``, ``vms cp``
and ``vms logs`` calls that follow it for a short while.

A session is what a verification produced: the machine's attested WireGuard key and SSH host keys,
read over its attested channel after every check passed, this client's WireGuard key for the
tunnel peer the machine granted, and the SSH identity the machine holds. It is kept in
``$CHUTES_SESSION_DIR/<profile>/`` (default ``~/.chutes/sessions``; directories mode 0700, files
mode 0600) and used only while all of this holds:

- it is younger than ``CHUTES_VMS_SESSION_TTL`` seconds (default 600, at most 600; 0 turns the cache
  off) and its connection token has more than a minute left;
- it was made by this client version, for this profile, account and key, for this job, with the
  same trust file (its SHA-256) and the same SSH identity;
- the website still names the container running (on the same server, when it names one).

Anything else, or a session whose ssh master no longer reaches the machine, removes the session and
verifies again. At most 32 sessions are kept per profile; expired ones are removed whenever one is
saved. ``--fresh`` on a command verifies again whatever the cache holds.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from pathlib import Path
from typing import Optional

from chutes.entrypoint import vms_tunnel

SCHEMA = "chutes.vms-session.v1"
DIR_ENV = "CHUTES_SESSION_DIR"
TTL_ENV = "CHUTES_VMS_SESSION_TTL"
MAX_TTL = 600
# A session with less than this left on its connection token is not used.
MIN_REMAINING = 60
MAX_SESSIONS = 32
MAX_FILE = 64 * 1024
# Clock steps this large backwards make a session's age unknown: it is not used.
MAX_SKEW = 120


def ttl() -> int:
    """``CHUTES_VMS_SESSION_TTL`` in seconds (0 to 600), default 600."""
    raw = os.environ.get(TTL_ENV, "").strip()
    if not raw:
        return MAX_TTL
    try:
        value = int(raw)
    except ValueError:
        return MAX_TTL
    return max(0, min(MAX_TTL, value))


def base_directory() -> Path:
    configured = os.environ.get(DIR_ENV, "").strip()
    return Path(configured) if configured else Path.home() / ".chutes" / "sessions"


def directory(profile: str) -> Path:
    """The profile's session directory, owned by this user with mode 0700 (made when missing)."""
    base = vms_tunnel.private_directory(base_directory())
    return vms_tunnel.private_directory(base / profile)


def session_key(profile: str, job_id: str) -> str:
    return hashlib.sha256(f"{profile}\x00{job_id}".encode()).hexdigest()[:16]


def paths(profile: str, job_id: str) -> vms_tunnel.Paths:
    return vms_tunnel.Paths(directory(profile), session_key(profile, job_id))


def file_sha256(path) -> Optional[str]:
    try:
        with open(path, "rb") as stream:
            return hashlib.sha256(stream.read()).hexdigest()
    except OSError:
        return None


# ``trust_sha256`` of a session whose machine was verified against the site's signed catalog.
PUBLISHED = "published"


def binding(*, profile: str, owner_id: str, key_id: Optional[str], job_id: str, trust_file: Optional[str],
            identity_public: str, client_version: str) -> dict:
    """What a session must have been made with to be used now. ``trust_file`` None: the published
    reference of a container on a GPU machine (``vms_access.connect``)."""
    return {
        "client_version": client_version,
        "profile": profile,
        "owner_id": owner_id,
        "key_id": key_id,
        "job_id": job_id,
        "trust_sha256": PUBLISHED if trust_file is None else file_sha256(trust_file),
        "identity_sha256": hashlib.sha256(identity_public.strip().encode()).hexdigest(),
    }


def _session_file(found: vms_tunnel.Paths) -> Path:
    return found.directory / (found.tunnel.name.split(".", 1)[0] + ".json")


def _read(path: Path) -> Optional[dict]:
    """The session file at ``path``: a regular file owned by this user, mode 0600, at most 64 KiB,
    one JSON object of this schema; else None."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return None
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) and value.get("schema") == SCHEMA else None


def usable(session: Optional[dict], expected: dict, *, server_id: Optional[str], now: float) -> bool:
    """Whether ``session`` may be used now for ``expected`` (:func:`binding`) on ``server_id``."""
    if not isinstance(session, dict):
        return False
    created, expires = session.get("created_at"), session.get("expires_at")
    if not isinstance(created, (int, float)) or not isinstance(expires, (int, float)):
        return False
    limit = ttl()
    if limit <= 0 or created > now + MAX_SKEW or now - created > limit:
        return False
    if expires - now < MIN_REMAINING:
        return False
    if session.get("binding") != expected or expected.get("trust_sha256") is None:
        return False
    # The server the website names now, when it names one (else the pinned keys stand for it).
    return server_id is None or session.get("server_id") == server_id


def load(profile: str, job_id: str, expected: dict, *, server_id: Optional[str]) -> Optional[dict]:
    """The cached session of ``job_id`` when it may be used (:func:`usable`); else the cached
    session, if any, is removed and None returned."""
    found = paths(profile, job_id)
    session = _read(_session_file(found))
    if usable(session, expected, server_id=server_id, now=time.time()):
        return session
    if session is not None or _session_file(found).exists():
        remove(profile, job_id, session)
    return None


def expiry(now: float, token_exp: Optional[int]) -> float:
    """When a session made now ends: the cache's time limit, or earlier when the connection token
    (the machine's peer lives as long as its token) expires first."""
    end = now + ttl()
    if token_exp is not None:
        end = min(end, float(token_exp) - 30)
    return end


def save(profile: str, job_id: str, session: dict) -> None:
    """Keep ``session`` (mode 0600), then remove expired sessions and the oldest beyond 32."""
    found = paths(profile, job_id)
    session = {**session, "schema": SCHEMA}
    vms_tunnel.write_private(_session_file(found), json.dumps(session, separators=(",", ":")) + "\n")
    prune(profile, keep=_session_file(found).name)


def remove(profile: str, job_id: str, session: Optional[dict] = None) -> None:
    """Remove the session of ``job_id``: its ssh master, its files."""
    found = paths(profile, job_id)
    _remove_files(found, session or _read(_session_file(found)))


def _remove_files(found: vms_tunnel.Paths, session: Optional[dict]) -> None:
    if isinstance(session, dict):
        try:
            vms_tunnel.stop_master(session, found)
        except Exception:  # noqa: BLE001 - removal goes on
            pass
    for path in (*found.all(), _session_file(found)):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def prune(profile: str, keep: Optional[str] = None) -> int:
    """Remove the profile's expired sessions and the oldest beyond ``MAX_SESSIONS``; returns how
    many were removed."""
    folder = directory(profile)
    now, entries = time.time(), []
    for path in folder.glob("*.json"):
        if path.name.count(".") != 1:
            continue
        session = _read(path)
        created = session.get("created_at") if isinstance(session, dict) else None
        expires = session.get("expires_at") if isinstance(session, dict) else None
        entries.append((path, session, created if isinstance(created, (int, float)) else 0.0,
                        expires if isinstance(expires, (int, float)) else 0.0))
    removed = 0
    entries.sort(key=lambda entry: entry[2], reverse=True)
    for index, (path, session, created, expires) in enumerate(entries):
        expired = expires <= now or now - created > MAX_TTL
        if path.name != keep and (expired or index >= MAX_SESSIONS):
            _remove_files(vms_tunnel.Paths(folder, path.name.split(".", 1)[0]), session)
            removed += 1
    return removed
