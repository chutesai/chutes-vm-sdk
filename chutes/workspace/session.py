"""One run of a workspace: checks, restore or genesis, saves (driven by ``Job.run``).

Before user code, the binding and the launch answer's release must agree, then the self-test, the
key, the path checks and the restore of the head (the image's ``/app/workspace`` only for a
workspace with no save yet) run; any failure ends the job with ``workspace_<code>`` and user code
never runs. While the job runs, a dedicated thread saves on the interval when the tree changed
(blocking user code cannot stop it). At the end one bounded final save runs (20 s on a stop signal,
300 s at job end) when the tree changed since the last commit. Logs carry fixed outcome codes only,
never a key, token, URL or signature.
"""

import asyncio
import errno
import hashlib
import os
import random
import shutil
import signal
import tarfile
import threading
import time

from loguru import logger

from chutes.workspace import BINDING_KEY, RELEASE_KEY, RESTRICTED_LAUNCH
from chutes.workspace import archive
from chutes.workspace.archive import ArchiveFailure, Layout
from chutes.workspace.envelope import (
    MANIFEST_MAX_BYTES,
    MAX_INCARNATION,
    STATEMENT_MAX_BYTES,
    WORKSPACE,
    Decoder,
    Encoder,
    RestoreFailed,
    Sealer,
    StateFailure,
    Transport,
    attempt_keys,
    framing,
    header,
    open_manifest,
    open_statement,
    parse_key,
    part_records,
    seal_manifest,
    selftest,
    sign_statement,
    verify_key,
)
from chutes.workspace.transport import (
    HTTP_SECONDS,
    RANGE,
    CredentialEnded,
    Refused,
    StateClient,
    Storage,
    canonical_uuid,
    object_path,
    valid_origin,
    valid_token,
)

FINAL_STOP_SECONDS = 20
FINAL_END_SECONDS = 300
RESTORE_SECONDS = 15 * 60
TRANSPORT_RETRY_SECONDS = 15
RETRY_SECONDS = 120
MAX_INTERVAL = 3600
# Durations below are multiplied by this (a test seam; 1 in production).
TIME_SCALE = 1.0
RELEASE_ERRORS = frozenset(
    {
        "disabled",
        "binding_invalid",
        "restricted_launch",
        "custody_mode_conflict",
        "key_missing",
        "key_invalid",
        "token_missing",
    }
)
BODY_KEYS = frozenset(
    {"parts", "tar_sha256", "tar_bytes", "restore_space_bytes", "workspace", "incarnation", "created_at"}
)
_ABSENT = object()


class WorkspaceFailed(Exception):
    """The run cannot use its workspace; ``detail`` is the job's fixed error."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.detail = code if code.startswith("workspace_") else f"workspace_{code}"


class Stopped(Exception):
    """The attempt (or the restore) was stopped or ran past its deadline."""


class Unusable(Exception):
    """A local filesystem failure during a restore: the path is unusable, not the save."""


def log(outcome, status="none"):
    logger.info("workspace outcome={} http_status={}", outcome, status)


def free_bytes(path):
    """Free bytes on the workspace's filesystem (tests replace this)."""
    return shutil.disk_usage(path).free


def connect(origin, token):
    """The website client and the object store of one run (tests replace this)."""
    return StateClient(origin, token), Storage()


def default_layout():
    """/app in the image (tests replace this)."""
    return Layout()


def _now():
    """Monotonic time in unscaled seconds."""
    return time.monotonic() / TIME_SCALE


def _sleep(seconds):
    time.sleep(seconds * TIME_SCALE)


def _jitter(delay):
    return random.uniform(0, min(5, delay / 4))


# --- Binding and release -------------------------------------------------------


def parse_binding(value):
    """``job_args._workspace``: exactly ``{v: 1, workspace_id, run, origin}``."""
    if not (
        isinstance(value, dict)
        and set(value) == {"v", "workspace_id", "run", "origin"}
        and type(value["v"]) is int
        and value["v"] == 1
        and canonical_uuid(value["workspace_id"])
        and type(value["run"]) is int
        and 1 <= value["run"] <= MAX_INCARNATION
        and valid_origin(value["origin"])
    ):
        raise WorkspaceFailed("binding_invalid")
    return value


def parse_release(binding, release):
    """The launch answer's ``workspace`` for this binding: (key value, token).

    A release names exactly the binding's workspace and run; an ``error``
    release, a restricted launch or any other shape fails closed without a
    report (no usable token).
    """
    if isinstance(release, str) and release == RESTRICTED_LAUNCH:
        raise WorkspaceFailed("restricted_launch")
    shapes = ({"v", "workspace_id", "run", "error"}, {"v", "workspace_id", "run", "key", "token"})
    if not (
        isinstance(release, dict)
        and set(release) in shapes
        and type(release["v"]) is int
        and release["v"] == 1
    ):
        raise WorkspaceFailed("release_invalid")
    if not (
        isinstance(release["workspace_id"], str)
        and release["workspace_id"] == binding["workspace_id"]
        and type(release["run"]) is int
        and release["run"] == binding["run"]
    ):
        raise WorkspaceFailed("release_mismatch")
    if "error" in release:
        error = release["error"]
        raise WorkspaceFailed(error if isinstance(error, str) and error in RELEASE_ERRORS else "release_invalid")
    if not valid_token(release["token"]):
        raise WorkspaceFailed("release_invalid")
    return release["key"], release["token"]


# --- Checkpoint ----------------------------------------------------------------


def _outcome(result, **fields):
    return {"result": result, **fields}


class Checkpointer:
    """Writes one attempt at a time; owns this run's head."""

    def __init__(
        self,
        client,
        storage,
        key,
        sid,
        run,
        layout,
        max_bytes,
        *,
        head=None,
        selftest_result=None,
        write_records=None,
        clock=time.monotonic,
        wall=time.time,
        sleep=time.sleep,
    ):
        self.client, self.storage, self.key = client, storage, key
        self.selftest = selftest_result or {"passed": True, "cryptography": "unknown"}
        self.sid, self.run, self.layout = bytes.fromhex(sid), run, layout
        self.max_bytes, self.head = max_bytes, head
        self.write_records = write_records
        self.clock, self.wall, self.sleep = clock, wall, sleep
        self.busy = threading.Lock()  # one attempt at a time, across threads
        self.unconfirmed = None  # a commit whose reply was lost

    def _skipped(self, reason, need=None, free=None, limit=None):
        try:
            self.client.call(
                "checkpoint_skipped",
                reason=reason,
                need_bytes=need,
                free_bytes=free,
                limit_bytes=limit,
            )
        except (Refused, Transport):
            pass
        log(f"checkpoint_skipped_{reason}")
        return _outcome("skipped", code=reason)

    @staticmethod
    def _deadline(deadline):
        """``deadline`` as a callable: None, a clock time, or a callable giving either.

        A callable deadline may move earlier while the attempt runs (a Stop
        during the job-end save); every step reads it afresh.
        """
        return deadline if callable(deadline) else (lambda: deadline)

    def _limits(self, deadline, stop):
        at = self._deadline(deadline)

        def check():
            end = at()
            if (stop is not None and stop.is_set()) or (end is not None and self.clock() >= end):
                raise Stopped

        def remaining(cap):
            end = at()
            if end is None:
                return cap
            left = end - self.clock()
            if left <= 0:
                raise Stopped
            return min(cap, max(1, left))

        return check, remaining

    def _acquire(self, deadline, stop):
        at = self._deadline(deadline)
        while True:
            end = at()
            if stop is not None and stop.is_set():
                return False
            if end is None and stop is None:
                return self.busy.acquire()
            wait = 0.05 if end is None else min(0.05, end - self.clock())
            if wait <= 0:
                return self.busy.acquire(blocking=False)
            if self.busy.acquire(timeout=wait):
                return True

    def attempt(
        self,
        *,
        request_id=None,
        fingerprint_before=None,
        deadline=None,
        stop=None,
        final=False,
    ):
        """One attempt; returns an outcome dict and never raises for a save.

        ``result``: committed, skipped, refused (a listed /state code), failed,
        ended (credential gone) or stopped. ``deadline`` is a clock time or a
        callable giving one (None: unbounded).
        """
        if not self._acquire(deadline, stop):
            return _outcome("stopped")
        try:
            return self._attempt(request_id, fingerprint_before, deadline, stop, final)
        finally:
            self.busy.release()

    def _attempt(self, request_id, fingerprint_before, deadline, stop, final):
        check, remaining = self._limits(deadline, stop)
        try:
            check()
            try:
                if not os.path.isdir(self.layout.workspace) or os.path.islink(self.layout.workspace):
                    return self._skipped("unreadable_files")
                bound = archive.deflate_bound(archive.tar_bound(self.layout.workspace))
            except OSError:
                return self._skipped("unreadable_files")
            records, sizes = archive.layout_parts(bound, self.write_records)
            manifest_bytes = archive.manifest_bound(len(sizes)) if sizes else 0
            declared = sum(sizes) + manifest_bytes if sizes else framing(bound)
            if sizes is None or declared > self.max_bytes:
                return self._skipped("too_large", need=declared, limit=self.max_bytes)
            return self._upload(
                records, sizes, manifest_bytes, request_id, final, check, remaining, fingerprint_before
            )
        except Stopped:
            log("checkpoint_stopped")
            return _outcome("stopped")
        except CredentialEnded:
            log("credential_ended", 401)
            return _outcome("ended")

    def _upload(self, records, sizes, manifest_bytes, request_id, final, check, remaining, fingerprint_before):
        parent = self.head
        fields = {
            "parent_seq": parent[0] if parent else None,
            "parent_statement_sha256": parent[1] if parent else None,
            "parts": [{"index": i, "bytes": size} for i, size in enumerate(sizes)],
            "manifest_bytes": manifest_bytes,
            "request_id": request_id,
            "final": bool(final),
        }
        try:
            begun = self.client.call("begin", **fields)
        except Refused as exc:
            if exc.code == "head_mismatch" and self._adopt():
                return _outcome("failed", code="head_adopted")
            log(exc.code, exc.status)
            return _outcome("refused", code=exc.code, retry_after=exc.retry_after)
        except Transport as exc:
            log(exc.reason)
            return _outcome("failed", code=exc.reason)
        started = self.clock()
        seq = begun["seq"]
        try:
            sha, c_generation = self._write(begun, sizes, records, check, remaining)
        except CredentialEnded:
            raise
        except Exception as exc:  # Abort the attempt whatever went wrong.
            self._abort(seq)
            if isinstance(exc, Stopped):
                raise
            if isinstance(exc, ArchiveFailure):
                return self._skipped("unreadable_files")
            code = exc.reason if isinstance(exc, StateFailure) else "write_failed"
            log(f"attempt_{code}")
            return _outcome("failed", code=code, seq=seq)
        seconds = self.clock() - started
        check()
        try:
            self._commit(seq, c_generation, sha, remaining)
        except Refused as exc:
            log(exc.code, exc.status)
            return _outcome("failed", code=exc.code, seq=seq)
        except Transport as exc:
            log(f"commit_{exc.reason}")
            return _outcome("failed", code="commit_unconfirmed", seq=seq)
        self.head = (seq, sha)
        log("committed")
        return _outcome("committed", seq=seq, seconds=seconds, fingerprint=fingerprint_before)

    def _commit(self, seq, generation, sha, remaining):
        self.unconfirmed = (seq, sha)
        for retry in range(3):
            try:
                self.client.call("commit", seq=seq, c_generation=generation)
                self.unconfirmed = None
                return
            except Transport:
                if retry == 2:
                    raise
                self.sleep(min(2.0, remaining(2)))

    def _adopt(self):
        """After a lost commit reply, take the website's head if it is ours."""
        if self.unconfirmed is None:
            return False
        try:
            described = self.client.call("describe", selftest=self.selftest)
        except (Refused, Transport):
            return False
        head = described.get("head")
        if head and (head["seq"], head["statement_sha256"]) == self.unconfirmed:
            self.head, self.unconfirmed = self.unconfirmed, None
            log("head_adopted")
            return True
        return False

    def _abort(self, seq):
        try:
            self.client.call("abort", seq=seq)
        except (Refused, Transport, CredentialEnded):
            pass

    def _write(self, begun, sizes, records, check, remaining):
        layout, sid, seq = self.layout, self.sid, begun["seq"]
        expected = WORKSPACE.prefix(sid.hex(), seq)
        urls = begun["parts"]
        if (
            len(urls) != len(sizes)
            or any(
                int(RANGE.fullmatch(part["headers"]["x-goog-content-length-range"]).group(1)) != size
                or object_path(part["url"]) != f"{expected}p{part['index']:04d}"
                for part, size in zip(urls, sizes, strict=True)
            )
            or object_path(begun["m"]["url"]) != expected + "m"
            or object_path(begun["c"]["url"]) != expected + "c"
        ):
            raise Transport("begin_invalid")
        salt = os.urandom(32)
        k_part, k_man = attempt_keys(WORKSPACE, self.key, salt, sid, seq)

        def emit(index, data):
            if index >= len(urls) or len(data) > sizes[index]:
                raise Transport("declared_size_exceeded")
            check()
            part = urls[index]
            return self.storage.put(
                part["url"], part["headers"], data, timeout=remaining(HTTP_SECONDS * 10)
            )

        encoder = Encoder(WORKSPACE, k_part, sid, seq, records, len(sizes), emit, check)
        stats = {"files": 0, "bytes": 0, "special": 0}
        with tarfile.open(fileobj=encoder, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            archive.add_tree(
                tar,
                layout.workspace,
                stats,
                link_entry=archive.place_link(str(layout.workspace)),
                longest=archive.longest_name(layout),
            )
        encoder.close()
        created = int(self.wall())
        body = {
            "parts": [
                {
                    key: part[key]
                    for key in ("index", "plaintext_bytes", "ciphertext_bytes", "ciphertext_sha256")
                }
                for part in encoder.parts
            ],
            "tar_sha256": encoder.tar.hexdigest(),
            "tar_bytes": encoder.tar_bytes,
            "restore_space_bytes": stats["bytes"],
            "workspace": dict(stats),
            "incarnation": self.run,
            "created_at": created,
        }
        manifest = seal_manifest(k_man, header(sid, seq, salt, self.head), body)
        manifest_limit = int(RANGE.fullmatch(begun["m"]["headers"]["x-goog-content-length-range"]).group(1))
        if len(manifest) > manifest_limit:
            raise Transport("declared_size_exceeded")
        check()
        m_generation = self.storage.put(
            begun["m"]["url"], begun["m"]["headers"], manifest, timeout=remaining(HTTP_SECONDS)
        )
        parent = self.head
        statement = {
            "v": 1,
            "sid": sid.hex(),
            "seq": seq,
            "parent_seq": parent[0] if parent else None,
            "parent_statement_sha256": parent[1] if parent else None,
            "manifest": {
                "sha256": hashlib.sha256(manifest).hexdigest(),
                "bytes": len(manifest),
                "generation": m_generation,
            },
            "parts": [
                {
                    "index": part["index"],
                    "sha256": part["ciphertext_sha256"],
                    "bytes": part["ciphertext_bytes"],
                    "generation": part["generation"],
                }
                for part in encoder.parts
            ],
            "incarnation": self.run,
            "created_at": created,
        }
        c = sign_statement(WORKSPACE, self.key, statement)
        c_limit = int(RANGE.fullmatch(begun["c"]["headers"]["x-goog-content-length-range"]).group(1))
        if len(c) > min(c_limit, STATEMENT_MAX_BYTES):
            raise Transport("declared_size_exceeded")
        check()
        c_generation = self.storage.put(
            begun["c"]["url"], begun["c"]["headers"], c, timeout=remaining(HTTP_SECONDS)
        )
        return hashlib.sha256(c).hexdigest(), c_generation


# --- Restore -------------------------------------------------------------------


def _expect(condition, reason="format_invalid"):
    if not condition:
        raise RestoreFailed(reason)


def _read_upto(stream, limit):
    data = bytearray()
    while len(data) < limit:
        try:
            chunk = stream.read(limit - len(data))
        except (OSError, ValueError):
            raise Transport() from None
        if not chunk:
            break
        data += chunk
    return bytes(data)


def _small(storage, url, limit):
    stream = storage.get(url)
    try:
        data = _read_upto(stream, limit + 1)
    finally:
        stream.close()
    if len(data) > limit:
        raise RestoreFailed("digest_mismatch")
    return data


def restore(described, storage, key, layout, stop=None):
    """Restore ``described``'s head into ``layout`` before user code runs.

    Returns (seq, statement_sha256). Raises RestoreFailed (report it, end the
    job), Transport (retry with fresh URLs), Unusable (a local filesystem
    failure: the save itself is not at fault) or Stopped (``stop`` was set:
    a Stop during the restore). Nothing is renamed into the layout before
    every check passes.
    """

    def check():
        if stop is not None and stop.is_set():
            raise Stopped

    head, sid = described["head"], bytes.fromhex(described["sid"])
    seq = head["seq"]
    prefix = WORKSPACE.prefix(sid.hex(), seq)
    _expect(
        object_path(head["c"]["url"]) == prefix + "c"
        and object_path(head["m"]["url"]) == prefix + "m"
        and all(
            object_path(part["url"]) == f"{prefix}p{part['index']:04d}" for part in head["parts"]
        )
    )
    # 1. The commit statement: digest, then signature with this workspace's key.
    c = _small(storage, head["c"]["url"], STATEMENT_MAX_BYTES)
    _expect(hashlib.sha256(c).hexdigest() == head["statement_sha256"], "digest_mismatch")
    statement = open_statement(WORKSPACE, verify_key(WORKSPACE, key), c)
    try:
        manifest_ref, parts = statement["manifest"], statement["parts"]
        parent = (statement["parent_seq"], statement["parent_statement_sha256"])
        _expect(
            statement["v"] == 1
            and statement["sid"] == sid.hex()
            and statement["seq"] == seq
            and type(statement["incarnation"]) is int
            and statement["incarnation"] >= 1
            and manifest_ref["generation"] == head["m"]["generation"]
            and isinstance(parts, list)
            and len(parts) == len(head["parts"])
            and all(
                part["index"] == index and part["generation"] == url["generation"]
                for index, (part, url) in enumerate(zip(parts, head["parts"], strict=True))
            )
            and (parent[0] is None) == (parent[1] is None)
        )
    except (KeyError, TypeError):
        raise RestoreFailed("format_invalid") from None
    # 2. The manifest: digest, header, then the authenticated body.
    m = _small(storage, head["m"]["url"], MANIFEST_MAX_BYTES)
    _expect(
        len(m) == manifest_ref["bytes"] and hashlib.sha256(m).hexdigest() == manifest_ref["sha256"],
        "digest_mismatch",
    )
    try:
        body, k_part = open_manifest(WORKSPACE, key, m, sid, seq, parent)
    except (ValueError, TypeError):
        raise RestoreFailed("format_invalid") from None
    try:
        _expect(set(body) == BODY_KEYS)
        listed = body["parts"]
        _expect(
            isinstance(listed, list)
            and len(listed) == len(parts)
            and all(
                item["index"] == part["index"]
                and item["ciphertext_bytes"] == part["bytes"]
                and item["ciphertext_sha256"] == part["sha256"]
                and framing(item["plaintext_bytes"]) == item["ciphertext_bytes"]
                for item, part in zip(listed, parts, strict=True)
            )
        )
        need, tar_bytes, tar_sha = body["restore_space_bytes"], body["tar_bytes"], body["tar_sha256"]
        saved = body["workspace"]
        _expect(
            type(need) is int
            and need >= 0
            and type(tar_bytes) is int
            and isinstance(tar_sha, str)
            and body["incarnation"] == statement["incarnation"]
            and body["created_at"] == statement["created_at"]
            and type(saved["files"]) is int
            and type(saved["bytes"]) is int
        )
    except (KeyError, TypeError):
        raise RestoreFailed("format_invalid") from None
    # 3. Space for the restored tree and the reserve, before any download.
    try:
        free = free_bytes(layout.root)
    except OSError:
        raise Unusable from None
    if free < need + archive.RESERVE_BYTES:
        raise RestoreFailed("insufficient_space")
    check()
    # 4. Stream every part into a safe extraction under the staging folder. A check of the
    # authenticated stream fails as restore_failed; a local filesystem error is not the save's
    # fault: the path is unusable (a full disk excepted).
    staging = layout.restore
    try:
        archive.clear(staging)
        os.mkdir(staging, 0o700)
        sealer = Sealer(k_part)
        verified = []

        def plaintext():
            for item, url in zip(listed, head["parts"], strict=True):
                check()
                stream = storage.get(url["url"])
                digest = hashlib.sha256()
                try:
                    for record in part_records(
                        WORKSPACE, stream, item["index"], item["ciphertext_bytes"], sealer, sid, seq, digest
                    ):
                        check()
                        yield record
                finally:
                    stream.close()
                if digest.hexdigest() != item["ciphertext_sha256"]:
                    raise RestoreFailed("digest_mismatch")
                verified.append(item["index"])

        decoder = Decoder(plaintext(), tar_bytes)
        stats = archive.extract(decoder, staging)
        decoder.drain()
        _expect(len(verified) == len(listed), "digest_mismatch")
        _expect(
            decoder.tar_bytes == tar_bytes and decoder.tar.hexdigest() == tar_sha,
            "digest_mismatch",
        )
        _expect(stats["files"] == saved["files"] and stats["bytes"] == saved["bytes"])
        check()
        # 5. The switch: nothing reached the workspace before this point.
        archive.switch(layout, staging / archive.WORKSPACE)
    except (RestoreFailed, Transport, Stopped):
        raise
    except (tarfile.TarError, ValueError):
        raise RestoreFailed("format_invalid") from None
    except OSError as exc:
        if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            raise RestoreFailed("insufficient_space") from None
        raise Unusable from None
    finally:
        try:
            archive.clear(staging)
        except OSError:  # never hides the restore's own outcome
            pass
    return seq, head["statement_sha256"]


# --- The run -------------------------------------------------------------------


class Session:
    """Checks, restore or genesis, then saves, for one run of one workspace."""

    def __init__(self, binding, release, *, layout=None, environ=None):
        self.binding, self.release = binding, release
        self.layout = layout or default_layout()
        self.environ = os.environ if environ is None else environ
        self.client = self.storage = self.checkpointer = None
        self.lock = threading.Lock()
        self.ended = threading.Event()  # the loops stop
        self.wake = threading.Event()
        self.gone = False  # the website ended this token (401)
        self.started = False
        self.threads = []
        self.handled, self.pending = set(), {}  # checkpoint_now ids: done; id -> due time
        self.not_before = 0.0  # an interval save's 429 holds back interval saves only
        self.last_upload = 0.0
        self.checked_at = None
        self.baseline = None
        self.current_stop = None
        self.stopping = threading.Event()  # a Stop before user code (prepare)
        self.final_thread = None
        self.final_stop = None
        self.final_outcome = None
        # One bound for the final save and any attempt still in flight: a clock
        # time (time.monotonic) that only moves earlier.
        self.final_deadline = None
        self.final_finished = False
        self.final_changed = threading.Condition(self.lock)
        self.inflight = 0  # attempts running now (the final save waits for them)
        self.restored = None

    # Reports before the save loops run; their failures change nothing.
    def _report(self, op, **fields):
        try:
            self.client.call(op, **fields)
        except (Refused, Transport, CredentialEnded):
            pass

    def _until_answered(self, deadline, op, **fields):
        """A website call retried on transport and 429 until ``deadline``."""
        while True:
            self._check_stop()
            try:
                return self.client.call(op, **fields)
            except CredentialEnded:
                log("credential_ended", 401)
                raise WorkspaceFailed("credential_ended") from None
            except Refused as exc:
                log(exc.code, exc.status)
                if exc.retry_after is None:
                    raise WorkspaceFailed(exc.code) from None
                wait = exc.retry_after
            except Transport as exc:
                log(exc.reason)
                wait = TRANSPORT_RETRY_SECONDS
            if _now() + wait > deadline:
                self._report("restore_failed", reason="transport")
                raise WorkspaceFailed("restore_transport")
            self._pause(wait)

    def _check_stop(self):
        if self.stopping.is_set():
            raise Stopped

    def _pause(self, seconds):
        """A retry wait that a Stop cuts short."""
        if self.stopping.wait(seconds * TIME_SCALE):
            raise Stopped

    def prepare(self, stop=None):
        """Everything before user code; raises WorkspaceFailed (blocking).

        A Stop meanwhile (``stop``, a threading.Event) ends the retries and the restore at their
        next step; nothing is renamed or reported (WorkspaceFailed ``stopped``).
        """
        if stop is not None:
            self.stopping = stop
        try:
            self._prepare()
        except Stopped:
            log("stopped")
            raise WorkspaceFailed("stopped") from None

    def _prepare(self):
        if self.binding is _ABSENT:
            raise WorkspaceFailed("binding_missing")
        binding = parse_binding(self.binding)
        if self.release is _ABSENT:
            raise WorkspaceFailed("release_missing")
        key_value, token = parse_release(binding, self.release)
        self.client, self.storage = connect(binding["origin"], token)
        result = selftest()
        if not result["passed"]:
            self._report("state_unavailable", reason="selftest_failed", selftest=result)
            raise WorkspaceFailed("selftest_failed")
        try:
            key = parse_key(WORKSPACE, key_value)
        except StateFailure:
            self._report("state_unavailable", reason="key_invalid", selftest=result)
            raise WorkspaceFailed("key_invalid") from None
        if archive.unusable(self.layout, self.environ):
            self._report("state_unavailable", reason="workspace_unusable", selftest=result)
            raise WorkspaceFailed("workspace_unusable")
        deadline = _now() + RESTORE_SECONDS

        def describe():
            described = self._until_answered(deadline, "describe", selftest=result)
            if (described["workspace_id"], described["incarnation"]) != (
                binding["workspace_id"],
                binding["run"],
            ):
                raise WorkspaceFailed("describe_mismatch")
            return described

        described = describe()
        head = None
        if described["head"] is not None:
            while True:
                try:
                    head = restore(described, self.storage, key, self.layout, self.stopping)
                    break
                except RestoreFailed as exc:
                    log(f"restore_failed_{exc.reason}")
                    self._report("restore_failed", reason=exc.reason)
                    raise WorkspaceFailed(f"restore_{exc.reason}") from None
                except Unusable:
                    # The save is intact; this machine's path cannot take it.
                    self._report("state_unavailable", reason="workspace_unusable", selftest=result)
                    raise WorkspaceFailed("workspace_unusable") from None
                except Transport as exc:
                    log(f"restore_{exc.reason}")
                    if _now() + TRANSPORT_RETRY_SECONDS >= deadline:
                        self._report("restore_failed", reason="transport")
                        raise WorkspaceFailed("restore_transport") from None
                    self._pause(TRANSPORT_RETRY_SECONDS)
                    described = describe()
                    if described["head"] is None:
                        # Never an empty start once a save existed: the head's
                        # objects could not be fetched, and it is gone. Reported,
                        # so ending the run leaves the workspace Paused.
                        log("head_vanished")
                        self._report("restore_failed", reason="transport")
                        raise WorkspaceFailed("head_vanished") from None
            self._until_answered(deadline, "restored", seq=head[0], statement_sha256=head[1])
            log("restored")
        else:
            try:
                archive.ensure_workspace(self.layout)
            except OSError:
                self._report("state_unavailable", reason="workspace_unusable", selftest=result)
                raise WorkspaceFailed("workspace_unusable") from None
            log("genesis")
        self.restored = head
        self.checkpointer = Checkpointer(
            self.client,
            self.storage,
            key,
            described["sid"],
            binding["run"],
            self.layout,
            described["max_bytes"],
            head=head,
            selftest_result=result,
            sleep=_sleep,
        )
        self.interval = described["checkpoint_seconds"]
        self.poll_seconds = described["next_poll_seconds"]
        if head is not None:
            self.baseline = archive.fingerprint(self.layout)
        self.client.observer = self._observe
        self._observe(described)

    # --- Saves while the run is up ---------------------------------------------

    def start(self):
        self.started = True
        for target in (self._checks, self._polls):
            thread = threading.Thread(target=target, name=f"workspace{target.__name__}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def _observe(self, response):
        with self.lock:
            self.poll_seconds = response["next_poll_seconds"]
            request = response.get("checkpoint_now")
            if request is not None:
                identifier = request["request_id"]
                if identifier not in self.handled and identifier not in self.pending:
                    self.pending[identifier] = _now()
                    self.wake.set()

    def _effective(self):
        stretched = min(MAX_INTERVAL, max(self.interval, 4 * self.last_upload))
        if stretched > self.interval:
            log(f"interval_stretched_{int(stretched)}")
        return stretched

    def _final_bound(self):
        """The final save's deadline (None until ``final``); it bounds every attempt."""
        return self.final_deadline

    def _attempt(self, stop=None, **fields):
        stop = stop or threading.Event()
        with self.lock:
            if self.ended.is_set() and not fields.get("final"):
                return _outcome("stopped")
            self.current_stop = stop
            self.inflight += 1
        try:
            # An attempt still running when the final save starts goes on under
            # the final save's bound (and any later, shorter one).
            outcome = self.checkpointer.attempt(deadline=self._final_bound, stop=stop, **fields)
        except Exception as exc:  # Saving must never end the run.
            log(type(exc).__name__)
            outcome = _outcome("failed", code="unexpected")
        with self.lock:
            self.inflight -= 1
            self.final_changed.notify_all()
            if outcome.get("retry_after") and fields.get("request_id") is None:
                # Only interval saves wait on an interval save's 429; a
                # checkpoint_now request keeps its own retry time (_forced).
                self.not_before = max(self.not_before, _now() + outcome["retry_after"])
            if outcome["result"] == "ended":
                self.gone = True
                self.ended.set()
            if outcome["result"] == "committed":
                self.last_upload = outcome["seconds"] / TIME_SCALE
                self.baseline = outcome.get("fingerprint")
                self.checked_at = None
        return outcome

    def _interval_check(self):
        current = archive.fingerprint(self.layout)
        if current is not None and current == self.baseline:
            self.checked_at = time.time()
            return self._effective()
        outcome = self._attempt(fingerprint_before=current)
        if outcome["result"] == "failed":
            return min(RETRY_SECONDS, self._effective())
        if outcome.get("retry_after"):
            return outcome["retry_after"]
        return self._effective()

    def _forced(self, identifier):
        """One immediate attempt for a checkpoint_now: no change detection."""
        current = archive.fingerprint(self.layout)
        outcome = self._attempt(request_id=identifier, fingerprint_before=current)
        with self.lock:
            if outcome.get("retry_after"):
                self.pending[identifier] = _now() + outcome["retry_after"]
                return
            self.pending.pop(identifier, None)
            # Handled once the website has its begin (or the skip report). A
            # transport failure before that leaves it for the next response.
            if outcome["result"] in {"committed", "skipped", "refused"} or "seq" in outcome:
                self.handled.add(identifier)

    def _checks(self):
        next_check = _now() + self.interval
        while not self.ended.is_set():
            try:
                self.wake.clear()
                now = _now()
                with self.lock:
                    # A new checkpoint_now is due at once: an interval save's
                    # backoff (not_before) never delays it.
                    due = min([max(self.not_before, next_check), *self.pending.values()])
                    ready = [key for key, at in self.pending.items() if at <= now]
                if due > now:
                    self.wake.wait((due - now) * TIME_SCALE)
                    continue
                if ready:
                    self._forced(ready[0])
                else:
                    next_check = _now() + self._interval_check()
            except Exception as exc:  # Saving must never end the run.
                log(type(exc).__name__)
                next_check = _now() + RETRY_SECONDS

    def _polls(self):
        failures = 0
        while not self.ended.is_set():
            delay = self.poll_seconds
            if self.ended.wait((delay + _jitter(delay)) * TIME_SCALE):
                return
            head = self.checkpointer.head
            try:
                self.client.call(
                    "poll", head_seq=head[0] if head else None, checked_at=self.checked_at
                )
                failures = 0
            except CredentialEnded:
                log("credential_ended", 401)
                self.gone = True
                self.ended.set()
                self.wake.set()
                return
            except Refused as exc:
                self.poll_seconds = min(600, max(30, exc.retry_after or 60))
            except Exception as exc:
                failures += 1
                self.poll_seconds = min(600, 30 * 2 ** min(failures, 5))
                log(getattr(exc, "reason", type(exc).__name__))

    def _close_loops(self):
        self.ended.set()
        with self.lock:
            if self.current_stop is not None:
                self.current_stop.set()
        self.wake.set()

    # --- The final save -------------------------------------------------------

    def final(self, seconds, wait=True):
        """At most one final save per run, bounded to ``seconds`` from this call.

        Every call shares one deadline that only moves earlier (a Stop or SIGTERM during the 300 s
        job-end save shortens it to 20 s); ``wait=False`` only sets the bound. At the deadline the
        waiter goes on and the attempt stops before its next step.
        """
        if not self.started:
            return None
        with self.lock:
            deadline = time.monotonic() + seconds * TIME_SCALE
            if self.final_deadline is None or deadline < self.final_deadline:
                self.final_deadline = deadline
                self.final_changed.notify_all()
            if self.final_thread is None:
                self.final_stop = threading.Event()
                self.final_thread = threading.Thread(
                    target=self._final, args=(self.final_stop,), name="workspace-final", daemon=True
                )
                self.final_thread.start()
            if not wait:
                return None
            while not self.final_finished:
                left = self.final_deadline - time.monotonic()
                if left <= 0:
                    break
                self.final_changed.wait(left)
            finished, stop = self.final_finished, self.final_stop
        if not finished:
            stop.set()
            log("final_checkpoint_timeout")
        return self.final_outcome

    def _settled(self, stop):
        """Wait for an attempt in flight to end; False at the final bound or the stop."""
        with self.lock:
            while self.inflight:
                left = self.final_deadline - time.monotonic()
                if left <= 0 or stop.is_set():
                    return False
                self.final_changed.wait(min(left, 0.05))
        return not stop.is_set()

    def _final(self, stop):
        try:
            # The loops start nothing new; an attempt already running (an
            # interval save, or the checkpoint_now a Stop asked for) is not
            # stopped: it goes on under the final bound.
            with self.lock:
                self.ended.set()
            self.wake.set()
            if self.gone or not self._settled(stop):
                return
            current = archive.fingerprint(self.layout)
            # Unchanged since the last commit (that attempt's, if it committed).
            if self.gone or (current is not None and current == self.baseline) or stop.is_set():
                log("final_checkpoint_unchanged")
                return
            self.final_outcome = self._attempt(stop=stop, final=True, fingerprint_before=current)
        except Exception as exc:  # Saving must never end the run.
            log(type(exc).__name__)
        finally:
            with self.lock:
                self.final_finished = True
                self.final_changed.notify_all()

    def close(self):
        self._close_loops()


class _SignalWatch:
    """SIGTERM while a session is active: one final save, then cancellation.

    The handler only writes one byte to a pipe; a thread does the rest, so the
    handler takes no lock the interrupted code might hold.
    """

    def __init__(self, session, loop, cancel_event):
        self.session, self.loop, self.cancel_event = session, loop, cancel_event
        self.previous = _ABSENT
        self.read_fd, self.write_fd = os.pipe()
        os.set_blocking(self.write_fd, False)
        self.thread = threading.Thread(target=self._watch, name="workspace-sigterm", daemon=True)

    def install(self):
        try:
            self.previous = signal.signal(signal.SIGTERM, self._handler)
        except (ValueError, OSError):  # not the main thread: no handler
            self.previous = _ABSENT
        self.thread.start()

    def _handler(self, signum, frame):
        try:
            os.write(self.write_fd, b"T")
        except OSError:
            pass

    def _watch(self):
        while True:
            try:
                byte = os.read(self.read_fd, 1)
            except OSError:
                return
            if byte != b"T":
                return
            log("sigterm")
            self.session.final(FINAL_STOP_SECONDS, wait=False)
            try:
                self.loop.call_soon_threadsafe(self.cancel_event.set)
            except RuntimeError:  # the loop is already closed
                return

    def uninstall(self):
        if self.previous is not _ABSENT:
            try:
                signal.signal(signal.SIGTERM, self.previous)
            except (ValueError, OSError):
                pass
            self.previous = _ABSENT
        try:
            os.write(self.write_fd, b"Q")
        except OSError:
            pass
        self.thread.join(1)
        for descriptor in (self.read_fd, self.write_fd):
            try:
                os.close(descriptor)
            except OSError:
                pass


class JobWorkspace:
    """The ``Job.run`` side of one workspace run (async; blocking work in threads)."""

    STOP_SECONDS = FINAL_STOP_SECONDS
    END_SECONDS = FINAL_END_SECONDS

    def __init__(self, binding, release, cancel_event, **options):
        self.session = Session(binding, release, **options)
        self.cancel_event = cancel_event
        self.failure = None  # the fixed detail when the run cannot use its workspace
        self.watch = None

    @classmethod
    def pop(cls, job_data, cancel_event, **options):
        """Take both runtime-owned keys out of the job's arguments."""
        binding = job_data.pop(BINDING_KEY, _ABSENT)
        release = job_data.pop(RELEASE_KEY, _ABSENT)
        return cls(binding, release, cancel_event, **options)

    async def prepare(self):
        """True when user code may run; else ``failure`` holds the fixed detail.

        A Stop (``cancel_event``) during the checks or the restore stops them
        at their next step (``workspace_stopped``); the caller then takes the
        existing cancellation and user code never starts.
        """
        stop = threading.Event()
        work = asyncio.ensure_future(asyncio.to_thread(self.session.prepare, stop))
        cancelled = asyncio.ensure_future(self.cancel_event.wait())
        try:
            await asyncio.wait({work, cancelled}, return_when=asyncio.FIRST_COMPLETED)
            if not work.done():
                stop.set()
                await asyncio.wait({work}, timeout=self.STOP_SECONDS * TIME_SCALE)
            if not work.done():
                # A step still blocked in its thread ends on its own; it renames nothing now.
                work.add_done_callback(lambda done: done.cancelled() or done.exception())
                raise WorkspaceFailed("stopped")
            work.result()
            return True
        except WorkspaceFailed as exc:
            self.failure = exc.detail
        except Exception as exc:  # Any other failure is a fixed one too.
            log(type(exc).__name__)
            self.failure = WorkspaceFailed("unexpected").detail
        finally:
            cancelled.cancel()
        log(self.failure)
        return False

    async def refused(self):
        """The job task of a run that cannot use its workspace."""
        raise WorkspaceFailed(self.failure)

    def start(self):
        self.session.start()
        self.watch = _SignalWatch(self.session, asyncio.get_running_loop(), self.cancel_event)
        self.watch.install()

    async def final(self, seconds):
        """The final save, bounded to ``seconds``.

        A Stop (``cancel_event``) before or while it runs bounds the same save
        to STOP_SECONDS from then; the bound only shortens.
        """
        if self.cancel_event.is_set():
            seconds = min(seconds, self.STOP_SECONDS)
        work = asyncio.ensure_future(asyncio.to_thread(self.session.final, seconds))
        if seconds > self.STOP_SECONDS:
            cancelled = asyncio.ensure_future(self.cancel_event.wait())
            try:
                await asyncio.wait({work, cancelled}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                cancelled.cancel()
            if not work.done():
                log("final_checkpoint_stop")
                self.session.final(self.STOP_SECONDS, wait=False)
        return await work

    def close(self):
        self.session.close()
        if self.watch is not None:
            self.watch.uninstall()
            self.watch = None
