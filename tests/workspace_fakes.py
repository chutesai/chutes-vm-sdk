"""Fakes for the workspace tests: Cloud Storage and the website's workspace /state, which checks
every request against the protocol, verifies commit statements with a key derived here
independently of the SDK's code and applies the commit rules. No network.
"""

import base64
import hashlib
import io
import json
import os
import re
import socket
import stat
import threading
import time
import urllib.parse
import uuid

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BUCKET = "example-agent-state"
WORKSPACE_ID = "6f1c2a8e-4b3d-4e5f-9a7b-1c2d3e4f5a6b"
OTHER_WORKSPACE_ID = "0a9b8c7d-6e5f-4a3b-8c1d-2e3f4a5b6c7d"
ORIGIN = "https://vms.chutes.ai"
SID = "5f0c3a9e2b7d41c8a6e9f1b3d2c4e6a8"
OTHER_SID = "9d8c7b6a5f4e43d2c1b0a9f8e7d6c5b4"
COMMIT = b"chutes-workspace/v1/commit"
STATEMENT_KEYS = {
    "v",
    "sid",
    "seq",
    "parent_seq",
    "parent_statement_sha256",
    "manifest",
    "parts",
    "incarnation",
    "created_at",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
RECORD = 1024 * 1024 + 16
MTIME = 1_700_000_000


def token(run=1, letter="B"):
    return "cww_" + (letter * 42) + str(run % 10)


def key_value(key, padded=True):
    text = base64.urlsafe_b64encode(key).decode()
    return "cws1:" + (text if padded else text.rstrip("="))


def binding(run=1, workspace_id=WORKSPACE_ID, origin=ORIGIN):
    return {"v": 1, "workspace_id": workspace_id, "run": run, "origin": origin}


def release(key, run=1, workspace_id=WORKSPACE_ID, run_token=None):
    return {
        "v": 1,
        "workspace_id": workspace_id,
        "run": run,
        "key": key_value(key),
        "token": run_token or token(run),
    }


def independent_verify_key(key):
    """The workspace verify_key, derived independently: the Ed25519 public key of
    HKDF(K, None, commit label)."""
    seed = HKDF(hashes.SHA256(), 32, None, COMMIT).derive(key)
    return Ed25519PrivateKey.from_private_bytes(seed).public_key()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def framed(size):
    full, last = divmod(size, RECORD)
    if last == 0:
        return 1 <= full <= 256
    return last > 16 and full < 256


class FakeStorage:
    """Objects by name and generation; create-only PUTs with a length range.

    ``errors`` is the envelope module, whose Transport and Rejected it raises.
    """

    def __init__(self, errors):
        self.errors = errors
        self.lock = threading.Lock()
        self.objects = {}
        self.generation = 1792000000000000
        self.puts, self.gets = [], []
        self.missing = set()
        self.put_delay = 0.0
        self.on_put = None

    def url(self, name, generation=None):
        query = f"generation={generation}&" if generation else ""
        return (
            f"https://storage.googleapis.com/{BUCKET}/{name}?{query}"
            "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=00"
        )

    @staticmethod
    def parse(url):
        parts = urllib.parse.urlsplit(url)
        name = urllib.parse.unquote(parts.path).split("/", 2)[2]
        query = urllib.parse.parse_qs(parts.query)
        generation = query.get("generation")
        return name, int(generation[0]) if generation else None

    def put(self, url, headers, data, timeout=None):
        if self.put_delay:
            time.sleep(self.put_delay)
        if self.on_put is not None:
            self.on_put(url, data)
        name, _ = self.parse(url)
        with self.lock:
            self.puts.append((name, len(data)))
            if headers.get("x-goog-if-generation-match") != "0":
                raise self.errors.Rejected("http_400")
            low, high = (int(value) for value in headers["x-goog-content-length-range"].split(","))
            if not low <= len(data) <= high:
                raise self.errors.Rejected("http_400")
            if self.objects.get(name):
                raise self.errors.Rejected("http_412")
            self.generation += 1
            self.objects[name] = {self.generation: bytes(data)}
            return self.generation

    def get(self, url, timeout=None):
        name, generation = self.parse(url)
        with self.lock:
            self.gets.append(name)
            data = None if name in self.missing else self.objects.get(name, {}).get(generation)
        if data is None:
            raise self.errors.Transport("http_404")
        return io.BytesIO(data)

    def latest(self, name):
        versions = self.objects[name]
        generation = max(versions)
        return generation, versions[generation]

    def replace(self, name, data):
        """Overwrite an object in place (a tamperer with bucket access)."""
        generation, _ = self.latest(name)
        self.objects[name] = {generation: data}


def _int(value, low, high):
    return type(value) is int and low <= value <= high


def _uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _selftest(value):
    return (
        isinstance(value, dict)
        and set(value) == {"passed", "cryptography"}
        and isinstance(value["passed"], bool)
        and isinstance(value["cryptography"], str)
        and re.fullmatch(r"[0-9A-Za-z.+-]{1,32}", value["cryptography"]) is not None
    )


def check_request(body):
    """The workspace protocol's request shapes, canonical form (every field sent)."""
    assert body.get("protocol") == 1
    op = body.get("op")
    fields = {k: v for k, v in body.items() if k not in {"protocol", "op"}}
    max_seq = 2**63 - 1
    if op == "describe":
        assert set(fields) == {"selftest"} and _selftest(fields["selftest"])
    elif op == "restored":
        assert set(fields) == {"seq", "statement_sha256"}
        assert _int(fields["seq"], 1, max_seq) and DIGEST.fullmatch(fields["statement_sha256"])
    elif op == "begin":
        assert set(fields) == {
            "parent_seq",
            "parent_statement_sha256",
            "parts",
            "manifest_bytes",
            "request_id",
            "final",
        }
        assert (fields["parent_seq"] is None) == (fields["parent_statement_sha256"] is None)
        assert fields["parent_seq"] is None or _int(fields["parent_seq"], 1, max_seq)
        parts = fields["parts"]
        assert 1 <= len(parts) <= 256
        assert [part["index"] for part in parts] == list(range(len(parts)))
        assert all(set(part) == {"index", "bytes"} and framed(part["bytes"]) for part in parts)
        assert _int(fields["manifest_bytes"], 119, 64 * 1024)
        assert fields["request_id"] is None or _uuid(fields["request_id"])
        assert isinstance(fields["final"], bool)
    elif op == "commit":
        assert set(fields) == {"seq", "c_generation"}
    elif op == "abort":
        assert set(fields) == {"seq"}
    elif op == "checkpoint_skipped":
        assert set(fields) == {"reason", "need_bytes", "free_bytes", "limit_bytes"}
        assert fields["reason"] in {"insufficient_space", "unreadable_files", "timeout", "too_large"}
        if fields["reason"] == "too_large":
            assert fields["need_bytes"] is not None and fields["limit_bytes"] is not None
        if fields["reason"] == "insufficient_space":
            assert fields["need_bytes"] is not None and fields["free_bytes"] is not None
    elif op == "restore_failed":
        assert set(fields) == {"reason"}
        assert fields["reason"] in {
            "authentication_failed",
            "digest_mismatch",
            "format_invalid",
            "unsafe_archive",
            "insufficient_space",
            "transport",
        }
    elif op == "state_unavailable":
        assert set(fields) == {"reason", "selftest"}
        assert fields["reason"] in {"selftest_failed", "key_missing", "key_invalid", "workspace_unusable"}
        assert fields["selftest"] is None or _selftest(fields["selftest"])
    elif op == "poll":
        assert set(fields) == {"head_seq", "checked_at"}
    else:
        raise AssertionError(f"unknown op {op}")


class FakeWebsite:
    """One workspace's /state semantics for one run at a time."""

    def __init__(self, storage, key, *, run=1, checkpoint_seconds=300, max_bytes=10 * 1024**3):
        self.lock = threading.RLock()
        self.storage, self.verify = storage, independent_verify_key(key)
        self.sid, self.run = SID, run
        self.workspace_id = WORKSPACE_ID
        self.checkpoint_seconds = checkpoint_seconds
        self.next_poll_seconds = 60
        self.max_bytes = max_bytes
        self.head = None
        self.first_committed_at = None
        self.seq_allocated = 0
        self.attempts = {}
        self.restored = None
        self.final_used = set()
        self.requests = []
        self.tokens = []
        self.script = {}
        self.checkpoint_now = None

    def new_run(self, run):
        with self.lock:
            self.run = run

    def ops(self, op=None):
        return [item for item in self.requests if op is None or item["op"] == op]

    def fail(self, op, *answers):
        self.script.setdefault(op, []).extend(answers)

    def post(self, run_token):
        def call(body):
            with self.lock:
                self.tokens.append(run_token)
            return self(body)

        return call

    def __call__(self, body):
        check_request(body)
        with self.lock:
            self.requests.append(body)
            scripted = self.script.get(body["op"])
            if scripted:
                return scripted.pop(0)
            status, value = getattr(self, "_" + body["op"])(body)
            if status != 200:
                return status, value
            return 200, {
                "next_poll_seconds": self.next_poll_seconds,
                "checkpoint_now": self.checkpoint_now,
                **value,
            }

    @staticmethod
    def error(status, code, retry_after=None):
        value = {"detail": f"Refused: {code}.", "code": code}
        if retry_after:
            value["retry_after"] = retry_after
        return status, value

    def _prefix(self, seq):
        return f"w1/{self.sid}/{seq:012d}/"

    def _describe(self, body):
        if self.first_committed_at is not None and self.head is None:
            return self.error(409, "workspace_paused")
        head = None
        if self.head is not None:
            seq = self.head["seq"]
            prefix = self._prefix(seq)
            head = {
                "seq": seq,
                "statement_sha256": self.head["sha"],
                "c": {"url": self.storage.url(prefix + "c", self.head["c"]), "generation": self.head["c"]},
                "m": {"url": self.storage.url(prefix + "m", self.head["m"]), "generation": self.head["m"]},
                "parts": [
                    {
                        "index": index,
                        "url": self.storage.url(f"{prefix}p{index:04d}", generation),
                        "generation": generation,
                    }
                    for index, generation in enumerate(self.head["parts"])
                ],
            }
        return 200, {
            "sid": self.sid,
            "incarnation": self.run,
            "checkpoint_seconds": self.checkpoint_seconds,
            "head": head,
            "workspace_id": self.workspace_id,
            "max_bytes": self.max_bytes,
        }

    def _restored(self, body):
        if self.head and (body["seq"], body["statement_sha256"]) == (self.head["seq"], self.head["sha"]):
            self.restored = self.run
        return 200, {}

    def _begin(self, body):
        if self.head is not None and self.restored != self.run:
            return self.error(409, "restore_receipt_missing")
        if body["final"]:
            if self.run in self.final_used:
                return self.error(429, "rate_limited", 120)
            self.final_used.add(self.run)
        parent = (body["parent_seq"], body["parent_statement_sha256"])
        expected = (self.head["seq"], self.head["sha"]) if self.head else (None, None)
        if parent != expected:
            return self.error(409, "head_mismatch")
        declared = sum(part["bytes"] for part in body["parts"])
        if declared + body["manifest_bytes"] > self.max_bytes:
            return self.error(413, "state_too_large")
        for attempt in self.attempts.values():
            if attempt["status"] == "open":
                attempt["status"] = "abandoned"
        self.seq_allocated += 1
        seq = self.seq_allocated
        self.attempts[seq] = {"status": "open", "request": body, "run": self.run}
        prefix = self._prefix(seq)

        def put(name, size):
            return {
                "url": self.storage.url(prefix + name),
                "headers": {
                    "x-goog-if-generation-match": "0",
                    "x-goog-content-length-range": f"0,{size}",
                },
            }

        return 200, {
            "seq": seq,
            "expires_at": 1792001100,
            "parts": [
                {"index": part["index"], **put(f"p{part['index']:04d}", part["bytes"])}
                for part in body["parts"]
            ],
            "m": put("m", body["manifest_bytes"]),
            "c": put("c", 64 * 1024),
        }

    def _commit(self, body):
        attempt = self.attempts.get(body["seq"])
        if attempt is None or attempt["status"] == "abandoned":
            return self.error(409, "attempt_abandoned")
        if attempt["status"] == "committed":
            return 200, {}
        prefix = self._prefix(body["seq"])
        declared = attempt["request"]
        try:
            c = self.storage.objects[prefix + "c"][body["c_generation"]]
            value = json.loads(c)
            statement = value["statement"]
            signature = base64.urlsafe_b64decode(value["signature"])
            self.verify.verify(signature, COMMIT + b"\x00" + canonical(statement))
            expected = (self.head["seq"], self.head["sha"]) if self.head else (None, None)
            assert set(statement) == STATEMENT_KEYS and statement["v"] == 1
            assert statement["sid"] == self.sid and statement["seq"] == body["seq"]
            assert statement["incarnation"] == attempt["run"] == self.run
            assert (statement["parent_seq"], statement["parent_statement_sha256"]) == expected
            parts = statement["parts"]
            assert len(parts) == len(declared["parts"])
            assert [part["index"] for part in parts] == list(range(len(parts)))
            assert statement["manifest"]["bytes"] <= declared["manifest_bytes"]
            for part, size in zip(parts, declared["parts"], strict=True):
                assert part["bytes"] <= size["bytes"] and framed(part["bytes"])
            names = [("m", statement["manifest"])] + [(f"p{part['index']:04d}", part) for part in parts]
            for name, ref in names:
                data = self.storage.objects[prefix + name][ref["generation"]]
                assert len(data) == ref["bytes"]
                assert hashlib.sha256(data).hexdigest() == ref["sha256"]
        except (InvalidSignature, KeyError, ValueError, AssertionError):
            return self.error(409, "commit_refused")
        attempt["status"] = "committed"
        self.restored = self.run  # this run wrote the head: no receipt needed
        if self.first_committed_at is None:
            self.first_committed_at = 1792000000
        self.head = {
            "seq": body["seq"],
            "sha": hashlib.sha256(c).hexdigest(),
            "c": body["c_generation"],
            "m": statement["manifest"]["generation"],
            "parts": [part["generation"] for part in statement["parts"]],
            "statement": statement,
        }
        return 200, {}

    def _abort(self, body):
        attempt = self.attempts.get(body["seq"])
        if attempt is not None and attempt["status"] == "open":
            attempt["status"] = "abandoned"
        return 200, {}

    def _checkpoint_skipped(self, body):
        return 200, {}

    def _restore_failed(self, body):
        return 200, {}

    def _state_unavailable(self, body):
        return 200, {}

    def _poll(self, body):
        return 200, {}


# --- Workspace trees ------------------------------------------------------------


def build_tree(workspace):
    """Files, folders, modes, mtimes, hard links, links in and out, special files."""
    workspace.mkdir(mode=0o700)
    (workspace / "notes.txt").write_text("first notes\n")
    os.chmod(workspace / "notes.txt", 0o640)
    (workspace / "bin").mkdir(mode=0o750)
    (workspace / "bin" / "run.sh").write_text("#!/bin/sh\necho hi\n")
    os.chmod(workspace / "bin" / "run.sh", 0o755)
    (workspace / "readonly.txt").write_text("cannot touch\n")
    os.chmod(workspace / "readonly.txt", 0o444)
    (workspace / "setuid").write_text("no high bits\n")
    os.chmod(workspace / "setuid", 0o4755)
    (workspace / "empty").mkdir(mode=0o711)
    (workspace / "deep" / "er" / "est").mkdir(parents=True)
    (workspace / "deep" / "er" / "est" / "data.bin").write_bytes(bytes(range(256)) * 64)
    os.link(workspace / "notes.txt", workspace / "deep" / "notes-link.txt")
    (workspace / "latest").symlink_to("notes.txt")
    (workspace / "deep" / "up").symlink_to("../bin/run.sh")
    (workspace / "venv-python").symlink_to("/usr/bin/python3")
    (workspace / "deep" / "escape").symlink_to("../../outside")
    (workspace / "dangling").symlink_to("missing/target")
    os.mkfifo(workspace / "pipe")
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(workspace / "sock"))
    server.close()
    for path in (
        "notes.txt",
        "bin/run.sh",
        "readonly.txt",
        "setuid",
        "deep/er/est/data.bin",
    ):
        os.utime(workspace / path, (MTIME, MTIME + 1))
    for link in ("latest", "deep/up", "venv-python", "deep/escape", "dangling"):
        os.utime(workspace / link, (MTIME, MTIME + 3), follow_symlinks=False)
    for folder in ("bin", "empty", "deep/er/est", "deep/er", "deep"):
        os.utime(workspace / folder, (MTIME, MTIME + 2))


def build_names_tree(workspace):
    """Valid Linux names a capture must restore: any bytes but ``/`` and NUL.

    Backslashes in file, folder and link names and targets, a newline, bytes
    that are not UTF-8, a leading dash, dots, spaces, a 255-byte name.
    """
    workspace.mkdir(mode=0o700)
    odd = os.fsdecode(b"not-utf8-\xff\xfe")
    names = ["a\\b.txt", "\\", "line\nbreak", odd, "-dash", "...", " space ", "x" * 255, "ünïcode"]
    for index, name in enumerate(names):
        (workspace / name).write_bytes(f"file {index}\n".encode())
    folder = workspace / "dir\\with\\backslashes"
    folder.mkdir()
    (folder / "inner\\file").write_text("inside\n")
    (folder / odd).write_text("odd inside\n")
    (workspace / "link\\in").symlink_to("a\\b.txt")
    (workspace / os.fsdecode(b"link-\xfe")).symlink_to(odd)
    (workspace / "link\\out").symlink_to("/opt/some\\where")
    os.link(workspace / "a\\b.txt", folder / "hard\\link")
    for path in workspace.rglob("*"):
        os.utime(path, (MTIME, MTIME + 5), follow_symlinks=False)


def build_deep_file(workspace, length):
    """A file whose name relative to ``workspace`` is ``length`` bytes (199-byte folders)."""
    parts = []
    while length > 255:
        parts.append("d" * 199)
        length -= 200
    parts.append("f" * length)
    folder = workspace.joinpath(*parts[:-1])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / parts[-1]).write_text("deep\n")
    return "/".join(parts)


def snapshot(workspace):
    """Every entry's type, mode, mtime, size, content or target."""
    entries = {}
    for root, folders, files in os.walk(workspace):
        for name in [*folders, *files]:
            path = Path(root) / name
            info = os.lstat(path)
            relative = str(path.relative_to(workspace))
            if stat.S_ISLNK(info.st_mode):
                entries[relative] = ("link", os.readlink(path), info.st_mtime)
            elif stat.S_ISDIR(info.st_mode):
                entries[relative] = ("dir", stat.S_IMODE(info.st_mode), info.st_mtime)
            elif stat.S_ISREG(info.st_mode):
                entries[relative] = (
                    "file",
                    stat.S_IMODE(info.st_mode),
                    info.st_mtime,
                    path.read_bytes(),
                    info.st_ino,
                )
            else:
                entries[relative] = ("special",)
    return entries
