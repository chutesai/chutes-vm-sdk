"""The workspace ``/state`` client and the signed-URL object store.

``POST <origin>/api/compute/workspace/v1/state`` with ``Bearer cww_...``: the
website's state operations (``protocol: 1``) with the workspace additions:
``describe`` answers ``workspace_id`` and ``max_bytes`` (``incarnation`` is the
run); ``begin`` carries ``final``; errors add 409 ``workspace_paused``.

HTTPS through urllib with no proxy and no redirect. Answers are read up to a
fixed size and accepted only in the website's exact response shapes. Nothing
here logs; a failure carries a fixed reason code only, never a URL, token or
body.
"""

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

from chutes.workspace.envelope import (
    MAX_GENERATION,
    MAX_INCARNATION,
    MAX_PARTS,
    MAX_SEQ,
    Rejected,
    Transport,
)

PROTOCOL = 1
STATE_PATH = "/api/compute/workspace/v1/state"
USER_AGENT = "chutes-workspace/1"
POLL_MIN, POLL_MAX = 30, 600
CHECKPOINT_MIN, CHECKPOINT_MAX = 300, 3600
# The website's cap on one checkpoint's declared ciphertext.
MAX_BYTES = 10 * 1024**3
LATEST = 4102444800
RESPONSE_BYTES = 4 * 1024 * 1024
HTTP_SECONDS = 60
ERROR_STATUS = {
    "credential_ended": 401,
    "head_mismatch": 409,
    "restore_receipt_missing": 409,
    "attempt_abandoned": 409,
    "commit_refused": 409,
    "workspace_paused": 409,
    "state_too_large": 413,
    "prune_pending": 429,
    "rate_limited": 429,
}
RETRY_CODES = frozenset({"prune_pending", "rate_limited"})
RESTORE_REASONS = frozenset(
    {
        "authentication_failed",
        "digest_mismatch",
        "format_invalid",
        "unsafe_archive",
        "insufficient_space",
        "transport",
    }
)
SKIP_REASONS = frozenset({"insufficient_space", "unreadable_files", "timeout", "too_large"})
UNAVAILABLE_REASONS = frozenset(
    {"selftest_failed", "key_missing", "key_invalid", "workspace_unusable"}
)
TOKEN = re.compile(r"cww_[A-Za-z0-9_-]{43}")
_URL = re.compile(r"https://storage\.googleapis\.com/[\x21-\x7e]+")
_SID = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_HEADER_NAME = re.compile(r"x-goog-[a-z0-9-]{1,57}")
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{1,256}")
RANGE = re.compile(r"0,([1-9][0-9]{0,18})")


class CredentialEnded(Exception):
    """The website no longer accepts this run's token (401)."""


class Refused(Exception):
    """A listed /state error: its code, status and any retry_after."""

    def __init__(self, code, status, retry_after=None):
        super().__init__(code)
        self.code, self.status, self.retry_after = code, status, retry_after


def valid_token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def valid_origin(value):
    """An origin is only scheme, host and port; HTTP only on loopback."""
    if not isinstance(value, str) or len(value) > 256:
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return False
    loopback = parts.hostname in {"127.0.0.1", "localhost"}
    return not (
        parts.scheme not in {"https", "http"}
        or (parts.scheme == "http" and not loopback)
        or not parts.hostname
        or value != f"{parts.scheme}://{parts.hostname}{port}"
    )


def canonical_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _workspace_id(value):
    """The website's describe ``workspace_id``: a canonical UUID of version 4."""
    return canonical_uuid(value) and uuid.UUID(value).version == 4


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _object(value, required, optional=()):
    return (
        isinstance(value, dict)
        and required <= set(value)
        and set(value) <= required | set(optional)
    )


def _download(value):
    return (
        _object(value, {"url", "generation"})
        and isinstance(value["url"], str)
        and len(value["url"]) <= 8192
        and _URL.fullmatch(value["url"]) is not None
        and _integer(value["generation"], 1, MAX_GENERATION)
    )


def _upload(value, extra=()):
    if not (
        _object(value, {"url", "headers", *extra})
        and isinstance(value["url"], str)
        and len(value["url"]) <= 8192
        and _URL.fullmatch(value["url"]) is not None
        and isinstance(value["headers"], dict)
        and len(value["headers"]) <= 8
    ):
        return False
    headers = value["headers"]
    return (
        all(
            isinstance(name, str)
            and _HEADER_NAME.fullmatch(name)
            and isinstance(text, str)
            and _HEADER_VALUE.fullmatch(text)
            for name, text in headers.items()
        )
        and headers.get("x-goog-if-generation-match") == "0"
        and RANGE.fullmatch(headers.get("x-goog-content-length-range", "")) is not None
    )


def _contiguous(items):
    return [item["index"] for item in items] == list(range(len(items)))


def parse_response(op, value):
    """A /state 200 answer in its canonical form, or None when it is invalid.

    Mirrors the website's models (extra fields refused, strict types), so the
    job acts only on what the website could have sent.
    """
    base = {"next_poll_seconds", "checkpoint_now"}
    extra = {
        "describe": {
            "sid",
            "incarnation",
            "checkpoint_seconds",
            "head",
            "workspace_id",
            "max_bytes",
        },
        "begin": {"seq", "expires_at", "parts", "m", "c"},
    }.get(op, set())
    if not _object(value, {"next_poll_seconds"} | extra, base | extra):
        return None
    now = value.get("checkpoint_now")
    if not _integer(value["next_poll_seconds"], POLL_MIN, POLL_MAX) or not (
        now is None or (_object(now, {"request_id"}) and canonical_uuid(now["request_id"]))
    ):
        return None
    if op == "describe":
        head = value["head"]
        if not (
            isinstance(value["sid"], str)
            and _SID.fullmatch(value["sid"])
            and _integer(value["incarnation"], 1, MAX_INCARNATION)
            and _integer(value["checkpoint_seconds"], CHECKPOINT_MIN, CHECKPOINT_MAX)
            and _workspace_id(value["workspace_id"])
            and _integer(value["max_bytes"], 1, MAX_BYTES)
        ):
            return None
        if head is not None and not (
            _object(head, {"seq", "statement_sha256", "c", "m", "parts"})
            and _integer(head["seq"], 1, MAX_SEQ)
            and isinstance(head["statement_sha256"], str)
            and _DIGEST.fullmatch(head["statement_sha256"])
            and _download(head["c"])
            and _download(head["m"])
            and isinstance(head["parts"], list)
            and 1 <= len(head["parts"]) <= MAX_PARTS
            and all(
                _object(part, {"index", "url", "generation"})
                and _integer(part["index"], 0, MAX_PARTS - 1)
                and _download({k: part[k] for k in ("url", "generation")})
                for part in head["parts"]
            )
            and _contiguous(head["parts"])
        ):
            return None
    if op == "begin":
        parts = value["parts"]
        if not (
            _integer(value["seq"], 1, MAX_SEQ)
            and _integer(value["expires_at"], 0, LATEST)
            and isinstance(parts, list)
            and 1 <= len(parts) <= MAX_PARTS
            and all(
                _upload(part, ("index",)) and _integer(part["index"], 0, MAX_PARTS - 1)
                for part in parts
            )
            and _contiguous(parts)
            and _upload(value["m"])
            and _upload(value["c"])
        ):
            return None
    return {"checkpoint_now": None, **value}


def parse_error(value):
    if not (
        _object(value, {"detail", "code"}, {"retry_after"})
        and isinstance(value["detail"], str)
        and 1 <= len(value["detail"]) <= 300
        and value["code"] in ERROR_STATUS
    ):
        return None
    retry = value.get("retry_after")
    if (value["code"] in RETRY_CODES) != (retry is not None) or (
        retry is not None and not _integer(retry, 1, 86400)
    ):
        return None
    return {"retry_after": None, **value}


def object_path(url):
    """The object name in a path-style Cloud Storage URL."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
    return path.split("/", 2)[2] if path.count("/") >= 2 else ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        return None


def _opener():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect,
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )


def post_json(origin, token, body, *, timeout=20, limit=RESPONSE_BYTES):
    """POST one /state body; returns (status, decoded body or None).

    Raises Transport("transport") when the website cannot be reached and
    Transport("response_too_large") for a body over ``limit``.
    """
    request = urllib.request.Request(
        origin + STATE_PATH,
        data=json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode(),
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with _opener().open(request, timeout=timeout) as response:
            status, raw = response.status, response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(limit + 1)
        except OSError:
            raw = b""
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        raise Transport() from None
    if len(raw) > limit:
        raise Transport("response_too_large")
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, None


class StateClient:
    """``POST`` /state with the run token; one call per operation."""

    def __init__(self, origin, token, *, post=None, timeout=20):
        self.origin, self._token, self.timeout = origin, token, timeout
        # Tests inject post(body) -> (status, value); production uses HTTPS.
        self.transport = post
        self.observer = None

    def __repr__(self):
        return "StateClient(<run token>)"

    def _post(self, body):
        return post_json(self.origin, self._token, body, timeout=self.timeout)

    def call(self, op, **fields):
        body = {"protocol": PROTOCOL, "op": op, **fields}
        status, value = (self.transport or self._post)(body)
        if status == 200:
            response = parse_response(op, value)
            if response is None:
                raise Transport("response_invalid")
            if self.observer is not None:
                self.observer(response)
            return response
        if status == 401:
            raise CredentialEnded
        error = parse_error(value) if status in {409, 413, 429} else None
        if error is not None and ERROR_STATUS[error["code"]] == status:
            raise Refused(error["code"], status, error["retry_after"])
        raise Transport(f"http_{status}" if type(status) is int and 100 <= status <= 599 else "http")


class Storage:
    """Signed-URL object reads and create-only writes (no proxy, no redirect)."""

    def put(self, url, headers, data, timeout=HTTP_SECONDS):
        request = urllib.request.Request(
            url,
            data=data,
            method="PUT",
            headers={**headers, "Content-Type": "application/octet-stream"},
        )
        try:
            with _opener().open(request, timeout=timeout) as response:
                generation = response.headers.get("x-goog-generation", "")
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 412}:
                raise Rejected(f"http_{exc.code}") from None
            raise Transport(f"http_{exc.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            raise Transport() from None
        if not generation.isdigit() or not 1 <= int(generation) <= MAX_GENERATION:
            raise Transport("generation_missing")
        return int(generation)

    def get(self, url, timeout=HTTP_SECONDS):
        try:
            return _opener().open(urllib.request.Request(url), timeout=timeout)
        except urllib.error.HTTPError as exc:
            raise Transport(f"http_{exc.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            raise Transport() from None
