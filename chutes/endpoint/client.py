"""``EndpointClient``: call a vms.chutes.ai endpoint through the site validator.

Before anything is encrypted for an instance, the client compares the endpoint's current view with
the trust file, fetches evidence for a fresh nonce and verifies it (``chutes.endpoint.verify``, or
``chutes.endpoint.vm_verify`` for an endpoint on the owner's TDX VM); a verdict is kept for at most
900 s and only for the key it verified. The request is then sealed with E2E v2
(``chutes.endpoint.crypto``) to the attested key and relayed; an unsealed answer is a failure. A
refused admission resends the same sealed request once, to the same instance, so one call never
runs the application twice (``call``). What E2E v2 covers: docs/endpoints.md.
"""

from __future__ import annotations

import asyncio
import collections
import concurrent.futures
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import quote, urlsplit

import requests

from chutes.endpoint import crypto, extractive, trust as endpoint_trust, verify, vm_verify
from chutes.endpoint.errors import EndpointError
from chutes.util import rate_limit

logger = logging.getLogger("chutes.endpoint")

KEY_HEADER = "X-Chutes-Endpoint-Key"
KEY_PATTERN = re.compile(r"cek_[0-9a-f]{32}_[A-Za-z0-9_-]{43}")
MAX_CACHE_SECONDS = 900
MAX_LISTING_BYTES = 1024 * 1024
# A TDX VM endpoint's listing carries up to 16 measurement documents of 64 KiB each in base64.
MAX_VM_LISTING_BYTES = 4 * 1024 * 1024
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 256 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
# An unsealed E2E answer (the relay's JSON refusal of at most 64 KiB, or a runtime refusal).
MAX_UNSEALED_BYTES = 1024 * 1024
MAX_SSE_LINE = 64 * 1024 * 1024
# The unsealed validator refusals after which the same blob is sent once more (``call``).
RESENT_AFTER = frozenset({(409, "endpoint_instance_not_ready"), (403, "endpoint_nonce_invalid")})
# Refusals that say "try again later" (``EndpointHTTPError.retryable``): the validator's or the
# instance's busy refusal. Unauthenticated, like every unsealed refusal.
RETRYABLE_CODES = frozenset({"endpoint_busy", "e2e_v2_busy"})
# A listing's nonces are used until this many seconds before the validator's expiry.
NONCE_MARGIN_SECONDS = 5
_monotonic = time.monotonic
# One verification at a time in this process: amd_kds.reuse substitutes chutes-attest's SEV-SNP
# verifier for its block and refuses a second concurrent block, so verifications wait instead.
_VERIFY_LOCK = threading.Lock()


class EndpointRefusal(EndpointError):
    """Refused by this client before any request body was encrypted or sent."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Endpoint call refused ({code}): {text}")


class EndpointOutputRefused(EndpointError):
    """The extractive-output check (``chutes.endpoint.extractive``) refused: ``code``
    ``endpoint_output_not_extractive`` (an answer; nothing of it is returned, kept or logged, and
    the request is not sent again), ``endpoint_output_check_request_invalid`` or
    ``endpoint_output_check_stream`` (before anything is sent); ``reason``, ``message_index`` and
    ``instance_id`` (None before sending)."""

    def __init__(self, code: str, reason: str, message_index=None, instance_id=None):
        self.code, self.reason = code, reason
        self.message_index, self.instance_id = message_index, instance_id
        super().__init__(
            f"Endpoint answer refused ({code}): {reason}"
            + (f", message {message_index}" if message_index is not None else "")
        )


def website_view(profile=None):
    """A ``view`` source for :class:`EndpointClient`: the endpoint's current view, which the
    website relays to this computer's paired session (``vms auth login``):
    ``POST /api/compute/cli/endpoints/trust-record``, whose ``endpoint`` is the validator's view
    under the caller's own session (``callers`` included). ``profile``: the website (``vms``),
    else the site this client was installed for."""

    def read(endpoint_id):
        from chutes.entrypoint import website_auth
        from chutes.entrypoint.endpoint import cli_request

        name = website_auth.required_profile(profile)
        record = cli_request(name, "trust-record", {"endpoint_id": endpoint_id})
        return record.get("endpoint")

    return read


class EndpointVerificationFailed(EndpointRefusal):
    """The instance did not verify; ``rows`` are the check's rows. The code is
    ``endpoint_unverified``, or the failing isolation check's (``verify.refusal_code``:
    ``endpoint_isolation_unattested``, ``_mode_mismatch``, ``_callers_mismatch``,
    ``_unenforced``)."""

    def __init__(self, instance_id: str, rows: list):
        self.instance_id, self.rows = instance_id, rows
        failed = ", ".join(row["row"] for row in rows if row["status"] != "pass")
        super().__init__(
            verify.refusal_code(rows),
            f"instance {instance_id} did not verify (failed or not run: {failed}); nothing was "
            "encrypted or sent",
        )


class EndpointHTTPError(EndpointError):
    """The validator (or, relayed, the instance) answered an error. ``encrypted`` is True when
    ``detail`` is the instance's sealed answer (the application's error) and ``status`` the status
    sealed with it; otherwise ``detail`` is the plaintext refusal of the validator, a TDX VM's E2E
    ingress or the runtime (before it opened the request, or its v2 binding refusal), with the
    presented status. ``retryable`` is True for a refusal that says to try again later (a busy code
    or a ``Retry-After``)."""

    def __init__(self, status: int, code: Optional[str], detail, retry_after=None):
        self.status, self.code, self.detail, self.retry_after = status, code, detail, retry_after
        self.encrypted = False
        super().__init__(status, code)

    @property
    def retryable(self) -> bool:
        return not self.encrypted and (self.code in RETRYABLE_CODES or self.retry_after is not None)

    def __str__(self) -> str:
        text = f"HTTP {self.status}" + (f" {self.code}" if self.code else "")
        if self.detail and not self.code:
            shown = self.detail
            if isinstance(shown, (bytes, bytearray)):
                shown = bytes(shown).decode("utf-8", "replace")
            source = "the instance's encrypted answer" if self.encrypted else "plaintext"
            text += f" ({source}): {str(shown)[:500]}"
        return text


@dataclass
class Verdict:
    instance_id: str
    e2e_pubkey: str
    serving_spki_sha256: str
    verified_at: float
    rows: list


def _https_origin(value) -> str:
    parts = urlsplit(value) if isinstance(value, str) else None
    if (
        parts is None
        or parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise EndpointRefusal("endpoint_base_invalid", "base_url must be an https:// origin")
    return value.rstrip("/")


def _run(factory):
    """``asyncio.run(factory())``, on a worker thread when this thread already runs a loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(factory())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


def _bounded(response, limit) -> bytes:
    raw = bytearray()
    for chunk in response.iter_content(65536):
        raw.extend(chunk)
        if len(raw) > limit:
            raise EndpointError(f"the answer exceeds {limit} bytes")
    return bytes(raw)


def _retry_after(response):
    value = response.headers.get("Retry-After")
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 6:
        return int(value.strip())
    return None


# A refusal body is parsed as JSON only up to this nesting depth (the endpoint routes' refusals are
# ``{"detail": {"code": ...}}``, depth 2): a deeper body is taken as text, never recursed into.
MAX_REFUSAL_DEPTH = 32
_JSON_SPECIAL = re.compile(rb'[\[\]{}"\\]')


def _nested_beyond(raw: bytes, limit: int) -> bool:
    """True when the JSON text's arrays and objects nest deeper than ``limit``. Strings are
    skipped as JSON tokenizes them (a backslash escapes the next character); one pass over the
    special characters, so linear in ``raw``."""
    if raw.count(b"[") + raw.count(b"{") <= limit:
        return False
    depth, in_string, escaped = 0, False, -1
    for match in _JSON_SPECIAL.finditer(raw):
        at = match.start()
        if at == escaped:
            continue
        char = raw[at]
        if in_string:
            if char == 0x5C:  # backslash
                escaped = at + 1
            elif char == 0x22:  # quote
                in_string = False
        elif char == 0x22:
            in_string = True
        elif char in (0x5B, 0x7B):  # [ {
            depth += 1
            if depth > limit:
                return True
        elif char in (0x5D, 0x7D):  # ] }
            depth -= 1
    return False


def _http_error(response, raw: bytes) -> EndpointHTTPError:
    """``{"detail": {"code": ...}}`` (the endpoint routes' refusals) or ``{"detail": text}``; a
    body nested deeper than :data:`MAX_REFUSAL_DEPTH` is text."""
    code, detail = None, None
    try:
        body = (
            json.loads(raw) if raw and not _nested_beyond(bytes(raw), MAX_REFUSAL_DEPTH) else None
        )
    except (ValueError, RecursionError):
        body = None
    if isinstance(body, dict):
        detail = body.get("detail")
        if isinstance(detail, dict) and isinstance(detail.get("code"), str):
            code = detail["code"] if re.fullmatch(r"[a-z0-9_]{1,64}", detail["code"]) else None
    elif raw:
        detail = raw[:2048].decode("utf-8", "replace")
    return EndpointHTTPError(response.status_code, code, detail, _retry_after(response))


# A TDX VM endpoint's unsealed refusals: the 15 codes of its E2E ingress with their statuses; the
# relay passes only these exact bodies. Retry-After comes only with e2e_v2_busy (1 to 180 s).
VM_REFUSALS = {
    "e2e_v2_undecryptable": 400,
    "e2e_v2_malformed": 400,
    "e2e_v2_identity_unknown": 503,
    "e2e_v2_wrong_endpoint": 403,
    "e2e_v2_wrong_instance": 403,
    "e2e_v2_method": 405,
    "e2e_v2_wrong_path": 403,
    "e2e_v2_route_not_served": 404,
    "e2e_v2_stream_mismatch": 400,
    "e2e_v2_stale": 400,
    "e2e_v2_from_the_future": 400,
    "e2e_v2_replayed": 409,
    "e2e_v2_busy": 503,
    "e2e_v2_app_failed": 502,
    "e2e_v2_answer_too_large": 502,
}
VM_REFUSAL_BODIES = {
    json.dumps({"detail": {"code": code}}, separators=(",", ":")).encode("ascii"): code
    for code in VM_REFUSALS
}
VM_RETRY_AFTER_MAX = 180
# The validator's own codes on the data plane (``endpoint_*``), which it answers itself.
_VALIDATOR_CODE = re.compile(r"endpoint_[a-z0-9_]{1,55}")


def _vm_http_error(response, raw: bytes) -> EndpointHTTPError:
    """A TDX VM endpoint's unsealed refusal: one of the 15 exact bodies with its status, or the
    validator's own ``endpoint_*`` code; anything else keeps only the status. ``Retry-After`` (1 to
    180) is kept only with ``e2e_v2_busy`` and the validator's own codes."""
    status = response.status_code
    code = VM_REFUSAL_BODIES.get(bytes(raw))
    if code is not None and VM_REFUSALS[code] != status:
        code = None
    if code is None:
        parsed = _http_error(response, raw)
        if parsed.code is not None and _VALIDATOR_CODE.fullmatch(parsed.code):
            code = parsed.code
    retry_after = _retry_after(response)
    keeps = code is not None and (
        code in RETRYABLE_CODES or _VALIDATOR_CODE.fullmatch(code) is not None
    )
    if not keeps or retry_after is None or not 1 <= retry_after <= VM_RETRY_AFTER_MAX:
        retry_after = None
    return EndpointHTTPError(status, code, None if code is None else {"code": code}, retry_after)


def _json_or_bytes(plain: bytes):
    try:
        return json.loads(plain)
    except (ValueError, UnicodeDecodeError):
        return plain


class EndpointClient:
    """One endpoint at one site validator, with one endpoint key and one trust file.

    ``base_url``: the site validator origin (``endpoint_trust.VALIDATOR_ORIGINS["vms"]`` for the
    vms profile).
    ``endpoint_id``: the endpoint id (its chute id). ``key``: ``cek_<key id>_<secret>``.
    ``trust_file``: the file ``chutes endpoint trust save`` wrote (a path or a loaded
    ``EndpointTrust``); E2E calls need it, plaintext owner-mode calls do not. ``ca_file``: the
    CA the validator's TLS certificate must chain to, instead of the profile's built-in one.
    ``view``: a function of the endpoint id returning the endpoint's current view (for example
    ``website_view("vms")``); an E2E call compares its callers, owner, mode and routes with the
    trust file before it verifies the instance.
    """

    def __init__(
        self,
        base_url,
        endpoint_id,
        key,
        trust_file=None,
        *,
        ca_file=None,
        timeout: float = 1800.0,
        cache_seconds: float = MAX_CACHE_SECONDS,
        session: Optional[requests.Session] = None,
        view=None,
        require_output_check: bool = False,
    ):
        try:
            self.endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint_id)
        except ValueError as exc:
            raise EndpointRefusal("endpoint_id_invalid", str(exc)) from None
        if not isinstance(key, str) or KEY_PATTERN.fullmatch(key) is None:
            raise EndpointRefusal(
                "endpoint_key_invalid", "the endpoint key is not cek_<32 hex>_<43 base64url>"
            )
        self._key = key
        if trust_file is None or isinstance(trust_file, endpoint_trust.EndpointTrust):
            self.trust = trust_file
        else:
            try:
                self.trust = endpoint_trust.load(os.path.expanduser(trust_file))
            except endpoint_trust.EndpointTrustRefusal as exc:
                raise EndpointRefusal(exc.code, exc.text) from None
        if self.trust is not None and self.trust.endpoint_id != self.endpoint_id:
            raise EndpointRefusal(
                "endpoint_trust_other", f"the trust file is for endpoint {self.trust.endpoint_id}"
            )
        if require_output_check and (self.trust is None or self.trust.output_check is None):
            # A trust file saved again without the check is refused here, not silently used.
            raise EndpointRefusal(
                "endpoint_output_check_required",
                "this endpoint's trust file does not turn the extractive-output check on; save it "
                "again with --output-check extractive-v1",
            )
        self.base_url = _https_origin(base_url)
        if ca_file is not None:
            ca = Path(ca_file)
        else:
            profile = self.trust.profile if self.trust is not None else None
            if profile is None:
                profile = next(
                    (
                        name
                        for name, origin in endpoint_trust.VALIDATOR_ORIGINS.items()
                        if origin == self.base_url
                    ),
                    None,
                )
            ca = endpoint_trust.validator_ca_path(profile) if profile is not None else None
        if ca is None or not ca.is_file():
            raise EndpointRefusal(
                "endpoint_ca_unknown",
                "no site validator CA is known for this endpoint; pass ca_file (verification is "
                "never disabled)",
            )
        self.ca_file = ca
        self.timeout = timeout
        self.cache_seconds = min(max(float(cache_seconds), 0.0), float(MAX_CACHE_SECONDS))
        self._session = session or requests.Session()
        self._session.trust_env = False
        self._session.verify = str(ca)
        self._view_source = view
        self._lock = threading.Lock()
        self._verdicts: dict[str, Verdict] = {}
        self._listing: Optional[dict] = None
        self.last_rows: Optional[list] = None
        # Extractive-output refusals per instance, for the caller's own circuit breaker.
        self.output_refusals: collections.Counter = collections.Counter()

    @property
    def vm(self) -> bool:
        """The trust file is a TDX VM endpoint's (v3)."""
        return self.trust is not None and self.trust.kind == endpoint_trust.VM_KIND

    # --- HTTP ---------------------------------------------------------------------------------

    def _url(self, suffix: str) -> str:
        return f"{self.base_url}/endpoints/{quote(self.endpoint_id, safe='')}{suffix}"

    def _send(self, method, suffix, *, params=None, headers=None, data=None, json_body=None):
        try:
            return self._session.request(
                method,
                self._url(suffix),
                params=params,
                headers={KEY_HEADER: self._key, **(headers or {})},
                data=data,
                json=json_body,
                timeout=(10, self.timeout),
                allow_redirects=False,
                stream=True,
                verify=str(self.ca_file),
            )
        except requests.RequestException as exc:
            # Never the exception's text: it may name the request.
            raise EndpointError(
                f"the site validator did not answer ({type(exc).__name__})"
            ) from None

    def _get_json(self, suffix, params, limit):
        response = self._send("GET", suffix, params=params)
        with response:
            raw = _bounded(response, limit if response.status_code == 200 else MAX_ERROR_BYTES)
            if response.status_code != 200:
                raise _http_error(response, raw)
        try:
            value = json.loads(raw)
        except (ValueError, RecursionError):
            raise EndpointError("the site validator's answer is not JSON") from None
        if not isinstance(value, dict):
            raise EndpointError("the site validator's answer is not a JSON object")
        return value

    # --- discovery, evidence and verification ------------------------------------------------

    def discover(self) -> dict:
        """``GET /endpoints/{id}/instances``, checked: ``{instances: {instance_id: entry}}`` with
        each entry's nonces and the local time they stop being used."""
        if self.vm:
            return self._discover_vm()
        value = self._get_json("/instances", None, MAX_LISTING_BYTES)
        if value.get("endpoint_id") not in (None, self.endpoint_id):
            raise EndpointError("the listing names another endpoint")
        instances = value.get("instances")
        expires_in = value.get("nonce_expires_in")
        if not isinstance(instances, list) or not instances:
            raise EndpointError("the listing names no instance")
        if type(expires_in) not in (int, float) or not 0 < expires_in <= 3600:
            raise EndpointError("the listing's nonce_expires_in is invalid")
        callers = value.get("callers")
        if callers is not None and (
            not isinstance(callers, list) or any(not isinstance(item, str) for item in callers)
        ):
            raise EndpointError("the listing's callers are malformed")
        entries = {}
        for item in instances:
            try:
                verify.validate_listing_entry(item)
            except ValueError as exc:
                raise EndpointError(f"the listing is malformed: {exc}") from None
            nonces = item.get("nonces")
            if (
                not isinstance(nonces, list)
                or not nonces
                or any(
                    not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", n)
                    for n in nonces
                )
            ):
                raise EndpointError("the listing's nonces are malformed")
            entries[item["instance_id"]] = {**item, "nonces": list(nonces)}
        listing = {
            "instances": entries,
            "callers": callers,
            "usable_until": _monotonic() + float(expires_in) - NONCE_MARGIN_SECONDS,
        }
        with self._lock:
            self._listing = listing
        return listing

    def _discover_vm(self) -> dict:
        """A TDX VM endpoint's listing (``vm_verify.validate_listing``): its instances in the
        listing's order, each with its E2E key and nonces; the endpoint's view fields and signed
        measurement documents."""
        value = self._get_json("/instances", None, MAX_VM_LISTING_BYTES)
        try:
            parsed = vm_verify.validate_listing(value, self.endpoint_id)
        except vm_verify.ListingInvalid as exc:
            raise EndpointRefusal(vm_verify.LISTING_INVALID, str(exc)) from None
        entries = {
            item.instance_id: {
                "instance_id": item.instance_id,
                "e2e_pubkey": item.e2e_pubkey,
                "nonces": list(item.nonces),
                "vm": item,
            }
            for item in parsed["instances"]
        }
        listing = {
            "instances": entries,
            "callers": parsed["callers"],
            "vm_listing": parsed,
            "usable_until": _monotonic() + parsed["nonce_expires_in"] - NONCE_MARGIN_SECONDS,
        }
        with self._lock:
            self._listing = listing
        return listing

    def fetch_evidence(self, instance_id: str, nonce: str) -> dict:
        return self._get_json(
            "/evidence", {"instance_id": instance_id, "nonce": nonce}, MAX_EVIDENCE_BYTES
        )

    def _fresh_evidence(self, instance_id: str) -> tuple[str, dict]:
        """A fresh nonce and the instance's evidence for it. A 429 that names a time
        (``Retry-After``: the machine or the validator is busy with others) is asked again after it,
        for another nonce, within the bounds of ``chutes.util.rate_limit``."""
        waited, attempt = 0, 1
        while True:
            nonce = secrets.token_hex(32)
            try:
                return nonce, self.fetch_evidence(instance_id, nonce)
            except EndpointHTTPError as exc:
                if exc.status != 429 or exc.retry_after is None:
                    raise
                wait = max(exc.retry_after, 1)
                if attempt >= rate_limit.MAX_ATTEMPTS or waited + wait > rate_limit.max_wait():
                    raise
            logger.info("the endpoint's machine is busy; asking again in %d s", wait)
            rate_limit._sleep(wait)
            waited, attempt = waited + wait, attempt + 1

    def verify_instance(self, entry: dict) -> Verdict:
        """Steps 2 to 4 for one listing entry; raises :class:`EndpointRefusal` (including
        :class:`EndpointVerificationFailed`) on any failure."""
        if self.trust is None:
            raise EndpointRefusal(
                "endpoint_trust_required", "an E2E call needs the endpoint's trust file"
            )
        if self.vm:
            return self._verify_vm(entry)
        problem = verify.preflight_problem(self.trust)
        if problem is not None:
            raise EndpointRefusal("endpoint_verifier_unavailable", problem)
        view_row = self.check_view()
        nonce, evidence = self._fresh_evidence(entry["instance_id"])
        context = verify.build_context(self.trust, entry, nonce)
        from chutes.entrypoint import container_firmware

        try:
            context["firmware"] = verify.firmware_record(self.trust, evidence, timeout=30.0)
        except container_firmware.ContainerFirmwareRefusal as exc:
            raise EndpointRefusal(exc.code, exc.text) from None
        from chutes.entrypoint import amd_kds

        now = datetime.now(timezone.utc)

        async def evaluate():
            # Connect's AMD KDS reuse: one KDS fetch of a chip's VCEK and chain, kept on disk.
            with amd_kds.reuse():
                return await verify.evaluate_endpoint(evidence, context, now=now)

        try:
            with _VERIFY_LOCK:
                passed, rows = _run(evaluate)
        except Exception as exc:  # noqa: BLE001 - no verdict is a refusal, never a pass
            from chutes.entrypoint.runtime_statement_check import _reason

            raise EndpointRefusal(
                "endpoint_check_incomplete", f"the check could not complete: {_reason(exc)}"
            ) from None
        rows = [view_row, *rows]
        self.last_rows = rows
        if not passed:
            raise EndpointVerificationFailed(entry["instance_id"], rows)
        statement = evidence["statement"]
        verdict = Verdict(
            instance_id=entry["instance_id"],
            e2e_pubkey=statement["keys"]["e2e_pubkey"],
            serving_spki_sha256=statement["keys"]["serving_spki_sha256"],
            verified_at=_monotonic(),
            rows=rows,
        )
        with self._lock:
            self._verdicts[entry["instance_id"]] = verdict
        return verdict

    def _vm_preflight(self) -> None:
        from chutes.entrypoint import confidential as c

        installed = c._installed_verifier_version()
        if installed is None or not c._verifier_version_ok(installed, c.GCP_TDX_ATTEST_MIN_VERSION):
            raise EndpointRefusal(
                "endpoint_verifier_unavailable",
                "Verifying a TDX VM endpoint needs chutes-attest with Google's TDX provenance "
                "check (0.6.0 or later). " + c._ATTEST_HELP,
            )

    def _vm_evidence(self, instance_id: str, nonce: bytes) -> bytes:
        """The VM's ``/attest`` body relayed for this nonce, as bytes (at most one byte more than
        the reader rules take, so a longer one is refused by them)."""
        response = self._send(
            "GET", "/evidence", params={"instance_id": instance_id, "nonce": nonce.hex()}
        )
        with response:
            try:
                raw = _bounded(
                    response,
                    (
                        vm_verify.MAX_ATTEST_BYTES + 1
                        if response.status_code == 200
                        else MAX_ERROR_BYTES
                    ),
                )
            except EndpointError:
                raise EndpointRefusal(
                    vm_verify.ATTEST_INVALID, "the VM's /attest answer exceeds 65,536 bytes"
                ) from None
            if response.status_code != 200:
                raise _http_error(response, raw)
        return raw

    def _verify_vm(self, entry: dict) -> Verdict:
        """A TDX VM endpoint's instance (``vm_verify``): the view row from the listing, then the
        VM's evidence for 32 fresh random bytes and every row. A decided failure raises
        :class:`EndpointVerificationFailed` with its row's code; no verdict raises
        ``endpoint_check_incomplete``."""
        self._vm_preflight()
        view_row = self.check_view()
        with self._lock:
            listing = self._listing
        documents = listing["vm_listing"]["documents"] if listing is not None else []
        nonce = secrets.token_bytes(vm_verify.NONCE_BYTES)
        raw = self._vm_evidence(entry["instance_id"], nonce)
        now = datetime.now(timezone.utc)
        try:
            with _VERIFY_LOCK:
                rows = _run(
                    lambda: vm_verify.evaluate(
                        self.trust, entry["vm"], documents, raw, nonce, now=now
                    )
                )
        except Exception as exc:  # noqa: BLE001 - no verdict is a refusal, never a pass
            from chutes.entrypoint.runtime_statement_check import _reason

            raise EndpointRefusal(
                vm_verify.INCOMPLETE, f"the check could not complete: {_reason(exc)}"
            ) from None
        rows = [view_row, *rows]
        self.last_rows = rows
        code = vm_verify.refusal(rows)
        if code == vm_verify.INCOMPLETE:
            unfinished = ", ".join(row["row"] for row in rows if row.get("incomplete"))
            raise EndpointRefusal(
                vm_verify.INCOMPLETE,
                f"the check of instance {entry['instance_id']} could not reach a verdict ({unfinished}); "
                "nothing was encrypted or sent: try again",
            )
        if code is not None:
            raise EndpointVerificationFailed(entry["instance_id"], rows)
        verdict = Verdict(
            instance_id=entry["instance_id"],
            e2e_pubkey=entry["e2e_pubkey"],
            serving_spki_sha256=None,
            verified_at=_monotonic(),
            rows=rows,
        )
        with self._lock:
            self._verdicts[entry["instance_id"]] = verdict
        return verdict

    def _check_vm_view(self) -> dict:
        """A TDX VM endpoint's view row: the listing's owner, mode, routes, callers and ``vm``
        block against the trust file (``vm_verify.view_differences``)."""
        with self._lock:
            listing = self._listing
        if listing is None:
            listing = self.discover()
        parsed = listing["vm_listing"]
        differs = vm_verify.view_differences(self.trust, parsed)
        if "callers" in differs:
            added = sorted(set(parsed["callers"]) - set(self.trust.callers))
            removed = sorted(set(self.trust.callers) - set(parsed["callers"]))
            raise EndpointRefusal(
                "endpoint_callers_changed",
                "the endpoint's callers differ from your trust file ("
                + "; ".join(
                    part
                    for part in (
                        f"added {', '.join(added)}" if added else "",
                        f"removed {', '.join(removed)}" if removed else "",
                    )
                    if part
                )
                + "); every listed caller is trusted as much as the owner's code. Nothing was "
                "encrypted or sent",
            )
        if differs:
            raise EndpointRefusal(
                "endpoint_view_changed",
                "the endpoint's current listing differs from your trust file: "
                + ", ".join(differs)
                + ". Nothing was encrypted or sent",
            )
        sources = "the listing's"
        if self._view_source is not None:
            # A view source (e.g. website_view()) is compared too (endpoint_trust.compare_view,
            # its kind and vm block included): both must name the trust file's endpoint.
            view = self.current_view_source()
            try:
                differs = endpoint_trust.compare_view(self.trust, view)
            except ValueError as exc:
                raise EndpointRefusal(
                    "endpoint_callers_unchecked", f"the endpoint's current view is invalid: {exc}"
                ) from None
            if differs:
                raise EndpointRefusal(
                    (
                        "endpoint_callers_changed"
                        if differs == ["callers"]
                        else "endpoint_view_changed"
                    ),
                    "the endpoint's current view differs from your trust file: "
                    + ", ".join(differs)
                    + ". Nothing was encrypted or sent",
                )
            sources = "the listing's and the view's"
        callers = ", ".join(self.trust.callers) or "anyone with one of the owner's keys (owner mode)"
        return {
            "row": "view",
            "status": "pass",
            "detail": f"{sources} owner, mode, routes, callers, image, measurement key, machine "
            f"type and region are your trust file's; callers: {callers}",
            "checks": [],
        }

    def current_view_source(self) -> dict:
        """The ``view`` source's answer for this endpoint (a JSON object), or
        :class:`EndpointRefusal` ``endpoint_callers_unchecked``."""
        try:
            view = self._view_source(self.endpoint_id)
        except EndpointError:
            raise
        except Exception as exc:  # noqa: BLE001 - an unread view is a refusal, never a pass
            raise EndpointRefusal(
                "endpoint_callers_unchecked",
                f"the endpoint's current view could not be read ({type(exc).__name__})",
            ) from None
        if not isinstance(view, dict):
            raise EndpointRefusal(
                "endpoint_callers_unchecked", "the endpoint's current view is not a JSON object"
            )
        return view

    def current_view(self) -> dict:
        """The endpoint's current caller set (and, from a ``view`` source, its owner, mode and
        routes): the listing's ``callers`` when the validator names them there, else the
        ``view`` source's answer. ``EndpointRefusal`` ``endpoint_callers_unchecked`` when neither
        can be read."""
        with self._lock:
            listing = self._listing
        listed = listing.get("callers") if listing is not None else None
        if listed is not None:
            return {"source": "listing", "callers": list(listed)}
        if self._view_source is None:
            raise EndpointRefusal(
                "endpoint_callers_unchecked",
                "the endpoint's current caller set cannot be read with the key alone; pass "
                "view= (e.g. chutes.endpoint.website_view(), with vms auth login)",
            )
        try:
            view = self._view_source(self.endpoint_id)
        except EndpointError:
            raise
        except Exception as exc:  # noqa: BLE001 - an unread view is a refusal, never a pass
            raise EndpointRefusal(
                "endpoint_callers_unchecked",
                f"the endpoint's current view could not be read ({exc})",
            ) from None
        if not isinstance(view, dict):
            raise EndpointRefusal(
                "endpoint_callers_unchecked", "the endpoint's current view is not a JSON object"
            )
        return {"source": "view", **view}

    def check_view(self) -> dict:
        """The endpoint's current view against the trust file (callers as sets; owner, mode
        and routes when the source names them). Returns the ``callers`` row for the check's rows;
        raises ``EndpointRefusal`` before any evidence is fetched. A TDX VM endpoint's row compares
        its listing (:meth:`_check_vm_view`)."""
        if self.vm:
            return self._check_vm_view()
        view = self.current_view()
        source = view.pop("source")
        if source == "listing":
            try:
                endpoint_trust.validate_callers(
                    view["callers"], self.trust.mode, self.trust.owner, "listing.callers"
                )
            except ValueError as exc:
                raise EndpointRefusal("endpoint_callers_unchecked", str(exc)) from None
            differs = [] if set(view["callers"]) == set(self.trust.callers) else ["callers"]
        else:
            try:
                differs = endpoint_trust.compare_view(self.trust, view)
            except ValueError as exc:
                raise EndpointRefusal(
                    "endpoint_callers_unchecked", f"the endpoint's current view is invalid: {exc}"
                ) from None
        if "callers" in differs:
            added, removed = endpoint_trust.caller_changes(self.trust, view)
            raise EndpointRefusal(
                "endpoint_callers_changed",
                "the endpoint's callers differ from your trust file ("
                + "; ".join(
                    part
                    for part in (
                        f"added {', '.join(added)}" if added else "",
                        f"removed {', '.join(removed)}" if removed else "",
                    )
                    if part
                )
                + "); every listed caller is trusted as much as the owner's code. Nothing was "
                "encrypted or sent",
            )
        if differs:
            raise EndpointRefusal(
                "endpoint_view_changed",
                "the endpoint's current view differs from your trust file: "
                + ", ".join(differs)
                + ". Nothing was encrypted or sent",
            )
        callers = ", ".join(self.trust.callers) or "anyone with one of the owner's keys (owner mode)"
        return {
            "row": "callers",
            "status": "pass",
            "detail": f"the endpoint's current callers ({'listing' if source == 'listing' else 'view'}) "
            f"are your trust file's: {callers}; each is trusted as much as the owner's code",
            "checks": [],
        }

    def _fresh(self, entry) -> Optional[Verdict]:
        with self._lock:
            verdict = self._verdicts.get(entry["instance_id"])
        if (
            verdict is None
            or _monotonic() - verdict.verified_at >= self.cache_seconds
            or verdict.e2e_pubkey != entry["e2e_pubkey"]
            or verdict.serving_spki_sha256 != entry.get("serving_spki_sha256")
        ):
            return None
        return verdict

    def _take_nonce(self, instance_id) -> Optional[str]:
        with self._lock:
            listing = self._listing
            if listing is None or _monotonic() >= listing["usable_until"]:
                return None
            entry = listing["instances"].get(instance_id)
            if entry is None or not entry["nonces"]:
                return None
            return entry["nonces"].pop(0)

    def _target(self, affinity: Optional[str] = None) -> tuple[Verdict, str]:
        """A verified instance and a nonce for it: with ``affinity``, the listed instance with the
        highest SHA-256(affinity || 0x00 || instance id) (rendezvous hashing: an instance that
        leaves remaps only its own sessions); else a cached verdict that matches the current
        listing, else the first listed instance verified now."""
        with self._lock:
            listing = self._listing
        if listing is None or _monotonic() >= listing["usable_until"]:
            listing = self.discover()
        entries = list(listing["instances"].values())
        if affinity is not None:
            chosen = listing["instances"][
                vm_verify.rendezvous(affinity, [entry["instance_id"] for entry in entries])
            ]
            verdict = self._fresh(chosen) or self.verify_instance(chosen)
        else:
            verdict = next((v for v in map(self._fresh, entries) if v is not None), None)
        if verdict is None:
            verdict = self.verify_instance(entries[0])
        nonce = self._take_nonce(verdict.instance_id)
        if nonce is None:
            # Verification took the listing's nonces past their use, or they are spent: list
            # again; the verified key must still be the one listed.
            nonce = self._relisted_nonce(
                verdict,
                "the verified instance is no longer listed with the key it attested; call again",
            )
        return verdict, nonce

    def _relisted_nonce(self, verdict: Verdict, text: str) -> str:
        """A fresh admission nonce for ``verdict``'s instance from a new listing, which must still
        name that instance with the key and serving SPKI it attested (else
        :class:`EndpointRefusal` ``endpoint_instance_changed`` with ``text``)."""
        entry = self.discover()["instances"].get(verdict.instance_id)
        if (
            entry is None
            or entry["e2e_pubkey"] != verdict.e2e_pubkey
            or entry.get("serving_spki_sha256") != verdict.serving_spki_sha256
        ):
            raise EndpointRefusal("endpoint_instance_changed", text)
        nonce = self._take_nonce(verdict.instance_id)
        if nonce is None:
            raise EndpointError("the listing gave no usable nonce")
        return nonce

    def forget(self, instance_id: Optional[str] = None) -> None:
        """Drop a cached verdict (every one without an argument) and the cached listing."""
        with self._lock:
            if instance_id is None:
                self._verdicts.clear()
            else:
                self._verdicts.pop(instance_id, None)
            self._listing = None

    # --- calls ----------------------------------------------------------------------------------

    def _route(self, path, stream):
        if self.trust is None:
            return None
        route = self.trust.route(path)
        if route is None:
            raise EndpointRefusal(
                "endpoint_route_undeclared", f"{path} is not a route of this endpoint"
            )
        if route["stream"] != stream:
            raise EndpointRefusal(
                "endpoint_stream_mismatch",
                f"{path} is declared {'streaming' if route['stream'] else 'non-streaming'}; call it "
                f"with stream={route['stream']}",
            )
        return route

    @staticmethod
    def _stream_body(body, stream) -> dict:
        if not isinstance(body, dict):
            raise EndpointRefusal("endpoint_body_invalid", "the request body is a JSON object")
        stated = body.get("stream")
        if stream:
            if "stream" in body and stated is not True:
                raise EndpointRefusal(
                    "endpoint_body_invalid", 'a streaming call\'s body must say "stream": true'
                )
            return body if stated is True else {**body, "stream": True}
        if stated is True:
            raise EndpointRefusal(
                "endpoint_body_invalid", 'a non-streaming call\'s body must not say "stream": true'
            )
        return body

    def call(self, path: str, body: dict, stream: bool = False, affinity: Optional[str] = None):
        """An E2E v2 call of the declared route ``path`` with the JSON object ``body``.

        Returns the decrypted answer of a sealed 2xx (its JSON value, or the bytes when it is not
        JSON); with ``stream=True`` an iterator of the decrypted chunks, which raises
        :class:`crypto.E2EError` on a gap, a reordering or a missing sealed end. A sealed error
        raises :class:`EndpointHTTPError` (``encrypted``) with the sealed status; an answer whose
        presented status is not the sealed one, or that does not open as this request's, raises
        :class:`crypto.E2EError`; an unsealed answer is never a success. Every failure is an
        :class:`EndpointError`.

        The request is encrypted once. After ``endpoint_nonce_invalid`` or
        ``endpoint_instance_not_ready`` the client lists again and sends the same blob once more,
        to the same instance only (else ``endpoint_instance_changed``). These refusals are not
        authenticated, so the first attempt may have run: after a resend, ``e2e_v2_replayed`` or
        ``e2e_v2_stale`` means the request ran at most once and its answer did not reach you. One
        call never runs the application twice.

        ``affinity`` (1 to 256 printable characters) keeps calls with the same value on the same
        listed instance (rendezvous hashing). With the trust file's ``output_check`` the answer is
        the extractive check's rebuild (``chutes.endpoint.extractive``)."""
        if self.trust is None:
            raise EndpointRefusal(
                "endpoint_trust_required", "an E2E call needs the endpoint's trust file"
            )
        if affinity is not None and (
            not isinstance(affinity, str)
            or not 1 <= len(affinity) <= 256
            or not affinity.isprintable()
        ):
            raise EndpointRefusal(
                "endpoint_affinity_invalid", "affinity is 1 to 256 printable characters"
            )
        self._route(path, stream)
        check = self.trust.output_check
        sources = None
        if check is not None:
            if stream:
                raise EndpointOutputRefused("endpoint_output_check_stream", "stream")
            try:
                sources = extractive.check_request(body)
            except extractive.ExtractiveRefused as exc:
                raise EndpointOutputRefused(
                    "endpoint_output_check_request_invalid", exc.reason
                ) from None
        body = self._stream_body(body, stream)
        verdict, nonce = self._target(affinity)
        blob, secret = crypto.encrypt_request(
            verdict.e2e_pubkey,
            body,
            endpoint_id=self.endpoint_id,
            instance_id=verdict.instance_id,
            path=path,
            stream=stream,
        )
        for attempt in (0, 1):
            if attempt:
                nonce = self._relisted_nonce(
                    verdict,
                    "the instance this request was encrypted for is no longer listed with the key "
                    "it attested; the request was not sent again (its first attempt may have run)",
                )
            response = self._send(
                "POST",
                "/e2e",
                headers={
                    "X-Instance-Id": verdict.instance_id,
                    "X-E2E-Nonce": nonce,
                    "X-E2E-Path": path,
                    "Content-Type": "application/octet-stream",
                },
                data=blob,
            )
            presented = response.status_code
            content_type = response.headers.get("Content-Type", "").split(";")[0].strip()
            if content_type == "application/octet-stream":
                # The instance's sealed answer (the relay sends the blob alone): its status is the
                # sealed one, and the relay must have presented exactly that.
                with response:
                    raw = _bounded(response, MAX_RESPONSE_BYTES)
                if check is not None:
                    return self._checked_answer(
                        secret, raw, presented, response, body, sources, check, verdict.instance_id
                    )
                return self._sealed_answer(secret, raw, presented, stream, response, vm=self.vm)
            if stream and presented == 200 and content_type == "text/event-stream":
                return self._decrypt_stream(response, secret, presented)
            # Unsealed: the relay's refusal, or the runtime's before (or instead of) opening the
            # request. Never a success, and never more than an error's size is held.
            with response:
                raw = _bounded(response, MAX_UNSEALED_BYTES)
            error = _vm_http_error(response, raw) if self.vm else _http_error(response, raw)
            if attempt == 0 and (presented, error.code) in RESENT_AFTER:
                # The same blob to the same instance with a fresh admission nonce (docstring).
                continue
            if 200 <= presented < 300:
                raise crypto.E2EError(
                    f"HTTP {presented} without the instance's sealed answer is not a success"
                )
            raise error
        raise EndpointError("unreachable")  # pragma: no cover

    @staticmethod
    def _sealed_answer(secret, raw, presented, stream, response, vm=False):
        """A sealed answer's value (a sealed 2xx) or its :class:`EndpointHTTPError` (a TDX VM
        endpoint's carries no ``Retry-After``: the relay passes one only with ``e2e_v2_busy``)."""
        sealed, plain = secret.open_answer(raw)
        if sealed != presented:
            raise crypto.E2EError(
                f"the relay presented HTTP {presented}; the instance sealed {sealed}"
            )
        if not 200 <= sealed < 300:
            error = EndpointHTTPError(
                sealed, None, _json_or_bytes(plain), None if vm else _retry_after(response)
            )
            error.encrypted = True
            raise error
        if stream:
            raise crypto.E2EError("a streaming call was answered with a single sealed answer")
        return _json_or_bytes(plain)

    def _checked_answer(self, secret, raw, presented, response, body, sources, check, instance_id):
        """A sealed answer under the extractive-output check: a sealed error carries no detail
        (the application's error body is discarded); a sealed 2xx is checked and rebuilt, or
        refused (:class:`EndpointOutputRefused`, one warning line, counted per instance)."""
        sealed, plain = secret.open_answer(raw)
        if sealed != presented:
            raise crypto.E2EError(
                f"the relay presented HTTP {presented}; the instance sealed {sealed}"
            )
        if not 200 <= sealed < 300:
            error = EndpointHTTPError(sealed, None, None, None)
            error.encrypted = True
            raise error
        try:
            return extractive.check(body, plain, check["markers"], sources=sources)
        except extractive.ExtractiveRefused as exc:
            reason, index = exc.reason, exc.message_index
        except Exception:  # noqa: BLE001 - any other failure on the VM's bytes is a refusal too
            # Never an unhandled error, and nothing of the VM's answer in the text.
            reason, index = "answer_not_object", None
        self.output_refusals[instance_id] += 1
        logger.warning(
            "endpoint_output_refused endpoint=%s instance=%s rule=%s reason=%s message=%s",
            self.endpoint_id,
            instance_id,
            extractive.RULE,
            reason,
            "-" if index is None else index,
        )
        raise EndpointOutputRefused("endpoint_output_not_extractive", reason, index, instance_id)

    def _decrypt_stream(self, response, secret, presented) -> Iterator[bytes]:
        def lines():
            buffer = b""
            for chunk in response.iter_content(65536):
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    yield line.rstrip(b"\r")
                if len(buffer) > MAX_SSE_LINE:
                    raise EndpointError("an SSE line exceeds its size limit")
            if buffer:
                yield buffer

        def chunks():
            key = None
            order = crypto.StreamReader(presented)
            with response:
                for line in lines():
                    if not line.startswith(b"data:"):
                        continue
                    try:
                        event = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue
                    if "e2e_init" in event:
                        if key is not None:
                            raise crypto.E2EError("the stream repeats e2e_init")
                        key = secret.stream_key(event["e2e_init"])
                    elif "e2e" in event:
                        if key is None:
                            raise crypto.E2EError("an e2e chunk arrived before e2e_init")
                        payload = order.chunk(*key.open_chunk(event["e2e"]))
                        if payload is not None:
                            yield payload
            if key is None:
                raise crypto.E2EError("the stream ended without e2e_init")
            order.finish()

        return chunks()

    def call_plain(
        self, path: str, body: dict, stream: bool = False, params: Optional[dict] = None
    ):
        """Owner mode only: the plaintext relay, ``POST /endpoints/{id}/call/{path}`` (no E2E: the
        relay handles the request and the answer in plaintext). Returns the answer's JSON; with
        ``stream=True`` an iterator of the answer's bytes (the application's SSE lines). Refused
        for an isolated endpoint."""
        if self.trust is not None and self.trust.mode == "isolated":
            raise EndpointRefusal(
                "endpoint_e2e_required", "an isolated endpoint takes E2E calls only"
            )
        if self.vm:
            raise EndpointRefusal("endpoint_e2e_required", "a TDX VM endpoint takes E2E calls only")
        if not endpoint_trust.valid_route_path(path):
            raise EndpointRefusal("endpoint_route_undeclared", "the path is not an endpoint path")
        self._route(path, stream)
        if not isinstance(body, dict):
            raise EndpointRefusal("endpoint_body_invalid", "the request body is a JSON object")
        response = self._send("POST", "/call" + path, params=params, json_body=body)
        if response.status_code != 200:
            with response:
                raw = _bounded(response, MAX_ERROR_BYTES)
            raise _http_error(response, raw)
        if stream:

            def chunks():
                with response:
                    for chunk in response.iter_content(None):
                        if chunk:
                            yield chunk

            return chunks()
        with response:
            raw = _bounded(response, MAX_RESPONSE_BYTES)
        return _json_or_bytes(raw)
