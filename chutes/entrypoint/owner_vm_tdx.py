"""GCP TDX owner VMs: Google's instance identity in the TD quote and the Google host check.

**Instance identity.** Google's host sets MR_OWNER of every GCE TDX guest to SHA-384 of the exact
ASCII payload ``{"instanceId":<id>,"numericalProjectId":<n>,"zone":"<zone>"}`` (decimal integers, no
whitespace, keys in that order: google/go-tdx-guest ``gce/pzid.go`` @23b3eac9). The unlock check
pins ``td_identity.mr_owner`` to it; chutes-attest compares it in the Intel-signed quote.

**Google host.** MR_OWNER is chosen by the host VMM, so the quote alone proves only a TDX platform
whose VMM claims to be that instance. The PPID of the quote's PCK certificate names the platform;
Google's host registry (``https://storage.googleapis.com/confidential-host-registry/<ppid>``, as
go-tdx-guest ``tools/gceprovenance`` reads it) must answer 200 with a zone in the VM's region
(:func:`zone_region`; Google lists some hosts under another zone of their region).

The client reads a second quote of the same TD over the TLS context pinned to the attested key and
checks it offline (signatures, QE binding, the PCK chain to the pinned Intel SGX Root CA,
report_data); the unlock check requires its TD body to equal the verified quote's before it
trusts the PPID. The second quote's PCK is not checked against Intel's revocation list.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Callable, Optional

PZID_FORMAT = '{"instanceId":%d,"numericalProjectId":%d,"zone":"%s"}'
ZONE = re.compile(r"[a-z0-9-]{1,63}")
# A GCE zone: its region (hyphen-joined words, then the region's number, e.g. "europe-west4") and one
# zone letter. The registry's zone must share the VM's region.
ZONE_IN_REGION = re.compile(r"(?P<region>[a-z]+(?:-[a-z]+)+[0-9]+)-[a-z]")
REGISTRY_BASE_URL = "https://storage.googleapis.com/confidential-host-registry/"
REGISTRY_MAX_BYTES = 4096
REGISTRY_TIMEOUT_SECONDS = 30
MAX_QUOTE_BYTES = 64 * 1024

QUOTE_VERSION = 4
ATT_KEY_ECDSA_P256 = 2
TEE_TYPE_TDX = 0x81
HEADER_BYTES = 48
BODY_BYTES = 584
QE_REPORT_BYTES = 384
CERT_DATA_QE_REPORT = 6
CERT_DATA_PCK_CHAIN = 5
# TDX 1.0 TD report body (584 bytes).
BODY_FIELDS = (
    ("tee_tcb_svn", 16), ("mr_seam", 48), ("mr_signer_seam", 48), ("seam_attributes", 8),
    ("td_attributes", 8), ("xfam", 8), ("mrtd", 48), ("mr_config_id", 48), ("mr_owner", 48),
    ("mr_owner_config", 48), ("rtmr0", 48), ("rtmr1", 48), ("rtmr2", 48), ("rtmr3", 48),
    ("report_data", 64),
)
SGX_EXTENSION_OID = "1.2.840.113741.1.13.1"
PPID_OID = SGX_EXTENSION_OID + ".1"
ZERO_MR = "0" * 96


class TdxHostRefusal(ValueError):
    """A refusal of the GCP TDX host evidence, with its fixed code: ``tdx_quote_invalid``,
    ``tdx_host_unregistered``, ``tdx_host_region_mismatch``, ``tdx_host_registry_invalid`` or
    ``tdx_host_registry_unavailable`` (no verdict: ``--watch`` keeps waiting)."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"GCP TDX host refused ({code}): {text}")


# --- the PZID ------------------------------------------------------------------------------------


def _uint64(value, name) -> int:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"{name} must be an unsigned 64-bit integer")
    return value


def zone_region(zone) -> Optional[str]:
    """The GCE region of ``zone``: the zone minus its last ``-<letter>`` ("europe-west4-a" ->
    "europe-west4"), or None for anything that is not ``<region>-<letter>``."""
    if not isinstance(zone, str) or not ZONE.fullmatch(zone):
        return None
    match = ZONE_IN_REGION.fullmatch(zone)
    return match.group("region") if match else None


def pzid_payload(project_number: int, zone: str, instance_id: int) -> bytes:
    """The exact ASCII bytes Google hashes into MR_OWNER (a format string: ``json.dumps`` would
    add spaces)."""
    if not isinstance(zone, str) or not ZONE.fullmatch(zone):
        raise ValueError("zone must be a GCE zone name")
    return (
        PZID_FORMAT % (_uint64(instance_id, "instance_id"), _uint64(project_number, "project_number"), zone)
    ).encode("ascii")


def pzid_mr_owner(project_number: int, zone: str, instance_id: int) -> str:
    """MR_OWNER of that GCE instance: SHA-384 of its PZID payload, lower-case hex (96)."""
    return hashlib.sha384(pzid_payload(project_number, zone, instance_id)).hexdigest()


# --- the TD quote --------------------------------------------------------------------------------


@dataclass(frozen=True)
class TdQuote:
    """A structurally parsed TDX v4 quote (nothing verified): the TD body in lower-case hex, the
    attestation signature and key, and the QE certification data."""

    raw: bytes
    body: dict
    signed: bytes
    signature: bytes
    attestation_key: bytes
    qe_report: bytes
    qe_report_signature: bytes
    qe_auth_data: bytes
    pck_chain_pem: bytes


def _bad(text: str) -> TdxHostRefusal:
    return TdxHostRefusal("tdx_quote_invalid", text)


def parse_quote(raw: bytes) -> TdQuote:
    """Parse a TDX v4 ECDSA-P256 quote with QE report certification data (type 6) wrapping a PCK
    chain (type 5); any other layout is ``tdx_quote_invalid``."""
    if not isinstance(raw, (bytes, bytearray)) or not HEADER_BYTES + BODY_BYTES + 4 <= len(raw) <= MAX_QUOTE_BYTES:
        raise _bad("the TD quote is not a bounded TDX quote")
    raw = bytes(raw)
    version, att_key_type, tee_type = struct.unpack_from("<HHI", raw, 0)
    if version != QUOTE_VERSION or att_key_type != ATT_KEY_ECDSA_P256 or tee_type != TEE_TYPE_TDX:
        raise _bad(f"not a TDX v4 ECDSA-P256 quote (version {version}, key type {att_key_type}, "
                   f"TEE 0x{tee_type:x})")
    body_bytes = raw[HEADER_BYTES:HEADER_BYTES + BODY_BYTES]
    body, offset = {}, 0
    for name, size in BODY_FIELDS:
        body[name] = body_bytes[offset:offset + size].hex()
        offset += size
    position = HEADER_BYTES + BODY_BYTES
    (signature_length,) = struct.unpack_from("<I", raw, position)
    position += 4
    if signature_length > len(raw) - position or signature_length < 64 + 64 + 6:
        raise _bad("the quote's signature data is truncated")
    data = raw[position:position + signature_length]
    cert_type, cert_size = struct.unpack_from("<HI", data, 128)
    if cert_type != CERT_DATA_QE_REPORT or cert_size > len(data) - 134:
        raise _bad("the quote does not carry QE report certification data")
    cert = data[134:134 + cert_size]
    if len(cert) < QE_REPORT_BYTES + 64 + 2:
        raise _bad("the QE report certification data is truncated")
    (auth_length,) = struct.unpack_from("<H", cert, QE_REPORT_BYTES + 64)
    auth_end = QE_REPORT_BYTES + 64 + 2 + auth_length
    if auth_end + 6 > len(cert):
        raise _bad("the QE authentication data is truncated")
    inner_type, inner_size = struct.unpack_from("<HI", cert, auth_end)
    if inner_type != CERT_DATA_PCK_CHAIN or inner_size > len(cert) - auth_end - 6:
        raise _bad("the quote does not carry its PCK certificate chain")
    return TdQuote(
        raw=raw,
        body=body,
        signed=raw[:HEADER_BYTES + BODY_BYTES],
        signature=data[:64],
        attestation_key=data[64:128],
        qe_report=cert[:QE_REPORT_BYTES],
        qe_report_signature=cert[QE_REPORT_BYTES:QE_REPORT_BYTES + 64],
        qe_auth_data=cert[QE_REPORT_BYTES + 66:auth_end],
        pck_chain_pem=cert[auth_end + 6:auth_end + 6 + inner_size],
    )


def _p256(raw_xy: bytes):
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + raw_xy)
    except ValueError:
        raise _bad("the quote's attestation key is not a P-256 point") from None


def _ecdsa_ok(key, signature_rs: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    der = encode_dss_signature(int.from_bytes(signature_rs[:32], "big"), int.from_bytes(signature_rs[32:], "big"))
    try:
        key.verify(der, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def _der_items(buffer: bytes):
    """(tag, value) of each DER TLV in ``buffer`` (definite lengths of at most 4 bytes)."""
    position = 0
    while position < len(buffer):
        if len(buffer) - position < 2:
            raise ValueError("truncated DER")
        tag, length = buffer[position], buffer[position + 1]
        position += 2
        if length & 0x80:
            count = length & 0x7F
            if not 1 <= count <= 4 or position + count > len(buffer):
                raise ValueError("unsupported DER length")
            length = int.from_bytes(buffer[position:position + count], "big")
            position += count
        if position + length > len(buffer):
            raise ValueError("DER length runs past its container")
        yield tag, buffer[position:position + length]
        position += length


def _oid_text(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID")
    parts, value = [raw[0] // 40, raw[0] % 40], 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


def pck_ppid(leaf) -> str:
    """The PPID (16 bytes, lower-case hex) of a PCK leaf's SGX extension."""
    from cryptography import x509

    try:
        extension = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(SGX_EXTENSION_OID))
        (tag, sequence), = list(_der_items(extension.value.value))
        if tag != 0x30:
            raise ValueError("not a SEQUENCE")
        for _, item in _der_items(sequence):
            (oid_tag, oid), (value_tag, value) = list(_der_items(item))[:2]
            if oid_tag == 0x06 and _oid_text(oid) == PPID_OID:
                if value_tag != 0x04 or len(value) != 16:
                    raise ValueError("the PPID is not 16 bytes")
                return value.hex()
    except (x509.ExtensionNotFound, ValueError, TypeError):
        pass
    raise _bad("the PCK certificate names no PPID")


@dataclass(frozen=True)
class VerifiedQuote:
    body: dict
    ppid: str
    fmspc: Optional[str] = None


def verify_quote(quote: TdQuote, *, root_der: bytes, now: dt.datetime) -> VerifiedQuote:
    """The offline signature chain of a parsed quote (no collateral, no TCB evaluation): quote
    signature, QE report signature by the PCK leaf, the QE's binding of the attestation key, and
    leaf <- intermediate <- the pinned root, each valid at ``now``. ``tdx_quote_invalid``."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding

    if not _ecdsa_ok(_p256(quote.attestation_key), quote.signature, quote.signed):
        raise _bad("the quote's signature does not verify under its attestation key")
    try:
        chain = x509.load_pem_x509_certificates(quote.pck_chain_pem.rstrip(b"\x00"))
    except ValueError:
        raise _bad("the PCK certificate chain does not parse") from None
    if len(chain) != 3:
        raise _bad(f"the PCK certificate chain has {len(chain)} certificates, not 3")
    leaf, intermediate, root = chain
    if root.public_bytes(Encoding.DER) != bytes(root_der):
        raise _bad("the PCK chain does not end in the pinned Intel SGX Root CA")
    for child, parent in ((leaf, intermediate), (intermediate, root)):
        try:
            child.verify_directly_issued_by(parent)
        except Exception:  # noqa: BLE001 - InvalidSignature and shape errors alike
            raise _bad("the PCK certificate chain does not verify") from None
        if not child.not_valid_before_utc <= now <= child.not_valid_after_utc:
            raise _bad("a PCK chain certificate is not valid now")
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not _ecdsa_ok(key, quote.qe_report_signature, quote.qe_report):
        raise _bad("the QE report's signature does not verify under the PCK certificate")
    bound = quote.qe_report[320:384]
    if bound[:32] != hashlib.sha256(quote.attestation_key + quote.qe_auth_data).digest() or bound[32:] != bytes(32):
        raise _bad("the QE report does not bind the quote's attestation key")
    return VerifiedQuote(body=dict(quote.body), ppid=pck_ppid(leaf))


def intel_root_der() -> bytes:
    """chutes-attest's pinned Intel SGX Root CA (the root dcap-qvl verifies quotes against)."""
    from chutes_attest.intel_root import INTEL_SGX_ROOT_CA_DER

    return INTEL_SGX_ROOT_CA_DER


def public_quote_slot(nonce: str) -> str:
    """report_data[0:32] of a stage-0 quote route: sha256(the public-quote tag ‖ nonce), hex."""
    from chutes_attest.report_data_tags import report_data_nonce

    return report_data_nonce("public-quote", nonce).lower()


# --- Google's host registry ------------------------------------------------------------------------


def registry_get(url: str, max_bytes: int) -> tuple[int, bytes]:  # pragma: no cover - network; tests inject
    """An anonymous GET with no redirects: (HTTP status, at most ``max_bytes`` + 1 body bytes)."""
    from urllib.error import HTTPError
    from urllib.request import HTTPRedirectHandler, Request, build_opener

    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None  # a 3xx is answered as an HTTPError: never followed

    opener = build_opener(_NoRedirect)
    try:
        with opener.open(Request(url, method="GET"), timeout=REGISTRY_TIMEOUT_SECONDS) as response:
            return response.status, response.read(max_bytes + 1)
    except HTTPError as exc:
        return exc.code, b""


@dataclass(frozen=True)
class RegistryEntry:
    zone: str
    timestamp: str


def registry_entry(ppid: str, *, fetch: Optional[Callable] = None) -> RegistryEntry:
    """Google's host-registry document of ``ppid``: 200 and ``{"timestamp", "zone"}``, else
    ``tdx_host_unregistered`` (404), ``tdx_host_registry_invalid`` (not that document) or
    ``tdx_host_registry_unavailable`` (any other answer, or none)."""
    from chutes.entrypoint.owner_vm_state import parse_json

    if not isinstance(ppid, str) or not re.fullmatch(r"[0-9a-f]{32}", ppid):
        raise _bad("the PPID is not 16 bytes of hex")
    url = REGISTRY_BASE_URL + ppid
    try:
        status, body = (fetch or registry_get)(url, REGISTRY_MAX_BYTES)
    except Exception as exc:  # noqa: BLE001 - any transport failure: no verdict
        raise TdxHostRefusal("tdx_host_registry_unavailable",
                             f"Google's host registry did not answer ({type(exc).__name__})") from None
    if status == 404:
        raise TdxHostRefusal("tdx_host_unregistered",
                             f"Google's host registry does not know this TD's host (PPID {ppid})")
    if status != 200:
        raise TdxHostRefusal("tdx_host_registry_unavailable",
                             f"Google's host registry answered HTTP {status} for PPID {ppid}")
    invalid = TdxHostRefusal("tdx_host_registry_invalid",
                             f"Google's host registry entry for PPID {ppid} is not a host document")
    if not isinstance(body, (bytes, bytearray)) or len(body) > REGISTRY_MAX_BYTES:
        raise invalid
    try:
        document = parse_json(bytes(body))
    except (ValueError, UnicodeDecodeError):
        raise invalid from None
    if (
        not isinstance(document, dict)
        or zone_region(document.get("zone")) is None
        or not isinstance(document.get("timestamp"), str)
        or not 1 <= len(document["timestamp"]) <= 64
    ):
        raise invalid
    return RegistryEntry(zone=document["zone"], timestamp=document["timestamp"])


# --- one host observation (the unlock check judges it) --------------------------------------------


@dataclass(frozen=True)
class HostObservation:
    """What the client learned about the TD's host: the second quote's verified TD body and PPID,
    the registry's zone, or the ``(code, text)`` that stopped it."""

    problem: Optional[tuple] = None
    body: Optional[dict] = None
    ppid: Optional[str] = None
    zone: Optional[str] = None
    registered_at: Optional[str] = None


def observe_host(raw_quote: bytes, *, nonce: str, spki_sha256: str, now: dt.datetime,
                 expected_rtmr3: str, root_der: Optional[bytes] = None,
                 fetch: Optional[Callable] = None) -> HostObservation:
    """Check a second quote of the attested TD (bound to ``nonce`` and the pinned TLS key
    ``spki_sha256``, with the RTMR3 of the quote verified in the same observation, so the same
    boot stage answers) and look its PPID up in Google's host registry."""
    try:
        if not isinstance(expected_rtmr3, str) or not re.fullmatch(r"[0-9a-f]{96}", expected_rtmr3):
            raise _bad("the verified quote names no RTMR3 to compare the second quote with")
        verified = verify_quote(parse_quote(raw_quote), root_der=root_der or intel_root_der(), now=now)
        report_data = verified.body["report_data"]
        if report_data[:64] != public_quote_slot(nonce) or report_data[64:] != spki_sha256.lower():
            raise _bad("the second quote is not bound to this request and the attested TLS key")
        if verified.body["rtmr3"] != expected_rtmr3:
            raise _bad("the second quote's RTMR3 is not the verified quote's: another boot stage of this "
                       "TD answers")
        entry = registry_entry(verified.ppid, fetch=fetch)
    except TdxHostRefusal as exc:
        return HostObservation(problem=(exc.code, exc.text))
    return HostObservation(body=verified.body, ppid=verified.ppid, zone=entry.zone,
                           registered_at=entry.timestamp)
