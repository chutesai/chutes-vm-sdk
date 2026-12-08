"""Verify a bring-your-own Intel TDX VM endpoint instance before encrypting to it.

No Chutes code runs in such a VM: the caller checks it against its ``chutes.endpoint-trust.v3`` file
with the rows ``view``, ``listing``, ``evidence`` (the VM's ``/attest`` answer for 32 fresh random
bytes), ``quote`` (chutes-attest), ``binding`` (REPORTDATA = SHA-512("chutes-tdx-endpoint-attest-v1"
‖ 0x00 ‖ nonce ‖ key)), ``platform``, ``measurements`` and ``provider_root`` (Google's provenance of
the listed instance). ``provider_root`` runs last and only after every other row passed, so a
registry outage never hides a decided failure; nothing is encrypted or sent before every row passed.

The firmware floor is the trust file's platform entry's: a Google-endorsed build is admitted for the
observed MRTD when its endorsement verifies under Google's root now, lists the MRTD as a
RAM-independent entry, reaches the floor, was endorsed on or after 2026-05-21 and is not denied, for
every entry form.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable, Optional

TAG = b"chutes-tdx-endpoint-attest-v1"
KIND = "tdx_vm"
NONCE_BYTES = 32
E2E_PUBKEY_BYTES = 1184
MAX_ATTEST_BYTES = 65536
MAX_QUOTE_BYTES = 32768
MAX_INSTANCES = 16
MAX_DOCUMENTS = 16
MAX_DOCUMENT_BYTES = 65536
MAX_ENTRIES = 32
MAX_TEMPLATE_EVENTS = 32
DOCUMENT_TYPE = "chutes.tdx-measurements.v1"
GCE_ENDORSED = "gce-endorsed"
KEY_PROOF_PREFIX = b"chutes-tdx-measurement-key-proof-v1\x00"
ZERO_REGISTER = "0" * 96

ROWS = ("listing", "evidence", "quote", "binding", "platform", "measurements", "provider_root")
# The refusal code of each row's decided failure.
LISTING_INVALID = "endpoint_vm_listing_invalid"
ATTEST_INVALID = "endpoint_vm_attest_invalid"
QUOTE_REFUSED = "endpoint_vm_quote_refused"
BINDING_MISMATCH = "endpoint_vm_binding_mismatch"
PLATFORM_MISMATCH = "endpoint_vm_platform_mismatch"
MEASUREMENTS_UNSIGNED = "endpoint_vm_measurements_unsigned"
FIRMWARE_REFUSED = "endpoint_vm_firmware_refused"
MEASUREMENTS_UNMATCHED = "endpoint_vm_measurements_unmatched"
PROVIDER_REFUSED = "endpoint_vm_provider_refused"
INCOMPLETE = "endpoint_check_incomplete"
# The match's results (:func:`match`) and the client's codes for them.
MATCH_CODES = {
    "measurements_unsigned": MEASUREMENTS_UNSIGNED,
    "firmware_refused": FIRMWARE_REFUSED,
    "measurements_unmatched": MEASUREMENTS_UNMATCHED,
}
# The quote row's sub-checks: every one of chutes-attest's TDX policy checks must be present and pass.
QUOTE_CHECKS = ("tcb_status", "advisories", "td_attributes", "not_debug")

HEX64 = re.compile(r"[0-9a-f]{64}")
HEX96 = re.compile(r"[0-9a-f]{96}")
GCE_ID = re.compile(r"[1-9][0-9]{0,19}")
ZONE = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+-[a-z]")
REGION = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+")
MACHINE_TYPE = re.compile(r"[a-z][a-z0-9-]{0,62}")
NONCE_TEXT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_ZONE_REGION = re.compile(r"(?P<region>[a-z]+(?:-[a-z]+)+[0-9]+)-[a-z]")

PASS_LINE = (
    "Endpoint VM verified: an Intel TDX VM on Google Cloud (debug off), the instance the listing "
    "names in Chutes' customer-VM project, booting measurements its owner signed for image "
    "{image}; encrypting to the key its quote binds with E2E v2."
)


class ListingInvalid(ValueError):
    """The validator's listing of a VM endpoint is malformed (``endpoint_vm_listing_invalid``)."""


class AttestInvalid(ValueError):
    """The VM's ``/attest`` answer breaks the reader rules (``endpoint_vm_attest_invalid``)."""


class DocumentRefused(ValueError):
    """A measurement document did not verify: ``code`` is one of ``document_too_large``,
    ``document_signature_invalid``, ``document_invalid`` or ``document_image_mismatch``."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class AdmissionUnavailable(RuntimeError):
    """The owner's firmware index cannot be read or refreshed: no verdict."""


# --- small checks ----------------------------------------------------------------------------------


def gce_id(value) -> bool:
    """A GCE instance id or project number as a decimal string below 2**64."""
    return isinstance(value, str) and GCE_ID.fullmatch(value) is not None and int(value) < 1 << 64


def zone_region(zone) -> Optional[str]:
    """``us-central1-a`` -> ``us-central1``; None for anything that is not a zone name."""
    if not isinstance(zone, str) or not ZONE.fullmatch(zone):
        return None
    match = _ZONE_REGION.fullmatch(zone)
    return match.group("region") if match else None


def b64(value, size: Optional[int] = None, *, low: int = 1, high: Optional[int] = None):
    """The bytes of canonical standard base64 (padding, no whitespace; decode then encode gives the
    same text), of exactly ``size`` bytes or ``low``..``high``; else None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != value:
        return None
    if size is not None and len(raw) != size:
        return None
    if size is None and (len(raw) < low or (high is not None and len(raw) > high)):
        return None
    return raw


def reportdata(nonce: bytes, public_key: bytes) -> bytes:
    """REPORTDATA (64 bytes) = SHA-512(TAG || 0x00 || nonce (32 bytes) || public key (1184 bytes))."""
    return hashlib.sha512(TAG + b"\x00" + bytes(nonce) + bytes(public_key)).digest()


def key_proof_message(user_id: str, archive_sha256: str) -> bytes:
    """What a registration's ``measurement_key_proof`` signs: the ASCII bytes
    ``chutes-tdx-measurement-key-proof-v1`` 0x00 user id 0x00 archive sha256."""
    if not isinstance(user_id, str) or not user_id.isascii() or "\x00" in user_id:
        raise ValueError("the user id is ASCII")
    if not isinstance(archive_sha256, str) or not HEX64.fullmatch(archive_sha256):
        raise ValueError("the archive sha256 is 64 lower-case hexadecimal characters")
    return KEY_PROOF_PREFIX + user_id.encode("ascii") + b"\x00" + archive_sha256.encode("ascii")


def key_proof(private_key, user_id: str, archive_sha256: str) -> str:
    """The proof of possession: base64 of the Ed25519 signature of :func:`key_proof_message`."""
    return base64.b64encode(private_key.sign(key_proof_message(user_id, archive_sha256))).decode()


def verify_key_proof(public_raw: bytes, proof_b64: str, user_id: str, archive_sha256: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    signature = b64(proof_b64, 64)
    if signature is None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            signature, key_proof_message(user_id, archive_sha256)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(_name):
    raise ValueError("NaN or Infinity")


def strict_json(raw: bytes):
    """Strict UTF-8 JSON without a byte-order mark, a duplicate key, ``NaN`` or ``Infinity``."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("a byte-order mark")
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant
    )


# --- the listing -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class VmInstance:
    """One listed instance: its GCE identity, its E2E key and its admission nonces."""

    instance_id: str
    project_number: str
    zone: str
    e2e_pubkey: str
    nonces: tuple


def validate_listing(value, endpoint_id: str) -> dict:
    """The validator's listing of a VM endpoint, each field checked, or
    :class:`ListingInvalid`: ``{"owner_id", "mode", "routes", "callers", "vm", "documents",
    "instances" (in the listing's order), "nonce_expires_in"}``. Each entry's ``instance_id`` is a
    ``GCE_ID`` equal to its ``gce.instance_id``; ``gce.project_number`` a ``GCE_ID``; ``gce.zone`` a
    zone; ``e2e_pubkey`` canonical base64 of 1184 bytes; every document canonical base64."""
    from chutes.endpoint import trust as endpoint_trust

    if not isinstance(value, dict):
        raise ListingInvalid("the listing is not a JSON object")
    if value.get("endpoint_id") != endpoint_id:
        raise ListingInvalid("the listing names another endpoint")
    if value.get("kind") != KIND:
        raise ListingInvalid("the listing is not a TDX VM endpoint's")
    owner, mode = value.get("owner_id"), value.get("mode")
    if not isinstance(owner, str) or endpoint_trust.owner_trust.canonical_uuid(owner) != owner:
        raise ListingInvalid("the listing names no owner user id")
    if mode not in endpoint_trust.MODES:
        raise ListingInvalid("the listing's mode is neither owner nor isolated")
    try:
        routes = endpoint_trust.validate_routes(value.get("routes"), "listing.routes")
        callers = endpoint_trust.validate_callers(
            value.get("callers"), mode, owner, "listing.callers"
        )
    except ValueError as exc:
        raise ListingInvalid(str(exc)) from None
    vm = value.get("vm")
    if (
        not isinstance(vm, dict)
        or not {"image_sha256", "measurement_key_sha256", "machine_type", "region"} <= set(vm)
        or not isinstance(vm["image_sha256"], str)
        or not HEX64.fullmatch(vm["image_sha256"])
        or not isinstance(vm["measurement_key_sha256"], str)
        or not HEX64.fullmatch(vm["measurement_key_sha256"])
        or not isinstance(vm["machine_type"], str)
        or not MACHINE_TYPE.fullmatch(vm["machine_type"])
        or not isinstance(vm["region"], str)
        or not REGION.fullmatch(vm["region"])
    ):
        raise ListingInvalid("the listing's vm block is malformed")
    documents = value.get("measurements")
    if not isinstance(documents, list) or len(documents) > MAX_DOCUMENTS:
        raise ListingInvalid(f"the listing names more than {MAX_DOCUMENTS} measurement documents")
    listed_documents = []
    for item in documents:
        raw = (
            b64(item.get("document_b64"), high=MAX_DOCUMENT_BYTES)
            if isinstance(item, dict)
            else None
        )
        if (
            raw is None
            or not isinstance(item.get("signature_b64"), str)
            or item.get("document_sha256") != hashlib.sha256(raw).hexdigest()
        ):
            raise ListingInvalid("a listed measurement document is malformed")
        listed_documents.append((raw, item["signature_b64"]))
    entries = value.get("instances")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_INSTANCES:
        raise ListingInvalid(f"the listing names 1 to {MAX_INSTANCES} instances")
    instances, seen = [], set()
    for entry in entries:
        gce = entry.get("gce") if isinstance(entry, dict) else None
        nonces = entry.get("nonces") if isinstance(entry, dict) else None
        if (
            not isinstance(gce, dict)
            or set(gce) != {"project_number", "zone", "instance_id"}
            or not gce_id(entry.get("instance_id"))
            or gce["instance_id"] != entry["instance_id"]
            or not gce_id(gce["project_number"])
            or zone_region(gce["zone"]) is None
            or b64(entry.get("e2e_pubkey"), E2E_PUBKEY_BYTES) is None
            or not isinstance(nonces, list)
            or not nonces
            or any(not isinstance(n, str) or not NONCE_TEXT.fullmatch(n) for n in nonces)
            or entry["instance_id"] in seen
        ):
            raise ListingInvalid("a listed instance is malformed")
        seen.add(entry["instance_id"])
        instances.append(
            VmInstance(
                instance_id=entry["instance_id"],
                project_number=gce["project_number"],
                zone=gce["zone"],
                e2e_pubkey=entry["e2e_pubkey"],
                nonces=tuple(nonces),
            )
        )
    expires_in = value.get("nonce_expires_in")
    if type(expires_in) not in (int, float) or not 0 < expires_in <= 3600:
        raise ListingInvalid("the listing's nonce_expires_in is invalid")
    return {
        "owner_id": owner,
        "mode": mode,
        "routes": routes,
        "callers": list(callers),
        "vm": {
            name: vm[name]
            for name in ("image_sha256", "measurement_key_sha256", "machine_type", "region")
        },
        "documents": listed_documents,
        "instances": instances,
        "nonce_expires_in": float(expires_in),
    }


def view_differences(trust, listing: dict) -> list:
    """What the listing names differently from the trust file: ``owner``, ``mode``, ``routes``,
    ``callers`` (as sets; listed separately so the client names caller changes), ``vm``."""
    vm = trust.vm
    return [
        name
        for name, ok in (
            ("owner", listing["owner_id"] == trust.owner),
            ("mode", listing["mode"] == trust.mode),
            (
                "routes",
                {(r["path"], r["stream"]) for r in listing["routes"]}
                == {(r["path"], r["stream"]) for r in trust.routes},
            ),
            ("callers", set(listing["callers"]) == set(trust.callers)),
            (
                "vm",
                all(
                    listing["vm"][name] == vm[name]
                    for name in ("image_sha256", "measurement_key_sha256", "machine_type", "region")
                ),
            ),
        )
        if not ok
    ]


# --- the VM's evidence -------------------------------------------------------------------------------


def read_attest(raw: bytes) -> tuple[bytes, bytes]:
    """``(quote, public key)`` of the VM's ``/attest`` body under the reader rules: at most 65,536
    bytes; JSON without a duplicate key; an object of exactly ``quote`` and ``public_key``, both
    canonical base64; the quote 1..32,768 bytes and the key exactly 1184. Else
    :class:`AttestInvalid`."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_ATTEST_BYTES:
        raise AttestInvalid("the VM's /attest answer exceeds 65,536 bytes")
    try:
        value = strict_json(bytes(raw))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise AttestInvalid("the VM's /attest answer is not strict JSON") from None
    if not isinstance(value, dict) or set(value) != {"quote", "public_key"}:
        raise AttestInvalid("the VM's /attest answer is not exactly {quote, public_key}")
    quote = b64(value["quote"], high=MAX_QUOTE_BYTES)
    key = b64(value["public_key"], E2E_PUBKEY_BYTES)
    if quote is None or key is None:
        raise AttestInvalid(
            "the VM's /attest quote (1 to 32,768 bytes) or public key (1184 bytes) is not "
            "canonical base64 of its size"
        )
    return quote, key


# --- measurement documents --------------------------------------------------------------------------


def _hex96(value) -> bool:
    return isinstance(value, str) and HEX96.fullmatch(value) is not None


def _entry_ok(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    machine = entry.get("machine_type")
    if not isinstance(machine, str) or not MACHINE_TYPE.fullmatch(machine):
        return False
    if not _hex96(entry.get("rtmr1")) or not _hex96(entry.get("rtmr2")):
        return False
    if "rtmr3" not in entry or (entry["rtmr3"] is not None and not _hex96(entry["rtmr3"])):
        return False
    keys = set(entry)
    if keys == {"machine_type", "mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"}:
        return _hex96(entry["mrtd"]) and _hex96(entry["rtmr0"])
    if keys == {"machine_type", "mrtd", "rtmr0_template", "rtmr1", "rtmr2", "rtmr3"}:
        template = entry["rtmr0_template"]
        return (
            entry["mrtd"] == GCE_ENDORSED
            and isinstance(template, dict)
            and set(template) == {"before_cfv", "after_cfv"}
            and _hex96(template["before_cfv"])
            and isinstance(template["after_cfv"], list)
            and 1 <= len(template["after_cfv"]) <= MAX_TEMPLATE_EVENTS
            and all(_hex96(item) for item in template["after_cfv"])
        )
    return False


def parse_document(raw, signature_b64, public_raw: bytes, image_sha256: str) -> list:
    """A measurement document's checks, in order: size; the Ed25519 signature over the exact
    bytes (nothing is parsed before it passes); strict JSON of exactly ``{type, image_sha256,
    accept}``; the fields and 1..32 entries of either form, none with an all-zero ``rtmr2``;
    ``image_sha256`` the endpoint's. Returns the entries or raises :class:`DocumentRefused`.

    An all-zero RTMR2 means no boot loader measurement reached it: systemd-stub 255 measures into
    the vTPM only, so a command line it takes from a boot entry, or a file it reads from the ESP,
    is covered by no TDX register. Such a document pins nothing the image boots."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise DocumentRefused("document_invalid")
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise DocumentRefused("document_too_large")
    signature = b64(signature_b64, 64)
    if signature is None:
        raise DocumentRefused("document_signature_invalid")
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_raw)).verify(signature, bytes(raw))
    except (InvalidSignature, ValueError):
        raise DocumentRefused("document_signature_invalid") from None
    try:
        value = strict_json(bytes(raw))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise DocumentRefused("document_invalid") from None
    if not isinstance(value, dict) or set(value) != {"type", "image_sha256", "accept"}:
        raise DocumentRefused("document_invalid")
    entries = value["accept"]
    if (
        value["type"] != DOCUMENT_TYPE
        or not isinstance(value["image_sha256"], str)
        or not HEX64.fullmatch(value["image_sha256"])
        or not isinstance(entries, list)
        or not 1 <= len(entries) <= MAX_ENTRIES
        or not all(_entry_ok(entry) for entry in entries)
    ):
        raise DocumentRefused("document_invalid")
    if any(entry["rtmr2"] == ZERO_REGISTER for entry in entries):
        raise DocumentRefused(
            "document_invalid",
            "an entry's rtmr2 is all zero: no boot loader measurement reached it "
            "(systemd-stub 257 or later measures into RTMR2)",
        )
    if value["image_sha256"] != image_sha256:
        raise DocumentRefused("document_image_mismatch")
    return entries


def fold(template: dict, cfv_sha384: str) -> str:
    """RTMR0 = SHA-384(before_cfv || cfv), then SHA-384(r || d) for each later event (lower hex;
    ``owner_vm_firmware.evaluate_rtmr0_template`` prints upper case)."""
    register = hashlib.sha384(
        bytes.fromhex(template["before_cfv"]) + bytes.fromhex(cfv_sha384)
    ).digest()
    for digest in template["after_cfv"]:
        register = hashlib.sha384(register + bytes.fromhex(digest)).digest()
    return register.hex()


def match(documents, machine_type: str, observed: dict, admitted) -> tuple:
    """The match over the parsed documents (None for one that did not verify) in listing order:
    ``(document index, entry index)``, or ``measurements_unsigned`` (no valid document),
    ``firmware_refused`` (``admitted`` is empty: no build admits the observed MRTD under the
    floor, whatever the form) or ``measurements_unmatched``. ``admitted`` lists the admitted
    builds' CFVs (None for a build whose binary the index does not hold: it admits exact entries
    only). ``observed``: the quote's registers, lower hex."""
    if all(entries is None for entries in documents):
        return "measurements_unsigned"
    if not admitted:
        return "firmware_refused"
    cfvs = [cfv for cfv in admitted if cfv is not None]
    for document_index, entries in enumerate(documents):
        if entries is None:
            continue
        for entry_index, entry in enumerate(entries):
            if entry["machine_type"] != machine_type:
                continue
            if entry["rtmr1"] != observed["rtmr1"] or entry["rtmr2"] != observed["rtmr2"]:
                continue
            if entry["rtmr3"] is not None and entry["rtmr3"] != observed["rtmr3"]:
                continue
            if "rtmr0" in entry:
                if entry["mrtd"] == observed["mrtd"] and entry["rtmr0"] == observed["rtmr0"]:
                    return document_index, entry_index
                continue
            if any(fold(entry["rtmr0_template"], cfv) == observed["rtmr0"] for cfv in cfvs):
                return document_index, entry_index
    return "measurements_unmatched"


# --- firmware admission ------------------------------------------------------------------------------


def floor_of(platform_floor: dict):
    """The trust file's platform floor as ``container_firmware.Floor`` (its ``refusal`` holds the
    code floors: changelist 919307640, SVN 2, endorsed on or after 2026-05-21)."""
    from chutes.entrypoint import container_firmware

    return container_firmware.Floor(
        tee="tdx",
        min_cl_spec=platform_floor["min_cl_spec"],
        min_svn=platform_floor["min_svn"],
        denied_builds=frozenset(platform_floor["denied_builds"]),
        reference_uefi_sha384="",
    )


def admitted_cfvs(builds, platform_floor: dict) -> list:
    """The admitted builds' CFVs (None without a binary) among ``builds`` (index ``TdxBuild``s
    that list the MRTD as a RAM-independent entry), under the floor and the deny list."""
    floor = floor_of(platform_floor)
    return [build.cfv_sha384 for build in builds if floor.refusal(build) is None]


def _not_served(exc) -> bool:
    """Google's bucket answered that it has no such object (HTTP 404)."""
    return getattr(exc, "code", None) == 404 or getattr(exc, "status", None) == 404


def admit_mrtd(
    mrtd: str, platform_floor: dict, *, now, directory=None, fetch=None, trusted_root_der=None
) -> list:
    """The MRTD's admission (:func:`admitted_cfvs`) from the owner's firmware index, refreshed
    once from Google's bucket when no indexed build lists it. Without the build's binary the
    endorsement alone still admits exact entries; a 404 for the endorsement is an empty admission
    (a decided refusal). An unreadable index, or an endorsement that cannot be fetched for another
    reason, raises :class:`AdmissionUnavailable` (no verdict)."""
    from chutes.entrypoint import owner_vm_firmware as fw

    value = str(mrtd).lower()
    endorsement_url = fw.GCE_TCB_INTEGRITY_BASE_URL + fw.gce_endorsement_object_name("tdx", value)
    base = fetch or fw._download
    seen = {"unserved": False}

    def fetching(url, max_bytes):
        try:
            return base(url, max_bytes)
        except Exception as exc:
            if url == endorsement_url and _not_served(exc):
                seen["unserved"] = True
            raise

    def listed(index):
        return [admission.build for admission in index.tdx_admissions(value, None)]

    try:
        index = fw.load_index(directory, now=now, trusted_root_der=trusted_root_der)
        builds = listed(index)
        if not builds:
            try:
                index, _ = fw.refresh(
                    mrtds=[value],
                    directory=directory,
                    now=now,
                    fetch=fetching,
                    trusted_root_der=trusted_root_der,
                    refetch_stored=False,
                )
                builds = listed(index)
            except fw.FirmwareRefusal:
                builds = []
                if not seen["unserved"]:
                    try:
                        _, verified = fw._fetch_verified(
                            fetching, endorsement_url, now, trusted_root_der
                        )
                    except fw.FirmwareRefusal:
                        if not seen["unserved"]:
                            raise
                    else:
                        build = fw._tdx_build(verified, None)
                        builds = (
                            [build]
                            if build is not None
                            and any(item == value and gib == 0 for gib, item in build.mrtds)
                            else []
                        )
        fw._require_current(index, now)
    except fw.FirmwareRefusal as exc:
        raise AdmissionUnavailable(
            f"the firmware index is unavailable ({exc.code}: {exc.text})"
        ) from None
    return admitted_cfvs(builds, platform_floor)


# --- the rows ---------------------------------------------------------------------------------------


def _row(name):
    return {"row": name, "status": "not_run", "detail": "", "checks": []}


def _sub(name, ok, detail=""):
    return {"name": name, "status": "pass" if ok else "fail", "detail": detail}


@dataclass
class Hooks:
    """The verifiers the rows call (tests substitute them): ``quote(raw, now)`` (an awaitable of
    a chutes-attest ``TdxVerdict``), ``provenance(raw, project_number, zone, instance_id, now)``
    (an awaitable; raises ``ProvenanceRefused`` or ``VerifierUnavailable``) and ``admit(mrtd,
    floor, now)`` (the admitted CFVs, or :class:`AdmissionUnavailable`)."""

    quote: Optional[Callable] = None
    provenance: Optional[Callable] = None
    admit: Optional[Callable] = None


async def _verify_quote(raw, now):
    from chutes_attest import tdx_verify

    return await tdx_verify.verify_tdx_quote_bytes(
        raw, allow_advisories=False, now=int(now.timestamp())
    )


async def _verify_provenance(raw, project_number, zone, instance_id, now):
    from chutes_attest import gcp_tdx_provenance

    named = gcp_tdx_provenance.instance(project_number, zone, instance_id)
    return await gcp_tdx_provenance.verify(raw, named, now=now)


def _admit(mrtd, platform_floor, now):
    return admit_mrtd(mrtd, platform_floor, now=now)


def _decided(exc) -> bool:
    """A chutes-attest refusal that is a verdict (Intel or Google said no), not an outage."""
    from chutes_attest import tdx_verify

    return not isinstance(exc, tdx_verify.VerifierUnavailable) and isinstance(exc, ValueError)


async def evaluate(
    trust,
    instance: VmInstance,
    documents,
    attest_raw: bytes,
    nonce: bytes,
    *,
    now: dt.datetime,
    hooks: Optional[Hooks] = None,
) -> list:
    """The rows ``listing`` .. ``provider_root`` for one listed instance (the client checked the
    view first). Each failing row carries its refusal ``code``; a row with no verdict carries
    ``incomplete: true`` (status ``not_run``). Never raises for the VM's or a verifier's
    answers."""
    if not isinstance(now, dt.datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    hooks = hooks or Hooks()
    verify_quote = hooks.quote or _verify_quote
    provenance = hooks.provenance or _verify_provenance
    admit = hooks.admit or _admit
    rows = {name: _row(name) for name in ROWS}

    def done(name, ok, detail, checks=None, code=None):
        rows[name].update(status="pass" if ok else "fail", detail=detail, checks=checks or [])
        if not ok:
            rows[name]["code"] = code

    def incomplete(name, detail, checks=None):
        rows[name].update(
            status="not_run", detail="no verdict: " + detail, checks=checks or [], incomplete=True
        )

    def result():
        return [rows[name] for name in ROWS]

    done(
        "listing",
        True,
        f"instance {instance.instance_id} in project {instance.project_number}, zone "
        f"{instance.zone}; its E2E key and the endpoint's {len(documents)} measurement document(s)",
    )
    try:
        quote_raw, key = read_attest(attest_raw)
    except AttestInvalid as exc:
        done("evidence", False, str(exc), code=ATTEST_INVALID)
        return result()
    done(
        "evidence",
        True,
        f"a {len(quote_raw)}-byte quote and a {len(key)}-byte key for a fresh nonce",
    )

    # quote: Intel's collateral and the TDX policy (TCB, advisories, TD attributes, not debug).
    try:
        verdict = await verify_quote(quote_raw, now)
    except Exception as exc:  # noqa: BLE001 - a refusal is a verdict; anything else is none
        from chutes.entrypoint.runtime_statement_check import _reason

        if _decided(exc):
            done(
                "quote",
                False,
                f"Intel's verification refused the quote: {_reason(exc)}",
                code=QUOTE_REFUSED,
            )
        else:
            incomplete("quote", f"the quote could not be verified now: {_reason(exc)}")
    else:
        by_name = {str(check.name): check for check in getattr(verdict, "checks", [])}
        checks = [
            _sub(
                name,
                name in by_name and by_name[name].passed is True,
                str(
                    getattr(by_name.get(name), "detail", "")
                    or "chutes-attest returned no such check"
                ),
            )
            for name in QUOTE_CHECKS
        ]
        failed = [check["name"] for check in checks if check["status"] != "pass"]
        done(
            "quote",
            not failed,
            (
                "failed: " + ", ".join(failed)
                if failed
                else f"Intel's collateral verifies the quote; TCB {getattr(verdict, 'status', '?')}, not debug"
            ),
            checks,
            code=QUOTE_REFUSED,
        )

    # binding: the listed key, a TDX v4 quote, REPORTDATA over this client's nonce and that key.
    from chutes_attest.quote import QuoteParseError, parse_quote

    listed_key = base64.b64decode(instance.e2e_pubkey)
    try:
        parsed = parse_quote(quote_raw)
    except (QuoteParseError, ValueError):
        parsed = None
    expected = reportdata(nonce, key).hex()
    binding = [
        _sub("public_key", key == listed_key, "the evidence key is the listing's E2E key"),
        _sub("quote_v4", parsed is not None, "an Intel TDX quote of version 4"),
        _sub(
            "report_data",
            parsed is not None and parsed.report_data.lower() == expected,
            "REPORTDATA = SHA-512(tag, 0x00, this client's nonce, the key)",
        ),
    ]
    failed = [check["name"] for check in binding if check["status"] != "pass"]
    done(
        "binding",
        not failed,
        (
            "differs: " + ", ".join(failed)
            if failed
            else "the quote binds this client's fresh nonce and the listed E2E key"
        ),
        binding,
        code=BINDING_MISMATCH,
    )

    # platform: the trust file's signed platform entry against the listed instance.
    vm, platform = trust.vm, trust.vm_platform
    region = zone_region(instance.zone)
    checks = [
        _sub(
            "project_number",
            instance.project_number in platform["project_numbers"],
            f"project {instance.project_number} is Chutes' customer-VM project",
        ),
        _sub(
            "region",
            region is not None and region == vm["region"] and region in platform["regions"],
            f"zone {instance.zone} is in the endpoint's region {vm['region']}",
        ),
        _sub(
            "machine_type",
            vm["machine_type"] in platform["machine_types"],
            f"machine type {vm['machine_type']} is offered",
        ),
    ]
    failed = [check["name"] for check in checks if check["status"] != "pass"]
    done(
        "platform",
        not failed,
        (
            "differs: " + ", ".join(failed)
            if failed
            else "the instance is in Chutes' customer-VM project and the endpoint's region"
        ),
        checks,
        code=PLATFORM_MISMATCH,
    )

    # measurements: the owner's signed documents, the firmware floor, the match.
    key_raw = base64.b64decode(vm["measurement_key"])
    parsed_documents, checks = [], []
    for number, (raw, signature) in enumerate(documents):
        try:
            entries = parse_document(raw, signature, key_raw, vm["image_sha256"])
            parsed_documents.append(entries)
            checks.append(_sub(f"document {number}", True, f"{len(entries)} entries"))
        except DocumentRefused as exc:
            parsed_documents.append(None)
            checks.append(_sub(f"document {number}", False, str(exc)))
    unverified = [name for name in ("quote", "binding") if rows[name]["status"] != "pass"]
    if all(entries is None for entries in parsed_documents):
        # Decided here, from the listing and the trust file alone.
        done(
            "measurements",
            False,
            "no listed document verifies under the trust file's key and image",
            checks,
            code=MEASUREMENTS_UNSIGNED,
        )
    elif unverified:
        # Google's firmware endorsements are fetched only for a quote that verified and binds
        # this client's nonce; the row is not run (the failing row decides).
        rows["measurements"].update(
            detail="the boot registers not checked: "
            + ", ".join(unverified)
            + " did not pass, so Google's firmware endorsements were not fetched",
            checks=checks,
        )
    else:
        observed = {
            "mrtd": parsed.mrtd.lower(),
            "rtmr0": parsed.rtmr0.lower(),
            "rtmr1": parsed.rtmr1.lower(),
            "rtmr2": parsed.rtmr2.lower(),
            "rtmr3": parsed.rtmr3.lower(),
        }
        try:
            admitted = admit(observed["mrtd"], platform["firmware_floor"], now)
        except AdmissionUnavailable as exc:
            incomplete("measurements", str(exc), checks)
        else:
            checks.append(
                _sub(
                    "firmware",
                    bool(admitted),
                    (
                        f"MRTD {observed['mrtd'][:16]}… is Google firmware at or above the floor, not denied"
                        if admitted
                        else f"MRTD {observed['mrtd'][:16]}… is not Google firmware at or above the floor (or a denied build)"
                    ),
                )
            )
            outcome = match(parsed_documents, vm["machine_type"], observed, admitted)
            if isinstance(outcome, tuple):
                checks.append(_sub("match", True, f"document {outcome[0]}, entry {outcome[1]}"))
                done(
                    "measurements",
                    True,
                    f"the boot registers match entry {outcome[1]} of document {outcome[0]}, signed "
                    f"by the owner's key for image {vm['image_sha256'][:16]}…",
                    checks,
                )
            else:
                if outcome == "measurements_unmatched":
                    checks.append(_sub("match", False, f"no {vm['machine_type']} entry matches"))
                done("measurements", False, outcome, checks, code=MATCH_CODES[outcome])

    # provider_root: last, and only when every other row passed.
    others = [name for name in ROWS[:-1] if rows[name]["status"] != "pass"]
    if others:
        rows["provider_root"]["detail"] = (
            "Google's provenance not checked: "
            + ", ".join(others)
            + " did not pass, so Google's host registry was not asked"
        )
        return result()
    owner_fields = [
        _sub("mr_config_id", parsed.mr_config_id.lower() == ZERO_REGISTER, "MR_CONFIG_ID all zero"),
        _sub(
            "mr_owner_config",
            parsed.mr_owner_config.lower() == ZERO_REGISTER,
            "MR_OWNER_CONFIG all zero",
        ),
    ]
    if any(check["status"] != "pass" for check in owner_fields):
        done(
            "provider_root",
            False,
            "a launch-time owner register is set",
            owner_fields,
            code=PROVIDER_REFUSED,
        )
        return result()
    try:
        proven = await provenance(
            quote_raw, instance.project_number, instance.zone, instance.instance_id, now
        )
    except Exception as exc:  # noqa: BLE001 - Google's refusal is a verdict; no answer is none
        from chutes.entrypoint.runtime_statement_check import _reason

        if _decided(exc):
            done(
                "provider_root",
                False,
                f"Google does not vouch for the instance: {_reason(exc)}",
                [*owner_fields, _sub("provenance", False, _reason(exc))],
                code=PROVIDER_REFUSED,
            )
        else:
            incomplete(
                "provider_root",
                f"Google's host registry did not answer: {_reason(exc)}",
                owner_fields,
            )
        return result()
    detail = getattr(proven, "detail", None)
    done(
        "provider_root",
        True,
        detail() if callable(detail) else "Google's provenance of the instance",
        [*owner_fields, _sub("provenance", True, "MR_OWNER is the listed instance's PZID")],
    )
    return result()


def refusal(rows) -> Optional[str]:
    """The refusal code of the rows: the first decided failure's, else
    ``endpoint_check_incomplete`` when a row has no verdict, else None (every row passed)."""
    for row in rows:
        if row.get("status") == "fail":
            return row.get("code") or "endpoint_unverified"
    if any(row.get("incomplete") for row in rows):
        return INCOMPLETE
    if any(row.get("status") != "pass" for row in rows):
        return "endpoint_unverified"
    return None


def run(coroutine):
    """``asyncio.run`` on this thread, or on a worker thread when one already runs a loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coroutine).result()


def rendezvous(affinity: str, instance_ids) -> str:
    """The listed instance with the highest SHA-256(affinity || 0x00 || instance id) (rendezvous
    hashing): an instance that leaves remaps only its own sessions."""
    key = affinity.encode("utf-8") + b"\x00"
    return max(instance_ids, key=lambda item: hashlib.sha256(key + item.encode("ascii")).digest())
