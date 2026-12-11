"""Chutes-managed container volumes: the owner's approval key, the key service's receipts and the
owner's approvals.

The key service (an attested Confidential Space container) makes and holds a Chutes-managed
volume's key and releases it only to an attested Chutes machine running an image the owner approved.

- Approval key (one per account and profile): Ed25519, seed ``HKDF-SHA256(IKM=E,
  salt="chutes-owner-key/v1", info="volume-approval/v1", L=32)``, E the entropy of a 24-word
  recovery phrase (``owner_phrase``); kept at ``~/.chutes/profiles/<profile>/volume-approval.json``
  (0600 in 0700), ``{schema: "chutes-volume-approval-key/v1", phrase, approval_key, owner_id}``.
- Creation receipt: ``{schema: "chutes-key-vault/creation-receipt/v1", volume_id, owner_id,
  approval_key, kid}``, signed by the service key this client pins (:data:`KEY_VAULT_PUBLIC_KEY`);
  one naming another approval key than this computer's is refused.
- Approval: ``{schema: "chutes-volume-approval/v1", volume_id, owner_id, sequence, images,
  ssh_keys, issued_at}``, signed with the approval key; each one is the complete allowed set.

Every signed object is ``{"document": D, "signature": b64url(Ed25519(D["schema"] || 0x00 ||
canonical(D)))}``; ``canonical`` is sorted, compact, ASCII JSON.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Callable, Iterable, Optional

from chutes.entrypoint import owner_phrase
from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint.volume_broker import VolumeRefusal

# The vms.chutes.ai key service's raw Ed25519 public key (unpadded base64url) and kid. While either
# is None, this client creates and approves no Chutes-managed volume.
KEY_VAULT_PUBLIC_KEY: Optional[str] = "MGtyRgWshFXddJTMff1kz_0JHReJbE3hJzPc3loOd9g"
KEY_VAULT_KID: Optional[str] = "006ffaac89d77160"
# The website profiles whose key service this client pins.
KEY_VAULT_PROFILES = ("vms",)
# The signed site trust catalog (``GET /api/compute/trust-catalog``) may carry the service's entry:
# selector ``runtime: "key-vault"``, its manifest a JSON object naming ``public_key`` and ``kid``.
TRUST_CATALOG_PATH = "/api/compute/trust-catalog"
KEY_VAULT_RUNTIME = "key-vault"

APPROVAL_SCHEMA = "chutes-volume-approval/v1"
CREATION_RECEIPT_SCHEMA = "chutes-key-vault/creation-receipt/v1"
APPROVAL_RECEIPT_SCHEMA = "chutes-key-vault/approval-receipt/v1"
KEY_RECORD_SCHEMA = "chutes-volume-approval-key/v1"
KEY_RECORD_FILE = "volume-approval.json"
APPROVAL_KEY_INFO = "volume-approval/v1"
APPROVAL_KEYS = frozenset(
    {"schema", "volume_id", "owner_id", "sequence", "images", "ssh_keys", "issued_at"}
)
CREATION_RECEIPT_KEYS = frozenset({"schema", "volume_id", "owner_id", "approval_key", "kid"})
APPROVAL_RECEIPT_KEYS = frozenset({"schema", "volume_id", "sequence", "approval_sha256", "kid"})
SIGNED_KEYS = frozenset({"document", "signature"})
MAX_SEQUENCE = 2**31 - 1
MAX_IMAGES = 32
MAX_SSH_KEYS = 16
MAX_APPROVAL_BYTES = 32 * 1024
MAX_RECEIPT_BYTES = 4096
MAX_ISSUED_AT = 2**63 - 1
MAX_RECORD = 4096
MAX_SSH_FILE = 16384
SSH_ALGORITHMS = frozenset(
    {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
)
MIN_RSA_BITS = 3072
_ID = re.compile(r"[A-Za-z0-9._:@-]{1,128}")
_APPROVAL_KEY = re.compile(r"[A-Za-z0-9_-]{43}")
_SIGNATURE = re.compile(r"[A-Za-z0-9_-]{86}")
_KID = re.compile(r"[0-9a-f]{16}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")

# The guest's wait codes: the container waits up to 30 minutes for an approval.
WAIT_CODES = ("approval_missing", "image_not_approved", "ssh_key_not_approved", "approval_not_current")
WAIT_REASONS = {
    "approval_missing": "the volume has no approval yet",
    "image_not_approved": "its image is not approved",
    "ssh_key_not_approved": "its SSH key is not approved",
    "approval_not_current": "the volume's approval changed meanwhile",
}

# Messages shown to the owner.
RECEIPT_INVALID = (
    "The key service's receipt for this volume does not name your approval key. Do not use this "
    "volume; delete it."
)
APPROVAL_INVALID = "This approval is not signed by this volume's approval key."
PROMPT_CLOSING = (
    "Containers running these images open this volume on their own; only these SSH keys can open "
    "a shell in them."
)
APPROVED = "Approved (approval {sequence}, receipt verified): {images} images, {ssh_keys} SSH keys."
CHECKED_HERE = "checked on this computer"
FROM_IMAGES = "from your Chutes images"
NOT_PINNED = (
    "This client does not pin the key service of {profile}, so it creates and approves no "
    "Chutes-managed volume there. Install the site's current client."
)
KEY_MISMATCH = (
    "The key service key in the site's signed trust catalog is not the one this client pins. "
    "Install the site's current client; nothing was created or approved."
)
NO_APPROVAL_KEY = (
    "This computer keeps no approval key. Make one with chutes volume approval-key init, or add "
    "your approval phrase with chutes volume approval-key add."
)
FROM_REVIEW = "from review {review_id}"
# An approval names the digest a container runs, with the Chutes runtime layer; a volume approved
# for an OS template's published digest only keeps the container waiting.
EXACT_DIGEST_WAYS = (
    "chutes trust save --review REVIEW offers it at review, chutes volume approve {name} --review "
    "REVIEW approves a review's, and chutes container unlock JOB approves a waiting container's"
)
NAME_WHAT = (
    "Name what to approve. A container opens volume {name} only for the exact digest it runs (the "
    "image as Chutes prepared it, with its runtime layer; an OS template's published digest is not "
    "it): " + EXACT_DIGEST_WAYS + ". Or name --image sha256:... as the review or the job shows "
    "it, or --ssh-key KEY."
)
# The custody of a Chutes-managed volume is shown as such only from the key service's creation
# receipt verified on this computer; without one, the volume is not to be used.
VAULT_VERIFIED = (
    "Verified on this computer: the key service's receipt (key service {kid}) names this volume "
    "and your approval key."
)
VAULT_NOT_VERIFIED = "NOT verified as a Chutes-managed key: {reason}. Do not use this volume."
SITE_SAYS = "the site's statement"


class ApprovalInvalid(ValueError):
    """A signed object (approval or receipt) whose shape, schema, ids or signature are wrong."""


def _refusal(text: str, code: str) -> VolumeRefusal:
    return VolumeRefusal(text, None, code)


# --- encodings ---------------------------------------------------------------------------------


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def unb64url(value, maximum: int = 4096) -> bytes:
    if not isinstance(value, str) or len(value) > maximum * 2 or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) > maximum or b64url(raw) != value:
        raise ValueError("not canonical base64url")
    return raw


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def approval_sha256(document: dict) -> str:
    """sha256 of the canonical approval document (the document only)."""
    return hashlib.sha256(canonical(document)).hexdigest()


def signed_bytes(document: dict) -> bytes:
    return document["schema"].encode("utf-8") + b"\x00" + canonical(document)


def sign_object(document: dict, private_key) -> dict:
    if not isinstance(document, dict) or not isinstance(document.get("schema"), str):
        raise ValueError("a signed document names its schema")
    return {"document": document, "signature": b64url(private_key.sign(signed_bytes(document)))}


def valid_approval_key(value) -> bool:
    """A raw Ed25519 public key in canonical unpadded base64url (43 characters)."""
    if not isinstance(value, str) or not _APPROVAL_KEY.fullmatch(value):
        return False
    try:
        public_key(value)
    except ValueError:
        return False
    return True


def public_key(value: str):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    raw = unb64url(value, 32)
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def kid_of(value: str) -> str:
    """A service key's kid: the first 16 hex characters of sha256 of the raw public key."""
    return hashlib.sha256(unb64url(value, 32)).hexdigest()[:16]


def verify_object(value, key_b64: str, schema: str, maximum: int) -> dict:
    """The document of a signed object under the raw Ed25519 key ``key_b64`` with ``schema``;
    :class:`ApprovalInvalid` otherwise."""
    from cryptography.exceptions import InvalidSignature

    if not isinstance(value, dict) or set(value) != SIGNED_KEYS:
        raise ApprovalInvalid("not a signed object {document, signature}")
    document, signature = value["document"], value["signature"]
    if not isinstance(document, dict) or document.get("schema") != schema:
        raise ApprovalInvalid(f"the document is not {schema}")
    try:
        raw = canonical(document)
    except (TypeError, ValueError):
        raise ApprovalInvalid("the document is not canonical JSON") from None
    if len(raw) > maximum:
        raise ApprovalInvalid(f"the document exceeds {maximum} bytes")
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise ApprovalInvalid("the signature is not 64 bytes of base64url")
    try:
        public_key(key_b64).verify(unb64url(signature, 64), signed_bytes(document))
    except (InvalidSignature, ValueError):
        raise ApprovalInvalid("the signature does not verify") from None
    return document


# --- the approval key --------------------------------------------------------------------------


def approval_private_key(entropy: bytes):
    """The approval key of a phrase's 32-byte entropy (``owner_phrase.derive_key`` with the label
    ``volume-approval/v1`` is the HKDF in the module docstring)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    seed = owner_phrase.derive_key(bytes(entropy), APPROVAL_KEY_INFO)
    try:
        return ed25519.Ed25519PrivateKey.from_private_bytes(bytes(seed))
    finally:
        seed[:] = bytes(len(seed))


def approval_key_of(private_key) -> str:
    from cryptography.hazmat.primitives import serialization

    return b64url(
        private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def phrase_approval_key(phrase) -> tuple:
    """``(canonical phrase, private key, approval_key)`` of a typed phrase (``PhraseInvalid``)."""
    if isinstance(phrase, (list, tuple)):
        phrase = " ".join(str(word) for word in phrase)
    entropy = owner_phrase.parse(phrase)
    private = approval_private_key(entropy)
    return " ".join(owner_phrase.words_of(entropy)), private, approval_key_of(private)


def record_path(profile: str) -> Path:
    from chutes.entrypoint import container_image as ci

    return ci.profile_dir(profile) / KEY_RECORD_FILE


def load_record(profile: str) -> Optional[dict]:
    """This computer's approval key record for ``profile``, checked, else None."""
    from chutes.entrypoint import container_image as ci

    path = record_path(profile)
    if not os.path.lexists(path):
        return None
    try:
        record = json.loads(ci._read_private(path, MAX_RECORD, "volume_approval_key_invalid"))
    except ci.ImageRefusal as exc:
        raise VolumeRefusal(exc.text) from None
    except ValueError:
        raise VolumeRefusal(f"{path} is not an approval key record.") from None
    if (
        not isinstance(record, dict)
        or set(record) != {"schema", "phrase", "approval_key", "owner_id"}
        or record["schema"] != KEY_RECORD_SCHEMA
        or not (record["owner_id"] is None or isinstance(record["owner_id"], str) and _ID.fullmatch(record["owner_id"]))
    ):
        raise VolumeRefusal(f"{path} is not an approval key record.")
    try:
        phrase, _private, approval_key = phrase_approval_key(record["phrase"])
    except owner_phrase.PhraseInvalid as exc:
        raise VolumeRefusal(f"{path} holds no valid approval phrase ({exc.detail}).") from None
    if approval_key != record["approval_key"]:
        raise VolumeRefusal(f"{path}: its approval key is not its phrase's.")
    return {**record, "phrase": phrase}


def _write(profile: str, record: dict) -> Path:
    from chutes.entrypoint import vm_upload

    path = record_path(profile)
    vm_upload.checkpoint(path, record)
    return path


def store_phrase(profile: str, phrase) -> tuple:
    """Keep ``phrase`` as this computer's approval key: ``(record, path)``. The same phrase again
    changes nothing; another one is refused (delete the file yourself to replace it)."""
    phrase, _private, approval_key = phrase_approval_key(phrase)
    held = load_record(profile)
    path = record_path(profile)
    if held is not None:
        if held["approval_key"] != approval_key:
            raise VolumeRefusal(f"This computer already keeps another approval key ({path}).")
        return held, path
    record = {"schema": KEY_RECORD_SCHEMA, "phrase": phrase, "approval_key": approval_key, "owner_id": None}
    return record, _write(profile, record)


def require_record(profile: str) -> dict:
    record = load_record(profile)
    if record is None:
        raise _refusal(NO_APPROVAL_KEY, "volume_approval_key_missing")
    return record


def init(profile: str, *, show: Callable, confirm: Callable) -> tuple:
    """Make a new approval phrase, show it once, have it confirmed and keep it:
    ``(record, path)``. Refused when this computer keeps one already."""
    held = load_record(profile)
    if held is not None:
        raise VolumeRefusal(
            f"This computer already keeps an approval key ({held['approval_key']}): chutes volume "
            "approval-key show."
        )
    _entropy, words = owner_phrase.generate()
    show(words)
    confirm(words)
    return store_phrase(profile, words)


def ensure_record(profile: str, *, show: Callable, confirm: Callable) -> tuple:
    """This computer's approval key, made first when it keeps none: ``(record, made)``."""
    held = load_record(profile)
    if held is not None:
        return held, False
    record, _path = init(profile, show=show, confirm=confirm)
    return record, True


def private_key(record: dict):
    return phrase_approval_key(record["phrase"])[1]


def _pin_owner(profile: str, record: dict, owner_id: str) -> dict:
    """The first verified receipt pins the account's owner id; later ones must name it."""
    if record["owner_id"] is None:
        record = {**record, "owner_id": owner_id}
        _write(profile, record)
    elif record["owner_id"] != owner_id:
        raise _refusal(RECEIPT_INVALID, "key_vault_receipt_invalid")
    return record


# --- the pinned service key and the signed catalog ---------------------------------------------


def pinned(profile: str) -> tuple:
    """``(public_key, kid)`` of the key service this client pins for ``profile``."""
    key, kid = KEY_VAULT_PUBLIC_KEY, KEY_VAULT_KID
    if profile not in KEY_VAULT_PROFILES or key is None or kid is None:
        raise _refusal(NOT_PINNED.format(profile=profile), "key_vault_not_pinned")
    if not valid_approval_key(key) or not isinstance(kid, str) or kid_of(key) != kid:
        raise _refusal(NOT_PINNED.format(profile=profile), "key_vault_not_pinned")
    return key, kid


def fetch_trust_catalog(profile: str) -> Optional[dict]:
    """The site's served trust catalog envelope (``GET /api/compute/trust-catalog``), or None when
    it does not answer one."""
    import requests

    from chutes.entrypoint import website_auth as auth

    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.get(
                auth._profile(profile)["origin"] + TRUST_CATALOG_PATH,
                headers={
                    "Accept": "application/json",
                    auth.CAPABILITIES_HEADER: ", ".join(auth.client_capabilities(profile)),
                },
                timeout=(5, 30),
                allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code != 200:
                    return None
                raw = bytearray()
                for chunk in response.iter_content(65536):
                    raw.extend(chunk)
                    if len(raw) > auth.MAX_DOCUMENT:
                        return None
        value = json.loads(raw)
    except (requests.RequestException, ValueError):
        return None
    return value if isinstance(value, dict) else None


def catalog_service_key(profile: str, envelope, *, publisher: Optional[bytes] = None, now=None):
    """``(public_key, kid)`` of the signed catalog's key-vault entry; None when the catalog does
    not verify under this client's publisher key or names no such entry. A verified catalog whose
    key-vault entry cannot be read is refused (``key_vault_key_mismatch``)."""
    from chutes.entrypoint import website_auth as auth

    if envelope is None:
        return None
    try:
        if publisher is None:
            publisher = auth._bounded(auth._profile(profile)["publisher"])
        catalog = auth.verified_catalog(envelope, profile=profile, public_key=publisher, now=now)
    except (ValueError, TypeError, KeyError, OSError):
        return None
    entries = [
        entry
        for entry in catalog["entries"]
        if isinstance(entry, dict)
        and isinstance(entry.get("selector"), dict)
        and entry["selector"].get("runtime") == KEY_VAULT_RUNTIME
    ]
    if not entries:
        return None
    active = [entry for entry in entries if auth._active_entry(entry)]
    try:
        if len(active) != 1:
            raise ValueError("no unique active key-vault entry")
        entry = active[0]
        raw = auth._decode(entry.get("manifest"))
        key = entry.get("manifest_key")
        if not isinstance(key, str) or not 0 < len(key) <= 16384:
            raise ValueError("invalid manifest key")
        auth.verify_signature(raw, auth._decode(entry.get("manifest_signature")), key.encode())
        document = json.loads(raw)
        if not isinstance(document, dict):
            raise ValueError("the manifest is not an object")
        public, kid = document.get("public_key"), document.get("kid")
        if not valid_approval_key(public) or kid != kid_of(public):
            raise ValueError("the manifest names no valid service key")
    except (ValueError, TypeError, KeyError):
        raise _refusal(KEY_MISMATCH, "key_vault_key_mismatch") from None
    return public, kid


def check_catalog(profile: str, *, envelope=None, fetch=None, publisher=None, now=None) -> tuple:
    """The pinned service key, cross-checked with the signed catalog's key-vault entry when the
    catalog carries one (``key_vault_key_mismatch`` when it names another key)."""
    key = pinned(profile)
    if envelope is None:
        envelope = (fetch or fetch_trust_catalog)(profile)
    published = catalog_service_key(profile, envelope, publisher=publisher, now=now)
    if published is not None and published != key:
        raise _refusal(KEY_MISMATCH, "key_vault_key_mismatch")
    return key


# --- receipts ----------------------------------------------------------------------------------


def creation_receipt(value, service_key: str) -> dict:
    """The creation receipt's document under the service key; :class:`ApprovalInvalid`."""
    document = verify_object(value, service_key, CREATION_RECEIPT_SCHEMA, MAX_RECEIPT_BYTES)
    if set(document) != CREATION_RECEIPT_KEYS or not all(
        isinstance(document[name], str) for name in CREATION_RECEIPT_KEYS
    ):
        raise ApprovalInvalid("the receipt is not exactly a creation receipt")
    return document


def receipt_problem(volume: dict, record: Optional[dict], service: tuple) -> Optional[str]:
    """Why the volume's creation receipt does not hold for this computer, else None: signed by the
    pinned key, its kid, this volume, this computer's approval key (and the view's), and the owner
    this computer pinned."""
    key, kid = service
    try:
        document = creation_receipt(volume.get("key_receipt"), key)
    except ApprovalInvalid as exc:
        return str(exc)
    if document["kid"] != kid:
        return "it names another key service key"
    if document["volume_id"] != volume["id"]:
        return "it names another volume"
    if document["approval_key"] != volume.get("approval_key"):
        return "it names another approval key than the volume's"
    if record is not None and document["approval_key"] != record["approval_key"]:
        return "it names another approval key than this computer's"
    if not _ID.fullmatch(document["owner_id"]):
        return "its owner is malformed"
    if record is not None and record["owner_id"] not in (None, document["owner_id"]):
        return "it names another owner"
    return None


def verify_creation_receipt(profile: str, volume: dict, record: Optional[dict] = None, *, service=None) -> dict:
    """Check a Chutes-managed volume's creation receipt against this computer's approval key.
    The first verified receipt pins the owner id. Returns the approval key record (owner pinned);
    ``key_vault_receipt_invalid`` otherwise."""
    record = record if record is not None else require_record(profile)
    service = service or pinned(profile)
    if receipt_problem(volume, record, service) is not None:
        raise _refusal(RECEIPT_INVALID, "key_vault_receipt_invalid")
    document = volume["key_receipt"]["document"]
    record = _pin_owner(profile, record, document["owner_id"])
    _remember_receipt(profile, volume["id"], volume["key_receipt"])
    return record


# This computer keeps every creation receipt it verified, ``<profile>/volume-receipts/<id>.json``
# (0600 in 0700), so Connect knows a volume is Chutes-managed without the site's word.
RECEIPTS_DIR = "volume-receipts"


def _receipt_path(profile: str, volume_id: str) -> Path:
    volume_id = broker.canonical_id(volume_id, "volume")
    return record_path(profile).parent / RECEIPTS_DIR / f"{volume_id}.json"


def _remember_receipt(profile: str, volume_id: str, receipt: dict) -> None:
    from chutes.entrypoint import container_image as ci
    from chutes.entrypoint import vm_upload

    path = _receipt_path(profile, volume_id)
    try:
        ci._private_dir(path.parent)
        vm_upload.checkpoint(path, receipt)
    except (OSError, ci.ImageRefusal):
        pass  # the receipt stays verifiable from the site's view; keeping it is a convenience


def remembered_vault(profile: str, volume_id: str) -> bool:
    """Whether this computer verified the creation receipt of ``volume_id`` earlier (it keeps it),
    and it still verifies: the pinned service key and kid, this volume, this computer's approval
    key. No network."""
    from chutes.entrypoint import container_image as ci

    try:
        path = _receipt_path(profile, volume_id)
        if not os.path.lexists(path):
            return False
        receipt = json.loads(ci._read_private(path, MAX_RECEIPT_BYTES * 2, "volume_receipt_invalid"))
        key, kid = pinned(profile)
        record = load_record(profile)
        document = creation_receipt(receipt, key)
    except (ValueError, OSError, ci.ImageRefusal):
        return False
    return (
        document["kid"] == kid
        and document["volume_id"] == volume_id
        and (record is None or document["approval_key"] == record["approval_key"])
    )


def vault_problem(profile: str, volume: dict) -> Optional[str]:
    """Why this computer does not verify a Chutes-managed volume as such (the key service's
    creation receipt under the pinned key and kid, naming this volume, this computer's
    approval key and the owner it pinned), else None. Reads the view only (no network); a first
    verified receipt pins the owner and is kept, as ``verify_creation_receipt`` does."""
    try:
        service = pinned(profile)
    except VolumeRefusal:
        return f"this client pins no key service for {profile}"
    try:
        record = load_record(profile)
    except VolumeRefusal as exc:
        return str(exc).rstrip(".")
    if record is None:
        return (
            "this computer keeps no approval key to check the key service's receipt against (add "
            "yours with chutes volume approval-key add)"
        )
    if volume.get("key_receipt") is None:
        return "the site shows no key service receipt for it"
    problem = receipt_problem(volume, record, service)
    if problem is not None:
        return f"the key service's receipt does not hold ({problem})"
    try:
        verify_creation_receipt(profile, volume, record, service=service)
    except VolumeRefusal:
        return "the key service's receipt names another owner"
    except OSError:
        pass  # verified; only pinning the owner on this computer failed
    return None


def key_line(profile: str, volume: dict) -> str:
    """A volume's key line. A Chutes-managed volume is shown as such only from its creation
    receipt verified on this computer (:func:`vault_problem`); without one it is not verified and
    not to be used. Any other custody is the site's statement: nothing attests it before a machine
    opens the volume (Connect then shows what the verified machine states)."""
    if volume["custody"] == broker.VAULT_CUSTODY:
        problem = vault_problem(profile, volume)
        if problem is None:
            return f"Key: {broker.VAULT_CUSTODY_LINE} {VAULT_VERIFIED.format(kid=pinned(profile)[1])}"
        return "Key: " + VAULT_NOT_VERIFIED.format(reason=problem)
    if volume["custody"] == "owner":
        if volume["key_set"]:
            return f"Key ({SITE_SAYS}): you hold it (recovery phrase)."
        return (
            f"Key ({SITE_SAYS}): you hold it; not set yet (chutes volume key init "
            f"{volume['name']}, or ssh at the first start)."
        )
    return f"Key ({SITE_SAYS}): Chutes holds this volume's key (escrow custody)."


def holder_word(profile: str, volume: dict) -> str:
    """``chutes volume list``'s key column, by the same rule as :func:`key_line`."""
    if volume["custody"] == broker.VAULT_CUSTODY:
        if vault_problem(profile, volume) is None:
            return "chutes-managed (receipt verified)"
        return "chutes-managed NOT verified (do not use)"
    return ("you" if volume["custody"] == "owner" else "chutes") + f" ({SITE_SAYS})"


def verify_approval_receipt(value, service: tuple, *, volume_id: str, sequence: int, digest: str) -> dict:
    key, kid = service
    document = verify_object(value, key, APPROVAL_RECEIPT_SCHEMA, MAX_RECEIPT_BYTES)
    if (
        set(document) != APPROVAL_RECEIPT_KEYS
        or document["kid"] != kid
        or document["volume_id"] != volume_id
        or document["sequence"] != sequence
        or type(document["sequence"]) is not int
        or document["approval_sha256"] != digest
    ):
        raise ApprovalInvalid("the approval receipt names another volume, approval or key")
    return document


# --- SSH keys ----------------------------------------------------------------------------------


def canonical_ssh_line(line) -> bool:
    """One canonical OpenSSH public key line ``ALG BASE64`` (the form the website stores): an
    allowed algorithm, RSA of at least 3072 bits, exactly re-serialized."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    if not isinstance(line, str) or len(line) > MAX_SSH_FILE or not line.isascii():
        return False
    parts = line.split(" ")
    if len(parts) != 2 or parts[0] not in SSH_ALGORITHMS:
        return False
    try:
        public = serialization.load_ssh_public_key(line.encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        return False
    if isinstance(public, rsa.RSAPublicKey):
        if public.key_size < MIN_RSA_BITS:
            return False
    elif not isinstance(public, (ed25519.Ed25519PublicKey, ec.EllipticCurvePublicKey)):
        return False
    return public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii") == line


def canonical_ssh_key(text) -> tuple:
    """``(line, comment)`` of one typed OpenSSH public key (a comment allowed, no options);
    :class:`VolumeRefusal` otherwise."""
    from cryptography.hazmat.primitives import serialization

    refused = VolumeRefusal(
        "Use an Ed25519, ECDSA, or RSA (at least 3072-bit) public key. Private keys and "
        "authorized_keys options are not accepted."
    )
    if not isinstance(text, str) or any(character in text.strip() for character in "\n\r\x00"):
        raise refused
    fields = text.strip().split()
    if len(fields) < 2 or fields[0] not in SSH_ALGORITHMS:
        raise refused
    try:
        public = serialization.load_ssh_public_key(f"{fields[0]} {fields[1]}".encode("ascii"))
        line = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    except (ValueError, TypeError, UnicodeError):
        raise refused from None
    if not canonical_ssh_line(line):
        raise refused
    return line, " ".join(fields[2:]) or None


def ssh_key_sha256(line: str) -> str:
    """The guest's ``owner_access_key_sha256``: sha256 of the exact line, UTF-8, hex."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def fingerprint(line: str) -> str:
    """OpenSSH's ``SHA256:`` fingerprint of a canonical line."""
    wire = base64.b64decode(line.split(" ")[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode("ascii").rstrip("=")


def _read_small(path: Path) -> Optional[str]:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_SSH_FILE + 1)
    except OSError:
        return None
    if len(data) > MAX_SSH_FILE:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _first_key(text: Optional[str]) -> Optional[tuple]:
    if text is None:
        return None
    for raw in text.splitlines():
        if raw.strip() and not raw.strip().startswith("#"):
            try:
                return canonical_ssh_key(raw)
            except VolumeRefusal:
                return None
    return None


def local_ssh_keys(profile: str, *, home: Optional[Path] = None) -> list:
    """``[(line, name)]``: the profile's own SSH key (when this computer has one) and every
    ``~/.ssh/*.pub``."""
    from chutes.entrypoint import website_auth as auth

    found = []
    try:
        if auth._profile_path(profile).with_suffix(".ssh-ed25519").is_file():
            public, _path = auth.profile_ssh_identity(profile)
            found.append((canonical_ssh_key(public)[0], f"{profile} profile key"))
    except (ValueError, OSError):
        pass
    directory = (home or Path.home()) / ".ssh"
    try:
        paths = sorted(directory.glob("*.pub"))
    except OSError:
        paths = []
    for path in paths:
        key = _first_key(_read_small(path))
        if key is not None:
            found.append((key[0], path.name))
    return found


def saved_ssh_keys(profile: str) -> list:
    """``[(line, name)]``: the account's saved SSH keys, when the website names them
    (``volumes/ssh_keys``); empty otherwise."""
    try:
        items = broker.ssh_keys(profile)
    except (VolumeRefusal, ValueError, OSError):
        return []
    found = []
    for item in items:
        try:
            found.append((canonical_ssh_key(item["public_key"])[0], item["name"]))
        except VolumeRefusal:
            continue
    return found


def resolve_ssh_key(profile: str, ref: str, known: Iterable[str] = (), *, home: Optional[Path] = None) -> tuple:
    """``(line, name)`` of ``--ssh-key KEY``: a key line, a ``.pub`` file, a ``SHA256:``
    fingerprint (of a key in the approval, on this computer or saved on your account) or a saved
    key's name."""
    if not isinstance(ref, str) or not ref.strip():
        raise VolumeRefusal("Name an SSH key: a saved key's name, a .pub file or a key line.")
    text = ref.strip()
    if text.split(" ", 1)[0] in SSH_ALGORITHMS:
        line, comment = canonical_ssh_key(text)
        return line, comment or "key line"
    if text.startswith("SHA256:"):
        candidates = [(line, "approved key") for line in known]
        candidates += local_ssh_keys(profile, home=home)
        for line, name in candidates:
            if fingerprint(line) == text:
                return line, name
        for line, name in saved_ssh_keys(profile):
            if fingerprint(line) == text:
                return line, name
        raise VolumeRefusal(
            f"No SSH key with fingerprint {text} is on this computer or saved on your account. "
            "Give its .pub file or its key line."
        )
    path = Path(text).expanduser()
    if path.is_file():
        key = _first_key(_read_small(path))
        if key is None:
            raise VolumeRefusal(f"{path} holds no SSH public key this approval accepts.")
        return key[0], path.name
    matches = [(line, name) for line, name in saved_ssh_keys(profile) if name == text]
    if len({line for line, _ in matches}) == 1:
        return matches[0]
    if matches:
        raise VolumeRefusal(f"Several saved SSH keys are named {text}; give its .pub file or key line.")
    raise VolumeRefusal(
        f"{text} is not a saved SSH key, a .pub file or a key line. Give its .pub file or its key "
        "line."
    )


def ssh_key_by_sha256(profile: str, digest: str, known: Iterable[str] = ()) -> Optional[tuple]:
    """``(line, name)`` of the key whose line hashes to ``digest`` (the guest's
    ``ssh_key_sha256``), among the approval's, this computer's and the saved ones; else None."""
    for line, name in [(line, "approved key") for line in known] + local_ssh_keys(profile) + saved_ssh_keys(profile):
        if ssh_key_sha256(line) == digest:
            return line, name
    return None


# --- images ------------------------------------------------------------------------------------


def _checked_digests(profile: str) -> dict:
    """``{final manifest digest: image id}`` of every encrypted image this computer checked."""
    from chutes.entrypoint import container_image as ci
    from chutes.entrypoint import website_auth as auth

    directory = auth._profile_path(profile).parent / profile / "image-keys"
    found = {}
    if not directory.is_dir():
        return found
    for path in sorted(directory.glob("*.json")):
        image_id = path.stem
        try:
            facts = ci.checked_facts(profile, ci.checked_image_id(image_id))
        except (ci.ImageRefusal, ValueError, OSError):
            continue
        if facts is not None:
            found.setdefault(facts["final_manifest_digest"], image_id)
    return found


def resolve_image(profile: str, ref: str) -> tuple:
    """``(digest, provenance)`` of ``--image REF``: a ``sha256:`` manifest digest, or one of your
    encrypted images by id, name or name:tag (its digest from this computer's checked facts; the
    site's digest must be the same)."""
    from chutes.entrypoint import container_image as ci

    if not isinstance(ref, str) or not ref.strip():
        raise VolumeRefusal("Name an image: its digest (sha256:...), or an encrypted image's id or name.")
    ref = ref.strip()
    if ref.startswith("sha256:"):
        if not _DIGEST.fullmatch(ref):
            raise VolumeRefusal("An image digest is sha256: and 64 lowercase hex characters.")
        image_id = _checked_digests(profile).get(ref)
        return ref, f"{image_id}; {CHECKED_HERE}" if image_id else FROM_IMAGES
    try:
        records = ci.list_images(profile)
    except ci.ImageRefusal as exc:
        raise VolumeRefusal(exc.text) from None
    matches = [
        record
        for record in records
        if ref in (record["image_id"], record.get("name"), f"{record.get('name')}:{record.get('tag')}")
    ]
    if not matches:
        raise VolumeRefusal(
            f"{ref} is not one of your encrypted images. Approve the exact digest a container runs: "
            "--review REVIEW takes it from the deploy review, or give it as --image sha256:... as "
            "the review or the waiting container shows it (an OS template's published digest is "
            "not it)."
        )
    if len({record["image_id"] for record in matches}) != 1:
        raise VolumeRefusal(f"{ref} names several of your images; give its id or digest.")
    record = matches[0]
    label = record.get("name") if isinstance(record.get("name"), str) else record["image_id"]
    facts = ci.checked_facts(profile, record["image_id"])
    if facts is None:
        raise VolumeRefusal(
            f"This computer has not checked image {label}. Approve it from the computer that "
            "uploaded it, or import its key here with chutes image key import."
        )
    digest = facts["final_manifest_digest"]
    site = record.get("final_manifest_digest")
    if site is not None and site != digest:
        raise _refusal(
            f"The site's digest of image {label} is not the one this computer checked; nothing "
            "was approved.",
            "image_digest_mismatch",
        )
    return digest, f"{label}; {CHECKED_HERE}"


def review_image(profile: str, review: str, volume: dict) -> tuple:
    """``(digest, label)`` of ``--review REVIEW``: the exact digest the review shows, its trust
    record's ``workload.container_manifest_digest`` read through the CLI trust route and checked
    as ``chutes trust save`` checks it (``owner_trust.review_digest``). When the website names the
    volume the review attaches, it must be this one."""
    from chutes.entrypoint import owner_trust
    from chutes.entrypoint import website_auth as auth

    try:
        review_id, digest, named = owner_trust.review_digest(profile, review)
    except owner_trust.TrustFileRefusal as exc:
        raise VolumeRefusal(exc.text, None, exc.code) from None
    except auth.TrustBrokerRefusal as exc:
        text = str(exc)
        if exc.code == "review_closed":
            text += (
                " A deployed container that waits for its approval: chutes container unlock JOB "
                "approves the digest it runs."
            )
        raise VolumeRefusal(text, exc.status, exc.code) from None
    if named is not None and named["volume_id"] != volume["id"]:
        raise _refusal(
            f"Review {review_id} attaches volume {named['name']}, not {volume['name']}; nothing was "
            "approved.",
            "review_volume_mismatch",
        )
    return digest, FROM_REVIEW.format(review_id=review_id)


# --- approvals ---------------------------------------------------------------------------------


def _ascending(items: list) -> bool:
    return all(a < b for a, b in zip(items, items[1:]))


def check_approval_shape(document) -> None:
    """The approval document's exact shape (ids checked by the caller)."""
    if not isinstance(document, dict) or set(document) != APPROVAL_KEYS or document["schema"] != APPROVAL_SCHEMA:
        raise ApprovalInvalid("the approval is not exactly chutes-volume-approval/v1")
    if not all(isinstance(document[name], str) and _ID.fullmatch(document[name]) for name in ("volume_id", "owner_id")):
        raise ApprovalInvalid("the approval's volume or owner is malformed")
    if type(document["sequence"]) is not int or not 1 <= document["sequence"] <= MAX_SEQUENCE:
        raise ApprovalInvalid("sequence is not an integer in 1..2^31-1")
    if type(document["issued_at"]) is not int or not 0 <= document["issued_at"] <= MAX_ISSUED_AT:
        raise ApprovalInvalid("issued_at is not integer Unix seconds")
    images, ssh_keys = document["images"], document["ssh_keys"]
    if (
        not isinstance(images, list)
        or not 1 <= len(images) <= MAX_IMAGES
        or any(not isinstance(item, str) or not _DIGEST.fullmatch(item) for item in images)
        or not _ascending(images)
    ):
        raise ApprovalInvalid("images are not 1-32 distinct sha256 digests in ascending order")
    if (
        not isinstance(ssh_keys, list)
        or len(ssh_keys) > MAX_SSH_KEYS
        or any(not canonical_ssh_line(item) for item in ssh_keys)
        or not _ascending(ssh_keys)
    ):
        raise ApprovalInvalid("ssh_keys are not 0-16 distinct canonical OpenSSH lines in ascending order")


def check_approval(value, approval_key: str, *, volume_id: str, owner_id: Optional[str]) -> dict:
    """An approval verified under ``approval_key`` naming this volume (and owner, when known)."""
    document = verify_object(value, approval_key, APPROVAL_SCHEMA, MAX_APPROVAL_BYTES)
    check_approval_shape(document)
    if document["volume_id"] != volume_id or owner_id is not None and document["owner_id"] != owner_id:
        raise ApprovalInvalid("the approval names another volume or owner")
    return document


def approval_document(*, volume_id: str, owner_id: str, sequence: int, images, ssh_keys, issued_at: int) -> dict:
    document = {
        "schema": APPROVAL_SCHEMA,
        "volume_id": volume_id,
        "owner_id": owner_id,
        "sequence": sequence,
        "images": sorted(set(images)),
        "ssh_keys": sorted(set(ssh_keys)),
        "issued_at": int(issued_at),
    }
    check_approval_shape(document)
    if len(canonical(document)) > MAX_APPROVAL_BYTES:
        raise ApprovalInvalid("the approval exceeds 32 KiB")
    return document


def current_approval(volume: dict, approval_key: str, owner_id: Optional[str]) -> Optional[dict]:
    """The volume's latest approval document (None when it has none), checked under the volume's
    approval key; ``approval_invalid`` otherwise."""
    value, sequence = volume.get("approval"), volume.get("approval_sequence", 0)
    if value is None:
        if sequence:
            raise _refusal(APPROVAL_INVALID, "approval_invalid")
        return None
    try:
        document = check_approval(value, approval_key, volume_id=volume["id"], owner_id=owner_id)
    except ApprovalInvalid:
        raise _refusal(APPROVAL_INVALID, "approval_invalid") from None
    if document["sequence"] != sequence:
        raise _refusal(APPROVAL_INVALID, "approval_invalid")
    return document


def _vault_volume(volume: dict) -> dict:
    if volume["custody"] != broker.VAULT_CUSTODY:
        raise _refusal(broker.PROBLEMS["custody_not_vault"], "custody_not_vault")
    return volume


def prompt_lines(volume: dict, sequence: int, changes: list) -> list:
    """The approval prompt: ``changes`` are ``(sign, kind, value, label)``. Shown only after the
    volume's creation receipt verified on this computer (its custody line says so)."""
    lines = [
        f"Volume {volume['name']} (Chutes-managed key, key service receipt verified), approval "
        f"{sequence}:"
    ]
    for sign, kind, value, label in changes:
        if kind == "image":
            lines.append(f"  {sign} image {value}" + (f" ({label})" if label else ""))
        else:
            lines.append(f"  {sign} SSH key {fingerprint(value)}" + (f" ({label})" if label else ""))
    lines.append(PROMPT_CLOSING)
    return lines


def approve(
    profile: str,
    volume_ref: str,
    *,
    images: Iterable[str] = (),
    remove_images: Iterable[str] = (),
    ssh_keys: Iterable[str] = (),
    remove_ssh_keys: Iterable[str] = (),
    confirm: Callable[[list], bool],
    echo: Callable = print,
    now: Callable[[], float] = time.time,
    resolved_ssh: Iterable[tuple] = (),
    resolved_images: Iterable[tuple] = (),
    review: Optional[str] = None,
) -> dict:
    """``chutes volume approve``: sign the next complete approval of a Chutes-managed volume and
    record it with the key service; returns ``{sequence, images, ssh_keys, changed}``. ``review``
    adds a deploy review's exact digest (one attaching another volume is refused);
    ``resolved_images`` and ``resolved_ssh`` add ``(digest, label)`` and ``(line, name)`` pairs."""
    from chutes.entrypoint import volume_keys

    images, remove_images = list(images), list(remove_images)
    ssh_keys, remove_ssh_keys = list(ssh_keys), list(remove_ssh_keys)
    resolved_ssh, resolved_images = list(resolved_ssh), list(resolved_images)
    named = (images, remove_images, ssh_keys, remove_ssh_keys, resolved_ssh, resolved_images)
    if not any(named) and review is None:
        raise _refusal(NAME_WHAT.format(name=volume_ref), "volume_approval_unnamed")
    volume = _vault_volume(volume_keys.find(profile, volume_ref))
    record = require_record(profile)
    service = check_catalog(profile)
    record = verify_creation_receipt(profile, volume, record, service=service)
    owner_id = record["owner_id"]
    previous = current_approval(volume, record["approval_key"], owner_id)
    held_images = list(previous["images"]) if previous else []
    held_keys = list(previous["ssh_keys"]) if previous else []
    if review is not None:
        resolved_images.append(review_image(profile, review, volume))
    changes = []
    new_images, new_keys = set(held_images), set(held_keys)
    for digest, label in resolved_images:
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise VolumeRefusal("An image digest is sha256: and 64 lowercase hex characters.")
        if digest not in new_images:
            new_images.add(digest)
            changes.append(("+", "image", digest, label))
    for ref in images:
        digest, label = resolve_image(profile, ref)
        if digest not in new_images:
            new_images.add(digest)
            changes.append(("+", "image", digest, label))
    for digest in remove_images:
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest.strip()):
            raise VolumeRefusal("--remove-image takes a digest (sha256: and 64 lowercase hex characters).")
        digest = digest.strip()
        if digest not in new_images:
            raise VolumeRefusal(f"Image {digest} is not in this volume's approval.")
        new_images.discard(digest)
        changes.append(("-", "image", digest, None))
    additions = [resolve_ssh_key(profile, ref, held_keys) for ref in ssh_keys] + list(resolved_ssh)
    for line, name in additions:
        if line not in new_keys:
            new_keys.add(line)
            changes.append(("+", "ssh", line, name))
    for ref in remove_ssh_keys:
        line, name = resolve_ssh_key(profile, ref, held_keys)
        if line not in new_keys:
            raise VolumeRefusal(f"SSH key {fingerprint(line)} is not in this volume's approval.")
        new_keys.discard(line)
        changes.append(("-", "ssh", line, name))
    sequence = (previous["sequence"] if previous else 0) + 1
    if not changes:
        if previous is None:
            raise _refusal(NAME_WHAT.format(name=volume["name"]), "volume_approval_unnamed")
        echo(f"Nothing changes: approval {previous['sequence']} already allows these.")
        return {"sequence": previous["sequence"], "images": len(held_images), "ssh_keys": len(held_keys), "changed": False}
    if not new_images:
        raise VolumeRefusal("An approval names at least one image; this one would name none.")
    if len(new_images) > MAX_IMAGES or len(new_keys) > MAX_SSH_KEYS:
        raise VolumeRefusal(f"An approval names at most {MAX_IMAGES} images and {MAX_SSH_KEYS} SSH keys.")
    if sequence > MAX_SEQUENCE:
        raise VolumeRefusal("This volume has no approval sequence numbers left.")
    try:
        document = approval_document(
            volume_id=volume["id"],
            owner_id=owner_id,
            sequence=sequence,
            images=new_images,
            ssh_keys=new_keys,
            issued_at=int(now()),
        )
    except ApprovalInvalid as exc:
        raise VolumeRefusal(f"This approval cannot be signed: {exc}.") from None
    if not confirm(prompt_lines(volume, sequence, changes)):
        raise VolumeRefusal("Nothing was approved.")
    signed = sign_object(document, private_key(record))
    answer = broker.approve(profile, volume["id"], signed)
    digest = approval_sha256(document)
    try:
        if answer["sequence"] != sequence or answer["approval_sha256"] != digest:
            raise ApprovalInvalid("the answer names another approval")
        verify_approval_receipt(answer["receipt"], service, volume_id=volume["id"], sequence=sequence, digest=digest)
    except ApprovalInvalid:
        raise _refusal(
            "The key service's approval receipt does not verify. Check the volume's approval with "
            f"chutes volume get {volume['name']}.",
            "key_vault_receipt_invalid",
        ) from None
    echo(APPROVED.format(sequence=sequence, images=len(document["images"]), ssh_keys=len(document["ssh_keys"])))
    return {"sequence": sequence, "images": len(document["images"]), "ssh_keys": len(document["ssh_keys"]), "changed": True}


# --- showing a volume --------------------------------------------------------------------------


def _when(seconds: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def state_lines(profile: str, volume: dict, *, waits: Optional[list] = None) -> list:
    """``chutes volume get``'s lines for a Chutes-managed volume: the approval key, the creation
    receipt checked as :func:`receipt_problem` checks it, the latest approval and the deployments
    that wait for one."""
    lines = []
    try:
        record = load_record(profile)
    except VolumeRefusal as exc:
        record, note = None, str(exc)
    else:
        note = None
    approval_key = volume.get("approval_key")
    if record is None:
        whose = note or "this computer keeps no approval key: chutes volume approval-key add"
    elif record["approval_key"] == approval_key:
        whose = "this computer's"
    else:
        whose = "not this computer's approval key"
    lines.append(f"  Approval key {approval_key} ({whose})")
    owner_id = None
    try:
        service = pinned(profile)
    except VolumeRefusal as exc:
        lines.append(f"  Key service receipt: not checked. {exc}")
        service = None
    if service is not None:
        mine = record if record is not None and record["approval_key"] == approval_key else None
        problem = receipt_problem(volume, mine, service)
        if problem is None and mine is not None:
            try:
                mine = verify_creation_receipt(profile, volume, mine, service=service)
            except VolumeRefusal:
                problem = "it names another owner"
        if problem is None:
            owner_id = volume["key_receipt"]["document"]["owner_id"]
            checked = "your approval key" if mine is not None else "the volume's approval key"
            lines.append(f"  Key service receipt: verified (key service {service[1]}, {checked})")
        else:
            lines.append(f"  Key service receipt: {RECEIPT_INVALID} ({problem})")
    try:
        document = current_approval(volume, approval_key, owner_id)
    except VolumeRefusal as exc:
        lines.append(f"  Approval {volume.get('approval_sequence')}: {exc}")
        document = None
    else:
        if document is None:
            lines.append(
                f"  No approval yet: no container opens this volume. Approve the exact digest a "
                f"container runs: {EXACT_DIGEST_WAYS.format(name=volume['name'])}."
            )
    if document is not None:
        lines.append(
            f"  Approval {document['sequence']} (issued {_when(document['issued_at'])}): "
            f"{len(document['images'])} images, {len(document['ssh_keys'])} SSH keys"
        )
        lines.extend(f"    image {digest}" for digest in document["images"])
        lines.extend(f"    SSH key {fingerprint(line)}" for line in document["ssh_keys"])
    for item in waits or []:
        if item["volume_id"] == volume["id"] and broker.approval_wait(item):
            lines.append("  " + wait_line(item))
    return lines


def wait_line(item: dict) -> str:
    """One deployment that waits for an approval, with the command the website names."""
    label = f"{item['name'] or 'deployment'} ({item['workload_id']})"
    reason = WAIT_REASONS.get(item.get("approval_code"), "it waits for your approval")
    text = f"Waiting for your approval: {label} on volume {item['volume_name']} ({reason})"
    if item.get("deadline"):
        text += f", until {item['deadline']}"
    command = item.get("approval_command")
    return text + (f". Run: {command}" if command else ".")


def approve_waiting(profile: str, item: dict, *, confirm: Callable, echo: Callable = print) -> str:
    """The deploy flow's prompt for a container that waits for an approval: approve the image it
    runs (and its SSH key, when this computer or your account has it). ``approved``,
    ``unchanged`` or ``waiting``."""
    code = item.get("approval_code")
    if code == "approval_not_current":
        echo(wait_line(item) + " The container retries on its own.")
        return "waiting"
    images = [item["image_digest"]] if code in ("approval_missing", "image_not_approved") and item.get("image_digest") else []
    resolved = []
    if code in ("approval_missing", "ssh_key_not_approved") and item.get("ssh_key_sha256"):
        found = ssh_key_by_sha256(profile, item["ssh_key_sha256"])
        if found is None:
            echo(
                "This container's SSH key is not on this computer or saved on your account; "
                "approve it with its .pub file: chutes volume approve "
                f"{item['volume_name']} --ssh-key FILE.pub"
            )
        else:
            resolved.append(found)
    if not images and not resolved:
        echo(wait_line(item))
        return "waiting"
    result = approve(
        profile, item["volume_id"], images=images, resolved_ssh=resolved, confirm=confirm, echo=echo
    )
    return "approved" if result["changed"] else "unchanged"


# --- what the verified machine states (Connect) ------------------------------------------------

# A measured guest naming volume-custody/v1 in its status capabilities states, in its tokened
# /provision/status, the volume its placement opened: member_volume null or exactly
# MEMBER_VOLUME_KEYS (kid and the approval fields set exactly for chutes_vault). One that also names
# volume-custody/v2 states member_volume_approval_key: the approval key the key service's signed
# release named for a chutes_vault volume (the key sealed into the volume), null otherwise.
VOLUME_CUSTODY_CAPABILITY = "volume-custody/v1"
VOLUME_APPROVAL_KEY_CAPABILITY = "volume-custody/v2"
MEMBER_VOLUME = "member_volume"
MEMBER_VOLUME_APPROVAL_KEY = "member_volume_approval_key"
MEMBER_VOLUME_KEYS = frozenset(
    {"storage_uuid", "custody", "initialized", "kid", "approval_sha256", "approval_sequence"}
)
MACHINE_LABELS = {
    broker.VAULT_CUSTODY: "Chutes-managed key",
    "owner": "owner-held key",
    "chutes_escrow": "key Chutes holds (escrow custody)",
}
OPENED_WITH = {
    broker.VAULT_CUSTODY: "its Chutes-managed key",
    "owner": "an owner-held key",
    "chutes_escrow": "a key Chutes holds",
}
STOP = "Do not use this volume: stop this deployment."
MACHINE_NOT_VAULT = (
    "The machine opened volume {name} with {custody}, not its Chutes-managed key. " + STOP
)
MACHINE_OTHER_CUSTODY = (
    "The machine opened volume {name} with {custody}, while the site shows {site}. " + STOP
)
MACHINE_OTHER_KID = (
    "The machine opened volume {name} with a key released by key service {kid}, not the one this "
    "client pins ({pinned}). " + STOP
)
MACHINE_OTHER_APPROVAL = (
    "The machine opened volume {name} under approval {sequence}, but that approval's document "
    "differs from your approval {sequence} on the site. " + STOP
)
MACHINE_OTHER_APPROVAL_KEY = (
    "The machine opened volume {name} with a key the key service released under another approval "
    "key than yours. " + STOP
)
MACHINE_OTHER_VOLUME = (
    "The machine opened volume {name}, not volume {expected} attached to this job. Do not use "
    "this deployment: stop it."
)
MACHINE_INVALID = (
    "The machine's statement of its volume is not valid. Do not use this deployment: stop it."
)
NO_CUSTODY_STATEMENT = (
    "Volume custody: this machine's image does not state it (an image without the custody "
    "capability), so this client cannot check which key opened its volume, if it has one."
)


class MachineVolumeRefusal(RuntimeError):
    """The verified machine opened a volume with another custody, key service or approval than it
    must: Connect stops before any key push or tunnel."""


def valid_member_volume(value) -> bool:
    """The guest's ``member_volume`` shape, exactly as the guest agent in the VM image checks it."""
    if not isinstance(value, dict) or set(value) != MEMBER_VOLUME_KEYS:
        return False
    if (
        not broker._uuid(value["storage_uuid"])
        or value["custody"] not in broker.CUSTODIES
        or type(value["initialized"]) is not bool
    ):
        return False
    kid, digest, sequence = value["kid"], value["approval_sha256"], value["approval_sequence"]
    if value["custody"] != broker.VAULT_CUSTODY:
        return kid is None and digest is None and sequence is None
    return (
        isinstance(kid, str)
        and _KID.fullmatch(kid) is not None
        and isinstance(digest, str)
        and _HEX64.fullmatch(digest) is not None
        and type(sequence) is int
        and 1 <= sequence <= MAX_SEQUENCE
    )


def _owner_approval_key(profile: str, volume_id: str, view: Optional[dict]) -> Optional[str]:
    """The approval key this computer knows the volume was made for: its own approval key, else
    the approval key of a creation receipt verified under the pinned service key (kept on this
    computer, else the site's view); None when it knows neither."""
    from chutes.entrypoint import container_image as ci

    try:
        record = load_record(profile)
    except VolumeRefusal:
        record = None
    if record is not None:
        return record["approval_key"]
    try:
        key, kid = pinned(profile)
    except VolumeRefusal:
        return None
    receipts = []
    try:
        path = _receipt_path(profile, volume_id)
        if os.path.lexists(path):
            receipts.append(json.loads(ci._read_private(path, MAX_RECEIPT_BYTES * 2, "volume_receipt_invalid")))
    except (ValueError, OSError, ci.ImageRefusal):
        pass
    if view is not None:
        receipts.append(view.get("key_receipt"))
    for receipt in receipts:
        try:
            document = creation_receipt(receipt, key)
        except ApprovalInvalid:
            continue
        if document["kid"] == kid and document["volume_id"] == volume_id:
            return document["approval_key"]
    return None


def _site_volumes(profile: str) -> Optional[list]:
    """The site's views of the account's volumes (best effort: None when it does not say)."""
    try:
        answer = broker.list_volumes(profile)
    except (VolumeRefusal, ValueError, OSError):
        return None
    return answer["items"] if answer["enabled"] else None


def _site_approval_sha256(view: dict, sequence: int) -> Optional[str]:
    """sha256 of the site's current approval document when it is at ``sequence``, else None."""
    approval = view.get("approval")
    document = approval.get("document") if isinstance(approval, dict) else None
    if view.get("approval_sequence") != sequence or not isinstance(document, dict):
        return None
    try:
        return approval_sha256(document)
    except (TypeError, ValueError):
        return None


def machine_volume_lines(
    profile: Optional[str], job_id: Optional[str], status: dict, *, site_volumes=_site_volumes
) -> list:
    """Connect's check of the volume the verified machine opened (its tokened status over the
    attested channel): the lines to print, or :class:`MachineVolumeRefusal` before any key push or
    tunnel. The machine must have opened the job's attached volume with the site's custody, and
    ``chutes_vault`` (required when the site or a verified creation receipt says Chutes-managed)
    with the pinned service's kid, when known the current approval's sha256 and, from a machine
    that states it (``volume-custody/v2``), the owner's approval key. An owner-held volume must have
    been opened, from a machine that states it (``volume-custody/v3``, ``volume_key_facts``), with
    the key of the recovery phrase this computer keeps for it."""
    from chutes.entrypoint import volume_key_facts as vkf

    capabilities = status.get("capabilities") if isinstance(status, dict) else None
    if not isinstance(capabilities, list) or VOLUME_CUSTODY_CAPABILITY not in capabilities:
        return [NO_CUSTODY_STATEMENT]
    if MEMBER_VOLUME not in status:
        raise MachineVolumeRefusal(MACHINE_INVALID)
    member = status[MEMBER_VOLUME]
    if member is not None and not valid_member_volume(member):
        raise MachineVolumeRefusal(MACHINE_INVALID)
    states_key = VOLUME_APPROVAL_KEY_CAPABILITY in capabilities
    stated_key = status.get(MEMBER_VOLUME_APPROVAL_KEY)
    if states_key and (
        MEMBER_VOLUME_APPROVAL_KEY not in status
        or (
            stated_key is not None
            if member is None or member["custody"] != broker.VAULT_CUSTODY
            else not (isinstance(stated_key, str) and _APPROVAL_KEY.fullmatch(stated_key))
        )
    ):
        raise MachineVolumeRefusal(MACHINE_INVALID)
    states_facts = vkf.CAPABILITY in capabilities
    facts = status.get(vkf.MEMBER)
    if states_facts and (
        vkf.MEMBER not in status
        or (
            facts is not None
            if member is None or member["custody"] != "owner"
            else not (vkf.valid(facts) and facts["storage_uuid"] == member["storage_uuid"])
        )
    ):
        raise MachineVolumeRefusal(MACHINE_INVALID)
    views = (site_volumes(profile) if profile else None) or []
    attached = [
        view
        for view in views
        if job_id is not None and view["attached"] is not None and view["attached"]["job_id"] == job_id
    ]
    expected = attached[0] if len(attached) == 1 else None
    if member is None:
        if expected is None:
            return []
        return [f"Volume {expected['name']}: not opened (stated by the verified machine)"]
    volume_id, custody = member["storage_uuid"], member["custody"]
    view = next((item for item in views if item["id"] == volume_id), None)
    name = view["name"] if view is not None else volume_id
    if expected is not None and expected["id"] != volume_id:
        raise MachineVolumeRefusal(
            MACHINE_OTHER_VOLUME.format(name=name, expected=expected["name"])
        )
    vault = (view is not None and view["custody"] == broker.VAULT_CUSTODY) or (
        profile is not None and remembered_vault(profile, volume_id)
    )
    if vault and custody != broker.VAULT_CUSTODY:
        raise MachineVolumeRefusal(MACHINE_NOT_VAULT.format(name=name, custody=OPENED_WITH[custody]))
    if view is not None and view["custody"] != custody:
        raise MachineVolumeRefusal(
            MACHINE_OTHER_CUSTODY.format(
                name=name, custody=OPENED_WITH[custody], site=OPENED_WITH[view["custody"]]
            )
        )
    detail = ""
    if custody == broker.VAULT_CUSTODY:
        try:
            pinned_kid = pinned(profile)[1] if profile else None
        except VolumeRefusal:
            pinned_kid = None
        if member["kid"] != pinned_kid:
            raise MachineVolumeRefusal(
                MACHINE_OTHER_KID.format(name=name, kid=member["kid"], pinned=pinned_kid or "none")
            )
        sequence = member["approval_sequence"]
        expected_sha256 = _site_approval_sha256(view, sequence) if view is not None else None
        if expected_sha256 is not None and expected_sha256 != member["approval_sha256"]:
            raise MachineVolumeRefusal(MACHINE_OTHER_APPROVAL.format(name=name, sequence=sequence))
        detail = f"; key service kid {member['kid']}, approval {sequence}"
        if states_key:
            owner_key = _owner_approval_key(profile, volume_id, view) if profile else None
            if owner_key is not None and owner_key != stated_key:
                raise MachineVolumeRefusal(MACHINE_OTHER_APPROVAL_KEY.format(name=name))
            detail += (
                ", your approval key"
                if owner_key is not None
                else f"; approval key {stated_key}, not checked here: this computer keeps no "
                "approval key or receipt for this volume"
            )
    if custody == "owner" and states_facts:
        try:
            line, _ = vkf.compare(facts, profile=profile, volume_id=volume_id, name=name)
        except vkf.VolumeKeyAlarm as exc:
            raise MachineVolumeRefusal(str(exc)) from None
        detail += "; " + line
    return [f"Volume {name}: {MACHINE_LABELS[custody]} (stated by the verified machine{detail})"]
