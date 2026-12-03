"""containers/ocicrypt layer encryption in Python (scheme ``ocicrypt-jwe/v1``).

What ``skopeo copy --encryption-key jwe:<RSA public key>`` (skopeo 1.21) writes, field for field:

- The layer: AES-256-CTR (ocicrypt's ``AES_256_CTR_HMAC_SHA256``) under a fresh 32-byte layer key
  and a fresh 16-byte initial counter block (``nonce``), over the plaintext layer blob (the
  compressed ``tar+gzip`` bytes). The ciphertext is as long as the plaintext.
- ``org.opencontainers.image.enc.pubopts``: standard base64 of
  ``{"cipher":"AES_256_CTR_HMAC_SHA256","hmac":<b64 HMAC-SHA256(layer key, ciphertext)>,
  "cipheroptions":{}}``.
- The private options ``{"symkey":<b64 layer key>,"digest":"sha256:<plaintext blob>",
  "cipheroptions":{"nonce":<b64 nonce>}}``, wrapped as a flattened JWE JSON serialization
  ``{"protected","encrypted_key","iv","ciphertext","tag"}``: protected header
  ``{"alg":"RSA-OAEP","enc":"A256GCM"}``, a fresh 32-byte content key wrapped with RSA-OAEP
  (SHA-1, MGF1-SHA-1; JOSE ``RSA-OAEP``), AES-256-GCM with a 12-byte IV and the protected header's
  base64url text as the additional data.
- ``org.opencontainers.image.enc.keys.jwe``: standard base64 of that JWE (one recipient).
- The descriptor: ``application/vnd.oci.image.layer.v1.tar+gzip+encrypted``, the ciphertext's
  digest and size, exactly these two annotations.

The JSON texts are Go ``encoding/json``'s (struct field order, no spaces), as ocicrypt writes them.
``decrypt`` (HMAC first, then the plaintext digest) checks a round trip.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import BinaryIO, Callable, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEME = "ocicrypt-jwe/v1"
GZIP_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
ENCRYPTED_LAYER = GZIP_LAYER + "+encrypted"
ANNOTATION_JWE = "org.opencontainers.image.enc.keys.jwe"
ANNOTATION_PUBOPTS = "org.opencontainers.image.enc.pubopts"
ANNOTATIONS = (ANNOTATION_JWE, ANNOTATION_PUBOPTS)
CIPHER = "AES_256_CTR_HMAC_SHA256"
JWE_PROTECTED = {"alg": "RSA-OAEP", "enc": "A256GCM"}
CHUNK = 1024 * 1024
IMAGE_KEY_BITS = 3072
# The image key types the guest and the API accept; the client makes RSA-3072.
RSA_BITS = (3072, 4096)
EC_CURVES = ("secp256r1", "secp384r1")
MAX_KEY_PEM = 16 * 1024


class OcicryptError(ValueError):
    """A layer that does not encrypt or decrypt under these rules."""


def _go_json(value) -> bytes:
    """Go ``encoding/json`` text for these documents: insertion order, no spaces, ASCII."""
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(text) -> bytes:
    if not isinstance(text, str):
        raise OcicryptError("a JWE member is not base64url text")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        raise OcicryptError("a JWE member is not base64url text") from None


def _unb64(text) -> bytes:
    if not isinstance(text, str):
        raise OcicryptError("an ocicrypt option is not base64 text")
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise OcicryptError("an ocicrypt option is not base64 text") from None


# --- image keys ----------------------------------------------------------------------------------


def generate_image_key() -> rsa.RSAPrivateKey:
    """A fresh RSA-3072 image key (the default; ocicrypt wraps with JWE RSA-OAEP)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=IMAGE_KEY_BITS)


def private_pem(key) -> bytes:
    """The unencrypted PKCS#8 PEM the guest's ``/image-key`` takes."""
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def spki_sha256(public_key) -> str:
    """``recipient_spki_sha256``: lower-case hex sha256 of the DER SubjectPublicKeyInfo."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def load_private_key(pem: bytes):
    """An unencrypted PKCS#8 or traditional PEM private key of a type the guest accepts (RSA
    3072-4096, EC P-256 or P-384); :class:`OcicryptError` otherwise."""
    if not isinstance(pem, bytes) or not 0 < len(pem) <= MAX_KEY_PEM:
        raise OcicryptError("the image key is not a PEM file of at most 16 KiB")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError):
        raise OcicryptError("the image key is not an unencrypted PEM private key") from None
    if isinstance(key, rsa.RSAPrivateKey):
        if not RSA_BITS[0] <= key.key_size <= RSA_BITS[-1]:
            raise OcicryptError("an RSA image key is 3072 to 4096 bits")
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        if key.curve.name not in EC_CURVES:
            raise OcicryptError("an EC image key is P-256 or P-384")
    else:
        raise OcicryptError("the image key is neither RSA nor EC")
    return key


# --- the layer cipher ----------------------------------------------------------------------------


@dataclass
class LayerSecret:
    """One layer's symmetric key and initial counter block (never stored in plaintext)."""

    symkey: bytes
    nonce: bytes

    @classmethod
    def fresh(cls) -> "LayerSecret":
        return cls(secrets.token_bytes(32), secrets.token_bytes(16))


class LayerEncryptor:
    """AES-256-CTR over the plaintext blob, HMAC-SHA256 (keyed by the layer key) and sha256 over the
    ciphertext, fed chunk by chunk."""

    def __init__(self, secret: LayerSecret):
        if len(secret.symkey) != 32 or len(secret.nonce) != 16:
            raise OcicryptError("a layer key is 32 bytes and its counter block 16")
        self._cipher = Cipher(algorithms.AES(secret.symkey), modes.CTR(secret.nonce)).encryptor()
        self._mac = hmac.new(secret.symkey, digestmod=hashlib.sha256)
        self._digest = hashlib.sha256()
        self._plain = hashlib.sha256()
        self.size = 0

    def update(self, plain: bytes) -> bytes:
        self._plain.update(plain)
        out = self._cipher.update(plain)
        self._mac.update(out)
        self._digest.update(out)
        self.size += len(out)
        return out

    def finish(self) -> dict:
        tail = self._cipher.finalize()
        if tail:  # CTR keeps no buffer; nothing is ever withheld
            raise OcicryptError("the layer cipher withheld bytes")
        return {
            "digest": "sha256:" + self._digest.hexdigest(),
            "size": self.size,
            "hmac": self._mac.digest(),
            "plain_digest": "sha256:" + self._plain.hexdigest(),
        }


def private_options(secret: LayerSecret, plain_digest: str) -> bytes:
    """ocicrypt's ``PrivateLayerBlockCipherOptions`` JSON (``symkey``, ``digest``,
    ``cipheroptions.nonce``)."""
    return _go_json(
        {
            "symkey": _b64(secret.symkey),
            "digest": plain_digest,
            "cipheroptions": {"nonce": _b64(secret.nonce)},
        }
    )


def public_options(mac: bytes) -> bytes:
    """ocicrypt's ``PublicLayerBlockCipherOptions`` JSON."""
    return _go_json({"cipher": CIPHER, "hmac": _b64(mac), "cipheroptions": {}})


def wrap(public_key, payload: bytes) -> bytes:
    """A flattened JWE JSON serialization of ``payload`` to one RSA recipient (RSA-OAEP,
    A256GCM), field order as go-jose's ``FullSerialize``."""
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise OcicryptError("this client wraps layer keys to an RSA image key only")
    protected = _b64url(_go_json(JWE_PROTECTED))
    content_key, iv = secrets.token_bytes(32), secrets.token_bytes(12)
    encrypted_key = public_key.encrypt(
        content_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    sealed = AESGCM(content_key).encrypt(iv, payload, protected.encode("ascii"))
    return _go_json(
        {
            "protected": protected,
            "encrypted_key": _b64url(encrypted_key),
            "iv": _b64url(iv),
            "ciphertext": _b64url(sealed[:-16]),
            "tag": _b64url(sealed[-16:]),
        }
    )


def annotations(public_key, secret: LayerSecret, result: dict) -> dict:
    """The encrypted descriptor's two annotations for a finished :class:`LayerEncryptor`."""
    return {
        ANNOTATION_JWE: _b64(wrap(public_key, private_options(secret, result["plain_digest"]))),
        ANNOTATION_PUBOPTS: _b64(public_options(result["hmac"])),
    }


def encrypt_stream(
    source: BinaryIO, sink: Callable[[bytes], None], public_key, *, secret=None
) -> dict:
    """Encrypt the whole plaintext blob read from ``source`` into ``sink``; returns the encrypted
    descriptor (media type, digest, size, annotations) and ``plain_digest``."""
    secret = secret or LayerSecret.fresh()
    encryptor = LayerEncryptor(secret)
    while block := source.read(CHUNK):
        sink(encryptor.update(block))
    result = encryptor.finish()
    return {
        "descriptor": {
            "mediaType": ENCRYPTED_LAYER,
            "digest": result["digest"],
            "size": result["size"],
            "annotations": annotations(public_key, secret, result),
        },
        "plain_digest": result["plain_digest"],
    }


# --- this client's reader ------------------------------------------------------------------------


def unwrap(private_key, descriptor: dict) -> dict:
    """The private options of an encrypted descriptor, unwrapped with ``private_key`` (RSA-OAEP,
    A256GCM; every JWE in the comma-separated annotation is tried). Returns ``{"symkey", "nonce",
    "digest", "hmac"}``; :class:`OcicryptError` when no JWE opens."""
    annotations_ = descriptor.get("annotations") if isinstance(descriptor, dict) else None
    if (
        not isinstance(annotations_, dict)
        or descriptor.get("mediaType") != ENCRYPTED_LAYER
        or set(annotations_) != set(ANNOTATIONS)
    ):
        raise OcicryptError("the descriptor is not an ocicrypt-jwe/v1 encrypted layer")
    try:
        public = json.loads(_unb64(annotations_[ANNOTATION_PUBOPTS]))
    except (ValueError, UnicodeDecodeError):
        raise OcicryptError("the public options are not JSON") from None
    if not isinstance(public, dict) or public.get("cipher") != CIPHER:
        raise OcicryptError("the layer cipher is not AES_256_CTR_HMAC_SHA256")
    mac = _unb64(public.get("hmac"))
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise OcicryptError("this client unwraps RSA-OAEP layer keys only")
    for text in annotations_[ANNOTATION_JWE].split(","):
        try:
            jwe = json.loads(_unb64(text))
            header = json.loads(_unb64url(jwe["protected"]))
            if header.get("alg") != "RSA-OAEP" or header.get("enc") != "A256GCM":
                continue
            content_key = private_key.decrypt(
                _unb64url(jwe["encrypted_key"]),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
            )
            plain = AESGCM(content_key).decrypt(
                _unb64url(jwe["iv"]),
                _unb64url(jwe["ciphertext"]) + _unb64url(jwe["tag"]),
                jwe["protected"].encode("ascii"),
            )
            options = json.loads(plain)
        except Exception:  # noqa: BLE001 - another recipient's JWE, or not ours: try the next
            continue
        if not isinstance(options, dict) or not isinstance(options.get("cipheroptions"), dict):
            continue
        symkey, nonce = _unb64(options.get("symkey")), _unb64(options["cipheroptions"].get("nonce"))
        if len(symkey) != 32 or len(nonce) != 16 or not isinstance(options.get("digest"), str):
            raise OcicryptError("the private options are not AES-256-CTR options")
        return {"symkey": symkey, "nonce": nonce, "digest": options["digest"], "hmac": mac}
    raise OcicryptError("no JWE of this layer opens with this key")


def decrypt(
    private_key, descriptor: dict, source: BinaryIO, sink: Callable[[bytes], None],
    *, expected_digest: Optional[str] = None,
) -> str:
    """Decrypt an encrypted blob read from ``source`` into ``sink`` under ocicrypt's rules: the
    HMAC over the ciphertext must match before the last block is released, and the plaintext's
    digest must be the private options' (and ``expected_digest`` when given). Returns it."""
    options = unwrap(private_key, descriptor)
    cipher = Cipher(algorithms.AES(options["symkey"]), modes.CTR(options["nonce"])).decryptor()
    mac = hmac.new(options["symkey"], digestmod=hashlib.sha256)
    plain_digest = hashlib.sha256()
    held = b""
    while block := source.read(CHUNK):
        mac.update(block)
        if held:
            sink(held)
            plain_digest.update(held)
        held = cipher.update(block)
    if not hmac.compare_digest(mac.digest(), options["hmac"]):
        raise OcicryptError("the layer's HMAC does not match (wrong key or altered ciphertext)")
    if held:
        sink(held)
        plain_digest.update(held)
    digest = "sha256:" + plain_digest.hexdigest()
    if digest != options["digest"] or (expected_digest is not None and digest != expected_digest):
        raise OcicryptError("the decrypted layer's digest differs from its private options")
    return digest
