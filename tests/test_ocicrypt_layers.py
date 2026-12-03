"""The ocicrypt-compatible layer writer (scheme ``ocicrypt-jwe/v1``): the exact shapes skopeo 1.21
(containers/ocicrypt, podman 5.7.0's Ubuntu 26.04 build) writes, a round trip through this
client's reader, and the reader's refusals. The interop proof against podman itself is not part
of this suite; these are the unit rules."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from chutes.entrypoint import ocicrypt_layers as ocl

KEY = ocl.generate_image_key()
PLAIN = bytes(range(256)) * 4099 + b"tail"  # not a multiple of the AES block or the chunk


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _encrypt(plain=PLAIN, key=KEY):
    out = io.BytesIO()
    result = ocl.encrypt_stream(io.BytesIO(plain), out.write, key.public_key())
    return result, out.getvalue()


def test_the_descriptor_is_ocicrypts():
    result, ciphertext = _encrypt()
    descriptor = result["descriptor"]
    assert list(descriptor) == ["mediaType", "digest", "size", "annotations"]
    assert descriptor["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip+encrypted"
    assert descriptor["digest"] == "sha256:" + hashlib.sha256(ciphertext).hexdigest()
    assert descriptor["size"] == len(ciphertext) == len(PLAIN)  # CTR: as long as the plaintext
    assert list(descriptor["annotations"]) == [
        "org.opencontainers.image.enc.keys.jwe",
        "org.opencontainers.image.enc.pubopts",
    ]
    assert result["plain_digest"] == "sha256:" + hashlib.sha256(PLAIN).hexdigest()


def test_the_public_options_and_the_hmac_over_the_ciphertext():
    result, ciphertext = _encrypt()
    raw = base64.b64decode(result["descriptor"]["annotations"]["org.opencontainers.image.enc.pubopts"])
    public = json.loads(raw)
    assert list(public) == ["cipher", "hmac", "cipheroptions"]
    assert public["cipher"] == "AES_256_CTR_HMAC_SHA256" and public["cipheroptions"] == {}
    assert raw == json.dumps(public, separators=(",", ":")).encode()  # Go's encoding/json text
    options = ocl.unwrap(KEY, result["descriptor"])
    assert public["hmac"] == base64.b64encode(
        hmac.new(options["symkey"], ciphertext, hashlib.sha256).digest()
    ).decode()


def test_the_jwe_is_a_flattened_rsa_oaep_a256gcm_serialization():
    result, ciphertext = _encrypt()
    annotation = result["descriptor"]["annotations"]["org.opencontainers.image.enc.keys.jwe"]
    assert "," not in annotation  # one recipient
    jwe = json.loads(base64.b64decode(annotation))
    assert list(jwe) == ["protected", "encrypted_key", "iv", "ciphertext", "tag"]
    assert _b64url(jwe["protected"]) == b'{"alg":"RSA-OAEP","enc":"A256GCM"}'
    assert all("=" not in jwe[name] for name in jwe)  # base64url without padding
    assert len(_b64url(jwe["encrypted_key"])) == 384  # RSA-3072
    assert len(_b64url(jwe["iv"])) == 12 and len(_b64url(jwe["tag"])) == 16
    # Unwrapped by hand with JOSE RSA-OAEP (SHA-1, MGF1-SHA-1) and A256GCM (AAD: the protected
    # header's base64url text), exactly as go-jose does.
    content_key = KEY.decrypt(
        _b64url(jwe["encrypted_key"]),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    private = AESGCM(content_key).decrypt(
        _b64url(jwe["iv"]), _b64url(jwe["ciphertext"]) + _b64url(jwe["tag"]),
        jwe["protected"].encode("ascii"),
    )
    options = json.loads(private)
    assert list(options) == ["symkey", "digest", "cipheroptions"]
    assert list(options["cipheroptions"]) == ["nonce"]
    assert options["digest"] == result["plain_digest"]
    symkey = base64.b64decode(options["symkey"])
    nonce = base64.b64decode(options["cipheroptions"]["nonce"])
    assert len(symkey) == 32 and len(nonce) == 16
    # The layer is AES-256-CTR from the 16-byte initial counter block.
    assert Cipher(algorithms.AES(symkey), modes.CTR(nonce)).decryptor().update(ciphertext) == PLAIN


def test_each_layer_gets_its_own_layer_key():
    first, _ = _encrypt()
    second, _ = _encrypt()
    one, two = (ocl.unwrap(KEY, item["descriptor"]) for item in (first, second))
    assert one["symkey"] != two["symkey"] and one["nonce"] != two["nonce"]
    assert first["descriptor"]["digest"] != second["descriptor"]["digest"]


def test_the_round_trip_through_this_clients_reader():
    result, ciphertext = _encrypt()
    out = io.BytesIO()
    digest = ocl.decrypt(KEY, result["descriptor"], io.BytesIO(ciphertext), out.write,
                         expected_digest=result["plain_digest"])
    assert out.getvalue() == PLAIN and digest == result["plain_digest"]


def test_a_wrong_key_opens_no_jwe():
    result, ciphertext = _encrypt()
    with pytest.raises(ocl.OcicryptError, match="no JWE"):
        ocl.decrypt(ocl.generate_image_key(), result["descriptor"], io.BytesIO(ciphertext), lambda _: None)


def test_an_altered_ciphertext_fails_the_hmac():
    result, ciphertext = _encrypt()
    altered = bytearray(ciphertext)
    altered[1000] ^= 1
    with pytest.raises(ocl.OcicryptError, match="HMAC"):
        ocl.decrypt(KEY, result["descriptor"], io.BytesIO(bytes(altered)), lambda _: None)


def test_a_ciphertext_of_another_layer_under_the_same_key_fails():
    first, _ = _encrypt()
    second, other = _encrypt(b"another layer" * 100)
    with pytest.raises(ocl.OcicryptError):
        ocl.decrypt(KEY, first["descriptor"], io.BytesIO(other), lambda _: None)


def test_another_expected_digest_is_refused():
    result, ciphertext = _encrypt()
    with pytest.raises(ocl.OcicryptError, match="digest"):
        ocl.decrypt(KEY, result["descriptor"], io.BytesIO(ciphertext), lambda _: None,
                    expected_digest="sha256:" + "0" * 64)


def test_several_recipients_in_the_annotation_are_tried_in_turn():
    result, ciphertext = _encrypt()
    descriptor = json.loads(json.dumps(result["descriptor"]))
    other = ocl.generate_image_key()
    foreign = base64.b64encode(ocl.wrap(other.public_key(), b'{"symkey":"x"}')).decode()
    annotations = descriptor["annotations"]
    annotations["org.opencontainers.image.enc.keys.jwe"] = (
        foreign + "," + annotations["org.opencontainers.image.enc.keys.jwe"]
    )
    out = io.BytesIO()
    ocl.decrypt(KEY, descriptor, io.BytesIO(ciphertext), out.write)
    assert out.getvalue() == PLAIN


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(mediaType="application/vnd.oci.image.layer.v1.tar+gzip"),
        lambda d: d["annotations"].pop("org.opencontainers.image.enc.pubopts"),
        lambda d: d["annotations"].update({"org.example": "x"}),
        lambda d: d["annotations"].update(
            {"org.opencontainers.image.enc.pubopts": base64.b64encode(
                b'{"cipher":"AES_256_GCM","hmac":"","cipheroptions":{}}').decode()}
        ),
    ],
    ids=["plain-media-type", "no-pubopts", "extra-annotation", "other-cipher"],
)
def test_a_descriptor_that_is_not_ocicrypt_jwe_v1_is_refused(change):
    result, _ = _encrypt(b"x" * 64)
    descriptor = json.loads(json.dumps(result["descriptor"]))
    change(descriptor)
    with pytest.raises(ocl.OcicryptError):
        ocl.unwrap(KEY, descriptor)


def test_the_image_key_is_an_unencrypted_pkcs8_rsa_3072_key():
    pem = ocl.private_pem(KEY)
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    loaded = ocl.load_private_key(pem)
    assert loaded.key_size == 3072
    der = KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert ocl.spki_sha256(loaded.public_key()) == hashlib.sha256(der).hexdigest()


def _pem(key, *, traditional=False, password=None):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL if traditional else serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption(),
    )


@pytest.mark.parametrize(
    "make",
    [
        lambda: _pem(rsa.generate_private_key(65537, 4096)),
        lambda: _pem(KEY, traditional=True),
        lambda: _pem(ec.generate_private_key(ec.SECP256R1())),
        lambda: _pem(ec.generate_private_key(ec.SECP384R1()), traditional=True),
    ],
    ids=["rsa-4096", "rsa-traditional", "ec-p256", "ec-p384"],
)
def test_the_key_types_the_guest_accepts_load(make):
    ocl.load_private_key(make())


@pytest.mark.parametrize(
    "make",
    [
        lambda: _pem(rsa.generate_private_key(65537, 2048)),
        lambda: _pem(ec.generate_private_key(ec.SECP521R1())),
        lambda: _pem(ed25519.Ed25519PrivateKey.generate()),
        lambda: _pem(KEY, password=b"pass phrase"),
        lambda: b"not a key",
        lambda: b"x" * (16 * 1024 + 1),
    ],
    ids=["rsa-2048", "ec-p521", "ed25519", "encrypted-pem", "garbage", "oversized"],
)
def test_other_keys_are_refused(make):
    with pytest.raises(ocl.OcicryptError):
        ocl.load_private_key(make())


def test_layer_keys_wrap_only_to_an_rsa_key():
    with pytest.raises(ocl.OcicryptError, match="RSA"):
        ocl.wrap(ec.generate_private_key(ec.SECP256R1()).public_key(), b"{}")
