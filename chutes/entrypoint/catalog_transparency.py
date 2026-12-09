"""A site's signed trust catalog in the public Sigstore Rekor log (``catalog-transparency/v1``).

The site logs every catalog it signs in Rekor (rekor.sigstore.dev) as a ``hashedrekord`` entry:
the sha256 of the catalog payload, the envelope's signature and the site's catalog publisher key.
To a client naming ``catalog-transparency/v1`` the website serves the envelope with a third member,
``transparency``: that entry as a Sigstore bundle (v0.3). :func:`verify` checks it in-process, with
no network and no cosign:

- the logged entry is a ``hashedrekord`` of exactly this payload's sha256, this signature and the
  publisher key this client pins, so the log holds this very catalog;
- the log's signed entry timestamp (SET) over the entry, its index and its time, under a Rekor key
  this client pins (``REKOR_LOGS``: the key of Sigstore's trusted root);
- the inclusion proof from the entry up to a tree root, and that root in a checkpoint the log
  signed;
- the log logged it during the catalog's life: not before ``issued_at``, before ``expires_at``.

A client that requires this refuses a catalog the site signed but did not log, so every catalog it
accepts is one anyone can find in the public log under the site's key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
# Rekor v1, the Sigstore public-good log: its key from Sigstore's trusted root (TUF target
# trusted_root.json, sha256 6494e21e...0b66), the log id the sha256 of its DER key.
REKOR_LOGS = {
    "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d": {
        "origin": "rekor.sigstore.dev",
        "valid_from": 1610452407,  # 2021-01-12T11:53:27Z
        "public_key": (
            b"-----BEGIN PUBLIC KEY-----\n"
            b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
            b"kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
            b"-----END PUBLIC KEY-----\n"
        ),
    },
}
# Seconds of clock difference tolerated between the site's machine and the log.
SKEW = 300
MAX_PROOF = 64


class TransparencyError(ValueError):
    pass


def _need(condition, reason):
    if not condition:
        raise TransparencyError(reason)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text, what) -> bytes:
    _need(isinstance(text, str) and text and len(text) < 1 << 21, f"{what} is not base64")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise TransparencyError(f"{what} is not base64") from None


def _number(value, what) -> int:
    _need(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value), f"{what} is not a number")
    return int(value)


def _spki(pem: bytes) -> bytes:
    key = serialization.load_pem_public_key(pem)
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _sha256(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return _sha256(b"\x01" + left + right)


def root_from_inclusion_proof(index: int, size: int, leaf: bytes, proof: list) -> bytes:
    """RFC 9162 2.1.3.2: the root an inclusion proof of ``leaf`` at ``index`` in a tree of ``size``
    leaves leads to."""
    _need(0 <= index < size, "the inclusion proof's index is outside its tree")
    _need(len(proof) <= MAX_PROOF, "the inclusion proof is too long")
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        _need(sn != 0, "the inclusion proof is too long")
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    _need(sn == 0, "the inclusion proof is too short")
    return r


def _log_verify(log, signature: bytes, message: bytes, what: str):
    key = serialization.load_pem_public_key(log["public_key"])
    _need(isinstance(key, ec.EllipticCurvePublicKey), "the log key is not ECDSA")
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise TransparencyError(f"the {what} is not signed by the log") from None


def _checkpoint(text, log, log_id: bytes):
    """The log's signed note: ``<origin> - <tree id>\\n<size>\\n<root>\\n...\\n\\n— <origin> <sig>``.
    Returns (tree id, size, root)."""
    _need(isinstance(text, str) and "\n\n" in text and len(text) < 65536, "the checkpoint is not a note")
    body, signatures = text.split("\n\n", 1)
    lines = body.split("\n")
    _need(len(lines) >= 3, "the checkpoint is not a note")
    origin = re.fullmatch(re.escape(log["origin"]) + r" - ([0-9]{1,20})", lines[0])
    _need(origin is not None, "the checkpoint is another log's")
    _need(re.fullmatch(r"[1-9][0-9]{0,19}", lines[1]) is not None, "the checkpoint size is not a number")
    mine = []
    for line in signatures.split("\n"):
        if not line:
            continue
        match = re.fullmatch("— ([^ ]+) ([A-Za-z0-9+/=]+)", line)
        _need(match is not None, "the checkpoint signature line is malformed")
        raw = _unb64(match.group(2), "the checkpoint signature")
        if match.group(1) == log["origin"] and raw[:4] == log_id[:4]:
            mine.append(raw[4:])
    _need(len(mine) == 1, "the checkpoint is not signed by the log")
    _log_verify(log, mine[0], (body + "\n").encode(), "checkpoint")
    return int(origin.group(1)), int(lines[1]), _unb64(lines[2], "the checkpoint root")


def _entry_body(body: bytes, digest: bytes, signature: bytes, publisher_spki: bytes):
    try:
        value = json.loads(body)
    except ValueError:
        raise TransparencyError("the logged entry is not JSON") from None
    _need(
        isinstance(value, dict)
        and value.get("kind") == "hashedrekord"
        and value.get("apiVersion") == "0.0.1"
        and set(value) == {"apiVersion", "kind", "spec"},
        "the logged entry is not a hashedrekord 0.0.1",
    )
    spec = value["spec"]
    _need(isinstance(spec, dict) and set(spec) == {"data", "signature"}, "the logged entry is malformed")
    _need(
        spec["data"] == {"hash": {"algorithm": "sha256", "value": digest.hex()}},
        "the log holds another catalog",
    )
    logged = spec["signature"]
    _need(
        isinstance(logged, dict)
        and set(logged) == {"content", "publicKey"}
        and isinstance(logged["publicKey"], dict)
        and set(logged["publicKey"]) == {"content"},
        "the logged entry is malformed",
    )
    _need(_unb64(logged["content"], "the logged signature") == signature, "the log holds another signature")
    try:
        key = _spki(_unb64(logged["publicKey"]["content"], "the logged key"))
    except (ValueError, TypeError):
        raise TransparencyError("the logged key is unreadable") from None
    _need(key == publisher_spki, "the log holds another publisher key")


def tlog_entry(entry, logs=None) -> dict:
    """The log's own proofs of one bundle tlog entry: its SET and its inclusion proof up to a signed
    checkpoint, under a pinned log. Returns the entry's body (bytes), log index, time, tree and
    leaf; the body is not interpreted here."""
    logs = REKOR_LOGS if logs is None else logs
    _need(isinstance(entry, dict), "the log entry is malformed")
    _need(
        entry.get("kindVersion") == {"kind": "hashedrekord", "version": "0.0.1"},
        "the log entry is not a hashedrekord 0.0.1",
    )
    log_id = _unb64((entry.get("logId") or {}).get("keyId"), "the log id")
    _need(log_id.hex() in logs, "the entry is in a log this client does not pin")
    log = logs[log_id.hex()]
    index = _number(entry.get("logIndex"), "the log index")
    integrated = _number(entry.get("integratedTime"), "the log time")
    _need(integrated >= log["valid_from"], "the entry predates the log key")
    body_b64 = entry.get("canonicalizedBody")
    body = _unb64(body_b64, "the logged entry")
    _need(_b64(body) == body_b64, "the logged entry is not canonical base64")
    # the signed entry timestamp: the log's promise of this body at this index and time
    promise = _unb64((entry.get("inclusionPromise") or {}).get("signedEntryTimestamp"), "the SET")
    signed = json.dumps(
        {"body": body_b64, "integratedTime": integrated, "logID": log_id.hex(), "logIndex": index},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    _log_verify(log, promise, signed, "signed entry timestamp")
    # the inclusion proof, its root in a checkpoint the log signed
    proof = entry.get("inclusionProof")
    _need(isinstance(proof, dict) and isinstance(proof.get("hashes"), list), "the inclusion proof is missing")
    tree_index = _number(proof.get("logIndex"), "the inclusion proof's index")
    size = _number(proof.get("treeSize"), "the inclusion proof's tree size")
    leaf = _sha256(b"\x00" + body)
    hashes_ = [_unb64(h, "an inclusion proof hash") for h in proof["hashes"]]
    _need(all(len(h) == 32 for h in hashes_), "an inclusion proof hash is not 32 bytes")
    root = root_from_inclusion_proof(tree_index, size, leaf, hashes_)
    _need(root == _unb64(proof.get("rootHash"), "the inclusion proof's root"), "the inclusion proof does not reach its root")
    tree_id, signed_size, signed_root = _checkpoint(
        (proof.get("checkpoint") or {}).get("envelope"), log, log_id
    )
    _need(signed_size == size and signed_root == root, "the checkpoint is another tree")
    _need(tree_index <= index, "the inclusion proof's index is after the log index")
    return {
        "body": body,
        "log_index": index,
        "integrated_time": integrated,
        "tree_id": tree_id,
        "tree_size": size,
        "leaf": leaf.hex(),
        "log": log["origin"],
    }


def verify(bundle, payload: bytes, signature: bytes, publisher_pem: bytes, *, issued_at, expires_at, logs=None) -> dict:
    """The catalog payload's Rekor entry, served as ``bundle``: see the module docstring. Returns the
    entry's log index, time, tree and leaf; raises :class:`TransparencyError`."""
    try:
        return _verify(bundle, payload, signature, publisher_pem, issued_at, expires_at, logs)
    except (KeyError, AttributeError, TypeError, IndexError):
        raise TransparencyError("the bundle is malformed") from None


def _verify(bundle, payload, signature, publisher_pem, issued_at, expires_at, logs):
    _need(isinstance(bundle, dict) and bundle.get("mediaType") == BUNDLE_MEDIA_TYPE, "the bundle is not a Sigstore bundle v0.3")
    material = bundle.get("verificationMaterial")
    _need(
        isinstance(material, dict)
        and isinstance(material.get("tlogEntries"), list)
        and len(material["tlogEntries"]) == 1
        and not {"certificate", "x509CertificateChain"} & set(material),
        "the bundle must hold exactly one log entry and no certificate",
    )
    digest = _sha256(payload)
    publisher_spki = _spki(publisher_pem)
    message = bundle.get("messageSignature")
    _need(
        isinstance(message, dict)
        and message.get("messageDigest") == {"algorithm": "SHA2_256", "digest": _b64(digest)},
        "the bundle is for another catalog",
    )
    _need(_unb64(message.get("signature"), "the bundle signature") == signature, "the bundle holds another signature")
    key_hint = material.get("publicKey")
    _need(
        key_hint is None
        or isinstance(key_hint, dict) and key_hint.get("hint") in (None, _b64(_sha256(publisher_spki))),
        "the bundle names another key",
    )
    result = tlog_entry(material["tlogEntries"][0], logs)
    _entry_body(result.pop("body"), digest, signature, publisher_spki)
    _need(
        type(issued_at) in (int, float) and type(expires_at) in (int, float),
        "the catalog has no lifetime",
    )
    _need(result["integrated_time"] >= issued_at - SKEW, "the log time is before the catalog was issued")
    _need(result["integrated_time"] < expires_at, "the catalog was logged after it expired")
    return result
