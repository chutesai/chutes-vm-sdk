"""catalog-transparency/v1: the signed catalog's entry in the public Rekor log (catalog_transparency).

A real Rekor entry (tests/fixtures/rekor/entry-4193250001.json, GET /api/v1/log/entries?logIndex=4193250001
on 2026-12-09, a third party's hashedrekord) checks the proofs against the pinned public-good key; a
local log (a throwaway key in this process, answering in Rekor's format) checks the catalog rules."""

import base64
import hashlib
import json
import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from chutes.entrypoint import catalog_transparency as ct
from chutes.entrypoint import website_auth as auth

FIXTURE = Path(__file__).parent / "fixtures" / "rekor" / "entry-4193250001.json"
ISSUED, EXPIRES = 1_796_000_000, 1_796_000_000 + 7 * 86400


def b64(raw):
    return base64.b64encode(raw).decode()


def sha(raw):
    return hashlib.sha256(raw).digest()


def pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return ct._node(mth(leaves[:k]), mth(leaves[k:]))


def path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


class Log:
    """A local log in Rekor v1's format: a global index offset from the tree index, a signed note
    checkpoint, the SET."""

    origin = "fake-rekor.invalid"

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.log_id = sha(der)
        self.tree_id = 1234567
        self.leaves = [sha(secrets.token_bytes(8)) for _ in range(6)]
        self.pinned = {
            self.log_id.hex(): {"origin": self.origin, "valid_from": 0, "public_key": pem(self.key)}
        }

    def sign(self, message):
        return self.key.sign(message, ec.ECDSA(hashes.SHA256()))

    def bundle(self, payload, signature, publisher_pem, integrated, *, body=None, index_shift=0):
        body = body or canon({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": sha(payload).hex()}},
                "signature": {"content": b64(signature), "publicKey": {"content": b64(publisher_pem)}},
            },
        })
        local = len(self.leaves)
        self.leaves.append(sha(b"\x00" + body))
        self.leaves.extend(sha(secrets.token_bytes(8)) for _ in range(3))
        index = 9000 + local
        root = mth(self.leaves)
        note = f"{self.origin} - {self.tree_id}\n{len(self.leaves)}\n{b64(root)}\n"
        checkpoint = note + f"\n— {self.origin} {b64(self.log_id[:4] + self.sign(note.encode()))}\n"
        promise = self.sign(canon({
            "body": b64(body), "integratedTime": integrated, "logID": self.log_id.hex(), "logIndex": index,
        }))
        return {
            "mediaType": ct.BUNDLE_MEDIA_TYPE,
            "verificationMaterial": {
                "publicKey": {"hint": b64(sha(ct._spki(publisher_pem)))},
                "tlogEntries": [{
                    "logIndex": str(index + index_shift),
                    "logId": {"keyId": b64(self.log_id)},
                    "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                    "integratedTime": str(integrated),
                    "inclusionPromise": {"signedEntryTimestamp": b64(promise)},
                    "inclusionProof": {
                        "logIndex": str(local),
                        "rootHash": b64(root),
                        "treeSize": str(len(self.leaves)),
                        "hashes": [b64(h) for h in path(local, self.leaves)],
                        "checkpoint": {"envelope": checkpoint},
                    },
                    "canonicalizedBody": b64(body),
                }],
            },
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": b64(sha(payload))},
                "signature": b64(signature),
            },
        }


@pytest.fixture
def site(monkeypatch):
    """A site publisher (ECDSA P-256, as the vms site's), a catalog of [ISSUED, EXPIRES), its envelope
    and its bundle in a local log the client pins in this test."""
    log = Log()
    monkeypatch.setattr(ct, "REKOR_LOGS", log.pinned)
    publisher = ec.generate_private_key(ec.SECP256R1())
    catalog = {
        "schema": "chutes.connection-trust-catalog.v1",
        "environment": "vms",
        "audience": auth.SITES["vms"],
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "entries": [],
    }
    payload = json.dumps(catalog).encode()
    signature = publisher.sign(payload, ec.ECDSA(hashes.SHA256()))

    class Site:
        pass

    s = Site()
    s.log, s.publisher, s.pem, s.payload, s.signature = log, publisher, pem(publisher), payload, signature
    s.envelope = {"payload": b64(payload), "signature": b64(signature)}
    s.bundle = lambda integrated=ISSUED + 50, **kw: log.bundle(payload, signature, s.pem, integrated, **kw)
    return s


def verified(site, envelope):
    return auth.verified_catalog(envelope, profile="vms", public_key=site.pem, now=ISSUED + 100)


def require_transparency(monkeypatch):
    monkeypatch.setitem(
        auth.NETWORK_CAPABILITIES, "vms",
        (auth.POOL_RECEIPT_LOG_CAPABILITY, auth.CATALOG_TRANSPARENCY_CAPABILITY),
    )


# --- the pinned public-good log, on a real entry ----------------------------------------------


def bundle_entry_of_answer(answer):
    """GET /api/v1/log/entries's answer as a bundle's tlog entry (hex -> base64, numbers -> text)."""
    (_, entry), = answer.items()
    proof = entry["verification"]["inclusionProof"]
    return {
        "logIndex": str(entry["logIndex"]),
        "logId": {"keyId": b64(bytes.fromhex(entry["logID"]))},
        "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
        "integratedTime": str(entry["integratedTime"]),
        "inclusionPromise": {"signedEntryTimestamp": entry["verification"]["signedEntryTimestamp"]},
        "inclusionProof": {
            "logIndex": str(proof["logIndex"]),
            "rootHash": b64(bytes.fromhex(proof["rootHash"])),
            "treeSize": str(proof["treeSize"]),
            "hashes": [b64(bytes.fromhex(h)) for h in proof["hashes"]],
            "checkpoint": {"envelope": proof["checkpoint"]},
        },
        "canonicalizedBody": entry["body"],
    }


def test_a_real_rekor_entry_verifies_under_the_pinned_public_good_key():
    answer = json.loads(FIXTURE.read_text())
    (uuid, _), = answer.items()
    result = ct.tlog_entry(bundle_entry_of_answer(answer))
    assert result["log"] == "rekor.sigstore.dev" and result["log_index"] == 4193250001
    assert result["tree_id"] == 1193050959916656506 and uuid == "%016x%s" % (result["tree_id"], result["leaf"])
    assert list(ct.REKOR_LOGS) == [  # one pinned log, its id the sha256 of its key
        hashlib.sha256(ct._spki(ct.REKOR_LOGS[next(iter(ct.REKOR_LOGS))]["public_key"])).hexdigest()
    ]


@pytest.mark.parametrize("change, reason", [
    (lambda e: e.update(logIndex=str(int(e["logIndex"]) + 1)), "signed entry timestamp is not signed by the log"),
    (lambda e: e.update(integratedTime=str(int(e["integratedTime"]) - 1)), "signed entry timestamp"),
    (lambda e: e["inclusionProof"]["hashes"].pop(), "inclusion proof is too short"),
    (lambda e: e["inclusionProof"].update(logIndex=str(int(e["inclusionProof"]["logIndex"]) + 1)),
     "does not reach its root"),
    (lambda e: e["inclusionProof"]["checkpoint"].update(
        envelope=e["inclusionProof"]["checkpoint"]["envelope"].replace("\n4193400533\n", "\n4193400534\n")),
     "checkpoint is not signed by the log"),
    (lambda e: e.update(logId={"keyId": b64(bytes(32))}), "a log this client does not pin"),
])
def test_a_changed_real_entry_is_refused(change, reason):
    entry = bundle_entry_of_answer(json.loads(FIXTURE.read_text()))
    change(entry)
    with pytest.raises(ct.TransparencyError, match=reason):
        ct.tlog_entry(entry)


# --- the catalog rules ------------------------------------------------------------------------


def test_a_logged_catalog_verifies(site):
    assert verified(site, {**site.envelope, "transparency": site.bundle()})["issued_at"] == ISSUED
    result = ct.verify(site.bundle(), site.payload, site.signature, site.pem, issued_at=ISSUED, expires_at=EXPIRES,
                       logs=site.log.pinned)
    assert result["log"] == "fake-rekor.invalid" and result["log_index"] >= 9000


def test_without_the_capability_an_envelope_without_an_entry_is_accepted_as_before(site):
    assert auth.CATALOG_TRANSPARENCY_CAPABILITY not in auth.client_capabilities("vms")
    assert verified(site, site.envelope)["expires_at"] == EXPIRES


def test_with_the_capability_an_unlogged_catalog_is_refused(site, monkeypatch):
    require_transparency(monkeypatch)
    assert auth.client_capabilities("vms")[-1] == "catalog-transparency/v1"
    with pytest.raises(ValueError, match="without its public transparency log entry"):
        verified(site, site.envelope)
    assert verified(site, {**site.envelope, "transparency": site.bundle()})["issued_at"] == ISSUED


def test_a_served_entry_is_checked_even_without_the_capability(site):
    bad = site.bundle()
    bad["messageSignature"]["signature"] = b64(b"\x30\x00")
    with pytest.raises(ValueError, match="does not verify: the bundle holds another signature"):
        verified(site, {**site.envelope, "transparency": bad})
    with pytest.raises(ValueError, match="without its public transparency log entry"):
        verified(site, {**site.envelope, "transparency": None})


def test_an_envelope_with_another_member_is_refused(site):
    with pytest.raises(ValueError, match="unavailable"):
        verified(site, {**site.envelope, "rekor": site.bundle()})


def other_body(site, **change):
    spec = {
        "data": {"hash": {"algorithm": "sha256", "value": sha(site.payload).hex()}},
        "signature": {"content": b64(site.signature), "publicKey": {"content": b64(site.pem)}},
    }
    spec.update(change)
    return canon({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": spec})


@pytest.mark.parametrize("make, reason", [
    # the log holds another catalog, signature or key than the message the bundle names
    (lambda s: s.bundle(body=other_body(s, data={"hash": {"algorithm": "sha256", "value": "00" * 32}})),
     "the log holds another catalog"),
    (lambda s: s.bundle(body=other_body(s, signature={"content": b64(b"\x30\x00"), "publicKey": {"content": b64(s.pem)}})),
     "the log holds another signature"),
    (lambda s: s.bundle(body=other_body(s, signature={
        "content": b64(s.signature),
        "publicKey": {"content": b64(pem(ec.generate_private_key(ec.SECP256R1())))}})),
     "the log holds another publisher key"),
    # logged outside the catalog's life
    (lambda s: s.bundle(integrated=ISSUED - ct.SKEW - 1), "before the catalog was issued"),
    (lambda s: s.bundle(integrated=EXPIRES), "logged after it expired"),
    # the log's own proofs
    (lambda s: s.bundle(index_shift=1), "signed entry timestamp is not signed by the log"),
])
def test_an_entry_that_is_not_this_catalogs_is_refused(site, make, reason):
    with pytest.raises(ValueError, match=reason):
        verified(site, {**site.envelope, "transparency": make(site)})


def test_a_bundle_for_another_payload_or_signer_is_refused(site):
    other = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ct.TransparencyError, match="another catalog"):
        ct.verify(site.bundle(), site.payload + b" ", site.signature, site.pem, issued_at=ISSUED, expires_at=EXPIRES)
    with pytest.raises(ct.TransparencyError, match="another key"):
        ct.verify(site.bundle(), site.payload, site.signature, pem(other), issued_at=ISSUED, expires_at=EXPIRES)


def test_a_log_the_client_does_not_pin_is_refused(site, monkeypatch):
    bundle = site.bundle()
    monkeypatch.setattr(ct, "REKOR_LOGS", Log().pinned)
    with pytest.raises(ValueError, match="a log this client does not pin"):
        verified(site, {**site.envelope, "transparency": bundle})


@pytest.mark.parametrize("change", [
    lambda b: b.update(mediaType="application/vnd.dev.sigstore.bundle+json;version=0.2"),
    lambda b: b["verificationMaterial"]["tlogEntries"].append(b["verificationMaterial"]["tlogEntries"][0]),
    lambda b: b["verificationMaterial"].update(certificate={"rawBytes": "AA=="}),
    lambda b: b["verificationMaterial"]["tlogEntries"][0].update(kindVersion={"kind": "dsse", "version": "0.0.1"}),
    lambda b: b["verificationMaterial"]["tlogEntries"][0].pop("inclusionProof"),
    lambda b: b["verificationMaterial"]["tlogEntries"][0].pop("inclusionPromise"),
    lambda b: b["verificationMaterial"]["tlogEntries"][0].update(logIndex=7),
    lambda b: b.pop("messageSignature"),
    lambda b: b["verificationMaterial"].update(tlogEntries="x"),
])
def test_a_malformed_bundle_is_refused(site, change):
    bundle = site.bundle()
    change(bundle)
    with pytest.raises(ValueError, match="does not verify"):
        verified(site, {**site.envelope, "transparency": bundle})


def test_the_inclusion_proof_matches_an_independent_tree():
    leaves = [sha(bytes([i])) for i in range(11)]
    for index in range(11):
        for size in range(index + 1, 12):
            assert ct.root_from_inclusion_proof(index, size, leaves[index], path(index, leaves[:size])) == mth(leaves[:size])
    with pytest.raises(ct.TransparencyError):
        ct.root_from_inclusion_proof(3, 11, leaves[3], path(3, leaves[:11])[:-1])
    with pytest.raises(ct.TransparencyError):
        ct.root_from_inclusion_proof(11, 11, leaves[3], [])


def test_the_trust_catalog_fetch_names_the_clients_capabilities(monkeypatch):
    from chutes.entrypoint import volume_approval as va

    sent = []

    class Response:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_content(self, size):
            yield b'{"payload": "", "signature": ""}'

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None, **kwargs):
            sent.append(headers)
            return Response()

    monkeypatch.setattr("requests.Session", Session)
    assert va.fetch_trust_catalog("vms") == {"payload": "", "signature": ""}
    assert sent[0][auth.CAPABILITIES_HEADER] == ", ".join(auth.client_capabilities("vms"))
