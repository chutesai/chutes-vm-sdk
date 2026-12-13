"""Chutes-managed container volumes in the client: the shared approval vectors, the approval key
store, the pinned service key, the volume view's fields, ``chutes volume approve`` (approvals
signed here, receipts verified), ``chutes volume create --key chutes`` and the approval offers of
``chutes container unlock`` and ``chutes trust save``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from typer.testing import CliRunner

from chutes.entrypoint import owner_phrase
from chutes.entrypoint import volume_approval as va
from chutes.entrypoint import volume_broker as broker

FIXTURE = Path(__file__).parent / "fixtures" / "volume_approval_vectors.json"
VECTORS = json.loads(FIXTURE.read_text())
VOLUME = "9a3e1f6c-2b4d-4e8a-9c1f-0d2e3f4a5b6c"
OWNER = "5b1d9c3e-7a2f-4c8e-b6d0-1e2f3a4b5c6d"
JOB = "11111111-2222-4333-8444-555555555555"
IMAGE_A = "sha256:" + "a" * 64
IMAGE_B = "sha256:" + "b" * 64
PROFILE = "vms"
# The real local key lookup (the site fixture replaces it), for the printed command's check.
_REAL_LOCAL_SSH_KEYS = va.local_ssh_keys


def _raw(key) -> str:
    return va.b64url(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def _ssh(seed: bytes) -> str:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()


# --- the shared vectors ------------------------------------------------------------------------


def test_the_phrase_makes_the_vectors_approval_key():
    phrase = VECTORS["phrase"]
    entropy = owner_phrase.parse(phrase["words"])
    assert entropy.hex() == phrase["entropy_hex"]
    assert (phrase["hkdf"]["salt"], phrase["hkdf"]["info"]) == (
        "chutes-owner-key/v1",
        va.APPROVAL_KEY_INFO,
    )
    private = va.approval_private_key(entropy)
    assert private.private_bytes_raw().hex() == phrase["approval_seed_hex"]
    assert va.approval_key_of(private) == phrase["approval_key"]
    words, _private, approval_key = va.phrase_approval_key(
        " ".join(word[:4] for word in phrase["words"].split())
    )
    assert (words, approval_key) == (phrase["words"], phrase["approval_key"])


@pytest.mark.parametrize("index", range(len(VECTORS["approvals"])))
def test_the_vectors_approvals(index):
    vector = VECTORS["approvals"][index]
    document = vector["document"]
    assert va.canonical(document).decode() == vector["canonical"]
    assert va.signed_bytes(document).hex() == vector["signed_message_hex"]
    assert va.approval_sha256(document) == vector["approval_sha256"]
    private = va.approval_private_key(bytes.fromhex(VECTORS["phrase"]["entropy_hex"]))
    assert va.sign_object(document, private) == vector["signed"]
    assert (
        va.check_approval(
            vector["signed"],
            VECTORS["phrase"]["approval_key"],
            volume_id=document["volume_id"],
            owner_id=document["owner_id"],
        )
        == document
    )
    again = va.approval_document(
        volume_id=document["volume_id"],
        owner_id=document["owner_id"],
        sequence=document["sequence"],
        images=reversed(document["images"]),
        ssh_keys=reversed(document["ssh_keys"]),
        issued_at=document["issued_at"],
    )
    assert again == document


@pytest.mark.parametrize("vector", VECTORS["invalid_approvals"], ids=lambda item: item["why"])
def test_the_vectors_invalid_approvals_are_refused(vector):
    first = VECTORS["approvals"][0]["document"]
    with pytest.raises(va.ApprovalInvalid):
        va.check_approval(
            vector["signed"],
            VECTORS["phrase"]["approval_key"],
            volume_id=first["volume_id"],
            owner_id=first["owner_id"],
        )


def test_the_vectors_receipts_verify_under_the_service_key():
    service = (VECTORS["service"]["public_key"], VECTORS["service"]["kid"])
    assert va.kid_of(service[0]) == service[1]
    document = va.creation_receipt(VECTORS["creation_receipt"], service[0])
    assert document["approval_key"] == VECTORS["phrase"]["approval_key"]
    for vector, receipt in zip(VECTORS["approvals"], VECTORS["approval_receipts"]):
        va.verify_approval_receipt(
            receipt,
            service,
            volume_id=vector["document"]["volume_id"],
            sequence=vector["document"]["sequence"],
            digest=vector["approval_sha256"],
        )
    with pytest.raises(va.ApprovalInvalid):
        va.verify_approval_receipt(
            VECTORS["approval_receipts"][0],
            service,
            volume_id=VECTORS["approvals"][0]["document"]["volume_id"],
            sequence=2,
            digest=VECTORS["approvals"][0]["approval_sha256"],
        )
    stranger = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(va.ApprovalInvalid):
        va.creation_receipt(VECTORS["creation_receipt"], _raw(stranger))


def test_the_vectors_ssh_keys():
    for item in VECTORS["ssh_keys"]:
        assert va.canonical_ssh_line(item["line"])
        assert va.ssh_key_sha256(item["line"]) == item["sha256"]
        assert va.canonical_ssh_key(item["line"] + " me@laptop") == (item["line"], "me@laptop")
        assert not va.canonical_ssh_line(item["line"] + " me@laptop")
    with pytest.raises(broker.VolumeRefusal):
        va.canonical_ssh_key('command="x" ' + VECTORS["ssh_keys"][0]["line"])
    from cryptography.hazmat.primitives.asymmetric import rsa

    weak = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    line = weak.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    assert not va.canonical_ssh_line(line)
    with pytest.raises(broker.VolumeRefusal):
        va.canonical_ssh_key(line)


# --- the approval key store --------------------------------------------------------------------


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    directory = tmp_path / "profile"
    directory.mkdir(mode=0o700)
    path = directory / va.KEY_RECORD_FILE
    monkeypatch.setattr(va, "record_path", lambda profile: path)
    return path


def test_init_keeps_one_approval_key_privately(keystore):
    shown = []
    record, path = va.init(PROFILE, show=shown.append, confirm=lambda words: None)
    assert path == keystore and oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert " ".join(shown[0]) == record["phrase"] and record["owner_id"] is None
    assert va.load_record(PROFILE) == record
    assert va.phrase_approval_key(record["phrase"])[2] == record["approval_key"]
    with pytest.raises(broker.VolumeRefusal, match="already keeps an approval key"):
        va.init(PROFILE, show=shown.append, confirm=lambda words: None)
    assert va.ensure_record(PROFILE, show=shown.append, confirm=lambda words: None) == (
        record,
        False,
    )
    assert va.store_phrase(PROFILE, record["phrase"])[0] == record
    with pytest.raises(broker.VolumeRefusal, match="another approval key"):
        va.store_phrase(PROFILE, VECTORS["phrase"]["words"])


def test_a_tampered_record_is_refused(keystore):
    va.store_phrase(PROFILE, VECTORS["phrase"]["words"])
    record = json.loads(keystore.read_text())
    record["approval_key"] = _raw(ed25519.Ed25519PrivateKey.generate())
    keystore.write_text(json.dumps(record))
    with pytest.raises(broker.VolumeRefusal, match="not its phrase's"):
        va.load_record(PROFILE)
    os.chmod(keystore, 0o644)
    with pytest.raises(broker.VolumeRefusal):
        va.load_record(PROFILE)


def test_no_approval_key_is_refused_with_the_commands(keystore):
    with pytest.raises(broker.VolumeRefusal, match="approval-key init") as refused:
        va.require_record(PROFILE)
    assert refused.value.code == "volume_approval_key_missing"


# --- the pinned service key and the catalog ----------------------------------------------------


@pytest.fixture
def service(monkeypatch):
    key = ed25519.Ed25519PrivateKey.generate()
    public = _raw(key)
    monkeypatch.setattr(va, "KEY_VAULT_PUBLIC_KEY", public)
    monkeypatch.setattr(va, "KEY_VAULT_KID", va.kid_of(public))
    monkeypatch.setattr(va, "fetch_trust_catalog", lambda profile: None)
    return key


def test_without_a_pinned_service_key_nothing_is_created_or_approved(monkeypatch):
    monkeypatch.setattr(va, "KEY_VAULT_PUBLIC_KEY", None)
    with pytest.raises(broker.VolumeRefusal) as refused:
        va.pinned(PROFILE)
    assert refused.value.code == "key_vault_not_pinned"


def test_a_pinned_key_must_match_its_kid_and_profile(service, monkeypatch):
    assert va.pinned(PROFILE) == (va.KEY_VAULT_PUBLIC_KEY, va.KEY_VAULT_KID)
    with pytest.raises(broker.VolumeRefusal):
        va.pinned("other")
    monkeypatch.setattr(va, "KEY_VAULT_KID", "0" * 16)
    with pytest.raises(broker.VolumeRefusal):
        va.pinned(PROFILE)


def _catalog(publisher, entries, *, profile=PROFILE, now=None):
    from chutes.entrypoint import website_auth as auth

    now = time.time() if now is None else now
    payload = json.dumps(
        {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": profile,
            "audience": auth._profile(profile)["origin"],
            "issued_at": now - 60,
            "expires_at": now + 86400,
            "entries": entries,
        }
    ).encode()
    return {
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(publisher.sign(payload)).decode(),
    }


def _vault_entry(manifest_key, public, kid):
    raw = json.dumps({"public_key": public, "kid": kid}).encode()
    pem = manifest_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return {
        "selector": {"runtime": va.KEY_VAULT_RUNTIME, "provider": "gcp"},
        "manifest": base64.b64encode(raw).decode(),
        "manifest_signature": base64.b64encode(manifest_key.sign(raw)).decode(),
        "manifest_key": pem,
    }


def test_the_catalog_entry_must_name_the_pinned_key(service):
    publisher = ed25519.Ed25519PrivateKey.generate()
    publisher_pem = publisher.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pinned = va.pinned(PROFILE)
    signer = ed25519.Ed25519PrivateKey.generate()
    same = _catalog(publisher, [_vault_entry(signer, *pinned)])
    assert va.check_catalog(PROFILE, envelope=same, publisher=publisher_pem) == pinned
    assert va.check_catalog(PROFILE, envelope=_catalog(publisher, []), publisher=publisher_pem) == pinned
    other = _raw(ed25519.Ed25519PrivateKey.generate())
    mismatch = _catalog(publisher, [_vault_entry(signer, other, va.kid_of(other))])
    with pytest.raises(broker.VolumeRefusal) as refused:
        va.check_catalog(PROFILE, envelope=mismatch, publisher=publisher_pem)
    assert refused.value.code == "key_vault_key_mismatch"
    broken = _vault_entry(signer, *pinned)
    broken["manifest_signature"] = base64.b64encode(b"\x00" * 64).decode()
    with pytest.raises(broker.VolumeRefusal):
        va.check_catalog(PROFILE, envelope=_catalog(publisher, [broken]), publisher=publisher_pem)
    unsigned = _catalog(ed25519.Ed25519PrivateKey.generate(), [_vault_entry(signer, other, va.kid_of(other))])
    # A catalog that does not verify under this client's publisher key says nothing.
    assert va.check_catalog(PROFILE, envelope=unsigned, publisher=publisher_pem) == pinned


# --- the volume view, approve and awaiting on the wire -----------------------------------------


def _signed_receipt(service_key, *, volume_id=VOLUME, owner_id=OWNER, approval_key, kid=None):
    public = _raw(service_key)
    return va.sign_object(
        {
            "schema": va.CREATION_RECEIPT_SCHEMA,
            "volume_id": volume_id,
            "owner_id": owner_id,
            "approval_key": approval_key,
            "kid": kid or va.kid_of(public),
        },
        service_key,
    )


def _view(**changes):
    view = {
        "id": VOLUME,
        "name": "data-1",
        "location": "gcp",
        "zone": "us-central1-a",
        "size_gb": 20,
        "state": "available",
        "created_at": "2026-11-22T00:00:00Z",
        "attached": None,
        "actions": ["delete"],
        "custody": "chutes_vault",
        "key_set": True,
        "key_check": None,
        "approval_key": VECTORS["phrase"]["approval_key"],
        "key_receipt": None,
        "approval_sequence": 0,
        "approval": None,
    }
    view.update(changes)
    return view


def test_the_view_reads_the_chutes_managed_fields():
    read = broker.validate_volume(_view(), "get")
    assert read["custody"] == "chutes_vault" and read["approval_sequence"] == 0
    owner = {k: v for k, v in _view(custody="owner", key_set=False).items() if k not in broker.VAULT_FIELDS}
    read = broker.validate_volume(owner, "get")
    assert (read["approval_key"], read["approval"], read["approval_sequence"]) == (None, None, 0)
    for bad in (
        _view(approval_key="short"),
        _view(approval_sequence=1),
        _view(approval={"document": {}, "signature": "x"}),
        _view(approval_sequence=-1),
        _view(key_receipt="receipt"),
        _view(custody="owner", key_set=False),
        {k: v for k, v in _view().items() if k not in broker.VAULT_FIELDS},
    ):
        with pytest.raises(broker.VolumeRefusal):
            broker.validate_volume(bad, "get")


def test_create_sends_the_approval_key_only_with_chutes(monkeypatch):
    sent = []

    def call(profile, operation, body):
        sent.append(body)
        return _view(state="creating")

    monkeypatch.setattr(broker, "call", call)
    key = VECTORS["phrase"]["approval_key"]
    broker.create(PROFILE, name="data-1", size=20, gcp_zone="us-central1-a", key="chutes", approval_key=key)
    assert sent[-1] == {
        "name": "data-1", "size_gb": 20, "zone": "us-central1-a", "key_holder": "chutes",
        "approval_key": key,
    }
    with pytest.raises(broker.VolumeRefusal, match="only with --key chutes"):
        broker.create(PROFILE, name="data-1", size=20, gcp_zone="us-central1-a", key="you", approval_key=key)
    other = _raw(ed25519.Ed25519PrivateKey.generate())
    with pytest.raises(broker.VolumeRefusal, match="invalid"):
        broker.create(PROFILE, name="data-1", size=20, gcp_zone="us-central1-a", key="chutes", approval_key=other)


def test_the_approve_answer_is_read_strictly(monkeypatch):
    receipt = {"document": {"schema": "x"}, "signature": "y"}
    answers = [
        {"sequence": 1, "approval_sha256": "0" * 64, "receipt": receipt},
        {"sequence": 1, "approval_sha256": "0" * 64, "receipt": receipt, "volume_id": VOLUME},
        {"sequence": 1, "approval_sha256": "0" * 64, "receipt": receipt, "volume_id": str(uuid.uuid4())},
        {"sequence": "1", "approval_sha256": "0" * 64, "receipt": receipt},
        {"sequence": 1, "approval_sha256": "0" * 64},
    ]
    sent = []
    monkeypatch.setattr(broker, "call", lambda profile, operation, body: sent.append((operation, body)) or answers.pop(0))
    assert broker.approve(PROFILE, VOLUME, {"a": 1})["sequence"] == 1
    assert set(broker.approve(PROFILE, VOLUME, {"a": 1})) == broker.APPROVE_ANSWER_KEYS
    assert sent[0] == ("approve", {"volume_id": VOLUME, "approval": {"a": 1}})
    for _ in range(3):
        with pytest.raises(broker.VolumeRefusal, match="invalid"):
            broker.approve(PROFILE, VOLUME, {"a": 1})


def _awaiting(**changes):
    item = {
        "workload_id": JOB,
        "runtime": "job",
        "name": "web",
        "volume_id": VOLUME,
        "volume_name": "data-1",
        "key_set": True,
        "deadline": "2026-11-22T12:30:00Z",
        "ssh": False,
    }
    item.update(changes)
    return item


def test_awaiting_reads_approval_waits():
    wait = _awaiting(
        approval_code="image_not_approved",
        image_digest=IMAGE_A,
        ssh_key_sha256=None,
        approval_command=f"chutes volume approve data-1 --image {IMAGE_A}",
        custody="chutes_vault",
        state="awaiting_approval",
        since=1795000000,
    )
    assert broker.validate_awaiting(wait) == wait and broker.approval_wait(wait)
    assert not broker.approval_wait(_awaiting())
    for bad in (
        dict(wait, approval_code="unknown"),
        dict(wait, image_digest="sha256:zz"),
        dict(wait, approval_command="rm -rf /"),
        dict(wait, ssh_key_sha256="A" * 64),
        dict(wait, extra=1),
    ):
        assert broker.validate_awaiting(bad) is None


# --- chutes volume approve ---------------------------------------------------------------------


class Site:
    """The website's volume endpoints and the key service, in memory: a Chutes-managed volume whose
    blob seals ``approval_key``; ``volumes/approve`` stores an approval when its sequence is the
    next one and answers the service's receipt."""

    def __init__(self, service_key, approval_key, *, owner=OWNER):
        self.service_key = service_key
        self.volume = _view(
            approval_key=approval_key,
            key_receipt=_signed_receipt(service_key, owner_id=owner, approval_key=approval_key),
        )
        self.approvals = []
        self.receipt_override = None

    def call(self, profile, operation, body):
        if operation == "get":
            assert body == {"volume_id": VOLUME}
            return copy.deepcopy(self.volume)
        if operation == "list":
            return {"enabled": True, "reason": None, "items": [copy.deepcopy(self.volume)]}
        if operation == "approve":
            approval = body["approval"]
            document = approval["document"]
            if document["sequence"] != self.volume["approval_sequence"] + 1:
                raise broker.VolumeRefusal(broker.APPROVAL_CHANGED, 409, "approval_stale")
            va.check_approval(approval, self.volume["approval_key"], volume_id=VOLUME, owner_id=OWNER)
            self.approvals.append(approval)
            self.volume.update(approval=copy.deepcopy(approval), approval_sequence=document["sequence"])
            digest = va.approval_sha256(document)
            receipt = va.sign_object(
                {
                    "schema": va.APPROVAL_RECEIPT_SCHEMA,
                    "volume_id": VOLUME,
                    "sequence": document["sequence"],
                    "approval_sha256": digest,
                    "kid": va.kid_of(_raw(self.service_key)),
                },
                self.service_key,
            )
            return {
                "sequence": document["sequence"],
                "approval_sha256": digest,
                "receipt": self.receipt_override or receipt,
            }
        if operation == "ssh_keys":
            return {"items": [{"name": "laptop", "public_key": _ssh(b"saved laptop") + " me@laptop"}]}
        if operation == "awaiting":
            return {"items": []}
        raise AssertionError(operation)


@pytest.fixture
def site(keystore, service, monkeypatch):
    record, _path = va.store_phrase(PROFILE, VECTORS["phrase"]["words"])
    state = Site(service, record["approval_key"])
    monkeypatch.setattr(broker, "call", state.call)
    monkeypatch.setattr(va, "_checked_digests", lambda profile: {})
    monkeypatch.setattr(va, "local_ssh_keys", lambda profile, home=None: [])
    return state


def _approve(**kwargs):
    prompts = []
    echoed = []
    result = va.approve(
        PROFILE,
        "data-1",
        confirm=lambda lines: prompts.append(lines) or True,
        echo=echoed.append,
        now=lambda: 1795000000,
        **kwargs,
    )
    return result, prompts, echoed


def test_the_first_approval_pins_the_owner_and_verifies_the_receipt(site, keystore):
    result, prompts, echoed = _approve(images=[IMAGE_A])
    assert result == {"sequence": 1, "images": 1, "ssh_keys": 0, "changed": True}
    (approval,) = site.approvals
    assert approval["document"] == {
        "schema": va.APPROVAL_SCHEMA,
        "volume_id": VOLUME,
        "owner_id": OWNER,
        "sequence": 1,
        "images": [IMAGE_A],
        "ssh_keys": [],
        "issued_at": 1795000000,
    }
    assert prompts == [
        [
            "Volume data-1 (Chutes-managed key, key service receipt verified), approval 1:",
            f"  + image {IMAGE_A} ({va.FROM_IMAGES})",
            va.PROMPT_CLOSING,
        ]
    ]
    assert echoed == ["Approved (approval 1, receipt verified): 1 images, 0 SSH keys."]
    assert json.loads(keystore.read_text())["owner_id"] == OWNER


def test_each_approval_is_the_whole_set_built_on_the_last(site):
    _approve(images=[IMAGE_A])
    saved = _ssh(b"saved laptop")
    line = _ssh(b"typed key")
    result, prompts, _ = _approve(images=[IMAGE_B], ssh_keys=["laptop", line + " me@desk"])
    assert result["sequence"] == 2
    document = site.approvals[-1]["document"]
    assert document["images"] == [IMAGE_A, IMAGE_B]
    assert document["ssh_keys"] == sorted([saved, line])
    assert f"  + SSH key {va.fingerprint(saved)} (laptop)" in prompts[0]
    result, prompts, _ = _approve(remove_images=[IMAGE_A], remove_ssh_keys=[va.fingerprint(line)])
    document = site.approvals[-1]["document"]
    assert (document["sequence"], document["images"], document["ssh_keys"]) == (3, [IMAGE_B], [saved])
    assert prompts[0][1:3] == [f"  - image {IMAGE_A}", f"  - SSH key {va.fingerprint(line)} (approved key)"]
    result, prompts, echoed = _approve(images=[IMAGE_B])
    assert result["changed"] is False and prompts == [] and "already allows" in echoed[0]
    with pytest.raises(broker.VolumeRefusal, match="at least one image"):
        _approve(remove_images=[IMAGE_B])
    with pytest.raises(broker.VolumeRefusal, match="not in this volume's approval"):
        _approve(remove_images=[IMAGE_A])


def test_a_declined_prompt_signs_nothing(site):
    with pytest.raises(broker.VolumeRefusal, match="Nothing was approved"):
        va.approve(PROFILE, "data-1", images=[IMAGE_A], confirm=lambda lines: False, echo=print)
    assert site.approvals == []


def test_a_receipt_for_another_approval_key_refuses_everything(site, service):
    stranger = _raw(ed25519.Ed25519PrivateKey.generate())
    site.volume.update(
        approval_key=stranger, key_receipt=_signed_receipt(service, approval_key=stranger)
    )
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=[IMAGE_A])
    assert refused.value.code == "key_vault_receipt_invalid" and str(refused.value) == va.RECEIPT_INVALID
    assert site.approvals == []


@pytest.mark.parametrize(
    "change",
    [
        "other service",
        "other kid",
        "other volume",
        "no receipt",
        "other owner",
    ],
)
def test_a_receipt_that_does_not_hold_is_refused(site, service, keystore, change):
    key = site.volume["approval_key"]
    if change == "other service":
        receipt = _signed_receipt(ed25519.Ed25519PrivateKey.generate(), approval_key=key)
    elif change == "other kid":
        receipt = _signed_receipt(service, approval_key=key, kid="0" * 16)
    elif change == "other volume":
        receipt = _signed_receipt(service, approval_key=key, volume_id=str(uuid.uuid4()))
    elif change == "no receipt":
        receipt = None
    else:
        record = json.loads(keystore.read_text())
        record["owner_id"] = str(uuid.uuid4())
        keystore.write_text(json.dumps(record))
        receipt = site.volume["key_receipt"]
    site.volume["key_receipt"] = receipt
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=[IMAGE_A])
    assert refused.value.code == "key_vault_receipt_invalid"


def test_an_approval_receipt_that_does_not_verify_is_refused(site):
    site.receipt_override = {"document": {"schema": va.APPROVAL_RECEIPT_SCHEMA}, "signature": "x" * 86}
    with pytest.raises(broker.VolumeRefusal, match="approval receipt does not verify"):
        _approve(images=[IMAGE_A])


def test_a_current_approval_not_signed_by_the_volume_s_key_is_refused(site):
    _approve(images=[IMAGE_A])
    forged = va.sign_object(
        dict(site.volume["approval"]["document"], images=[IMAGE_B]),
        ed25519.Ed25519PrivateKey.generate(),
    )
    site.volume["approval"] = forged
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=[IMAGE_A])
    assert refused.value.code == "approval_invalid"
    assert str(refused.value) == "This approval is not signed by this volume's approval key."


@pytest.mark.parametrize("code", ["approval_stale", "approval_sequence_gap"])
def test_a_stale_approval_is_answered_with_its_text(site, monkeypatch, code):
    def stale(profile, operation, body):
        if operation == "approve":
            raise broker._refused("approve", 409, code)
        return site.call(profile, operation, body)

    monkeypatch.setattr(broker, "call", stale)
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=[IMAGE_B])
    assert str(refused.value) == "This volume's approval changed meanwhile. Run the command again."


def test_only_a_chutes_managed_volume_takes_approvals(site):
    site.volume.update(custody="owner", key_set=False, **{k: None for k in ("approval_key", "key_receipt")})
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=[IMAGE_A])
    assert refused.value.code == "custody_not_vault"


def test_an_encrypted_image_s_digest_is_the_one_this_computer_checked(site, monkeypatch):
    from chutes.entrypoint import container_image as ci

    image_id = str(uuid.uuid4())
    records = [{"image_id": image_id, "name": "web", "tag": "v1", "final_manifest_digest": IMAGE_B}]
    monkeypatch.setattr(ci, "list_images", lambda profile: records)
    monkeypatch.setattr(ci, "checked_facts", lambda profile, ident: {"final_manifest_digest": IMAGE_B})
    _result, prompts, _ = _approve(images=["web:v1"])
    assert prompts[0][1] == f"  + image {IMAGE_B} (web; {va.CHECKED_HERE})"
    records[0]["final_manifest_digest"] = IMAGE_A
    with pytest.raises(broker.VolumeRefusal) as refused:
        _approve(images=["web"])
    assert refused.value.code == "image_digest_mismatch"
    monkeypatch.setattr(ci, "checked_facts", lambda profile, ident: None)
    with pytest.raises(broker.VolumeRefusal, match="has not checked image web"):
        _approve(images=[image_id])
    with pytest.raises(broker.VolumeRefusal, match="not one of your encrypted images"):
        _approve(images=["other"])
    with pytest.raises(broker.VolumeRefusal, match="64 lowercase hex"):
        _approve(images=["sha256:ABC"])


def test_ssh_keys_resolve_from_files_lines_and_names(site, tmp_path):
    line = _ssh(b"file key")
    path = tmp_path / "id_ed25519.pub"
    path.write_text(line + " me@here\n")
    assert va.resolve_ssh_key(PROFILE, str(path)) == (line, "id_ed25519.pub")
    assert va.resolve_ssh_key(PROFILE, "laptop") == (_ssh(b"saved laptop"), "laptop")
    assert va.resolve_ssh_key(PROFILE, va.fingerprint(_ssh(b"saved laptop")))[0] == _ssh(b"saved laptop")
    with pytest.raises(broker.VolumeRefusal, match="not a saved SSH key"):
        va.resolve_ssh_key(PROFILE, "desk")
    p256 = ec.derive_private_key(9, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    assert va.resolve_ssh_key(PROFILE, p256)[0] == p256


# --- volume get, create, the CLI ---------------------------------------------------------------


def test_get_shows_the_receipt_the_approval_and_the_waits(site):
    lines = va.state_lines(PROFILE, broker.validate_volume(site.volume, "get"))
    assert lines[0] == f"  Approval key {site.volume['approval_key']} (this computer's)"
    assert lines[1].startswith("  Key service receipt: verified (key service ")
    assert "No approval yet" in lines[2]
    _approve(images=[IMAGE_A], ssh_keys=["laptop"])
    wait = broker.validate_awaiting(
        _awaiting(
            approval_code="image_not_approved",
            image_digest=IMAGE_B,
            approval_command=f"chutes volume approve data-1 --image {IMAGE_B}",
            state="awaiting_approval",
        )
    )
    lines = va.state_lines(PROFILE, broker.validate_volume(site.volume, "get"), waits=[wait])
    issued = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(1795000000))
    assert lines[2] == f"  Approval 1 (issued {issued}): 1 images, 1 SSH keys"
    assert lines[3] == f"    image {IMAGE_A}"
    assert lines[4] == f"    SSH key {va.fingerprint(_ssh(b'saved laptop'))}"
    assert lines[5] == (
        f"  Waiting for your approval: web ({JOB}) on volume data-1 (its image is not approved), "
        f"until 2026-11-22T12:30:00Z. Run: chutes volume approve data-1 --image {IMAGE_B}"
    )
    site.volume["key_receipt"] = None
    lines = va.state_lines(PROFILE, broker.validate_volume(site.volume, "get"))
    assert va.RECEIPT_INVALID in lines[1]


def _cli(*arguments, input=None):
    from chutes.cli import app

    return CliRunner().invoke(app, ["volume", *arguments, "--profile", PROFILE], input=input)


def test_cli_approve_and_get(site):
    outcome = _cli("approve", "data-1", "--image", IMAGE_A, input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert (
        "Volume data-1 (Chutes-managed key, key service receipt verified), approval 1:"
        in outcome.output
    )
    assert "Approved (approval 1, receipt verified): 1 images, 0 SSH keys." in outcome.output
    outcome = _cli("approve", "data-1", "--image", IMAGE_B, input="n\n")
    assert outcome.exit_code == 1 and "Nothing was approved." in outcome.output
    outcome = _cli("approve", "data-1", "--image", IMAGE_B, "--yes")
    assert outcome.exit_code == 0 and len(site.approvals) == 2
    outcome = _cli("get", VOLUME)
    assert outcome.exit_code == 0, outcome.output
    assert "Key: " + broker.VAULT_CUSTODY_LINE in outcome.output
    assert "Approval 2 (issued" in outcome.output


def test_cli_create_with_chutes_makes_the_approval_key_and_checks_the_receipt(keystore, service, monkeypatch):
    sent = []

    def call(profile, operation, body):
        sent.append((operation, body))
        return _view(
            state="creating",
            approval_key=body["approval_key"],
            key_receipt=_signed_receipt(service, approval_key=body["approval_key"]),
        )

    monkeypatch.setattr(broker, "call", call)
    import chutes.entrypoint.volume as volume_cli

    monkeypatch.setattr(volume_cli, "_confirm_words", lambda words: None)
    # The name may be positional.
    outcome = _cli("create", "data-1", "--size", "20", "--zone", "us-central1-a", "--key", "chutes")
    assert outcome.exit_code == 0, outcome.output
    record = va.load_record(PROFILE)
    assert sent[0][1]["approval_key"] == record["approval_key"] and record["owner_id"] == OWNER
    assert "This is your approval phrase." in outcome.output
    assert broker.VAULT_CUSTODY_LINE in outcome.output
    assert "Key service receipt verified" in outcome.output

    def forged(profile, operation, body):
        return _view(
            name=body["name"],
            state="creating",
            approval_key=body["approval_key"],
            key_receipt=_signed_receipt(ed25519.Ed25519PrivateKey.generate(), approval_key=body["approval_key"]),
        )

    monkeypatch.setattr(broker, "call", forged)
    outcome = _cli("create", "--name", "data-2", "--size", "20", "--zone", "us-central1-a", "--key", "chutes")
    assert outcome.exit_code == 1 and va.RECEIPT_INVALID in outcome.output


def test_cli_create_with_chutes_unpinned_keeps_the_website_s_answer(keystore, monkeypatch):
    monkeypatch.setattr(va, "KEY_VAULT_PUBLIC_KEY", None)
    sent = []

    def call(profile, operation, body):
        sent.append(body)
        raise broker._refused("create", 422, "approval_key_required")

    monkeypatch.setattr(broker, "call", call)
    outcome = _cli("create", "--name", "data-1", "--size", "20", "--zone", "us-central1-a", "--key", "chutes")
    assert outcome.exit_code == 2 and "does not pin the key service of vms" in outcome.output
    assert "approval_key" not in sent[0] and not keystore.exists()


def test_cli_approval_key_commands(keystore, monkeypatch):
    outcome = _cli("approval-key", "add", input=VECTORS["phrase"]["words"] + "\n")
    assert outcome.exit_code == 0, outcome.output
    assert VECTORS["phrase"]["approval_key"] in outcome.output
    outcome = _cli("approval-key", "show")
    assert outcome.exit_code == 0 and VECTORS["phrase"]["words"] not in outcome.output
    outcome = _cli("approval-key", "show", "--phrase")
    assert VECTORS["phrase"]["words"] in outcome.output
    outcome = _cli("approval-key", "init")
    assert outcome.exit_code == 1 and "already keeps an approval key" in outcome.output


# --- the deploy flow ---------------------------------------------------------------------------


def test_container_unlock_offers_to_approve_a_waiting_image(site, monkeypatch):
    from chutes.entrypoint import container_unlock, image_unlock, volume_unlock

    wait = _awaiting(
        approval_code="image_not_approved",
        image_digest=IMAGE_A,
        ssh_key_sha256=va.ssh_key_sha256(_ssh(b"saved laptop")),
        approval_command=f"chutes volume approve data-1 --image {IMAGE_A}",
        state="awaiting_approval",
    )
    monkeypatch.setattr(image_unlock, "awaiting", lambda profile: [])
    monkeypatch.setattr(broker, "awaiting", lambda profile: ([wait], 0))
    echoed = []
    monkeypatch.setattr(container_unlock.typer, "echo", lambda text="", err=False: echoed.append(text))
    container_unlock.unlock(PROFILE, "web", yes=True)
    document = site.approvals[-1]["document"]
    # The image only: an image wait does not add the container's SSH key.
    assert document["images"] == [IMAGE_A] and document["ssh_keys"] == []
    assert any("Waiting for your approval: web" in line for line in echoed)
    ssh_wait = dict(wait, approval_code="ssh_key_not_approved")
    monkeypatch.setattr(broker, "awaiting", lambda profile: ([ssh_wait], 0))
    container_unlock.unlock(PROFILE, JOB, yes=True)
    assert site.approvals[-1]["document"]["ssh_keys"] == [_ssh(b"saved laptop")]
    # A key-wait list never sends a volume key to an approval wait.
    assert volume_unlock.awaiting(PROFILE) == []


def test_watch_names_an_approval_wait_without_approving(site, monkeypatch):
    from chutes.entrypoint import volume_unlock

    wait = _awaiting(approval_code="approval_missing", image_digest=IMAGE_A, state="awaiting_approval")
    monkeypatch.setattr(broker, "awaiting", lambda profile: ([wait], 0))
    echoed = []
    held = {}
    volume_unlock.watch_once(PROFILE, held, now=lambda: 100.0, echo=lambda text, err=False: echoed.append(text))
    assert site.approvals == [] and "Waiting for your approval" in echoed[0]
    volume_unlock.watch_once(PROFILE, held, now=lambda: 101.0, echo=lambda text, err=False: echoed.append(text))
    assert len(echoed) == 1


def _client_key(monkeypatch, tmp_path):
    """This client's own SSH key for the profile (made in a private profile directory)."""
    from chutes.entrypoint import website_auth as auth

    directory = tmp_path / "profiles"
    directory.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(directory))
    return va.canonical_ssh_key(auth.profile_ssh_identity(PROFILE)[0])[0]


def test_trust_save_offers_the_reviewed_image_and_the_client_s_key(site, monkeypatch, tmp_path):
    """With the image, the approval names this client's own SSH key, which `chutes
    ssh` pushes (a running container keeps the approvals it started with)."""
    from chutes.entrypoint import owner_trust

    key = _client_key(monkeypatch, tmp_path)
    printed = []
    monkeypatch.setattr(owner_trust, "_echo_inert", printed.append)
    monkeypatch.setattr(owner_trust.typer, "confirm", lambda text, default=False: True)
    volume = {"volume_id": VOLUME, "name": "data-1", "custody": "chutes_vault"}
    owner_trust.offer_volume_approval(PROFILE, volume, IMAGE_A, interactive=True)
    document = site.approvals[-1]["document"]
    assert document["images"] == [IMAGE_A] and document["ssh_keys"] == [key]
    command = f"chutes volume approve data-1 --image {IMAGE_A} --ssh-key {va.fingerprint(key)}"
    assert printed[0] == (
        f"Volume data-1 opens only for images you approve. This image is not approved: run "
        f"{command} before or after you deploy; the container waits up to 30 minutes."
    )
    assert printed[1] == (
        f"Only SSH keys you approve open a shell in containers using volume data-1, and this "
        f"client's key is not approved: approve it with the image before you deploy ({command}). "
        "A running container keeps the approvals it started with."
    )
    assert not any(key.split()[1] in line for line in printed)
    # The printed command works as written: --ssh-key finds the key on this computer by fingerprint.
    monkeypatch.setattr(va, "local_ssh_keys", _REAL_LOCAL_SSH_KEYS)
    assert va.resolve_ssh_key(PROFILE, va.fingerprint(key))[0] == key
    printed.clear()
    owner_trust.offer_volume_approval(PROFILE, volume, IMAGE_A, interactive=True)
    assert printed == []
    owner_trust.offer_volume_approval(PROFILE, volume, IMAGE_B, interactive=False)
    assert len(site.approvals) == 1 and "--image " + IMAGE_B in printed[0]
    assert "--ssh-key" not in printed[0] and len(printed) == 1
    owner_trust.offer_volume_approval(PROFILE, dict(volume, custody="owner"), IMAGE_B, interactive=True)
    assert len(site.approvals) == 1


def test_trust_save_offers_the_client_s_key_alone_when_the_image_is_held(site, monkeypatch, tmp_path):
    from chutes.entrypoint import owner_trust

    monkeypatch.setattr(owner_trust, "_echo_inert", lambda line: None)
    _approve(images=[IMAGE_A])
    key = _client_key(monkeypatch, tmp_path)
    printed = []
    monkeypatch.setattr(owner_trust, "_echo_inert", printed.append)
    monkeypatch.setattr(owner_trust.typer, "confirm", lambda text, default=False: True)
    volume = {"volume_id": VOLUME, "name": "data-1", "custody": "chutes_vault"}
    owner_trust.offer_volume_approval(PROFILE, volume, IMAGE_A, interactive=True)
    assert len(printed) >= 1 and printed[0].startswith("Only SSH keys you approve")
    document = site.approvals[-1]["document"]
    assert document["sequence"] == 2 and document["images"] == [IMAGE_A] and document["ssh_keys"] == [key]


def test_trust_save_without_a_readable_client_key_offers_the_image_only(site, monkeypatch):
    from chutes.entrypoint import owner_trust

    monkeypatch.setattr(owner_trust, "_client_ssh_key", lambda profile: None)
    printed = []
    monkeypatch.setattr(owner_trust, "_echo_inert", printed.append)
    monkeypatch.setattr(owner_trust.typer, "confirm", lambda text, default=False: True)
    volume = {"volume_id": VOLUME, "name": "data-1", "custody": "chutes_vault"}
    owner_trust.offer_volume_approval(PROFILE, volume, IMAGE_A, interactive=True)
    assert site.approvals[-1]["document"]["ssh_keys"] == []
    assert printed[0] == (
        f"Volume data-1 opens only for images you approve. This image is not approved: run "
        f"chutes volume approve data-1 --image {IMAGE_A} before or after you deploy; the "
        "container waits up to 30 minutes."
    )


def test_the_trust_answer_s_volume_is_read_strictly():
    from chutes.entrypoint import owner_trust

    good = {"volume_id": VOLUME, "name": "data-1", "custody": "chutes_vault"}
    assert owner_trust._answer_volume({"volume": good}) == good
    for bad in (dict(good, extra=1), dict(good, custody="x"), dict(good, volume_id="v"), None):
        assert owner_trust._answer_volume({"volume": bad}) is None


def test_the_client_names_the_capability():
    from chutes.entrypoint import website_auth as auth

    assert "key-vault-volumes/v1" in auth.client_capabilities(PROFILE)


def test_the_custody_and_refusal_texts():
    assert broker.VAULT_CUSTODY_LINE == (
        "Chutes-managed key. Stored encrypted; the key is held in an attested key service with "
        "published measurements, which releases it only to containers running images you approve."
    )
    assert broker.PROBLEMS["volume_create_in_client"] == (
        "Create Chutes-managed volumes with the client: chutes volume create NAME --key chutes"
    )
    assert broker.PROBLEMS["member_volume_access_not_approved"] == (
        "This container's SSH key is not approved for its volume."
    )
    assert va.RECEIPT_INVALID == (
        "The key service's receipt for this volume does not name your approval key. Do not use "
        "this volume; delete it."
    )


def test_create_takes_its_name_once(monkeypatch):
    monkeypatch.setattr(broker, "call", lambda profile, operation, body: pytest.fail("no request"))
    outcome = _cli("create", "data-1", "--name", "data-2", "--size", "20", "--zone", "us-central1-a")
    assert outcome.exit_code == 2 and "Name the volume once" in outcome.output
    outcome = _cli("create", "--size", "20", "--zone", "us-central1-a")
    assert outcome.exit_code == 2 and "Name the volume" in outcome.output


def test_the_vms_client_pins_the_site_key_service():
    """The client pins the vms.chutes.ai key service's Ed25519 release key and its kid, the key
    every vms.chutes.ai guest image carries as CHUTES_KEY_VAULT_KEY."""
    assert va.KEY_VAULT_PUBLIC_KEY == "MGtyRgWshFXddJTMff1kz_0JHReJbE3hJzPc3loOd9g"
    assert va.KEY_VAULT_KID == "006ffaac89d77160" == va.kid_of(va.KEY_VAULT_PUBLIC_KEY)
    assert va.pinned("vms") == (va.KEY_VAULT_PUBLIC_KEY, va.KEY_VAULT_KID)
