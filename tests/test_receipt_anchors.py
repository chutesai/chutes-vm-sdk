"""The receipt anchors built into the client (``receipt_anchors``) and the receipt verification
under them (chutes-attest 0.3.0's ``verify_receipt``, the provenance records verified in-process; no
cosign anywhere: every test here runs with no cosign on PATH)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from bare_metal_support import (
    NAME_4,
    ReceiptKit,
    kit,
    no_cosign_fixture,  # noqa: F401 - the fixture
    pem,
    spki,
    sha256,
)
from chutes.entrypoint import receipt_anchors
from runtime_statement_support import attest_fixture  # noqa: F401 - the fixture

pytestmark = pytest.mark.usefixtures("no_cosign")

# The vms site's policy: every requirement, no waiver.
STRICT = {
    "require_transparency": True,
    "require_hardware_qualified": True,
    "require_reproduced": True,
    "require_active_release": False,
    "accepted_advisory_ids": [],
    "min_image_version": None,
    "allow_dev_identity": False,
}


# --- the anchors file ------------------------------------------------------------------------


def test_policy_per_profile():
    assert receipt_anchors.policy_for("vms") == STRICT
    # A copy: changing it changes no later read.
    receipt_anchors.policy_for("vms")["allow_dev_identity"] = True
    assert receipt_anchors.policy_for("vms")["allow_dev_identity"] is False
    for profile in ("other-site", "", "native"):
        with pytest.raises(ValueError, match="no release-receipt anchors"):
            receipt_anchors.policy_for(profile)


def test_a_wrong_environment_and_a_policy_with_waivers_are_refused():
    receipt_anchors.validate_anchors(kit().anchors(**STRICT), "vms")
    value = kit().anchors()
    with pytest.raises(ValueError, match="not other-site"):
        receipt_anchors.validate_anchors(value, "other-site")
    strict = kit().anchors(
        environment="other-site",
        require_transparency=True,
        require_hardware_qualified=True,
        require_reproduced=True,
        allow_dev_identity=False,
    )
    receipt_anchors.validate_anchors(strict, "other-site")
    for flag, item in (
        ("require_transparency", False),
        ("require_hardware_qualified", False),
        ("require_reproduced", False),
        ("allow_dev_identity", True),
    ):
        loose = copy.deepcopy(strict)
        loose["policy"][flag] = item
        with pytest.raises(ValueError, match="receipt anchors' policy may not carry waivers"):
            receipt_anchors.validate_anchors(loose, "other-site")
        with pytest.raises(ValueError, match="receipt anchors' policy may not carry waivers"):
            receipt_anchors.validate_anchors({**loose, "environment": "vms"}, "vms")


def _blocks(value):
    yield "top", value
    yield "receipt_public_keys[0]", value["receipt_public_keys"][0]
    yield "provenance_public_key", value["provenance_public_key"]
    yield "l0_publisher_registry", value["l0_publisher_registry"]
    yield "l0_publisher_registry.keys[0]", value["l0_publisher_registry"]["keys"][0]
    yield "policy", value["policy"]


@pytest.mark.parametrize("block", [name for name, _ in _blocks(kit().anchors())])
@pytest.mark.parametrize("change", ["extra", "missing"])
def test_the_anchors_schema_is_closed(block, change):
    value = kit().anchors(**STRICT)
    receipt_anchors.validate_anchors(copy.deepcopy(value), "vms")
    target = dict(_blocks(value))[block]
    if change == "extra":
        target["extra"] = 1
    else:
        target.pop(sorted(target)[0])
    with pytest.raises(ValueError):
        receipt_anchors.validate_anchors(value, "vms")


@pytest.mark.parametrize(
    "path,value",
    [
        ("schema", "chutes.receipt-anchors.v2"),
        ("policy.require_transparency", 0),
        ("policy.allow_dev_identity", "yes"),
        ("policy.accepted_advisory_ids", ["dup", "dup"]),
        ("policy.min_image_version", 1),
        ("l0_publisher_registry.version", True),
        ("l0_publisher_registry.schema", "other"),
        ("provenance_public_key.pem_sha256", "A" * 64),
    ],
)
def test_anchors_types_are_strict(path, value):
    document = kit().anchors(**STRICT)
    receipt_anchors.validate_anchors(copy.deepcopy(document), "vms")
    target = document
    *parents, name = path.split(".")
    for parent in parents:
        target = target[parent]
    target[name] = value
    with pytest.raises(ValueError):
        receipt_anchors.validate_anchors(document, "vms")


@pytest.mark.parametrize(
    "key",
    [
        ec.generate_private_key(ec.SECP384R1()),
        ed25519.Ed25519PrivateKey.generate(),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ],
    ids=["P-384", "Ed25519", "RSA"],
)
def test_a_provenance_key_that_is_not_p256_is_refused(key, attest):
    """The in-process verifier accepts only ECDSA P-256: the anchors loader refuses any
    other provenance key, and so does verify() for a block naming one (the receipt row's
    failure)."""
    value = kit().anchors()
    text = pem(key.public_key())
    value["provenance_public_key"] = {
        "spki_sha256": spki(key.public_key()),
        "pem_sha256": sha256(text),
        "pem": text,
    }
    with pytest.raises(ValueError, match="not an ECDSA P-256 public key"):
        receipt_anchors.validate_anchors(value, "vms")
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(kit().receipt(), value, value["policy"])
    assert refused.value.check == "receipt_anchors"


def test_a_receipt_key_that_is_not_ed25519_or_whose_id_differs_is_refused():
    value = kit().anchors()
    other = ec.generate_private_key(ec.SECP256R1())
    value["receipt_public_keys"] = [{"key_id": spki(other.public_key()), "pem": pem(other.public_key())}]
    with pytest.raises(ValueError, match="not an Ed25519 public key"):
        receipt_anchors.validate_anchors(value, "vms")
    value = kit().anchors()
    value["receipt_public_keys"][0]["key_id"] = "0" * 64
    with pytest.raises(ValueError, match="key_id is not its key's SPKI sha256"):
        receipt_anchors.validate_anchors(value, "vms")


def test_load_anchors_reads_at_most_64_kib_and_only_json(monkeypatch, tmp_path):
    path = tmp_path / "anchors.json"
    monkeypatch.setattr(receipt_anchors, "anchors_path", lambda profile: path)
    path.write_bytes(b"{" + b" " * (64 * 1024) + b"}")
    with pytest.raises(ValueError, match="exceeds"):
        receipt_anchors.load_anchors("vms")
    path.write_bytes(b'{"schema": NaN}')
    with pytest.raises(ValueError, match="not JSON"):
        receipt_anchors.load_anchors("vms")


# --- verification under the anchors ------------------------------------------------------------


def test_the_kit_receipt_verifies_with_the_three_waivers_and_no_cosign(attest):
    import chutes_attest.receipt as attest_receipt

    receipt_kit = kit()
    anchors = receipt_kit.anchors()
    receipt = receipt_kit.receipt()
    document = receipt["document"]
    # The kit's shape: mode none, predicted-only, not reproduced, a development build.
    assert receipt["transparency"] == {"mode": "none", "entries": []}
    assert document["qualification"]["status"] == "predicted-only"
    assert document["reproduction"] == {"matched": False, "records": []}
    chute = json.loads(document["provenance"][0]["payload"])
    assert chute["role"] == "chute" and chute["build_identity"]["dev_identity"] is True
    result = receipt_anchors.verify(receipt, anchors, anchors["policy"])
    assert result["checks"] == {
        "receipt_digest": "passed",
        "receipt_provenance_signature": "passed",
        "receipt_reproduction_signature": "passed",
        "receipt_qualification_signature": "passed",
        "receipt_l0_signature": "passed",
        "receipt_envelope_signature": "passed",
        "receipt_transparency": "skipped",
        "receipt_posture": "passed",
        "receipt_provenance_inprocess": "passed",
    }
    assert sorted(result["verified_payload_sha256"]) == sorted(
        entry["payload_sha256"] for entry in document["provenance"]
    )
    # Mode none: no transparency checkpoint was verified (test_receipt_log has the chain mode).
    assert set(result) == {"checks", "verified_payload_sha256", "checkpoint"}
    assert result["checkpoint"] is None
    assert attest_receipt.subprocess is subprocess


def test_the_receipt_id_is_chutes_attest_s_content_address(attest):
    from chutes_attest.receipt import canonical_bytes

    document = kit().receipt()["document"]
    assert receipt_anchors.receipt_digest(document) == hashlib.sha256(
        canonical_bytes(document)
    ).hexdigest()
    assert receipt_anchors.receipt_digest(document) == kit().receipt()["receipt_id"]


def test_transparency_required_or_removed_fails_verify_receipt(attest):
    receipt_kit = kit()
    anchors = receipt_kit.anchors()
    receipt = receipt_kit.receipt()
    strict = {**anchors["policy"], "require_transparency": True}
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(receipt, anchors, strict)
    assert refused.value.check == "receipt_transparency"
    assert "require_transparency: false waives it" in refused.value.detail
    removed = {key: item for key, item in receipt.items() if key != "transparency"}
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(removed, anchors, anchors["policy"])
    assert refused.value.check == "receipt_shape"


def _statement(receipt, measurement=NAME_4):
    document = receipt["document"]
    chute = next(row for row in document["artifacts"] if row["role"] == "chute")
    return {
        "platform": {
            "release_id": document["release_id"],
            "image_sha256": chute["sha256"],
            "image_version": chute["version"],
            "measurement_name": measurement,
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "release_target_sha256": None,
        }
    }


@pytest.mark.parametrize(
    "flag,refusal",
    [
        ("require_hardware_qualified", "hardware qualification is required"),
        ("require_reproduced", "independent reproduction is required"),
    ],
)
def test_qualification_or_reproduction_required_fails_select_receipt(attest, flag, refusal):
    """verify_receipt takes only the transparency flag; qualification and reproduction are
    enforced by selection, where the three waivers let the kit's shape through."""
    from types import SimpleNamespace

    from chutes_attest.intent import select_receipt
    from chutes_attest.receipt import ReceiptVerificationError

    receipt = kit().receipt()
    intent = dict(
        receipt_ids=[receipt["receipt_id"]],
        providers_allowed=["bare-metal"],
        require_hardware_qualified=False,
        require_reproduced=False,
        release_target_sha256=None,
    )
    chosen = select_receipt(
        [receipt], _statement(receipt), SimpleNamespace(**intent), receipt["receipt_id"]
    )
    assert chosen.receipt_id == receipt["receipt_id"]
    with pytest.raises(ReceiptVerificationError, match=refusal):
        select_receipt(
            [receipt],
            _statement(receipt),
            SimpleNamespace(**{**intent, flag: True}),
            receipt["receipt_id"],
        )
    with pytest.raises(ReceiptVerificationError, match="expected one"):
        select_receipt([receipt], _statement(receipt), SimpleNamespace(**intent), "e" * 64)


@pytest.mark.parametrize(
    "case,check",
    [
        ("another receipt key", "receipt_envelope_signature"),
        ("envelope signature zeroed", "receipt_envelope_signature"),
        ("provenance key of another kit", "receipt_provenance_signature"),
        ("L0 registry without the key", "receipt_l0_signature"),
        ("document changed, id kept", "receipt_digest"),
    ],
)
def test_receipts_that_do_not_verify_under_the_anchors(attest, case, check):
    import base64

    import chutes_attest.receipt as attest_receipt

    receipt_kit, other = kit(), ReceiptKit()
    anchors, receipt = receipt_kit.anchors(), receipt_kit.receipt()
    if case == "another receipt key":
        anchors["receipt_public_keys"] = other.anchors()["receipt_public_keys"]
    elif case == "envelope signature zeroed":
        receipt["receipt_signature"]["signature"] = base64.b64encode(bytes(64)).decode()
    elif case == "provenance key of another kit":
        anchors["provenance_public_key"] = other.anchors()["provenance_public_key"]
    elif case == "L0 registry without the key":
        anchors["l0_publisher_registry"] = other.registry()
    else:
        receipt["document"]["l0"]["generation"] = 18
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(receipt, anchors, anchors["policy"])
    assert refused.value.check == check, refused.value
    assert "cosign" not in str(refused.value)
    assert attest_receipt.subprocess is subprocess


def test_a_record_the_in_process_verifier_refuses_reads_as_the_in_process_verifier(attest):
    """A refusal's detail is chutes-attest's message with "offline cosign" read as the
    in-process provenance verifier, plus the verifier's reason."""
    receipt_kit, other = kit(), ReceiptKit()
    receipt = receipt_kit.receipt()
    anchors = receipt_kit.anchors()
    receipt["document"]["provenance"][1]["signature"] = other.sign_record(
        receipt["document"]["provenance"][1]["payload"]
    )
    receipt = receipt_kit.envelope(receipt["document"])
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(receipt, anchors, anchors["policy"])
    assert refused.value.check == "receipt_provenance_signature"
    assert refused.value.detail == (
        "the in-process provenance verifier rejected the signed payload (the signature does not "
        "verify under the provenance key (ECDSA P-256, SHA-256))"
    )
