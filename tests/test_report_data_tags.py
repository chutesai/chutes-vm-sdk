"""The SDK's byte-identical copy of the report_data tag table and its vector fixture."""

import json
from pathlib import Path

import pytest

from chutes.util import report_data_tags as tags

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "report_data_tags_v1.json"


def _fixture() -> dict:
    return json.loads(_FIXTURE.read_text(encoding="ascii"))


def test_module_matches_fixture():
    """Every vector of the shared fixture recomputes from this tree's copy of the table."""
    fixture = _fixture()
    assert fixture["version"] == tags.REPORT_DATA_TAG_VERSION == 1
    assert (
        fixture["grammar"] == tags.TAG_GRAMMAR == "chutes-report-data/{protocol}-v1\0"
    )
    assert fixture["label_grammar"] == tags.TAG_LABEL_GRAMMAR
    assert fixture["signature_domain_grammar"] == tags.SIGNATURE_DOMAIN_GRAMMAR
    assert fixture["protocols"] == list(tags.PROTOCOLS)
    assert set(fixture["applied"]) == tags.APPLIED
    assert set(fixture["defined"]) == tags.DEFINED
    assert set(fixture["reserved"]) == tags.RESERVED
    assert {
        name: value.encode("ascii") for name, value in fixture["legacy_tags"].items()
    } == (tags.LEGACY_TAGS)
    assert fixture["vectors"], "fixture carries no vectors"
    seen = set()
    for vector in fixture["vectors"]:
        protocol = vector["protocol"]
        assert tags.tag(protocol).decode("ascii") == vector["tag"]
        assert tags.tag_label(protocol) == vector["label"]
        assert vector["tag"] == vector["label"] + "\0"
        slot = tags.report_data_nonce(
            protocol, vector["nonce"], vector["commitment_sha256"]
        )
        assert slot == vector["slot"], protocol
        seen.add((protocol, vector["commitment_sha256"]))
    assert {protocol for protocol, _ in seen} == set(tags.PROTOCOLS)
    slots = [vector["slot"] for vector in fixture["vectors"]]
    assert len(set(slots)) == len(slots), "two vectors share a slot"


def test_public_quote_slot_never_satisfies_runtime_or_registration_slot():
    """A network-reachable quote route asked to quote an internal slot (or the original nonce)
    never produces that slot.
    """
    fixture = _fixture()
    negatives = fixture["negatives"]
    assert {negative["protocol"] for negative in negatives} == set(tags.PROTOCOLS) - {
        "public-quote"
    }
    for negative in negatives:
        public_slot = tags.report_data_nonce(
            "public-quote", negative["public_slot_for"]
        )
        assert public_slot == negative["public_slot"]
        assert public_slot != negative["internal_slot"]
    for vector in fixture["vectors"]:
        if vector["protocol"] == "public-quote":
            continue
        assert tags.report_data_nonce("public-quote", vector["nonce"]) != vector["slot"]
        assert tags.report_data_nonce("public-quote", vector["slot"]) != vector["slot"]
        if vector["commitment_sha256"] is not None:
            assert (
                tags.report_data_nonce(
                    "public-quote", vector["nonce"], vector["commitment_sha256"]
                )
                != vector["slot"]
            )


def test_tag_table_is_fixed_and_disjoint():
    values = [tags.tag(protocol) for protocol in tags.PROTOCOLS]
    assert len(set(values)) == len(values)
    for value in values:
        assert value.endswith(b"\0") and value.startswith(b"chutes-report-data/")
        assert value not in tags.LEGACY_TAGS.values()
    assert tags.APPLIED | tags.DEFINED | tags.RESERVED == set(tags.PROTOCOLS)
    assert not (tags.APPLIED & tags.DEFINED) and not (tags.APPLIED & tags.RESERVED)
    assert tags.APPLIED == {
        "public-quote",
        "runtime-cpu",
        "runtime-gpu",
        "registration",
        "luks",
        "provision",
        "storage-key",
        "runtime-statement",
        "custody-release",  # tagged custody proofs only
    }
    # Every defined protocol is applied; the set keeps its name (empty).
    assert tags.DEFINED == frozenset()
    # The retired E2E-binding construction is reserved, its tag bytes kept.
    assert "e2e-binding" in tags.RESERVED and "e2e-binding" in tags.PROTOCOLS
    assert (
        tags.PUBLIC_QUOTE_TAG
        == tags.tag("public-quote")
        == b"chutes-report-data/public-quote-v1\0"
    )
    assert tags.LEGACY_TAGS == {
        "runtime-nvidia": b"chutes-runtime-nvidia-v1\0",
        "gpu-owner": b"chutes-gpu-owner-v1\0",
    }
    assert tags.SIGNATURE_DOMAIN_GRAMMAR == "chutes-sig-v1\0{protocol}\0"
    assert tags.signature_domain("example") == b"chutes-sig-v1\0example\0"


def test_inputs_are_validated():
    nonce = "0" * 64
    with pytest.raises(KeyError):
        tags.tag("not-a-protocol")
    with pytest.raises(KeyError):
        tags.tag_label("not-a-protocol")
    with pytest.raises(KeyError):
        tags.report_data_nonce("not-a-protocol", nonce)
    for bad in ("0" * 63, "0" * 65, "A" * 64, "g" * 64, "", None):
        with pytest.raises(ValueError):
            tags.report_data_nonce("runtime-cpu", bad)
        if bad is not None:  # None means "no commitment", a valid construction
            with pytest.raises(ValueError):
                tags.report_data_nonce("registration", nonce, bad)
    with pytest.raises(ValueError):
        tags.signature_domain("Not Kebab")
    assert tags.report_data_nonce("runtime-cpu", nonce) != tags.report_data_nonce(
        "runtime-cpu", nonce, "1" * 64
    )


# --- e2e-binding: the construction is retired; its tag bytes stay registered ---------------------


def test_vectors_match_fixture():
    """The e2e-binding vector: report_data_nonce("e2e-binding", nonce, sha256(e2e_pubkey))."""
    import hashlib

    fixture = _fixture()
    vector = next(
        item
        for item in fixture["vectors"]
        if item["protocol"] == "e2e-binding" and item["commitment_sha256"] is not None
    )
    assert vector["tag"] == "chutes-report-data/e2e-binding-v1\0"
    assert (
        tags.report_data_nonce(
            "e2e-binding", vector["nonce"], vector["commitment_sha256"]
        )
        == vector["slot"]
    )
    nonce = "a" * 64
    pubkey = "dGVzdF9lMmVfcHVia2V5"
    digest = hashlib.sha256(pubkey.encode()).hexdigest()
    slot = tags.report_data_nonce("e2e-binding", nonce, digest)
    assert (
        slot
        == hashlib.sha256(
            b"chutes-report-data/e2e-binding-v1\0"
            + bytes.fromhex(nonce)
            + bytes.fromhex(digest)
        ).hexdigest()
    )
    # Never the pre-tag form, never a public-route slot.
    assert slot != hashlib.sha256((nonce + pubkey).encode()).hexdigest()
    assert slot != tags.report_data_nonce("public-quote", nonce)


def test_verify_py_derives_no_report_data_slot():
    """verify.py holds no producer of the retired e2e-binding construction: it imports no
    report_data helper, derives no slot and asks the guest-local /server/attest for nothing."""
    import re

    verify = Path(__file__).resolve().parents[1] / "chutes" / "entrypoint" / "verify.py"
    raw = verify.read_text(encoding="utf-8")
    for needle in (
        "report_data_nonce",
        "report_data_tags",
        "e2e-binding",
        "/server/attest",
        "TeeEvidenceService",
        "_e2e_pubkey",
    ):
        assert needle not in raw, needle
    assert "sha256((nonce+" not in re.sub(r"\s+", "", raw)
