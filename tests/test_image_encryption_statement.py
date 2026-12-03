"""Encrypted container images: the trust file pins ``workload.image_encryption`` and the runtime
statement check compares the statement's with it (key state ``applied`` for Connect, ``awaiting``
for the image-key check); a plain image carries no ``image_encryption``. Synthetic inputs."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from bare_metal_support import (  # noqa: F401 - the fixture
    JOB_P1,
    PoolPlacement,
    bm_context,
    bm_hardware,
    kit,
    no_cosign_fixture,
)
from chutes.entrypoint import owner_trust
from chutes.entrypoint import runtime_statement_check as check
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    MANIFEST_BYTES,
    Placement,
    as_awaiting,
    attest_fixture,
    awaiting_identity,
    awaiting_statement,
    context,
    failing,
    pass_hardware,
    trust_document,
    write_trust,
)

ENCRYPTION = {
    "scheme": "ocicrypt-jwe/v1",
    "config_digest": "sha256:" + "a" * 64,
    "recipient_spki_sha256": "b" * 64,
}
NOW = datetime(2026, 11, 6, 22, 0, 0, tzinfo=timezone.utc)
ENCRYPTED = pytest.mark.skipif(
    "not __import__('importlib').util.find_spec('chutes_attest') or not "
    "__import__('chutes.entrypoint.runtime_statement_check', fromlist=['x']).attest_reads_image_encryption()",
    reason="needs chutes-attest 0.7.1 or later (workload.image_encryption); a skip is no evidence",
)


def _stated(state="applied", **changes):
    def mutate(value):
        value["workload"]["image_encryption"] = {**ENCRYPTION, "key_state": state, **changes}

    return mutate


def _case(attest, monkeypatch, *, stated=None, pinned=True, purpose=None, website=False,
          token=True, awaiting=False, extra=None, minimal=False, identity_change=None,
          envelope=True):
    """``awaiting``: the statement of a launch awaiting its key (``extra`` changes it), its
    envelope (``envelope``: the agent certificate as the serving certificate) and discovery's
    awaiting identity (``minimal``: the placement generations only; ``identity_change`` changes
    it), in the image-key context (no token)."""
    pass_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    if awaiting:
        evidence = a.evidence(attest, nonce, now=NOW, mutate=awaiting_statement(a, ENCRYPTION, extra))
        if envelope:
            as_awaiting(evidence, a)
        else:
            evidence["instance_id"] = evidence["statement"]["workload"]["instance_id"]
    else:
        evidence = a.evidence(attest, nonce, now=NOW, mutate=stated)
    value = context(a, nonce)
    if awaiting:
        identity = awaiting_identity(a, minimal=minimal)
        if identity_change is not None:
            identity_change(identity)
        value.update(
            placement_identity=identity,
            instance_id=a.config_id,
            serving_spki_sha256=a.agent_spki,
            token_placement_claims=None,
            purpose="image-key",
        )
    if pinned:
        value["owner_trust"]["image_encryption"] = dict(ENCRYPTION)
    if website:
        value["website_record"]["statement_expectations"]["image_encryption"] = (
            dict(ENCRYPTION) if website is True else website
        )
    if purpose is not None:
        value["purpose"] = purpose
    if not token:
        value["token_placement_claims"] = None
    return evidence, value


def _evaluate(evidence, value):
    return asyncio.run(check.evaluate(evidence, value, now=NOW))


def _sub(rows, row, name):
    (found,) = [item for item in rows if item["row"] == row]
    return [item for item in found["checks"] if item["name"] == name]


# --- the rows ----------------------------------------------------------------------------------


@ENCRYPTED
def test_connect_passes_on_the_pinned_image_with_its_key_applied(attest, monkeypatch):
    passed, rows, identity = _evaluate(*_case(attest, monkeypatch, stated=_stated("applied")))
    assert passed is True, failing(rows)
    (sub,) = _sub(rows, "workload", "image_encryption")
    assert sub["status"] == "pass" and "key applied" in sub["detail"]
    assert identity is not None


def test_a_plain_image_has_no_image_encryption_sub_check(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, pinned=False))
    assert passed is True, failing(rows)
    assert _sub(rows, "workload", "image_encryption") == []
    assert _sub(rows, "website_record", "image_encryption") == []


@ENCRYPTED
@pytest.mark.parametrize(
    "stated, pinned, purpose, detail",
    [
        (_stated("awaiting"), True, None, "has not applied your image key yet"),
        (_stated("applied"), True, "image-key", "already applied an image key"),
        (None, True, None, "names a plain image"),
        (_stated("applied"), False, None, "pins a plain image"),
        (_stated("applied", config_digest="sha256:" + "c" * 64), True, None, "differs from your trust file's: config_digest"),
        (_stated("applied", recipient_spki_sha256="d" * 64), True, None, "recipient_spki_sha256"),
    ],
    ids=["awaiting-at-connect", "applied-at-unlock", "plain-statement", "plain-file",
         "other-config", "other-recipient"],
)
def test_any_disagreement_fails_the_workload_row(attest, monkeypatch, stated, pinned, purpose, detail):
    evidence, value = _case(attest, monkeypatch, stated=stated, pinned=pinned, purpose=purpose,
                            token=purpose is None)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert "workload" in failing(rows)
    (sub,) = _sub(rows, "workload", "image_encryption")
    assert sub["status"] == "fail" and detail in sub["detail"]


@ENCRYPTED
@pytest.mark.parametrize("minimal", [False, True], ids=["full-identity", "placement-generations"])
def test_the_image_key_check_passes_the_awaiting_statement(attest, monkeypatch, minimal):
    passed, rows, verified = _evaluate(*_case(attest, monkeypatch, awaiting=True, minimal=minimal))
    assert passed is True, failing(rows)
    (intent,) = [row for row in rows if row["row"] == "intent"]
    assert "awaiting statement" in intent["detail"]
    names = {item["name"] for item in intent["checks"]}
    assert {"awaiting_instance", "awaiting_process", "awaiting_serving_key", "awaiting_e2e_key",
            "awaiting_key_state", "workload_config_id", "code_intent"} <= names
    (token,) = [row for row in rows if row["row"] == "token_placement"]
    assert "no provisioning token" in token["detail"]
    assert verified["config_id"] == "cfg-A" and verified["instance_id"] == "cfg-A"


@ENCRYPTED
def test_a_provisioning_token_in_an_image_key_connection_fails(attest, monkeypatch):
    evidence, value = _case(attest, monkeypatch, awaiting=True)
    value["token_placement_claims"] = Placement("A").claims()
    passed, rows, _ = _evaluate(evidence, value)
    assert failing(rows) == {"token_placement"}


def _instance(value):
    value["workload"]["instance_id"] = "inst-A"


def _process(value):
    value["generation"]["workload_process_incarnation"] = "workload-A"


def _e2e(value):
    value["keys"]["e2e_pubkey"] = "a-key"


def _posture(value):
    value["posture"]["serving_key_is_agent_key"] = False


def _running_key(value):
    value["workload"]["image_encryption"]["key_state"] = "applied"


@ENCRYPTED
@pytest.mark.parametrize(
    "extra, sub, envelope",
    [
        (_instance, "awaiting_instance", True),
        (_process, "awaiting_process", True),
        (_e2e, "awaiting_e2e_key", True),
        (_posture, "awaiting_serving_key", True),
        (_running_key, "awaiting_key_state", True),
    ],
    ids=["instance-not-config", "process-incarnation", "e2e-key", "posture", "key-applied"],
)
def test_only_exactly_the_awaiting_shape_passes(attest, monkeypatch, extra, sub, envelope):
    passed, rows, identity = _evaluate(
        *_case(attest, monkeypatch, awaiting=True, extra=extra, envelope=envelope)
    )
    assert passed is False and identity is None
    assert "intent" in failing(rows)
    (found,) = _sub(rows, "intent", sub)
    assert found["status"] == "fail"


@ENCRYPTED
def test_a_running_statement_fails_the_image_key_check(attest, monkeypatch):
    """A statement with its own serving leaf (a running container) is not the awaiting shape."""
    evidence, value = _case(attest, monkeypatch, stated=_stated("awaiting"), purpose="image-key",
                            token=False)
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False
    (found,) = _sub(rows, "intent", "awaiting_serving_key")
    assert found["status"] == "fail"


@ENCRYPTED
def test_connect_refuses_the_awaiting_statement(attest, monkeypatch):
    evidence, value = _case(attest, monkeypatch, awaiting=True)
    del value["purpose"]
    value["token_placement_claims"] = Placement("A").claims()
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False
    assert {"intent", "workload", "placement"} <= failing(rows)


@ENCRYPTED
def test_an_awaiting_identity_without_its_placement_generation_fails(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(
        attest, monkeypatch, awaiting=True, minimal=True,
        identity_change=lambda identity: identity["generation"].pop("placement_generation"),
    ))
    assert failing(rows) == {"placement"}
    passed, rows, _ = _evaluate(*_case(
        attest, monkeypatch, awaiting=True,
        identity_change=lambda identity: identity["generation"].update(placement_generation=2),
    ))
    assert failing(rows) == {"placement"}
    passed, rows, _ = _evaluate(*_case(
        attest, monkeypatch, awaiting=True,
        identity_change=lambda identity: identity.update(instance_id="inst-A"),
    ))
    assert failing(rows) == {"placement"}


@ENCRYPTED
def test_connect_pins_the_config_digest_in_chutes_attests_intent(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, stated=_stated("applied")))
    assert passed is True, failing(rows)
    names = {item["name"] for item in next(row for row in rows if row["row"] == "intent")["checks"]}
    if "image_config_digest" in __import__("chutes_attest.intent", fromlist=["x"]).VerificationIntent.model_fields:
        assert "image_encryption_intent" in names


@ENCRYPTED
def test_the_websites_record_must_name_the_files_image_when_it_names_one(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, stated=_stated(), website=True))
    assert passed is True, failing(rows)
    (sub,) = _sub(rows, "website_record", "image_encryption")
    assert sub["status"] == "pass"
    other = {**ENCRYPTION, "config_digest": "sha256:" + "e" * 64}
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, stated=_stated(), website=other))
    assert failing(rows) == {"website_record"}


def test_the_websites_record_naming_an_image_the_file_does_not_pin_fails(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, pinned=False, website=True))
    assert failing(rows) == {"website_record"}


# --- the context and the pins --------------------------------------------------------------------


@pytest.mark.parametrize(
    "where, change, message",
    [
        ("pins", {"scheme": "ocicrypt-jwe/v2"}, "scheme must be ocicrypt-jwe/v1"),
        ("pins", {"config_digest": "sha256:XYZ"}, "config_digest must be sha256"),
        ("pins", {"recipient_spki_sha256": "B" * 64}, "recipient_spki_sha256 must be 64"),
        ("pins", {"key_state": "applied"}, "must carry exactly the keys"),
        ("expectations", {"scheme": None}, "scheme must be"),
    ],
)
def test_malformed_image_encryption_is_refused(attest, monkeypatch, where, change, message):
    _, value = _case(attest, monkeypatch, pinned=True, website=True)
    target = (
        value["owner_trust"] if where == "pins" else value["website_record"]["statement_expectations"]
    )
    target["image_encryption"] = {**ENCRYPTION, **change}
    with pytest.raises(ValueError, match=message):
        check.validate_context(value)


def test_the_purpose_is_image_key_only_and_needs_the_pin(attest, monkeypatch):
    _, value = _case(attest, monkeypatch, purpose="connect")
    with pytest.raises(ValueError, match="context.purpose must be image-key"):
        check.validate_context(value)
    _, value = _case(attest, monkeypatch, pinned=False, purpose="image-key")
    with pytest.raises(ValueError, match="needs the trust file's encrypted image pin"):
        check.validate_context(value)
    _, value = _case(attest, monkeypatch, purpose="image-key")
    check.validate_context(value)


def test_a_plain_context_carries_no_image_encryption(attest, monkeypatch):
    _, value = _case(attest, monkeypatch, pinned=False)
    assert "purpose" not in value and "image_encryption" not in value["owner_trust"]
    check.validate_context(value)
    value["image_encryption"] = dict(ENCRYPTION)
    with pytest.raises(ValueError, match="must carry exactly the keys"):
        check.validate_context(value)


# --- bare metal ------------------------------------------------------------------------------------


@ENCRYPTED
@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("state, purpose, passes", [
    ("applied", None, True), ("awaiting", None, False), ("awaiting", "image-key", True),
])
def test_the_bare_metal_check_compares_the_same_way(attest, monkeypatch, state, purpose, passes):
    bm_hardware(monkeypatch, attest)
    receipt_kit = kit()
    receipt = receipt_kit.receipt()
    a = PoolPlacement("A", job_id=JOB_P1)
    nonce = secrets.token_hex(32)
    mutate = awaiting_statement(a, ENCRYPTION) if purpose else _stated(state)
    evidence = a.evidence(attest, nonce, receipt_id=receipt["receipt_id"], mutate=mutate)
    value = bm_context(a, nonce, receipt_kit)
    value["owner_trust"]["image_encryption"] = dict(ENCRYPTION)
    if purpose:
        as_awaiting(evidence, a)
        value.update(
            purpose=purpose,
            token_placement_claims=None,
            placement_identity=awaiting_identity(a),
            instance_id=a.config_id,
            serving_spki_sha256=a.agent_spki,
        )
    passed, rows, _ = asyncio.run(check.evaluate(evidence, value, now=datetime.now(timezone.utc)))
    assert passed is passes, failing(rows)
    if not passes:
        # Where chutes-attest's intent carries the config digest, its image_encryption_intent
        # check fails the intent row too.
        assert {"workload"} <= failing(rows) <= {"workload", "intent"}


@ENCRYPTED
@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("purpose", ["image-key", None])
def test_the_bare_metal_image_key_check_hands_on_the_signed_certificate_digest(
    attest, monkeypatch, purpose
):
    """No signature covers the envelope's ``agent_certificate``, so a passed
    image-key check hands on, beside it, the digest the signed statement names for it (the key's
    TLS pin is built only from a certificate with that digest). Connect's check hands on neither."""
    bm_hardware(monkeypatch, attest)
    receipt_kit = kit()
    a = PoolPlacement("A", job_id=JOB_P1)
    value = bm_context(a, secrets.token_hex(32), receipt_kit)
    value["owner_trust"]["image_encryption"] = dict(ENCRYPTION)
    if purpose:
        value.update(
            purpose=purpose,
            token_placement_claims=None,
            placement_identity=awaiting_identity(a),
            instance_id=a.config_id,
            serving_spki_sha256=a.agent_spki,
        )
    relayed = []

    def fetch(job_id, nonce, **named):
        assert named == ({"purpose": purpose} if purpose else {})
        mutate = awaiting_statement(a, ENCRYPTION) if purpose else _stated("applied")
        evidence = a.evidence(
            attest, nonce, receipt_id=receipt_kit.receipt()["receipt_id"], mutate=mutate
        )
        relayed.append(as_awaiting(evidence, a) if purpose else evidence)
        return relayed[-1]

    monkeypatch.setattr(auth, "fetch_runtime_evidence", fetch)
    inputs = {name: copy.deepcopy(item) for name, item in value.items() if name not in (
        "schema", "cert_spki_sha256", "manifest_bytes",
    )}
    check.check_bare_metal_or_exit(
        inputs,
        manifest=SimpleNamespace(provider="bare-metal", tee_type="sev-snp"),
        manifest_bytes=base64.b64decode(value["manifest_bytes"]),
        cert_spki_sha256=value["cert_spki_sha256"],
        expected_gcp_identity=None,
        model_a_identity=None,
    )
    (evidence,) = relayed
    if purpose:
        digest = hashlib.sha256(a.agent_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        assert evidence["statement"]["keys"]["serving_certificate_sha256"] == digest
        assert inputs["agent_certificate_sha256"] == digest
        assert inputs["agent_certificate"] == a.pem(a.agent_cert)
    else:
        assert "agent_certificate" not in inputs and "agent_certificate_sha256" not in inputs


# --- the trust file ----------------------------------------------------------------------------


def _trust(tmp_path, workload_change=None):
    publisher = ed25519.Ed25519PrivateKey.generate()
    value = trust_document(manifest=MANIFEST_BYTES, publisher=publisher)
    if workload_change is not None:
        workload_change(value["workload"])
    path = tmp_path / "trust" / "file.json"
    write_trust(path, value)
    return path


def test_the_trust_file_pins_the_encrypted_image_and_the_pins_carry_it(tmp_path):
    plain = owner_trust.load(_trust(tmp_path))
    assert owner_trust.image_encryption(plain) is None
    assert "image_encryption" not in owner_trust.pins(plain)
    assert not any("encrypted" in line for line in owner_trust.show_lines(plain))
    encrypted = owner_trust.load(
        _trust(tmp_path, lambda workload: workload.update(image_encryption=dict(ENCRYPTION)))
    )
    assert owner_trust.image_encryption(encrypted) == ENCRYPTION
    pins = owner_trust.pins(encrypted)
    assert pins["image_encryption"] == ENCRYPTION
    check.validate_owner_trust_pins(pins)
    assert any(
        line.strip().startswith("Image: encrypted (ocicrypt-jwe/v1)")
        and ENCRYPTION["config_digest"] in line
        for line in owner_trust.show_lines(encrypted)
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda w: w.update(image_encryption=None),
        lambda w: w.update(image_encryption={**ENCRYPTION, "key_state": "applied"}),
        lambda w: w.update(image_encryption={**ENCRYPTION, "scheme": "other"}),
        lambda w: w.update(image_encryption={**ENCRYPTION, "config_digest": "a" * 64}),
    ],
    ids=["null", "extra-key", "other-scheme", "bare-digest"],
)
def test_a_malformed_pin_makes_the_trust_file_invalid(tmp_path, change):
    with pytest.raises(owner_trust.TrustFileRefusal) as caught:
        owner_trust.load(_trust(tmp_path, change))
    assert caught.value.code == "trust_file_invalid"


def test_the_websites_trust_record_carries_the_pin_into_the_file():
    record = {
        "schema": owner_trust.RECORD_SCHEMA,
        "review_id": "55555555-5555-4555-8555-555555555551",
        "job_id": "66666666-6666-4666-8666-666666666661",
        "reviewed_at": 1.0,
        "expires_at": 2.0,
        "artifact_digest": "a" * 64,
        "owner": "44444444-4444-4444-8444-444444444444",
        "offer": {"id": "o", "policy_sha256": "b" * 64, "zone": "z",
                  "provider_identity_assurance": "google-ak", "image": "i", "image_version": "v"},
        "workload": {"source": "created", "chute_id": None, "chute_version": None,
                     "image_id": "img", "container_manifest_digest": "sha256:" + "d" * 64,
                     "code_sha256": "c" * 64, "image_encryption": dict(ENCRYPTION)},
        "platform": {"provider": "gcp", "tee_type": "sev-snp", "deployment_model": "model-a",
                     "release_id": "r", "image_sha256": "e" * 64, "measurement_name": "m"},
    }
    owner_trust.validate_record(copy.deepcopy(record))
    built = owner_trust.build(record=record, selector={}, raw_manifest=b"{}", signature="s",
                              key="k", catalog={}, profile="vms", origin="https://vms.chutes.ai",
                              saved_at=1.0)
    assert built["workload"]["image_encryption"] == ENCRYPTION


# --- the live check's floor ------------------------------------------------------------------------


def test_an_old_chutes_attest_refuses_before_the_fetch(monkeypatch, capsys):
    import typer

    monkeypatch.setattr(check, "attest_reads_image_encryption", lambda: False)
    with pytest.raises(typer.Exit) as caught:
        check._require_image_reader({"image_encryption": dict(ENCRYPTION)})
    assert caught.value.exit_code == 1
    assert "chutes-attest 0.7.1 or later" in capsys.readouterr().err
    check._require_image_reader({})  # a plain image needs nothing


@ENCRYPTED
def test_the_installed_chutes_attest_reads_the_field_absent_never_null(attest):
    from chutes_attest.statement import Workload

    assert check.attest_reads_image_encryption()
    fields = {
        "kind": "job", "config_id": "c", "instance_id": "i", "chute_id": "h", "owner": "o",
        "container_manifest_digest": "sha256:" + "d" * 64, "code_sha256": "c" * 64,
        "validator_ss58": "v", "container_repository": "r",
    }
    assert "image_encryption" not in Workload.model_validate(fields).model_dump(mode="json")
    with pytest.raises(ValueError):
        Workload.model_validate({**fields, "image_encryption": None})
    value = Workload.model_validate({**fields, "image_encryption": {**ENCRYPTION, "key_state": "awaiting"}})
    assert check.statement_image_encryption(value) == {**ENCRYPTION, "key_state": "awaiting"}
    assert json.loads(value.model_dump_json())["image_encryption"]["key_state"] == "awaiting"


@ENCRYPTED
@pytest.mark.parametrize(
    "version, reads",
    [
        ("0.7.0", False),  # the version string 0.7.0 names two different builds
        ("0.6.9", False),
        ("0.7.1rc1", False),
        ("0.7.1.dev3", False),
        ("0.7.1", True),
        ("0.7.1+test.1.4", True),
        ("0.7.2", True),
        ("0.8.0", True),
        (None, False),
    ],
)
def test_an_encrypted_image_needs_chutes_attest_0_7_1(monkeypatch, capsys, version, reads):
    import chutes_attest
    import typer

    if version is None:
        monkeypatch.delattr(chutes_attest, "__version__")
    else:
        monkeypatch.setattr(chutes_attest, "__version__", version)
    assert check.IMAGE_ATTEST_MIN_VERSION == (0, 7, 1)
    assert check.attest_reads_image_encryption() is reads
    if reads:
        check._require_image_reader({"image_encryption": dict(ENCRYPTION)})
    else:
        with pytest.raises(typer.Exit):
            check._require_image_reader({"image_encryption": dict(ENCRYPTION)})
        assert "chutes-attest 0.7.1 or later" in capsys.readouterr().err
