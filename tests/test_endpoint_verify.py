"""The endpoint check (``chutes.endpoint.verify.evaluate_endpoint``): Connect's runtime-statement
rows over the relayed evidence, against an endpoint trust file and the endpoint listing.

chutes-attest's statement, intent, delegation, identity-token and receipt code are real
(``attest``); its ``hardware_checks`` is replaced (``pass_hardware``, ``tdx_hardware``,
``bm_hardware``): the AMD, Intel and Google roots need real evidence and the network."""

import asyncio
import copy
import secrets
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from bare_metal_support import (  # noqa: E402
    PoolPlacement,
    bm_hardware,
    install_anchors,
    kit,
    trust_document as pool_trust_document,
)
from chutes.endpoint import trust as endpoint_trust  # noqa: E402
from chutes.endpoint import verify  # noqa: E402
from endpoint_support import (  # noqa: E402
    CALLER,
    ENDPOINT_ID,
    LISTED_GCP_IDENTITY,
    OTHER_CALLER,
    PUBLISHER,
    Instance,
    endpoint_document,
    endpoint_trust_object,
    gcp_deployment,
    isolation_statement,
)
from runtime_statement_support import (  # noqa: E402, F401 - attest_fixture registers "attest"
    CHUTE_ID,
    DEV_FLAG,
    DIGEST,
    IDENTITY,
    OWNER,
    attest_fixture,
    failing,
    pass_hardware,
    tdx_hardware,
)

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _run(evidence, context, now=NOW):
    return asyncio.run(verify.evaluate_endpoint(evidence, context, now=now))


def _case(
    attest, tee="sev-snp", *, trust=None, instance=None, entry_changes=None, **evidence_options
):
    instance = instance or Instance(tee)
    trust = trust or endpoint_trust_object(endpoint_document(gcp_deployment(tee)))
    nonce = secrets.token_hex(32)
    entry = instance.entry(**(entry_changes or {}))
    context = verify.build_context(trust, entry, nonce)
    return instance.evidence(attest, nonce, now=NOW, **evidence_options), context


def _row(rows, name):
    return next(row for row in rows if row["row"] == name)


def _sub(row, name):
    return next(check for check in row["checks"] if check["name"] == name)


# --- passing checks --------------------------------------------------------------------------------


def test_gcp_snp_endpoint_passes_every_row_in_order(attest, monkeypatch):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    evidence, context = _case(attest)
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    assert [row["row"] for row in rows] == list(verify.ROWS_GCP_SNP)
    # The hardware rows run with the listing's GCE identity (the validator's five names), as
    # Connect's run with the website's.
    assert context["gcp_identity"] == LISTED_GCP_IDENTITY and context["model_a_identity"] is None
    assert calls == [
        {
            "allow_advisories": False,
            "timeout": 30,
            "gcp_identity": LISTED_GCP_IDENTITY,
            "now": int(NOW.timestamp()),
        }
    ]
    intent = _row(rows, "intent")
    assert {
        "serving_key",
        "serving_key_intent",
        "e2e_key_intent",
        "workload_owner",
        "workload_chute_id",
        "workload_instance_id",
        "statement_posture",
        "agent_private_key",
    } <= {check["name"] for check in intent["checks"] if check["status"] == "pass"}
    workload = _row(rows, "workload")
    assert [check["name"] for check in workload["checks"]] == [
        "owner",
        "chute_id",
        "kind",
        "job_id",
        "container_manifest_digest",
        "code_sha256",
    ]
    assert "not pinned" in _sub(workload, "job_id")["detail"]


def test_gcp_tdx_endpoint_passes_with_google_provenance(attest, monkeypatch):
    calls = []
    tdx_hardware(monkeypatch, attest, calls=calls)
    evidence, context = _case(attest, "tdx")
    assert context["gcp_identity"] is None and context["model_a_identity"].count(".") == 2
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    assert [row["row"] for row in rows] == list(verify.ROWS_GCP_TDX)
    # Google's provenance of the instance the validator-signed token names.
    assert calls[0]["kwargs"]["gcp_tdx_identity"]["instance_id"] == "4000000000000000001"
    assert _row(rows, "provider_root")["status"] == "pass"


def test_bare_metal_endpoint_passes_with_the_release_receipt(attest, monkeypatch, tmp_path):
    receipt_kit = kit()
    install_anchors(monkeypatch, tmp_path, receipt_kit)
    bm_hardware(monkeypatch, attest)
    deployment = pool_trust_document(receipt_kit, publisher=PUBLISHER)
    trust = endpoint_trust_object(endpoint_document(deployment))
    receipt = receipt_kit.receipt()
    instance = Instance("bare-metal", placement=PoolPlacement("A"))
    instance.evidence_options = {"receipt_id": receipt["receipt_id"]}
    evidence, context = _case(attest, trust=trust, instance=instance)
    assert context["gcp_identity"] is None and context["model_a_identity"] is None
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    assert [row["row"] for row in rows] == list(verify.ROWS_BARE_METAL)
    assert _row(rows, "receipt")["status"] == "pass"


# --- refusals ---------------------------------------------------------------------------------------


REFUSALS = {
    # name: (statement change, listing change, pins change, failing rows)
    "owner": (
        lambda v: v["workload"].update(owner="99999999-9999-4999-8999-999999999999"),
        {},
        None,
        {"workload", "intent"},
    ),
    "chute": (
        lambda v: v["workload"].update(chute_id="88888888-8888-4888-8888-888888888888"),
        {},
        None,
        {"workload", "intent"},
    ),
    # A chute's statement states no endpoint isolation (the field belongs to a job's only).
    "kind": (
        lambda v: (v["workload"].update(kind="chute"), v["workload"].pop("endpoint_isolation")),
        {},
        None,
        {"workload", "isolation"},
    ),
    "e2e_key": (None, {"e2e_pubkey": Instance().e2e_pubkey}, None, {"listing", "intent"}),
    "no_e2e_key": (lambda v: v["keys"].update(e2e_pubkey=None), {}, None, {"listing", "intent"}),
    "serving_spki": (None, {"serving_spki_sha256": "e" * 64}, None, {"listing", "intent"}),
    "instance": (None, {"instance_id": "inst-other"}, None, {"listing", "intent"}),
    "digest": (None, {}, {"image_digests": ["sha256:" + "0" * 64]}, {"workload"}),
    "code": (None, {}, {"code_sha256s": ["0" * 64]}, {"workload"}),
    "debug": (lambda v: v["posture"].update(debug_attribute=True), {}, None, {"posture", "intent"}),
}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_a_statement_that_differs_from_the_trust_file_or_the_listing_fails(
    attest, monkeypatch, name
):
    change, listing, pins, expected = REFUSALS[name]
    pass_hardware(monkeypatch, attest)
    instance = Instance()
    instance.mutate = change
    value = endpoint_document(gcp_deployment())
    if pins is not None:
        # A pin the record's digest is not in cannot be saved; the check refuses it all the same.
        value["pins"].update(pins)
        trust = endpoint_trust.EndpointTrust("/x", b"{}", value)
    else:
        trust = endpoint_trust_object(value)
    evidence, context = _case(attest, trust=trust, instance=instance, entry_changes=listing)
    passed, rows = _run(evidence, context)
    assert passed is False
    assert expected <= failing(rows), failing(rows)


def test_a_stale_statement_fails_and_no_later_row_runs(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    passed, rows = _run(evidence, context, now=NOW + timedelta(minutes=10))
    assert passed is False
    assert rows[0]["row"] == "statement" and rows[0]["status"] == "fail"
    assert all(row["status"] == "not_run" for row in rows[1:])


def test_a_statement_for_another_nonce_fails(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    context["nonce"] = secrets.token_hex(32)
    passed, rows = _run(evidence, context)
    assert passed is False and rows[0]["status"] == "fail"


def test_no_development_flag_is_accepted_under_the_site_profile(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    trust = endpoint_trust_object(endpoint_document(gcp_deployment(profile="vms")))
    evidence, context = _case(attest, trust=trust, dev_flags=(DEV_FLAG,))
    assert context["allowed_dev_flags"] == []
    passed, rows = _run(evidence, context)
    assert passed is False and {"posture", "intent"} <= failing(rows)
    evidence, context = _case(attest, trust=trust, dev_flags=())
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)


def test_a_directly_relayed_bundle_fails(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest, relay="direct")
    passed, rows = _run(evidence, context)
    assert passed is False and "relay" in failing(rows)


def test_gcp_snp_without_the_listing_s_gce_identity_fails_before_the_hardware(attest, monkeypatch):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    # The validator lists null when the instance has no GCE identity yet.
    evidence, context = _case(attest, entry_changes={"gcp_identity": None})
    passed, rows = _run(evidence, context)
    assert passed is False and {"gcp_identity", "instance_policy"} <= failing(rows)
    assert _row(rows, "hardware")["status"] == "not_run" and calls == []


def test_a_null_optional_gce_name_names_nothing(attest, monkeypatch):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    identity = {**LISTED_GCP_IDENTITY, "expected_instance_name": None}
    evidence, context = _case(attest, entry_changes={"gcp_identity": identity})
    assert "expected_instance_name" not in context["gcp_identity"]
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    assert calls[0]["gcp_identity"] == {
        k: v for k, v in LISTED_GCP_IDENTITY.items() if k != "expected_instance_name"
    }


@pytest.mark.parametrize(
    "identity",
    [
        {**IDENTITY, "expected_instance_id": None},
        {**IDENTITY, "expected_instance_id": "1618389494578039199"},
        {**IDENTITY, "expected_zone": ""},
        {"expected_project_id": "customer-project", "expected_zone": "us-central1-a"},
        {**IDENTITY, "other": 1},
    ],
)
def test_a_malformed_listed_gce_identity_is_refused_before_any_row(attest, monkeypatch, identity):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest, entry_changes={"gcp_identity": identity})
    with pytest.raises(ValueError):
        _run(evidence, context)


def test_a_gce_identity_or_a_token_on_the_other_tee_is_refused(attest, monkeypatch):
    tdx_hardware(monkeypatch, attest)
    evidence, context = _case(
        attest, "tdx", entry_changes={"gcp_identity": dict(LISTED_GCP_IDENTITY)}
    )
    with pytest.raises(ValueError, match="SEV-SNP"):
        _run(evidence, context)
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest, entry_changes={"model_a_identity": tdx_placement_token()})
    with pytest.raises(ValueError, match="TDX"):
        _run(evidence, context)


def tdx_placement_token():
    from runtime_statement_support import tdx_placement

    return tdx_placement("A").model_a_token()


def test_gcp_tdx_without_the_identity_token_fails_and_runs_no_hardware(attest, monkeypatch):
    calls = []
    tdx_hardware(monkeypatch, attest, calls=calls)
    # The validator lists null when the instance has no current identity enrollment.
    evidence, context = _case(attest, "tdx", entry_changes={"model_a_identity": None})
    passed, rows = _run(evidence, context)
    assert passed is False and "model_a_identity" in failing(rows)
    assert {
        _row(rows, name)["status"] for name in ("hardware", "provider_root", "instance_policy")
    } == {"not_run"}
    assert calls == []


def test_gcp_tdx_without_google_provenance_fails(attest, monkeypatch):
    tdx_hardware(monkeypatch, attest, provider_root=[(False, "no such Google host")])
    evidence, context = _case(attest, "tdx")
    passed, rows = _run(evidence, context)
    assert passed is False and "provider_root" in failing(rows)


def test_failing_hardware_fails(attest, monkeypatch):
    Check = attest.verifier.Check
    pass_hardware(
        monkeypatch,
        attest,
        checks=[Check("hardware_signature", False, "bad chain"), Check("statement_binding", True)],
    )
    evidence, context = _case(attest)
    passed, rows = _run(evidence, context)
    assert passed is False and "hardware" in failing(rows)


def test_a_bare_metal_statement_whose_receipt_is_not_the_file_s_fails(
    attest, monkeypatch, tmp_path
):
    receipt_kit = kit()
    install_anchors(monkeypatch, tmp_path, receipt_kit)
    bm_hardware(monkeypatch, attest)
    trust = endpoint_trust_object(
        endpoint_document(pool_trust_document(receipt_kit, publisher=PUBLISHER))
    )
    instance = Instance("bare-metal", placement=PoolPlacement("A"))
    instance.evidence_options = {"receipt_id": "f" * 64}
    evidence, context = _case(attest, trust=trust, instance=instance)
    passed, rows = _run(evidence, context)
    assert passed is False and "receipt_binding" in failing(rows)


def test_the_context_is_closed(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    for change in (
        lambda c: c.pop("pins"),
        lambda c: c.update(extra=1),
        lambda c: c["listing"].update(e2e_pubkey="AAAA"),
        lambda c: c.update(allowed_dev_flags=["OTHER"]),
        lambda c: c.update(model_a_identity="a.b.c"),
    ):
        broken = copy.deepcopy(context)
        change(broken)
        with pytest.raises(ValueError):
            _run(evidence, broken)


def test_the_endpoint_id_and_owner_come_from_the_trust_file(attest, monkeypatch):
    evidence, context = _case(attest)
    assert context["endpoint_id"] == ENDPOINT_ID == CHUTE_ID and context["owner"] == OWNER
    assert context["pins"]["image_digests"] == [DIGEST]
    assert context["allowed_dev_flags"] == []


# --- an encrypted image behind an endpoint ---------------------------------------------------------


def _encrypted(key_state):
    def change(value):
        value["workload"]["image_encryption"] = {
            "scheme": "ocicrypt-jwe/v1",
            "config_digest": "sha256:" + "c" * 64,
            "recipient_spki_sha256": "e" * 64,
            "key_state": key_state,
        }

    return change


def test_an_encrypted_image_whose_key_was_applied_passes(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    instance = Instance()
    instance.mutate = _encrypted("applied")
    evidence, context = _case(attest, instance=instance)
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    check = _sub(_row(rows, "workload"), "image_encryption")
    assert check["status"] == "pass" and "applied" in check["detail"]


def test_an_encrypted_image_still_awaiting_its_key_fails_the_workload_row(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    instance = Instance()
    instance.mutate = _encrypted("awaiting")
    evidence, context = _case(attest, instance=instance)
    passed, rows = _run(evidence, context)
    assert passed is False
    assert "workload" in failing(rows)
    check = _sub(_row(rows, "workload"), "image_encryption")
    assert check["status"] == "fail" and "awaiting" in check["detail"]


def test_a_plain_image_lists_no_image_encryption_check(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    assert "image_encryption" not in {check["name"] for check in _row(rows, "workload")["checks"]}


# --- guest-enforced isolation --------------------------------------------------------------------


def test_an_isolated_endpoint_passes_only_with_the_machine_s_isolation(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    trust = endpoint_trust_object(endpoint_document(gcp_deployment()))
    assert trust.mode == "isolated" and trust.callers == [CALLER]
    assert context["isolation"] == {
        "mode": "isolated",
        "callers_sha256": attest.statement.endpoint_callers_sha256([CALLER]),
    }
    assert trust.callers_sha256 == context["isolation"]["callers_sha256"]
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    row = _row(rows, "isolation")
    assert [check["name"] for check in row["checks"]] == [
        verify.ISOLATION_MODE_MISMATCH,
        verify.ISOLATION_CALLERS_MISMATCH,
        verify.ISOLATION_UNENFORCED,
    ]
    assert "the machine itself enforces" in row["detail"]
    assert "Chutes' validator decides who calls" in row["detail"]
    # chutes-attest's own row pins the same caller set.
    assert _sub(_row(rows, "intent"), "endpoint_isolation_intent")["status"] == "pass"
    assert verify.refusal_code(rows) == verify.UNVERIFIED


@pytest.mark.parametrize(
    "isolation_callers, change, code, rows_failing",
    [
        (None, None, verify.ISOLATION_UNATTESTED, {"isolation", "intent"}),
        ([OTHER_CALLER], None, verify.ISOLATION_CALLERS_MISMATCH, {"isolation", "intent"}),
        ([CALLER, OTHER_CALLER], None, verify.ISOLATION_CALLERS_MISMATCH, {"isolation"}),
        (
            [CALLER],
            {"enforced": ["no_egress", "no_logs", "no_owner_access"]},
            verify.ISOLATION_UNENFORCED,
            {"isolation", "intent"},
        ),
        (
            [CALLER],
            {
                "enforced": [
                    "no_container_root",
                    "no_logs",
                    "no_outputs",
                    "no_owner_access",
                    "no_ports",
                    "no_volumes",
                ]
            },
            verify.ISOLATION_UNENFORCED,
            {"isolation", "intent"},
        ),
    ],
    ids=[
        "unattested",
        "other-caller",
        "extra-caller",
        "restrictions-not-enforced",
        "outbound-access-not-closed",
    ],
)
def test_an_isolated_endpoint_without_its_isolation_is_refused(
    attest, monkeypatch, isolation_callers, change, code, rows_failing
):
    pass_hardware(monkeypatch, attest)
    instance = Instance(isolation_callers=isolation_callers)
    if change is not None:
        instance.mutate = lambda v: v["workload"]["endpoint_isolation"].update(change)
    evidence, context = _case(attest, instance=instance)
    passed, rows = _run(evidence, context)
    assert passed is False
    assert rows_failing <= failing(rows), failing(rows)
    assert verify.refusal_code(rows) == code
    assert _sub(_row(rows, "isolation"), code)["status"] == "fail"


def test_an_owner_mode_endpoint_states_no_isolation(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    trust = endpoint_trust_object(endpoint_document(gcp_deployment(), mode="owner"))
    assert trust.callers_sha256 is None
    evidence, context = _case(attest, trust=trust, instance=Instance(isolation_callers=None))
    assert context["isolation"] == {"mode": "owner", "callers_sha256": None}
    passed, rows = _run(evidence, context)
    assert passed is True, failing(rows)
    # A statement that states isolation contradicts an owner-mode trust file.
    evidence, context = _case(attest, trust=trust, instance=Instance())
    passed, rows = _run(evidence, context)
    assert passed is False and verify.refusal_code(rows) == verify.ISOLATION_MODE_MISMATCH


def test_a_malformed_isolation_statement_fails_the_statement_row(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    # The agent never signs it (its own model refuses); a relay that rewrites it is refused too.
    evidence["statement"]["workload"]["endpoint_isolation"]["mode"] = "owner"
    passed, rows = _run(evidence, context)
    assert passed is False and rows[0]["row"] == "statement" and rows[0]["status"] == "fail"
    assert verify.refusal_code(rows) == verify.UNVERIFIED


@pytest.mark.parametrize(
    "isolation",
    [
        {"mode": "isolated", "callers_sha256": None},
        {"mode": "owner", "callers_sha256": "a" * 64},
        {"mode": "shared", "callers_sha256": None},
        {"mode": "isolated"},
    ],
)
def test_the_isolation_context_is_closed(attest, monkeypatch, isolation):
    pass_hardware(monkeypatch, attest)
    evidence, context = _case(attest)
    context["isolation"] = isolation
    with pytest.raises(ValueError):
        _run(evidence, context)


def test_an_older_verifier_cannot_check_an_isolated_endpoint(attest, monkeypatch):
    import chutes_attest

    trust = endpoint_trust_object(endpoint_document(gcp_deployment()))
    assert verify.attest_reads_endpoint_isolation() is True
    monkeypatch.setattr(chutes_attest, "__version__", "0.7.2")
    assert verify.attest_reads_endpoint_isolation() is False
    assert verify.preflight_problem(trust) == verify.ISOLATION_ATTEST_LINE
    owner = endpoint_trust_object(endpoint_document(gcp_deployment(), mode="owner"))
    assert verify.preflight_problem(owner) is None


def test_the_isolation_statement_helper_is_the_agent_s(attest):
    stated = isolation_statement(attest, [OTHER_CALLER, CALLER])
    assert stated["callers_sha256"] == attest.statement.endpoint_callers_sha256(
        sorted([CALLER, OTHER_CALLER])
    )
    attest.statement.EndpointIsolation.model_validate(stated)
