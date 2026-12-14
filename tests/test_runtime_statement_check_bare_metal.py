"""The bare-metal runtime statement check (``ROWS_BM_SNP``), its output, the failing relay, the
token claims and the provisioning fence, with chutes-attest's real statement and receipt code and
``hardware_checks`` stubbed; no cosign on PATH."""

from __future__ import annotations

import asyncio
import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
from types import SimpleNamespace

import httpx
import pytest
import requests
from rich.console import Console

from bare_metal_support import (
    JOB_P1,
    JOB_P2,
    NAME_4,
    NAME_8,
    ReceiptKit,
    bm_context,
    bm_hardware,
    catalog_manifest,
    kit,
    no_cosign_fixture,  # noqa: F401 - the fixture
    pool_site,
    sha256,
    spki,
)
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import (  # noqa: F401 - attest_fixture is a fixture
    OWNER,
    FakeResponse,
    Placement,
    attest_fixture,
    failing,
)
from bare_metal_support import PoolPlacement

pytestmark = pytest.mark.usefixtures("no_cosign")

A = PoolPlacement("A", job_id=JOB_P1)
B = PoolPlacement("B", job_id=JOB_P2)


@pytest.fixture
def bm(attest, monkeypatch):
    bm_hardware(monkeypatch, attest)
    receipt_kit = kit()
    return SimpleNamespace(attest=attest, kit=receipt_kit, receipt=receipt_kit.receipt())


def _evaluate(context, evidence, now=None):
    return asyncio.run(
        check.evaluate(evidence, context, now=now or datetime.now(timezone.utc))
    )


def _baseline(bm, placement=A, **evidence_options):
    nonce = secrets.token_hex(32)
    evidence_options.setdefault("receipt_id", bm.receipt["receipt_id"])
    evidence = placement.evidence(bm.attest, nonce, **evidence_options)
    return bm_context(A, nonce, bm.kit), evidence


# --- the context -------------------------------------------------------------------------------


def test_a_valid_bare_metal_context_validates_and_the_google_cloud_one_is_another_schema(bm):
    context, _ = _baseline(bm)
    check.validate_bm_context(context)
    with pytest.raises(ValueError, match="exactly the keys"):
        check.validate_context(context)
    with pytest.raises(ValueError):
        check.validate_bm_context({**context, "schema": check.CONTEXT_SCHEMA})


@pytest.mark.parametrize("key", sorted(check.BM_CONTEXT_KEYS))
def test_the_context_is_closed(bm, key):
    context, _ = _baseline(bm)
    missing = {name: item for name, item in context.items() if name != key}
    with pytest.raises(ValueError, match="exactly the keys"):
        check.validate_bm_context(missing)
    with pytest.raises(ValueError, match="exactly the keys"):
        check.validate_bm_context({**context, "expected_gcp_identity": None})


RECEIPT_RULE = {
    "receipt ids not the receipts'": lambda block: block.update(receipt_ids=["e" * 64]),
    "two receipts": lambda block: block.update(receipts=block["receipts"] * 2),
    "two receipt ids": lambda block: block.update(receipt_ids=block["receipt_ids"] * 2),
    "an id that is not 64-hex": lambda block: block["receipts"][0].update(receipt_id="E" * 64),
    "an extra block key": lambda block: block.update(extra=1),
    "an extra anchors key": lambda block: block["anchors"].update(source={"anchors_sha256": "0" * 64}),
    "a transparency checkpoint": lambda block: block["anchors"].update(transparency_checkpoint={}),
    "an extra policy key": lambda block: block["policy"].update(extra=True),
    "a policy flag that is not a boolean": lambda block: block["policy"].update(require_transparency=0),
    "an extra receipt key": lambda block: block["receipts"][0].update(extra=1),
    "no receipt keys": lambda block: block["anchors"].update(receipt_public_keys=[]),
}


@pytest.mark.parametrize("name", sorted(RECEIPT_RULE))
def test_the_receipt_rule_refuses_before_any_row(bm, name):
    """The context's receipt rule: a ValueError before any row, and check_or_exit's
    "The runtime statement check cannot run"."""
    context, evidence = _baseline(bm)
    RECEIPT_RULE[name](context["receipt"])
    with pytest.raises(ValueError):
        check.validate_bm_context(context)
    with pytest.raises(ValueError):
        _evaluate(context, evidence)


def test_the_context_validator_does_not_recompute_the_document_digest(bm):
    """A changed receipt document with its id kept passes the context validator, which does not
    recompute the digest; the receipt row refuses it."""
    context, _ = _baseline(bm)
    context["receipt"]["receipts"][0]["document"]["l0"]["generation"] = 18
    check.validate_bm_context(context)


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.update(extra=1),
        lambda value: value.update(schema="chutes.gcp-deploy-statement-expectations.v1"),
        lambda value: value.update(receipt_ids=["E" * 64]),
        lambda value: value.update(receipt_ids=[]),
        lambda value: value["platform"].update(measurement_name=NAME_4),
        lambda value: value["platform"].update(provider="metal"),
        lambda value: value.update(recorded_at=-1),
    ],
)
def test_malformed_pool_expectations_are_refused(bm, change):
    context, _ = _baseline(bm)
    value = context["website_record"]["statement_expectations"]
    change(value)
    with pytest.raises(ValueError):
        check.validate_pool_expectations(value)
    with pytest.raises(ValueError):
        check.validate_bm_context(context)


def test_the_pins_are_the_bare_metal_schema(bm):
    context, _ = _baseline(bm)
    pins = context["owner_trust"]
    check.validate_bm_pins(pins)
    for change in (
        {"schema": check.PINS_SCHEMA},
        {"instance_policy": None},
        {"platform": {**pins["platform"], "measurement_names": []}},
        {"platform": {**pins["platform"], "measurement_names": [NAME_4, NAME_4]}},
        {"chute_id": "c"},
    ):
        with pytest.raises(ValueError):
            check.validate_bm_pins({**pins, **change})


# --- the fifteen rows ---------------------------------------------------------------------------


def test_the_fifteen_rows_pass_on_the_website_s_4_vcpu_shape(bm):
    context, evidence = _baseline(bm)
    passed, rows, identity = _evaluate(context, evidence)
    assert passed, [(row["row"], row["status"], row["detail"]) for row in rows]
    assert [row["row"] for row in rows] == list(check.ROWS_BM_SNP) and len(rows) == 15
    assert all(row["status"] == "pass" for row in rows)
    assert identity["deployment_model"] == "model-b"
    assert identity["generation"]["placement_generation"] == 1
    assert identity["generation"]["enrollment_generation"] == 1
    hardware = next(row for row in rows if row["row"] == "hardware")
    assert hardware["detail"] == "trust roots: amd=verified"
    release = next(row for row in rows if row["row"] == "release")
    assert release["detail"] == f"release {bm.receipt['document']['release_id']} is active"


def _rows(rows):
    return {row["row"]: row for row in rows}


def test_the_receipt_row_s_sub_checks_and_their_details_texts(bm):
    context, evidence = _baseline(bm)
    passed, rows, _ = _evaluate(context, evidence)
    assert passed
    receipt = _rows(rows)["receipt"]
    assert [item["name"] for item in receipt["checks"]] == [
        "receipt_digest",
        "receipt_provenance_signature",
        "receipt_reproduction_signature",
        "receipt_qualification_signature",
        "receipt_l0_signature",
        "receipt_envelope_signature",
        "receipt_transparency",
        "receipt_posture",
        "receipt_provenance_inprocess",
    ]
    lines = [check._sub_check_line(receipt, item) for item in receipt["checks"]]
    assert lines == [
        "receipt_digest: passed",
        "receipt_provenance_signature: passed",
        "receipt_reproduction_signature: passed: no records (not reproduced; waived by policy)",
        "receipt_qualification_signature: passed: no records (predicted-only; waived by policy)",
        "receipt_l0_signature: passed",
        "receipt_envelope_signature: passed",
        "receipt_transparency: skipped: transparency mode none, waived by policy "
        "(require_transparency: false): receipt-log inclusion NOT verified",
        "receipt_posture: passed",
        "receipt_provenance_inprocess: passed: 2 signed records verified in-process under the "
        "provenance key",
    ]
    assert "waived by policy: transparency log, hardware qualification, independent reproduction" in (
        receipt["detail"]
    )
    binding = _rows(rows)["receipt_binding"]
    assert [item["name"] for item in binding["checks"]] == [
        "relayed_id",
        "selected",
        "launch_profile",
        "cpu_device_scope",
        "measurement",
        "image",
        "dev_identity",
    ]
    assert binding["checks"][-1]["detail"] == check.DEV_IDENTITY_ACCEPTED


def test_with_records_the_receipt_row_prints_plain_passed(attest, monkeypatch):
    bm_hardware(monkeypatch, attest)
    receipt_kit = kit(reproduction=True, qualification=True)
    receipt = receipt_kit.receipt()
    nonce = secrets.token_hex(32)
    evidence = A.evidence(attest, nonce, receipt_id=receipt["receipt_id"])
    context = bm_context(A, nonce, receipt_kit)
    passed, rows, _ = _evaluate(context, evidence)
    # The chute's pins are reproduced in this kit, but the release is not (storage is not).
    assert passed, [(row["row"], row["status"], row["detail"]) for row in rows]
    receipt_row = _rows(rows)["receipt"]
    lines = {item["name"]: check._sub_check_line(receipt_row, item) for item in receipt_row["checks"]}
    assert lines["receipt_reproduction_signature"] == "receipt_reproduction_signature: passed"
    assert lines["receipt_qualification_signature"] == "receipt_qualification_signature: passed"
    assert lines["receipt_provenance_inprocess"] == (
        "receipt_provenance_inprocess: passed: 4 signed records verified in-process under the "
        "provenance key"
    )


def test_without_the_waiver_the_empty_record_texts_drop_it_and_selection_fails(bm):
    context, evidence = _baseline(bm)
    context["receipt"]["policy"]["require_reproduced"] = True
    passed, rows, _ = _evaluate(context, evidence)
    assert failing(rows) == {"receipt_binding"}
    receipt = _rows(rows)["receipt"]
    item = next(item for item in receipt["checks"] if item["name"] == "receipt_reproduction_signature")
    assert check._sub_check_line(receipt, item) == (
        "receipt_reproduction_signature: passed: no records (not reproduced)"
    )
    selected = next(item for item in _rows(rows)["receipt_binding"]["checks"] if item["name"] == "selected")
    assert "independent reproduction is required" in selected["detail"]


# --- the offline cases ---------------------------------------------------------------------


def _catalog_publisher_anchor():
    text = Path(check.__file__).with_name("vms-publisher.pem").read_text("ascii")
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_public_key(text.encode())
    return {"spki_sha256": spki(key), "pem_sha256": sha256(text), "pem": text}


def _zero_signature(context):
    context["receipt"]["receipts"][0]["receipt_signature"]["signature"] = base64.b64encode(
        bytes(64)
    ).decode()


def _l0_without_the_key(context):
    registry = context["receipt"]["anchors"]["l0_publisher_registry"]
    registry["keys"][0]["key_id"] = "another-l0-key"


def _another_profile(context):
    context["allowed_dev_flags"] = []
    context["receipt"]["policy"]["allow_dev_identity"] = False


def _the_8_vcpu_manifest(context):
    context["manifest_bytes"] = base64.b64encode(catalog_manifest(8)).decode()
    context["owner_trust"]["manifest_sha256"] = hashlib.sha256(catalog_manifest(8)).hexdigest()


CASES = {
    # case: (context change, evidence options, statement placement, failing rows)
    # B is another created job: its statement names its own created chute.
    "B's statement": (
        None,
        {"mutate": lambda value: value["workload"].update(chute_id="chute-created-for-p2")},
        B,
        {"intent", "agent_key", "placement", "token_placement", "workload", "website_record"},
    ),
    "the file's digest": (
        lambda c: c["owner_trust"].update(container_manifest_digest="sha256:" + "7" * 64),
        {}, A, {"intent", "workload", "website_record"},
    ),
    "the file's code": (
        lambda c: c["owner_trust"].update(code_sha256="7" * 64),
        {}, A, {"intent", "workload", "website_record"},
    ),
    "B's token claims": (lambda c: c.update(token_placement_claims=B.claims()), {}, A,
                         {"token_placement"}),
    "B's pinned key": (lambda c: c.update(cert_spki_sha256=B.agent_spki), {}, A, {"agent_key"}),
    "a receipt document changed, id kept": (
        lambda c: c["receipt"]["receipts"][0]["document"]["l0"].update(generation=18), {}, A,
        {"receipt"},
    ),
    "the envelope signature zeroed": (_zero_signature, {}, A, {"receipt"}),
    "another receipt key": (
        lambda c: c["receipt"]["anchors"].update(
            receipt_public_keys=ReceiptKit().anchors()["receipt_public_keys"]
        ),
        {}, A, {"receipt"},
    ),
    "the catalog publisher's key as the provenance key": (
        lambda c: c["receipt"]["anchors"].update(provenance_public_key=_catalog_publisher_anchor()),
        {}, A, {"receipt"},
    ),
    "an L0 registry without the key": (_l0_without_the_key, {}, A, {"receipt"}),
    "require_transparency": (
        lambda c: c["receipt"]["policy"].update(require_transparency=True), {}, A, {"receipt"},
    ),
    "require_hardware_qualified": (
        lambda c: c["receipt"]["policy"].update(require_hardware_qualified=True), {}, A,
        {"receipt_binding"},
    ),
    "require_reproduced": (
        lambda c: c["receipt"]["policy"].update(require_reproduced=True), {}, A,
        {"receipt_binding"},
    ),
    "another relayed receipt id": (None, {"receipt_id": "e" * 64}, A, {"receipt_binding"}),
    "a null relayed receipt id": (None, {"receipt_id": None}, A, {"receipt_binding"}),
    "a retired release": (None, {"release_status": "retired"}, A, {"release"}),
    "no release status": (None, {"release_status": None}, A, {"release"}),
    "another profile": (_another_profile, {}, A, {"intent", "receipt_binding", "posture"}),
    "the 8-vCPU manifest on the 4-vCPU machine": (
        _the_8_vcpu_manifest, {}, A, {"hardware", "receipt_binding", "platform"},
    ),
    "the website's digest": (
        lambda c: c["website_record"]["statement_expectations"].update(
            container_manifest_digest="sha256:" + "7" * 64
        ),
        {}, A, {"website_record"},
    ),
    "the website's review id": (
        lambda c: c["website_record"].update(review_id="other-review"), {}, A, {"website_record"},
    ),
    "no website record": (
        lambda c: c["website_record"].update(statement_expectations=None), {}, A,
        {"website_record"},
    ),
    "the website's chute": (
        lambda c: c["website_record"]["statement_expectations"].update(chute_id="other-chute"),
        {}, A, {"website_record"},
    ),
    "the website's receipt ids": (
        lambda c: c["website_record"]["statement_expectations"].update(receipt_ids=["e" * 64]),
        {}, A, {"website_record"},
    ),
    "the file's owner": (
        lambda c: c["owner_trust"].update(owner="77777777-7777-4777-8777-777777777777"), {}, A,
        {"intent", "workload", "website_record"},
    ),
    "a direct relay": (None, {"relay": "direct"}, A, {"relay"}),
    "a GCP expected placement": (
        lambda c: c.update(expected_placement={"provider": "gcp", "tee_type": "sev-snp"}), {}, A,
        {"expected_placement"},
    ),
    "a bare-metal placement naming sev-snp": (
        lambda c: c.update(expected_placement={"provider": "bare-metal", "tee_type": "sev-snp"}),
        {}, A, set(),
    ),
    "wrong server in the token": (
        lambda c: c["token_placement_claims"].update(server_id="another-server"), {}, A,
        {"token_placement"},
    ),
    "wrong config in the token": (
        lambda c: c["token_placement_claims"].update(config_id="cfg-other"), {}, A,
        {"token_placement"},
    ),
    "no token": (lambda c: c.update(token_placement_claims=None), {}, A, {"token_placement"}),
    "a pool token without an enrollment generation": (
        lambda c: c["token_placement_claims"].update(enrollment_generation=None), {}, A,
        {"token_placement"},
    ),
    "a pool token naming enrollment generation 2": (
        lambda c: c["token_placement_claims"].update(enrollment_generation=2), {}, A,
        {"token_placement"},
    ),
    "a pool statement stating a null enrollment generation": (
        None, {"mutate": lambda value: value["generation"].update(enrollment_generation=None)}, A,
        {"token_placement"},
    ),
    "a published identity with the Google Cloud (model-a) key set": (
        lambda c: c.update(placement_identity=Placement.identity(A)), {}, A, {"placement"},
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_offline_cases(bm, name):
    change, options, placement, expected = CASES[name]
    nonce = secrets.token_hex(32)
    options = {"receipt_id": bm.receipt["receipt_id"], **options}
    evidence = placement.evidence(bm.attest, nonce, **options)
    context = bm_context(A, nonce, bm.kit)
    if change is not None:
        change(context)
    passed, rows, identity = _evaluate(context, evidence)
    assert failing(rows) == expected, [(row["row"], row["detail"]) for row in rows if row["status"] == "fail"]
    assert not any(row["status"] == "not_run" for row in rows)
    assert passed is (not expected) and (identity is None) is bool(expected)


def test_a_changed_receipt_and_a_zeroed_signature_name_their_receipt_checks(bm):
    for change, check_name in ((CASES["a receipt document changed, id kept"][0], "receipt_digest"),
                               (_zero_signature, "receipt_envelope_signature")):
        context, evidence = _baseline(bm)
        change(context)
        _, rows, _ = _evaluate(context, evidence)
        receipt = _rows(rows)["receipt"]
        assert [item["name"] for item in receipt["checks"]] == [check_name]
        assert receipt["detail"].startswith(check_name + ": ")
        # The binding's dev_identity check does not read an unverified receipt.
        dev = next(item for item in _rows(rows)["receipt_binding"]["checks"] if item["name"] == "dev_identity")
        assert dev["status"] == "not_run"


def test_an_omitted_relayed_receipt_id_fails_before_selection(bm):
    context, evidence = _baseline(bm)
    del evidence["receipt_id"]
    passed, rows, _ = _evaluate(context, evidence)
    assert failing(rows) == {"receipt_binding"}
    binding = _rows(rows)["receipt_binding"]
    assert binding["checks"][0] == {
        "name": "relayed_id", "status": "fail", "detail": "the relay names no receipt"
    }
    assert {item["name"]: item["status"] for item in binding["checks"][1:]} == {
        name: "not_run"
        for name in ("selected", "launch_profile", "cpu_device_scope", "measurement", "image",
                     "dev_identity")
    }


def test_a_superseded_release_passes_with_its_successor_named(bm):
    context, evidence = _baseline(bm, release_status="superseded", superseded_by="rel-next")
    passed, rows, _ = _evaluate(context, evidence)
    assert passed
    assert _rows(rows)["release"]["detail"] == "superseded by rel-next; accepted until retired"


@pytest.mark.parametrize(
    "name,options,later",
    [
        ("another nonce", {"statement_nonce": "a" * 64}, None),
        ("expired", {}, timedelta(minutes=10)),
    ],
)
def test_a_failed_statement_leaves_every_later_row_not_run(bm, name, options, later):
    nonce = secrets.token_hex(32)
    evidence = A.evidence(bm.attest, nonce, receipt_id=bm.receipt["receipt_id"], **options)
    context = bm_context(A, nonce, bm.kit)
    now = datetime.now(timezone.utc) + (later or timedelta())
    passed, rows, identity = _evaluate(context, evidence, now)
    assert not passed and identity is None
    assert rows[0]["row"] == "statement" and rows[0]["status"] == "fail"
    assert all(row["status"] == "not_run" for row in rows[1:])


def test_a_model_b_statement_compares_the_four_token_names(bm):
    """One rule for both deployment models. A pool (``model-b``) guest states enrollment
    generation 1; a statement stating none fails closed against the token's 1."""
    context, evidence = _baseline(bm)
    passed, rows, _ = _evaluate(context, evidence)
    assert passed
    assert _rows(rows)["token_placement"]["detail"] == (
        "the provisioning token names the statement's placement"
    )
    context, evidence = _baseline(
        bm, mutate=lambda value: value["generation"].update(enrollment_generation=None)
    )
    passed, rows, identity = _evaluate(context, evidence)
    assert not passed and identity is None
    assert failing(rows) == {"token_placement"}
    assert _rows(rows)["token_placement"]["detail"] == "differs: enrollment_generation"


def test_a_model_a_statement_still_needs_the_four_token_names(bm):
    """A statement naming ``model-a`` (a placement on an enrolled machine) is compared with all
    four token names too, and fails ``platform`` on the pool."""
    context, evidence = _baseline(bm, deployment_model="model-a")
    context["token_placement_claims"]["enrollment_generation"] = None
    _, rows, _ = _evaluate(context, evidence)
    token = _rows(rows)["token_placement"]
    assert token["status"] == "fail" and "enrollment_generation" in token["detail"]
    assert {"platform", "token_placement"} <= failing(rows)


def test_every_row_runs_with_no_cosign_and_no_subprocess(bm, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a subprocess was started")

    monkeypatch.setattr(subprocess, "run", forbidden)
    context, evidence = _baseline(bm)
    passed, rows, _ = _evaluate(context, evidence)
    assert passed and len(rows) == 15


def test_a_capture_validates_as_a_bare_metal_capture(bm):
    context, evidence = _baseline(bm)
    now = datetime.now(timezone.utc)
    passed, rows, _ = _evaluate(context, evidence, now)
    capture = {
        "schema": check.BM_CAPTURE_SCHEMA,
        "evidence": evidence,
        "context": context,
        "now": now.isoformat(),
        "passed": passed,
        "rows": rows,
    }
    assert check.validate_bm_capture(json.loads(json.dumps(capture))) is not None
    for change in (
        {"schema": check.CAPTURE_SCHEMA},
        {"passed": not passed},
        {"rows": rows[:-1]},
        {"now": "2026-10-18T00:00:00"},
    ):
        with pytest.raises(ValueError):
            check.validate_bm_capture({**capture, **change})
    # The same quadruple replays to the same rows.
    assert _evaluate(capture["context"], capture["evidence"], now)[1] == rows


# --- the live check (output, relay, gate) ---------------------------------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return pool_site(monkeypatch, tmp_path, attest)


def _golden(site):
    return "\n".join(
        [
            check.PASS_LINE,
            # The vms profile: the site's receipt line naming the file's waivers, no allowance.
            check.RECEIPT_LINE_SITE.format(
                receipt_id=site.receipt["receipt_id"],
                release_id=site.receipt["document"]["release_id"],
                waivers=check.policy_waivers(site.trust["anchors"]["policy"]),
            ),
            check.TRUST_LINE.format(review_id=site.review_id, job_id=JOB_P1, sha256=site.trust_sha256),
            check.DEV_BUILD_LINE,
            "Verified and connected.",
            f"Workload: job {JOB_P1}",
            "Environment: vms",
            "Trust policy: Your trust file saved at review",
            "Tunnel: in user space → 10.66.0.1",
            "Disconnect: chutes connect --iface chutes0 --down",
            "Use --details to show verification checks and measurements.",
            # The job's port 8003 is at the overlay address, which only the tunnel interface routes.
            "Application ports: reachable at the overlay address through a tunnel interface: "
            "chutes connect --wg-quick (root).",
        ]
    )


def test_a_bare_metal_connect_prints_the_lines_in_order_and_binds_the_tunnel(site):
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output.startswith(_golden(site) + "\n"), outcome.output
    assert "is superseded by" not in outcome.output
    assert site.operations() == ["connect", "evidence"]
    assert site.calls == ["verify", "pin"]
    # The profile's key push (its placement-checked status read), then the tunnel's.
    assert site.requests[:3] == [
        ("GET", "/provision/status"), ("GET", "/provision/status"), ("POST", "/wg/peer")
    ]
    ((capture),) = site.captures
    assert capture["schema"] == "gcpx.g4b2-capture.v1" and capture["passed"] is True
    check.validate_bm_capture(json.loads(json.dumps(capture)))
    connect = site.broker_calls[0][1]
    assert connect["statement_check_bare_metal"] is True and connect["trust_mode"] == "owner"
    assert capture["context"]["owner_trust"]["trust_file_sha256"] == site.trust_sha256
    assert capture["context"]["owner_trust"]["manifest_sha256"] == hashlib.sha256(
        catalog_manifest(4)
    ).hexdigest()


def test_the_8_vcpu_selection_uses_the_file_s_8_vcpu_entry(site):
    from bare_metal_support import selector

    site.selector = selector(8)
    site.evidence_options.update(measurement=NAME_8, machine=NAME_8)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((capture),) = site.captures
    assert base64.b64decode(capture["context"]["manifest_bytes"]) == catalog_manifest(8)


def test_a_superseded_release_prints_the_superseded_line_after_the_receipt_line(site):
    site.evidence_options.update(release_status="superseded", superseded_by="rel-next")
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    superseded = check.SUPERSEDED_LINE.format(
        release_id=site.receipt["document"]["release_id"], successor="rel-next"
    )
    assert lines[:3] == [lines[0], lines[1], superseded]
    assert lines[0] == check.PASS_LINE and lines[1].startswith("Release receipt verified: ")
    assert lines[3].startswith("Trust file: review ")


def test_details_print_the_receipt_sub_check_texts(site, monkeypatch):
    from chutes.entrypoint import confidential as c

    monkeypatch.setattr(c, "console", Console(emoji=False, width=400))
    outcome = site.run("connect", "--details")
    assert outcome.exit_code == 0, outcome.output
    text = outcome.output
    for line in (
        "receipt_reproduction_signature: passed: no records (not reproduced; waived by policy)",
        "receipt_qualification_signature: passed: no records (predicted-only; waived by policy)",
        "receipt_provenance_inprocess: passed: 2 signed records verified in-process under the "
        "provenance key",
    ):
        assert line in text, line
    assert "receipt_reproduction_signature: passed\n" not in text.replace(" │", "").replace("│", "")
    assert text.index(check.DEV_BUILD_LINE) < text.index("Runtime statement check")


@pytest.mark.parametrize(
    "answer,reason",
    [
        (lambda url, body: FakeResponse(404, headers={"X-Compute-Problem": "EVIDENCE_RECEIPT_UNAVAILABLE"}),
         "HTTP 404, EVIDENCE_RECEIPT_UNAVAILABLE"),
        (lambda url, body: FakeResponse(404, headers={"X-Compute-Problem": "EVIDENCE_RELEASE_UNKNOWN"}),
         "HTTP 404, EVIDENCE_RELEASE_UNKNOWN"),
        (lambda url, body: requests.Timeout("relay timed out"), "the website did not answer"),
    ],
)
@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_failing_relay_refuses_with_exit_1_and_no_key_push(site, answer, reason, command):
    site.evidence_answer = answer
    outcome = site.run(command)
    # Not found (5) for a refused relay, platform or network (12) without an answer.
    assert outcome.exit_code == (12 if "did not answer" in reason else 5), outcome.output
    assert f"The runtime statement is unavailable ({reason}); refusing to connect." in outcome.output
    assert site.captures == [] and site.key_pushes() == [] and site.requests == []
    assert "Verified" not in outcome.output


RETIRED_LINE = (
    "The machine is not running (HTTP 409, EVIDENCE_PLACEMENT_RETIRED): it may still be "
    "starting, or it was stopped or retired. Connect again once the job shows it is running."
)


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_pool_instance_that_is_not_live_says_the_machine_is_not_running(site, command):
    """The validator answers EVIDENCE_PLACEMENT_RETIRED while the pool instance is not live: its
    own text with the code, still exit 1, no key push."""
    site.evidence_answer = lambda url, body: FakeResponse(
        409, headers={"X-Compute-Problem": "EVIDENCE_PLACEMENT_RETIRED"}
    )
    outcome = site.run(command)
    assert outcome.exit_code == 6, outcome.output
    assert RETIRED_LINE in outcome.output.splitlines()
    assert "retired; refusing" not in outcome.output
    assert site.captures == [] and site.key_pushes() == [] and site.requests == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_the_local_trust_file_refusals_name_a_bare_metal_file(site, command):
    """trust_file_receipt_mode and trust_file_needs_profile name the file's kind (its mode),
    never the Google Cloud kind, before any request."""
    from typer.testing import CliRunner

    outcome = site.run(command, "--require-receipt")
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(
        "Trust file refused (trust_file_receipt_mode): A bare-metal trust file checks "
        "the runtime statement; it is not used with --require-receipt or any receipt flag."
    ), outcome.output
    outcome = CliRunner().invoke(
        site.app, [command, "--job", JOB_P1, "--trust-file", str(site.trust_path)]
    )
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(
        "Trust file refused (trust_file_needs_profile): A bare-metal trust file "
        "connects a job through the website: use --job <job id> with --profile vms."
    ), outcome.output
    assert "Google Cloud" not in outcome.output
    assert site.operations() == [] and site.requests == [] and site.captures == []


def test_the_gate_refuses_a_manifest_that_is_not_a_bare_metal_pool_tee(capsys):
    """Only a ``bare-metal`` manifest of a pool's TEE passes the gate: SEV-SNP or TDX
    (``test_runtime_statement_check_bare_metal_tdx``)."""
    import typer

    inputs = {"mode": check.BARE_METAL_MODE}
    for provider, tee_type in (
        ("gcp", "sev-snp"),
        ("gcp", "tdx"),
        ("bare-metal", "sev-es"),
        ("bare-metal", None),
        (None, None),
    ):
        with pytest.raises(typer.Exit) as exited:
            check.check_or_exit(
                inputs,
                manifest=SimpleNamespace(provider=provider, tee_type=tee_type),
                manifest_bytes=b"{}",
                cert_spki_sha256="a" * 64,
                expected_gcp_identity=None,
                model_a_identity=None,
            )
        assert exited.value.exit_code == 1
        assert "a runtime statement check for a bare-metal job" in capsys.readouterr().err


def test_a_bare_metal_check_with_a_gce_identity_cannot_run(site, capsys):
    import typer

    with pytest.raises(typer.Exit) as exited:
        check.check_or_exit(
            {"mode": check.BARE_METAL_MODE},
            manifest=SimpleNamespace(provider="bare-metal", tee_type="sev-snp"),
            manifest_bytes=catalog_manifest(4),
            cert_spki_sha256="a" * 64,
            expected_gcp_identity={"expected_zone": "z"},
            model_a_identity=None,
        )
    assert exited.value.exit_code == 10
    err = capsys.readouterr().err
    assert "The runtime statement check cannot run: a bare-metal job has no GCE instance identity" in err


# --- the provisioning-response fence, the same for every identity -----------------------------


def _status_guest(site, **status):
    def guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json={**site.status_body(), **status})
        return site.default_guest(request)

    site.guest = guest


def test_ssh_one_shot_provisioning_passes_the_pool_fence(site):
    calls = []

    def guest(request):
        calls.append(request.url.path)
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=site.status_body(provisioned=len(calls) > 1))
        return site.default_guest(request)

    site.guest = guest
    outcome = site.run("ssh")
    assert outcome.exit_code == 0, outcome.output
    assert [path for _, path in site.requests][:2] == ["/provision/status", "/provision"]
    assert "/wg/peer" in [path for _, path in site.requests]


def test_ssh_already_provisioned_409_passes_the_pool_fence(site):
    def guest(request):
        if request.url.path == "/provision":
            return httpx.Response(409, json={"detail": "already provisioned"})
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=site.status_body(provisioned=False))
        return site.default_guest(request)

    site.guest = guest
    outcome = site.run("ssh")
    assert outcome.exit_code == 0, outcome.output
    paths = [path for _, path in site.requests]
    assert paths[:3] == ["/provision/status", "/provision", "/provision/status"]


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize(
    "status",
    [
        {"placed_config_id": "cfg-other"},
        {"placement_generation": 2},
        {"placement_generation": "1"},
        {"enrollment_generation": 2},
        {"enrollment_generation": None},
    ],
    ids=[
        "another config",
        "placement generation 2",
        "a string generation",
        "enrollment generation 2",
        "no enrollment generation",
    ],
)
def test_a_guest_naming_another_placement_is_refused_by_the_fence(site, command, status):
    _status_guest(site, **status)
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert "workload placement differs from the verified statement" in outcome.output
    assert site.key_pushes() == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_verified_identity_without_a_placement_generation_is_refused(site, command):
    def drop(identity):
        identity["generation"].pop("placement_generation")
        return identity

    site.identity_hook = drop
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert "workload placement differs from the verified statement" in outcome.output
    assert site.key_pushes() == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_model_b_statement_stating_no_enrollment_generation_is_refused(site, command):
    """Every pool (``model-b``) guest states enrollment generation 1; a statement stating
    none fails ``token_placement`` (exit 1) before ``/provision`` or ``/wg/peer``."""
    site.evidence_options["mutate"] = lambda value: value["generation"].update(
        enrollment_generation=None
    )
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert check.FAILED_LINE in outcome.output
    ((capture),) = site.captures
    assert capture["passed"] is False and failing(capture["rows"]) == {"token_placement"}
    assert site.key_pushes() == [] and site.requests == []
    assert "Verified" not in outcome.output


def test_every_identity_compares_both_generations_at_the_fence(site, monkeypatch):
    """The provisioning-response fence is the same for every identity. The verified pool
    (``model-b``) identity a passing bare-metal check hands to Connect compares the guest's config
    and both generations; so does a Google Cloud job's (``model-a``) identity; a receipt-mode
    lease identity (no generations stated) accepts a guest that states none."""
    from chutes.entrypoint import confidential as c

    fenced = []
    real = c._require_verified_placement

    def observed(payload, identity):
        fenced.append(identity)
        return real(payload, identity)

    monkeypatch.setattr(c, "_require_verified_placement", observed)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    identity = fenced[0]
    assert all(item == identity for item in fenced)
    assert identity["deployment_model"] == "model-b"
    payload = {"placed_config_id": site.a.config_id, "enrollment_generation": 1,
               "placement_generation": 1}
    real(dict(payload), identity)
    for changed in ({"enrollment_generation": 2}, {"enrollment_generation": None},
                    {"placement_generation": 2}, {"placement_generation": None},
                    {"placement_generation": "1"}, {"placed_config_id": "cfg-B"}):
        with pytest.raises(c.PlacementMismatch):
            real({**payload, **changed}, identity)
    model_a = {"config_id": "cfg-A", "deployment_model": "model-a",
               "generation": {"enrollment_generation": 1, "placement_generation": 1}}
    real({**payload, "placed_config_id": "cfg-A"}, model_a)
    with pytest.raises(c.PlacementMismatch):
        real({**payload, "placed_config_id": "cfg-A", "enrollment_generation": 2}, model_a)
    lease = {"config_id": "cfg-G", "deployment_model": "model-b", "generation": {"lease_id": "l"}}
    real(
        {"placed_config_id": "cfg-G", "enrollment_generation": None, "placement_generation": None},
        lease,
    )


# --- a generation counter is a JSON integer, never true or 1.0 (both models) ---

COUNTERS = ("enrollment_generation", "placement_generation")
MISSING = object()
NOT_THE_INTEGER = [True, 1.0, None, MISSING]
NOT_THE_INTEGER_IDS = ["true", "1.0", "null", "missing"]
TOKEN_KEY = "synthetic-test-token-key-not-a-secret!!!"


@pytest.fixture
def gcp_deploy_site(monkeypatch, tmp_path, attest):
    from runtime_statement_support import Site

    return Site(monkeypatch, tmp_path, attest)


@pytest.fixture(params=["model-b", "model-a"])
def either_site(request):
    return request.getfixturevalue("site" if request.param == "model-b" else "gcp_deploy_site")


def _stated(body, name, value):
    if value is MISSING:
        body.pop(name)
    else:
        body[name] = value
    return body


def _mismatch(outcome) -> bool:
    from chutes.entrypoint import confidential as c

    return c.PLACEMENT_MISMATCH in " ".join(outcome.output.split())


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("name", COUNTERS)
@pytest.mark.parametrize("value", NOT_THE_INTEGER, ids=NOT_THE_INTEGER_IDS)
def test_the_fence_refuses_a_status_counter_that_is_not_the_verified_integer(
    either_site, command, name, value
):
    site = either_site

    def guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=_stated(site.status_body(), name, value))
        return site.default_guest(request)

    site.guest = guest
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert _mismatch(outcome), outcome.output
    # Refused at the first status read: no /provision POST, no /wg/peer.
    assert site.requests == [("GET", "/provision/status")]
    assert site.key_pushes() == []
    assert "Verified and connected." not in outcome.output


@pytest.mark.parametrize("name", COUNTERS)
@pytest.mark.parametrize("value", [True, 1.0], ids=["true", "1.0"])
def test_ssh_refuses_a_provision_answer_counter_that_is_not_the_verified_integer(
    either_site, name, value
):
    site = either_site

    def guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=site.status_body(provisioned=False))
        if request.url.path == "/provision":
            return httpx.Response(200, json=_stated(site.status_body(), name, value))
        return site.default_guest(request)

    site.guest = guest
    outcome = site.run("ssh")
    assert outcome.exit_code == 10, outcome.output
    assert _mismatch(outcome), outcome.output
    assert [path for _, path in site.requests] == ["/provision/status", "/provision"]


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("name", COUNTERS)
def test_a_token_counter_of_true_fails_token_placement_before_any_guest_request(
    either_site, command, name
):
    """The live token's claim ``true`` is no integer: it is dropped to None and
    ``token_placement`` fails ``differs`` (exit 1) before any guest request."""
    site = either_site
    site.discovery["provision_token"] = site.a.token(**{name: True})
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    ((capture),) = site.captures
    assert capture["context"]["token_placement_claims"][name] is None
    assert failing(capture["rows"]) == {"token_placement"}
    token = next(row for row in capture["rows"] if row["row"] == "token_placement")
    assert token["detail"] == f"differs: {name}"
    assert site.requests == [] and site.key_pushes() == []


@pytest.mark.parametrize("name", COUNTERS)
def test_a_context_token_counter_of_true_is_refused_by_both_validators(bm, attest, name):
    from runtime_statement_support import context as gcp_deploy_context

    nonce = secrets.token_hex(32)
    for value, validate in (
        (bm_context(A, nonce, bm.kit), check.validate_bm_context),
        (gcp_deploy_context(Placement("A"), nonce), check.validate_context),
    ):
        validate(copy.deepcopy(value))
        value["token_placement_claims"][name] = True
        with pytest.raises(ValueError, match=f"token_placement_claims.{name} must be null"):
            validate(value)


@pytest.mark.parametrize("model", ["model-a", "model-b"])
def test_each_placement_compare_takes_a_counter_only_as_the_same_integer(monkeypatch, model):
    """The fence, the token-versus-response check and receipt mode's token check:
    a counter is equal only as the same JSON integer, on either side, for either model."""
    import jwt

    from chutes.entrypoint import confidential as c

    identity = {
        "server_id": "srv-counter",
        "config_id": "cfg-counter",
        "deployment_model": model,
        "generation": {"enrollment_generation": 1, "placement_generation": 1},
    }
    payload = {"placed_config_id": "cfg-counter", "enrollment_generation": 1, "placement_generation": 1,
               "ssh_host_keys": [{"type": "ssh-ed25519", "public_key": "ssh-ed25519 AAAACounter"}]}

    def token(**claims):
        body = {"scope": "workload_owner", "server_id": "srv-counter", "config_id": "cfg-counter",
                "enrollment_generation": 1, "placement_generation": 1, **claims}
        return jwt.encode(body, TOKEN_KEY, algorithm="HS256")

    # The integers pass every compare.
    c._require_verified_placement(dict(payload), identity)
    c._require_token_names_verified_placement(token(), identity)
    assert c._host_keys_for_token(dict(payload), token(), identity) == payload["ssh_host_keys"]
    assert c._host_keys_for_token(dict(payload), token()) == payload["ssh_host_keys"]
    for name in COUNTERS:
        for value in (True, 1.0, "1", None, MISSING):
            stated = _stated(dict(payload), name, value)
            with pytest.raises(c.PlacementMismatch):
                c._require_verified_placement(stated, identity)
            with pytest.raises(c.PlacementMismatch):
                c._host_keys_for_token(dict(stated), token(), identity)
            # Without a verified identity the token is the only reference.
            with pytest.raises(RuntimeError, match="workload generation changed"):
                c._host_keys_for_token(dict(stated), token())
            if value is not MISSING:
                # Receipt mode: the token's own claim.
                with pytest.raises(c.PlacementMismatch):
                    c._require_token_names_verified_placement(token(**{name: value}), identity)
        for value in (True, 1.0):
            # A verified counter that is not an integer names nothing a guest can match.
            odd = {**identity, "generation": {**identity["generation"], name: value}}
            with pytest.raises(c.PlacementMismatch):
                c._require_verified_placement(dict(payload), odd)
            with pytest.raises(c.PlacementMismatch):
                c._require_token_names_verified_placement(token(), odd)
            # A token counter that is not an integer never matches the guest's.
            with pytest.raises(RuntimeError, match="workload generation changed"):
                c._host_keys_for_token(dict(payload), token(**{name: value}))
            with pytest.raises(RuntimeError, match="workload generation changed"):
                c._host_keys_for_token(_stated(dict(payload), name, value), token(**{name: value}))
    # A token naming no counter compares none; a null verified counter matches only a null or
    # absent one.
    bare = jwt.encode({"scope": "workload_owner", "config_id": "cfg-counter"}, TOKEN_KEY,
                      algorithm="HS256")
    assert c._host_keys_for_token(dict(payload), bare) == payload["ssh_host_keys"]
    lease = {**identity, "generation": {"lease_id": "l"}}
    c._require_verified_placement({"placed_config_id": "cfg-counter"}, lease)
    c._require_verified_placement(
        {"placed_config_id": "cfg-counter", "enrollment_generation": None, "placement_generation": None},
        lease,
    )
    for value in (0, False, 1):
        with pytest.raises(c.PlacementMismatch):
            c._require_verified_placement(
                {"placed_config_id": "cfg-counter", "enrollment_generation": value}, lease
            )
