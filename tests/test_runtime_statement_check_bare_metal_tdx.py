"""The bare-metal check for a TDX pool job, mirroring ``test_runtime_statement_check_bare_metal``
(SEV-SNP): an Intel hardware root and the receipt pin's MRTD and RTMR0-3 against the verified
manifest. chutes-attest's real statement, receipt and manifest code runs, ``hardware_checks``
stubbed; no cosign on PATH."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import json
import secrets
import subprocess
from types import SimpleNamespace

import pytest

from bare_metal_support import (  # noqa: F401 - no_cosign_fixture is a fixture
    JOB_P1,
    JOB_P2,
    no_cosign_fixture,
    pool_site,
    selector,
)
from bare_metal_tdx_support import (
    TDX_EXPECTED_PLACEMENT,
    TDX_NAME_4,
    TDX_NAME_8,
    TdxPoolPlacement,
    TdxReceiptKit,
    bm_tdx_hardware,
    quote_registers,
    tdx_bm_context,
    tdx_catalog_manifest,
    tdx_kit,
    tdx_pool_site,
    tdx_registers,
    tdx_selector,
)
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import (  # noqa: F401 - attest_fixture is a fixture
    attest_fixture,
    failing,
)

pytestmark = pytest.mark.usefixtures("no_cosign")

A = TdxPoolPlacement("A", job_id=JOB_P1)
B = TdxPoolPlacement("B", job_id=JOB_P2)


@pytest.fixture
def bm(attest, monkeypatch):
    bm_tdx_hardware(monkeypatch, attest)
    receipt_kit = tdx_kit()
    return SimpleNamespace(attest=attest, kit=receipt_kit, receipt=receipt_kit.receipt())


def _evaluate(context, evidence, now=None):
    return asyncio.run(check.evaluate(evidence, context, now=now or datetime.now(timezone.utc)))


def _baseline(bm, placement=A, **evidence_options):
    nonce = secrets.token_hex(32)
    evidence_options.setdefault("receipt_id", bm.receipt["receipt_id"])
    evidence = placement.evidence(bm.attest, nonce, **evidence_options)
    return tdx_bm_context(A, nonce, bm.kit), evidence


def _rows(rows):
    return {row["row"]: row for row in rows}


def _manifest(context, raw):
    context["manifest_bytes"] = base64.b64encode(raw).decode()
    context["owner_trust"]["manifest_sha256"] = hashlib.sha256(raw).hexdigest()


# --- the context and the fifteen rows ---------------------------------------------------------


def test_a_valid_tdx_context_validates(bm):
    context, _ = _baseline(bm)
    check.validate_bm_context(context)
    check.validate_bm_pins(context["owner_trust"])
    assert context["owner_trust"]["platform"]["tee_type"] == "tdx"
    assert context["expected_placement"] == {"provider": "bare-metal", "tee_type": "tdx"}


def test_the_fifteen_rows_pass_on_the_website_s_4_vcpu_tdx_shape(bm):
    context, evidence = _baseline(bm)
    passed, rows, identity = _evaluate(context, evidence)
    assert passed, [(row["row"], row["status"], row["detail"]) for row in rows]
    assert [row["row"] for row in rows] == list(check.ROWS_BM_SNP) and len(rows) == 15
    assert identity["deployment_model"] == "model-b"
    found = _rows(rows)
    assert found["hardware"]["detail"] == "trust roots: intel=verified"
    assert found["platform"]["detail"] == (
        f"bare-metal TDX pool placement on your trust file's release, image and measurement "
        f"({TDX_NAME_4})"
    )
    assert found["expected_placement"]["detail"] == (
        "the website's record names a bare-metal TDX placement"
    )
    measurement = next(
        item for item in found["receipt_binding"]["checks"] if item["name"] == "measurement"
    )
    assert measurement == {
        "name": "measurement",
        "status": "pass",
        "detail": "the receipt's signed MRTD and RTMR0-3 (runtime RTMR3) are the verified "
        "manifest's",
    }
    assert found["receipt_binding"]["detail"].endswith(
        "and pins the verified manifest's TDX measurements"
    )
    assert found["release"]["detail"] == f"release {bm.receipt['document']['release_id']} is active"


def test_the_tdx_receipt_row_s_sub_checks_are_the_snp_ones(bm):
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


def test_with_records_the_tdx_receipt_row_prints_plain_passed(attest, monkeypatch):
    bm_tdx_hardware(monkeypatch, attest)
    receipt_kit = tdx_kit(reproduction=True, qualification=True)
    receipt = receipt_kit.receipt()
    nonce = secrets.token_hex(32)
    evidence = A.evidence(attest, nonce, receipt_id=receipt["receipt_id"])
    passed, rows, _ = _evaluate(tdx_bm_context(A, nonce, receipt_kit), evidence)
    assert passed, [(row["row"], row["status"], row["detail"]) for row in rows]


def _snp_file(context):
    """The file (pins) names SEV-SNP for this TDX placement and receipt."""
    context["owner_trust"]["platform"]["tee_type"] = "sev-snp"


def _boot_rtmr3_manifest(context):
    registers = {**quote_registers(TDX_NAME_4), "rtmr3": tdx_registers(TDX_NAME_4)["boot_rtmr3"]}
    _manifest(context, tdx_catalog_manifest(4, measurements=registers))


def _eight_vcpu_manifest(context):
    _manifest(context, tdx_catalog_manifest(8))


CASES = {
    # case: (context change, evidence options, statement placement, failing rows)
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
    "a receipt document changed, id kept": (
        lambda c: c["receipt"]["receipts"][0]["document"]["l0"].update(generation=18), {}, A,
        {"receipt"},
    ),
    "another receipt key": (
        lambda c: c["receipt"]["anchors"].update(
            receipt_public_keys=TdxReceiptKit().anchors()["receipt_public_keys"]
        ),
        {}, A, {"receipt"},
    ),
    "another relayed receipt id": (None, {"receipt_id": "e" * 64}, A, {"receipt_binding"}),
    "a retired release": (None, {"release_status": "retired"}, A, {"release"}),
    "the 8-vCPU manifest on the 4-vCPU machine": (
        _eight_vcpu_manifest, {}, A, {"hardware", "receipt_binding", "platform"},
    ),
    "a manifest pinning the boot RTMR3": (
        _boot_rtmr3_manifest, {}, A, {"hardware", "receipt_binding"},
    ),
    "an AMD root on a TDX placement": (None, {}, A, {"hardware"}),
    "the file names SEV-SNP": (
        _snp_file, {}, A, {"hardware", "platform", "expected_placement", "website_record"},
    ),
    "an SEV-SNP expected placement": (
        lambda c: c.update(expected_placement={"provider": "bare-metal", "tee_type": "sev-snp"}),
        {}, A, {"expected_placement"},
    ),
    "a GCP TDX expected placement": (
        lambda c: c.update(expected_placement={"provider": "gcp", "tee_type": "tdx"}), {}, A,
        {"expected_placement"},
    ),
    "a bare-metal placement naming no TEE": (
        lambda c: c.update(expected_placement={"provider": "bare-metal", "tee_type": None}),
        {}, A, set(),
    ),
    "the website's digest": (
        lambda c: c["website_record"]["statement_expectations"].update(
            container_manifest_digest="sha256:" + "7" * 64
        ),
        {}, A, {"website_record"},
    ),
    "the website's SEV-SNP platform": (
        lambda c: c["website_record"]["statement_expectations"]["platform"].update(
            tee_type="sev-snp"
        ),
        {}, A, {"website_record"},
    ),
    "a direct relay": (None, {"relay": "direct"}, A, {"relay"}),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_tdx_offline_cases(bm, attest, monkeypatch, name):
    change, options, placement, expected = CASES[name]
    if name == "an AMD root on a TDX placement":
        bm_tdx_hardware(monkeypatch, attest, roots={"amd": "verified"})
    nonce = secrets.token_hex(32)
    options = {"receipt_id": bm.receipt["receipt_id"], **options}
    evidence = placement.evidence(bm.attest, nonce, **options)
    context = tdx_bm_context(A, nonce, bm.kit)
    if change is not None:
        change(context)
    passed, rows, identity = _evaluate(context, evidence)
    assert failing(rows) == expected, [
        (row["row"], row["detail"]) for row in rows if row["status"] == "fail"
    ]
    assert not any(row["status"] == "not_run" for row in rows)
    assert passed is (not expected) and (identity is None) is bool(expected)


def test_a_receipt_pin_other_than_the_manifest_fails_the_measurement_sub_check(attest, monkeypatch):
    """The receipt's signed RTMR1 differs from the (hardware-matching) manifest's: the
    ``measurement`` sub-check names the register; nothing else fails."""
    bm_tdx_hardware(monkeypatch, attest)
    receipt_kit = TdxReceiptKit(pins={TDX_NAME_4: {"rtmr1": "E" * 96}})
    receipt = receipt_kit.receipt()
    nonce = secrets.token_hex(32)
    evidence = A.evidence(attest, nonce, receipt_id=receipt["receipt_id"])
    passed, rows, _ = _evaluate(tdx_bm_context(A, nonce, receipt_kit), evidence)
    assert failing(rows) == {"receipt_binding"}
    measurement = next(
        item for item in _rows(rows)["receipt_binding"]["checks"] if item["name"] == "measurement"
    )
    assert measurement == {"name": "measurement", "status": "fail", "detail": "differs: rtmr1"}


def test_an_snp_statement_on_a_tdx_file_fails_closed(bm, attest, monkeypatch):
    """An SEV-SNP pool placement's evidence checked against a TDX file: refused."""
    from bare_metal_support import PoolPlacement, bm_hardware, kit

    bm_hardware(monkeypatch, attest)
    snp = PoolPlacement("A", job_id=JOB_P1)
    nonce = secrets.token_hex(32)
    evidence = snp.evidence(attest, nonce, receipt_id=kit().receipt()["receipt_id"])
    passed, rows, identity = _evaluate(tdx_bm_context(snp, nonce, bm.kit), evidence)
    assert not passed and identity is None
    assert {"hardware", "receipt_binding", "platform"} <= failing(rows)


def test_every_tdx_row_runs_with_no_cosign_and_no_subprocess(bm, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a subprocess was started")

    monkeypatch.setattr(subprocess, "run", forbidden)
    context, evidence = _baseline(bm)
    passed, rows, _ = _evaluate(context, evidence)
    assert passed and len(rows) == 15


def test_a_tdx_capture_validates_as_a_bare_metal_capture(bm):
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
    assert _evaluate(capture["context"], capture["evidence"], now)[1] == rows


def test_the_expected_placements_and_roots_per_tee():
    """The SEV-SNP constants name AMD and ``sev-snp``; TDX's beside them name Intel and ``tdx``."""
    assert check.BM_REQUIRED_ROOTS_BY_TEE == {
        "sev-snp": {"amd": "verified"},
        "tdx": {"intel": "verified"},
    }
    assert check.BM_REQUIRED_ROOTS == {"amd": "verified"}
    assert check.BM_EXPECTED_PLACEMENTS_BY_TEE["sev-snp"] == check.BM_EXPECTED_PLACEMENTS == (
        {"provider": "bare-metal", "tee_type": None},
        {"provider": "bare-metal", "tee_type": "sev-snp"},
    )
    assert check.BM_EXPECTED_PLACEMENTS_BY_TEE["tdx"] == (
        {"provider": "bare-metal", "tee_type": None},
        TDX_EXPECTED_PLACEMENT,
    )


# --- the live check -----------------------------------------------------------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return tdx_pool_site(monkeypatch, tmp_path, attest)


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


def test_a_tdx_bare_metal_connect_prints_the_lines_in_order_and_binds_the_tunnel(site):
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output.startswith(_golden(site) + "\n"), outcome.output
    assert site.operations() == ["connect", "evidence"]
    assert site.calls == ["verify", "pin"]
    # The profile's key push (its placement-checked status read), then the tunnel's.
    assert site.requests[:3] == [
        ("GET", "/provision/status"), ("GET", "/provision/status"), ("POST", "/wg/peer")
    ]
    ((capture),) = site.captures
    assert capture["schema"] == "gcpx.g4b2-capture.v1" and capture["passed"] is True
    check.validate_bm_capture(json.loads(json.dumps(capture)))
    assert capture["context"]["expected_placement"] == TDX_EXPECTED_PLACEMENT
    assert capture["context"]["owner_trust"]["platform"]["tee_type"] == "tdx"
    assert capture["context"]["owner_trust"]["manifest_sha256"] == hashlib.sha256(
        tdx_catalog_manifest(4)
    ).hexdigest()


def test_the_8_vcpu_tdx_selection_uses_the_file_s_8_vcpu_entry(site):
    site.selector = tdx_selector(8)
    site.evidence_options.update(measurement=TDX_NAME_8, machine=TDX_NAME_8)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((capture),) = site.captures
    assert base64.b64decode(capture["context"]["manifest_bytes"]) == tdx_catalog_manifest(8)


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_tdx_job_placed_on_an_snp_host_is_refused_before_any_guest_request(site, command):
    """The validator places a pool job on any host: a TDX file has no entry for the SEV-SNP
    base image the website then selects, so the client refuses before any guest request."""
    site.selector = selector(4)
    outcome = site.run(command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith("Trust file refused (trust_file_other_platform): "), (
        outcome.output
    )
    assert site.requests == [] and site.captures == [] and site.key_pushes() == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_an_snp_job_placed_on_a_tdx_host_is_refused_before_any_guest_request(
    monkeypatch, tmp_path, attest, command
):
    """And the reverse: an SEV-SNP file has no entry for a TDX base image."""
    snp = pool_site(monkeypatch, tmp_path, attest)
    snp.selector = tdx_selector(4)
    outcome = snp.run(command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith("Trust file refused (trust_file_other_platform): "), (
        outcome.output
    )
    assert snp.requests == [] and snp.captures == []


def test_the_gate_admits_a_bare_metal_tdx_manifest(capsys):
    """A ``bare-metal``/``tdx`` manifest passes the gate (to the context's own rules: here an
    incomplete context, so the check cannot run); never the gate's refusal line."""
    import typer

    with pytest.raises(typer.Exit) as exited:
        check.check_or_exit(
            {"mode": check.BARE_METAL_MODE},
            manifest=SimpleNamespace(provider="bare-metal", tee_type="tdx"),
            manifest_bytes=tdx_catalog_manifest(4),
            cert_spki_sha256="a" * 64,
            expected_gcp_identity=None,
            model_a_identity=None,
        )
    assert exited.value.exit_code == 10
    err = capsys.readouterr().err
    assert "a runtime statement check for a bare-metal job" not in err
    assert "The runtime statement check cannot run" in err


def test_a_tdx_bare_metal_check_with_a_model_a_identity_cannot_run(capsys):
    import typer

    with pytest.raises(typer.Exit) as exited:
        check.check_or_exit(
            {"mode": check.BARE_METAL_MODE},
            manifest=SimpleNamespace(provider="bare-metal", tee_type="tdx"),
            manifest_bytes=tdx_catalog_manifest(4),
            cert_spki_sha256="a" * 64,
            expected_gcp_identity=None,
            model_a_identity={"token": "x"},
        )
    assert exited.value.exit_code == 10
    assert (
        "a bare-metal job has no GCE instance identity and no signed identity statement from the "
        "validator"
    ) in (
        capsys.readouterr().err
    )


def test_the_snp_rows_beside_tdx_pass_with_the_snp_texts(attest, monkeypatch):
    """The SEV-SNP check beside TDX: its fifteen rows pass with the AMD root, with the SEV-SNP
    texts."""
    from bare_metal_support import PoolPlacement, bm_context, bm_hardware, kit

    bm_hardware(monkeypatch, attest)
    receipt_kit = kit()
    snp = PoolPlacement("A", job_id=JOB_P1)
    nonce = secrets.token_hex(32)
    evidence = snp.evidence(attest, nonce, receipt_id=receipt_kit.receipt()["receipt_id"])
    passed, rows, _ = _evaluate(bm_context(snp, nonce, receipt_kit), evidence)
    assert passed
    found = _rows(rows)
    assert found["hardware"]["detail"] == "trust roots: amd=verified"
    assert found["platform"]["detail"].startswith(
        "bare-metal SEV-SNP pool placement on your trust file's"
    )
    assert found["expected_placement"]["detail"] == (
        "the website's record names a bare-metal SEV-SNP placement"
    )
    assert found["receipt_binding"]["detail"].endswith(
        "and pins the verified manifest's SNP measurement"
    )
