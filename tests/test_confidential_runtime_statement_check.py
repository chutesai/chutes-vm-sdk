"""Connect checks the runtime statement of a Google Cloud job, on SEV-SNP and on TDX, against the
owner's trust file saved at review. Synthetic inputs (``runtime_statement_support``); a failed
check exits 1 before ``/provision`` or ``/wg/peer``, an input error exits 2 before any request to
the guest.
"""

import asyncio
import base64
import copy
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

import pytest
import requests

from chutes.entrypoint import confidential
from chutes.entrypoint import runtime_statement_check as check
from chutes.util.placement_identity import project_statement_identity
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    ALLOWANCE_LINE,
    CHUTE_ID,
    DEV_FLAG,
    FAILED_LINE,
    GCP_TDX_PROVIDER_ROOT_DETAIL,
    IDENTITY,
    JOB_B,
    OTHER_LAUNCH_KEY,
    PASS_LINE,
    PROVIDER_LINE_TDX,
    TDX_MANIFEST_BYTES,
    TDX_PROVENANCE_DETAIL,
    JOB_A,
    REVIEW_A,
    REVIEW_B,
    FakeResponse,
    Placement,
    Site,
    attest_fixture,
    context,
    expectations,
    failing,
    forged,
    manifest_bytes,
    pass_hardware,
    pins,
    tdx_hardware,
    tdx_manifest,
    tdx_placement,
    trust_line,
)

NOW = datetime(2026, 10, 16, 18, 0, 0, tzinfo=timezone.utc)


def _evaluate(evidence, value, now=NOW):
    return asyncio.run(check.evaluate(evidence, value, now=now))


def _baseline(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    return a, a.evidence(attest, nonce, now=NOW), context(a, nonce)


# --- evaluate(): rows, sets and the context ------------------------------------------------------


def test_baseline_passes_every_row_in_order(attest, monkeypatch):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    passed, rows, identity = _evaluate(a.evidence(attest, nonce, now=NOW), context(a, nonce))
    assert passed is True, failing(rows)
    assert [row["row"] for row in rows] == list(check.ROWS_SNP)
    assert all(row["status"] == "pass" for row in rows)
    assert identity == {
        **a.identity(),
        "generation": {
            "boot_generation": 1,
            "enrollment_generation": 1,
            "placement_generation": 1,
            "process_incarnation": "proc-A",
            "workload_process_incarnation": "workload-A",
        },
    }
    # The hardware rows run with the GCE identity and the module's fixed inputs only.
    assert calls == [
        {
            "allow_advisories": False,
            "timeout": check.HARDWARE_TIMEOUT_SECONDS,
            "gcp_identity": IDENTITY,
            "now": int(NOW.timestamp()),
        }
    ]
    posture = rows[check.ROWS_SNP.index("posture")]
    assert DEV_FLAG + " (development allowance)" in posture["detail"]
    intent = rows[check.ROWS_SNP.index("intent")]
    assert {"serving_key", "statement_posture", "code_intent"} <= {
        item["name"] for item in intent["checks"] if item["status"] == "pass"
    }
    json.dumps(rows)  # rows are JSON, as the saved capture holds them


def _b_placement():
    return Placement(
        "B", server_id="gcp-srv-B", config_id="cfg-B", instance_id="inst-B", job_id=JOB_B
    )


MUTATIONS = {
    # Changes to a passing synthetic baseline (another machine's statement needs real hardware
    # evidence). The digest and the code hash change the trust file's pins, which the website's
    # record then differs from.
    "digest": (
        lambda value, evidence, b: value["owner_trust"].update(
            container_manifest_digest="sha256:" + "9" * 64
        ),
        {"intent", "workload", "website_record"},
    ),
    "code hash": (
        lambda value, evidence, b: value["owner_trust"].update(code_sha256="8" * 64),
        {"intent", "workload", "website_record"},
    ),
    "nonce": (
        lambda value, evidence, b: value.update(nonce=secrets.token_hex(32)),
        {"statement"},
    ),
    "B's token claims": (
        lambda value, evidence, b: value.update(token_placement_claims=b.claims()),
        {"token_placement"},
    ),
    "B's pinned key": (
        lambda value, evidence, b: value.update(cert_spki_sha256=b.agent_spki),
        {"agent_key"},
    ),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_each_mutation_fails_exactly_its_rows(attest, monkeypatch, name):
    a, evidence, baseline = _baseline(attest, monkeypatch)
    b = _b_placement()
    assert _evaluate(evidence, baseline)[0] is True
    value = copy.deepcopy(baseline)
    assert json.dumps(value, sort_keys=True) == json.dumps(baseline, sort_keys=True)
    mutate, expected = MUTATIONS[name]
    mutate(value, evidence, b)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert failing(rows) == expected
    if expected == {"statement"}:
        assert all(row["status"] == "not_run" for row in rows[1:])
    else:
        assert all(row["status"] in ("pass", "fail") for row in rows)


def test_an_expired_statement_fails_the_statement_row_only(attest, monkeypatch):
    _, evidence, value = _baseline(attest, monkeypatch)
    expires = datetime.fromisoformat(evidence["statement"]["expires_at"].replace("Z", "+00:00"))
    passed, rows, _ = _evaluate(evidence, value, now=expires + timedelta(seconds=1))
    assert passed is False
    assert failing(rows) == {"statement"}
    assert [row["status"] for row in rows[1:]] == ["not_run"] * (len(rows) - 1)


def test_statement_issued_in_the_future_names_this_computers_clock(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    evidence = a.evidence(attest, nonce, now=NOW, issued_delta=1.584)
    passed, rows, _ = _evaluate(evidence, context(a, nonce))
    assert passed is False and failing(rows) == {"statement"}
    assert rows[0]["detail"] == (
        "the statement was issued 1.584 s after this computer's current time: this computer's "
        "clock is behind (or the machine's is ahead); synchronise the clock and connect again."
    )
    # The rule itself is the library's: the same statement passes once the clock has caught up.
    assert _evaluate(evidence, context(a, nonce), now=NOW + timedelta(seconds=2))[0] is True


def test_missing_gce_identity_fails_before_hardware_checks_run(attest, monkeypatch):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    value = context(a, nonce, expected_gcp_identity=None)
    passed, rows, _ = _evaluate(a.evidence(attest, nonce, now=NOW), value)
    # No GCE identity names a zone either.
    assert passed is False and failing(rows) == {"gcp_identity", "instance_policy"}
    assert rows[check.ROWS_SNP.index("hardware")]["status"] == "not_run"
    assert calls == []


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.update(extra="x"),
        lambda value: value.pop("nonce"),
        lambda value: value.update(provision_token="header.payload.signature"),
        lambda value: value.update(schema="chutes.g4-statement-context.v1"),
        lambda value: value.pop("model_a_identity"),
        lambda value: value.update(model_a_identity="header.payload.signature"),
        lambda value: value.update(nonce="AB" * 32),
        lambda value: value.update(job_id=7),
        lambda value: value.update(cert_spki_sha256="z" * 64),
        lambda value: value.update(placement_identity=None),
        lambda value: value.update(serving_spki_sha256=None),
        lambda value: value["token_placement_claims"].update(jti="x"),
        lambda value: value["token_placement_claims"].update(server_id=1.5),
        lambda value: value.update(allowed_dev_flags=["OTHER_FLAG"]),
        lambda value: value.update(allowed_dev_flags=[DEV_FLAG, DEV_FLAG]),
        lambda value: value.update(manifest_bytes="not base64!"),
        lambda value: value.update(manifest_bytes=base64.b64encode(b"[]").decode()),
        lambda value: value.update(expected_placement={"provider": "gcp"}),
        lambda value: value.update(expected_gcp_identity={"expected_zone": "z"}),
        # v2's statement_expectations key is refused; owner_trust and website_record are closed.
        lambda value: value.update(statement_expectations=expectations()),
        lambda value: value.update(schema="chutes.g4-statement-context.v2"),
        lambda value: value.pop("owner_trust"),
        lambda value: value.update(owner_trust=None),
        lambda value: value["owner_trust"].update(extra=1),
        lambda value: value["owner_trust"].update(schema="chutes.owner-trust-pins.v2"),
        lambda value: value["owner_trust"].pop("manifest_sha256"),
        lambda value: value["owner_trust"].update(trust_file_sha256="F" * 64),
        lambda value: value["owner_trust"].update(chute_id=None),
        lambda value: value["owner_trust"].update(chute_version=None),
        lambda value: value["owner_trust"].update(code_sha256=7),
        lambda value: value["owner_trust"].update(container_manifest_digest="d" * 64),
        lambda value: value["owner_trust"]["platform"].update(tee_type="snp"),
        lambda value: value["owner_trust"]["platform"].pop("release_id"),
        lambda value: value["owner_trust"]["instance_policy"].update(project="p"),
        lambda value: value["owner_trust"]["instance_policy"].update(
            provider_identity_assurance="google-attested"
        ),
        lambda value: value["owner_trust"]["instance_policy"].update(zone=""),
        lambda value: value.pop("website_record"),
        lambda value: value.update(website_record=None),
        lambda value: value["website_record"].update(extra=1),
        lambda value: value["website_record"].pop("review_id"),
        lambda value: value["website_record"].update(review_id=7),
        lambda value: value["website_record"]["statement_expectations"].update(extra=1),
    ],
)
def test_context_is_closed_and_typed_before_any_row(attest, monkeypatch, change):
    calls = []
    pass_hardware(monkeypatch, attest, calls=calls)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    value = context(a, nonce)
    change(value)
    with pytest.raises(ValueError):
        _evaluate(a.evidence(attest, nonce, now=NOW), value)
    with pytest.raises(ValueError):
        check.validate_context(value)
    assert calls == []


def test_a_naive_clock_is_refused_before_any_row(attest, monkeypatch):
    _, evidence, value = _baseline(attest, monkeypatch)
    with pytest.raises(ValueError, match="timezone-aware"):
        _evaluate(evidence, value, now=NOW.replace(tzinfo=None))


def test_no_profile_allows_the_development_flag(attest, monkeypatch):
    """No built-in profile accepts CHUTES_SEND_CLIENT_CERT_HEADER: under vms (or any other
    profile) a statement that reports it fails."""
    assert check.DEV_STATEMENT_FLAGS == (DEV_FLAG,)
    for profile in ("vms", "other-profile", "", None):
        assert check.allowed_dev_flags(profile) == []
    _, evidence, value = _baseline(attest, monkeypatch)
    value["allowed_dev_flags"] = check.allowed_dev_flags("vms")
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False and failing(rows) == {"intent", "posture"}


def test_token_placement_claims_keep_four_names_and_no_credential():
    a = Placement("A")
    # A canonical base64url signature segment (12 bytes, no padding): PyJWT 2.15 refuses a
    # non-canonical one even unverified.
    marker = base64.urlsafe_b64encode(b"SIGNATUREMKR").decode().rstrip("=")
    token = a.token(signature=marker, jti="j", exp=1, placement_binding={"x": 1})
    assert check.token_placement_claims(token) == a.claims()
    assert check.token_placement_claims(None) is None
    assert check.token_placement_claims("") is None
    nothing = dict.fromkeys(check.TOKEN_CLAIM_NAMES)
    assert check.token_placement_claims("not-a-token") == nothing
    assert check.token_placement_claims(42) == nothing
    odd = check.token_placement_claims(
        a.token(server_id=True, config_id=["c"], placement_generation=1.0)
    )
    assert odd == {
        "server_id": None,
        "config_id": None,
        "enrollment_generation": 1,
        "placement_generation": None,
    }
    assert marker not in json.dumps(check.token_placement_claims(token)) and token not in json.dumps(check.token_placement_claims(token))


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.update(schema="chutes.gcp-deploy-statement-expectations.v2"),
        lambda value: value.pop("recorded_at"),
        lambda value: value.update(extra=1),
        lambda value: value.update(owner=""),
        lambda value: value.update(job_id="job\x1b"),
        lambda value: value.update(chute_id=None),
        lambda value: value.update(chute_version="v" * 129),
        lambda value: value.update(container_manifest_digest="d" * 64),
        lambda value: value.update(code_sha256="C" * 64),
        lambda value: value.update(recorded_at=True),
        lambda value: value.update(recorded_at=-1),
        lambda value: value.update(recorded_at=float("nan")),
        lambda value: value["platform"].update(provider="aws"),
        lambda value: value["platform"].update(tee_type="snp"),
        lambda value: value["platform"].update(deployment_model="model-c"),
        lambda value: value["platform"].update(image_sha256="0"),
        lambda value: value["platform"].update(release_id=""),
        lambda value: value["platform"].pop("measurement_name"),
        lambda value: value.update(platform=[]),
    ],
)
def test_statement_expectations_are_validated_strictly(change):
    value = expectations()
    assert check.validate_statement_expectations(value) == value
    change(value)
    with pytest.raises(ValueError):
        check.validate_statement_expectations(value)


def test_statement_expectations_accept_a_tdx_record_for_the_gate():
    """A TDX launch record is well formed (the gate, not the schema, refuses it: exit 1)."""
    value = expectations()
    value["platform"]["tee_type"] = "tdx"
    assert check.validate_statement_expectations(value)["platform"]["tee_type"] == "tdx"


# --- the live check: chutes connect / chutes ssh under the vms profile -------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


@pytest.mark.parametrize("details", [False, True])
def test_a_passing_check_prints_the_line_then_connects(site, details):
    outcome = site.run("connect", *(["--details"] if details else []))
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    assert lines.count(PASS_LINE) == 1 and ALLOWANCE_LINE not in lines
    # The pass line, then the trust line (the vms profile allows no development flag).
    first = lines.index(PASS_LINE)
    assert lines[first:first + 2] == [PASS_LINE, trust_line(REVIEW_A, JOB_A, site.trust_sha256)]
    assert "Trust policy: Your trust file saved at review" in lines
    gcp_line = next(
        index for index, line in enumerate(lines) if "Google-rooted vTPM, instance" in line
    )
    assert lines.index(PASS_LINE) < gcp_line < lines.index("Verified and connected.")
    assert site.operations() == ["connect", "evidence"]
    assert site.calls == ["verify", "pin"]
    # The verified statement's placement binds the tunnel: a tokened status read first. The
    # profile's key push (its own placement-checked status read) comes before the tunnel.
    assert site.requests[:3] == [
        ("GET", "/provision/status"), ("GET", "/provision/status"), ("POST", "/wg/peer")
    ]
    ((capture),) = site.captures
    assert capture["passed"] is True
    assert ("Runtime statement check" in outcome.output) is details
    assert "(development allowance)" not in outcome.output
    connect_body = site.broker_calls[0][1]
    assert connect_body["statement_check"] is True
    # SEV-SNP prints no provider-root line, whatever the connect body announces.
    assert connect_body["statement_check_tdx"] is True
    # The owner-trust capability, and the owner trust mode (a trust file).
    assert connect_body["owner_trust"] is True and connect_body["trust_mode"] == "owner"
    assert PROVIDER_LINE_TDX not in lines
    # The check read the file's pins and the website's own record.
    assert capture["context"]["owner_trust"]["trust_file_sha256"] == site.trust_sha256
    assert capture["context"]["website_record"] == {
        "review_id": REVIEW_A, "statement_expectations": site.expectations
    }
    evidence_body = site.broker_calls[1][1]
    assert set(evidence_body) == {"runtime", "workload_id", "nonce"}
    assert evidence_body["runtime"] == "job" and re.fullmatch(r"[0-9a-f]{64}", evidence_body["nonce"])


def test_no_allowance_line_without_the_development_flag(site):
    site.evidence_options = {"dev_flags": ()}
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert PASS_LINE in outcome.output and ALLOWANCE_LINE not in outcome.output


def _set_identity(site, path, value):
    target = site.discovery["placement_identity"]
    *parents, name = path.split(".")
    for parent in parents:
        target = target[parent]
    target[name] = value


def _agent_key(site):
    other = Placement("Z")
    site.pinned_spki = other.agent_spki
    site.discovery["cert_spki_sha256"] = other.agent_spki


def _server(site):
    site.discovery["server_id"] = "gcp-srv-Z"
    site.job["server_id"] = "gcp-srv-Z"


def _hardware(**options):
    def mutate(site, monkeypatch):
        chosen = dict(options)
        if "checks" in chosen:
            Check = site.attest.verifier.Check
            chosen["checks"] = [
                Check(name, passed, detail, skipped=skipped)
                for name, passed, detail, skipped in chosen["checks"]
            ]
        pass_hardware(monkeypatch, site.attest, **chosen)

    return mutate


def _intent_raises(site, monkeypatch):
    def intent_checks(bundle, intent):
        raise ValueError("delegation differs from the signed placement")

    monkeypatch.setattr(site.attest.runtime_verifier, "intent_checks", intent_checks)


def _debug(value):
    value["posture"]["debug_attribute"] = True


def _serving_is_agent(value):
    value["posture"]["serving_key_is_agent_key"] = True


def _file(path, value):
    """Change the trust file the Site saves (``site.trust``) at ``path`` (dotted)."""

    def mutate(site):
        target = site.trust
        *parents, name = path.split(".")
        for parent in parents:
            target = target[parent]
        target[name] = value

    return mutate


FIELD_FAILURES = {
    # The trust file's pins against the signed statement; the website's record, unchanged, then
    # differs from the file too.
    "file.chute": (
        _file("workload.chute_id", CHUTE_ID.replace("2", "4")),
        {"intent", "workload", "website_record"},
    ),
    "file.chute_version": (_file("workload.chute_version", "v-other"), {"website_record"}),
    "file.digest": (
        _file("workload.container_manifest_digest", "sha256:" + "9" * 64),
        {"intent", "workload", "website_record"},
    ),
    "file.code": (
        _file("workload.code_sha256", "8" * 64), {"intent", "workload", "website_record"}
    ),
    "file.platform.release_id": (
        _file("platform.release_id", "rel-other"), {"platform", "website_record"}
    ),
    "file.platform.image_sha256": (
        _file("platform.image_sha256", "7" * 64), {"platform", "website_record"}
    ),
    "file.platform.measurement_name": (
        _file("platform.measurement_name", "cpu-gcp-snp-other"), {"platform", "website_record"}
    ),
    "file.platform.tee_type": (
        _file("platform.tee_type", "tdx"), {"platform", "website_record"}
    ),
    # The instance policy (pinned from the offer: provider, TEE, zone, assurance).
    "file.instance_policy.zone": (_file("instance_policy.zone", "europe-west4-a"), {"instance_policy"}),
    "file.instance_policy.assurance": (
        _file("instance_policy.provider_identity_assurance", "unassured"), {"instance_policy"}
    ),
    "file.instance_policy.tee_type": (_file("instance_policy.tee_type", "tdx"), {"instance_policy"}),
    "website.gce_zone": (
        lambda s: s.identity.update(expected_zone="europe-west4-a"), {"instance_policy"}
    ),
    # The website's own launch record against the trust file: website_record only.
    "website.owner": (lambda s: s.expectations.update(owner="other-owner"), {"website_record"}),
    "website.job": (lambda s: s.expectations.update(job_id=JOB_B), {"website_record"}),
    "website.chute": (
        lambda s: s.expectations.update(chute_id=CHUTE_ID.replace("2", "4")), {"website_record"}
    ),
    "website.chute_version": (
        lambda s: s.expectations.update(chute_version="v-other"), {"website_record"}
    ),
    "website.digest": (
        lambda s: s.expectations.update(container_manifest_digest="sha256:" + "9" * 64),
        {"website_record"},
    ),
    "website.code": (lambda s: s.expectations.update(code_sha256="8" * 64), {"website_record"}),
    "website.platform.release_id": (
        lambda s: s.expectations["platform"].update(release_id="rel-other"), {"website_record"}
    ),
    "website.platform.image_sha256": (
        lambda s: s.expectations["platform"].update(image_sha256="7" * 64), {"website_record"}
    ),
    "website.platform.measurement_name": (
        lambda s: s.expectations["platform"].update(measurement_name="cpu-gcp-snp-other"),
        {"website_record"},
    ),
    "website.platform.provider": (
        lambda s: s.expectations["platform"].update(provider="bare-metal"), {"website_record"}
    ),
    "website.platform.tee_type": (
        lambda s: s.expectations["platform"].update(tee_type="tdx"), {"website_record"}
    ),
    "website.platform.deployment_model": (
        lambda s: s.expectations["platform"].update(deployment_model="model-b"),
        {"website_record"},
    ),
    "website.review_id": (lambda s: setattr(s, "review_id", REVIEW_B), {"website_record"}),
    "website.review_id_absent": (lambda s: setattr(s, "review_id", None), {"website_record"}),
    "website.record_absent": (lambda s: setattr(s, "expectations", None), {"website_record"}),
    "expected_placement.tee_type": (
        lambda s: s.expected_placement.update(tee_type="tdx"),
        {"expected_placement"},
    ),
    "expected_placement.provider": (
        lambda s: s.expected_placement.update(provider="bare-metal", tee_type=None),
        {"expected_placement"},
    ),
    # The pinned channel key against the statement's agent key.
    "agent_key": (_agent_key, {"agent_key"}),
    # Owner discovery's placement identity and server against the statement.
    "identity.config_id": (
        lambda s: _set_identity(s, "config_id", "cfg-Z"),
        {"intent", "placement"},
    ),
    "identity.instance_id": (lambda s: _set_identity(s, "instance_id", "inst-Z"), {"placement"}),
    "identity.server_id": (lambda s: _set_identity(s, "server_id", "gcp-srv-Z"), {"placement"}),
    "identity.deployment_model": (
        lambda s: _set_identity(s, "deployment_model", "model-b"),
        {"placement"},
    ),
    "identity.cert_spki_sha256": (
        lambda s: _set_identity(s, "cert_spki_sha256", "6" * 64),
        {"placement"},
    ),
    "identity.serving_spki_sha256": (
        lambda s: _set_identity(s, "serving_spki_sha256", "6" * 64),
        {"placement"},
    ),
    "identity.enrollment_generation": (
        lambda s: _set_identity(s, "generation.enrollment_generation", 2),
        {"placement"},
    ),
    "identity.placement_generation": (
        lambda s: _set_identity(s, "generation.placement_generation", 2),
        {"placement"},
    ),
    "identity.boot_generation": (
        lambda s: _set_identity(s, "generation.boot_generation", 2),
        {"placement"},
    ),
    "identity.workload_process_incarnation": (
        lambda s: _set_identity(s, "generation.workload_process_incarnation", "workload-Z"),
        {"placement"},
    ),
    "discovery.instance_id": (
        lambda s: s.discovery.update(instance_id="inst-Z"),
        {"intent"},
    ),
    "discovery.serving_spki_sha256": (
        lambda s: s.discovery.update(serving_spki_sha256="6" * 64),
        {"intent"},
    ),
    "server": (_server, {"placement"}),
    # Posture, GPU and relay.
    "dev_flags.other": (
        lambda s: s.evidence_options.update(dev_flags=("OTHER_FLAG",)),
        {"intent", "posture"},
    ),
    "dev_flags.allowed_and_other": (
        lambda s: s.evidence_options.update(dev_flags=(DEV_FLAG, "OTHER_FLAG")),
        {"intent", "posture"},
    ),
    "debug_attribute": (
        lambda s: s.evidence_options.update(mutate=_debug),
        {"intent", "posture"},
    ),
    "serving_key_is_agent_key": (
        lambda s: s.evidence_options.update(mutate=_serving_is_agent),
        {"intent"},
    ),
    "gpu": (lambda s: s.evidence_options.update(gpu=True), {"posture"}),
    "relay": (lambda s: s.evidence_options.update(relay="direct"), {"relay"}),
    # Freshness and the nonce.
    "nonce": (
        lambda s: s.evidence_options.update(statement_nonce=secrets.token_hex(32)),
        {"statement"},
    ),
    "expired": (
        lambda s: s.evidence_options.update(issued_delta=-200.0, lifetime=120.0),
        {"statement"},
    ),
    "issued_in_the_future": (
        lambda s: s.evidence_options.update(issued_delta=30.0),
        {"statement"},
    ),
    # The provisioning token's placement claims.
    "token.none": (lambda s: s.discovery.update(provision_token=None), {"token_placement"}),
    "token.undecodable": (
        lambda s: s.discovery.update(provision_token="not-a-token"),
        {"token_placement"},
    ),
    "token.server": (
        lambda s: s.discovery.update(provision_token=s.a.token(server_id="gcp-srv-Z")),
        {"token_placement"},
    ),
    "token.config": (
        lambda s: s.discovery.update(provision_token=s.a.token(config_id="cfg-Z")),
        {"token_placement"},
    ),
    "token.placement_generation": (
        lambda s: s.discovery.update(provision_token=s.a.token(placement_generation=2)),
        {"token_placement"},
    ),
    "token.enrollment_generation": (
        lambda s: s.discovery.update(provision_token=s.a.token(enrollment_generation=2)),
        {"token_placement"},
    ),
}
MONKEYPATCHED_FAILURES = {
    "hardware.row": (
        _hardware(checks=[("hardware_signature", False, "bad VCEK chain", False)]),
        {"hardware"},
    ),
    "hardware.skipped": (
        _hardware(
            checks=[
                ("hardware_signature", True, "", False),
                ("provider_measurements", True, "", True),
            ]
        ),
        {"hardware"},
    ),
    "hardware.google_partial": (
        _hardware(roots={"amd": "verified", "google": "partial"}),
        {"hardware"},
    ),
    "hardware.google_failed": (
        _hardware(roots={"amd": "verified", "google": "failed"}),
        {"hardware"},
    ),
    "hardware.amd_failed": (
        _hardware(roots={"amd": "failed", "google": "verified"}),
        {"hardware"},
    ),
    "hardware.raises": (_hardware(raises=RuntimeError("AMD KDS unavailable")), {"hardware"}),
    "intent.raises": (_intent_raises, {"intent"}),
}


def _refused_before_any_key_push(site, outcome):
    assert outcome.exit_code == 10, outcome.output
    assert FAILED_LINE in outcome.output.splitlines()
    assert "Verified" not in outcome.output and "VERIFIED" not in outcome.output
    assert site.requests == [] and "pin" not in site.calls
    assert site.operations() == ["connect", "evidence"]


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("name", sorted(FIELD_FAILURES) + sorted(MONKEYPATCHED_FAILURES))
def test_each_field_failure_exits_1_before_any_key_push(site, monkeypatch, command, name):
    if name in FIELD_FAILURES:
        mutate, expected = FIELD_FAILURES[name]
        mutate(site)
    else:
        mutate, expected = MONKEYPATCHED_FAILURES[name]
        mutate(site, monkeypatch)
    outcome = site.run(command)
    _refused_before_any_key_push(site, outcome)
    ((capture),) = site.captures
    assert failing(capture["rows"]) == expected
    for row in expected:
        assert row in outcome.output
    if name == "issued_in_the_future":
        issued = datetime.fromisoformat(
            capture["evidence"]["statement"]["issued_at"].replace("Z", "+00:00")
        )
        seconds = (issued - datetime.fromisoformat(capture["now"])).total_seconds()
        assert capture["rows"][0]["detail"] == check.CLOCK_DETAIL.format(seconds=seconds)


def test_the_saved_capture_replays_the_same_rows(site):
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((capture),) = site.captures
    saved = json.loads(json.dumps(capture))
    passed, rows, _ = asyncio.run(
        site.evaluate(saved["evidence"], saved["context"], now=datetime.fromisoformat(saved["now"]))
    )
    assert passed is True and rows == capture["rows"]
    check.validate_context(saved["context"])


def test_the_provisioning_token_never_reaches_the_context_rows_or_capture(site):
    marker = "TESTSIGNATUREMRK"  # base64url-decodable, so the token decodes
    site.discovery["provision_token"] = site.a.token(signature=marker)
    token = site.discovery["provision_token"]
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((capture),) = site.captures
    serialised = json.dumps(capture)
    assert token not in serialised and marker not in serialised
    assert token.split(".")[1] not in serialised
    assert capture["context"]["token_placement_claims"] == site.a.claims()
    assert set(capture["context"]) == check.CONTEXT_KEYS


def _fetch_exit(answer):
    """The exit code of a refused fetch: by the website's status (409 conflict 6, 5xx platform 12),
    12 for no answer, 1 for an answer this client refuses; never a verification failure."""
    sample = answer("https://vms.chutes.ai/api/compute/cli/evidence", {"workload_id": "j"})
    if isinstance(sample, requests.RequestException):
        return 12
    return {409: 6, 502: 12, 503: 12}.get(sample.status_code, 1)


@pytest.mark.parametrize(
    "answer,text",
    [
        # 409 EVIDENCE_PLACEMENT_RETIRED and a 502 without a code are asked again while the
        # machine starts (STARTING_ANSWERS below); every other refusal is immediate, as here.
        (
            lambda url, body: FakeResponse(502, headers={"X-Compute-Problem": "EVIDENCE_TIMEOUT"}),
            "The runtime statement is unavailable (HTTP 502, EVIDENCE_TIMEOUT); refusing to "
            "connect.",
        ),
        (
            lambda url, body: FakeResponse(
                409, headers={"X-Compute-Problem": "EVIDENCE_INSTANCE_UNVERIFIED"}
            ),
            "The runtime statement is unavailable (HTTP 409, EVIDENCE_INSTANCE_UNVERIFIED); "
            "refusing to connect.",
        ),
        (
            lambda url, body: FakeResponse(
                503, headers={"X-Compute-Problem": "EVIDENCE_PLACEMENT_RETIRED"}
            ),
            "The machine is not running (HTTP 503, EVIDENCE_PLACEMENT_RETIRED): it may still be "
            "starting, or it was stopped or retired. Connect again once the job shows it is "
            "running.",
        ),
        (
            lambda url, body: FakeResponse(409),
            "The runtime statement is unavailable (HTTP 409); refusing to connect.",
        ),
        (
            lambda url, body: FakeResponse(
                409, headers={"X-Compute-Problem": "NONCE_REPLAYED\x1b[2J"}
            ),
            "The runtime statement is unavailable (HTTP 409); refusing to connect.",
        ),
        (
            lambda url, body: requests.ConnectionError("no route"),
            "The runtime statement is unavailable (the website did not answer); refusing to "
            "connect.",
        ),
        (
            lambda url, body: FakeResponse(
                200, {"runtime": "job", "workload_id": body["workload_id"], "nonce": "0" * 64,
                      "evidence": {}},
            ),
            "The runtime statement is unavailable (the website's answer names another request); "
            "refusing to connect.",
        ),
        (
            lambda url, body: FakeResponse(200, {**body, "evidence": "not an object"}),
            "The runtime statement is unavailable (the website's answer is invalid); refusing to "
            "connect.",
        ),
    ],
)
def test_a_failed_fetch_exits_1_before_any_key_push(site, answer, text):
    urls = []

    def recorded(url, body):
        urls.append(url)
        return answer(url, body)

    site.evidence_answer = recorded
    outcome = site.run("connect")
    assert outcome.exit_code == _fetch_exit(answer), outcome.output
    assert text in outcome.output.splitlines()
    assert "\x1b" not in outcome.output
    assert "Verified" not in outcome.output and site.requests == [] and site.captures == []
    assert urls == ["https://vms.chutes.ai/api/compute/cli/evidence"]


STARTING_ANSWERS = {
    # Answered while a Google Cloud job's machine is still starting: the owner-facing text keeps
    # the code.
    "retired": (
        lambda url, body: FakeResponse(
            409, headers={"X-Compute-Problem": "EVIDENCE_PLACEMENT_RETIRED"}
        ),
        "The machine is not running (HTTP 409, EVIDENCE_PLACEMENT_RETIRED): it may still be "
        "starting, or it was stopped or retired. Connect again once the job shows it is running.",
    ),
    # A 502 shortly after the machine starts running carries no problem code.
    "unavailable": (
        lambda url, body: FakeResponse(502),
        "The runtime statement is unavailable (HTTP 502); refusing to connect.",
    ),
    # A machine still starting, relayed by the website with its Retry-After.
    "starting": (
        lambda url, body: FakeResponse(
            409,
            headers={"X-Compute-Problem": "EVIDENCE_PLACEMENT_STARTING", "Retry-After": "5"},
        ),
        "The machine is still starting (HTTP 409, EVIDENCE_PLACEMENT_STARTING). Connect again "
        "in a minute.",
    ),
}
# The waits each answer gets: the backoff, never shorter than STARTING's Retry-After of 5 s.
STARTING_WAITS = {
    "retired": list(check.STARTING_DELAYS),
    "unavailable": list(check.STARTING_DELAYS),
    "starting": [max(delay, 5) for delay in check.STARTING_DELAYS],
}


def _starting(site, monkeypatch, answer, refusals):
    """The first ``refusals`` evidence asks get ``answer``, then the site mints evidence for
    the nonce asked. Returns the recorded sleeps."""
    sleeps = []
    monkeypatch.setattr(check.time, "sleep", sleeps.append)
    asked = []

    def starting(url, body):
        asked.append(body["nonce"])
        if len(asked) >= refusals:
            site.evidence_answer = None
        return answer(url, body)

    site.evidence_answer = starting if refusals else None
    return sleeps


def _evidence_nonces(site):
    return [body["nonce"] for operation, body in site.broker_calls if operation == "evidence"]


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("name", sorted(STARTING_ANSWERS))
def test_a_starting_machine_is_asked_again_then_verified(site, monkeypatch, command, name):
    """A just-started Google Cloud machine's first answers are asked again, backing off, with one
    line saying so; the answer that arrives is verified in full, against the fresh nonce it was
    asked with."""
    answer, _ = STARTING_ANSWERS[name]
    sleeps = _starting(site, monkeypatch, answer, 2)
    outcome = site.run(command)
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    assert lines.count(check.STARTING_LINE) == 1
    assert lines.index(check.STARTING_LINE) < lines.index(PASS_LINE)
    assert sleeps == STARTING_WAITS[name][:2]
    assert site.operations() == ["connect", "evidence", "evidence", "evidence"]
    nonces = _evidence_nonces(site)
    assert len(set(nonces)) == 3 and all(re.fullmatch(r"[0-9a-f]{64}", n) for n in nonces)
    ((capture),) = site.captures
    # The site minted the last answer for the last nonce asked; it verified against that nonce.
    assert capture["passed"] is True and capture["context"]["nonce"] == nonces[-1]
    assert site.calls == ["verify", "pin"]


def test_an_answer_after_a_starting_refusal_is_verified_in_full(site, monkeypatch, attest):
    """The ask again changes nothing in the check: an answer bound to another nonce fails the
    statement rows, exit 1, no key push."""
    sleeps = _starting(site, monkeypatch, None, 0)
    answers = iter(
        [
            STARTING_ANSWERS["retired"][0],
            lambda url, body: FakeResponse(
                200,
                {
                    **body,
                    "evidence": site.statement_placement.evidence(
                        attest, "0" * 64, **site.evidence_options
                    ),
                },
            ),
        ]
    )
    site.evidence_answer = lambda url, body: next(answers)(url, body)
    outcome = site.run("connect")
    assert outcome.exit_code == 10, outcome.output
    assert FAILED_LINE in outcome.output.splitlines()
    assert "Verified" not in outcome.output and "VERIFIED" not in outcome.output
    assert site.requests == [] and "pin" not in site.calls
    assert site.operations() == ["connect", "evidence", "evidence"]
    assert sleeps == [2] and check.STARTING_LINE in outcome.output.splitlines()
    ((capture),) = site.captures
    assert capture["passed"] is False and failing(capture["rows"])


def test_a_given_nonce_is_asked_again_unchanged(site, monkeypatch):
    nonce = "ab" * 32
    answer, _ = STARTING_ANSWERS["retired"]
    sleeps = _starting(site, monkeypatch, answer, 1)
    outcome = site.run("connect", "--nonce", nonce)
    assert outcome.exit_code == 0, outcome.output
    assert sleeps == [2] and _evidence_nonces(site) == [nonce, nonce]
    ((capture),) = site.captures
    assert capture["context"]["nonce"] == nonce


def test_a_first_answer_prints_no_starting_line(site, monkeypatch):
    sleeps = _starting(site, monkeypatch, None, 0)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert check.STARTING_LINE not in outcome.output and sleeps == []
    assert site.operations() == ["connect", "evidence"]


@pytest.mark.parametrize("name", sorted(STARTING_ANSWERS))
def test_a_machine_still_starting_after_the_window_is_refused(site, monkeypatch, name):
    """The asks stop after the six waits (90 s in all; 94 s when each wait is at least the
    site's Retry-After of 5 s): the last refusal's own text, exit 1, no key push."""
    answer, text = STARTING_ANSWERS[name]
    sleeps = _starting(site, monkeypatch, answer, 99)
    outcome = site.run("connect")
    assert outcome.exit_code == _fetch_exit(answer), outcome.output
    lines = outcome.output.splitlines()
    assert lines.count(check.STARTING_LINE) == 1 and text in lines
    assert sleeps == STARTING_WAITS[name] and sum(sleeps) <= check.STARTING_WINDOW_SECONDS
    assert site.operations() == ["connect"] + ["evidence"] * 7
    assert "Verified" not in outcome.output and site.requests == [] and site.captures == []


def test_the_window_ends_the_asks_early_when_they_are_slow(site, monkeypatch):
    """No ask starts more than STARTING_WINDOW_SECONDS after the first."""
    answer, text = STARTING_ANSWERS["unavailable"]
    sleeps = _starting(site, monkeypatch, answer, 99)
    clock = iter(range(0, 10_000, 40))
    monkeypatch.setattr(check.time, "monotonic", lambda: next(clock))
    outcome = site.run("connect")
    assert outcome.exit_code == 12, outcome.output
    assert text in outcome.output.splitlines()
    # Deadline 100: asks at clock 40 (+2) and 80 (+4) go on; at 120 (+8) the window has ended.
    assert sleeps == [2, 4] and site.operations() == ["connect"] + ["evidence"] * 3


@pytest.mark.parametrize(
    "retry_after,waits,asks",
    [
        # A long Retry-After is honoured; the window then ends the asks (45 + 45, then 135 > 100).
        ("45", [45, 45], 3),
        # Without one the backoff is used.
        (None, list(check.STARTING_DELAYS), 7),
    ],
)
def test_a_starting_answers_retry_after_is_honoured_within_the_window(
    site, monkeypatch, retry_after, waits, asks
):
    headers = {"X-Compute-Problem": "EVIDENCE_PLACEMENT_STARTING"}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    sleeps = _starting(site, monkeypatch, lambda url, body: FakeResponse(409, headers=headers), 99)
    clock = [0.0]

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(check.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(check.time, "sleep", sleep)
    outcome = site.run("connect")
    assert outcome.exit_code == 6, outcome.output
    assert (
        "The machine is still starting (HTTP 409, EVIDENCE_PLACEMENT_STARTING). Connect again in "
        "a minute." in outcome.output.splitlines()
    )
    assert sleeps == waits and site.operations() == ["connect"] + ["evidence"] * asks
    assert site.requests == [] and site.captures == []


def test_the_vms_apis_lower_case_starting_code_is_a_starting_machine(site, monkeypatch):
    """/api/v1 names the validator's codes in lower case: the same wait, the same text."""
    headers = {"X-Compute-Problem": "evidence_placement_starting", "Retry-After": "45"}
    sleeps = _starting(site, monkeypatch, lambda url, body: FakeResponse(409, headers=headers), 99)
    clock = [0.0]

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(check.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(check.time, "sleep", sleep)
    outcome = site.run("connect")
    assert outcome.exit_code == 6, outcome.output
    assert (
        "The machine is still starting (HTTP 409, EVIDENCE_PLACEMENT_STARTING). Connect again in "
        "a minute." in outcome.output.splitlines()
    )
    assert sleeps == [45, 45]


def test_a_retry_after_on_another_answer_changes_nothing(site, monkeypatch):
    """Only EVIDENCE_PLACEMENT_STARTING's Retry-After lengthens a wait."""
    def answer(url, body):
        return FakeResponse(
            409, headers={"X-Compute-Problem": "EVIDENCE_PLACEMENT_RETIRED", "Retry-After": "40"}
        )

    sleeps = _starting(site, monkeypatch, answer, 1)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert sleeps == [2]


def test_a_starting_answer_then_another_refusal_is_refused_at_once(site, monkeypatch):
    sleeps = _starting(site, monkeypatch, STARTING_ANSWERS["retired"][0], 99)
    answers = iter(
        [
            STARTING_ANSWERS["retired"][0],
            lambda url, body: FakeResponse(409, headers={"X-Compute-Problem": "NONCE_REPLAYED"}),
        ]
    )
    site.evidence_answer = lambda url, body: next(answers)(url, body)
    outcome = site.run("connect")
    assert outcome.exit_code == 6, outcome.output
    assert (
        "The runtime statement is unavailable (HTTP 409, NONCE_REPLAYED); refusing to connect."
        in outcome.output.splitlines()
    )
    assert sleeps == [2] and site.operations() == ["connect", "evidence", "evidence"]
    assert site.requests == [] and site.captures == []


@pytest.mark.parametrize(
    "code,text",
    [
        (
            "statement_check_unavailable",
            "This job's launch record has no runtime statement check. Stop it and deploy again.",
        ),
        (
            "statement_client_required",
            "The website requires a client that checks the runtime statement. Download the "
            "current program client.",
        ),
        (
            "trust_file_required",
            "Connect to this job needs the trust file you saved when you reviewed it: add "
            "--trust-file to the command shown for this job.",
        ),
        (
            "trust_file_unavailable",
            "This job's launch record does not use a trust file saved at review. Stop it and "
            "deploy again.",
        ),
        (
            "SOMETHING_ELSE",
            "CLI connect refused (HTTP 409, SOMETHING_ELSE). Sign in again if the session ended.",
        ),
        (None, "CLI connect refused (HTTP 409). Sign in again if the session ended."),
    ],
)
def test_connect_refusals_print_their_fixed_text_and_exit_2(site, code, text):
    site.connect_answer = lambda url, body: FakeResponse(
        409, headers={"X-Compute-Problem": code} if code else {}
    )
    outcome = site.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert outcome.output.splitlines() == [text]
    assert site.calls == [] and site.requests == []


def test_expectations_with_a_manifest_outside_gcp_deploy_hit_the_gate(
    monkeypatch, tmp_path, attest
):
    """Expectations with a verified manifest that is neither gcp/sev-snp nor gcp/tdx (here a
    bare-metal TDX manifest): exit 1 at the gate, before any statement fetch."""
    site = Site(monkeypatch, tmp_path, attest, tee="tdx")
    site.manifest_bytes = manifest_bytes(
        {**json.loads(TDX_MANIFEST_BYTES), "provider": "bare-metal"}
    )
    outcome = site.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert (
        "The website expects a runtime statement check for a Google Cloud job, but the verified "
        "manifest is bare-metal/tdx; refusing to connect."
    ) in outcome.output.splitlines()
    assert site.operations() == ["connect"] and site.requests == []
    assert "Verified" not in outcome.output


CATALOG_SNP_SELECTOR = {
    "runtime": "job",
    "tee_type": "sev-snp",
    "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0-2vcpu",
    "image_version": "1.14.0-snp-2vcpu",
}


def _catalog_job(site):
    """The Site as a published-catalog job: no trust file anywhere, no launch record, a published
    selector without ``+deploy``."""
    site.use_trust_file = False
    site.expectations = None
    site.review_id = None
    site.selector = dict(CATALOG_SNP_SELECTOR)
    site.manifest_bytes = manifest_bytes(
        {
            **json.loads(site.manifest_bytes),
            "image": CATALOG_SNP_SELECTOR["image"],
            "image_version": CATALOG_SNP_SELECTOR["image_version"],
        }
    )


def test_without_a_trust_file_a_catalog_job_takes_the_unchecked_path(site):
    """A published-catalog job (or any job the website does not check): no statement fetch, no
    statement line, and the tunnel path without a verified placement (verified_identity None:
    /wg/peer is not preceded by a placement-checked status read)."""
    _catalog_job(site)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert site.operations() == ["connect"]
    assert "Runtime statement" not in outcome.output and site.captures == []
    # The profile's key push reads the status (no verified placement to compare), then
    # /wg/peer follows with no status read of its own.
    assert site.requests[:2] == [("GET", "/provision/status"), ("POST", "/wg/peer")]
    assert "Trust policy: This site's published trust catalog" in outcome.output


def test_with_the_file_an_answer_without_a_launch_record_fails_website_record(site):
    """No fallback: with the v2 file passed, a website that omits the launch record still gets
    the check, which fails ``website_record`` (exit 1 before any key push)."""
    site.expectations = None
    site.review_id = None
    outcome = site.run("connect")
    _refused_before_any_key_push(site, outcome)
    ((capture),) = site.captures
    assert failing(capture["rows"]) == {"website_record"}
    row = capture["rows"][check.ROWS_SNP.index("website_record")]
    assert row["detail"] == "the website names no launch record for this job"


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_without_a_file_a_launch_record_or_a_deploy_selection_is_refused(site, command):
    """No fallback: a website answer naming a launch record, or a published-catalog
    selection of a +deploy image, without a trust file exits 2 before any guest request."""
    site.use_trust_file = False
    outcome = site.run(command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith("Trust file refused (trust_file_required): The website names")
    assert site.operations() == ["connect"] and site.calls == [] and site.requests == []
    site.broker_calls.clear()
    site.expectations = None
    outcome = site.run(command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(
        "Trust file refused (trust_file_required): The website selects a Google Cloud base image"
    )
    assert site.operations() == ["connect"] and site.calls == [] and site.requests == []


def test_receipt_mode_never_fetches_the_statement(site, monkeypatch):
    from types import SimpleNamespace

    from chutes.entrypoint import receipt_verification

    calls = []

    def verify_with_receipt(*args, **kwargs):
        calls.append(kwargs)
        return SimpleNamespace(passed=False, checks=[], gpu_placement_binding=None)

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", verify_with_receipt)
    receipt = (
        "--receipt", "r.json", "--intent", "i.json", "--receipt-key", "r.pub",
        "--provenance-key", "p.pub",
        "--evidence-url", "https://api.invalid/instances/inst-A/evidence",
    )
    _catalog_job(site)
    outcome = site.run("connect", *receipt)
    assert outcome.exit_code == 10, outcome.output
    assert len(calls) == 1 and site.operations() == ["connect"] and site.captures == []
    assert "Runtime statement" not in outcome.output
    # A Google Cloud job's launch record is never checked in receipt mode either: refused.
    site.broker_calls.clear()
    site.expectations = expectations()
    outcome = site.run("connect", *receipt)
    assert outcome.exit_code == 2, outcome.output
    assert "Trust file refused (trust_file_required)" in outcome.output
    assert len(calls) == 1 and site.captures == []


def test_the_nonce_rule(site):
    nonce = "ab" * 32
    outcome = site.run("connect", "--nonce", nonce)
    assert outcome.exit_code == 0, outcome.output
    assert site.verify_kwargs[-1]["nonce"] == nonce
    assert site.broker_calls[-1] == (
        "evidence", {"runtime": "job", "workload_id": site.job["job_id"], "nonce": nonce}
    )
    site.broker_calls.clear()
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert site.verify_kwargs[-1]["nonce"] is None
    fresh = site.broker_calls[-1][1]["nonce"]
    assert re.fullmatch(r"[0-9a-f]{64}", fresh) and fresh != nonce
    for bad in ("AB" * 32, "ab" * 31, "zz" * 32):
        site.broker_calls.clear()
        site.calls.clear()
        outcome = site.run("connect", "--nonce", bad)
        assert outcome.exit_code == 1, outcome.output
        assert "--nonce must be 64 lowercase hexadecimal characters" in outcome.output
        assert site.calls == [] and site.operations() == ["connect"]


# --- a Google Cloud TDX job (identity token verified for real, hardware_checks stubbed) ---


def _unkeyed_tdx_manifest_bytes() -> bytes:
    """The GCP TDX manifest without gcp_tdx.identity_key_ids and its td_identity marker."""
    value = tdx_manifest()
    value.pop("gcp_tdx")
    value["measurements"].pop("td_identity")
    return manifest_bytes(value)


def _tdx_baseline(attest, monkeypatch, *, calls=None, **hardware):
    tdx_hardware(monkeypatch, attest, calls=calls, **hardware)
    a = tdx_placement("A")
    nonce = secrets.token_hex(32)
    return a, a.evidence(attest, nonce, now=NOW), context(a, nonce)


def _statuses(rows):
    return {row["row"]: row["status"] for row in rows}


def _expected(failing_rows=(), not_run=()):
    """TDX statuses: every row passes (provider_root too), unless named."""
    out = {}
    for name in check.ROWS_TDX:
        out[name] = (
            "fail" if name in failing_rows else "not_run" if name in not_run else "pass"
        )
    return out


def _sub_statuses(rows, row):
    ((found),) = [item for item in rows if item["row"] == row]
    return {item["name"]: item["status"] for item in found["checks"]}


def test_tdx_baseline_passes_fifteen_rows_with_google_s_provenance(attest, monkeypatch):
    calls = []
    a, evidence, value = _tdx_baseline(attest, monkeypatch, calls=calls)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is True, _statuses(rows)
    assert [row["row"] for row in rows] == list(check.ROWS_TDX) and len(rows) == 15
    assert _statuses(rows) == _expected()
    assert [row["status"] for row in rows].count("pass") == 15
    assert identity == project_statement_identity(
        evidence["statement"], a.server_id
    )
    # hardware_checks ran once, with the module's fixed inputs, on a private copy of the verified
    # manifest whose td_identity pins the token's MR_OWNER (the signed manifest pins none).
    # And the instance the verified token names, whose Google provenance chutes-attest checks on
    # the statement's own quote (provider_root).
    ((call),) = calls
    assert call["kwargs"] == {
        "allow_advisories": False,
        "timeout": check.HARDWARE_TIMEOUT_SECONDS,
        "gcp_identity": None,
        "now": int(NOW.timestamp()),
        "gcp_tdx_identity": {
            "project_number": "100000000001",
            "zone": "us-central1-a",
            "instance_id": a.server_id.removeprefix("gcp-"),
        },
    }
    assert call["manifest"].measurements.td_identity.pinned() == {"mr_owner": a.mr_owner}
    assert call["manifest"].measurements.td_identity.mr_owner_binding == "model-a-identity"
    signed = json.loads(base64.b64decode(value["manifest_bytes"]))
    assert "mr_owner" not in signed["measurements"]["td_identity"]
    hardware = _sub_statuses(rows, "hardware")
    assert hardware["td_identity"] == "pass" and hardware["gcp_tdx_owner_rule"] == "pass"
    assert "provider_root" not in hardware
    provider = rows[check.ROWS_TDX.index("provider_root")]
    assert provider["status"] == "pass" and provider["detail"] == TDX_PROVENANCE_DETAIL
    assert provider["checks"] == [
        {"name": "provider_root", "status": "pass", "detail": TDX_PROVENANCE_DETAIL}
    ]
    assert set(_sub_statuses(rows, "model_a_identity")) == {
        "token",
        "attested_key",
        "server",
        "enrollment_generation",
        "release_id",
        "image_sha256",
        "measurement_name",
    }
    json.dumps(rows)  # rows are JSON, as the saved capture holds them


def test_the_snp_rows_and_strings_are_the_snp_check_s(attest, monkeypatch):
    """SEV-SNP: 14 rows (with instance_policy and website_record) and their SEV-SNP names and
    strings; TDX names no SEV-SNP."""
    assert check.ROWS_SNP == (
        "statement", "gcp_identity", "hardware", "instance_policy", "intent", "agent_key",
        "platform", "expected_placement", "placement", "token_placement", "workload",
        "website_record", "posture", "relay",
    )
    assert check.ROWS_TDX == (
        "statement", "model_a_identity", "hardware", "provider_root", "instance_policy",
        "intent", "agent_key", "platform", "expected_placement", "placement",
        "token_placement", "workload", "website_record", "posture", "relay",
    )
    _, evidence, value = _baseline(attest, monkeypatch)
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is True
    details = {row["row"]: row["detail"] for row in rows}
    assert details["platform"] == (
        "GCP SEV-SNP placement on the accepted offer's release, image and measurement"
    )
    assert details["expected_placement"] == "the website's record names a GCP SEV-SNP placement"
    _, evidence, value = _tdx_baseline(attest, monkeypatch)
    _, rows, _ = _evaluate(evidence, value)
    assert "SEV-SNP" not in json.dumps(rows)
    details = {row["row"]: row["detail"] for row in rows}
    assert details["platform"] == "GCP TDX placement on the accepted offer's release, image and measurement"
    assert details["expected_placement"] == "the website's record names a GCP TDX placement"


def _token(value, a, **claims):
    value["model_a_identity"] = a.model_a_token(**claims)


TOKEN_FAILURES = {
    # name: (change(value, a, b), failing rows, not_run rows, refusal code or failed sub-checks)
    "absent": (lambda v, a, b: v.update(model_a_identity=None), {"model_a_identity"},
               {"hardware", "provider_root", "instance_policy"}, None),
    "malformed": (lambda v, a, b: v.update(model_a_identity="abc.def.ghi"),
                  {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "malformed"),
    "unanchored kid": (
        lambda v, a, b: v.update(model_a_identity=a.model_a_token(key=OTHER_LAUNCH_KEY)),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "unanchored",
    ),
    "altered signature": (
        lambda v, a, b: v.update(model_a_identity=forged(v["model_a_identity"])),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "signature",
    ),
    "closed claims (extra exp)": (
        lambda v, a, b: _token(v, a, exp=1792170000),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "claims",
    ),
    "closed claims (assurance)": (
        lambda v, a, b: _token(v, a, assurance="google-attested"),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "claims",
    ),
    "a launch token header": (
        lambda v, a, b: v.update(
            model_a_identity=a.model_a_token(header={"typ": "chutes-launch+jwt"})
        ),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, "header",
    ),
    "attested_spki is not the agent key": (
        lambda v, a, b: _token(v, a, attested_spki_sha256=b.agent_spki),
        {"model_a_identity"}, (), {"attested_key"},
    ),
    "attested_spki is not the pinned key only": (
        lambda v, a, b: v.update(cert_spki_sha256=b.agent_spki),
        {"model_a_identity", "agent_key"}, (), {"attested_key"},
    ),
    "another server": (
        lambda v, a, b: _token(v, a, server_id=b.server_id,
                               instance_id=b.server_id.removeprefix("gcp-")),
        {"model_a_identity"}, (), {"server"},
    ),
    "another enrollment generation": (
        lambda v, a, b: _token(v, a, enrollment_generation=2),
        {"model_a_identity"}, (), {"enrollment_generation"},
    ),
    "another release": (
        lambda v, a, b: _token(v, a, release_id="rel-gcp-tdx-other"),
        {"model_a_identity"}, (), {"release_id"},
    ),
    "another image": (
        lambda v, a, b: _token(v, a, image_sha256="7" * 64),
        {"model_a_identity"}, (), {"image_sha256"},
    ),
    "another measurement": (
        lambda v, a, b: _token(v, a, measurement_name="cpu-gcp-tdx-other"),
        {"model_a_identity"}, (), {"measurement_name"},
    ),
    "a manifest without key ids": (
        lambda v, a, b: v.update(
            manifest_bytes=base64.b64encode(_unkeyed_tdx_manifest_bytes()).decode()
        ),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, None,
    ),
    "a manifest that already pins mr_owner": (
        lambda v, a, b: v.update(manifest_bytes=base64.b64encode(manifest_bytes(tdx_manifest(
            measurements={
                **tdx_manifest()["measurements"],
                "td_identity": {"mr_owner_binding": "model-a-identity", "mr_owner": a.mr_owner},
            }
        ))).decode()),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"}, None,
    ),
}


@pytest.mark.parametrize("name", sorted(TOKEN_FAILURES))
def test_each_identity_token_failure_fails_exactly_its_rows(attest, monkeypatch, name):
    calls = []
    a, evidence, value = _tdx_baseline(attest, monkeypatch, calls=calls)
    b = tdx_placement("B")
    change, failing_rows, not_run, detail = TOKEN_FAILURES[name]
    change(value, a, b)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert _statuses(rows) == _expected(failing_rows, not_run)
    model_a = rows[check.ROWS_TDX.index("model_a_identity")]
    if isinstance(detail, str):
        assert f"({detail})" in model_a["detail"]
    elif detail:
        # The token verified: the named binding sub-checks fail, and hardware still ran.
        assert {
            item["name"] for item in model_a["checks"] if item["status"] == "fail"
        } == detail
        assert len(calls) == 1
    if not_run:
        assert calls == []


@pytest.mark.parametrize(
    "registers,problems",
    [
        # a quote MR_OWNER other than the token's
        ({"mr_owner": "F" * 96}, ("mr_owner differs from the pin", "mr_owner differs from the")),
        # MR_CONFIG_ID non-zero
        ({"mr_config_id": "1" * 96}, ("mr_config_id is non-zero", "mr_config_id is not all-zero")),
    ],
)
def test_the_quote_s_td_identity_must_meet_the_token_s_pin_and_the_gcp_tdx_rule(
    attest, monkeypatch, registers, problems
):
    tdx_hardware(monkeypatch, attest)
    a = tdx_placement("A", registers=registers)
    nonce = secrets.token_hex(32)
    passed, rows, _ = _evaluate(a.evidence(attest, nonce, now=NOW), context(a, nonce))
    assert passed is False
    assert _statuses(rows) == _expected({"hardware"})
    hardware = rows[check.ROWS_TDX.index("hardware")]
    statuses = {item["name"]: item for item in hardware["checks"]}
    assert statuses["td_identity"]["status"] == "fail"
    assert statuses["gcp_tdx_owner_rule"]["status"] == "fail"
    assert problems[0] in statuses["td_identity"]["detail"]
    assert problems[1] in statuses["gcp_tdx_owner_rule"]["detail"]


@pytest.mark.parametrize(
    "hardware,expected,not_run",
    [
        # Intel root partial, and absent (Google's provenance passing)
        (lambda Check: {"roots": {"intel": "partial", "google": "verified"}}, {"hardware"}, ()),
        (lambda Check: {"roots": {"google": "verified"}}, {"hardware"}, ()),
        # hardware_checks raising: provider_root does not run
        (lambda Check: {"raises": RuntimeError("Intel PCS unavailable")}, {"hardware"},
         {"provider_root"}),
        # a failing and a skipped Intel row
        (lambda Check: {"extra": (Check("tcb_policy", False, "OutOfDate"),)}, {"hardware"}, ()),
        (lambda Check: {"extra": (Check("advisories", True, "", skipped=True),)}, {"hardware"},
         ()),
    ],
)
def test_the_hardware_row_needs_every_intel_row_and_the_intel_root(
    attest, monkeypatch, hardware, expected, not_run
):
    _, evidence, value = _tdx_baseline(
        attest, monkeypatch, **hardware(attest.verifier.Check)
    )
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False
    assert _statuses(rows) == _expected(expected, not_run)


@pytest.mark.parametrize(
    "name",
    [
        "hardware_signature",
        "quote_consistency",
        "report_data_consistency",
        "measurements",
        "td_identity",
        "statement_binding",
    ],
)
def test_the_hardware_row_fails_when_a_named_library_sub_check_is_missing(
    attest, monkeypatch, name
):
    """chutes-attest's TDX sub-checks (``runtime_verifier.hardware_checks``) must all be
    present: a result that drops one, every remaining row passing, fails hardware."""
    _, evidence, value = _tdx_baseline(attest, monkeypatch, drop=(name,))
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert _statuses(rows) == _expected({"hardware"})
    assert _sub_statuses(rows, "hardware")[name] == "fail"
    hardware = rows[check.ROWS_TDX.index("hardware")]
    assert hardware["detail"].endswith("failed or skipped: " + name)


@pytest.mark.parametrize(
    "hardware",
    [
        {"provider_root": []},  # missing
        {"provider_root": [(True, TDX_PROVENANCE_DETAIL)] * 2},  # duplicated
        # chutes-attest's fixed failing provider_root when no instance is named: no
        # provider-dependent pass.
        {
            "provider_root": [(False, GCP_TDX_PROVIDER_ROOT_DETAIL)],
            "roots": {"intel": "verified", "google": "failed"},
        },
        # A refusal by Google's provenance (another instance's PZID, an unknown host, another zone).
        {
            "provider_root": [
                (False, "GCP TDX provenance refused (pzid_mismatch): MR_OWNER ...")
            ],
            "roots": {"intel": "verified", "google": "failed"},
        },
        {
            "provider_root": [(False, "GCP TDX provenance refused (host_unregistered): ...")],
            "roots": {"intel": "verified", "google": "failed"},
        },
        {"roots": {"intel": "verified", "google": "failed"}},  # a pass with google failed
        {"roots": {"intel": "verified", "google": "partial"}},  # google partial
        {"roots": {"intel": "verified"}},  # google absent
    ],
    ids=[
        "missing",
        "duplicated",
        "no_instance_named",
        "pzid_mismatch",
        "host_unregistered",
        "google_failed",
        "google_partial",
        "google_absent",
    ],
)
def test_provider_root_passes_only_for_google_s_provenance(attest, monkeypatch, hardware):
    _, evidence, value = _tdx_baseline(attest, monkeypatch, **hardware)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert _statuses(rows) == _expected({"provider_root"})
    provider = rows[check.ROWS_TDX.index("provider_root")]
    assert provider["detail"].startswith(
        "Google does not vouch for the instance the validator names: "
    )


def test_registry_trouble_refuses_and_asks_for_a_retry(attest, monkeypatch):
    """Google's host registry not answering (chutes-attest raises ProvenanceUnavailable, no
    verdict): hardware fails with the retry text, provider_root does not run, nothing passes."""
    from chutes_attest.gcp_tdx_provenance import ProvenanceUnavailable

    _, evidence, value = _tdx_baseline(
        attest, monkeypatch, raises=ProvenanceUnavailable("HTTP 503 for PPID " + "0" * 32)
    )
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert _statuses(rows) == _expected({"hardware"}, {"provider_root"})
    hardware = rows[check.ROWS_TDX.index("hardware")]
    assert "Google's host registry did not answer" in hardware["detail"]
    assert "connect again" in hardware["detail"]


def test_a_skipped_provider_root_is_no_pass(attest, monkeypatch):
    Check = attest.verifier.Check
    _, evidence, value = _tdx_baseline(
        attest,
        monkeypatch,
        provider_root=[],
        extra=(Check("provider_root", True, TDX_PROVENANCE_DETAIL, skipped=True),),
    )
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False
    assert _statuses(rows) == _expected({"provider_root"})


def test_tdx_context_carries_the_token_and_snp_never_does(attest, monkeypatch):
    a, _, value = _tdx_baseline(attest, monkeypatch)
    check.validate_context(value)
    assert set(value) == check.CONTEXT_KEYS and "model_a_identity" in check.CONTEXT_KEYS
    assert check.CONTEXT_SCHEMA == "chutes.g4-statement-context.v3"
    for bad in ("not-a-jws", "a.b.c.d", "a.b.c\n", "a" * 8190 + ".b.c", 42, {"t": 1}):
        with pytest.raises(ValueError, match="model_a_identity"):
            check.validate_context({**value, "model_a_identity": bad})
    check.validate_context({**value, "model_a_identity": None})
    # GCP TDX takes no identity file (the token names the instance, provider_root checks it with
    # Google): expected_gcp_identity is null there, as model_a_identity is null on SEV-SNP.
    with pytest.raises(ValueError, match="expected_gcp_identity must be null on a GCP TDX"):
        check.validate_context({**value, "expected_gcp_identity": dict(IDENTITY)})
    snp = context(Placement("A"), secrets.token_hex(32))
    check.validate_context(snp)
    for token in (a.model_a_token(), "header.payload.signature"):
        with pytest.raises(ValueError, match="null outside a GCP TDX manifest"):
            check.validate_context({**snp, "model_a_identity": token})
    # The client's grammar is confidential.py's owner-token shape.
    assert check._MODEL_A_TOKEN.pattern == confidential._OWNER_TOKEN_RE.pattern
    assert check.MAX_MODEL_A_TOKEN_BYTES == confidential.OWNER_TOKEN_MAX_BYTES


TDX_MUTATIONS = {
    # Changes to a passing synthetic TDX baseline (swapping evidence between two instances needs
    # real quotes from both).
    "digest": (
        lambda value, b: value["owner_trust"].update(
            container_manifest_digest="sha256:" + "9" * 64
        ),
        {"intent", "workload", "website_record"}, (),
    ),
    "code hash": (
        lambda value, b: value["owner_trust"].update(code_sha256="8" * 64),
        {"intent", "workload", "website_record"}, (),
    ),
    "nonce": (
        lambda value, b: value.update(nonce=secrets.token_hex(32)),
        {"statement"}, set(check.ROWS_TDX) - {"statement"},
    ),
    "B's claims": (
        lambda value, b: value.update(token_placement_claims=b.claims()),
        {"token_placement"}, (),
    ),
    "B's pinned key": (
        lambda value, b: value.update(cert_spki_sha256=b.agent_spki),
        {"agent_key", "model_a_identity"}, (),
    ),
    "forged token": (
        lambda value, b: value.update(model_a_identity=forged(value["model_a_identity"])),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"},
    ),
    "SEV-SNP placement": (
        lambda value, b: value.update(expected_placement={"provider": "gcp", "tee_type": "sev-snp"}),
        {"expected_placement"}, (),
    ),
}


@pytest.mark.parametrize("name", sorted(TDX_MUTATIONS))
def test_each_tdx_mutation_fails_exactly_its_rows(attest, monkeypatch, name):
    _, evidence, baseline = _tdx_baseline(attest, monkeypatch)
    b = tdx_placement("B")
    assert _evaluate(evidence, baseline)[0] is True
    value = copy.deepcopy(baseline)
    mutate, failing_rows, not_run = TDX_MUTATIONS[name]
    mutate(value, b)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    assert _statuses(rows) == _expected(failing_rows, not_run)


def test_an_expired_tdx_statement_fails_the_statement_row_only(attest, monkeypatch):
    _, evidence, value = _tdx_baseline(attest, monkeypatch)
    expires = datetime.fromisoformat(evidence["statement"]["expires_at"].replace("Z", "+00:00"))
    passed, rows, _ = _evaluate(evidence, value, now=expires + timedelta(seconds=1))
    assert passed is False
    assert _statuses(rows) == _expected({"statement"}, set(check.ROWS_TDX) - {"statement"})


def test_tdx_hardware_is_not_run_without_a_verified_token_and_runs_after_a_binding_failure(
    attest, monkeypatch
):
    calls = []
    a, evidence, value = _tdx_baseline(attest, monkeypatch, calls=calls)
    _evaluate(evidence, {**value, "model_a_identity": None})
    assert calls == []
    _evaluate(evidence, {**value, "model_a_identity": a.model_a_token(enrollment_generation=3)})
    assert len(calls) == 1


# --- chutes connect / chutes ssh on a Google Cloud TDX job ---------------------------------------


@pytest.fixture
def tdx_site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest, tee="tdx")


@pytest.mark.parametrize("details", [False, True])
def test_a_tdx_pass_prints_the_three_lines_then_the_tdx_line_and_connects(tdx_site, details):
    outcome = tdx_site.run("connect", *(["--details"] if details else []))
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    first = lines.index(PASS_LINE)
    trust = trust_line(REVIEW_A, JOB_A, tdx_site.trust_sha256)
    # The pass line, the trust line, the provider line (no allowance line under vms).
    assert lines[first:first + 3] == [PASS_LINE, trust, PROVIDER_LINE_TDX]
    assert all(lines.count(line) == 1 for line in (PASS_LINE, trust, PROVIDER_LINE_TDX))
    assert ALLOWANCE_LINE not in lines
    # Then the TDX line (summary) or panel (details).
    tdx_line = next(
        index
        for index, line in enumerate(lines)
        if index > first + 2
        and ("(GCP TDX: instance" in line or "VERIFIED — genuine Intel TDX TEE" in line)
    )
    assert tdx_line < lines.index("Verified and connected.")
    if not details:
        assert tdx_line == first + 3 and lines[tdx_line] == (
            "(GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google "
            "provenance: MR_OWNER set by Google's host, a Google host in us-central1-a)"
        )
    assert tdx_site.operations() == ["connect", "evidence"]
    connect_body = tdx_site.broker_calls[0][1]
    assert connect_body["statement_check"] is True and connect_body["statement_check_tdx"] is True
    # The verified statement's placement binds the tunnel, after the key push's status read.
    assert tdx_site.requests[:3] == [
        ("GET", "/provision/status"), ("GET", "/provision/status"), ("POST", "/wg/peer")
    ]
    ((capture),) = tdx_site.captures
    assert capture["passed"] is True and _statuses(capture["rows"]) == _expected()
    assert capture["context"]["model_a_identity"] == tdx_site.discovery["model_a_identity"]
    assert capture["context"]["expected_gcp_identity"] is None
    # The token reached chutes-attest's verify_instance too, unchanged.
    assert tdx_site.verify_kwargs[-1]["model_a_identity"] == tdx_site.discovery["model_a_identity"]
    assert "PROVIDER-DEPENDENT" not in outcome.output and "NOT Google-attested" not in outcome.output
    assert ("Runtime statement check" in outcome.output) is details


def test_a_tdx_summary_failure_lists_only_the_failing_rows(tdx_site):
    tdx_site.trust["workload"]["code_sha256"] = "8" * 64
    outcome = tdx_site.run("connect")
    _refused_before_any_key_push(tdx_site, outcome)
    ((capture),) = tdx_site.captures
    assert _statuses(capture["rows"]) == _expected({"intent", "workload", "website_record"})
    rendered = {
        row for row in check.ROWS_TDX
        if re.search(rf"│ {row}\s+│", outcome.output) is not None
    }
    assert rendered == {"intent", "workload", "website_record"}
    assert "PROVIDER-DEPENDENT" not in outcome.output
    assert PASS_LINE not in outcome.output and PROVIDER_LINE_TDX not in outcome.output


def _discovered_token(site, **claims):
    site.discovery["model_a_identity"] = site.a.model_a_token(**claims)


TDX_FIELD_FAILURES = {
    "token.forged": (
        lambda s: s.discovery.update(model_a_identity=forged(s.discovery["model_a_identity"])),
        {"model_a_identity"}, {"hardware", "provider_root", "instance_policy"},
    ),
    "token.another_zone": (
        lambda s: _discovered_token(s, zone="europe-west4-a"), {"instance_policy"}, (),
    ),
    "file.zone": (_file("instance_policy.zone", "europe-west4-a"), {"instance_policy"}, ()),
    "file.assurance": (
        _file("instance_policy.provider_identity_assurance", "google-ak"), {"instance_policy"}, (),
    ),
    "file.digest": (
        _file("workload.container_manifest_digest", "sha256:" + "9" * 64),
        {"intent", "workload", "website_record"}, (),
    ),
    "file.platform.tee_type": (
        _file("platform.tee_type", "sev-snp"), {"platform", "website_record"}, (),
    ),
    "token.another_td_key": (
        lambda s: _discovered_token(s, attested_spki_sha256="6" * 64),
        {"model_a_identity"}, (),
    ),
    "token.another_generation": (
        lambda s: _discovered_token(s, enrollment_generation=2),
        {"model_a_identity"}, (),
    ),
    "quote.another_mr_owner": (
        lambda s: s.a.registers.update(mr_owner="F" * 96),
        {"hardware"}, (),
    ),
    "website.platform.sev_snp": (
        lambda s: s.expectations["platform"].update(tee_type="sev-snp"),
        {"website_record"}, (),
    ),
    "expected_placement.sev_snp": (
        lambda s: s.expected_placement.update(tee_type="sev-snp"),
        {"expected_placement"}, (),
    ),
    "website.digest": (
        lambda s: s.expectations.update(container_manifest_digest="sha256:" + "9" * 64),
        {"website_record"}, (),
    ),
    "website.review_id": (lambda s: setattr(s, "review_id", REVIEW_B), {"website_record"}, ()),
    "dev_flags.other": (
        lambda s: s.evidence_options.update(dev_flags=("OTHER_FLAG",)),
        {"intent", "posture"}, (),
    ),
}


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("name", sorted(TDX_FIELD_FAILURES))
def test_each_tdx_failure_exits_1_before_any_key_push(tdx_site, command, name):
    mutate, failing_rows, not_run = TDX_FIELD_FAILURES[name]
    mutate(tdx_site)
    outcome = tdx_site.run(command)
    _refused_before_any_key_push(tdx_site, outcome)
    ((capture),) = tdx_site.captures
    assert _statuses(capture["rows"]) == _expected(failing_rows, not_run)


def test_a_tdx_manifest_without_key_ids_is_refused_before_any_guest_request(tdx_site):
    """A GCP TDX manifest that names no gcp_tdx.identity_key_ids names no instance for Google
    to vouch for. Connect exits 2 before any request to the guest; the statement
    check, which would fail its model_a_identity row (the evaluate case "a manifest without key
    ids"), never runs."""
    tdx_site.manifest_bytes = _unkeyed_tdx_manifest_bytes()
    outcome = tdx_site.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert "names no gcp_tdx.identity_key_ids" in " ".join(outcome.output.split())
    assert "Verified" not in outcome.output and "VERIFIED" not in outcome.output
    assert tdx_site.calls == [] and tdx_site.requests == [] and tdx_site.captures == []


def test_the_tdx_capture_replays_and_holds_no_provisioning_token(tdx_site):
    marker = "TESTSIGNATUREMRK"
    tdx_site.discovery["provision_token"] = tdx_site.a.token(signature=marker)
    token = tdx_site.discovery["provision_token"]
    outcome = tdx_site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((capture),) = tdx_site.captures
    serialised = json.dumps(capture)
    assert token not in serialised and marker not in serialised
    assert token.split(".")[1] not in serialised
    assert set(capture["context"]) == check.CONTEXT_KEYS
    saved = json.loads(serialised)
    passed, rows, _ = asyncio.run(
        tdx_site.evaluate(
            saved["evidence"], saved["context"], now=datetime.fromisoformat(saved["now"])
        )
    )
    assert passed is True and rows == capture["rows"]


CATALOG_TDX_SELECTOR = {
    "runtime": "job",
    "tee_type": "tdx",
    "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0-4vcpu",
    "image_version": "1.14.0-tdx-4vcpu",
}


def test_without_expectations_a_tdx_job_takes_the_unchecked_path(tdx_site):
    """A published-catalog TDX job (no trust file anywhere, no launch record, the catalog's TDX
    selector): no statement fetch, no statement line, no verified placement."""
    tdx_site.use_trust_file = False
    tdx_site.expectations = None
    tdx_site.review_id = None
    tdx_site.selector = dict(CATALOG_TDX_SELECTOR)
    tdx_site.manifest_bytes = manifest_bytes(
        tdx_manifest(
            image=CATALOG_TDX_SELECTOR["image"],
            image_version=CATALOG_TDX_SELECTOR["image_version"],
        )
    )
    outcome = tdx_site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert tdx_site.operations() == ["connect"]
    assert "Runtime statement" not in outcome.output and PROVIDER_LINE_TDX not in outcome.output
    # The key push's status read (no verified placement), then /wg/peer without one.
    assert tdx_site.captures == []
    assert tdx_site.requests[:2] == [("GET", "/provision/status"), ("POST", "/wg/peer")]


# --- the trust file's pins, the instance policy and the website's record (offline) ---


def _snp_hardware_by_measurement(monkeypatch, attest, measurement):
    """``hardware_checks`` that, like the real verifier, fails when the manifest's launch
    measurement is not the machine's (``measurement``)."""
    Check = attest.verifier.Check

    async def hardware_checks(bundle, manifest, **kwargs):
        same = manifest.snp.measurement.upper() == measurement.upper()
        return (
            [
                Check("hardware_signature", True, "AMD VCEK chain"),
                Check("measurement", same, "launch measurement"),
                Check("statement_binding", True),
                Check("provider_root", True, "Google AK"),
            ],
            {"amd": "verified", "google": "verified"},
            None,
        )

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)


def _other_chute(value):
    value["workload"]["chute_id"] = CHUTE_ID.replace("2", "9")


TRUST_FILE_CASES = {
    # name: (change(value, b_value), failing rows)
    "the website's digest": (
        lambda v, b: v["website_record"]["statement_expectations"].update(
            container_manifest_digest="sha256:" + "9" * 64
        ),
        {"website_record"},
    ),
    "the website's review id is B's": (
        lambda v, b: v["website_record"].update(review_id=REVIEW_B), {"website_record"}
    ),
    "the website's record absent": (
        lambda v, b: v["website_record"].update(review_id=None, statement_expectations=None),
        {"website_record"},
    ),
    "the file's zone": (
        lambda v, b: v["owner_trust"]["instance_policy"].update(zone="europe-west4-a"),
        {"instance_policy"},
    ),
    "the file's owner": (
        lambda v, b: v["owner_trust"].update(owner="77777777-7777-4777-8777-777777777777"),
        {"intent", "workload", "website_record"},
    ),
    "the file's release": (
        lambda v, b: v["owner_trust"]["platform"].update(release_id="rel-other"),
        {"platform", "website_record"},
    ),
    "B's file pins": (
        lambda v, b: v.update(owner_trust=copy.deepcopy(b["owner_trust"])),
        {"intent", "workload", "website_record"},
    ),
    "the file's job": (
        lambda v, b: v["owner_trust"].update(job_id=JOB_B),
        {"intent", "workload", "website_record"},
    ),
}


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
@pytest.mark.parametrize("name", sorted(TRUST_FILE_CASES))
def test_each_trust_file_case_fails_exactly_its_rows(attest, monkeypatch, tee, name):
    if tee == "tdx":
        a, evidence, baseline = _tdx_baseline(attest, monkeypatch)
        b_value = context(tdx_placement("B"), baseline["nonce"])
    else:
        a, evidence, baseline = _baseline(attest, monkeypatch)
        b_value = context(_b_placement(), baseline["nonce"])
    assert _evaluate(evidence, baseline)[0] is True
    value = copy.deepcopy(baseline)
    change, expected = TRUST_FILE_CASES[name]
    change(value, b_value)
    passed, rows, identity = _evaluate(evidence, value)
    assert passed is False and identity is None
    if tee == "tdx":
        assert _statuses(rows) == _expected(expected)
    else:
        assert failing(rows) == expected
        assert all(row["status"] in ("pass", "fail") for row in rows)


def test_website_record_names_an_absent_launch_record_and_another_review(attest, monkeypatch):
    _, evidence, baseline = _baseline(attest, monkeypatch)
    absent = copy.deepcopy(baseline)
    absent["website_record"] = {"review_id": None, "statement_expectations": None}
    _, rows, _ = _evaluate(evidence, absent)
    row = rows[check.ROWS_SNP.index("website_record")]
    assert row["detail"] == "the website names no launch record for this job"
    other = copy.deepcopy(baseline)
    other["website_record"]["review_id"] = REVIEW_B
    _, rows, _ = _evaluate(evidence, other)
    assert _sub_statuses(rows, "website_record")["review_id"] == "fail"
    assert rows[check.ROWS_SNP.index("website_record")]["detail"] == "differs: review_id"


def test_another_entry_s_manifest_fails_hardware_and_platform(attest, monkeypatch):
    """SEV-SNP only: another catalog entry's manifest bytes (its launch measurement and
    measurement name; the same image digest) with the file unchanged."""
    _snp_hardware_by_measurement(monkeypatch, attest, "A" * 96)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    evidence = a.evidence(attest, nonce, now=NOW)
    value = context(a, nonce)
    assert _evaluate(evidence, value)[0] is True
    snp8 = json.loads(base64.b64decode(value["manifest_bytes"]))
    snp8.update(
        image="chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0+deploy-8vcpu",
        image_version="1.14.0+deploy-snp-8vcpu",
        measurement_name="cpu-gcp-snp-milan-1.14.0+deploy-8vcpu",
    )
    snp8["snp"]["measurement"] = "B" * 96
    value["manifest_bytes"] = base64.b64encode(manifest_bytes(snp8)).decode()
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False and failing(rows) == {"hardware", "platform"}


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
def test_a_created_definition_s_file_pins_no_chute_and_website_record_compares_it(
    attest, monkeypatch, tee
):
    """A container job (``source: created``): the file pins no chute; ``intent`` adds no chute
    check, ``workload``'s chute sub-check says where it is compared, and ``website_record``
    compares the statement's chute with the website's."""
    if tee == "tdx":
        tdx_hardware(monkeypatch, attest)
        a, names = tdx_placement("A"), check.ROWS_TDX
    else:
        pass_hardware(monkeypatch, attest)
        a, names = Placement("A"), check.ROWS_SNP
    nonce = secrets.token_hex(32)
    evidence = a.evidence(attest, nonce, now=NOW)
    value = context(a, nonce, created=True)
    assert value["owner_trust"]["chute_id"] is None
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is True, _statuses(rows)
    workload = rows[names.index("workload")]
    ((chute),) = [item for item in workload["checks"] if item["name"] == "chute_id"]
    assert chute["status"] == "skipped"
    assert chute["detail"] == (
        "not pinned in the file (created after review); compared with the website's record in "
        "website_record"
    )
    assert "workload_chute_id" not in _sub_statuses(rows, "intent")
    record = rows[names.index("website_record")]
    ((website_chute),) = [item for item in record["checks"] if item["name"] == "chute_id"]
    assert website_chute["status"] == "pass"
    assert website_chute["detail"].startswith("chute (website-named, created after review)")
    # The website names another chute than the statement's.
    c9 = copy.deepcopy(value)
    c9["website_record"]["statement_expectations"]["chute_id"] = CHUTE_ID.replace("2", "9")
    passed, rows, _ = _evaluate(evidence, c9)
    assert passed is False and {r["row"] for r in rows if r["status"] == "fail"} == {
        "website_record"
    }
    # The statement naming another chute fails website_record; intent fails only through the
    # serving leaf, which the synthetic agent issued for the original chute.
    other = a.evidence(attest, nonce, now=NOW, mutate=_other_chute)
    passed, rows, _ = _evaluate(other, value)
    assert passed is False and {r["row"] for r in rows if r["status"] == "fail"} == {
        "intent", "website_record"
    }
    assert _sub_statuses(rows, "website_record")["chute_id"] == "fail"
    assert "workload_chute_id" not in _sub_statuses(rows, "intent")


def test_another_job_s_statement_on_a_created_file_adds_website_record(attest, monkeypatch):
    """Another job's statement on the synthetic baseline (hardware stubbed, so it passes here;
    real evidence fails it too): B's statement, nonce and chute against A's created-definition
    file and A's website record fail the placement and key rows plus website_record (the
    statement's chute is B's)."""
    pass_hardware(monkeypatch, attest)
    a, b = Placement("A"), _b_placement()
    nonce = secrets.token_hex(32)
    value = context(a, nonce, created=True)
    b_nonce = secrets.token_hex(32)
    evidence = b.evidence(attest, b_nonce, now=NOW, mutate=_other_chute)
    value["nonce"] = b_nonce
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False
    assert failing(rows) == {
        "intent", "agent_key", "placement", "token_placement", "workload", "website_record"
    }


def test_instance_policy_rows_on_both_tees(attest, monkeypatch):
    _, evidence, value = _baseline(attest, monkeypatch)
    _, rows, _ = _evaluate(evidence, value)
    row = rows[check.ROWS_SNP.index("instance_policy")]
    assert row["status"] == "pass"
    assert row["detail"] == "GCP SEV-SNP in the zone you reviewed (us-central1-a); assurance google-ak"
    assert _sub_statuses(rows, "instance_policy") == dict.fromkeys(
        ("provider", "tee_type", "zone", "provider_identity_assurance"), "pass"
    )
    a, evidence, value = _tdx_baseline(attest, monkeypatch)
    _, rows, _ = _evaluate(evidence, value)
    row = rows[check.ROWS_TDX.index("instance_policy")]
    assert row["status"] == "pass"
    assert row["detail"] == "GCP TDX in the zone you reviewed (us-central1-a); assurance unassured"
    # TDX: the verified token's zone, not the website's.
    value["model_a_identity"] = a.model_a_token(zone="europe-west4-a")
    _, rows, _ = _evaluate(evidence, value)
    assert _statuses(rows) == _expected({"instance_policy"})
    assert _sub_statuses(rows, "instance_policy")["zone"] == "fail"


def test_the_pins_are_the_expectations_whatever_the_website_record_says(attest, monkeypatch):
    """No fallback inside the check: a website record that differs from the file in every field
    changes only website_record; the statement is compared with the file."""
    _, evidence, value = _baseline(attest, monkeypatch)
    record = value["website_record"]["statement_expectations"]
    record.update(
        owner="other",
        job_id=JOB_B,
        chute_id="other",
        container_manifest_digest="sha256:" + "9" * 64,
        code_sha256="8" * 64,
    )
    record["platform"].update(release_id="rel-other", image_sha256="7" * 64)
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is False and failing(rows) == {"website_record"}
    assert set(_sub_statuses(rows, "website_record").items()) >= {
        ("owner", "fail"), ("job_id", "fail"), ("chute_id", "fail"),
        ("container_manifest_digest", "fail"), ("code_sha256", "fail"), ("platform", "fail"),
    }


def test_the_pins_validator_matches_the_loader_s_pins(attest, monkeypatch, tmp_path):
    """``owner_trust.pins`` of a saved file is a valid ``context.owner_trust``."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from chutes.entrypoint import owner_trust
    from runtime_statement_support import MANIFEST_BYTES, trust_document, write_trust

    for created in (False, True):
        path = tmp_path / "trust" / f"{JOB_A}.json"
        sha = write_trust(
            path,
            trust_document(
                manifest=MANIFEST_BYTES,
                publisher=ed25519.Ed25519PrivateKey.generate(),
                created=created,
            ),
        )
        value = owner_trust.pins(owner_trust.load(path))
        assert check.validate_owner_trust_pins(value) is value
        assert value == pins(created=created, sha256=sha)


# --- the provider_root display ----------------------------------------------------------------


def _rendered(monkeypatch, rows, **options):
    from rich.console import Console

    recorder = Console(record=True, width=400, emoji=False)
    monkeypatch.setattr(confidential, "console", recorder)
    check._render(rows, **options)
    return recorder.export_text()


def test_a_tdx_pass_s_details_show_google_s_provenance(attest, monkeypatch):
    _, evidence, value = _tdx_baseline(attest, monkeypatch)
    passed, rows, _ = _evaluate(evidence, value)
    assert passed is True
    text = _rendered(monkeypatch, rows, only_failed=False, details=True)
    assert "provider_root: PASS Google TDX provenance: MR_OWNER is the PZID" in text
    assert "EXPECTED" not in text and "PROVIDER-DEPENDENT" not in text
    assert not hasattr(check, "PROVIDER_ROOT_EXPECTED_LINE")
    assert "provider_dependent" not in check.STATUSES


@pytest.mark.parametrize(
    "hardware",
    [
        {"provider_root": [(False, "another detail")]},
        {
            "provider_root": [(False, GCP_TDX_PROVIDER_ROOT_DETAIL)],
            "roots": {"intel": "verified", "google": "failed"},
        },
    ],
)
def test_a_failing_provider_root_prints_fail(attest, monkeypatch, hardware):
    _, evidence, value = _tdx_baseline(attest, monkeypatch, **hardware)
    _, rows, _ = _evaluate(evidence, value)
    assert rows[check.ROWS_TDX.index("provider_root")]["status"] == "fail"
    text = _rendered(monkeypatch, rows, only_failed=False, details=True)
    assert "provider_root: FAIL" in text
    summary = _rendered(monkeypatch, rows, only_failed=True, details=False)
    assert "provider_root" in summary and "Google does not vouch" in summary


def test_a_tdx_details_connect_shows_google_s_provenance(tdx_site, monkeypatch):
    from rich.console import Console

    monkeypatch.setattr(confidential, "console", Console(width=400, emoji=False))
    outcome = tdx_site.run("connect", "--details")
    assert outcome.exit_code == 0, outcome.output
    assert "Google TDX provenance" in outcome.output
    assert "provider_root: FAIL" not in outcome.output
