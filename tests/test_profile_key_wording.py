"""The client names its built-in keys by the profile (the vms site's are that site's production
keys, never "development" keys), in every message that names a key under the vms profile."""

from __future__ import annotations

import base64
import copy
import hashlib
import secrets
from types import SimpleNamespace

import pytest
import typer
from typer.testing import CliRunner

from bare_metal_support import JOB_P1, REVIEW_P1, no_cosign_fixture  # noqa: F401 - a fixture
from bare_metal_tdx_support import TdxPoolPlacement, tdx_bm_context, tdx_kit
from chutes.entrypoint import owner_trust, receipt_anchors
from chutes.entrypoint import runtime_statement_check as check
from chutes.entrypoint import website_auth as auth
from receipt_log_support import REAL_RECEIPT_ID, REAL_RELEASE_ID, real_entries
from runtime_statement_support import attest_fixture  # noqa: F401 - a fixture
from test_connection_presentation import connection as connection_fixture  # noqa: F401
from test_receipt_log import RealSite, _receipt_row


@pytest.fixture(name="real_site")
def real_site_fixture(monkeypatch, tmp_path, attest, no_cosign):
    """``test_receipt_log.RealSite``: the vms site's pool review of the real receipt."""
    return RealSite(monkeypatch, tmp_path)


def _no_development(text):
    """Site text never calls its keys or pool "development" (it may still refuse development
    builds, which is accurate)."""
    rest = text.replace("development build refused", "")
    assert "development" not in rest.lower(), text


# --- the words ---------------------------------------------------------------------------------


def test_the_words_follow_the_profile():
    assert owner_trust.catalog_key_words("vms") == "this site's catalog key built into this client"
    assert owner_trust.receipt_key_words("vms") == "this site's receipt keys built into this client"
    assert "this site's receipt, provenance and L0 keys built into your client" in (
        owner_trust.BM_SAVE_CLAIM
    )
    _no_development(owner_trust.BM_SAVE_CLAIM)
    assert check.site_check({"allowed_dev_flags": check.allowed_dev_flags("vms")}) is True
    strict = receipt_anchors.load_anchors("vms").value["policy"]
    assert check.policy_waivers(strict) == "none"
    assert check.policy_waivers(tdx_kit().anchors()["policy"]) == (
        "transparency log, hardware qualification, independent reproduction"
    )


# --- chutes trust save and show ----------------------------------------------------------------


def test_the_site_save_names_the_site_s_keys(real_site):
    outcome = real_site.save()
    assert outcome.exit_code == 0, outcome.output
    publisher = hashlib.sha256(real_site.home.parent.joinpath("publisher.pem").read_bytes()).hexdigest()
    names = ", ".join(owner_trust.load(real_site.path).value["platform"]["measurement_names"])
    assert len(names.split(", ")) == len(real_entries())
    lines = outcome.output.splitlines()
    assert lines[2] == (
        f"Review {REVIEW_P1} · job {JOB_P1} · Bare metal Intel TDX (this site's pool) · release "
        f"{REAL_RELEASE_ID} · receipt {REAL_RECEIPT_ID[:16]}…"
    )
    assert lines[3] == f"Base images: {names} (signed by this site's catalog key {publisher})"
    assert lines[-1] == owner_trust.BM_SAVE_CLAIM.format(
        job_id=JOB_P1, profile_flag=" --profile vms", path=real_site.path
    )
    _no_development(outcome.output)


def test_show_names_the_site_s_keys_for_a_site_file(real_site):
    from chutes.cli import app

    assert real_site.save().exit_code == 0
    site = CliRunner().invoke(app, ["trust", "show", str(real_site.path)])
    assert site.exit_code == 0, site.output
    anchors = receipt_anchors.load_anchors("vms").value
    receipt_key = anchors["receipt_public_keys"][0]["key_id"]
    text = site.output
    assert "  Platform: bare metal Intel TDX (this site's pool, host not pinned) · model-b" in text
    assert f"  Release receipt: {REAL_RECEIPT_ID}, under this site's receipt key {receipt_key}," in text
    assert "  Policy: waivers: none; development build refused" in site.output.splitlines()
    _no_development(text)


# --- the save's refusals -------------------------------------------------------------------------


def _refusal_text(call):
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        call()
    return refused.value.text


def test_a_pool_catalog_or_receipt_refusal_names_the_profile_s_keys(real_site, monkeypatch):
    """The pool save's catalog and receipt refusals (real site data)."""
    answer = real_site.handle(".../trust", {"review_id": REVIEW_P1})
    import json

    value = json.loads(next(answer.iter_content(None)))
    bad_catalog = {**value, "trust_catalog": {**value["trust_catalog"], "signature": base64.b64encode(b"x" * 64).decode()}}
    owner, job = value["record"]["owner"], value["record"]["job_id"]
    directory = owner_trust.ensure_trust_dir()
    catalog = _refusal_text(lambda: owner_trust._fetch_and_write_pool("vms", REVIEW_P1, owner, job, bad_catalog, directory))
    assert "under this site's catalog key built into this client" in catalog
    rows_dropped = {k: v for k, v in value.items() if k != "transparency_log"}
    receipt = _refusal_text(lambda: owner_trust._fetch_and_write_pool("vms", REVIEW_P1, owner, job, rows_dropped, directory))
    assert "the release receipt does not verify under this site's receipt keys built into this client" in receipt
    _no_development(catalog + receipt)


@pytest.mark.parametrize(
    "profile,words",
    [("vms", "this site's catalog key built into this client")],
)
def test_the_gcp_and_owner_vm_catalog_refusals_name_the_profile_s_keys(
    monkeypatch, tmp_path, profile, words
):
    """A Google Cloud and an owner-VM review's save refuse a catalog that does not verify with the
    profile's words (the records' own checks stubbed to reach the catalog)."""
    from chutes.entrypoint import owner_vm

    owner, review = "44444444-4444-4444-8444-444444444444", REVIEW_P1
    job = owner_trust.job_id_for(owner, review)
    catalog = {"payload": base64.b64encode(b"{}").decode(), "signature": base64.b64encode(b"x" * 64).decode()}
    record = {
        "review_id": review,
        "owner": owner,
        "job_id": job,
        "vm_id": job,
        "platform": {"tee_type": "sev-snp"},
        "offer": {"image": "i", "image_version": "v"},
    }
    monkeypatch.setattr(owner_trust, "validate_record", lambda value: value)
    monkeypatch.setattr(owner_vm, "validate_trust_record", lambda value: value)
    gcp_answer = {
        "schema": owner_trust.TRUST_ANSWER_SCHEMA,
        "review_id": review,
        "record": record,
        "trust_catalog": catalog,
    }
    monkeypatch.setattr(auth, "_request", lambda *args, **kwargs: copy.deepcopy(gcp_answer))
    gcp = _refusal_text(lambda: owner_trust._fetch_and_write(profile, review, owner, job, "t", tmp_path))
    assert f"the signed catalog does not verify for this offer under {words} (" in gcp
    ovm_answer = {
        "schema": owner_vm.TRUST_ANSWER_SCHEMA,
        "review_id": review,
        "record": record,
        "trust_catalog": catalog,
    }
    ovm = _refusal_text(
        lambda: owner_trust._fetch_and_write_owner_vm(profile, review, owner, job, ovm_answer, tmp_path)
    )
    assert f"the signed catalog does not verify under {words} (" in ovm


@pytest.mark.parametrize(
    "profile,words",
    [("vms", "signed by this site's catalog key")],
)
def test_the_gcp_save_line_names_the_profile_s_catalog_key(capsys, profile, words):
    trust = SimpleNamespace(
        owner_vm=False,
        bare_metal=False,
        path="/tmp/trust/x.json",
        sha256="a" * 64,
        manifest_bytes=b"{}",
        value={
            "review": {"review_id": REVIEW_P1, "job_id": JOB_P1, "offer_id": "offer"},
            "platform": {"tee_type": "sev-snp", "measurement_name": "name"},
            "workload": {"container_manifest_digest": "sha256:" + "d" * 64, "code_sha256": "c" * 64, "chute_id": None},
            "manifest": {"catalog": {"publisher_key_sha256": "e" * 64}},
            "instance_policy": {"zone": "us-central1-a"},
        },
    )
    owner_trust._print_saved(trust, profile)
    line = [text for text in capsys.readouterr().out.splitlines() if text.startswith("Base image: ")]
    assert line == [
        f"Base image: name (manifest sha256 {hashlib.sha256(b'{}').hexdigest()}, {words} {'e' * 64})"
    ]


# --- Connect ---------------------------------------------------------------------------------


def test_the_receipt_row_names_the_site_s_keys(real_site):
    assert real_site.save().exit_code == 0
    _, site = _receipt_row(owner_trust.load(real_site.path))
    assert site["ok"] and "under this site's receipt, provenance and L0 keys in your trust file;" in site["detail"]
    _no_development(site["detail"])


@pytest.mark.parametrize("profile", ["vms", "vms-waived"])
def test_connect_s_pass_line_names_the_profile_s_keys(attest, monkeypatch, capsys, profile):
    """The pass lines after a bare-metal check passes: the receipt line under the vms profile names
    the site's keys and the file's waivers."""
    receipt_kit = tdx_kit()
    placement = TdxPoolPlacement("A")
    nonce = secrets.token_hex(32)
    context = tdx_bm_context(placement, nonce, receipt_kit)
    # vms-waived: a file under the vms profile whose policy names waivers (the kit's); the pass
    # line names them as the file does.
    context["allowed_dev_flags"] = check.allowed_dev_flags(profile.split("-waived")[0])
    if profile == "vms":   # the site's anchors' policy: no waiver
        context["receipt"]["policy"] = copy.deepcopy(receipt_anchors.load_anchors("vms").value["policy"])
    evidence = placement.evidence(attest, nonce, receipt_id=context["receipt"]["receipt_ids"][0])
    evidence["statement"]["posture"]["dev_flags"] = []
    inputs = {name: copy.deepcopy(context[name]) for name in (
        "job_id", "owner", "placement_identity", "server_id", "instance_id", "serving_spki_sha256",
        "token_placement_claims", "expected_placement", "nonce", "allowed_dev_flags", "owner_trust",
        "website_record", "receipt",
    )}
    monkeypatch.setattr(auth, "fetch_runtime_evidence", lambda job, nonce: copy.deepcopy(evidence))

    async def passed(evidence, context, *, now):
        return True, [], {"deployment_model": "model-b"}

    monkeypatch.setattr(check, "evaluate", passed)
    check.check_bare_metal_or_exit(
        inputs,
        manifest=SimpleNamespace(provider="bare-metal", tee_type="tdx"),
        manifest_bytes=base64.b64decode(context["manifest_bytes"]),
        cert_spki_sha256=context["cert_spki_sha256"],
        expected_gcp_identity=None,
        model_a_identity=None,
    )
    lines = capsys.readouterr().out.splitlines()
    receipt_id = context["receipt"]["receipt_ids"][0]
    release_id = context["receipt"]["receipts"][0]["document"]["release_id"]
    if profile == "vms":
        assert lines[1] == (
            f"Release receipt verified: {receipt_id} for release {release_id}, under this site's "
            "receipt, provenance and L0 keys in your trust file. Waived by policy: none."
        )
        _no_development(lines[1])
    else:
        assert lines[1].endswith(
            "under this site's receipt, provenance and L0 keys in your trust file. Waived by "
            "policy: transparency log, hardware qualification, independent reproduction."
        )


@pytest.mark.parametrize(
    "profile,policy",
    [("vms", "This site's published trust catalog")],
)
@pytest.mark.usefixtures("connection_fixture")
def test_connect_s_published_trust_policy_line_names_the_profile(profile, policy):
    """A connection with no trust file and no references (``test_connection_presentation``'s
    harness): the summary's trust policy is this site's published catalog under vms."""
    from chutes.entrypoint import confidential as c

    app = typer.Typer()
    app.command()(c.instance_connect)
    outcome = CliRunner().invoke(app, ["--job", "job1", "--profile", profile])
    assert outcome.exit_code == 0, outcome.output
    assert f"Environment: {profile}" in outcome.output
    lines = outcome.output.splitlines()
    assert f"Trust policy: {policy}" in lines
    # Under the site the published catalog verifies the machine and its base image, and the
    # summary says the workload is not verified and how to verify it.
    first = lines.index("Verified and connected.")
    assert lines[first + 1:first + 5] == [
        "Verified: a genuine confidential VM running a published base image.",
        "Not verified: which workload or launch this machine runs.",
        "To verify the workload too, connect with the trust file chutes trust save wrote at review "
        "(--trust-file).",
        "Workload (not verified): job job1",
    ]


@pytest.mark.parametrize(
    "profile,words",
    [("vms", "under this site's receipt, provenance and L0 keys in your trust file;")],
)
def test_the_evaluator_s_receipt_row_names_the_context_s_profile(attest, profile, words):
    """The check itself (``evaluate``) words its ``receipt`` row by the context's profile (its
    allowed statement flags), as Connect runs it."""
    import asyncio
    from datetime import datetime, timezone

    receipt_kit = tdx_kit()
    placement = TdxPoolPlacement("A")
    nonce = secrets.token_hex(32)
    context = tdx_bm_context(placement, nonce, receipt_kit)
    context["allowed_dev_flags"] = check.allowed_dev_flags(profile)
    evidence = placement.evidence(attest, nonce, receipt_id=context["receipt"]["receipt_ids"][0])
    _, rows, _ = asyncio.run(check.evaluate(evidence, context, now=datetime.now(timezone.utc)))
    (row,) = [row for row in rows if row["row"] == "receipt"]
    assert row["status"] == "pass" and words in row["detail"], row
