"""The statement check on a GPU machine: NVIDIA verifies the evidence that the machine's signed
statement carries. A container's image key goes to such a machine only after that."""

import asyncio
import base64
import copy
import hashlib
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from bare_metal_support import JOB_P1, canonical_payload, no_cosign_fixture  # noqa: F401 - fixtures
from bare_metal_tdx_support import (
    TdxPoolPlacement,
    TdxReceiptKit,
    bm_tdx_hardware,
    tdx_bm_context,
    tdx_catalog_manifest,
)
from chutes.entrypoint import confidential
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import attest_fixture  # noqa: F401 - registers "attest"
from test_owner_vm_gpu import b64, gpus

A = TdxPoolPlacement("A", job_id=JOB_P1)


def evidence_of(count):
    """``count`` GPUs, and the four NVSwitches of a whole board."""
    devices = [
        {"certificate": b64(f"gpu {n}"), "evidence": b64(f"report {n}"), "arch": "HOPPER"}
        for n in range(count)
    ]
    switches = [
        {"certificate": b64(f"switch {n}"), "evidence": b64(f"switch report {n}")}
        for n in range(4 if count == 8 else 0)
    ]
    return devices, switches


class GpuReceiptKit(TdxReceiptKit):
    """The receipt of a GPU release: its launch profiles name the GPUs."""

    count = 8

    def _l0(self):
        l0 = super()._l0()
        manifest = {**l0["signed_manifest"]["manifest"], "compute_type": "gpu"}
        encoded = canonical_payload(manifest).rstrip("\n").encode("ascii")
        signed = {
            "manifest": manifest,
            "signature": base64.b64encode(self.l0_key.sign(encoded)).decode(),
        }
        return {**l0, "manifest_digest": hashlib.sha256(encoded).hexdigest(), "signed_manifest": signed}

    def document(self):
        document = super().document()
        document["compute_type"] = "gpu"
        for profile in document["launch_profiles"]:
            if profile["role"] == "chute":
                profile.update(gpu_count=self.count, expected_gpus=["h200"])
        return document


@pytest.fixture(params=[1, 8], ids=["one GPU", "eight GPUs"])
def machine(request, attest, monkeypatch, no_cosign):
    """``machine.check(**changes)`` runs the whole check; ``machine.asked`` is what NVIDIA was."""
    from chutes_attest import gpu_verify, statement

    bm_tdx_hardware(monkeypatch, attest)
    count, asked = request.param, []
    kit = GpuReceiptKit()
    kit.count = count
    manifest = json.loads(tdx_catalog_manifest(4))
    manifest["gpu"] = gpus(count)
    raw = json.dumps(manifest).encode()

    async def nvidia(evidence, nonce, timeout, *, nvswitch_evidence=(), gpu_count=None):
        asked.append((len(evidence), len(nvswitch_evidence), nonce, gpu_count))
        if world.refusal:
            raise world.refusal if isinstance(world.refusal, Exception) else ValueError(world.refusal)
        return "protected-pcie" if nvswitch_evidence else "none"

    monkeypatch.setattr(gpu_verify, "verify_nvidia", nvidia)

    def run(*, stated=count, carried=count, manifest_bytes=raw, other_certificates=False, **dates):
        nonce = secrets.token_hex(32)
        devices, switches = evidence_of(carried)

        def digest(items):
            return hashlib.sha256(statement.canonical(items)).hexdigest()

        def mutate(value):
            if not stated:
                return
            certificates = sorted(
                hashlib.sha256(base64.b64decode(item["certificate"])).hexdigest()
                for item in evidence_of(stated)[0]
            )
            if other_certificates:
                certificates[-1] = "f" * 64
            value["gpu"] = {
                "gpu_uuids": [f"GPU-00000000-0000-4000-8000-{n:012d}" for n in range(stated)],
                "assigned_device_certificate_sha256s": certificates,
                "nvidia_nonce": "0" * 64,
                "nvidia_evidence_sha256": digest(devices),
                "nvswitch_evidence_sha256": digest(switches),
            }
            model = statement.RuntimeStatementV1.model_validate(value)
            value["gpu"]["nvidia_nonce"] = statement.nvidia_statement_nonce(model)

        receipt = kit.receipt()
        bundle = A.evidence(attest, nonce, receipt_id=receipt["receipt_id"], mutate=mutate, **dates)
        if stated:
            bundle.update(nvidia_evidence=devices, nvswitch_evidence=switches)
        context = tdx_bm_context(A, nonce, kit, receipt=receipt, manifest=manifest_bytes)
        passed, rows, _ = asyncio.run(
            check.evaluate(bundle, context, now=datetime.now(timezone.utc))
        )
        world.capture = {
            "schema": check.BM_CAPTURE_SCHEMA, "evidence": bundle, "context": context,
            "now": datetime.now(timezone.utc).isoformat(), "passed": passed, "rows": rows,
        }
        return passed, {row["row"]: row for row in rows}

    world = SimpleNamespace(count=count, asked=asked, check=run, refusal=None, raw=raw)
    return world


def failed(rows):
    return {name for name, row in rows.items() if row["status"] != "pass"}


def test_nvidia_verifies_the_gpus_of_the_signed_statement(machine):
    passed, rows = machine.check()
    assert passed, {name: rows[name]["detail"] for name in failed(rows)}
    assert list(rows)[:3] == ["statement", "hardware", "gpus"] and len(rows) == 16
    mode = "protected-pcie" if machine.count == 8 else "none"
    count = machine.count
    assert rows["gpus"]["detail"] == f"NVIDIA verified {count} of {count}; multi-GPU mode {mode}"
    assert rows["posture"]["detail"].endswith("debug attribute off; GPUs as signed")
    assert [asked[:2] for asked in machine.asked] == [(count, 4 if count == 8 else 0)]
    assert machine.asked[0][3] == count
    # The evidence answers a number made from this statement and the machine's attested key.
    from chutes_attest import gpu_verify

    signed = machine.capture["evidence"]["statement"]
    assert machine.asked[0][2] == gpu_verify.gpu_nonce(
        signed["gpu"]["nvidia_nonce"], signed["keys"]["agent_spki_sha256"]
    )
    check.validate_bm_capture(copy.deepcopy(machine.capture))


@pytest.mark.parametrize(
    "changes, refusal, text",
    [
        ({}, "NVIDIA refuses GPU 0", "NVIDIA refuses GPU 0"),
        ({"stated": 0}, None, "the statement names no GPUs"),
        ({"stated": 2, "carried": 2}, None, "the statement names 2 GPUs"),
        ({"other_certificates": True}, None, "not that of the GPUs the statement names"),
    ],
)
def test_gpus_that_do_not_verify_fail_the_check(machine, changes, refusal, text):
    machine.refusal = refusal
    passed, rows = machine.check(**changes)
    assert not passed and rows["gpus"]["status"] == "fail" and text in rows["gpus"]["detail"]
    assert bool(machine.asked) == bool(refusal)


@pytest.mark.parametrize("age, accepted", [(239, True), (241, False)])
def test_a_statement_is_good_for_the_240_seconds_it_names(machine, age, accepted):
    """It is dated before the machine collects its GPUs' evidence."""
    passed, rows = machine.check(issued_delta=-float(age), lifetime=240.0)
    assert passed is accepted, failed(rows)


def test_without_an_answer_from_nvidia_there_is_no_verdict(machine):
    """Neither a pass nor a failed row."""
    from chutes_attest.tdx_verify import VerifierUnavailable

    machine.refusal = VerifierUnavailable("NVIDIA's service did not answer")
    with pytest.raises(VerifierUnavailable):
        machine.check()


def test_an_older_verifier_does_not_judge_the_gpus_of_a_statement(machine, monkeypatch):
    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: "cannot check GPUs")
    passed, rows = machine.check()
    assert not passed and rows["gpus"]["detail"] == "cannot check GPUs" and machine.asked == []


def test_gpus_where_none_were_signed_fail_the_check(machine):
    """A trust file for a machine without GPUs: the posture row fails, and NVIDIA is not asked."""
    passed, rows = machine.check(manifest_bytes=tdx_catalog_manifest(4))
    assert not passed and "gpus" not in rows and "posture" in failed(rows)
    assert machine.asked == []


@pytest.mark.parametrize("purpose", [check.PURPOSE_IMAGE_KEY, None])
def test_an_image_key_connection_has_the_statement_verify_the_gpus(
    machine, monkeypatch, tmp_path, purpose
):
    """It has no owner token to read the GPUs' evidence with. Any other connection needs one."""
    path = tmp_path / "manifest.json"
    path.write_bytes(machine.raw)
    seen = []

    async def verify_instance(**kwargs):
        seen.append(("verify", kwargs["manifest"].gpu, "owner_token" in kwargs))
        return SimpleNamespace(
            passed=True, checks=[], pinned_cert_pubkey_sha256="a" * 64, gpu_placement_binding=None,
            tee_type="tdx",
        )

    original = confidential._require_verifier()
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, *original[1:3], lambda *_: None, lambda *_, **__: None),
    )
    monkeypatch.setattr(
        check, "check_or_exit",
        lambda inputs, **kwargs: seen.append(("statement", kwargs["manifest"].gpu.count)),
    )
    inputs = {check.PURPOSE: purpose} if purpose else {}

    def verify():
        return confidential._verify_or_exit(
            "198.51.100.8", 8443, str(path), None, False, 5.0, str(path), str(path), require_gpu=True,
            expected_cert_spki_sha256="a" * 64, statement_inputs=inputs,
        )

    if purpose is None:
        with pytest.raises(BaseException) as refused:
            verify()
        assert getattr(refused.value, "exit_code", None) and seen == []
        return
    verify()
    assert seen == [("verify", None, False), ("statement", machine.count)]
