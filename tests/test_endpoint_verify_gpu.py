"""The check of an endpoint whose container runs on a GPU machine: a caller encrypts to it only after
NVIDIA verified as many GPUs as the endpoint's signed reference names."""

import asyncio
import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from bare_metal_support import install_anchors  # noqa: E402
from bare_metal_tdx_support import (  # noqa: E402
    TdxPoolPlacement,
    bm_tdx_hardware,
    tdx_catalog_manifest,
    tdx_trust_document,
)
from chutes.endpoint import verify  # noqa: E402
from chutes.entrypoint import confidential  # noqa: E402
from endpoint_support import (  # noqa: E402
    PUBLISHER,
    Instance,
    endpoint_document,
    endpoint_trust_object,
)
from runtime_statement_support import (  # noqa: E402, F401 - registers "attest"
    attest_fixture,
    failing,
)
from test_owner_vm_gpu import gpus  # noqa: E402
from test_runtime_statement_gpu import GpuReceiptKit, evidence_of  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(params=[1, 8], ids=["one GPU", "eight GPUs"])
def endpoint(request, attest, monkeypatch, tmp_path):
    """``endpoint.check(stated=…, carried=…, signed=…)`` runs a caller's check; ``endpoint.nvidia``
    is what NVIDIA answers (an exception is raised), ``endpoint.asked`` what it was asked."""
    from chutes_attest import gpu_verify, statement

    count = request.param
    kit = GpuReceiptKit()
    kit.count = count
    install_anchors(monkeypatch, tmp_path, kit)
    bm_tdx_hardware(monkeypatch, attest)
    world = SimpleNamespace(count=count, asked=[], nvidia="protected-pcie" if count == 8 else "none")

    async def nvidia(evidence, nonce, timeout, *, nvswitch_evidence=(), gpu_count=None):
        world.asked.append((len(evidence), len(nvswitch_evidence), gpu_count))
        if isinstance(world.nvidia, Exception):
            raise world.nvidia
        return world.nvidia

    monkeypatch.setattr(gpu_verify, "verify_nvidia", nvidia)

    def check(*, stated=count, signed=True, **dates):
        manifest = json.loads(tdx_catalog_manifest(4))
        if signed:
            manifest["gpu"] = gpus(count)
        trust = endpoint_trust_object(endpoint_document(tdx_trust_document(
            kit, publisher=PUBLISHER,
            manifests={4: json.dumps(manifest, sort_keys=True).encode(), 8: tdx_catalog_manifest(8)},
        )))
        devices, switches = evidence_of(stated)

        def digest(items):
            return hashlib.sha256(statement.canonical(items)).hexdigest()

        def with_gpus(value):
            if not stated:
                return
            value["gpu"] = {
                "gpu_uuids": [f"GPU-00000000-0000-4000-8000-{n:012d}" for n in range(stated)],
                "assigned_device_certificate_sha256s": sorted(
                    hashlib.sha256(base64.b64decode(item["certificate"])).hexdigest()
                    for item in devices
                ),
                "nvidia_nonce": "0" * 64,
                "nvidia_evidence_sha256": digest(devices),
                "nvswitch_evidence_sha256": digest(switches),
            }
            model = statement.RuntimeStatementV1.model_validate(value)
            value["gpu"]["nvidia_nonce"] = statement.nvidia_statement_nonce(model)

        instance = Instance("bare-metal", placement=TdxPoolPlacement("A"))
        instance.evidence_options = {"receipt_id": kit.receipt()["receipt_id"]}
        instance.mutate = with_gpus
        nonce = secrets.token_hex(32)
        context = verify.build_context(trust, instance.entry(), nonce)
        bundle = instance.evidence(attest, nonce, now=NOW, **dates)
        if stated:
            bundle.update(nvidia_evidence=devices, nvswitch_evidence=switches)
        passed, rows = asyncio.run(verify.evaluate_endpoint(bundle, context, now=NOW))
        return passed, rows

    world.check = check
    return world


def test_an_endpoint_on_gpus_passes_with_the_gpus_its_reference_names(endpoint):
    passed, rows = endpoint.check()
    assert passed is True, failing(rows)
    names = [row["row"] for row in rows]
    assert names[:3] == ["statement", "hardware", "gpus"]
    assert [name for name in names if name != "gpus"] == list(verify.ROWS_BARE_METAL)
    count = endpoint.count
    assert endpoint.asked == [(count, 4 if count == 8 else 0, count)]


def test_an_endpoint_whose_gpus_do_not_verify_is_refused(endpoint, monkeypatch):
    endpoint.nvidia = ValueError("NVIDIA refuses GPU 0")
    passed, rows = endpoint.check()
    assert not passed and list(failing(rows)) == ["gpus"]
    # An older verifier would pass eight GPUs without their switches.
    endpoint.asked.clear()
    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: "cannot check GPUs")
    passed, rows = endpoint.check()
    assert not passed and list(failing(rows)) == ["gpus"] and endpoint.asked == []


@pytest.mark.parametrize("stated", [0, 2])
def test_an_endpoint_with_another_number_of_gpus_is_refused(endpoint, stated):
    passed, rows = endpoint.check(stated=stated)
    assert not passed and "gpus" in failing(rows) and endpoint.asked == []


def test_gpus_that_the_reference_does_not_name_are_refused(endpoint):
    passed, rows = endpoint.check(signed=False)
    assert not passed and "posture" in failing(rows) and endpoint.asked == []
    assert [row["row"] for row in rows] == list(verify.ROWS_BARE_METAL)


@pytest.mark.parametrize("age, accepted", [(239, True), (241, False)])
def test_a_statement_is_good_for_the_240_seconds_it_names(endpoint, age, accepted):
    """It is dated before the machine collects its GPUs' evidence."""
    passed, rows = endpoint.check(issued_delta=-float(age), lifetime=240.0)
    assert passed is accepted, failing(rows)


def test_without_an_answer_from_nvidia_a_caller_gets_no_verdict(endpoint):
    from chutes_attest.tdx_verify import VerifierUnavailable

    endpoint.nvidia = VerifierUnavailable("no answer within 60 s")
    with pytest.raises(VerifierUnavailable):
        endpoint.check()
