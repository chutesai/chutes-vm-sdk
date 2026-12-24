"""An encrypted image on a GPU machine, the whole way: ``image unlock`` sends the key only after
NVIDIA verified the machine's GPUs, and ``connect`` reaches the running container afterwards. The
website, the machine and NVIDIA's answers are stand-ins; every check of the client is real."""

import base64
import hashlib
import json
import time
from types import SimpleNamespace

import jwt
import pytest

import test_image_unlock
from bare_metal_support import JOB_P1, no_cosign_fixture  # noqa: F401 - registers "no_cosign"
from bare_metal_tdx_support import tdx_catalog_manifest, tdx_pool_site, tdx_trust_document
from chutes import cli_contract
from chutes.entrypoint import confidential
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import attest_fixture  # noqa: F401 - registers "attest"
from test_owner_vm_gpu import gpus
from test_runtime_statement_gpu import GpuReceiptKit, evidence_of

pytestmark = pytest.mark.usefixtures("no_cosign")
GPU_IMAGE = "chutes-gpu-tdx-gpu-baremetal-tdx-1.14.0-h200"


@pytest.fixture(params=[1, 8], ids=["one GPU", "eight GPUs"])
def machine(request, monkeypatch, tmp_path, attest):
    """A site with one container on a GPU machine. ``machine.nvidia`` is what NVIDIA answers (an
    exception is raised), ``machine.asked`` how many GPUs it was asked about."""
    from chutes_attest import gpu_verify, statement

    count = request.param
    kit = GpuReceiptKit()
    kit.count = count
    site = tdx_pool_site(monkeypatch, tmp_path, attest, kit)
    manifest = {**json.loads(tdx_catalog_manifest(4)), "gpu": gpus(count), "image": GPU_IMAGE}
    site.manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    site.trust = tdx_trust_document(
        kit, publisher=site._publisher,
        manifests={4: site.manifest_bytes, 8: tdx_catalog_manifest(8)},
    )
    site.trust["manifest"]["entries"][0]["selector"]["image"] = GPU_IMAGE
    site.selector = {**site.selector, "image": GPU_IMAGE}
    site.binding = {
        "server_id": site.a.server_id,
        "config_id": site.a.config_id,
        "lease_id": "00000000-0000-4000-8000-0000000000c2",
        "lease_generation": 1,
        "host_boot_generation": 3,
        "process_incarnation": "00000000-0000-4000-8000-0000000000c3",
        "cert_spki_sha256": site.a.agent_spki,
    }
    claims = jwt.decode(site.a.token(), options={"verify_signature": False})
    claims.update(exp=int(time.time()) + 900, placement_binding=site.binding, server_id=site.a.server_id)
    site.discovery.update(
        compute_type="gpu", gpu_count=count, placement_binding=site.binding,
        provision_token=jwt.encode(claims, "k" * 40, algorithm="HS256"),
    )
    site.count, site.asked = count, []
    site.nvidia = "protected-pcie" if count == 8 else "none"

    async def nvidia(evidence, nonce, timeout, *, nvswitch_evidence=(), gpu_count=None):
        site.asked.append((len(evidence), len(nvswitch_evidence), gpu_count))
        if isinstance(site.nvidia, Exception):
            raise site.nvidia
        return site.nvidia

    monkeypatch.setattr(gpu_verify, "verify_nvidia", nvidia)
    verifier = confidential._require_verifier()

    async def verify_instance(**kwargs):
        result = await verifier[0](**kwargs)
        result.gpu_placement_binding = site.binding
        return result

    def verifiers():
        pinned = lambda pem: SimpleNamespace(keylog_filename=None)  # noqa: E731
        return verify_instance, verifier[1], pinned, *verifier[3:]

    monkeypatch.setattr(confidential, "_require_verifier", verifiers)
    minted, status = site.a.evidence, site.status_body

    def evidence(attest_, nonce, *, mutate=None, **options):
        devices, switches = evidence_of(count)

        def digest(items):
            return hashlib.sha256(statement.canonical(items)).hexdigest()

        def with_gpus(value):
            if mutate is not None:
                mutate(value)
            value["gpu"] = {
                "gpu_uuids": [f"GPU-00000000-0000-4000-8000-{n:012d}" for n in range(count)],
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

        options.setdefault("receipt_id", site.receipt["receipt_id"])
        bundle = minted(attest_, nonce, mutate=with_gpus, **options)
        bundle.update(nvidia_evidence=devices, nvswitch_evidence=switches)
        return bundle

    site.a.evidence = evidence
    site.status_body = lambda *args, **kwargs: {
        **status(*args, **kwargs), "placement_binding": site.binding
    }
    return site


@pytest.fixture
def waiting(machine, monkeypatch, tmp_path, attest):
    """The container waits for its image key: ``waiting(binding, gpu_count)`` runs the unlock."""
    monkeypatch.setattr(test_image_unlock, "Site", lambda *args, **kwargs: machine)
    monkeypatch.setattr(test_image_unlock, "JOB_A", JOB_P1)
    found = test_image_unlock.Unlock(monkeypatch, tmp_path, attest)
    relayed = found.relayed_connection

    def unlock(binding=None, **count):
        found.discovery_changes = {
            "compute_type": "gpu", "placement_binding": binding or machine.binding
        }

        def connection(connect):
            value = relayed(connect)
            value.pop("model_a_identity", None)
            return {**value, **(count or {"gpu_count": machine.count})}

        found.relayed_connection = connection
        return found.unlock(JOB_P1)

    unlock.posted = found.posted
    return unlock


def words(outcome):
    return " ".join(outcome.output.split())


def test_the_key_goes_out_after_nvidia_verified_the_gpus(machine, waiting):
    outcome = waiting()
    assert outcome.exit_code == 0, outcome.output
    assert len(waiting.posted) == 1
    count = machine.count
    assert machine.asked == [(count, 4 if count == 8 else 0, count)]


def test_a_machine_whose_gpus_nvidia_refuses_gets_no_key(machine, waiting):
    machine.nvidia = ValueError("NVIDIA refuses GPU 0")
    outcome = waiting()
    assert outcome.exit_code == cli_contract.EXIT_VERIFICATION and waiting.posted == []
    assert "NVIDIA refuses GPU 0" in words(outcome)


def test_without_an_answer_from_nvidia_the_unlock_says_try_again(machine, waiting):
    from chutes_attest.tdx_verify import VerifierUnavailable

    machine.nvidia = VerifierUnavailable("no answer within 60 s")
    outcome = waiting()
    assert outcome.exit_code == cli_contract.EXIT_PLATFORM and waiting.posted == []
    assert "NVIDIA's service gave no answer" in words(outcome)
    assert "Try again in a few minutes. (no answer within 60 s)" in words(outcome)
    assert "failed" not in words(outcome)


def test_another_machine_or_another_number_of_gpus_gets_no_key(machine, waiting):
    outcome = waiting({**machine.binding, "cert_spki_sha256": "e" * 64})
    assert outcome.exit_code == cli_contract.EXIT_VERIFICATION
    outcome = waiting(gpu_count=9 - machine.count)
    assert outcome.exit_code != 0 and "Nothing was sent to the machine" in words(outcome)
    assert waiting.posted == [] and machine.asked == []


def test_the_owner_connects_to_the_running_container(machine):
    """The connection names the keys and the placement, as one to a container on a CPU does."""
    outcome = machine.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert machine.asked and {asked[2] for asked in machine.asked} == {machine.count}
    machine.asked.clear()
    for name in ("cert_spki_sha256", "serving_port", "serving_spki_sha256", "placement_identity"):
        machine.discovery.pop(name)
    outcome = machine.run("connect")
    assert outcome.exit_code != 0 and "serving_spki_sha256" in words(outcome)
    assert machine.asked == []


def test_the_client_waits_longer_for_the_evidence_of_gpus():
    """Longer than the website, which waits 200 seconds for a machine with GPUs."""
    assert auth._answer_seconds("evidence") == 60
    for connection, seconds in (({"compute_type": "gpu"}, 220), ({"compute_type": "cpu"}, 60)):
        scope = auth._active.set({"connection": connection})
        try:
            assert auth._answer_seconds("evidence") == seconds
            assert auth._answer_seconds("connect") == 60
        finally:
            auth._active.reset(scope)
