"""Explicit GPU TD trust: is_td_native_env (GPU presence never flips it), the TD-native fail-closed
lanes, and the WebPKI escape and HF fallback kept for every other environment.
"""

import asyncio
import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import chutes.entrypoint.cpu_e2e as cpu_e2e
import chutes.entrypoint.run as run
import chutes.entrypoint.verify as verify
from chutes.entrypoint import _shared
from chutes.util import chutefs, hf
from chutes.util.launch_context import (
    _clear_launch_context_for_tests,
    install_launch_context,
)

UNIT_ID_A = "13894bc502ca923ca1654d5893329f54862ab2cab85db2ccd44671fe6ef5ecfa"


def _clear_predicate_caches():
    _shared.get_launch_token.cache_clear()
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()
    _shared.is_td_native_env.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_trust_state():
    _clear_launch_context_for_tests()
    _clear_predicate_caches()
    yield
    _clear_launch_context_for_tests()
    _clear_predicate_caches()


def _configure_env(
    monkeypatch,
    *,
    env_type,
    identity,
    gpus,
    cert_b64="attested-cert",
    key_b64="attested-key",
):
    monkeypatch.setattr(
        _shared, "get_launch_token_data", lambda: {"env_type": env_type}
    )
    monkeypatch.delenv("CHUTES_LAUNCH_JWT", raising=False)
    monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)
    if identity:
        monkeypatch.setenv("CHUTES_TEE_TLS_CERT", cert_b64)
        monkeypatch.setenv("CHUTES_TEE_TLS_KEY", key_b64)
    else:
        monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
        monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    if gpus:
        monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    else:
        monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    _clear_predicate_caches()


def _storage_session():
    return {
        "schema": "chutes.chutefs-launch-session",
        "version": 1,
        "access_token": "access-super-secret",
        "access_expires_at": "2099-07-25T00:15:00+00:00",
        "refresh_token": "refresh-super-secret",
        "refresh_expires_at": "2099-07-26T00:00:00+00:00",
        "reexchange_token": "reexchange-super-secret",
        "allowed_operations": ["put", "get", "list", "delete"],
        "generation": 1,
    }


def _v1_response(compute_type, management_mode):
    return {
        "launch_context": {
            "schema": "chutes.launch-context",
            "version": 1,
            "user_id": "user-1",
            "chute_id": "chute-1",
            "config_id": "config-1",
            "instance_id": "instance-1",
            "job_id": None,
            "compute_type": compute_type,
            "management_mode": management_mode,
            "server_id": "server-1",
            "default_volume_id": "volume-1",
            "storage_session_exchange_allowed": True,
            "verified_at": "2026-07-25T00:00:00+00:00",
        },
        "storage_session": _storage_session(),
    }


def _v2_response(trust_mode="td_native"):
    return {
        "launch_context": {
            "schema": "chutes.launch-context",
            "version": 2,
            "user_id": "user-1",
            "chute_id": "chute-workload-1",
            "config_id": "config-workload-1",
            "instance_id": "instance-workload-1",
            "job_id": None,
            "compute_type": "gpu",
            "management_mode": "platform",
            "trust_mode": trust_mode,
            "physical_host_id": "workload-host-pcie",
            "server_id": "gpu-f0e1d2c3b4a5968778695a4b3c2d1e0f",
            "attestation_id": "workload-attestation-1",
            "lease_id": "lease-workload-0001",
            "lease_generation": 1,
            "isolation_unit_ids": [UNIT_ID_A],
            "gpu_uuids": ["GPU-00000001-aaaa-bbbb-cccc-dddddddd0001"],
            "default_volume_id": "volume-workload-1",
            "storage_session_exchange_allowed": True,
            "capability": "gpu_per_workload_td_v1",
            "verified_at": "2026-08-24T12:30:00+00:00",
        },
        "storage_session": _storage_session(),
    }


def _attested_identity_pems():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "workload-td")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return (
        base64.b64encode(cert_pem).decode(),
        base64.b64encode(key_pem).decode(),
        base64.b64encode(cert_pem).decode(),
    )


# --- the bootstrap predicate ---------------------------------------------------------------


@pytest.mark.parametrize("gpus", [True, False])
@pytest.mark.parametrize("identity", [True, False])
@pytest.mark.parametrize("env_type", ["tee", "graval"])
def test_is_td_native_env_truth_table(monkeypatch, env_type, identity, gpus):
    _configure_env(monkeypatch, env_type=env_type, identity=identity, gpus=gpus)
    # TD-native is exactly TEE + attested identity; GPU presence never flips it.
    assert _shared.is_td_native_env() is (env_type == "tee" and identity)
    # GPU presence flips only the CPU predicate (is_cpu_tee_env).
    assert _shared.is_cpu_tee_env() is (env_type == "tee" and not gpus)


@pytest.mark.parametrize(
    ("cert", "key", "expected"),
    [
        ("cert", "key", True),
        ("cert", None, False),
        (None, "key", False),
        (None, None, False),
    ],
)
def test_has_attested_identity_requires_both_cert_and_key(
    monkeypatch, cert, key, expected
):
    for name, value in (
        ("CHUTES_TEE_TLS_CERT", cert),
        ("CHUTES_TEE_TLS_KEY", key),
    ):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert _shared.has_attested_identity() is expected


# --- chutefs: every validator entry fails closed for TD-native -----------------------------


def test_td_native_channel_guards_fail_closed_when_identity_material_stripped(
    monkeypatch,
):
    # Freeze the bootstrap predicate as TD-native, then strip the identity material:
    # the WebPKI escape must never apply; every entry follows the exact CPU rules.
    _configure_env(monkeypatch, env_type="tee", identity=True, gpus=True)
    assert _shared.is_td_native_env() is True
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT")
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY")

    with pytest.raises(chutefs.ChuteFSError, match="measured pinned"):
        chutefs._in_chute_validator_ctx()
    with pytest.raises(chutefs.ChuteFSError, match="attestation-bound client"):
        chutefs._require_secure_attested_validator_url("https://validator.test")
    with pytest.raises(chutefs.ChuteFSError, match="requires an HTTPS URL"):
        chutefs._require_secure_attested_validator_url("http://validator.test")


def test_envs_without_td_native_trust_keep_the_webpki_escape(monkeypatch):
    sentinel = object()
    monkeypatch.setattr(chutefs, "api_ssl_context", lambda: sentinel)
    for env_type, gpus in (("graval", False), ("graval", True), ("tee", True)):
        _configure_env(monkeypatch, env_type=env_type, identity=False, gpus=gpus)
        assert chutefs._in_chute_validator_ctx() is sentinel
        # No pinning precondition applies either.
        assert (
            chutefs._require_secure_attested_validator_url("http://validator.test")
            is None
        )


# --- chutefs: the two-lane model fetch -----------------------------------------------------


def _empty_manifest():
    return {
        "repo_id": "org/model",
        "commit_hash": "a" * 40,
        "requested_revision": "main",
        "files": [],
        "directories": [],
    }


def test_td_native_model_fetch_never_reaches_the_plain_hf_lane(monkeypatch, tmp_path):
    _configure_env(monkeypatch, env_type="tee", identity=True, gpus=True)
    assert _shared.is_td_native_env() is True
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT")
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY")

    with pytest.raises(
        hf.CacheVerificationError, match="refusing the launch-token fallback"
    ):
        asyncio.run(
            chutefs.fetch_model(
                "org/model",
                "main",
                cache_dir=str(tmp_path / "cache"),
                manifest=_empty_manifest(),
            )
        )


def test_a_gpu_tee_without_attested_identity_keeps_the_hf_fallback(monkeypatch, tmp_path):
    # A GPU TEE without an attested identity degrades to the verified HF fallback
    # (returns False) when launch-bound authorization is unavailable.
    _configure_env(monkeypatch, env_type="tee", identity=False, gpus=True)
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.setattr(chutefs, "api_ssl_context", lambda: None)

    assert (
        asyncio.run(
            chutefs.fetch_model(
                "org/model",
                "main",
                cache_dir=str(tmp_path / "cache"),
                manifest=_empty_manifest(),
            )
        )
        is False
    )


# --- hf: manifest-origin selection ---------------------------------------------------------


def test_td_native_manifest_origin_is_the_measured_validator_channel(monkeypatch):
    cert_b64, key_b64, ca_b64 = _attested_identity_pems()
    _configure_env(
        monkeypatch,
        env_type="tee",
        identity=True,
        gpus=True,
        cert_b64=cert_b64,
        key_b64=key_b64,
    )
    monkeypatch.setenv("CHUTES_API_CA_B64", ca_b64)
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.internal")

    async def _target():
        target, connector = hf._manifest_target()
        pinned = connector is not None
        if connector is not None:
            await connector.close()
        return target, pinned

    target, pinned = asyncio.run(_target())

    assert target == "https://validator.internal/misc/hf_repo_info"
    assert pinned


def test_td_native_manifest_origin_fails_closed_without_channel(monkeypatch):
    _configure_env(monkeypatch, env_type="tee", identity=True, gpus=True)

    monkeypatch.delenv("CHUTES_API_URL", raising=False)
    with pytest.raises(hf.CacheVerificationError, match="CHUTES_API_URL is required"):
        hf._manifest_target()

    monkeypatch.setenv("CHUTES_API_URL", "http://validator.internal")
    with pytest.raises(hf.CacheVerificationError, match="HTTPS validator mTLS"):
        hf._manifest_target()


# --- run.py: e2e backend selection ---------------------------------------------------------


def test_e2e_handle_selects_cpu_backend_for_td_native_gpu_env(monkeypatch):
    _configure_env(monkeypatch, env_type="tee", identity=True, gpus=True)
    backend = object()
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)
    assert run.get_e2e_handle() is backend


def test_e2e_handle_uses_the_ml_kem_backend_without_attested_identity(monkeypatch):
    _configure_env(monkeypatch, env_type="tee", identity=False, gpus=True)
    backend = object()
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)
    assert run.get_e2e_handle() is backend


def test_td_native_request_cleanup_uses_cpu_e2e_backend(monkeypatch):
    from types import SimpleNamespace

    freed = []
    backend = SimpleNamespace(e2e_free_ctx=freed.append)
    context = object()
    request = SimpleNamespace(state=SimpleNamespace(e2e_ctx=context))
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)

    run._free_request_e2e_context(request)

    assert freed == [context]
    assert request.state.e2e_ctx is None


# --- run.py: post-verification trust-mode consistency --------------------------------------


def test_td_native_context_without_bootstrap_identity_is_rejected(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: False)
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    install_launch_context(_v2_response("td_native"))
    with pytest.raises(RuntimeError, match="requires td_native trust"):
        run._assert_launch_trust_consistency()


def test_td_native_context_with_bootstrap_identity_is_accepted(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    install_launch_context(_v2_response("td_native"))
    run._assert_launch_trust_consistency()


def test_capability_context_never_downgrades_a_td_native_env(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    install_launch_context(_v2_response("legacy_confidential"))
    with pytest.raises(RuntimeError, match="refusing the silent trust downgrade"):
        run._assert_launch_trust_consistency()


def test_legacy_confidential_capability_context_outside_td_native_env_passes(
    monkeypatch,
):
    monkeypatch.setattr(run, "is_td_native_env", lambda: False)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    install_launch_context(_v2_response("legacy_confidential"))
    run._assert_launch_trust_consistency()


def test_v1_context_in_td_native_env_with_gpus_is_rejected(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    install_launch_context(_v1_response("gpu", "platform"))
    with pytest.raises(RuntimeError, match="version-2 gpu_per_workload_td_v1"):
        run._assert_launch_trust_consistency()


def test_missing_context_in_td_native_env_with_gpus_is_rejected(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    with pytest.raises(RuntimeError, match="no launch context"):
        run._assert_launch_trust_consistency()


def test_v1_gpu_context_in_gpu_less_td_native_env_is_rejected(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    install_launch_context(_v1_response("gpu", "miner"))
    with pytest.raises(RuntimeError, match="version-1 GPU launch context"):
        run._assert_launch_trust_consistency()


def test_the_cpu_td_flow_runs_under_a_v1_context_or_none(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    # A version-1 CPU context: the CPU TD flow.
    install_launch_context(_v1_response("cpu", "platform"))
    run._assert_launch_trust_consistency()
    # A CPU TD without any context (no storage exchange) also passes.
    _clear_launch_context_for_tests()
    run._assert_launch_trust_consistency()


def test_a_gpu_env_without_td_native_trust_accepts_a_v1_context(monkeypatch):
    monkeypatch.setattr(run, "is_td_native_env", lambda: False)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    install_launch_context(_v1_response("gpu", "miner"))
    run._assert_launch_trust_consistency()


# --- run.py: TLS serving identity ----------------------------------------------------------


def test_td_native_serving_without_attested_cert_exits_137(monkeypatch):
    from types import SimpleNamespace

    # An attested TD must serve with its attestation-bound cert; a TD-native env whose
    # identity material is missing at serve time refuses to serve plaintext.
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    # Keep the pre-run miner/keypair wiring inert (no real ss58 needed).
    monkeypatch.setattr(
        run,
        "miner",
        lambda: SimpleNamespace(_miner_ss58=None, _validator_ss58=None, _keypair=None),
    )
    monkeypatch.setattr(run, "Keypair", lambda **_kwargs: None)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.delenv("CHUTES_LAUNCH_JWT", raising=False)
    _shared.get_launch_token.cache_clear()
    _shared.get_launch_token_data.cache_clear()
    _shared.is_tee_env.cache_clear()

    with pytest.raises(SystemExit) as excinfo:
        run.run_chute(
            "mychute:chute",
            miner_ss58=None,
            validator_ss58=None,
            host="127.0.0.1",
            port=18123,
            logging_port=18124,
            debug=False,
            dev=False,
            dev_job_data_path=None,
            dev_job_method=None,
        )
    assert excinfo.value.code == 137


# --- verify.py: dummy sockets + deployment identity ----------------------------------------


def _prepared_verifier(monkeypatch, calls):
    verifier = verify.TeeGpuVerifier({"port_mappings": []})

    async def _fetch():
        return None

    async def _finalize():
        return {"ok": True}

    verifier.fetch_symmetric_key = _fetch
    verifier.finalize_verification = _finalize
    verifier._start_dummy_sockets = lambda: calls.append("dummy")
    return verifier


def test_dummy_sockets_skipped_for_td_native_env(monkeypatch):
    monkeypatch.setattr(verify, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(verify, "is_td_native_env", lambda: True)
    calls = []
    verifier = _prepared_verifier(monkeypatch, calls)
    assert asyncio.run(verifier.verify()) == {"ok": True}
    assert calls == []


def test_the_gpu_verifier_factory_outside_a_managed_tee_launch_is_rejected(monkeypatch):
    monkeypatch.setattr(verify, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(verify, "is_td_native_env", lambda: False)
    with pytest.raises(RuntimeError, match="managed TEE launch"):
        verify.GpuVerifier.create({})


@pytest.mark.parametrize("count", [1, 8, 64])
def test_native_gpu_claim_uses_the_assigned_ids(monkeypatch, count):
    devices = [f"GPU-00000000-0000-0000-0000-{index:012x}" for index in range(count)]
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", ",".join(devices))
    monkeypatch.setattr(verify, "is_td_native_env", lambda: True)
    assert asyncio.run(verify.TeeGpuVerifier({}).gather_gpus()) == [
        {"uuid": device} for device in devices
    ]


@pytest.mark.parametrize(
    "value",
    [
        "all", "0", "GPU-1", " ",
        "GPU-00000000-0000-0000-0000-000000000001,",
        "GPU-00000000-0000-0000-0000-00000000000A",
        ",".join(["GPU-00000000-0000-0000-0000-000000000001"] * 2),
        ",".join(f"GPU-00000000-0000-0000-0000-{index:012x}" for index in range(65)),
    ],
)
def test_native_gpu_claim_rejects_malformed_or_unbounded_ids(monkeypatch, value):
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", value)
    monkeypatch.setattr(verify, "is_td_native_env", lambda: True)
    with pytest.raises(RuntimeError, match="Invalid assigned GPU UUID list"):
        asyncio.run(verify.TeeGpuVerifier({}).gather_gpus())


def test_gpu_enumeration_never_falls_back_without_native_identity(monkeypatch):
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-00000000-0000-0000-0000-000000000001")
    monkeypatch.setattr(verify, "is_td_native_env", lambda: False)
    with pytest.raises(RuntimeError, match="managed TEE launch identity"):
        asyncio.run(verify.TeeGpuVerifier({}).gather_gpus())


def test_cpu_claim_keeps_empty_gpu_list(monkeypatch):
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    assert asyncio.run(verify.TeeGpuVerifier({}).gather_gpus()) == []


def test_native_deployment_id_uses_launch_config_and_ignores_pod_hostname(monkeypatch):
    monkeypatch.setenv("HOSTNAME", "arbitrary-host-name")
    monkeypatch.setattr(verify, "get_launch_token_data", lambda: {"sub": "config-native"})
    assert verify.TeeGpuVerifier({}).deployment_id == "config-native"
    monkeypatch.setattr(verify, "get_launch_token_data", lambda: {})
    with pytest.raises(RuntimeError, match="config identity"):
        verify.TeeGpuVerifier({}).deployment_id


# --- cpu_e2e.py: the e2e pubkey is signed by the delegated workload leaf key ----------------


def test_sign_e2e_pubkey_uses_ec_leaf_key(monkeypatch):
    """CHUTES_TEE_TLS_KEY is the agent-issued EC P-256 workload leaf key (never the TD's RSA
    boot key); the signature over ``f"{pubkey}:{config_id}"`` verifies with the leaf's public
    key, which is what the validator checks against the pinned leaf."""
    import json
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric import ec

    fixture = json.loads(
        (
            Path(__file__).resolve().parent / "fixtures" / "workload_delegation_v1.json"
        ).read_text(encoding="utf-8")
    )
    monkeypatch.setenv(
        "CHUTES_TEE_TLS_KEY",
        base64.b64encode(fixture["leaf_key_pem"].encode()).decode(),
    )
    signature = cpu_e2e.sign_e2e_pubkey("ml-kem-pubkey", "cfg-1")
    assert signature
    leaf = x509.load_pem_x509_certificate(fixture["leaf_cert_pem"].encode())
    public_key = leaf.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    public_key.verify(
        bytes.fromhex(signature), b"ml-kem-pubkey:cfg-1", ec.ECDSA(hashes.SHA256())
    )
    with pytest.raises(Exception):
        public_key.verify(
            bytes.fromhex(signature), b"ml-kem-pubkey:cfg-2", ec.ECDSA(hashes.SHA256())
        )
    # The RSA issuer (boot) key is NOT what signs: its public key rejects the signature.
    issuer = x509.load_pem_x509_certificate(fixture["issuer_cert_pem"].encode())
    from cryptography.hazmat.primitives.asymmetric import padding

    with pytest.raises(Exception):
        issuer.public_key().verify(
            bytes.fromhex(signature),
            b"ml-kem-pubkey:cfg-1",
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
