import hashlib
import json
from pathlib import Path

import pytest

from chutes.util.chutefs import ChuteFSClient, ChuteFSError
from chutes.util.launch_context import (
    LaunchContextError,
    _clear_launch_context_for_tests,
    _get_launch_session_state,
    get_launch_context,
    install_launch_context,
)

FIXTURES = Path(__file__).parent / "fixtures"

# Frozen bytes of the Chutes API's launch-context fixtures, copied byte-identically.
V2_FIXTURE_SHA256 = "18679eddb854d92e12affbb2c39461c75180037f97b796ee7df644b9c86f4157"
V1_FIXTURE_SHA256 = "bb0c7739d01ba97466bb3ddfc44166780433532c71e52bb6619332cadda7bdbf"

# Exact chutes.launch-context version-2 key set, in producer model order.
V2_CONTEXT_KEYS = [
    "schema",
    "version",
    "user_id",
    "chute_id",
    "config_id",
    "instance_id",
    "job_id",
    "compute_type",
    "management_mode",
    "trust_mode",
    "physical_host_id",
    "server_id",
    "attestation_id",
    "lease_id",
    "lease_generation",
    "isolation_unit_ids",
    "gpu_uuids",
    "default_volume_id",
    "storage_session_exchange_allowed",
    "capability",
    "verified_at",
]

# Frozen chutes.launch-context version-1 key set; must never change.
V1_CONTEXT_KEYS = [
    "schema",
    "version",
    "user_id",
    "chute_id",
    "config_id",
    "instance_id",
    "job_id",
    "compute_type",
    "management_mode",
    "server_id",
    "default_volume_id",
    "storage_session_exchange_allowed",
    "verified_at",
]

UNIT_ID_A = "13894bc502ca923ca1654d5893329f54862ab2cab85db2ccd44671fe6ef5ecfa"
UNIT_ID_B = "7fdc1a1b4c3c1fd34b0c92a677f6cf3121ed20a622d0aa93ed33edef428d8df1"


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


def _launch_context_v2():
    return {
        "schema": "chutes.launch-context",
        "version": 2,
        "user_id": "user-1",
        "chute_id": "chute-workload-1",
        "config_id": "config-workload-1",
        "instance_id": "instance-workload-1",
        "job_id": None,
        "compute_type": "gpu",
        "management_mode": "platform",
        "trust_mode": "td_native",
        "physical_host_id": "workload-host-pcie",
        "server_id": "gpu-f0e1d2c3b4a5968778695a4b3c2d1e0f",
        "attestation_id": "workload-attestation-1",
        "lease_id": "lease-workload-0001",
        "lease_generation": 1,
        "isolation_unit_ids": [UNIT_ID_A, UNIT_ID_B],
        "gpu_uuids": [
            "GPU-00000001-aaaa-bbbb-cccc-dddddddd0001",
            "GPU-00000002-aaaa-bbbb-cccc-dddddddd0002",
        ],
        "default_volume_id": "volume-workload-1",
        "storage_session_exchange_allowed": True,
        "capability": "gpu_per_workload_td_v1",
        "verified_at": "2026-08-24T12:30:00+00:00",
    }


def _verified_response_v2():
    return {
        "chute_id": "chute-workload-1",
        "instance_id": "instance-workload-1",
        "verified_at": "2026-08-24T12:30:00+00:00",
        "attestation_id": "workload-attestation-1",
        "server_id": "gpu-f0e1d2c3b4a5968778695a4b3c2d1e0f",
        "lease_id": "lease-workload-0001",
        "launch_context": _launch_context_v2(),
        "storage_session": _storage_session(),
    }


def _verified_response_v1():
    return {
        "chute_id": "chute-1",
        "instance_id": "instance-1",
        "verified_at": "2026-07-25T00:00:00+00:00",
        "launch_context": {
            "schema": "chutes.launch-context",
            "version": 1,
            "user_id": "user-1",
            "chute_id": "chute-1",
            "config_id": "config-1",
            "instance_id": "instance-1",
            "job_id": None,
            "compute_type": "gpu",
            "management_mode": "miner",
            "server_id": "server-1",
            "default_volume_id": "volume-1",
            "storage_session_exchange_allowed": True,
            "verified_at": "2026-07-25T00:00:00+00:00",
        },
        "storage_session": _storage_session(),
    }


@pytest.fixture(autouse=True)
def clear_launch_context():
    _clear_launch_context_for_tests()
    yield
    _clear_launch_context_for_tests()


def test_exact_api_launch_storage_exchange_v2_fixture_is_accepted():
    raw = (FIXTURES / "launch_storage_exchange_v2.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == V2_FIXTURE_SHA256
    payload = json.loads(raw)
    assert raw == (
        json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n"
    ).encode("ascii")
    assert list(payload) == ["launch_context", "storage_session"]
    assert list(payload["launch_context"]) == V2_CONTEXT_KEYS
    context = install_launch_context(payload)
    assert context == get_launch_context()
    assert context.compute_type == "gpu"
    assert context.management_mode == "platform"
    assert context.trust_mode == "td_native"
    assert context.capability == "gpu_per_workload_td_v1"
    assert context.physical_host_id == "workload-host-pcie"
    assert context.server_id == "gpu-f0e1d2c3b4a5968778695a4b3c2d1e0f"
    assert context.attestation_id == "workload-attestation-1"
    assert context.lease_id == "lease-workload-0001"
    assert context.lease_generation == 1
    assert context.isolation_unit_ids == (UNIT_ID_A, UNIT_ID_B)
    assert context.gpu_uuids == (
        "GPU-00000001-aaaa-bbbb-cccc-dddddddd0001",
        "GPU-00000002-aaaa-bbbb-cccc-dddddddd0002",
    )
    assert context.default_volume_id == "volume-workload-1"
    assert context.job_id is None
    assert _get_launch_session_state().generation == 1
    # Idempotent re-install of the identical verified context.
    assert install_launch_context(json.loads(raw)) == context


def test_v1_fixture_bytes_and_required_key_set_remain_frozen():
    raw = (FIXTURES / "launch_storage_exchange_v1.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == V1_FIXTURE_SHA256
    payload = json.loads(raw)
    assert list(payload["launch_context"]) == V1_CONTEXT_KEYS
    context = install_launch_context(payload)
    assert context.management_mode == "miner"
    for field in (
        "trust_mode",
        "physical_host_id",
        "attestation_id",
        "lease_id",
        "lease_generation",
        "isolation_unit_ids",
        "gpu_uuids",
        "capability",
    ):
        assert getattr(context, field) is None


@pytest.mark.parametrize("missing", V2_CONTEXT_KEYS)
def test_v2_context_with_removed_key_is_rejected(missing):
    response = _verified_response_v2()
    response["launch_context"].pop(missing)
    with pytest.raises(LaunchContextError):
        install_launch_context(response)


def test_v2_context_with_added_key_is_rejected():
    response = _verified_response_v2()
    response["launch_context"]["allocation_group_id"] = "group-1"
    with pytest.raises(LaunchContextError, match="unexpected shape"):
        install_launch_context(response)


@pytest.mark.parametrize(
    "version", [0, 3, -1, "1", "2", 2.0, None, True, [2], {"value": 2}]
)
def test_unknown_or_non_exact_integer_versions_are_rejected(version):
    response = _verified_response_v2()
    response["launch_context"]["version"] = version
    with pytest.raises(LaunchContextError):
        install_launch_context(response)


@pytest.mark.parametrize("trust_mode", ["td_native", "legacy_confidential"])
def test_v2_trust_mode_accepts_only_the_two_declared_modes(trust_mode):
    response = _verified_response_v2()
    response["launch_context"]["trust_mode"] = trust_mode
    assert install_launch_context(response).trust_mode == trust_mode


@pytest.mark.parametrize(
    "trust_mode", ["td-native", "TD_NATIVE", "legacy", "miner", "", None, 1]
)
def test_v2_invalid_trust_mode_is_rejected(trust_mode):
    response = _verified_response_v2()
    response["launch_context"]["trust_mode"] = trust_mode
    with pytest.raises(LaunchContextError, match="identity is invalid"):
        install_launch_context(response)


@pytest.mark.parametrize(
    "capability",
    ["gpu_per_workload_td_v2", "GPU_PER_WORKLOAD_TD_V1", "td_native", "", None, 1],
)
def test_v2_invalid_capability_is_rejected(capability):
    response = _verified_response_v2()
    response["launch_context"]["capability"] = capability
    with pytest.raises(LaunchContextError, match="identity is invalid"):
        install_launch_context(response)


@pytest.mark.parametrize(
    "field,value",
    [
        ("compute_type", "cpu"),
        ("management_mode", "miner"),
        ("storage_session_exchange_allowed", False),
        ("job_id", 123),
        ("lease_generation", 0),
        ("lease_generation", True),
        ("lease_generation", "1"),
        ("user_id", ""),
        ("config_id", ""),
        ("instance_id", None),
        ("physical_host_id", ""),
        ("attestation_id", None),
        ("lease_id", ""),
        ("default_volume_id", None),
        ("verified_at", "2026-08-24T12:30:00"),
        ("isolation_unit_ids", []),
        ("isolation_unit_ids", [UNIT_ID_B, UNIT_ID_A]),
        ("isolation_unit_ids", [UNIT_ID_A, UNIT_ID_A]),
        ("isolation_unit_ids", ["not-a-sha256"]),
        ("isolation_unit_ids", [UNIT_ID_A.upper()]),
        ("isolation_unit_ids", UNIT_ID_A),
        ("gpu_uuids", []),
        ("gpu_uuids", ["GPU-b", "GPU-a"]),
        ("gpu_uuids", ["GPU-a", "GPU-a"]),
        ("gpu_uuids", [""]),
        ("gpu_uuids", ["GPU-a", 2]),
    ],
)
def test_v2_invalid_identity_values_are_rejected(field, value):
    response = _verified_response_v2()
    response["launch_context"][field] = value
    with pytest.raises(LaunchContextError):
        install_launch_context(response)


@pytest.mark.parametrize("outer_field", ["attestation_id", "server_id", "lease_id"])
def test_v2_outer_identity_mismatch_is_rejected(outer_field):
    response = _verified_response_v2()
    response[outer_field] = "attacker-substituted"
    with pytest.raises(LaunchContextError, match="differs from nested"):
        install_launch_context(response)


def test_v1_response_claiming_v2_identity_fields_is_rejected():
    for outer_field in ("attestation_id", "lease_id"):
        _clear_launch_context_for_tests()
        response = _verified_response_v1()
        response[outer_field] = "claimed-but-not-in-context"
        with pytest.raises(LaunchContextError, match="differs from nested"):
            install_launch_context(response)


def test_v1_response_with_matching_outer_server_id_still_installs():
    response = _verified_response_v1()
    response["server_id"] = "server-1"
    assert install_launch_context(response).server_id == "server-1"


def test_v2_context_cannot_replace_installed_v1_context():
    install_launch_context(_verified_response_v1())
    with pytest.raises(LaunchContextError, match="already installed"):
        install_launch_context(_verified_response_v2())


def test_from_launch_td_native_context_without_identity_material_fails_closed(
    monkeypatch,
):
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    install_launch_context(_verified_response_v2())
    with pytest.raises(ChuteFSError, match="attestation-bound"):
        ChuteFSClient.from_launch()


def test_from_launch_capability_context_is_force_attested(monkeypatch):
    # Every per-workload GPU TD context is force-attested: WebPKI/plaintext never applies,
    # regardless of compute_type, and incomplete pinning material fails closed.
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", "attested-cert")
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", "attested-key")
    install_launch_context(_verified_response_v2())

    monkeypatch.setenv("CHUTES_API_URL", "http://validator.example")
    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    with pytest.raises(ChuteFSError, match="requires an HTTPS URL"):
        ChuteFSClient.from_launch()

    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)
    with pytest.raises(ChuteFSError, match="attestation-bound client"):
        ChuteFSClient.from_launch()

    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    client = ChuteFSClient.from_launch()
    assert client._auth_mode == "launch"


def test_from_launch_legacy_v1_gpu_context_keeps_webpki_behavior(monkeypatch):
    # A v1 miner-managed GPU launch context (no attested identity) is not force attested, so
    # construction succeeds even against a plain-http validator base.
    monkeypatch.setenv("CHUTES_API_URL", "http://validator.example")
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)
    install_launch_context(_verified_response_v1())
    client = ChuteFSClient.from_launch()
    assert client._auth_mode == "launch"


def test_rotation_returning_other_version_identity_is_rejected(monkeypatch):
    from datetime import datetime, timezone

    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")

    # A v1 flow must reject a rotation that returns a v2 identity.
    install_launch_context(_verified_response_v1())
    client = ChuteFSClient.from_launch()
    state = _get_launch_session_state()
    with pytest.raises(ChuteFSError, match="different launch identity"):
        client._accept_rotated_session(
            {
                "launch_context": _launch_context_v2(),
                "storage_session": client._current_session_payload(state),
            },
            now=now,
        )

    # A v2 flow must reject a rotation that returns a v1 identity. A capability context is
    # force-attested at construction, so the attestation-bound identity must be present.
    _clear_launch_context_for_tests()
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", "attested-cert")
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", "attested-key")
    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    install_launch_context(_verified_response_v2())
    client = ChuteFSClient.from_launch()
    state = _get_launch_session_state()
    exact_replay = {
        "launch_context": _launch_context_v2(),
        "storage_session": client._current_session_payload(state),
    }
    client._accept_rotated_session(exact_replay, now=now)
    assert state.generation == 1
    with pytest.raises(ChuteFSError, match="different launch identity"):
        client._accept_rotated_session(
            {
                "launch_context": _verified_response_v1()["launch_context"],
                "storage_session": client._current_session_payload(state),
            },
            now=now,
        )
