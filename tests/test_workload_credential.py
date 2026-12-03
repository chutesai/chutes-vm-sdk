"""Agent credential isolation: the delegated workload credential (``CHUTES_TEE_TLS_CERT``, its key
and issuer) as the SDK sees it, never the TD's attested boot key. The fixture
``tests/fixtures/workload_delegation_v1.json`` is produced by the Chutes validator.
"""

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import chutes.entrypoint.run as run
from chutes.entrypoint import _shared

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "workload_delegation_v1.json"


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _delegation_extension_bytes(leaf: x509.Certificate, oid: str) -> bytes:
    extension = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
    assert isinstance(extension.value, x509.UnrecognizedExtension)
    assert extension.critical is False
    return extension.value.value


def test_fixture_parses_and_matches_claims_sha256():
    fixture = _fixture()
    assert fixture["claims_schema"] == "chutes.workload-delegation-claims"
    assert fixture["version"] == 1
    leaf = x509.load_pem_x509_certificate(fixture["leaf_cert_pem"].encode())
    raw = _delegation_extension_bytes(leaf, fixture["oid"])
    # The extension carries exactly the canonical bytes (sorted keys, compact, ASCII) ...
    assert raw == fixture["claims_canonical"].encode("ascii")
    assert raw == json.dumps(
        fixture["claims"], sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    # ... whose sha256 is the digest the validator records on the instance row.
    assert hashlib.sha256(raw).hexdigest() == fixture["claims_sha256"]
    claims = json.loads(raw)
    assert claims["schema"] == fixture["claims_schema"] and claims["version"] == 1
    assert claims["issuer_spki_sha256"] == fixture["issuer_spki_sha256"]
    # Profile: CN/SAN chute-<config_id>, CA:FALSE, serverAuth + clientAuth, serial = delegation.
    common_name = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    assert common_name == f"chute-{claims['config_id']}"
    san = leaf.extensions.get_extension_for_oid(
        x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    )
    assert common_name in san.value.get_values_for_type(x509.DNSName)
    basic = leaf.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
    assert basic.critical and basic.value.ca is False
    eku = leaf.extensions.get_extension_for_oid(
        x509.ExtensionOID.EXTENDED_KEY_USAGE
    ).value
    assert x509.ExtendedKeyUsageOID.SERVER_AUTH in eku
    assert x509.ExtendedKeyUsageOID.CLIENT_AUTH in eku
    assert leaf.serial_number == claims["delegation_serial"]
    # The leaf's SPKI hash and the issuer's SPKI hash are the fixture's.
    spki = hashlib.sha256(
        leaf.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    assert spki == fixture["leaf_spki_sha256"]
    issuer = x509.load_pem_x509_certificate(fixture["issuer_cert_pem"].encode())
    issuer_spki = hashlib.sha256(
        issuer.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    assert issuer_spki == fixture["issuer_spki_sha256"]
    # The chain the SDK checks before serving.
    assert (
        run._delegated_serving_cert_problem(
            fixture["leaf_cert_pem"].encode(), fixture["issuer_cert_pem"].encode()
        )
        is None
    )
    # The leaf key is the EC P-256 key whose public half the leaf carries.
    key = serialization.load_pem_private_key(
        fixture["leaf_key_pem"].encode(), password=None
    )
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert key.public_key().public_numbers() == leaf.public_key().public_numbers()


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("ca_capable", "CA-capable"),
        ("wrong_issuer", "not signed by CHUTES_TEE_TLS_ISSUER_CERT"),
    ],
)
def test_delegated_serving_cert_problem_names_the_defect(case, expected):
    fixture = _fixture()
    negative = fixture["negative"][case]
    problem = run._delegated_serving_cert_problem(
        negative["leaf_cert_pem"].encode(), fixture["issuer_cert_pem"].encode()
    )
    assert problem is not None and expected in problem
    # Without an issuer only the CA check applies: a wrong-issuer leaf is not detectable, a
    # CA-capable one still is.
    assert run._delegated_serving_cert_problem(
        negative["leaf_cert_pem"].encode(), None
    ) == (None if case == "wrong_issuer" else problem)
    assert "not a PEM certificate" in run._delegated_serving_cert_problem(
        b"garbage", None
    )


def _td_native_serve_env(
    monkeypatch, *, cert_pem: str, key_pem: str, issuer_pem: str | None
):
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setattr(
        run,
        "miner",
        lambda: SimpleNamespace(_miner_ss58=None, _validator_ss58=None, _keypair=None),
    )
    monkeypatch.setattr(run, "Keypair", lambda **_kwargs: None)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setenv(
        "CHUTES_TEE_TLS_CERT", base64.b64encode(cert_pem.encode()).decode()
    )
    monkeypatch.setenv(
        "CHUTES_TEE_TLS_KEY", base64.b64encode(key_pem.encode()).decode()
    )
    if issuer_pem is None:
        monkeypatch.delenv("CHUTES_TEE_TLS_ISSUER_CERT", raising=False)
    else:
        monkeypatch.setenv(
            "CHUTES_TEE_TLS_ISSUER_CERT", base64.b64encode(issuer_pem.encode()).decode()
        )
    monkeypatch.delenv("CHUTES_LAUNCH_JWT", raising=False)
    _shared.get_launch_token.cache_clear()
    _shared.get_launch_token_data.cache_clear()
    _shared.is_tee_env.cache_clear()


@pytest.mark.parametrize("case", ["ca_capable", "wrong_issuer"])
def test_td_native_serve_refuses_ca_capable_or_issuer_mismatched_cert(
    monkeypatch, case
):
    """A TD-native chute exits 137 rather than serve with a credential the validator could never
    pin: a CA-capable certificate, or a leaf that does not chain to the injected issuer."""
    fixture = _fixture()
    negative = fixture["negative"][case]
    _td_native_serve_env(
        monkeypatch,
        cert_pem=negative["leaf_cert_pem"],
        key_pem=negative.get("leaf_key_pem", fixture["leaf_key_pem"]),
        issuer_pem=fixture["issuer_cert_pem"],
    )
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


def test_td_native_claim_body_sends_leaf_as_tls_cert(monkeypatch):
    """The claim body carries the LEAF as ``tls_cert`` (what the validator pins) and no client
    certificate material (``tls_client_cert``, ``tls_client_key``); ``tls_cert_sig`` is None and
    ignored by the managed-TEE claim."""
    fixture = _fixture()
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setattr(run, "get_launch_token_data", lambda: {"sub": "cfg-1"})
    captured = {}

    class _Verifier:
        def __init__(self, body):
            captured["body"] = body

        async def verify(self):
            return {"ok": True}

    monkeypatch.setattr(run.GpuVerifier, "create", staticmethod(_Verifier))
    import asyncio

    egress, lock_modules, response = asyncio.run(
        run._gather_devices_and_initialize(
            "203.0.113.5",
            [
                {
                    "proto": "tcp",
                    "internal_port": 8000,
                    "external_port": 8000,
                    "default": True,
                }
            ],
            "/app/chute.py",
            cert_pem=fixture["leaf_cert_pem"],
        )
    )
    assert response == {"ok": True} and egress is False and lock_modules is False
    body = captured["body"]
    assert body["tls_cert"] == fixture["leaf_cert_pem"]
    assert "tls_cert_sig" not in body
    assert "tls_client_cert" not in body and "tls_client_key" not in body
    assert "env" not in body and "rint_commitment" not in body
