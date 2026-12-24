"""GPU TDX: Connect to a bare-metal GPU job runs chutes-attest's real GPU owner verification on
the GPU manifest of Chutes' signed catalog, with only the hardware and network edges replaced: the
owner token goes on the owner-evidence request only, and the attested placement must be the
website's.
"""

import base64
import json
import re
import time
from datetime import datetime, timedelta, timezone
from io import StringIO
from types import SimpleNamespace

import jwt
import pytest
import typer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from rich.console import Console
from typer.testing import CliRunner

from chutes.entrypoint import confidential
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import attest_fixture  # noqa: F401 - registers "attest"

NONCE = "ab" * 32
SERVER = "gpu-11111111-2222-4333-8444-555555555555"
GPU_IMAGE = "chutes-gpu-tee-gpu-baremetal-tdx-1.14.0-rtxpro6000se-8gpu-1gpu-n0-platform"
SELECTOR = {"runtime": "job", "tee_type": "tdx", "image": GPU_IMAGE, "image_version": "1.14.0"}
MEASUREMENTS = {
    "mrtd": "11" * 48,
    "rtmr0": "22" * 48,
    "rtmr1": "33" * 48,
    "rtmr2": "44" * 48,
    "rtmr3": "55" * 48,
}
GPU_BLOCK = {
    "count": 1,
    "identifiers": ["rtxpro6000"],
    "profile_id": "rtxpro6000se-8gpu",
    "profile_contract_sha256": "9" * 64,
    "shape_id": "rtxpro6000se-8gpu-1gpu-n0",
    "guest_pci_slots": ["0000:01:00.0"],
    "management_mode": "platform",
    "trust_mode": "td-native",
}
MANIFEST = {
    "schema_version": 1,
    "image": GPU_IMAGE,
    "image_version": "1.14.0",
    "provider": "bare-metal",
    "tee_type": "tdx",
    "measurements": MEASUREMENTS,
    "gpu": GPU_BLOCK,
}


def encoded(raw):
    return base64.b64encode(raw).decode()


def pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def leaf_der():
    """The TD's self-signed attestation TLS leaf."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "chutes-gpu-td")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def placement(spki, **changes):
    return {
        "server_id": SERVER,
        "config_id": "00000000-0000-4000-8000-0000000000c1",
        "lease_id": "00000000-0000-4000-8000-0000000000c2",
        "lease_generation": 1,
        "host_boot_generation": 3,
        "process_incarnation": "00000000-0000-4000-8000-0000000000c3",
        "cert_spki_sha256": spki,
        **changes,
    }


def owner_token(binding):
    """The provision token: a compact JWS naming the placement (the TD verifies it)."""
    return jwt.encode(
        {"exp": int(time.time()) + 900, "placement_binding": binding, "server_id": SERVER},
        "test-only-signing-key-0123456789abcdef",
        algorithm="HS256",
    )


def website(monkeypatch, tmp_path, binding, token, manifest=MANIFEST):
    """The vms profile's answer to Connect for the GPU job ``w1``: the GPU connection,
    the TDX selector and the signed catalog with the GPU manifest's entry."""
    root, publisher = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "root.pem").write_bytes(pem(root))
    original = auth._profile
    monkeypatch.setattr(
        auth, "_profile", lambda name: {**original(name), "publisher": tmp_path / "root.pem"}
    )
    raw_manifest = json.dumps(manifest).encode()
    now = time.time()
    catalog = json.dumps(
        {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 1,
            "expires_at": now + 600,
            "entries": [
                {
                    "selector": SELECTOR,
                    "manifest": encoded(raw_manifest),
                    "manifest_signature": encoded(publisher.sign(raw_manifest)),
                    "manifest_key": pem(publisher).decode(),
                }
            ],
        }
    ).encode()
    answer = {
        "runtime": "job",
        "workload_id": "w1",
        "owner_id": "owner",
        "connection": {
            "compute_type": "gpu",
            "gpu_count": 1,
            "server_id": SERVER,
            "host": "198.51.100.8",
            "attest_port": 8443,
            "provision_port": 8444,
            "ssh_port": 2202,
            "wg_port": 51820,
            "provision_token": token,
            "placement_binding": binding,
            "instance_id": "00000000-0000-4000-8000-0000000000c4",
        },
        "job": {"job_id": "w1", "server_id": SERVER, "method": "container", "ports": []},
        "selector": SELECTOR,
        "trust_catalog": {"payload": encoded(catalog), "signature": encoded(root.sign(catalog))},
        "expected_placement": {"provider": "bare-metal", "tee_type": "tdx"},
    }
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})
    calls = []

    def request(profile, path, body, credential):
        calls.append((path, body))
        return answer

    monkeypatch.setattr(auth, "_request", request)
    return calls, raw_manifest


def gpu_td(monkeypatch, attest, leaf, *, nvidia=True, measurements=None):
    """The TD's edges under chutes-attest: its TLS leaf and quote (the manifest's registers bound
    to the caller's nonce and the leaf's key), Intel's verdict, the owner-evidence read (whose
    placement is ``seen["document_binding"]``) and NRAS. Returns what the run presented and
    asked for."""
    from chutes_attest import gpu_verify, tdx_verify
    from chutes_attest.quote import ParsedQuote

    verifier = attest.verifier
    seen = {"evidence": [], "nvidia": []}
    spki = verifier._pubkey_sha256_from_der(leaf)
    registers = {
        name: value.upper() for name, value in (measurements or MEASUREMENTS).items()
    }
    monkeypatch.setattr(verifier, "_fetch_leaf_cert_der", lambda host, port, timeout: leaf)

    async def quote(host, port, nonce, cert_pem, timeout):
        seen["nonce"] = nonce
        return encoded(b"synthetic-tdx-quote")

    def parse(raw):
        assert raw == b"synthetic-tdx-quote"
        return ParsedQuote(
            version=4,
            att_key_type=2,
            tee_type=0x81,
            report_data=verifier._public_quote_slot(seen["nonce"]) + spki,
            **registers,
        )

    async def verdict(raw, **kwargs):
        names = {"mrtd": "mr_td", "rtmr0": "rt_mr0", "rtmr1": "rt_mr1", "rtmr2": "rt_mr2",
                 "rtmr3": "rt_mr3"}
        return SimpleNamespace(
            td10={names[name]: value for name, value in registers.items()},
            status="UpToDate",
            advisory_ids=[],
            fallback=False,
            checks=[],
        )

    async def evidence(host, port, path, nonce, cert_pem, timeout, *, bearer=None):
        seen["evidence"].append({"path": path, "bearer": bearer, "nonce": nonce})
        return {
            "schema": "chutes.gpu-owner-evidence.v1",
            "nonce": nonce,
            "gpu_nonce": gpu_verify.gpu_nonce(nonce, spki),
            "placement_binding": seen["document_binding"],
            "gpu": GPU_BLOCK,
            "gpu_uuids": ["GPU-00000000-0000-4000-8000-000000000001"],
            "evidence": [
                {
                    "certificate": encoded(b"device-certificate"),
                    "evidence": encoded(b"signed-report"),
                    "arch": "BLACKWELL",
                }
            ],
            "nvswitch_evidence": [],
        }

    async def nras(items, nonce, timeout, *, nvswitch_evidence=()):
        seen["nvidia"].append({"evidence": items, "nonce": nonce, "switches": nvswitch_evidence})
        return "none"

    monkeypatch.setattr(verifier, "_fetch_quote_b64", quote)
    monkeypatch.setattr(verifier, "parse_quote", parse)
    monkeypatch.setattr(tdx_verify, "verify_tdx_quote_bytes", verdict)
    monkeypatch.setattr(verifier, "_fetch_evidence_json", evidence)
    if nvidia:
        monkeypatch.setattr(gpu_verify, "verify_nvidia", nras)
    seen["spki"] = spki
    return seen


@pytest.fixture
def consoles(monkeypatch):
    out, err = StringIO(), StringIO()
    monkeypatch.setattr(confidential, "console", Console(file=out, color_system=None, width=400))
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=400)
    )
    return out, err


def connect_and_verify(monkeypatch, tmp_path, binding, token):
    """``chutes connect|ssh --job w1 --profile vms`` up to its verification: the website's
    answer, discovery's target and ``_verify_or_exit`` with the inputs those commands pass."""
    with auth.connection_references("vms", "job", "w1") as (paths, _):
        target = confidential._resolve_target(
            SERVER, None, 8443, 8444, 2202, None, paths["manifest"]
        )
        assert target["compute_type"] == "gpu" and target["placement_binding"] == binding
        return confidential._verify_or_exit(
            target["host"],
            target["attest_port"],
            target["manifest_path"],
            NONCE,
            False,
            5,
            paths["manifest_signature"],
            paths["manifest_key"],
            expected_gpu_binding=target["placement_binding"],
            require_gpu=target["compute_type"] == "gpu",
            owner_token=target["token"],
            expected_server_id=target["server_id"],
        )


def test_a_website_gpu_job_reaches_the_owner_gpu_evidence_and_nvidia(
    monkeypatch, tmp_path, attest, consoles
):
    seen = gpu_td(monkeypatch, attest, leaf_der())
    binding = seen["document_binding"] = placement(seen["spki"])
    token = owner_token(binding)
    calls, _ = website(monkeypatch, tmp_path, binding, token)
    result = connect_and_verify(monkeypatch, tmp_path, binding, token)
    assert result.passed is True
    assert result.gpu_placement_binding == binding
    nvidia = result.check("nvidia_evidence")
    assert nvidia.passed is True and "fresh NVIDIA verdict" in nvidia.detail
    # The owner token went once, to the owner-evidence request, after the TD verified.
    assert seen["evidence"] == [{"path": "gpu/owner-evidence", "bearer": token, "nonce": NONCE}]
    from chutes_attest import gpu_verify

    (asked,) = seen["nvidia"]
    assert asked["nonce"] == gpu_verify.gpu_nonce(NONCE, seen["spki"])
    assert asked["evidence"][0]["arch"] == "BLACKWELL"
    assert [path for path, _ in calls] == ["connect"]
    out, err = consoles
    assert token not in out.getvalue() + err.getvalue()


def test_the_attested_placement_must_be_the_websites(monkeypatch, tmp_path, attest, consoles):
    """The TD's owner evidence names another lease generation than the website's binding: the
    GPU verification passes, and the SDK refuses the placement (exit 1)."""
    seen = gpu_td(monkeypatch, attest, leaf_der())
    binding = placement(seen["spki"])
    seen["document_binding"] = placement(seen["spki"], lease_generation=2)
    token = owner_token(binding)
    website(monkeypatch, tmp_path, binding, token)
    with pytest.raises(typer.Exit) as exited:
        connect_and_verify(monkeypatch, tmp_path, binding, token)
    assert exited.value.exit_code == 10
    _, err = consoles
    assert "attested GPU placement does not match the discovered owner placement" in err.getvalue()


def test_without_chutes_nvattest_the_gpu_connect_is_refused(
    monkeypatch, tmp_path, attest, consoles
):
    """The program bundle must ship chutes-nvattest: without it on PATH no NVIDIA verdict exists
    and the connection is NOT VERIFIED (exit 1)."""
    seen = gpu_td(monkeypatch, attest, leaf_der(), nvidia=False)
    binding = seen["document_binding"] = placement(seen["spki"])
    monkeypatch.setenv("PATH", str(tmp_path / "no-tools"))
    token = owner_token(binding)
    website(monkeypatch, tmp_path, binding, token)
    with pytest.raises(typer.Exit) as exited:
        connect_and_verify(monkeypatch, tmp_path, binding, token)
    assert exited.value.exit_code == 10
    out, err = consoles
    text = " ".join((out.getvalue() + err.getvalue()).split())
    # chutes-attest 0.8.3 says "requires the existing chutes-nvattest verifier on PATH", later
    # versions "requires the chutes-nvattest verifier on PATH".
    assert re.search(r"requires the (existing )?chutes-nvattest verifier on PATH", text)
    assert "NOT VERIFIED" in text


def test_the_owner_token_never_reaches_a_td_that_did_not_verify(
    monkeypatch, tmp_path, attest, consoles
):
    """The TD quotes another shape's RTMR0 than the published manifest: no owner-evidence
    request, so the token never leaves, and the connection is refused (exit 1)."""
    seen = gpu_td(
        monkeypatch, attest, leaf_der(), measurements={**MEASUREMENTS, "rtmr0": "66" * 48}
    )
    binding = seen["document_binding"] = placement(seen["spki"])
    token = owner_token(binding)
    website(monkeypatch, tmp_path, binding, token)
    with pytest.raises(typer.Exit) as exited:
        connect_and_verify(monkeypatch, tmp_path, binding, token)
    assert exited.value.exit_code == 10
    assert seen["evidence"] == [] and seen["nvidia"] == []


def test_the_published_gpu_manifest_is_a_valid_chutes_attest_gpu_manifest(attest):
    manifest = attest.manifest.MeasurementManifest.model_validate(MANIFEST)
    assert manifest.gpu is not None and manifest.gpu.count == 1
    assert attest.verifier._owner_token_rule(manifest, owner_token({})) is not None
    with pytest.raises(ValueError, match="native GPU profile"):
        attest.manifest.MeasurementManifest.model_validate(
            {key: value for key, value in MANIFEST.items() if key != "gpu"}
        )


def test_the_bundle_must_ship_the_audited_chutes_nvattest(attest):
    """The verifier this client relies on pins chutes-nvattest 2.7.3 and the sha256 of its
    appraisal policy; the program bundle has to carry that build."""
    from chutes_attest import gpu_verify

    assert gpu_verify.NVATTEST_AUDITED_SDK_VERSION == "2.7.3"
    assert gpu_verify.NVATTEST_POLICY_SHA256 == (
        "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e"
    )


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_the_commands_pass_the_gpu_inputs_through_the_website_profile(
    monkeypatch, tmp_path, name
):
    """``chutes ssh|connect --job w1 --profile vms`` hands the verifier the published GPU
    manifest, the website's binding, require_gpu and the provision token."""
    monkeypatch.setenv("HOME", str(tmp_path))
    binding = placement("c" * 64)
    token = owner_token(binding)
    _, raw_manifest = website(monkeypatch, tmp_path, binding, token)
    captured = {}
    monkeypatch.setattr(confidential, "_require_verifier", lambda: (None, None, None, None, None))

    def verified(host, attest_port, manifest_path, *args, **kwargs):
        captured.update(kwargs, host=host, manifest=open(manifest_path, "rb").read())
        raise typer.Exit(code=99)

    monkeypatch.setattr(confidential, "_verify_or_exit", verified)
    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[name]
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    outcome = CliRunner().invoke(app, [name, "--job", "w1", "--profile", "vms"])
    assert outcome.exit_code == 99, outcome.output
    assert captured["manifest"] == raw_manifest
    assert captured["host"] == "198.51.100.8"
    assert captured["require_gpu"] is True
    assert captured["expected_gpu_binding"] == binding
    assert captured["owner_token"] == token
    assert token not in outcome.output
