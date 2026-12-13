"""Connect to a CPU instance through the Chutes API binds the verdict to the discovered placement:
the pinned attested key must equal the discovered SPKI (manifest path), the discovered serving port
must pass ``serving_tls`` (receipt path), and unknown ``placement_binding`` shapes exit 2.
"""

import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import typer
from typer.testing import CliRunner

from chutes.entrypoint import confidential, receipt_verification
# The CLI/guest harness of the placement-identity module (discovery, verifier and guest stubs).
from tests.test_confidential_placement_identity import Harness, _discovery, _result, _token

# Captured at import, before any Harness replaces the module attribute with its stub.
REAL_VERIFY_WITH_RECEIPT = receipt_verification.verify_with_receipt


def _manifest_verifier(monkeypatch, pinned_spki, calls):
    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            return cls()

    async def verify_instance(**kwargs):
        calls.append(("attest", kwargs["host"]))
        return SimpleNamespace(
            passed=True,
            checks=[],
            tee_type="tdx",
            quote=None,
            pinned_cert_pem="PINNED-PEM",
            pinned_cert_pubkey_sha256=pinned_spki,
            gpu_placement_binding=None,
        )

    def pinned_ssl_context(pem):
        calls.append(("pinned", pem))
        return object()

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, Manifest, pinned_ssl_context, lambda *args: None, None),
    )


def _run_manifest_connect(monkeypatch, tmp_path, discovery, pinned_spki):
    calls = []
    harness = Harness(monkeypatch, tmp_path, discovery=discovery)
    _manifest_verifier(monkeypatch, pinned_spki, calls)
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    # The SDK reads the manifest file once before cosign, so it must be a real, readable file
    # (the stubbed MeasurementManifest.load ignores its content).
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"schema": "signed"}')
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name="connect")(confidential.instance_connect)
    result = CliRunner().invoke(
        app,
        [
            "connect",
            "srv-1",
            "--manifest",
            str(manifest),
            "--manifest-signature",
            "manifest.sig",
            "--manifest-key",
            "cosign.pub",
        ],
    )
    return result, calls, harness


def test_verified_spki_must_match_discovered_cpu_identity(monkeypatch, tmp_path):
    """v1 path: a TD answering the host-chosen address with another attested key is refused (exit 1)
    before the VERIFIED panel and before any pinned connection."""
    result, calls, harness = _run_manifest_connect(
        monkeypatch, tmp_path, _discovery(), "c" * 64
    )
    assert result.exit_code == 10, result.output
    assert "VERIFIED" not in result.output.replace("NOT VERIFIED", "")
    assert calls == [("attest", "203.0.113.10")] and harness.requests == []
    result, calls, harness = _run_manifest_connect(
        monkeypatch, tmp_path, _discovery(), "a" * 64
    )
    assert result.exit_code == 0, result.output
    assert calls == [("attest", "203.0.113.10"), ("pinned", "PINNED-PEM")]
    # A discovered CPU target without the attested SPKI fails before any verification.
    result, calls, harness = _run_manifest_connect(
        monkeypatch, tmp_path, _discovery(cert_spki_sha256=None), "a" * 64
    )
    assert result.exit_code == 10, result.output
    assert calls == []


def test_serving_port_is_passed_and_required(monkeypatch, tmp_path):
    """Receipt path: the discovered serving port reaches the verifier, and a result without a
    passing serving_tls row is refused (exit 1); --no-serving-tls is refused for a discovered
    target and warns for a --host target."""
    harness = Harness(monkeypatch, tmp_path)
    assert harness.run("connect").exit_code == 0
    assert harness.verify_calls[-1]["serving_port"] == 30443
    harness = Harness(monkeypatch, tmp_path, result=_result(serving_tls=False))
    result = harness.run("connect")
    assert result.exit_code == 10, result.output
    assert harness.pinned == [] and harness.requests == []
    failing = _result()
    failing.checks = [SimpleNamespace(name="serving_tls", passed=False, detail="")]
    harness = Harness(monkeypatch, tmp_path, result=failing)
    assert harness.run("connect").exit_code == 10
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run("connect", "--no-serving-tls")
    assert result.exit_code == 1, result.output
    assert harness.verify_calls == []
    harness = Harness(monkeypatch, tmp_path)
    harness.run(
        "connect",
        "--host",
        "198.51.100.7",
        "--no-serving-tls",
        "--evidence-url",
        "https://api.example/instances/inst-A/evidence",
        "--provision-token",
        _token(),
    )
    assert harness.verify_calls[-1]["serving_port"] is None
    # verify_with_receipt forwards the port to chutes-attest's verify_instance_v2.
    package = ModuleType("chutes_attest")
    package.__path__ = []
    receipt_module = ModuleType("chutes_attest.receipt")
    receipt_module.load_receipt = lambda path: {"receipt": path}
    receipt_module.load_transparency_checkpoint = lambda path: None
    receipt_module.load_transparency_entries = lambda path: None
    intent_module = ModuleType("chutes_attest.intent")
    intent_module.load_intent = lambda path: {"intent": path}
    runtime_module = ModuleType("chutes_attest.runtime_verifier")
    runtime_module.verify_instance_v2 = AsyncMock(return_value="verified")
    for module in (package, receipt_module, intent_module, runtime_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    # The L0 publisher registry is a required receipt-mode input.
    REAL_VERIFY_WITH_RECEIPT(
        "host",
        8443,
        receipt_path="r",
        intent_path="i",
        receipt_key="r.pub",
        provenance_key="p.pub",
        l0_publisher_keys="publisher-keys.json",
        serving_port=30443,
    )
    assert runtime_module.verify_instance_v2.await_args.kwargs["serving_port"] == 30443


@pytest.mark.parametrize(
    "binding",
    [{"schema": "chutes.unknown-placement.v9"}, {"server_id": "srv-1"}, "not-a-binding"],
)
def test_an_unknown_placement_binding_exits_2(monkeypatch, binding):
    """The identity keys are top-level; an unknown placement_binding shape exits 2."""
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda _instance: _discovery(placement_binding=binding),
    )
    with pytest.raises(typer.Exit) as error:
        confidential._resolve_target(
            "srv-1", None, 8443, 8444, 2202, None, None, receipt_mode=True
        )
    assert error.value.exit_code == 1
