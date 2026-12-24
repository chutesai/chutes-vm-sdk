"""Receipt verification is opt-in and must finish before owner provisioning."""

from types import SimpleNamespace

import pytest
import typer
from chutes.entrypoint import confidential, receipt_verification


@pytest.mark.parametrize(
    "kwargs",
    [
        {"require_receipt": True},
        *[
            {name: "explicit-option"}
            for name in (
                "receipt_path",
                "intent_path",
                "receipt_key",
                "provenance_key",
                "l0_publisher_keys",
                "transparency_checkpoint",
                "transparency_entries",
                "evidence_url",
            )
        ],
    ],
)
def test_incomplete_receipt_inputs_refuse_before_connection(kwargs):
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit("host", 8443, None, None, False, 30, **kwargs)
    assert error.value.exit_code == 1


def test_receipt_failure_never_returns_provisioning_pin(monkeypatch):
    monkeypatch.setattr(
        receipt_verification,
        "verify_with_receipt",
        lambda *a, **k: SimpleNamespace(passed=False, gpu_placement_binding=None),
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *a: None)
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "host", 8443, None, None, False, 30, receipt_path="r", intent_path="i"
        )
    assert error.value.exit_code == 10


def test_receipt_success_keeps_pin_and_gpu_owner_match(monkeypatch):
    result = SimpleNamespace(
        passed=True,
        gpu_placement_binding={"config_id": "a"},
        pinned_cert_pem="verified",
    )
    monkeypatch.setattr(
        receipt_verification, "verify_with_receipt", lambda *a, **k: result
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *a: None)
    assert (
        confidential._verify_or_exit(
            "host",
            8443,
            None,
            None,
            False,
            30,
            receipt_path="r",
            intent_path="i",
            expected_gpu_binding={"config_id": "a"},
        )
        is result
    )
    with pytest.raises(typer.Exit):
        confidential._verify_or_exit(
            "host",
            8443,
            None,
            None,
            False,
            30,
            receipt_path="r",
            intent_path="i",
            expected_gpu_binding={"config_id": "b"},
        )


@pytest.mark.parametrize("gpus", [{"require_gpu": True}, {"expected_gpu_binding": {"config_id": "a"}}])
def test_a_receipt_with_gpus_needs_a_verifier_that_checks_them(monkeypatch, gpus):
    """An older one is refused before any contact. Without a verdict the command may be run again."""
    from chutes_attest.tdx_verify import VerifierUnavailable

    asked = []

    def verify(*args, **kwargs):
        asked.append(args)
        raise VerifierUnavailable("no answer")

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", verify)

    def exit_code(**options):
        with pytest.raises(typer.Exit) as error:
            confidential._verify_or_exit(
                "host", 8443, None, None, False, 30, receipt_path="r", intent_path="i", **options
            )
        return error.value.exit_code

    assert exit_code(**gpus) == 12 and len(asked) == 1
    assert exit_code() == 1 and len(asked) == 2
    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: "cannot check GPUs")
    assert exit_code(**gpus) == 1 and len(asked) == 2
    assert exit_code() == 1 and len(asked) == 3


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/instances/i/evidence",
        "http://api.example/instances/i/evidence",
        "https://user@api.example/instances/i/evidence",
        "https://api.example:8443/instances/i/evidence",
        "https://api.example/instances/i/evidence#fragment",
    ],
)
def test_receipt_relay_never_attaches_credentials_to_unapproved_origin(
    monkeypatch, url
):
    from unittest.mock import Mock
    from chutes import config
    from chutes.util import auth

    signer = Mock()
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            generic=SimpleNamespace(api_base_url="https://api.example")
        ),
    )
    monkeypatch.setattr(auth, "sign_request", signer)
    with pytest.raises(ValueError):
        receipt_verification.evidence_relay_headers(url)
    signer.assert_not_called()


def test_receipt_relay_signs_only_the_configured_api(monkeypatch):
    from chutes import config
    from chutes.util import auth

    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            generic=SimpleNamespace(api_base_url="https://api.example")
        ),
    )
    monkeypatch.setattr(
        auth, "sign_request", lambda **kwargs: ({"Authorization": "synthetic"}, None)
    )
    assert receipt_verification.evidence_relay_headers(
        "https://api.example/instances/i/evidence"
    ) == {"Authorization": "synthetic"}


def test_receipt_discovery_uses_customer_receipt_without_unsigned_manifest(monkeypatch):
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {"host": "203.0.113.10", "manifest": {"untrusted": True}},
    )
    target = confidential._resolve_target(
        "instance", None, 8443, 8444, 22, None, None, receipt_mode=True
    )
    assert target["manifest_path"] is None
    assert target["host"] == "203.0.113.10"
    with pytest.raises(typer.Exit):
        confidential._resolve_target("instance", None, 8443, 8444, 22, None, None)


@pytest.mark.parametrize(
    "name,function",
    [("ssh", confidential.instance_ssh), ("connect", confidential.instance_connect)],
)
def test_receipt_only_cli_discovery_reaches_receipt_verifier_before_provision(
    monkeypatch, name, function
):
    from typer.testing import CliRunner
    from chutes import config

    captured = {}
    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (None, None, None, None, None)
    )
    # Discovery names the placed instance (the default evidence relay URL is built
    # from it on the configured API origin) and its compute type.
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {
            "host": "203.0.113.10",
            "ssh_port": 2202,
            "instance_id": "instance-1",
            "compute_type": "cpu",
        },
    )
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            generic=SimpleNamespace(api_base_url="https://api.example")
        ),
    )

    def verified(*args, **kwargs):
        captured.update(kwargs)
        assert args[2] is None
        raise typer.Exit(code=99)  # Stop before any provisioning or networking.

    monkeypatch.setattr(confidential, "_verify_or_exit", verified)
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    result = CliRunner().invoke(
        app,
        [
            name,
            "instance",
            "--receipt",
            "r.json",
            "--intent",
            "i.json",
            "--receipt-key",
            "r.pub",
            "--provenance-key",
            "p.pub",
            "--transparency-entries",
            "entries.json",
        ],
    )
    assert result.exit_code == 99, result.output
    assert captured["receipt_path"] == "r.json"
    assert captured["intent_path"] == "i.json"
    assert captured["transparency_entries"] == "entries.json"
    assert captured["evidence_url"] == "https://api.example/instances/instance-1/evidence"


def test_receipt_wrapper_forwards_bounded_consistency_inputs(monkeypatch):
    import sys
    from types import ModuleType
    from unittest.mock import AsyncMock

    package = ModuleType("chutes_attest")
    package.__path__ = []
    receipt_module = ModuleType("chutes_attest.receipt")
    receipt_module.load_receipt = lambda path: {"loaded_receipt": path}
    receipt_module.load_transparency_checkpoint = lambda path: {
        "loaded_checkpoint": path
    }
    receipt_module.load_transparency_entries = lambda path: [{"loaded_entries": path}]
    intent_module = ModuleType("chutes_attest.intent")
    intent_module.load_intent = lambda path: {"loaded_intent": path}
    runtime_module = ModuleType("chutes_attest.runtime_verifier")
    runtime_module.verify_instance_v2 = AsyncMock(return_value="verified")
    for module in (package, receipt_module, intent_module, runtime_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    assert (
        receipt_verification.verify_with_receipt(
            "host",
            8443,
            receipt_path="r",
            intent_path="i",
            receipt_key="r.pub",
            provenance_key="p.pub",
            l0_publisher_keys="publisher-keys.json",
            transparency_checkpoint="checkpoint",
            transparency_entries="entries",
        )
        == "verified"
    )
    call = runtime_module.verify_instance_v2.await_args.kwargs
    assert call["transparency_checkpoint"] == {"loaded_checkpoint": "checkpoint"}
    assert call["transparency_entries"] == [{"loaded_entries": "entries"}]
    assert call["l0_publisher_registry"] == "publisher-keys.json"
    assert call["serving_port"] is None


def test_receipt_mode_requires_l0_publisher_keys(monkeypatch):
    """Every receipt carries an L0 publication: the registry is a required
    input, refused before any connection (exit 2), never a silently skipped L0 row."""
    import sys
    from types import ModuleType
    from unittest.mock import AsyncMock

    package = ModuleType("chutes_attest")
    package.__path__ = []
    receipt_module = ModuleType("chutes_attest.receipt")
    receipt_module.load_receipt = lambda path: {"loaded_receipt": path}
    receipt_module.load_transparency_checkpoint = lambda path: {}
    receipt_module.load_transparency_entries = lambda path: []
    intent_module = ModuleType("chutes_attest.intent")
    intent_module.load_intent = lambda path: {"loaded_intent": path}
    runtime_module = ModuleType("chutes_attest.runtime_verifier")
    runtime_module.verify_instance_v2 = AsyncMock(return_value="verified")
    for module in (package, receipt_module, intent_module, runtime_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    with pytest.raises(ValueError, match="--l0-publisher-keys"):
        receipt_verification.verify_with_receipt(
            "host",
            8443,
            receipt_path="r",
            intent_path="i",
            receipt_key="r.pub",
            provenance_key="p.pub",
        )
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "host",
            8443,
            None,
            None,
            False,
            30,
            receipt_path="r",
            intent_path="i",
            receipt_key="r.pub",
            provenance_key="p.pub",
        )
    assert error.value.exit_code == 1
    runtime_module.verify_instance_v2.assert_not_awaited()


def test_receipt_transcript_identifies_separate_trust_roots(monkeypatch):
    from io import StringIO
    from rich.console import Console

    stream = StringIO()
    monkeypatch.setattr(
        confidential, "console", Console(file=stream, color_system=None, width=160)
    )
    result = SimpleNamespace(
        checks=[],
        quote=None,
        trust_root_status={"chutes_receipt": "verified", "google": "verified"},
        reproduced_bare_metal=False,
        provider_dependent=True,
    )
    confidential._render_verification(result, "host", 8443)
    output = stream.getvalue()
    assert "Trust roots:" in output and "google=verified" in output
    assert "provider-dependent components: True" in output
    assert "chutes is not in this path" not in output
