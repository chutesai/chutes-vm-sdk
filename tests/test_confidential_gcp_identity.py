"""The SDK's confidential commands apply chutes-attest's GCE identity rule, the verifier floor and
the receipt-mode inputs before any connection. The verifier is stubbed (no chutes-attest on the
path).
"""

import json
import sys
from io import StringIO
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from chutes import config
from chutes.entrypoint import confidential, receipt_verification

IDENTITY = {
    "expected_project_id": "customer-project",
    "expected_zone": "us-central1-a",
    "expected_instance_id": 1618389494578039199,
}
SIGNED_IDENTITY = {
    "project_id": "customer-project",
    "zone": "us-central1-a",
    "instance_id": 1618389494578039199,
}


def _manifest_class(tee_type, provider, vtpm_pcrs=None):
    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            manifest = cls()
            manifest.tee_type = tee_type
            manifest.provider = provider
            manifest.snp = (
                SimpleNamespace(vtpm_pcrs=vtpm_pcrs) if vtpm_pcrs is not None else None
            )
            return manifest

    return Manifest


GCP_SNP = _manifest_class("sev-snp", "gcp", {"4": "00" * 32, "8": "00" * 32})
GCP_TDX = _manifest_class("tdx", "gcp")
BARE_TDX = _manifest_class("tdx", "bare-metal")


def _install_verifier(monkeypatch, manifest_class, verify_instance):
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, manifest_class, None, lambda *args: None, None),
    )


MANIFEST = "/trusted/manifest.json"


@pytest.fixture(autouse=True)
def _real_manifest_file(tmp_path, monkeypatch):
    """The SDK reads the manifest file once and verifies a private copy, so
    every manifest-path test hands it a real file."""
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    monkeypatch.setattr(sys.modules[__name__], "MANIFEST", str(path))
    return path


def _verify(**kwargs):
    return confidential._verify_or_exit(
        "203.0.113.10",
        8443,
        MANIFEST,
        None,
        False,
        1,
        "/trusted/manifest.sig",
        "/trusted/cosign.pub",
        **kwargs,
    )


def _capture_console(monkeypatch):
    stream = StringIO()
    monkeypatch.setattr(
        confidential, "console", Console(file=stream, color_system=None, width=200)
    )
    return stream


def _passing(**fields):
    return SimpleNamespace(
        passed=True, checks=[], quote=None, pinned_cert_pem="certificate", **fields
    )


def test_gcp_snp_manifest_without_identity_exits_before_verifier(monkeypatch):
    verify_instance = AsyncMock()
    _install_verifier(monkeypatch, GCP_SNP, verify_instance)
    with pytest.raises(typer.Exit) as error:
        _verify()
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()


def test_identity_reaches_verify_instance(monkeypatch):
    verify_instance = AsyncMock(
        return_value=_passing(tee_type="sev-snp", gcp_instance_identity=SIGNED_IDENTITY)
    )
    _install_verifier(monkeypatch, GCP_SNP, verify_instance)
    stream = _capture_console(monkeypatch)
    result = _verify(expected_gcp_identity=dict(IDENTITY))
    assert result.passed is True
    assert verify_instance.await_args.kwargs["expected_gcp_identity"] == IDENTITY
    output = stream.getvalue()
    assert (
        "GCP: Google-rooted vTPM, instance customer-project/us-central1-a/"
        "1618389494578039199" in output
    )
    assert "GCE instance identity (Google-signed AK)" in output


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_gcp_identity_file_reaches_the_verification_call(monkeypatch, tmp_path, name):
    """`--gcp-identity FILE` is read and validated by the command before verification."""
    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[
        name
    ]
    identity_file = tmp_path / "identity.json"
    identity_file.write_text(json.dumps(IDENTITY))
    captured = {}
    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (None, None, None, None, None)
    )
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {"host": "203.0.113.10", "ssh_port": 2202},
    )

    def verified(*args, **kwargs):
        captured.update(kwargs)
        raise typer.Exit(code=99)

    monkeypatch.setattr(confidential, "_verify_or_exit", verified)
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    base = [name, "instance", "--manifest", "/trusted/manifest.json"]
    result = CliRunner().invoke(app, [*base, "--gcp-identity", str(identity_file)])
    assert result.exit_code == 99, result.output
    assert captured["expected_gcp_identity"] == IDENTITY
    # A file that does not name the exact instance is refused before verification.
    identity_file.write_text(json.dumps({"expected_project_id": "customer-project"}))
    captured.clear()
    refused = CliRunner().invoke(app, [*base, "--gcp-identity", str(identity_file)])
    assert refused.exit_code == 1
    assert captured == {}


def test_gcp_tdx_manifest_refuses_identity(monkeypatch):
    verify_instance = AsyncMock()
    _install_verifier(monkeypatch, GCP_TDX, verify_instance)
    with pytest.raises(typer.Exit) as error:
        _verify(expected_gcp_identity=dict(IDENTITY))
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    # A bare-metal manifest has nothing to compare an identity with either.
    _install_verifier(monkeypatch, BARE_TDX, verify_instance)
    with pytest.raises(typer.Exit) as error:
        _verify(expected_gcp_identity=dict(IDENTITY))
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()


def test_gcp_tdx_manifest_without_key_ids_is_refused_before_any_connection(monkeypatch):
    """A GCP TDX manifest naming no gcp_tdx.identity_key_ids names no instance for
    Google to vouch for: exit 2 before any connection (only an owner VM, which does not use
    _verify_or_exit and checks Google's provenance itself, verifies without them)."""
    verify_instance = AsyncMock(return_value=_passing(tee_type="tdx"))
    _install_verifier(monkeypatch, GCP_TDX, verify_instance)
    # The GCP TDX connect path needs chutes-attest >= 0.6.0 (Google's provenance); this manifest
    # names no key ids.
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.6.0")
    stream = _capture_console(monkeypatch)
    err = StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=400)
    )
    with pytest.raises(typer.Exit) as error:
        _verify()
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    assert "names no gcp_tdx.identity_key_ids" in err.getvalue()
    assert "VERIFIED" not in stream.getvalue()
    # A bare-metal TDX manifest names no GCP instance and carries no GCP caveat.
    verify_instance = AsyncMock(return_value=_passing(tee_type="tdx"))
    _install_verifier(monkeypatch, BARE_TDX, verify_instance)
    stream = _capture_console(monkeypatch)
    assert _verify().passed is True
    assert "GCP" not in stream.getvalue()


def _stub_attest_package(monkeypatch, version):
    package = ModuleType("chutes_attest")
    package.__path__ = []
    if version is not None:
        package.__version__ = version
    manifest_module = ModuleType("chutes_attest.manifest")
    manifest_module.MeasurementManifest = object
    manifest_module.verify_manifest_key_signature = lambda *args: None
    manifest_module.verify_manifest_signature = lambda *args: None
    verifier_module = ModuleType("chutes_attest.verifier")
    verifier_module.pinned_ssl_context = lambda pem: None
    verifier_module.verify_instance = AsyncMock()
    for module in (package, manifest_module, verifier_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    return verifier_module


@pytest.mark.parametrize(
    "version", ["0.1.0", "0.1.9", None, "", "0.2.0rc1", "0.2.0.dev3", "0.2", 3]
)
def test_old_verifier_is_refused_by_floor(monkeypatch, version):
    _stub_attest_package(monkeypatch, version)
    stream = StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    with pytest.raises(typer.Exit) as error:
        confidential._require_verifier()
    assert error.value.exit_code == 1
    output = stream.getvalue()
    assert "0.2.0 floor" in output
    assert "not published on PyPI" in output
    assert "pip install git+https://github.com/chutesai/chutes-attest@" in output


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_old_verifier_is_refused_by_floor_in_receipt_mode(monkeypatch, name):
    """Receipt mode is floored as well: both commands call
    `_require_verifier()` before discovery and before `_verify_or_exit`, so a 0.1.x chutes-attest
    never runs its old policy through `verify_with_receipt`, whose receipt modules it would
    otherwise import directly."""
    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[
        name
    ]
    _stub_attest_package(monkeypatch, "0.1.0")
    package = sys.modules["chutes_attest"]
    verify_instance_v2 = AsyncMock()
    receipt_module = ModuleType("chutes_attest.receipt")
    receipt_module.load_receipt = lambda path: {"receipt": path}
    intent_module = ModuleType("chutes_attest.intent")
    intent_module.load_intent = lambda path: {"intent": path}
    runtime_module = ModuleType("chutes_attest.runtime_verifier")
    runtime_module.verify_instance_v2 = verify_instance_v2
    for module in (receipt_module, intent_module, runtime_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    assert sys.modules["chutes_attest"] is package
    discovered = []
    monkeypatch.setattr(
        confidential, "_discover_instance", lambda instance: discovered.append(instance)
    )
    stream = StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    result = CliRunner().invoke(app, [name, "instance", *RECEIPT_ARGS])
    assert result.exit_code == 1, result.output
    assert "0.2.0 floor" in stream.getvalue()
    assert discovered == []
    verify_instance_v2.assert_not_awaited()


@pytest.mark.parametrize("version", ["0.2.0", "0.2.1", "0.10.0", "1.0.0", "0.2.0+test.1"])
def test_floor_accepts_current_verifiers(monkeypatch, version):
    verifier_module = _stub_attest_package(monkeypatch, version)
    verify_instance, *_ = confidential._require_verifier()
    assert verify_instance is verifier_module.verify_instance


def test_attest_help_names_the_repository_install():
    """The install line names chutesai/chutes-attest at the full commit of its 0.13.0 release (tag
    v0.13.0), not a private checkout or a PyPI name."""
    commit = "deed6720e8ecb544d855cff14b1bb5fe17974a00"
    assert confidential.CHUTES_ATTEST_COMMIT == commit
    assert confidential.CHUTES_ATTEST_INSTALL == (
        "pip install git+https://github.com/chutesai/chutes-attest"
        "@deed6720e8ecb544d855cff14b1bb5fe17974a00"
    )
    assert "not published on PyPI" in confidential._ATTEST_HELP
    assert "install 0.13.0 from" in confidential._ATTEST_HELP
    assert confidential.CHUTES_ATTEST_INSTALL in confidential._ATTEST_HELP
    assert confidential._ATTEST_HELP.count("pip install") == 1
    assert "<pinned commit>" not in confidential._ATTEST_HELP
    assert "pip install chutes-attest " not in confidential._ATTEST_HELP


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_connection_help_names_the_repository_install(name):
    """`chutes ssh --help` and `chutes connect --help` end with the verifier's install line."""
    from chutes.cli import app

    result = CliRunner().invoke(
        app, [name, "--help"], env={"COLUMNS": "200", "TERMINAL_WIDTH": "200"}
    )
    assert result.exit_code == 0, result.output
    assert "The verifier is chutes-attest" in result.output
    assert confidential.CHUTES_ATTEST_INSTALL in result.output
    assert result.output.count("pip install") == 1


def _stub_receipt_modules(monkeypatch, verify_instance_v2):
    package = ModuleType("chutes_attest")
    package.__path__ = []
    receipt_module = ModuleType("chutes_attest.receipt")
    receipt_module.load_receipt = lambda path: {"receipt": path}
    receipt_module.load_transparency_checkpoint = lambda path: {"checkpoint": path}
    receipt_module.load_transparency_entries = lambda path: [{"entries": path}]
    intent_module = ModuleType("chutes_attest.intent")
    intent_module.load_intent = lambda path: {"intent": path}
    runtime_module = ModuleType("chutes_attest.runtime_verifier")
    runtime_module.verify_instance_v2 = verify_instance_v2
    for module in (package, receipt_module, intent_module, runtime_module):
        monkeypatch.setitem(sys.modules, module.__name__, module)


RECEIPT_ARGS = [
    "--receipt",
    "r.json",
    "--intent",
    "i.json",
    "--receipt-key",
    "r.pub",
    "--provenance-key",
    "p.pub",
    "--l0-publisher-keys",
    "publisher-keys.json",
]


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_serving_port_reaches_receipt_verifier(monkeypatch, name):
    """`--serving-port` -> `_verify_or_exit` -> `verify_with_receipt(serving_port=)` ->
    `verify_instance_v2(serving_port=)`; a failed result stops before any provisioning."""
    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[
        name
    ]
    verify_instance_v2 = AsyncMock(
        return_value=SimpleNamespace(passed=False, checks=[], gpu_placement_binding=None)
    )
    _stub_receipt_modules(monkeypatch, verify_instance_v2)
    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (None, None, None, None, None)
    )
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {"host": "203.0.113.10", "ssh_port": 2202},
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    # Receipt mode reads evidence through the validator relay
    # (--evidence-url, else a URL built from the discovered instance), whose request carries a
    # credential signed for the configured API origin.
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(generic=SimpleNamespace(api_base_url="https://api.example")),
    )
    monkeypatch.setattr(
        "chutes.util.auth.sign_request", lambda purpose: ({"X-Chutes-Test": "signed"}, None)
    )
    evidence_url = "https://api.example/instances/instance/evidence"
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    result = CliRunner().invoke(
        app,
        [
            name,
            "instance",
            *RECEIPT_ARGS,
            "--serving-port",
            "8445",
            "--evidence-url",
            evidence_url,
        ],
    )
    assert result.exit_code == 10, result.output
    kwargs = verify_instance_v2.await_args.kwargs
    assert kwargs["serving_port"] == 8445
    assert kwargs["l0_publisher_registry"] == "publisher-keys.json"
    assert kwargs["evidence_url"] == evidence_url


def test_serving_port_default_and_manifest_mode(monkeypatch):
    seen = {}

    def fake_receipt(*args, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(passed=True, checks=[], gpu_placement_binding=None)

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", fake_receipt)
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    confidential._verify_or_exit(
        "host", 8443, None, None, False, 30, receipt_path="r", intent_path="i"
    )
    assert seen["serving_port"] is None
    # The serving leaf is attested by the signed runtime statement: manifest mode refuses the
    # option before the verifier is even imported.
    verify_instance = AsyncMock()
    _install_verifier(monkeypatch, BARE_TDX, verify_instance)
    with pytest.raises(typer.Exit) as error:
        _verify(serving_port=8445)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()


def test_gcp_identity_is_manifest_mode_only(monkeypatch):
    called = []
    monkeypatch.setattr(
        receipt_verification,
        "verify_with_receipt",
        lambda *args, **kwargs: called.append(kwargs),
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
            expected_gcp_identity=dict(IDENTITY),
        )
    assert error.value.exit_code == 1
    assert called == []


def test_transcript_renders_skipped_roots_serving_e2e_and_placement(monkeypatch):
    import hashlib

    stream = _capture_console(monkeypatch)
    result = SimpleNamespace(
        checks=[
            SimpleNamespace(name="receipt_transparency", passed=True, detail="mode none", skipped=True),
            SimpleNamespace(name="hardware", passed=True, detail="ok"),
            SimpleNamespace(name="serving_tls", passed=False, detail="leaf differs"),
        ],
        trust_root_status={"chutes_receipt": "partial", "intel": "verified"},
        reproduced_bare_metal=True,
        provider_dependent=False,
        serving_spki_sha256="ab" * 32,
        e2e_pubkey="ZTJlLWtleQ==",
        placement_identity={"schema": "chutes.cpu-placement.v1", "instance_id": "i-1"},
        quote=None,
    )
    confidential._render_verification(result, "host", 8443)
    output = stream.getvalue()
    assert "SKIPPED" in output and "PASS" in output and "FAIL" in output
    assert "chutes_receipt=partial" in output and "intel=verified" in output
    assert "ab" * 32 in output
    assert hashlib.sha256(b"ZTJlLWtleQ==").hexdigest() in output
    assert "chutes.cpu-placement.v1" in output
