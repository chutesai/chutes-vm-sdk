"""`chutes connect`/`chutes ssh` on a GCP TDX manifest: chutes-attest 0.6.0 or later, the
validator's signed identity token passed as ``verify_instance(model_a_identity=)`` only when the
manifest names ``gcp_tdx.identity_key_ids``, and the verified token and Google's provenance naming
the requested instance. The verifier is stubbed (no chutes-attest on the path).
"""

import json
import sys
from io import StringIO
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from chutes.entrypoint import confidential, receipt_verification

SERVER_ID = "gcp-4000000000000000001"
# A compact JWS shape only: the SDK never verifies it (chutes-attest does).
TOKEN = "eyJhbGciOiJFUzI1NiJ9.eyJwdXJwb3NlIjoibW9kZWwtYS1pZGVudGl0eSJ9.c2lnbmF0dXJl"
KEY_IDS = ["a" * 64]
# chutes-attest's `ModelAIdentity.summary()` of a verified token (fictitious values).
SUMMARY = {
    "server_id": SERVER_ID,
    "project_number": "100000000001",
    "zone": "us-central1-a",
    "instance_id": "4000000000000000001",
    "enrollment_generation": 1,
    "key_id": "a" * 64,
    "assurance": "unassured",
}
# chutes-attest 0.6.0's ``Provenance.summary()`` for that instance (fictitious PPID).
PROVENANCE = {
    "project_number": "100000000001",
    "zone": "us-central1-a",
    "instance_id": "4000000000000000001",
    "ppid": "0123456789abcdef0123456789abcdef",
    "registry_zone": "us-central1-a",
    "registered_at": "2026-11-06T00:00:00Z",
}


def _manifest_class(tee_type, provider, key_ids=None, vtpm_pcrs=None):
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
            manifest.gcp_tdx = (
                SimpleNamespace(identity_key_ids=list(key_ids))
                if key_ids is not None
                else None
            )
            return manifest

    return Manifest


GCP_TDX_KEYED = _manifest_class("tdx", "gcp", KEY_IDS)
GCP_TDX_UNKEYED = _manifest_class("tdx", "gcp")
BARE_TDX = _manifest_class("tdx", "bare-metal")
GCP_SNP = _manifest_class("sev-snp", "gcp", vtpm_pcrs={"4": "00" * 32, "8": "00" * 32})
GCP_IDENTITY = {
    "expected_project_id": "customer-project",
    "expected_zone": "us-central1-a",
    "expected_instance_id": 4000000000000000002,
}


@pytest.fixture
def manifest_file(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    return str(path)


def _install(monkeypatch, manifest_class, verify_instance, version="0.6.0"):
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, manifest_class, None, lambda *args: None, None),
    )
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: version)


def _consoles(monkeypatch):
    out, err = StringIO(), StringIO()
    monkeypatch.setattr(
        confidential, "console", Console(file=out, color_system=None, width=400)
    )
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=400)
    )
    return out, err


def _passing(**fields):
    return SimpleNamespace(
        passed=True,
        checks=[],
        quote=None,
        pinned_cert_pem="certificate",
        tee_type="tdx",
        **fields,
    )


def _verify(manifest_file, **kwargs):
    return confidential._verify_or_exit(
        "203.0.113.10",
        8443,
        manifest_file,
        None,
        False,
        1,
        "/trusted/manifest.sig",
        "/trusted/cosign.pub",
        **kwargs,
    )


# --- the path floor -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    [
        "0.2.0",
        "0.3.0",
        "0.5.0",
        "0.5.0+test.1",
        "0.5.9",
        "0.6.0rc1",
        "0.6.0.dev1",
        None,
        "",
        "0.6",
        6,
    ],
)
@pytest.mark.parametrize("manifest_class", [GCP_TDX_KEYED, GCP_TDX_UNKEYED])
def test_gcp_tdx_path_refuses_a_verifier_below_0_6_0(
    monkeypatch, manifest_file, version, manifest_class
):
    verify_instance = AsyncMock()
    _install(monkeypatch, manifest_class, verify_instance, version)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    output = err.getvalue()
    assert "0.6.0 floor of the GCP TDX connect path" in output
    assert "does not check Google's provenance" in output
    assert "not published on PyPI" in output


@pytest.mark.parametrize(
    "version", ["0.6.0", "0.6.1", "0.10.0", "1.0.0", "0.6.0+test.1"]
)
def test_gcp_tdx_path_accepts_current_verifiers(monkeypatch, manifest_file, version):
    verify_instance = AsyncMock(
        return_value=_passing(
            model_a_identity=dict(SUMMARY), gcp_tdx_provenance=dict(PROVENANCE)
        )
    )
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance, version)
    _consoles(monkeypatch)
    assert _verify(
        manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID
    ).passed
    verify_instance.assert_awaited_once()


@pytest.mark.parametrize(
    "manifest_class,kwargs",
    [
        (BARE_TDX, {}),
        (GCP_SNP, {"expected_gcp_identity": GCP_IDENTITY}),
    ],
)
def test_every_other_path_keeps_the_0_2_0_floor(
    monkeypatch, manifest_file, manifest_class, kwargs
):
    """A bare-metal TDX or GCP SEV-SNP manifest verifies under 0.2.0, and a discovered token is
    never passed there (chutes-attest refuses one on any manifest without key ids)."""
    verify_instance = AsyncMock(
        return_value=_passing(
            gcp_instance_identity={
                "project_id": "customer-project",
                "zone": "us-central1-a",
                "instance_id": 4000000000000000002,
            }
            if manifest_class is GCP_SNP
            else None
        )
    )
    _install(monkeypatch, manifest_class, verify_instance, "0.2.0")
    _consoles(monkeypatch)
    _verify(
        manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID, **kwargs
    )
    assert "model_a_identity" not in verify_instance.await_args.kwargs


def test_installed_verifier_version_reads_the_package(monkeypatch):
    package = ModuleType("chutes_attest")
    package.__version__ = "0.3.0"
    monkeypatch.setitem(sys.modules, "chutes_attest", package)
    assert confidential._installed_verifier_version() == "0.3.0"
    del package.__version__
    assert confidential._installed_verifier_version() is None
    # An absent verifier has no version (import fails).
    monkeypatch.setitem(sys.modules, "chutes_attest", None)
    assert confidential._installed_verifier_version() is None


def test_the_global_floor_is_unchanged():
    assert confidential.ATTEST_MIN_VERSION == (0, 2, 0)
    assert confidential.GCP_TDX_ATTEST_MIN_VERSION == (0, 6, 0)
    assert confidential.GCP_TDX_MARKER_ATTEST_MIN_VERSION == (0, 3, 0)
    assert confidential._verifier_version_ok("0.2.0")
    assert not confidential._verifier_version_ok(
        "0.5.0+test.1", confidential.GCP_TDX_ATTEST_MIN_VERSION
    )


# --- the token on the manifest path ---------------------------------------------------------


def test_keyed_gcp_tdx_manifest_passes_the_token_and_names_the_instance(
    monkeypatch, manifest_file
):
    verify_instance = AsyncMock(
        return_value=_passing(
            model_a_identity=dict(SUMMARY), gcp_tdx_provenance=dict(PROVENANCE)
        )
    )
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    out, _ = _consoles(monkeypatch)
    result = _verify(
        manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID
    )
    assert result.passed is True
    kwargs = verify_instance.await_args.kwargs
    assert kwargs["model_a_identity"] == TOKEN
    assert kwargs["expected_gcp_identity"] is None
    output = out.getvalue()
    assert (
        "GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google provenance: "
        "MR_OWNER set by Google's host, a Google host in us-central1-a" in output
    )
    assert "validator's signed identity statement for the instance: " in output
    assert json.dumps(SUMMARY, sort_keys=True) in output
    assert "Google TDX provenance (MR_OWNER = SHA-384 of the PZID; the host in Google's registry): " in output
    assert json.dumps(PROVENANCE, sort_keys=True) in output
    assert "NOT Google-attested" not in output and "Google-rooted" not in output
    assert "instance identity NOT attested" not in output


@pytest.mark.parametrize(
    "provenance",
    [
        None,
        {**PROVENANCE, "instance_id": "4000000000000000002"},
        {**PROVENANCE, "zone": "us-central1-b"},
        {**PROVENANCE, "project_number": "100000000002"},
        "not a dict",
    ],
    ids=["absent", "other_instance", "other_zone", "other_project", "malformed"],
)
def test_a_pass_without_google_s_provenance_of_the_named_instance_is_refused(
    monkeypatch, manifest_file, provenance
):
    """No fallback: a passing result (an older or altered verifier) that carries no Google
    provenance, or one for another instance than the token names, never connects."""
    verify_instance = AsyncMock(
        return_value=_passing(model_a_identity=dict(SUMMARY), gcp_tdx_provenance=provenance)
    )
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    out, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 10
    assert "Google's provenance does not vouch for the instance the validator names" in err.getvalue()
    assert "VERIFIED" not in out.getvalue()


@pytest.mark.parametrize("token", [TOKEN, None])
def test_unkeyed_gcp_tdx_manifest_is_refused_before_any_connection(
    monkeypatch, manifest_file, token
):
    """No key ids, nothing names the instance for Google to vouch for. Refused (exit 2) before
    any connection, with or without a discovered token; never the zero-default verification that
    would rest on the image measurements alone."""
    verify_instance = AsyncMock(return_value=_passing())
    _install(monkeypatch, GCP_TDX_UNKEYED, verify_instance)
    out, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=token, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    assert "names no gcp_tdx.identity_key_ids" in err.getvalue()
    assert "refusing to connect" in err.getvalue()
    assert "VERIFIED" not in out.getvalue()


@pytest.mark.parametrize(
    "token,server_id",
    [(None, SERVER_ID), (TOKEN, None), (TOKEN, ""), (None, None)],
)
def test_keyed_manifest_without_a_token_exits_before_connecting(
    monkeypatch, manifest_file, token, server_id
):
    verify_instance = AsyncMock()
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=token, expected_server_id=server_id)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    assert "names gcp_tdx.identity_key_ids" in err.getvalue()


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jws",
        TOKEN + "\n",
        "a.b.c.d",
        "a." + "b" * 8192 + ".c",
        123,
        "",
    ],
)
def test_a_malformed_discovered_token_exits_before_connecting(
    monkeypatch, manifest_file, token
):
    verify_instance = AsyncMock()
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=token, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    assert "not a compact JWS of at most 8192 bytes" in err.getvalue()
    # The token is a capability-free statement, yet never echoed.
    if isinstance(token, str) and token:
        assert token.strip() not in err.getvalue()


@pytest.mark.parametrize(
    "named",
    [
        {**SUMMARY, "server_id": "gcp-4000000000000000003"},
        {key: value for key, value in SUMMARY.items() if key != "server_id"},
        None,
        "gcp-4000000000000000001",
    ],
)
def test_a_token_naming_another_server_is_refused_after_verification(
    monkeypatch, manifest_file, named
):
    verify_instance = AsyncMock(return_value=_passing(model_a_identity=named))
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    out, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 10
    assert "does not name the instance you asked for" in err.getvalue()
    assert "VERIFIED" not in out.getvalue().replace("NOT VERIFIED", "")


def test_a_failed_verification_is_not_verified_whatever_the_token(
    monkeypatch, manifest_file
):
    verify_instance = AsyncMock(
        return_value=SimpleNamespace(
            passed=False, checks=[], quote=None, model_a_identity=None, tee_type="tdx"
        )
    )
    _install(monkeypatch, GCP_TDX_KEYED, verify_instance)
    out, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 10
    assert "NOT VERIFIED" in err.getvalue()
    assert "does not name the instance" not in err.getvalue()


def test_the_rendered_identity_is_inert(monkeypatch):
    """Validator-chosen claims: JSON-escaped, no markup, no terminal control."""
    out, _ = _consoles(monkeypatch)
    hostile = {
        **SUMMARY,
        "zone": "us-central1-a\x1b]52;c;aGk=\x07[link=https://x]y[/link]",
    }
    confidential._render_verification(
        SimpleNamespace(checks=[], quote=None, model_a_identity=hostile), "host", 8443
    )
    output = out.getvalue()
    assert "\x1b" not in output and "\x07" not in output
    assert "\\u001b]52;c;aGk=\\u0007[link=https://x]y[/link]" in output


def test_the_rendered_provenance_is_inert(monkeypatch):
    """Google's registry text (registered_at) and the named instance: JSON-escaped, no markup."""
    out, _ = _consoles(monkeypatch)
    hostile = {**PROVENANCE, "registered_at": "t\x1b]52;c;aGk=\x07[link=https://x]y[/link]"}
    confidential._render_verification(
        SimpleNamespace(checks=[], quote=None, gcp_tdx_provenance=hostile), "host", 8443
    )
    output = out.getvalue()
    assert "\x1b" not in output and "\x07" not in output
    assert "\\u001b]52;c;aGk=\\u0007[link=https://x]y[/link]" in output


def test_receipt_mode_never_reads_the_token(monkeypatch):
    """Receipt mode passes no identity token to the receipt verifier: the discovered token stays
    unused."""
    seen = {}

    def fake_receipt(*args, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(passed=True, checks=[], gpu_placement_binding=None)

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", fake_receipt)
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    confidential._verify_or_exit(
        "host",
        8443,
        None,
        None,
        False,
        30,
        receipt_path="r",
        intent_path="i",
        model_a_identity=TOKEN,
        expected_server_id=SERVER_ID,
    )
    assert seen and "model_a_identity" not in seen


# --- discovery to verification --------------------------------------------------------------


@pytest.mark.parametrize("name", ["ssh", "connect"])
@pytest.mark.parametrize("discovered", [TOKEN, None])
def test_discovery_token_and_named_server_reach_the_verification_call(
    monkeypatch, name, discovered
):
    function = {
        "ssh": confidential.instance_ssh,
        "connect": confidential.instance_connect,
    }[name]
    captured = {}
    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (None, None, None, None, None)
    )
    info = {"host": "203.0.113.10", "ssh_port": 2202}
    if discovered is not None:
        info["model_a_identity"] = discovered
    monkeypatch.setattr(confidential, "_discover_instance", lambda instance: dict(info))

    def verified(*args, **kwargs):
        captured.update(kwargs)
        raise typer.Exit(code=99)

    monkeypatch.setattr(confidential, "_verify_or_exit", verified)
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    result = CliRunner().invoke(
        app, [name, SERVER_ID, "--manifest", "/trusted/manifest.json"]
    )
    assert result.exit_code == 99, result.output
    assert captured["model_a_identity"] == discovered
    assert captured["expected_server_id"] == SERVER_ID
    # A --host target has no discovery: no token, no named server.
    captured.clear()
    result = CliRunner().invoke(
        app,
        [name, "--host", "203.0.113.10", "--manifest", "/trusted/manifest.json"],
    )
    assert result.exit_code == 99, result.output
    assert captured["model_a_identity"] is None
    assert captured["expected_server_id"] is None


# --- a manifest the installed verifier rejects ----------------------------------------------------

# chutes-attest 0.2.0's refusal of a keyed GCP TDX manifest's td_identity marker (its pydantic
# error, abridged; the SDK prints it and exits 2 before any connection).
REJECTED = (
    "1 validation error for MeasurementManifest\nmeasurements.td_identity.mr_owner_binding\n"
    "  Extra inputs are not permitted [type=extra_forbidden, input_value='model-a-identity']"
)


def _rejecting_manifest_class():
    class Manifest:
        @classmethod
        def load(cls, path):
            raise ValueError(REJECTED)

    return Manifest


@pytest.mark.parametrize("version", ["0.2.0", None])
def test_a_manifest_an_older_verifier_rejects_exits_2_with_the_floor(
    monkeypatch, manifest_file, version
):
    verify_instance = AsyncMock()
    _install(monkeypatch, _rejecting_manifest_class(), verify_instance, version)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file, model_a_identity=TOKEN, expected_server_id=SERVER_ID)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    output = err.getvalue()
    assert "the signed measurement manifest is not valid for chutes-attest" in output
    assert "measurements.td_identity.mr_owner_binding" in output
    assert "the GCP TDX connect path needs >= 0.6.0" in output
    assert "not published on PyPI" in output


def test_a_manifest_a_current_verifier_rejects_exits_2_without_the_floor_hint(
    monkeypatch, manifest_file
):
    _install(monkeypatch, _rejecting_manifest_class(), AsyncMock(), "0.3.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    output = err.getvalue()
    assert "not valid for chutes-attest 0.3.0" in output
    assert "needs >= 0.6.0" not in output


def test_the_receipt_guide_states_the_marker_and_the_pin_exception():
    """The receipt guide states that without key ids a GCP TDX guest verifies only under a customer
    pin of its MR_OWNER, which is not a GCP rule."""
    guide = " ".join(
        (
            Path(__file__).resolve().parents[1]
            / "docs"
            / "release-receipt-verification.md"
        )
        .read_text(encoding="utf-8")
        .split()
    )
    for needle in (
        "a GCP TDX guest fails verification there (its MR_OWNER is not zero) unless the "
        "manifest's `td_identity` pins that instance's MR_OWNER, a customer pin that is not a GCP "
        "rule.",
        # What a token still allows until its key id leaves the manifest.
        "A token carries `iat` only and stops being accepted only when its key id leaves the "
        "manifest.",
        # Google's provenance of the named instance, and no verdict without the registry.
        "The token only names the instance: chutes-attest then checks Google's provenance of it",
        "the quote's MR_OWNER, which Google's host sets, must be SHA-384 of the instance's PZID",
        "A registry that does not answer is no verdict",
    ):
        assert needle in guide, needle
    for retired in ("unassured, NOT Google-attested", "the statement rests on the validator"):
        assert retired not in guide, retired
    assert "refuses every GCP TDX guest" not in " ".join(
        confidential.__loader__.get_source(confidential.__name__).split()
    )
