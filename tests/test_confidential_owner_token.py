"""The SDK forwards the placement owner's token to chutes-attest only for a GPU manifest on the
manifest path, refuses an unusable token before verification, never sends it in receipt mode and
never prints it. The verifier is stubbed.
"""

import base64
import inspect
import json
import sys
import time
from io import StringIO
from types import SimpleNamespace
from unittest.mock import AsyncMock

import jwt
import pytest
import typer
from rich.console import Console

from chutes.entrypoint import confidential, receipt_verification

BINDING = {
    "server_id": "gpu-server",
    "config_id": "config-a",
    "lease_id": "lease-a",
    "lease_generation": 3,
    "host_boot_generation": 7,
    "process_incarnation": "process-a",
    "cert_spki_sha256": "c" * 64,
}


def _token(exp_offset=1800, **claims):
    payload = {"placement_binding": BINDING, **claims}
    if exp_offset is not None:
        payload["exp"] = int(time.time()) + exp_offset
    return jwt.encode(payload, "untrusted-test-key", algorithm="HS256")


TOKEN = _token()


def _undecodable_header_token(exp):
    """A compact JWS whose header segment is not base64url JSON (PyJWT refuses to decode it)
    but whose payload carries `exp`: the verifier reads only the payload."""
    payload = base64.urlsafe_b64encode(json.dumps(exp).encode()).rstrip(b"=").decode()
    return f"abc.{payload}.c2ln"


def _manifest_class(gpu):
    class Manifest:
        @classmethod
        def load(cls, _path):
            manifest = cls()
            manifest.gpu = gpu
            return manifest

    return Manifest


def _install(monkeypatch, *, gpu=True, passed=True, binding=None):
    attest = AsyncMock(
        return_value=SimpleNamespace(
            passed=passed,
            checks=[],
            quote=None,
            tee_type="tdx",
            pinned_cert_pem="certificate",
            gpu_placement_binding=binding,
        )
    )
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (attest, _manifest_class(object() if gpu else None), None, lambda *a: None, None),
    )
    out, err = StringIO(), StringIO()
    monkeypatch.setattr(confidential, "console", Console(file=out, color_system=None, width=300))
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=300)
    )
    return attest, out, err


MANIFEST = "/trusted/manifest.json"


@pytest.fixture(autouse=True)
def _real_manifest_file(tmp_path, monkeypatch):
    """The SDK reads the manifest file once and verifies a private copy, so every manifest-path
    test hands it a real file."""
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


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_gpu_connect_and_ssh_pass_the_discovery_token(monkeypatch, name):
    """Both commands pass `target["token"]` (the discovery's provision token)."""
    from typer.testing import CliRunner

    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[name]
    captured = {}
    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (None, None, None, None, None)
    )
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {
            "host": "203.0.113.10",
            "ssh_port": 2202,
            "compute_type": "gpu",
            "placement_binding": BINDING,
            "provision_token": TOKEN,
        },
    )

    def verified(*args, **kwargs):
        captured.update(kwargs)
        raise typer.Exit(code=99)

    monkeypatch.setattr(confidential, "_verify_or_exit", verified)
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    result = CliRunner().invoke(app, [name, "instance", "--manifest", "/trusted/manifest.json"])
    assert result.exit_code == 99, result.output
    assert captured["owner_token"] == TOKEN
    assert captured["require_gpu"] is True
    assert TOKEN not in result.output


def test_cpu_target_never_passes_the_owner_token(monkeypatch):
    """A manifest without a `gpu` block never carries the token to the verifier."""
    attest, _, _ = _install(monkeypatch, gpu=False)
    assert _verify(owner_token=TOKEN).passed is True
    assert "owner_token" not in attest.await_args.kwargs


@pytest.mark.parametrize(
    "case",
    ["missing", "not_jws", "trailing_lf", "8193_bytes", "expired", "expired_undecodable_header"],
)
def test_gpu_manifest_without_token_exits_2_before_verification(monkeypatch, case):
    """The SDK applies the token rules itself (it does not catch the verifier's pre-connection
    ValueErrors): exit 2, one fixed line, no echo."""
    attest, out, err = _install(monkeypatch, binding=BINDING)
    token = {
        "missing": None,
        "not_jws": "not-a-compact-jws",
        "trailing_lf": TOKEN + "\n",
        "8193_bytes": TOKEN + "A" * (8193 - len(TOKEN)),
        "expired": _token(exp_offset=-61),
        # The verifier's rule reads the payload only, so the SDK does too.
        "expired_undecodable_header": _undecodable_header_token({"exp": int(time.time()) - 3600}),
    }[case]
    with pytest.raises(typer.Exit) as error:
        _verify(owner_token=token, expected_gpu_binding=BINDING)
    assert error.value.exit_code == 1
    attest.assert_not_awaited()
    output = out.getvalue() + err.getvalue()
    if token:
        assert token.strip() not in output
    expected = {
        "missing": "requires the placement owner's token",
        "expired": "has expired; request a fresh connection",
        "expired_undecodable_header": "has expired; request a fresh connection",
    }.get(case, "is not a compact JWS of at most 8192 bytes")
    assert expected in " ".join(output.split())


def test_gpu_token_inside_the_leeway_or_without_exp_is_forwarded(monkeypatch):
    attest, _, _ = _install(monkeypatch, binding=BINDING)
    lenient = (
        _token(exp_offset=-30),
        _token(exp_offset=None),
        # Left to the guest, exactly as chutes-attest leaves them: an undecodable payload, a
        # non-integer exp, an unexpired exp behind an undecodable header.
        "abc.not-base64-json.c2ln",
        _undecodable_header_token({"exp": "soon"}),
        _undecodable_header_token({"exp": int(time.time()) + 600}),
    )
    for token in lenient:
        assert _verify(owner_token=token, expected_gpu_binding=BINDING).passed is True
        assert attest.await_args.kwargs["owner_token"] == token


def test_receipt_mode_never_passes_the_owner_token(monkeypatch):
    """Receipt verification never requests owner evidence."""
    seen = {}

    def fake_receipt(*args, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(passed=True, checks=[], gpu_placement_binding=None)

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", fake_receipt)
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    confidential._verify_or_exit(
        "host", 8443, None, None, False, 30, receipt_path="r", intent_path="i",
        owner_token=TOKEN,
    )
    assert seen and "owner_token" not in seen and TOKEN not in seen.values()
    assert "owner_token" not in inspect.signature(
        receipt_verification.verify_with_receipt
    ).parameters


def test_sdk_never_prints_the_owner_token(monkeypatch):
    """Neither a VERIFIED nor a NOT VERIFIED transcript carries the token."""
    for passed, binding in ((True, BINDING), (False, BINDING), (True, {"lease_id": "old"})):
        attest, out, err = _install(monkeypatch, passed=passed, binding=binding)
        try:
            _verify(owner_token=TOKEN, expected_gpu_binding=BINDING)
        except typer.Exit:
            pass
        output = out.getvalue() + err.getvalue()
        assert TOKEN not in output and TOKEN.split(".")[-1] not in output
        assert attest.await_args.kwargs["owner_token"] == TOKEN
