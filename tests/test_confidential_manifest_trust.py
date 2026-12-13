import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer

from chutes.entrypoint import confidential


@pytest.fixture
def manifest_file(tmp_path, monkeypatch):
    """A real manifest file: the SDK reads it once and verifies a private copy. Temporary
    copies go under tmp_path."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    path = tmp_path / "manifest.json"
    path.write_text('{"schema": "signed"}')
    return path


def test_auto_discovery_refuses_validator_manifest_as_unsigned_trust_root(
    monkeypatch,
):
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda _instance: {
            "host": "203.0.113.10",
            "manifest": {"schema_version": 1},
        },
    )
    with pytest.raises(typer.Exit) as exc:
        confidential._resolve_target(
            "server-1",
            None,
            8443,
            8444,
            22,
            None,
            None,
        )
    assert exc.value.exit_code == 1


def test_auto_discovery_accepts_explicit_user_manifest_path(monkeypatch):
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda _instance: {
            "host": "203.0.113.10",
            "manifest": {"schema_version": 1},
        },
    )
    target = confidential._resolve_target(
        "server-1",
        None,
        8443,
        8444,
        22,
        None,
        "/trusted/user/manifest.json",
    )
    assert target["manifest_path"] == "/trusted/user/manifest.json"


def test_direct_target_without_explicit_manifest_fails_before_verifier_import():
    with pytest.raises(typer.Exit) as exc:
        confidential._verify_or_exit(
            "203.0.113.10",
            8443,
            None,
            None,
            False,
            1,
        )
    assert exc.value.exit_code == 1


def test_explicit_manifest_without_cosign_signature_and_key_fails_closed():
    with pytest.raises(typer.Exit) as exc:
        confidential._verify_or_exit(
            "203.0.113.10",
            8443,
            "/trusted/user/manifest.json",
            None,
            False,
            1,
        )
    assert exc.value.exit_code == 1


def test_signed_manifest_is_verified_before_instance_attestation(monkeypatch, manifest_file):
    calls = []

    class Manifest:
        @classmethod
        def load(cls, path):
            calls.append(("load", path, Path(path).read_bytes()))
            return cls()

    async def verify_instance(**kwargs):
        calls.append(("attest", kwargs["manifest"]))
        return SimpleNamespace(
            passed=True,
            checks=[],
            tee_type="tdx",
            pinned_cert_pem="certificate",
        )

    def verify_signature(manifest, signature, key):
        calls.append(
            (
                "signature",
                manifest,
                signature,
                key,
                Path(manifest).read_bytes(),
                os.stat(manifest).st_mode & 0o777,
                os.stat(os.path.dirname(manifest)).st_mode & 0o777,
            )
        )

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, Manifest, None, verify_signature, None),
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *_args: None)

    result = confidential._verify_or_exit(
        "203.0.113.10",
        8443,
        str(manifest_file),
        None,
        False,
        1,
        "/trusted/manifest.sig",
        "/trusted/cosign.pub",
    )

    assert result.passed is True
    # cosign verifies a private copy (0700 directory, 0600 file) of the one read of the file,
    # and the parser reads exactly that copy.
    signed = manifest_file.read_bytes()
    copy = calls[0][1]
    assert calls[0] == (
        "signature",
        copy,
        "/trusted/manifest.sig",
        "/trusted/cosign.pub",
        signed,
        0o600,
        0o700,
    )
    assert copy != str(manifest_file)
    assert calls[1] == ("load", copy, signed)
    assert calls[2][0] == "attest"
    assert not os.path.exists(copy)


def test_manifest_is_read_once_for_signature_and_parse(monkeypatch, manifest_file):
    """A writer of the user's manifest path who swaps the file right after the signature check
    cannot get an unsigned manifest parsed: the signature check and the parser see the same bytes."""
    signed = manifest_file.read_bytes()
    parsed = []

    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            parsed.append(Path(path).read_bytes())
            return cls()

    def verify_signature(manifest, signature, key):
        assert Path(manifest).read_bytes() == signed
        manifest_file.write_text('{"schema": "unsigned swap"}')

    async def attest(**kwargs):
        return SimpleNamespace(passed=True, checks=[], tee_type="tdx", pinned_cert_pem="c")

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (attest, Manifest, None, verify_signature, None),
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *_args: None)
    confidential._verify_or_exit(
        "203.0.113.10", 8443, str(manifest_file), None, False, 1, "m.sig", "k.pub"
    )
    assert parsed == [signed]
    # A missing or oversized manifest is an input error before the verifier is called.
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "203.0.113.10", 8443, str(manifest_file) + ".missing", None, False, 1,
            "m.sig", "k.pub",
        )
    assert error.value.exit_code == 1
    manifest_file.write_bytes(b" " * (confidential.MAX_MANIFEST_BYTES + 1))
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "203.0.113.10", 8443, str(manifest_file), None, False, 1, "m.sig", "k.pub"
        )
    assert error.value.exit_code == 1


def test_direct_gpu_token_can_only_tighten_attestation_requirements():
    import jwt
    binding = dict(server_id='s', config_id='c', lease_id='l', lease_generation=1,
                   host_boot_generation=1, process_incarnation='p', cert_spki_sha256='a'*64)
    token = jwt.encode({'placement_binding': binding}, 'untrusted-test-key', algorithm='HS256')
    target = confidential._resolve_target(None, '203.0.113.10', 8443, 8444, 2202,
                                          token, '/trusted/manifest.json')
    assert target['placement_binding'] == binding
    assert target['compute_type'] == 'gpu'


def test_gpu_discovery_cannot_use_a_cpu_only_signed_manifest(monkeypatch, manifest_file):
    from io import StringIO
    from unittest.mock import AsyncMock

    from rich.console import Console

    stream = StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    class Manifest:
        gpu = None
        @classmethod
        def load(cls, path):
            return cls()
    attest = AsyncMock()
    monkeypatch.setattr(confidential, '_require_verifier',
        lambda: (attest, Manifest, None, lambda *args: None, None))
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit('203.0.113.10', 8443, str(manifest_file), None, False, 1,
                                     'signature', 'trusted-key', require_gpu=True)
    assert error.value.exit_code == 1
    assert "explicitly signed GPU measurement manifest" in stream.getvalue()
    attest.assert_not_awaited()


def test_verified_gpu_binding_must_match_discovery_before_provisioning(monkeypatch, manifest_file):
    import time

    import jwt

    class Manifest:
        gpu = object()
        @classmethod
        def load(cls, path):
            return cls()
    seen = {}

    async def attest(**kwargs):
        seen.update(kwargs)
        return SimpleNamespace(passed=True, checks=[], gpu_placement_binding={'lease_id': 'old'})
    monkeypatch.setattr(confidential, '_require_verifier',
        lambda: (attest, Manifest, None, lambda *args: None, None))
    monkeypatch.setattr(confidential, '_render_verification', lambda *args: None)
    token = jwt.encode({'exp': int(time.time()) + 600}, 'untrusted-test-key', algorithm='HS256')
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit('203.0.113.10', 8443, str(manifest_file), None, False, 1,
            'signature', 'trusted-key', expected_gpu_binding={'lease_id': 'current'},
            owner_token=token)
    assert error.value.exit_code == 10
    assert seen['owner_token'] == token


def test_verifier_unavailable_is_could_not_complete_exit_2(monkeypatch, manifest_file):
    """A verifier without a verdict (stale Intel collateral, unaudited dcap-qvl, unreachable
    collateral service) escaping verify_instance is the fixed "verification could not complete"
    line and exit 2, never a traceback and never a verdict."""
    import sys
    from io import StringIO
    from types import ModuleType

    from rich.console import Console

    class VerifierUnavailable(RuntimeError):
        pass

    package = ModuleType("chutes_attest")
    package.__path__ = []
    tdx_verify = ModuleType("chutes_attest.tdx_verify")
    tdx_verify.VerifierUnavailable = VerifierUnavailable
    monkeypatch.setitem(sys.modules, "chutes_attest", package)
    monkeypatch.setitem(sys.modules, "chutes_attest.tdx_verify", tdx_verify)

    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            return cls()

    async def verify_instance(**kwargs):
        raise VerifierUnavailable("stale TDX collateral (next_update passed)")

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, Manifest, None, lambda *args: None, None),
    )
    rendered = []
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: rendered.append(args))
    stream = StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "203.0.113.10", 8443, str(manifest_file), None, False, 1, "signature", "trusted-key"
        )
    assert error.value.exit_code == 1
    output = stream.getvalue()
    assert "verification could not complete" in output
    assert "Traceback" not in output
    assert rendered == []

    # Any other exception is not re-labelled as "no verdict".
    async def broken(**kwargs):
        raise KeyError("unexpected")

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (broken, Manifest, None, lambda *args: None, None),
    )
    with pytest.raises(KeyError):
        confidential._verify_or_exit(
            "203.0.113.10", 8443, str(manifest_file), None, False, 1, "signature", "trusted-key"
        )
