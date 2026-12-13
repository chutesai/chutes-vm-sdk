"""AMD Siena (SNP policy module 3): an SEV-SNP manifest or receipt that pins Siena or names module
version 3 is refused under a chutes-attest older than 0.5.0 before any connection (exit 2), on the
file-based, owner-VM and receipt paths; a Turin pin naming no module version keeps the 0.4.0 floor.
"""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import typer
from rich.console import Console
from runtime_statement_support import attest_fixture  # noqa: F401 - a fixture

from chutes.entrypoint import confidential, owner_vm, receipt_verification

GENOA_TCB = {"bootloader": 9, "tee": 0, "snp": 23, "microcode": 72}
FLOOR_TEXT = "below the 0.5.0 floor of SNP policy module 3 (AMD Siena)"


def _snp_document(processor_model="Siena", **snp):
    return {
        "image": "synthetic-snp",
        "image_version": "1.0.0",
        "provider": "bare-metal",
        "tee_type": "sev-snp",
        "snp": {
            "measurement": "AB" * 48,
            "policy": 0x30000,
            "processor_model": processor_model,
            "min_tcb": dict(GENOA_TCB),
            "expected_vmpl": 0,
            **snp,
        },
    }


def _manifest_class(**snp):
    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            manifest = cls()
            manifest.tee_type = "sev-snp"
            manifest.provider = "bare-metal"
            manifest.snp = SimpleNamespace(vtpm_pcrs=None, **snp)
            manifest.gcp_tdx = None
            return manifest

    return Manifest


def _install(monkeypatch, manifest_class, verify_instance, version):
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, manifest_class, None, lambda *args: None, None),
    )
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: version)


def _verify(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}")
    return confidential._verify_or_exit(
        "203.0.113.10", 8443, str(manifest), None, False, 1, "/trusted/manifest.sig",
        "/trusted/cosign.pub",
    )


def _stderr(monkeypatch):
    err = StringIO()
    monkeypatch.setattr(confidential, "console", Console(file=StringIO(), width=400))
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=400)
    )
    return err


def test_the_module_3_floor_is_0_5_0_and_the_others_are_unchanged():
    assert confidential.SNP_V3_ATTEST_MIN_VERSION == (0, 5, 0)
    assert confidential.SNP_ATTEST_MIN_VERSION == (0, 4, 0)
    assert confidential.GCP_TDX_ATTEST_MIN_VERSION == (0, 6, 0)
    assert confidential.GCP_TDX_MARKER_ATTEST_MIN_VERSION == (0, 3, 0)


@pytest.mark.parametrize(
    "snp,module,floor",
    [
        ({"processor_model": "Siena"}, 3, (0, 5, 0)),
        ({"processor_model": "Siena", "policy_module_version": 3}, 3, (0, 5, 0)),
        ({"processor_model": "Genoa", "policy_module_version": 3}, 3, (0, 5, 0)),
        ({"processor_model": "Turin", "policy_module_version": 3}, 3, (0, 5, 0)),
        # A later module keeps the newest floor this client knows; the verifier refuses the rest.
        ({"processor_model": "Milan", "policy_module_version": 4}, 4, (0, 5, 0)),
        ({"processor_model": "Turin"}, 2, (0, 4, 0)),
        ({"processor_model": "Genoa", "policy_module_version": 2}, 2, (0, 4, 0)),
        ({"processor_model": "Genoa"}, 1, None),
        ({"processor_model": "siena"}, 1, None),
        ({"processor_model": "Genoa", "policy_module_version": "3"}, 1, None),
    ],
)
def test_the_module_a_pin_needs_follows_its_model_and_served_version(snp, module, floor):
    for source in (snp, SimpleNamespace(**{"policy_module_version": None, **snp})):
        assert confidential.snp_policy_module(source) == module
        assert confidential.snp_policy_module_2(source) is (module >= 2)
        found = confidential.snp_attest_floor(source)
        assert (found[1] if found else None) == floor


@pytest.mark.parametrize(
    "snp",
    [
        {"processor_model": "Siena"},
        {"processor_model": "Siena", "policy_module_version": 3},
        {"processor_model": "Genoa", "policy_module_version": 3},
    ],
)
@pytest.mark.parametrize("version", ["0.4.0", "0.4.0+test.1", "0.3.0", "0.5.0rc1", None])
def test_a_module_3_snp_manifest_refuses_an_older_verifier_before_any_connection(
    monkeypatch, tmp_path, snp, version
):
    verify_instance = AsyncMock()
    _install(monkeypatch, _manifest_class(**snp), verify_instance, version)
    err = _stderr(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(tmp_path)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    output = " ".join(err.getvalue().split())
    assert FLOOR_TEXT in output
    assert f"cannot verify an AMD {snp['processor_model']} pin under it" in output


@pytest.mark.parametrize("version", ["0.5.0", "0.5.0+test.1", "0.5.1", "1.0.0"])
def test_a_module_3_snp_manifest_verifies_under_0_5_0(monkeypatch, tmp_path, version):
    passing = SimpleNamespace(
        passed=True, checks=[], quote=None, pinned_cert_pem="certificate", tee_type="sev-snp"
    )
    verify_instance = AsyncMock(return_value=passing)
    _install(
        monkeypatch,
        _manifest_class(processor_model="Siena", policy_module_version=3),
        verify_instance,
        version,
    )
    _stderr(monkeypatch)
    assert _verify(tmp_path).passed is True
    verify_instance.assert_awaited_once()


def test_an_older_verifier_that_cannot_load_a_module_3_manifest_names_the_0_5_0_floor(
    monkeypatch, tmp_path
):
    import json

    class Refusing:
        @classmethod
        def load(cls, path):
            raise ValueError("not loadable")

    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(_snp_document("Siena", policy_module_version=3)))
    _install(monkeypatch, Refusing, AsyncMock(), "0.4.0")
    err = _stderr(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "203.0.113.10", 8443, str(manifest), None, False, 1, "/trusted/manifest.sig",
            "/trusted/cosign.pub",
        )
    assert error.value.exit_code == 1
    output = " ".join(err.getvalue().split())
    assert "This SEV-SNP manifest needs SNP policy module 3 (an AMD Siena pin" in output
    assert "it needs >= 0.5.0" in output


def test_an_owner_vm_siena_pin_refuses_an_older_verifier(monkeypatch, attest):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.4.0")
    with pytest.raises(owner_vm.OwnerVmRefusal) as refused:
        owner_vm.manifest_object(_snp_document("Siena"))
    assert refused.value.code == "verifier_unsupported"
    assert FLOOR_TEXT in refused.value.text
    assert refused.value.text.endswith("install chutes-attest 0.5.0 or later")
    # A Turin pin naming no module version keeps the 0.4.0 floor and its text.
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    turin = _snp_document(
        "Turin", min_tcb={"fmc": 1, "bootloader": 9, "tee": 2, "snp": 5, "microcode": 81}
    )
    with pytest.raises(owner_vm.OwnerVmRefusal) as refused:
        owner_vm.manifest_object(turin)
    assert refused.value.text.endswith("install chutes-attest 0.4.0 or later")


SIENA_ROW = {"role": "chute", "name": "siena", **_snp_document("Siena")["snp"]}
GENOA_ROW = {"role": "chute", "name": "genoa", **_snp_document("Genoa")["snp"]}
MILAN_ROW = {"role": "chute", "name": "milan", **_snp_document("Milan")["snp"]}
TDX_ROW = {"role": "chute", "name": "tdx", "measurements": {"mrtd": "AA" * 48}}


@pytest.mark.parametrize(
    "rows",
    [
        (SIENA_ROW,),
        ({"role": "chute", "measurements": _snp_document("Siena")["snp"]},),
        # From SNP policy module 3 a Genoa pin's report CPUID must name Genoa (a Siena chip
        # chains to the same root); a receipt names no module version, so the model decides.
        (GENOA_ROW,),
        ({**GENOA_ROW, "policy_module_version": 2},),
        (TDX_ROW, GENOA_ROW),
    ],
)
@pytest.mark.parametrize("version,refused", [("0.4.0", True), ("0.3.0", True), ("0.5.0", False)])
def test_a_receipt_with_a_siena_or_genoa_pin_names_the_0_5_0_floor(
    monkeypatch, rows, version, refused
):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: version)
    problem = receipt_verification.receipt_snp_floor_problem({"expected_measurements": list(rows)})
    assert (problem is not None) is refused
    if refused:
        assert FLOOR_TEXT in problem
        model = (rows[-1].get("measurements") or rows[-1])["processor_model"]
        assert f"cannot verify an AMD {model} pin under it" in problem
        if model == "Genoa":
            assert "an AMD Genoa pin's report CPUID must name Genoa" in problem


def test_a_receipt_names_its_highest_floor(monkeypatch):
    """A receipt with a Turin and a Genoa pin under 0.3.0 names the 0.5.0 floor in either order,
    not the 0.4.0 one an upgrade would then outgrow."""
    turin = {
        "role": "chute",
        "name": "turin",
        **_snp_document(
            "Turin", min_tcb={"fmc": 1, "bootloader": 9, "tee": 2, "snp": 5, "microcode": 81}
        )["snp"],
    }
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    for rows in ((turin, GENOA_ROW), (GENOA_ROW, turin)):
        problem = receipt_verification.receipt_snp_floor_problem(
            {"expected_measurements": list(rows)}
        )
        assert problem is not None and FLOOR_TEXT in problem, problem


@pytest.mark.parametrize("rows", [(MILAN_ROW,), (TDX_ROW,), ()])
def test_a_receipt_with_only_milan_or_tdx_pins_keeps_its_floor(monkeypatch, rows):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    assert (
        receipt_verification.receipt_snp_floor_problem({"expected_measurements": list(rows)})
        is None
    )


def test_the_installed_chutes_attest_applies_module_3_and_loads_a_siena_pin(attest):
    """The installed chutes-attest is 0.5.0 or later, applies SNP policy module 3, maps Siena to
    the Genoa KDS product and loads a Siena pin with the four family-19h min_tcb keys."""
    from chutes_attest.snp_policy import SNP_POLICY_MODULE_VERSION, kds_product_name

    assert confidential._verifier_version_ok(
        attest.version, confidential.SNP_V3_ATTEST_MIN_VERSION
    )
    assert SNP_POLICY_MODULE_VERSION == 3
    assert kds_product_name("Siena") == "Genoa"
    for document in (
        _snp_document("Siena", policy_module_version=3),
        _snp_document("Genoa", policy_module_version=3),
    ):
        manifest = owner_vm.manifest_object(document)
        assert confidential.snp_policy_module(manifest.snp) == 3
        assert confidential.snp_attest_floor_problem(manifest.snp) is None
    with pytest.raises(owner_vm.OwnerVmRefusal) as refused:
        owner_vm.manifest_object(_snp_document("Siena", min_tcb={"fmc": 0, **GENOA_TCB}))
    assert refused.value.code == "stage0_entry_invalid"
