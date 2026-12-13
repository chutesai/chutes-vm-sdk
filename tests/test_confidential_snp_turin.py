"""AMD Turin (SNP policy module 2): an SEV-SNP manifest or receipt that pins Turin or names module
version 2 is refused under a chutes-attest older than 0.4.0 before any connection (exit 2), on the
file-based, owner-VM and receipt paths; Genoa, Milan and TDX manifests keep their floors. The
pairing tests load the installed chutes-attest, which must be 0.4.0 or later.
"""

import json
from io import StringIO
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import typer
from rich.console import Console
from runtime_statement_support import attest_fixture  # noqa: F401 - a fixture

from chutes.entrypoint import confidential, owner_vm, receipt_verification

GENOA_TCB = {"bootloader": 9, "tee": 0, "snp": 23, "microcode": 72}
TURIN_TCB = {"fmc": 1, "bootloader": 9, "tee": 2, "snp": 5, "microcode": 81}
FLOOR_TEXT = "below the 0.4.0 floor of SNP policy module 2 (AMD Turin)"
HINT_TEXT = "This SEV-SNP manifest needs SNP policy module 2"


def _snp_document(processor_model="Genoa", min_tcb=None, **snp):
    return {
        "image": "synthetic-snp",
        "image_version": "1.0.0",
        "provider": "bare-metal",
        "tee_type": "sev-snp",
        "snp": {
            "measurement": "AB" * 48,
            "policy": 0x30000,
            "processor_model": processor_model,
            "min_tcb": dict(min_tcb or (TURIN_TCB if processor_model == "Turin" else GENOA_TCB)),
            "expected_vmpl": 0,
            **snp,
        },
    }


def _manifest_class(tee_type="sev-snp", **snp):
    class Manifest:
        gpu = None

        @classmethod
        def load(cls, path):
            manifest = cls()
            manifest.tee_type = tee_type
            manifest.provider = "bare-metal"
            manifest.snp = SimpleNamespace(vtpm_pcrs=None, **snp) if tee_type == "sev-snp" else None
            manifest.gcp_tdx = None
            return manifest

    return Manifest


def _refusing_manifest_class(message):
    class Manifest:
        @classmethod
        def load(cls, path):
            raise ValueError(message)

    return Manifest


@pytest.fixture
def manifest_file(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    return path


def _install(monkeypatch, manifest_class, verify_instance, version):
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, manifest_class, None, lambda *args: None, None),
    )
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: version)


def _consoles(monkeypatch):
    out, err = StringIO(), StringIO()
    monkeypatch.setattr(confidential, "console", Console(file=out, color_system=None, width=400))
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, color_system=None, width=400)
    )
    return out, err


def _passing(tee_type="sev-snp"):
    return SimpleNamespace(
        passed=True, checks=[], quote=None, pinned_cert_pem="certificate", tee_type=tee_type
    )


def _verify(manifest_file):
    return confidential._verify_or_exit(
        "203.0.113.10",
        8443,
        str(manifest_file),
        None,
        False,
        1,
        "/trusted/manifest.sig",
        "/trusted/cosign.pub",
    )


# --- the floor and its trigger --------------------------------------------------------------------


def test_the_snp_floor_is_0_4_0_beside_the_other_floors():
    assert confidential.SNP_ATTEST_MIN_VERSION == (0, 4, 0)
    assert confidential.ATTEST_MIN_VERSION == (0, 2, 0)
    assert confidential.GCP_TDX_ATTEST_MIN_VERSION == (0, 6, 0)
    assert confidential.GCP_TDX_MARKER_ATTEST_MIN_VERSION == (0, 3, 0)


@pytest.mark.parametrize(
    "snp,needed",
    [
        ({"processor_model": "Turin"}, True),
        ({"processor_model": "Turin", "policy_module_version": 2}, True),
        ({"processor_model": "Genoa", "policy_module_version": 2}, True),
        ({"processor_model": "Milan", "policy_module_version": 3}, True),
        ({"processor_model": "Genoa"}, False),
        ({"processor_model": "Milan", "policy_module_version": None}, False),
        ({"processor_model": "Genoa", "policy_module_version": 1}, False),
        # Not an integer: the verifier's own grammar refuses it.
        ({"processor_model": "Genoa", "policy_module_version": True}, False),
        ({"processor_model": "Genoa", "policy_module_version": "2"}, False),
        ({"processor_model": "turin"}, False),
    ],
)
def test_snp_policy_module_2_names_a_turin_pin_or_a_module_2_manifest(snp, needed):
    assert confidential.snp_policy_module_2(snp) is needed
    assert confidential.snp_policy_module_2(SimpleNamespace(**snp)) is needed


# --- the file-based path (`chutes connect`, `chutes ssh`, `chutes vm connect`) --------------------


@pytest.mark.parametrize(
    "snp",
    [
        {"processor_model": "Turin", "policy_module_version": 2},
        {"processor_model": "Turin"},
        {"processor_model": "Genoa", "policy_module_version": 2},
        {"processor_model": "Milan", "policy_module_version": 2},
    ],
)
@pytest.mark.parametrize(
    "version", ["0.3.0", "0.3.0+test.1", "0.2.0", "0.4.0rc1", "0.4.0.dev1", None, "0.4"]
)
def test_a_module_2_snp_manifest_refuses_an_older_verifier_before_any_connection(
    monkeypatch, manifest_file, snp, version
):
    verify_instance = AsyncMock()
    _install(monkeypatch, _manifest_class(**snp), verify_instance, version)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    output = " ".join(err.getvalue().split())
    assert FLOOR_TEXT in output
    assert "not published on PyPI" in output


@pytest.mark.parametrize("tee_type", ["snp", "amd-snp", " SEV-SNP "])
def test_every_snp_tee_type_alias_is_floored(monkeypatch, manifest_file, tee_type):
    verify_instance = AsyncMock()
    manifest_class = _manifest_class("sev-snp", processor_model="Turin")
    original = manifest_class.load

    def load(path):
        manifest = original(path)
        manifest.tee_type = tee_type
        return manifest

    monkeypatch.setattr(manifest_class, "load", staticmethod(load))
    _install(monkeypatch, manifest_class, verify_instance, "0.3.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    assert FLOOR_TEXT in " ".join(err.getvalue().split())


@pytest.mark.parametrize("version", ["0.4.0", "0.4.0+test.1", "0.4.1", "0.10.0", "1.0.0"])
@pytest.mark.parametrize(
    "snp",
    [
        {"processor_model": "Turin", "policy_module_version": 2},
        {"processor_model": "Genoa", "policy_module_version": 2},
    ],
)
def test_a_module_2_snp_manifest_verifies_under_0_4_0(monkeypatch, manifest_file, version, snp):
    verify_instance = AsyncMock(return_value=_passing())
    _install(monkeypatch, _manifest_class(**snp), verify_instance, version)
    _consoles(monkeypatch)
    assert _verify(manifest_file).passed is True
    verify_instance.assert_awaited_once()


@pytest.mark.parametrize(
    "tee_type,snp",
    [
        ("sev-snp", {"processor_model": "Genoa"}),
        ("sev-snp", {"processor_model": "Milan", "policy_module_version": None}),
        ("sev-snp", {"processor_model": "Genoa", "policy_module_version": 1}),
        ("tdx", {}),
    ],
)
def test_genoa_milan_without_module_2_and_tdx_keep_their_floor(
    monkeypatch, manifest_file, tee_type, snp
):
    verify_instance = AsyncMock(return_value=_passing(tee_type))
    _install(monkeypatch, _manifest_class(tee_type, **snp), verify_instance, "0.3.0")
    _consoles(monkeypatch)
    assert _verify(manifest_file).passed is True
    verify_instance.assert_awaited_once()


def test_a_turin_manifest_an_older_verifier_cannot_load_names_the_0_4_0_floor(
    monkeypatch, manifest_file
):
    """chutes-attest 0.3.0's grammar refuses Turin's five min_tcb keys at load: the refusal
    says the manifest needs 0.4.0 (exit 2, nothing contacted)."""
    manifest_file.write_text(json.dumps(_snp_document("Turin", policy_module_version=2)))
    verify_instance = AsyncMock()
    refusal = "min_tcb keys must be exactly lowercase {bootloader,tee,snp,microcode}"
    _install(monkeypatch, _refusing_manifest_class(refusal), verify_instance, "0.3.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    verify_instance.assert_not_awaited()
    output = " ".join(err.getvalue().split())
    assert "not valid for chutes-attest 0.3.0" in output and refusal in output
    assert HINT_TEXT in output and "it needs >= 0.4.0" in output
    assert output.count("not published on PyPI") == 1
    # Below 0.3.0 the GCP TDX hint (shown for any manifest that does not load) joins it: each
    # hint once, the help once.
    _install(monkeypatch, _refusing_manifest_class(refusal), verify_instance, "0.2.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit):
        _verify(manifest_file)
    output = " ".join(err.getvalue().split())
    assert HINT_TEXT in output and "the GCP TDX connect path needs >= 0.6.0" in output
    assert output.count("not published on PyPI") == 1


@pytest.mark.parametrize("tee_type", ["sev-snp", "snp", "amd-snp"])
def test_a_genoa_module_2_manifest_an_older_verifier_cannot_load_names_the_floor(
    monkeypatch, manifest_file, tee_type
):
    manifest_file.write_text(
        json.dumps({**_snp_document("Genoa", policy_module_version=2), "tee_type": tee_type})
    )
    _install(monkeypatch, _refusing_manifest_class("not loadable"), AsyncMock(), "0.3.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    assert HINT_TEXT in " ".join(err.getvalue().split())


@pytest.mark.parametrize(
    "document,version",
    [
        (_snp_document("Turin"), "0.4.0"),
        (_snp_document("Genoa"), "0.3.0"),
        ({**_snp_document("Turin"), "tee_type": "tdx"}, "0.3.0"),
        ("not json", "0.3.0"),
        # Nested past the JSON parser's recursion limit: no hint, still exit 2.
        ("[" * 100000 + "]" * 100000, "0.3.0"),
    ],
)
def test_the_load_refusal_names_the_snp_floor_only_when_it_applies(
    monkeypatch, manifest_file, document, version
):
    manifest_file.write_text(document if isinstance(document, str) else json.dumps(document))
    _install(monkeypatch, _refusing_manifest_class("not loadable"), AsyncMock(), version)
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        _verify(manifest_file)
    assert error.value.exit_code == 1
    output = " ".join(err.getvalue().split())
    assert HINT_TEXT not in output
    assert "not published on PyPI" not in output


# --- the owner-VM path ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        _snp_document("Turin"),
        _snp_document("Genoa", policy_module_version=2),
        {**_snp_document("Turin"), "tee_type": "amd-snp"},
    ],
)
def test_an_owner_vm_module_2_pin_refuses_an_older_verifier(monkeypatch, attest, document):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    with pytest.raises(owner_vm.OwnerVmRefusal) as refused:
        owner_vm.manifest_object(document)
    assert refused.value.code == "verifier_unsupported"
    assert FLOOR_TEXT in refused.value.text
    assert refused.value.text.endswith("install chutes-attest 0.4.0 or later")


def test_an_owner_vm_genoa_pin_without_module_2_keeps_its_floor(monkeypatch, attest):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    manifest = owner_vm.manifest_object(_snp_document("Genoa"))
    assert manifest.snp.processor_model == "Genoa"


# --- receipt mode ---------------------------------------------------------------------------------


def _receipt_document(*rows):
    return {"expected_measurements": list(rows)}


TDX_ROW = {"role": "chute", "name": "tdx", "measurements": {"mrtd": "AA" * 48}}
TURIN_ROW = {"role": "chute", "name": "turin", **_snp_document("Turin")["snp"]}
NESTED_TURIN_ROW = {"role": "chute", "name": "turin", "measurements": _snp_document("Turin")["snp"]}


@pytest.mark.parametrize(
    "rows,refused",
    [
        ((TURIN_ROW,), True),
        ((NESTED_TURIN_ROW,), True),
        ((TDX_ROW, TURIN_ROW), True),
        # measurement_manifest keeps no module version: a receipt row's is not read.
        (({"role": "chute", "processor_model": "Milan", "policy_module_version": 3},), False),
        ((TDX_ROW,), False),
        ((), False),
        # A Genoa row needs 0.5.0 under SNP policy module 3: tests/test_confidential_snp_siena.py.
    ],
)
def test_a_receipt_with_a_turin_pin_names_the_floor_under_an_older_verifier(
    monkeypatch, rows, refused
):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    problem = receipt_verification.receipt_snp_floor_problem(_receipt_document(*rows))
    assert (problem is not None) is refused
    if refused:
        assert FLOOR_TEXT in problem
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.4.0")
    assert receipt_verification.receipt_snp_floor_problem(_receipt_document(*rows)) is None


def test_a_receipt_mapping_is_scanned_as_chutes_attest_accepts_it(monkeypatch, attest):
    from chutes_attest import intent, receipt, runtime_verifier

    verify_instance_v2 = AsyncMock()
    monkeypatch.setattr(
        receipt, "load_receipt", lambda path: {"document": _receipt_document(TURIN_ROW)}
    )
    monkeypatch.setattr(intent, "load_intent", lambda path: SimpleNamespace())
    monkeypatch.setattr(runtime_verifier, "verify_instance_v2", verify_instance_v2)
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    with pytest.raises(ValueError, match="below the 0.4.0 floor"):
        receipt_verification.verify_with_receipt(
            "203.0.113.10", 8443, receipt_path="receipt.json", intent_path="intent.json",
            receipt_key="receipt.pub", provenance_key="prov.pub", l0_publisher_keys="l0.json",
        )
    verify_instance_v2.assert_not_awaited()


@pytest.mark.parametrize(
    "document",
    [
        None,
        [],
        {"expected_measurements": "x"},
        {},
        # A malformed (non-string) model is the verifier's refusal, not the floor's.
        {"expected_measurements": [{"processor_model": ["Turin"]}]},
        {"expected_measurements": [{"measurements": {"processor_model": {"Genoa": 1}}}]},
    ],
)
def test_a_malformed_receipt_document_is_left_to_chutes_attest(monkeypatch, document):
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    assert receipt_verification.receipt_snp_floor_problem(document) is None


def test_receipt_mode_refuses_a_turin_receipt_before_any_connection(monkeypatch, attest):
    """``chutes connect --receipt`` under chutes-attest 0.3.0: the receipt's Turin pin is
    refused after the receipt loads and before verify_instance_v2 contacts the instance."""
    from chutes_attest import intent, receipt, runtime_verifier

    verify_instance_v2 = AsyncMock()
    monkeypatch.setattr(
        receipt, "load_receipt",
        lambda path: SimpleNamespace(document=_receipt_document(TDX_ROW, TURIN_ROW)),
    )
    monkeypatch.setattr(intent, "load_intent", lambda path: SimpleNamespace())
    monkeypatch.setattr(runtime_verifier, "verify_instance_v2", verify_instance_v2)
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.3.0")
    _, err = _consoles(monkeypatch)
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "203.0.113.10", 8443, None, None, False, 30, receipt_path="receipt.json",
            intent_path="intent.json", receipt_key="receipt.pub", provenance_key="prov.pub",
            l0_publisher_keys="l0.json",
        )
    assert error.value.exit_code == 1
    verify_instance_v2.assert_not_awaited()
    output = " ".join(err.getvalue().split())
    assert "receipt verification could not complete" in output and FLOOR_TEXT in output
    # Under 0.4.0 the same receipt reaches chutes-attest's receipt verification.
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: "0.4.0")
    verify_instance_v2.return_value = SimpleNamespace(
        passed=True, gpu_placement_binding=None, checks=[]
    )
    monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
    confidential._verify_or_exit(
        "203.0.113.10", 8443, None, None, False, 30, receipt_path="receipt.json",
        intent_path="intent.json", receipt_key="receipt.pub", provenance_key="prov.pub",
        l0_publisher_keys="l0.json",
    )
    verify_instance_v2.assert_awaited_once()


# --- the pairing with chutes-attest 0.4.0 ---------------------------------------------------------


def test_the_installed_chutes_attest_meets_the_snp_floor_and_loads_a_turin_pin(attest):
    """The installed chutes-attest is the one this client pairs with: 0.4.0 or later, it
    loads a Turin pin (five min_tcb keys) and applies SNP policy module 3, which keeps module 2's
    Turin rules."""
    from chutes_attest.snp_policy import SNP_POLICY_MODULE_VERSION

    assert confidential._verifier_version_ok(attest.version, confidential.SNP_ATTEST_MIN_VERSION)
    assert confidential._installed_verifier_version() == attest.version
    assert SNP_POLICY_MODULE_VERSION == 3
    for document in (
        _snp_document("Turin", policy_module_version=2),
        _snp_document("Genoa", policy_module_version=2),
    ):
        manifest = owner_vm.manifest_object(document)
        assert confidential.snp_policy_module_2(manifest.snp) is True
        assert confidential.snp_attest_floor_problem(manifest.snp) is None
    assert set(owner_vm.manifest_object(_snp_document("Turin")).snp.min_tcb) == set(TURIN_TCB)
    # A Turin pin in the family-19h grammar is the verifier's refusal, not the floor's.
    with pytest.raises(owner_vm.OwnerVmRefusal) as refused:
        owner_vm.manifest_object(_snp_document("Turin", min_tcb=GENOA_TCB))
    assert refused.value.code == "stage0_entry_invalid"
    assert "fmc" in refused.value.text
