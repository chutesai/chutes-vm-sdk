"""GCP TDX owner VMs on Google's ACPI-variant c3 hosts: the client evaluates every signed RTMR0
template (``gcp.rtmr0_template`` and ``gcp.rtmr0_alternatives``) at the endorsed build's CFV and
chutes-attest accepts exactly one. Real data: three stock c3-standard-4 boots
(``tests/fixtures/owner_vm_gcp_tdx/gcp-tdx-acpi-variants.json``).
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
from pathlib import Path

import pytest

from chutes.entrypoint import confidential
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_tdx as tdx
from owner_vm_support import (
    ACPI2_TEMPLATE,
    ACPI3_TEMPLATE,
    RTMR0_TEMPLATE,
    TDX_CFV,
    TDX_MRTD,
    Publisher,
    World,
    gcp_tdx_template_rtmr0,
    install_tdx_build,
    synthetic_tdvf,
    tdx_endorsement,
)

FIXTURES = Path(__file__).parent / "fixtures" / "owner_vm_gcp_tdx"
REAL = json.loads((FIXTURES / "gcp-tdx-acpi-variants.json").read_text())
BOOTS = REAL["boots"]
QUOTE_NOW = dt.datetime(2026, 10, 27, 1, tzinfo=dt.timezone.utc)
ENDORSED_AT = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)


def _admission(cfv: str, uefi: str = "53" * 48):
    build = fw.TdxBuild(uefi_sha384=uefi, endorsement_sha256="0" * 64, endorsed_at=ENDORSED_AT,
                        signer_not_after=ENDORSED_AT + dt.timedelta(days=3650), svn=2,
                        mrtds=((0, TDX_MRTD),), cfv_sha384=cfv)
    return fw.TdxAdmission(build, TDX_MRTD)


# --- the required chutes-attest -----------------------------------------------------------------------


def test_the_installed_chutes_attest_reads_rtmr0_alternatives():
    """The client bundle vms.chutes.ai serves pins a chutes-attest that keeps
    ``measurements.rtmr0_alternatives`` and accepts RTMR0 = one of them, exactly."""
    from chutes_attest.manifest import ExpectedMeasurements

    assert ovm.verifier_reads_rtmr0_alternatives()
    measurements = ExpectedMeasurements.model_validate(
        {"mrtd": "00" * 48, "rtmr0": "01" * 48, "rtmr1": "02" * 48, "rtmr2": "03" * 48,
         "rtmr3": "04" * 48, "rtmr0_alternatives": ["0a" * 48, "0b" * 48]})
    assert [measurements.rtmr0_match(value) for value in ("01" * 48, "0a" * 48, "0B" * 48, "0c" * 48)] == [0, 1, 2, None]
    for bad in (["0a" * 48] * 2, ["0a" * 47], ["*" * 96], ["0a" * 48] * 9, []):
        with pytest.raises(ValueError):
            ExpectedMeasurements.model_validate({"mrtd": "00" * 48, "rtmr0": "01" * 48, "rtmr1": "02" * 48,
                                                 "rtmr2": "03" * 48, "rtmr3": "04" * 48, "rtmr0_alternatives": bad})


# --- real hosts: base, acpi2 and acpi3 -----------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(BOOTS))
def test_each_real_hosts_quote_is_its_own_templates_value_at_its_cfv(name):
    boot = BOOTS[name]
    raw = (FIXTURES / boot["quote_file"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == boot["quote_sha256"]
    quote = tdx.verify_quote(tdx.parse_quote(raw), root_der=tdx.intel_root_der(), now=QUOTE_NOW)
    assert quote.body["rtmr0"].upper() == boot["rtmr0"]
    assert fw.evaluate_rtmr0_template(boot["template"], boot["cfv_sha384"]) == boot["rtmr0"]
    for other in set(BOOTS) - {name}:  # another host generation's template never gives this RTMR0
        assert fw.evaluate_rtmr0_template(BOOTS[other]["template"], boot["cfv_sha384"]) != boot["rtmr0"]
    # A variant moves only the three ACPI events.
    base = BOOTS["base"]["template"]
    assert boot["template"]["before_cfv"] == base["before_cfv"]
    assert len(boot["template"]["after_cfv"]) == len(base["after_cfv"])
    changed = [i for i, (a, b) in enumerate(zip(boot["template"]["after_cfv"], base["after_cfv"])) if a != b]
    assert len(changed) <= 3


@pytest.mark.parametrize("name, listed, expected", [
    ("base", ["acpi2", "acpi3"], 0),
    ("acpi2", ["acpi2", "acpi3"], 1),
    ("acpi3", ["acpi2", "acpi3"], 2),
    ("acpi2", ["acpi2"], 1),
    ("acpi3", ["acpi3"], 1),
    ("acpi2", ["acpi3"], None),  # its template is not listed: no accepted value
    ("acpi3", ["acpi2"], None),
    ("acpi2", [], None),
    ("acpi3", [], None),
    ("base", [], 0),
])
def test_a_real_variant_host_passes_only_when_its_template_is_listed(name, listed, expected):
    boot = BOOTS[name]
    templates = [BOOTS["base"]["template"], *(BOOTS[item]["template"] for item in listed)]
    selection = fw.select_rtmr0([_admission(boot["cfv_sha384"])], templates, boot["rtmr0"].lower())
    assert selection.matched == expected
    assert (boot["rtmr0"] in selection.values) is (expected is not None)


def test_the_real_templates_form_a_signed_block(tmp_path, monkeypatch):
    """What the catalog signs: the base template plus each variant's, exactly the predictor's shape."""
    publisher = Publisher(tmp_path, monkeypatch)
    entry = publisher.entry("gcp", "tdx", rtmr0_alternatives=[BOOTS["acpi2"]["template"], BOOTS["acpi3"]["template"]])
    entry["owner_vm"]["gcp"]["rtmr0_template"] = copy.deepcopy(BOOTS["base"]["template"])
    verified = rel.verify_entry(entry)
    assert [t["profile_id"] for t in verified.values["rtmr0_alternatives"]] == [
        "tdx-c3-standard-4-acpi2-pd1", "tdx-c3-standard-4-acpi3-pd1"]


# --- the catalog block ---------------------------------------------------------------------------------


@pytest.fixture
def publisher(tmp_path, monkeypatch):
    return Publisher(tmp_path, monkeypatch)


def _variant(n, profile="tdx-c3-standard-4-acpi{n}-pd1"):
    return {"profile_id": profile.format(n=n), "profile_sha256": f"{n:02x}" * 32, "before_cfv": "11" * 48,
            "after_cfv": ["22" * 48, f"{0x80 + n:02x}" * 48, "44" * 48]}


def test_a_base_only_block_verifies_with_the_base_values(publisher):
    entry = rel.verify_entry(publisher.entry("gcp", "tdx"))
    assert "rtmr0_alternatives" not in entry.block["gcp"]
    assert set(entry.values) == {"tee_type", "provider", "rtmr1", "rtmr2", "register_baseline", "td_identity",
                                 "rtmr0_template", "project_number"}


def test_up_to_eight_alternatives_are_signed_values(publisher):
    alternatives = [_variant(n) for n in range(2, 10)]
    entry = rel.verify_entry(publisher.entry("gcp", "tdx", rtmr0_alternatives=alternatives))
    assert len(entry.values["rtmr0_alternatives"]) == 8
    assert entry.values["rtmr0_alternatives"][0]["after_cfv"][1] == "82" * 48


@pytest.mark.parametrize("alternatives", [
    [_variant(n) for n in range(2, 11)],  # nine: over the bound
    [],  # an empty list
    [{**_variant(2), "after_cfv": ["22" * 48, "*" * 96, "44" * 48]}],  # a pattern, not exact hex
    [{**_variant(2), "after_cfv": ["22" * 48, "82" * 47, "44" * 48]}],  # 94 hex
    [{**_variant(2), "before_cfv": "11" * 47 + "1"}],
    [{**_variant(2), "extra": True}],  # not the template's key set
    [{k: v for k, v in _variant(2).items() if k != "profile_sha256"}],
    [_variant(2, "tdx-c3-standard-8-acpi{n}-pd1")],  # a variant of another profile
    [_variant(2, "tdx-c3-standard-4-pd1")],  # the base profile itself
    [_variant(2), _variant(2)],  # one variant twice
    [{**_variant(2), "after_cfv": list(RTMR0_TEMPLATE["after_cfv"])}],  # the base template's values
    [_variant(2), {**_variant(3), "after_cfv": _variant(2)["after_cfv"]}],  # two equal templates
    "tdx-c3-standard-4-acpi2-pd1",
])
def test_an_alternatives_list_that_is_not_exact_variants_is_refused(publisher, alternatives):
    entry = publisher.entry("gcp", "tdx", rtmr0_alternatives=[_variant(2)])
    entry["owner_vm"]["gcp"]["rtmr0_alternatives"] = alternatives
    with pytest.raises(rel.ReleaseRefusal) as caught:
        rel.verify_entry(entry)
    assert caught.value.code == "stage0_entry_invalid"


def test_a_gcp_snp_block_never_carries_alternatives(publisher):
    entry = publisher.entry("gcp", "sev-snp")
    entry["owner_vm"]["gcp"]["rtmr0_alternatives"] = [_variant(2)]
    with pytest.raises(rel.ReleaseRefusal):
        rel.verify_entry(entry)


def test_an_added_alternative_is_a_new_variant_to_approve(publisher, tmp_path, monkeypatch):
    """The alternatives are approved values: a catalog entry that adds an accepted RTMR0 is a new
    variant the owner approves with a boot-update (approval only, no disk change)."""
    base = rel.verify_entry(publisher.entry("gcp", "tdx"))
    widened = rel.verify_entry(publisher.entry("gcp", "tdx", rtmr0_alternatives=[ACPI2_TEMPLATE]))
    assert base.values != widened.values


# --- end to end: a variant host -------------------------------------------------------------------------


@pytest.fixture
def make_world(tmp_path, monkeypatch):
    worlds = []

    def make(rtmr0_alternatives=None, hardware_template=None):
        world = World(tmp_path / f"w{len(worlds)}", monkeypatch, backend="gcp", tee="tdx",
                      rtmr0_alternatives=rtmr0_alternatives)
        world.hw_tdx.update(mrtd=TDX_MRTD, rtmr0=gcp_tdx_template_rtmr0(template=hardware_template))
        blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=ENDORSED_AT,
                                             binary=synthetic_tdvf(TDX_CFV))
        install_tdx_build(fw.firmware_dir(), blob, binary, uefi)
        worlds.append(world)
        return world

    yield make
    for world in worlds:
        world.close()


def _claims(world):
    return [entry for entry in world.stage0.requests if entry == ("POST", "/owner-vm/v1/claim")]


@pytest.mark.parametrize("variant", [ACPI2_TEMPLATE, ACPI3_TEMPLATE])
def test_a_variant_host_unlocks_when_its_template_is_listed(make_world, variant):
    world = make_world(rtmr0_alternatives=[ACPI2_TEMPLATE, ACPI3_TEMPLATE], hardware_template=variant)
    assert world.client().run().kind == "unlocked"
    measurements = world.verifier.manifests[-1].measurements
    cfv = hashlib.sha384(TDX_CFV).hexdigest()
    assert measurements.rtmr0.upper() == fw.evaluate_rtmr0_template(RTMR0_TEMPLATE, cfv)
    assert measurements.rtmr0_alternatives == [fw.evaluate_rtmr0_template(t, cfv) for t in (ACPI2_TEMPLATE, ACPI3_TEMPLATE)]
    assert f"RTMR0: Google host ACPI variant {variant['profile_id']} (a signed alternative of the release)" in world.lines
    # A cold boot on the same host unlocks again (the persistent VM case the alternatives exist for).
    world.new_boot()
    assert world.client().run().kind == "unlocked"


@pytest.mark.parametrize("listed", [None, [ACPI2_TEMPLATE]])
def test_a_variant_host_is_refused_when_its_template_is_not_listed(make_world, listed):
    world = make_world(rtmr0_alternatives=listed, hardware_template=ACPI3_TEMPLATE)
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        world.client().run()
    assert caught.value.code == "evidence_failed" and "rtmr0" in caught.value.text
    assert _claims(world) == []


def test_a_base_host_unlocks_under_a_block_with_alternatives(make_world):
    world = make_world(rtmr0_alternatives=[ACPI2_TEMPLATE])
    assert world.client().run().kind == "unlocked"
    assert not any(line.startswith("RTMR0: Google host ACPI variant") for line in world.lines)


def test_a_base_only_block_unlocks_a_base_host_with_no_alternatives_in_the_manifest(make_world):
    world = make_world()
    assert world.client().run().kind == "unlocked"
    assert getattr(world.verifier.manifests[-1].measurements, "rtmr0_alternatives", None) is None


def test_a_variant_host_needs_a_chutes_attest_that_reads_alternatives(make_world, monkeypatch):
    """A chutes-attest that does not read ``rtmr0_alternatives`` drops them (it would refuse the
    host's RTMR0); the client names the requirement before any claim instead. A base host is
    unaffected."""
    monkeypatch.setattr(ovm, "verifier_reads_rtmr0_alternatives", lambda: False)
    world = make_world(rtmr0_alternatives=[ACPI2_TEMPLATE], hardware_template=ACPI2_TEMPLATE)
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        world.client().run()
    assert caught.value.code == "verifier_unsupported"
    assert confidential.CHUTES_ATTEST_INSTALL in caught.value.text
    assert caught.value.text.count("pip install") == 1
    assert _claims(world) == []
    base = make_world(rtmr0_alternatives=[ACPI2_TEMPLATE])
    assert base.client().run().kind == "unlocked"
