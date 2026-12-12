"""The v2 stage-0 catalog entry for data volumes (features, ``data_volumes``, GCP TDX
``data_volume_rtmr0`` of one template per count, and the attached-later and detached
alternatives), the owner-approved values, the TDX templates by attached-volume count, and real
pd2, attached-later and detached RTMR0 values seen on Google hosts."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest

from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_release as rel
from owner_vm_support import ACPI2_TEMPLATE, ACPI3_TEMPLATE, RTMR0_TEMPLATE, Publisher
from owner_vm_volume_support import (
    FIXTURES,
    LAYOUT_VECTORS,
    PD1_DETACHED_TEMPLATE,
    PD2_ACPI4_ATTACHED_TEMPLATE,
    PD2_ACPI4_TEMPLATE,
    PD2_ATTACHED_TEMPLATE,
    PD2_TEMPLATE,
)

REAL = json.loads((FIXTURES / "gcp-tdx-pd2.json").read_text())
ACPI4 = json.loads((FIXTURES / "gcp-tdx-acpi4-layouts.json").read_text())


@pytest.fixture
def publisher(tmp_path, monkeypatch):
    return Publisher(tmp_path, monkeypatch)


def refused(entry):
    with pytest.raises(rel.ReleaseRefusal) as caught:
        rel.verify_entry(entry)
    assert caught.value.code == "stage0_entry_invalid"
    return caught.value


# --- the v2 block -------------------------------------------------------------------------------------


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_a_v2_gcp_entry_verifies_and_takes_data_volumes(publisher, tee):
    entry = rel.verify_entry(publisher.entry("gcp", tee, data_volumes=True))
    assert entry.block["schema"] == "chutes-owner-vm/v2/stage0-entry"
    assert rel.has_data_volumes(entry.block) and rel.max_data_volumes(entry.block) == 1
    v1 = rel.verify_entry(publisher.entry("gcp", tee))
    assert not rel.has_data_volumes(v1.block) and rel.max_data_volumes(v1.block) == 0


def test_the_tdx_templates_by_count(publisher):
    entry = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True, rtmr0_alternatives=[ACPI2_TEMPLATE]))
    by_count = rel.rtmr0_templates_by_count(entry.block)
    assert by_count == {0: [RTMR0_TEMPLATE, ACPI2_TEMPLATE], 1: [PD2_TEMPLATE]}
    v1 = rel.verify_entry(publisher.entry("gcp", "tdx"))
    assert rel.rtmr0_templates_by_count(v1.block) == {0: [RTMR0_TEMPLATE]}


def _pd2(**changes):
    return {**PD2_TEMPLATE, **changes}


@pytest.mark.parametrize("change", [
    lambda b: b.pop("features"),
    lambda b: b.update(features=[]),
    lambda b: b.update(features=["data-volumes/v1", "snapshots/v1"]),  # a feature this client does not know
    lambda b: b.update(features=["data-volumes/v2"]),
    lambda b: b.update(data_volumes={"max_per_vm": 0}),
    lambda b: b.update(data_volumes={"max_per_vm": 9}),
    lambda b: b.update(data_volumes={"max_per_vm": True}),
    lambda b: b.update(data_volumes={"max_per_vm": 1, "extra": 1}),
    lambda b: b["gcp"].pop("data_volume_rtmr0"),  # a TDX release that takes volumes signs the pd2 RTMR0
    lambda b: b["gcp"].update(data_volume_rtmr0={}),
    lambda b: b["gcp"].update(data_volume_rtmr0={"1": {"rtmr0_template": PD2_TEMPLATE}, "2": {"rtmr0_template": PD2_TEMPLATE}}),
    lambda b: b["gcp"].update(data_volume_rtmr0={1: {"rtmr0_template": PD2_TEMPLATE}}),
    # A count's alternatives are its layout's ACPI variants and attached-later variants only.
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[_pd2(profile_id="tdx-c3-standard-4-acpi2-pd1", after_cfv=["a2" * 48])]),
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(extra=1),
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_template=_pd2(profile_id="tdx-c3-standard-4-acpi3-pd1")),
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_template=_pd2(profile_id="tdx-c3-standard-8-acpi3-pd2")),
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_template=_pd2(profile_id="tdx-c3-standard-4-acpi3-pd3")),
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_template=_pd2(after_cfv=["*" * 96])),
    # The pd2 template must differ from every zero-volume one (each count told apart).
    lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_template=_pd2(before_cfv=RTMR0_TEMPLATE["before_cfv"], after_cfv=list(RTMR0_TEMPLATE["after_cfv"]))),
])
def test_a_v2_tdx_block_is_closed(publisher, change):
    entry = publisher.entry("gcp", "tdx", data_volumes=True)
    change(entry["owner_vm"])
    refused(entry)


def test_a_v2_snp_block_signs_no_rtmr0_and_bare_metal_has_no_v2(publisher):
    entry = publisher.entry("gcp", "sev-snp", data_volumes=True)
    entry["owner_vm"]["gcp"]["data_volume_rtmr0"] = {"1": {"rtmr0_template": PD2_TEMPLATE}}
    refused(entry)
    for tee in ("tdx", "sev-snp"):
        entry = publisher.entry("bare-metal", tee)
        entry["owner_vm"].update(schema=rel.STAGE0_ENTRY_SCHEMA_V2, features=["data-volumes/v1"],
                                 data_volumes={"max_per_vm": 1})
        refused(entry)


def test_a_v1_block_with_v2_keys_or_a_v2_schema_without_them_is_refused(publisher):
    entry = publisher.entry("gcp", "sev-snp")
    entry["owner_vm"]["features"] = ["data-volumes/v1"]
    refused(entry)
    entry = publisher.entry("gcp", "sev-snp", data_volumes=True)
    entry["owner_vm"]["schema"] = rel.STAGE0_ENTRY_SCHEMA
    refused(entry)


def test_a_plain_pd2_profile_is_accepted_as_a_template_id(publisher):
    entry = publisher.entry("gcp", "tdx", data_volumes=True, pd2_template=_pd2(profile_id="tdx-c3-standard-4-pd2"))
    assert rel.rtmr0_templates_by_count(rel.verify_entry(entry).block)[1][0]["profile_id"] == "tdx-c3-standard-4-pd2"


# --- the approved values -----------------------------------------------------------------------------


def test_v2_values_add_the_features_the_count_and_the_pd2_template(publisher):
    v2 = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True))
    assert v2.values["features"] == ["data-volumes/v1"] and v2.values["data_volumes"] == {"max_per_vm": 1}
    assert v2.values["data_volume_rtmr0"] == {"1": {"rtmr0_template": {
        "profile_id": PD2_TEMPLATE["profile_id"], "profile_sha256": PD2_TEMPLATE["profile_sha256"],
        "before_cfv": PD2_TEMPLATE["before_cfv"].upper(), "after_cfv": [x.upper() for x in PD2_TEMPLATE["after_cfv"]]}}}
    snp = rel.verify_entry(publisher.entry("gcp", "sev-snp", data_volumes=True))
    assert "data_volume_rtmr0" not in snp.values and snp.values["features"] == ["data-volumes/v1"]
    # A v1 block's values carry none of the v2 keys.
    v1 = rel.verify_entry(publisher.entry("gcp", "tdx"))
    assert set(v1.values) == {"tee_type", "provider", "rtmr1", "rtmr2", "register_baseline", "td_identity",
                              "rtmr0_template", "project_number"}


def test_the_catalog_signer_cannot_widen_the_volume_rtmr0_without_a_new_approval(publisher):
    """Another pd2 template for the same release is another variant: the owner's approval of
    the first does not cover it. The releaser keeps using the approved entry (its own stored copy),
    never the widened one; a VM rebound to an artifact only the widened entry names is refused."""
    approved = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True))
    widened = publisher.entry("gcp", "tdx", data_volumes=True, pd2_template=_pd2(after_cfv=["22" * 48, "e2" * 48]),
                              artifact_id=approved.selector["artifact_id"])
    widened = rel.verify_entry(widened)
    assert widened.values != approved.values
    state = {"stage0": {"approved": [rel.approval_for(approved)], "next_boot": None}}
    resolution = rel.resolve(state, approved.selector, ([widened], {widened.release: "active"}))
    assert resolution.entry.values == approved.values
    assert resolution.entry.block["gcp"]["data_volume_rtmr0"] == approved.block["gcp"]["data_volume_rtmr0"]
    rebound = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True,
                                               pd2_template=_pd2(after_cfv=["22" * 48, "e2" * 48])))
    with pytest.raises(rel.ReleaseRefusal) as caught:
        rel.resolve(state, rebound.selector, ([rebound], {rebound.release: "active"}))
    assert caught.value.code == "stage0_not_approved" and "boot-update" in caught.value.text
    # A boot-update (approval only) is what adds it: a new variant of the approved release.
    plan = rel.plan_boot_update({**state, "backend": "gcp"}, rebound.selector, ([rebound], {rebound.release: "active"}))
    assert plan.kind == "variant" and any(line.startswith("data_volume_rtmr0:") for line in plan.lines)


def test_a_v1_approval_does_not_cover_the_same_release_signed_v2(publisher):
    v1 = rel.verify_entry(publisher.entry("gcp", "sev-snp"))
    v2 = rel.verify_entry(publisher.entry("gcp", "sev-snp", data_volumes=True, artifact_id=v1.selector["artifact_id"]))
    assert v2.values != v1.values


# --- the attached-later and detached layouts ----------------------------------------------------------------


def _layouts_entry(publisher, **changes):
    options = {"data_volumes": True, "rtmr0_alternatives": [ACPI3_TEMPLATE, PD1_DETACHED_TEMPLATE],
               "pd2_alternatives": [PD2_ATTACHED_TEMPLATE], **changes}
    return publisher.entry("gcp", "tdx", **options)


def test_an_entry_with_layout_alternatives_signs_both_layouts_and_each_count_lists_them(publisher):
    entry = rel.verify_entry(_layouts_entry(publisher))
    assert rel.rtmr0_templates_by_count(entry.block) == {
        0: [RTMR0_TEMPLATE, ACPI3_TEMPLATE, PD1_DETACHED_TEMPLATE],
        1: [PD2_TEMPLATE, PD2_ATTACHED_TEMPLATE],
    }
    # Either alternative alone is valid too.
    only_attached = rel.verify_entry(_layouts_entry(publisher, rtmr0_alternatives=[ACPI3_TEMPLATE]))
    assert rel.rtmr0_templates_by_count(only_attached.block)[1] == [PD2_TEMPLATE, PD2_ATTACHED_TEMPLATE]
    only_detached = rel.verify_entry(_layouts_entry(publisher, pd2_alternatives=None))
    assert rel.rtmr0_templates_by_count(only_detached.block)[1] == [PD2_TEMPLATE]


def test_an_entry_without_layout_alternatives_keeps_its_values(publisher):
    """A count without alternatives (attach at launch only) and a zero-volume list of ACPI variants
    only verify; the count's approved values carry no ``rtmr0_alternatives``."""
    entry = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True, rtmr0_alternatives=[ACPI3_TEMPLATE]))
    assert rel.rtmr0_templates_by_count(entry.block) == {0: [RTMR0_TEMPLATE, ACPI3_TEMPLATE], 1: [PD2_TEMPLATE]}
    assert set(entry.values["data_volume_rtmr0"]["1"]) == {"rtmr0_template"}


def _refused_with(entry, text):
    assert text in refused(entry).text


@pytest.mark.parametrize("change, text", [
    # An attached-later variant is that of the count's template or of an ACPI variant listed beside it, once.
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD2_ATTACHED_TEMPLATE, "profile_id": "tdx-c3-standard-4-acpi2-pd2-attached"}]),
     "pd2-attached variant of tdx-c3-standard-4-acpi3-pd2 or of one listed, once"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD2_ATTACHED_TEMPLATE, "profile_id": "tdx-c3-standard-8-acpi3-pd2-attached"}]),
     "or of one listed, once"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD2_ATTACHED_TEMPLATE, "profile_id": "tdx-c3-standard-4-acpi3-pd1-detached"}]),
     "or of one listed, once"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[PD2_ATTACHED_TEMPLATE, {**PD2_ATTACHED_TEMPLATE, "after_cfv": ["e1" * 48]}]),
     "or of one listed, once"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_alternatives=[]), "lists 1 to 8"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(rtmr0_alternatives=PD2_ATTACHED_TEMPLATE), "lists 1 to 8"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD2_ATTACHED_TEMPLATE, "after_cfv": "e1" * 48}]), "is not {profile_id"),
    # Every template distinct: the count's alternative is neither its template nor a zero-volume one.
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD2_TEMPLATE, "profile_id": PD2_ATTACHED_TEMPLATE["profile_id"]}]),
     "repeats another topology's template"),
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD1_DETACHED_TEMPLATE, "profile_id": PD2_ATTACHED_TEMPLATE["profile_id"]}]),
     "repeats another topology's template"),
    # Told apart whatever the hex case (one value must never satisfy two counts).
    (lambda b: b["gcp"]["data_volume_rtmr0"]["1"].update(
        rtmr0_alternatives=[{**PD1_DETACHED_TEMPLATE, "profile_id": PD2_ATTACHED_TEMPLATE["profile_id"],
                             "before_cfv": PD1_DETACHED_TEMPLATE["before_cfv"].upper(),
                             "after_cfv": [item.upper() for item in PD1_DETACHED_TEMPLATE["after_cfv"]]}]),
     "repeats another topology's template"),
    # The zero-volume detached variant is that of an ACPI variant listed beside it, once.
    (lambda b: b["gcp"].update(rtmr0_alternatives=[PD1_DETACHED_TEMPLATE]), "or the pd1-detached variant"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI2_TEMPLATE, PD1_DETACHED_TEMPLATE]), "or the pd1-detached variant"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI3_TEMPLATE, {**PD1_DETACHED_TEMPLATE, "profile_id": "tdx-c3-standard-4-pd1-detached"}]),
     "or the pd1-detached variant"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI3_TEMPLATE, {**PD2_ATTACHED_TEMPLATE, "after_cfv": ["e2" * 48]}]), "or the pd1-detached variant"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI3_TEMPLATE, PD1_DETACHED_TEMPLATE, {**PD1_DETACHED_TEMPLATE, "after_cfv": ["e3" * 48]}]),
     "or the pd1-detached variant"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI3_TEMPLATE, {**PD1_DETACHED_TEMPLATE, "before_cfv": ACPI3_TEMPLATE["before_cfv"],
                         "after_cfv": list(ACPI3_TEMPLATE["after_cfv"])}]), "repeats the base template or another"),
    (lambda b: b["gcp"].update(rtmr0_alternatives=[
        ACPI3_TEMPLATE, {**PD1_DETACHED_TEMPLATE, "after_cfv": list(PD2_ATTACHED_TEMPLATE["after_cfv"])}]),
     "repeats another topology's template"),
])
def test_an_entry_with_layout_alternatives_is_closed(publisher, change, text):
    entry = _layouts_entry(publisher)
    change(entry["owner_vm"])
    _refused_with(entry, text)


def test_layout_alternatives_are_approved_values_and_adding_one_is_a_new_variant(publisher):
    """The count's alternatives are approved values (normalised hex), and a catalog that
    adds the attached-later or the detached value to an approved release is a new variant the
    owner's approval of the first does not cover."""
    both = rel.verify_entry(_layouts_entry(publisher))
    assert both.values["data_volume_rtmr0"]["1"]["rtmr0_alternatives"] == [{
        "profile_id": PD2_ATTACHED_TEMPLATE["profile_id"], "profile_sha256": PD2_ATTACHED_TEMPLATE["profile_sha256"],
        "before_cfv": PD2_ATTACHED_TEMPLATE["before_cfv"].upper(),
        "after_cfv": [item.upper() for item in PD2_ATTACHED_TEMPLATE["after_cfv"]]}]
    assert [item["profile_id"] for item in both.values["rtmr0_alternatives"]] == [
        ACPI3_TEMPLATE["profile_id"], PD1_DETACHED_TEMPLATE["profile_id"]]
    approved = rel.verify_entry(publisher.entry("gcp", "tdx", data_volumes=True, rtmr0_alternatives=[ACPI3_TEMPLATE],
                                                artifact_id=both.selector["artifact_id"]))
    attached = rel.verify_entry(_layouts_entry(publisher, rtmr0_alternatives=[ACPI3_TEMPLATE],
                                               artifact_id=both.selector["artifact_id"]))
    detached = rel.verify_entry(_layouts_entry(publisher, pd2_alternatives=None, artifact_id=both.selector["artifact_id"]))
    assert len({json.dumps(item.values, sort_keys=True) for item in (approved, attached, detached, both)}) == 4
    state = {"stage0": {"approved": [rel.approval_for(approved)], "next_boot": None}}
    for widened in (attached, detached, both):
        resolution = rel.resolve(state, approved.selector, ([widened], {widened.release: "active"}))
        assert resolution.entry.values == approved.values  # the approved copy, never the widened one


# --- real vectors: c3-standard-4 and -8 on acpi3 hosts at Google firmware build 624ac419 ------------------

SIZES = sorted(REAL["sizes"])


@pytest.mark.parametrize("machine", SIZES)
def test_the_real_templates_give_the_live_rtmr0_at_the_real_cfv(machine):
    cfv, size = REAL["reference_build"]["cfv_sha384"], REAL["sizes"][machine]
    for template in [size["pd1"]["rtmr0_template"], *size["pd1"]["rtmr0_alternatives"]]:
        assert fw.evaluate_rtmr0_template(template, cfv) == size["pd1"]["references"][template["profile_id"]]
    assert fw.evaluate_rtmr0_template(size["pd2"]["rtmr0_template"], cfv) == size["probes"]["pd2_acpi3_host"]
    assert size["pd2"]["rtmr0_template"]["profile_id"] == f"tdx-{machine}-acpi3-pd2"
    assert size["probes"]["pd2_acpi3_host"][:8] == {"c3-standard-4": "5640299A", "c3-standard-8": "D51C28D9"}[machine]


def _real_block(publisher, machine):
    size = REAL["sizes"][machine]
    entry = publisher.entry("gcp", "tdx", data_volumes=True,
                            rtmr0_alternatives=copy.deepcopy(size["pd1"]["rtmr0_alternatives"]) or None,
                            pd2_template=copy.deepcopy(size["pd2"]["rtmr0_template"]))
    entry["owner_vm"]["gcp"]["rtmr0_template"] = copy.deepcopy(size["pd1"]["rtmr0_template"])
    return rel.verify_entry(entry).block


@pytest.mark.parametrize("machine, probe, count", [
    ("c3-standard-4", "pd1_acpi3_host", 0),
    ("c3-standard-4", "pd2_acpi3_host", 1),
    ("c3-standard-8", "pd2_acpi3_host", 1),
])
def test_a_real_host_rtmr0_selects_its_own_count(publisher, machine, probe, count):
    """The client's selection over every count on the real values: the live pd1 probe
    matches only count 0 (its acpi3 alternative), each live pd2 probe only count 1, over the one
    acpi3-pd2 template with no alternatives."""
    block = _real_block(publisher, machine)
    assert block["gcp"]["data_volume_rtmr0"] == {"1": {"rtmr0_template": REAL["sizes"][machine]["pd2"]["rtmr0_template"]}}
    build = fw.TdxBuild(uefi_sha384=REAL["reference_build"]["uefi_sha384"], endorsement_sha256="0" * 64,
                        endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
                        signer_not_after=dt.datetime(2036, 6, 1, tzinfo=dt.timezone.utc), svn=2,
                        mrtds=((0, "f2" * 48),), cfv_sha384=REAL["reference_build"]["cfv_sha384"])
    admissions = [fw.TdxAdmission(build, "f2" * 48)]
    matched = {n: fw.select_rtmr0(admissions, templates, REAL["sizes"][machine]["probes"][probe].lower()).matched
               for n, templates in rel.rtmr0_templates_by_count(block).items()}
    assert [n for n, index in matched.items() if index is not None] == [count]


# --- real vectors: acpi3 pd2-attached and pd1-detached values, seen live at stage 0 ---------------------------

LAYOUT_LIVE_PREFIXES = {"c3-standard-4": ("0D5082AE", "29319FAC"), "c3-standard-8": ("185206B4", "0CE4A50E")}


def _acpi3_pd1(machine):
    (template,) = [item for item in REAL["sizes"][machine]["pd1"]["rtmr0_alternatives"]
                   if item["profile_id"] == f"tdx-{machine}-acpi3-pd1"]
    return template


@pytest.mark.parametrize("machine", SIZES)
def test_the_layout_templates_give_the_live_rtmr0_and_differ_only_in_boot_order(machine):
    cfv, size = LAYOUT_VECTORS["reference_build"]["cfv_sha384"], LAYOUT_VECTORS["sizes"][machine]
    assert cfv == REAL["reference_build"]["cfv_sha384"]
    attached, detached = size["pd2_attached"], size["pd1_detached"]
    assert attached["rtmr0_template"]["profile_id"] == f"tdx-{machine}-acpi3-pd2-attached"
    assert detached["rtmr0_template"]["profile_id"] == f"tdx-{machine}-acpi3-pd1-detached"
    for layout in (attached, detached):
        assert fw.evaluate_rtmr0_template(layout["rtmr0_template"], cfv) == layout["live_rtmr0"]
    assert (attached["live_rtmr0"][:8], detached["live_rtmr0"][:8]) == LAYOUT_LIVE_PREFIXES[machine]
    # Only BootOrder (the tenth event after the CFV) differs from the layout each varies.
    for layout, base in ((attached, REAL["sizes"][machine]["pd2"]["rtmr0_template"]), (detached, _acpi3_pd1(machine))):
        template = layout["rtmr0_template"]
        assert template["before_cfv"].upper() == base["before_cfv"].upper()
        assert [index for index, (a, b) in enumerate(zip(template["after_cfv"], base["after_cfv"], strict=True))
                if a.upper() != b.upper()] == [9]


def _real_layouts_block(publisher, machine, *, attached=True, detached=True):
    size, layouts = REAL["sizes"][machine], LAYOUT_VECTORS["sizes"][machine]
    alternatives = copy.deepcopy(size["pd1"]["rtmr0_alternatives"])
    if detached:
        alternatives.append(copy.deepcopy(layouts["pd1_detached"]["rtmr0_template"]))
    entry = publisher.entry("gcp", "tdx", data_volumes=True, rtmr0_alternatives=alternatives,
                            pd2_template=copy.deepcopy(size["pd2"]["rtmr0_template"]),
                            pd2_alternatives=[copy.deepcopy(layouts["pd2_attached"]["rtmr0_template"])] if attached else None)
    entry["owner_vm"]["gcp"]["rtmr0_template"] = copy.deepcopy(size["pd1"]["rtmr0_template"])
    return rel.verify_entry(entry).block


def _counts_matched(block, rtmr0):
    build = fw.TdxBuild(uefi_sha384=REAL["reference_build"]["uefi_sha384"], endorsement_sha256="0" * 64,
                        endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
                        signer_not_after=dt.datetime(2036, 6, 1, tzinfo=dt.timezone.utc), svn=2,
                        mrtds=((0, "f2" * 48),), cfv_sha384=REAL["reference_build"]["cfv_sha384"])
    admissions = [fw.TdxAdmission(build, "f2" * 48)]
    found = {}
    for count, templates in rel.rtmr0_templates_by_count(block).items():
        index = fw.select_rtmr0(admissions, templates, rtmr0.lower()).matched
        if index is not None:
            found[count] = templates[index]["profile_id"]
    return found


@pytest.mark.parametrize("machine", SIZES)
def test_each_real_layout_selects_its_own_count_and_profile(publisher, machine):
    """On the real values all four layouts of the size are told apart, each
    by its count and its own profile."""
    block = _real_layouts_block(publisher, machine)
    probes, layouts = REAL["sizes"][machine]["probes"], LAYOUT_VECTORS["sizes"][machine]
    assert _counts_matched(block, probes["pd2_acpi3_host"]) == {1: f"tdx-{machine}-acpi3-pd2"}
    assert _counts_matched(block, layouts["pd2_attached"]["live_rtmr0"]) == {1: f"tdx-{machine}-acpi3-pd2-attached"}
    assert _counts_matched(block, layouts["pd1_detached"]["live_rtmr0"]) == {0: f"tdx-{machine}-acpi3-pd1-detached"}
    pd1 = REAL["sizes"][machine]["pd1"]["references"][f"tdx-{machine}-acpi3-pd1"]
    assert _counts_matched(block, pd1) == {0: f"tdx-{machine}-acpi3-pd1"}


@pytest.mark.parametrize("machine", SIZES)
def test_a_real_entry_without_layout_alternatives_matches_neither_layout(publisher, machine):
    """An entry that signs neither layout's value matches no count for them (the verifier then
    refuses RTMR0 with the layout remedy)."""
    block = _real_layouts_block(publisher, machine, attached=False, detached=False)
    for layout in ("pd2_attached", "pd1_detached"):
        assert _counts_matched(block, LAYOUT_VECTORS["sizes"][machine][layout]["live_rtmr0"]) == {}


# --- ACPI host variants of a data-volume layout -------------------------------------------------------------

ACPI4_LAYOUTS = [PD2_ACPI4_TEMPLATE, PD2_ATTACHED_TEMPLATE, PD2_ACPI4_ATTACHED_TEMPLATE]


def _acpi4_entry(publisher, pd2_alternatives=ACPI4_LAYOUTS, **changes):
    return _layouts_entry(publisher, pd2_alternatives=pd2_alternatives, **changes)


def test_a_count_signs_its_layouts_acpi_variants_and_their_attached_later_layouts(publisher):
    """Another host generation's template of the count's layout is an alternative, and so is its attached-later
    layout, beside the template's own; each is an approved value."""
    entry = rel.verify_entry(_acpi4_entry(publisher))
    assert rel.rtmr0_templates_by_count(entry.block)[1] == [PD2_TEMPLATE, *ACPI4_LAYOUTS]
    assert [item["profile_id"] for item in entry.values["data_volume_rtmr0"]["1"]["rtmr0_alternatives"]] == [
        "tdx-c3-standard-4-acpi4-pd2", "tdx-c3-standard-4-acpi3-pd2-attached", "tdx-c3-standard-4-acpi4-pd2-attached"]
    for alternatives in ([PD2_ACPI4_TEMPLATE], [PD2_ACPI4_TEMPLATE, PD2_ACPI4_ATTACHED_TEMPLATE],
                         [PD2_ACPI4_ATTACHED_TEMPLATE, PD2_ACPI4_TEMPLATE], [PD2_ATTACHED_TEMPLATE, PD2_ACPI4_TEMPLATE]):
        verified = rel.verify_entry(_acpi4_entry(publisher, alternatives))
        assert rel.rtmr0_templates_by_count(verified.block)[1] == [PD2_TEMPLATE, *alternatives]


def test_a_base_layout_template_takes_its_acpi_variants(publisher):
    """With a base (non-ACPI) template, every ACPI variant of its layout is an alternative, as on the zero-volume
    row."""
    base = _pd2(profile_id="tdx-c3-standard-4-pd2", after_cfv=["22" * 48, "a0" * 48, "44" * 48, "d2" * 48])
    entry = rel.verify_entry(_acpi4_entry(publisher, [PD2_TEMPLATE, *ACPI4_LAYOUTS], pd2_template=base))
    assert [item["profile_id"] for item in rel.rtmr0_templates_by_count(entry.block)[1]] == [
        "tdx-c3-standard-4-pd2", "tdx-c3-standard-4-acpi3-pd2", "tdx-c3-standard-4-acpi4-pd2",
        "tdx-c3-standard-4-acpi3-pd2-attached", "tdx-c3-standard-4-acpi4-pd2-attached"]
    # its own attached-later variant is the base layout's
    attached = _pd2(profile_id="tdx-c3-standard-4-pd2-attached", after_cfv=["22" * 48, "a0" * 48, "4a" * 48, "d2" * 48])
    rel.verify_entry(_acpi4_entry(publisher, [attached], pd2_template=base))


def _named(template, profile_id, marker):
    """``template`` under another name, with a value of its own (``marker`` in the third event)."""
    return {**template, "profile_id": profile_id, "after_cfv": [*template["after_cfv"][:2], marker * 48,
                                                                  *template["after_cfv"][3:]]}


NOT_A_LAYOUT_VARIANT = "one ACPI variant of tdx-c3-standard-4-pd2, or the pd2-attached variant of"


@pytest.mark.parametrize("profile_id", [
    "tdx-c3-standard-8-acpi4-pd2",  # another shape
    "tdx-c3-standard-8-acpi4-pd2-attached",
    "tdx-c3-standard-4-acpi4-pd1",  # another layout
    "tdx-c3-standard-4-acpi4-pd3",
    "tdx-c3-standard-4-acpi4-pd1-detached",
    "tdx-c3-standard-4-acpi4",
    "tdx-c3-standard-4-pd2",  # the base layout beside an ACPI-variant template
    "tdx-c3-standard-4-acpi3-pd2",  # the template's own name with another value
    "tdx-c3-standard-4-acpi4-pd2-extra",  # free-form names
    "tdx-c3-standard-4-pd2-acpi4",
    "tdx-c3-standard-4-acpiX-pd2",
    "tdx-c3-standard-4-acpi1234-pd2",
    "tdx-c3-standard-4-acpi3-acpi4-pd2",
    "tdx-c3-standard-4-acpi4-pd2-attached-attached",
    "acpi4-pd2",
])
def test_an_unknown_or_other_shape_layout_variant_is_refused(publisher, profile_id):
    entry = _acpi4_entry(publisher, [PD2_ACPI4_TEMPLATE, _named(PD2_ACPI4_TEMPLATE, profile_id, "e7")])
    _refused_with(entry, NOT_A_LAYOUT_VARIANT)


@pytest.mark.parametrize("alternatives, text", [
    # an attached-later layout of a host generation the count does not list
    ([PD2_ACPI4_ATTACHED_TEMPLATE], NOT_A_LAYOUT_VARIANT),
    ([PD2_ATTACHED_TEMPLATE, PD2_ACPI4_ATTACHED_TEMPLATE], NOT_A_LAYOUT_VARIANT),
    # each profile once
    ([PD2_ACPI4_TEMPLATE, _named(PD2_ACPI4_TEMPLATE, PD2_ACPI4_TEMPLATE["profile_id"], "e8")], NOT_A_LAYOUT_VARIANT),
    ([PD2_ACPI4_TEMPLATE, PD2_ACPI4_ATTACHED_TEMPLATE,
      _named(PD2_ACPI4_ATTACHED_TEMPLATE, PD2_ACPI4_ATTACHED_TEMPLATE["profile_id"], "e9")], NOT_A_LAYOUT_VARIANT),
    # every value distinct: neither the count's template, another alternative nor a zero-volume template
    ([{**PD2_TEMPLATE, "profile_id": PD2_ACPI4_TEMPLATE["profile_id"]}], "repeats another topology's template"),
    ([PD2_ACPI4_TEMPLATE, {**PD2_ACPI4_TEMPLATE, "profile_id": PD2_ACPI4_ATTACHED_TEMPLATE["profile_id"]}],
     "repeats another topology's template"),
    ([{**ACPI3_TEMPLATE, "profile_id": PD2_ACPI4_TEMPLATE["profile_id"]}], "repeats another topology's template"),
    ([{**PD1_DETACHED_TEMPLATE, "profile_id": PD2_ACPI4_TEMPLATE["profile_id"],
       "before_cfv": PD1_DETACHED_TEMPLATE["before_cfv"].upper()}], "repeats another topology's template"),
    # 1..8 templates (an empty list: test_an_entry_with_layout_alternatives_is_closed)
    ([_named(PD2_ACPI4_TEMPLATE, f"tdx-c3-standard-4-acpi{n}-pd2", f"{n:02d}") for n in range(4, 13)], "lists 1 to 8"),
])
def test_a_counts_acpi_alternatives_are_bounded(publisher, alternatives, text):
    _refused_with(_acpi4_entry(publisher, alternatives), text)


def test_eight_layout_alternatives_verify():
    variants = [_named(PD2_ACPI4_TEMPLATE, f"tdx-c3-standard-4-acpi{n}-pd2", f"{n:02d}") for n in range(4, 8)]
    attached = [_named(item, item["profile_id"] + "-attached", f"{n + 10:02d}") for n, item in enumerate(variants)]
    gcp = {"rtmr0_template": RTMR0_TEMPLATE,
           "data_volume_rtmr0": {"1": {"rtmr0_template": PD2_TEMPLATE, "rtmr0_alternatives": variants + attached}}}
    assert rel._validate_data_volume_rtmr0(gcp, 1)["1"]["rtmr0_alternatives"] == variants + attached


def test_each_count_takes_only_its_own_layouts_variants(publisher):
    """With two volumes per VM, count 2's alternatives are pd3 names (its layout) and count 1's pd2 names; a
    name of the other count's layout is refused in either."""
    pd3 = _named(PD2_TEMPLATE, "tdx-c3-standard-4-acpi3-pd3", "d3")
    pd3_acpi4 = _named(PD2_TEMPLATE, "tdx-c3-standard-4-acpi4-pd3", "d4")
    pd3_attached = _named(PD2_TEMPLATE, "tdx-c3-standard-4-acpi3-pd3-attached", "d5")

    def two(count_two_alternatives, count_one_alternatives=ACPI4_LAYOUTS):
        entry = _acpi4_entry(publisher, count_one_alternatives)
        block = entry["owner_vm"]
        block["data_volumes"] = {"max_per_vm": 2}
        block["gcp"]["data_volume_rtmr0"]["2"] = {"rtmr0_template": pd3, "rtmr0_alternatives": count_two_alternatives}
        return entry

    verified = rel.verify_entry(two([pd3_acpi4, pd3_attached]))
    assert [item["profile_id"] for item in rel.rtmr0_templates_by_count(verified.block)[2]] == [
        "tdx-c3-standard-4-acpi3-pd3", "tdx-c3-standard-4-acpi4-pd3", "tdx-c3-standard-4-acpi3-pd3-attached"]
    _refused_with(two([PD2_ACPI4_TEMPLATE]), "one ACPI variant of tdx-c3-standard-4-pd3")
    _refused_with(two([pd3_acpi4], [PD2_ACPI4_TEMPLATE, pd3_acpi4]), "one ACPI variant of tdx-c3-standard-4-pd2")


def test_adding_a_layouts_acpi_variant_is_a_new_variant_of_the_release(publisher):
    """A catalog that adds another host generation's data-volume templates to an approved release is a new
    variant the owner's approval of the first does not cover."""
    approved = rel.verify_entry(_layouts_entry(publisher))
    widened = rel.verify_entry(_acpi4_entry(publisher, artifact_id=approved.selector["artifact_id"]))
    assert widened.values != approved.values
    state = {"stage0": {"approved": [rel.approval_for(approved)], "next_boot": None}}
    resolution = rel.resolve(state, approved.selector, ([widened], {widened.release: "active"}))
    assert resolution.entry.values == approved.values
    plan = rel.plan_boot_update({**state, "backend": "gcp"}, approved.selector, ([widened], {widened.release: "active"}))
    assert plan.kind == "variant" and any(line.startswith("data_volume_rtmr0:") for line in plan.lines)


# --- real vectors: the acpi4 host generation at Google firmware build 0ab78da0 ------------------------------


def _acpi4_build():
    reference = ACPI4["reference_build"]
    build = fw.TdxBuild(uefi_sha384=reference["uefi_sha384"], endorsement_sha256="0" * 64,
                        endorsed_at=dt.datetime(2026, 10, 2, tzinfo=dt.timezone.utc),
                        signer_not_after=dt.datetime(2036, 6, 1, tzinfo=dt.timezone.utc), svn=reference["svn"],
                        mrtds=((0, "f4" * 48),), cfv_sha384=reference["cfv_sha384"])
    return [fw.TdxAdmission(build, "f4" * 48)]


def _acpi4_block(publisher, *, acpi4_layouts=True):
    rows = ACPI4["rows"]
    pd2 = rows["pd2"]
    alternatives = [item for item in pd2["rtmr0_alternatives"]
                    if acpi4_layouts or "-acpi4-" not in item["profile_id"]]
    entry = publisher.entry("gcp", "tdx", data_volumes=True,
                            rtmr0_alternatives=copy.deepcopy(rows["pd1"]["rtmr0_alternatives"]),
                            pd2_template=copy.deepcopy(pd2["rtmr0_template"]), pd2_alternatives=copy.deepcopy(alternatives))
    entry["owner_vm"]["gcp"]["rtmr0_template"] = copy.deepcopy(rows["pd1"]["rtmr0_template"])
    return rel.verify_entry(entry).block


def test_the_acpi4_layout_templates_give_the_live_rtmr0_at_build_0ab78da0(publisher):
    """The predicted acpi4 pd2-attached template, evaluated at the CFV of the build an acpi4 host runs, is the
    RTMR0 a live stage 0 read in that layout there; the acpi4 templates differ from the acpi3 ones of the same
    layout in the three ACPI events only."""
    cfv, pd2 = ACPI4["reference_build"]["cfv_sha384"], ACPI4["rows"]["pd2"]
    by_id = {item["profile_id"]: item for item in [pd2["rtmr0_template"], *pd2["rtmr0_alternatives"]]}
    assert sorted(by_id) == ["tdx-c3-standard-4-acpi3-pd2", "tdx-c3-standard-4-acpi3-pd2-attached",
                             "tdx-c3-standard-4-acpi4-pd2", "tdx-c3-standard-4-acpi4-pd2-attached"]
    live = ACPI4["live"]["pd2_attached_acpi4_host"]
    assert fw.evaluate_rtmr0_template(by_id["tdx-c3-standard-4-acpi4-pd2-attached"], cfv) == live
    for layout in ("pd2", "pd2-attached"):
        acpi3, acpi4 = by_id[f"tdx-c3-standard-4-acpi3-{layout}"], by_id[f"tdx-c3-standard-4-acpi4-{layout}"]
        assert acpi3["before_cfv"] == acpi4["before_cfv"]
        assert [index for index, (a, b) in enumerate(zip(acpi3["after_cfv"], acpi4["after_cfv"], strict=True))
                if a != b] == [6, 7, 8]


def test_a_live_acpi4_host_rtmr0_selects_its_own_count_only_with_the_acpi4_layouts(publisher):
    """With the acpi4 layouts signed, the live pd2-attached RTMR0 of an acpi4 host selects count 1 and its own
    profile; a release without them matches no count (stage 0 fails closed on that host, as before)."""
    live = ACPI4["live"]["pd2_attached_acpi4_host"].lower()

    def matched(block):
        found = {}
        for count, templates in rel.rtmr0_templates_by_count(block).items():
            index = fw.select_rtmr0(_acpi4_build(), templates, live).matched
            if index is not None:
                found[count] = templates[index]["profile_id"]
        return found

    assert matched(_acpi4_block(publisher)) == {1: "tdx-c3-standard-4-acpi4-pd2-attached"}
    assert matched(_acpi4_block(publisher, acpi4_layouts=False)) == {}
