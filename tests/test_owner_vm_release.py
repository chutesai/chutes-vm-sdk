"""Stage-0 releases of owner VMs: entry checks, variant acceptance by release and values (never by
``artifact_id``), revocation at every unlock, boot-update approval (variants, the downgrade rule,
cancel) and the promotion after the first unlock."""

from __future__ import annotations

import copy
import json

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_state as st
from owner_vm_support import HW_PCRS, HW_TDX, NEXT_RELEASE, RELEASE, VM_ID, World, b64


@pytest.fixture
def make_world(tmp_path, monkeypatch):
    worlds = []

    def make(**options):
        world = World(tmp_path / f"w{len(worlds)}", monkeypatch, **options)
        worlds.append(world)
        return world

    yield make
    for world in worlds:
        world.close()


@pytest.fixture
def tdx(make_world):
    return make_world(backend="bare-metal", tee="tdx")


def fresh(world, entries=None):
    return rel.fresh_entries(world.publisher.envelope(entries or world.catalog_entries), profile="vms")


def refused(code, function, *args, **kwargs):
    with pytest.raises((rel.ReleaseRefusal, ovm.OwnerVmRefusal)) as caught:
        function(*args, **kwargs)
    assert caught.value.code == code, caught.value
    return caught.value


# --- entries ---------------------------------------------------------------------------------------


def test_an_entry_must_match_its_backend_binding_and_baseline(tdx):
    entry = copy.deepcopy(tdx.entry_dict)
    entry["owner_vm"]["ownership_binding"] = "vtpm-pcr15"
    refused("stage0_entry_invalid", rel.verify_entry, entry)
    manifest = json.loads(__import__("base64").b64decode(tdx.entry_dict["manifest"]))
    manifest["measurements"]["rtmr3"] = "CD" * 48
    raw = json.dumps(manifest).encode()
    entry = copy.deepcopy(tdx.entry_dict)
    entry["manifest"], entry["manifest_signature"] = b64(raw), b64(tdx.publisher.manifest_key.sign(raw))
    refused("stage0_entry_invalid", rel.verify_entry, entry)
    entry = copy.deepcopy(tdx.entry_dict)
    entry["manifest_signature"] = b64(b"\0" * 64)
    refused("stage0_entry_invalid", rel.verify_entry, entry)


def test_a_gcp_release_never_pins_pcr15(make_world):
    world = make_world(backend="gcp", tee="sev-snp")
    entry = world.publisher.entry("gcp", "sev-snp", pcrs={**HW_PCRS, "15": "00" * 32})
    refused("stage0_entry_invalid", rel.verify_entry, entry)


def test_an_inactive_entry_is_read_only_for_its_status(tdx):
    entry = tdx.publisher.entry("bare-metal", "tdx", status="revoked")
    refused("stage0_revoked", rel.verify_entry, entry)
    assert rel.verify_entry(entry, allow_inactive=True).status == "revoked"


# --- variant acceptance ----------------------------------------------------------------------------


def test_a_rebound_artifact_with_the_same_values_is_accepted_without_comparing_artifact_ids(tdx):
    rebound = tdx.publisher.entry("bare-metal", "tdx")  # a new artifact id, same release and values
    assert rebound["selector"]["artifact_id"] != tdx.selector["artifact_id"]
    resolution = rel.resolve(tdx.state(), rebound["selector"], fresh(tdx, [rebound]))
    assert resolution.rebound and resolution.entry.release == RELEASE
    # End to end: the platform rebinds the VM; the client unlocks.
    tdx.catalog_entries = [rebound]
    tdx.selector = dict(rebound["selector"])
    assert tdx.client().run().kind == "unlocked"


def test_changed_values_of_the_same_release_need_a_boot_update(tdx):
    changed = tdx.publisher.entry("bare-metal", "tdx", hw_tdx={**HW_TDX, "rtmr1": "77" * 48})
    error = refused("stage0_not_approved", rel.resolve, tdx.state(), changed["selector"], fresh(tdx, [changed]))
    assert "boot-update" in error.text
    tdx.catalog_entries, tdx.selector = [changed], dict(changed["selector"])
    refused("stage0_not_approved", tdx.client().run)


def test_an_unknown_release_or_artifact_is_not_approved(tdx):
    other = tdx.publisher.entry("bare-metal", "tdx", release="s0-9999.1")
    refused("stage0_not_approved", rel.resolve, tdx.state(), other["selector"], fresh(tdx, [other]))
    refused("stage0_not_approved", rel.resolve, tdx.state(), other["selector"], None)


def test_without_a_fresh_catalog_the_stored_approval_is_used_with_a_warning(make_world):
    world = make_world(backend="bare-metal", tee="tdx", fresh_catalog=False)
    assert world.client().run().kind == "unlocked"
    assert any("revocation" in line and "not re-checked" in line for line in world.lines)


# --- revocation ------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["revoked", "inactive"])
def test_a_fresh_catalog_revoking_the_release_refuses_the_unlock(tdx, status):
    revoked = copy.deepcopy(tdx.entry_dict)
    revoked["owner_vm"]["status"] = status
    tdx.catalog_entries = [revoked]
    error = refused("stage0_revoked", tdx.client().run)
    assert "boot-update" in error.text
    assert not [r for r in tdx.stage0.requests if r[0] == "POST"]


def test_a_catalog_level_revocation_marker_also_revokes(tdx):
    revoked = dict(copy.deepcopy(tdx.entry_dict), revoked=True)
    tdx.catalog_entries = [revoked]
    refused("stage0_revoked", tdx.client().run)


def test_a_release_absent_from_the_fresh_catalog_warns(tdx):
    other = tdx.publisher.entry("bare-metal", "tdx", release="s0-other")
    assert rel.revocation(RELEASE, fresh(tdx, [other])) == [
        f"The current signed catalog no longer lists stage-0 release {RELEASE}."
    ]


# --- boot-update: variants, the downgrade rule, cancel ------------------------------------------------


def test_boot_update_approves_a_platform_variant_without_a_disk_change(tdx):
    changed = tdx.publisher.entry("bare-metal", "tdx", hw_tdx={**HW_TDX, "rtmr1": "77" * 48}, variant="platform-2")
    plan = rel.plan_boot_update(tdx.state(), tdx.selector, fresh(tdx, [changed]))
    assert plan.kind == "variant" and plan.target.release == RELEASE
    assert len(plan.stage0["approved"][0]["variants"]) == 2
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    tdx.catalog_entries, tdx.selector = [changed], dict(changed["selector"])
    tdx.hw_tdx["rtmr1"] = "77" * 48
    assert tdx.client().run().kind == "unlocked"


def test_boot_update_follows_supersedes_and_promotes_after_the_first_unlock(tdx):
    tdx.client().run()
    newer = tdx.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE],
                                hw_tdx={**HW_TDX, "rtmr2": "88" * 48})
    plan = rel.plan_boot_update(tdx.state(), tdx.selector, fresh(tdx, [tdx.entry_dict, newer]))
    assert plan.kind == "release" and plan.target.release == NEXT_RELEASE
    assert any(line == f"Release: {RELEASE} -> {NEXT_RELEASE}" for line in plan.lines)
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    # The next Start boots the new release; its first unlock drops the old approval.
    tdx.booted_release = NEXT_RELEASE
    tdx.new_boot()
    tdx.catalog_entries, tdx.selector = [tdx.entry_dict, newer], dict(newer["selector"])
    tdx.hw_tdx["rtmr2"] = "88" * 48
    assert tdx.client().run().kind == "unlocked"
    stage0 = tdx.state()["stage0"]
    assert stage0["next_boot"] is None
    assert [a["entry"]["owner_vm"]["release"] for a in stage0["approved"]] == [NEXT_RELEASE]


def test_the_downgrade_rule_needs_an_explicit_release(tdx):
    older = tdx.publisher.entry("bare-metal", "tdx", release="s0-2603.9", hw_tdx={**HW_TDX, "mrtd": "66" * 48})
    current = copy.deepcopy(tdx.entry_dict)
    current["owner_vm"]["supersedes"] = ["s0-2603.9"]
    refused("boot_update_nothing_new", rel.plan_boot_update, tdx.state(), tdx.selector, fresh(tdx, [older]))
    plan = rel.plan_boot_update(tdx.state(), tdx.selector, fresh(tdx, [older]), release="s0-2603.9")
    assert plan.kind == "release" and any("you chose it explicitly" in line for line in plan.lines)


def test_boot_update_refuses_a_revoked_target_and_an_unavailable_catalog(tdx):
    revoked = tdx.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE], status="revoked")
    error = refused("boot_update_target_unavailable", rel.plan_boot_update, tdx.state(), tdx.selector,
                    fresh(tdx, [revoked]), release=NEXT_RELEASE)
    assert "revoked" in error.text
    refused("boot_update_catalog_unavailable", rel.plan_boot_update, tdx.state(), tdx.selector, None)


def test_boot_update_picks_the_newest_superseding_release_or_asks(tdx):
    a = tdx.publisher.entry("bare-metal", "tdx", release="s0-2604.2", supersedes=[RELEASE], hw_tdx={**HW_TDX, "mrtd": "01" * 48})
    b = tdx.publisher.entry("bare-metal", "tdx", release="s0-2604.3", supersedes=[RELEASE, "s0-2604.2"], hw_tdx={**HW_TDX, "mrtd": "02" * 48})
    plan = rel.plan_boot_update(tdx.state(), tdx.selector, fresh(tdx, [a, b]))
    assert plan.target.release == "s0-2604.3"
    c = tdx.publisher.entry("bare-metal", "tdx", release="s0-2604.4", supersedes=[RELEASE], hw_tdx={**HW_TDX, "mrtd": "03" * 48})
    refused("boot_update_ambiguous", rel.plan_boot_update, tdx.state(), tdx.selector, fresh(tdx, [a, c]))


def test_boot_update_cancel_drops_the_pending_release(tdx):
    newer = tdx.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE], hw_tdx={**HW_TDX, "mrtd": "04" * 48})
    plan = rel.plan_boot_update(tdx.state(), tdx.selector, fresh(tdx, [newer]))
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    cancel = rel.plan_boot_update(tdx.state(), tdx.selector, None, cancel=True)
    assert cancel.kind == "cancel" and cancel.stage0["next_boot"] is None
    refused("boot_update_nothing_pending", rel.plan_boot_update, {**tdx.state(), "stage0": cancel.stage0},
            tdx.selector, None, cancel=True)


def test_a_gcp_pcr7_era_variant_is_approved_like_a_platform_variant(make_world):
    world = make_world(backend="gcp", tee="sev-snp")
    era = world.publisher.entry("gcp", "sev-snp", pcrs={**HW_PCRS, "7": "b7" * 32}, variant="secure-boot-era-2")
    refused("stage0_not_approved", rel.resolve, world.state(), era["selector"], fresh(world, [era]))
    plan = rel.plan_boot_update(world.state(), world.selector, fresh(world, [era]))
    assert plan.kind == "variant"
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    assert rel.resolve(world.state(), era["selector"], fresh(world, [era])).entry.release == RELEASE


def test_a_boot_update_stays_on_the_vms_processor_family(tmp_path, monkeypatch):
    """The catalog has one release for several AMD families: the same size, other measurements."""
    world = World(tmp_path, monkeypatch, backend="bare-metal", tee="sev-snp")

    def family(model, digit, **options):
        hw = {**world.hw_snp, "processor_model": model, "measurement": digit * 96}
        return world.publisher.entry("bare-metal", "sev-snp", hw_snp=hw, **options)

    def plan(*entries, **options):
        fresh = rel.fresh_entries(world.publisher.envelope([world.entry_dict, *entries]), profile="vms")
        return rel.plan_boot_update(world.state(), world.selector, fresh, **options)

    other = family("Turin", "c")
    with pytest.raises(rel.ReleaseRefusal) as refused:
        plan(other)
    assert refused.value.code == "boot_update_nothing_new"
    newer = [
        family(model, digit, release=NEXT_RELEASE, supersedes=[RELEASE])
        for model, digit in (("Turin", "d"), ("Genoa", "e"))
    ]
    for options in ({}, {"release": NEXT_RELEASE}):
        assert plan(other, *newer, **options).target.selector == newer[1]["selector"]
    # Only an entry of its own family will do, also when that one names none or an unknown one.
    for model in ("Turin", "Venice", None):
        with pytest.raises(rel.ReleaseRefusal) as refused:
            plan(family(model, "f", release=NEXT_RELEASE, supersedes=[RELEASE]))
        assert refused.value.code == "boot_update_nothing_new"
    world.close()
