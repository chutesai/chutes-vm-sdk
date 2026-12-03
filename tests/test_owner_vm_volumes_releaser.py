"""``chutes vm unlock`` with data volumes, end to end against the fake stage 0: the volume
binding, the mode table, the keyring gates, the TDX topology, interrupted first uses, crash points
around the claim and commit, and the per-volume result checks. Every refusal asserts what was (not)
sent."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import owner_vm_volumes as vol
from owner_vm_support import (
    ACPI3_TEMPLATE,
    GCP_FIRMWARE,
    TDX_CFV,
    TDX_MRTD,
    VM_ID,
    World,
    endorsement,
    gce_pki,
    gcp_tdx_template_rtmr0,
    install_endorsement,
    install_tdx_build,
    synthetic_tdvf,
    tdx_endorsement,
)
from owner_vm_volume_support import (
    PD1_DETACHED_TEMPLATE,
    PD2_ATTACHED_TEMPLATE,
    PD2_TEMPLATE,
    FakeDataDisk,
    attach,
    detach,
    new_volume_id,
)

PASS = "correct horse battery"
OTHER_VM = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
ENDORSED_AT = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)


@pytest.fixture
def make_world(tmp_path, monkeypatch):
    worlds = []

    def make(tee="sev-snp", **options):
        world = World(tmp_path / f"w{len(worlds)}", monkeypatch, backend="gcp", tee=tee,
                      **({"data_volumes": True} | options))
        world.tmp_keyrings = tmp_path / f"keyrings{len(worlds)}"
        world.tmp_keyrings.mkdir()
        if tee == "sev-snp":
            blob, uefi = endorsement({4: GCP_FIRMWARE.lower(), 8: "6e" * 48}, endorsed_at=ENDORSED_AT)
            install_endorsement(fw.firmware_dir(), blob, uefi)
        else:
            world.hw_tdx.update(mrtd=TDX_MRTD, rtmr0=gcp_tdx_template_rtmr0())
            blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=ENDORSED_AT,
                                                 binary=synthetic_tdvf(TDX_CFV))
            install_tdx_build(fw.firmware_dir(), blob, binary, uefi)
        worlds.append(world)
        return world

    yield make
    for world in worlds:
        world.close()


def client(world, **kwargs):
    if world.tee == "sev-snp":
        kwargs.setdefault("firmware_root_der", gce_pki()["root_der"])
    return world.client(**kwargs)


def options(**values):
    return vol.Options(**{key: (value if key == "without" else frozenset(value)) for key, value in values.items()})


def refused(code, function, *args, **kwargs):
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        function(*args, **kwargs)
    assert caught.value.code == code, caught.value
    return caught.value


def posts(stage0, path):
    return [entry for entry in stage0.requests if entry == ("POST", f"/owner-vm/v1/{path}")]


def keyring(world, name=None):
    name = name or f"k{len(list(world.tmp_keyrings.iterdir()))}"
    return vol.key_backup("vms", world.tmp_keyrings / name, PASS)


def initialise(world, **attach_options):
    """A volume attached, confirmed, backed up, first-used and backed up again: initialised."""
    volume_id = attach(world, **attach_options)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    assert client(world).run().kind == "unlocked"
    keyring(world)
    world.new_boot()
    return volume_id


class Crash(BaseException):
    """The client process dying at a chosen point."""


# --- the honest first use, then open ------------------------------------------------------------------


def test_a_new_blank_volume_needs_confirmation_a_keyring_then_its_first_use(make_world):
    world = make_world()
    volume_id = attach(world, name="data1", mount_path="/data")
    disk = world.data_disks[vol.device_name(volume_id)]
    # Non-interactive: refused before any claim; no key is made.
    refused("volume_unconfirmed", client(world).run)
    assert not vol.exists(volume_id) and posts(world.stage0, "claim") == []
    # The owner confirms at a prompt (name, size, VM, path and the format are shown).
    prompts = []
    refused("key_backup_required", client(world, confirm=lambda text: prompts.append(text) or True).run)
    assert len(prompts) == 1 and "data1" in prompts[0] and "20 GiB" in prompts[0] and VM_ID in prompts[0]
    assert "/data" in prompts[0] and "formats the whole disk" in prompts[0] and vol.EXPOSURE_TEXT in prompts[0]
    made = vol.load(volume_id)
    assert made["state"] == "new" and made["binding"]["vm_id"] == VM_ID and made["binding"]["mount_path"] == "/data"
    assert made["key"] != world.state()["keys"]["volume_key"] and posts(world.stage0, "claim") == []
    keyring(world)
    outcome = client(world).run()  # bound now: no prompt
    assert outcome.kind == "unlocked"
    keys = world.stage0.keys
    assert keys["schema"] == "chutes-owner-vm/v2/keys"
    assert keys["volumes"] == [{"volume_id": volume_id, "device_name": disk.device_name, "mode": "first_use",
                                "expected_header_sha256": None, "volume_key": made["key"], "generation_floor": 0,
                                "mount_path": "/data", "accept_counters": False}]
    assert world.stage0.result["schema"] == "chutes-owner-vm/v2/claim-result"
    used = vol.load(volume_id)
    assert used["state"] == "initialised" and used["generation_floor"] == 1
    assert used["header_sha256"] == disk.luks["header_sha256"] and disk.formats == 1 and disk.mkfs == 1
    assert "volume data1: mounted at /data (generation 1, fs_check clean)" in world.lines
    assert "pending_claim" in world.state() and "volumes" not in world.state()["pending_claim"]  # cleared
    # The keyring predates the pin: the next unlock is refused until a new one.
    world.new_boot()
    error = refused("key_backup_stale", client(world).run)
    assert "data1" in error.text and "--without-volumes" in error.text and posts(world.stage0, "claim") == []
    # --without-volumes: no volume key is used (keys v2 with no entries).
    assert client(world, volumes=options(without=True)).run().kind == "unlocked"
    assert world.stage0.keys["volumes"] == [] and disk.uses[-1][0] != world.stage0.boot_id
    world.new_boot()
    keyring(world)
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["mode"] == "open"
    assert world.stage0.keys["volumes"][0]["expected_header_sha256"] == used["header_sha256"]
    assert world.stage0.keys["volumes"][0]["generation_floor"] == 1
    assert vol.load(volume_id)["generation_floor"] == 2 and disk.formats == 1


def test_a_release_without_the_feature_gets_keys_v1_and_the_volume_stays_closed(make_world):
    world = make_world(data_volumes=False)
    attach(world)
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["schema"] == ovm.KEYS_SCHEMA and "volumes" not in world.stage0.keys
    assert ("GET", "/owner-vm/v2/volumes") not in world.stage0.requests
    assert any("does not take data volumes" in line for line in world.lines)


def test_a_release_with_the_feature_and_no_volume_sends_keys_v2_with_none(make_world):
    world = make_world()
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["schema"] == "chutes-owner-vm/v2/keys" and world.stage0.keys["volumes"] == []
    assert world.stage0.result["volumes"] == [] and "volumes" not in world.state()["pending_claim"]


# --- the binding ----------------------------------------------------------------------------------------


def test_a_volume_moved_to_another_vm_is_refused_until_the_owner_confirms(make_world):
    """The volume, bound on this computer to another VM, is now attached to this VM."""
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v["binding"].update(vm_id=OTHER_VM))
    error = refused("volume_vm_changed", client(world).run)
    assert f"--accept-volume {volume_id}" in error.text and posts(world.stage0, "claim") == []
    prompts = []
    refused("volume_vm_changed", client(world, confirm=lambda text: prompts.append(text) or False).run)
    assert OTHER_VM in prompts[0] and vol.EXPOSURE_TEXT in prompts[0] and posts(world.stage0, "claim") == []
    assert vol.load(volume_id)["binding"]["vm_id"] == OTHER_VM
    assert client(world, volumes=options(accept=[volume_id])).run().kind == "unlocked"
    assert vol.load(volume_id)["binding"]["vm_id"] == VM_ID and world.stage0.keys["volumes"][0]["mode"] == "open"


def test_a_volume_bound_to_no_vm_and_a_changed_path_need_confirmation(make_world):
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v.update(binding={"vm_id": None, "mount_path": None, "confirmed_at": None}))
    refused("volume_vm_changed", client(world).run)
    client(world, volumes=options(accept=[volume_id])).run()
    keyring(world)
    world.new_boot()
    world.listing[0]["mount_path"] = "/srv/data"
    refused("volume_mount_path_changed", client(world).run)
    prompts = []
    assert client(world, confirm=lambda text: prompts.append(text) or True).run().kind == "unlocked"
    assert "/data" in prompts[0] and "/srv/data" in prompts[0]
    assert vol.load(volume_id)["binding"]["mount_path"] == "/srv/data"
    assert world.stage0.keys["volumes"][0]["mount_path"] == "/srv/data"


def test_an_invalid_listed_mount_path_is_refused_before_the_claim(make_world):
    world = make_world()
    attach(world, mount_path="/var/lib")
    refused("volume_mount_path_invalid", client(world).run)
    assert posts(world.stage0, "claim") == []


def test_a_platform_deleted_volume_listed_again_needs_confirmation(make_world):
    world = make_world()
    volume_id = initialise(world)
    vol.mark_platform_deleted(volume_id, "2026-10-31T12:00:00Z")
    refused("volume_vm_changed", client(world).run)
    prompts = []
    client(world, confirm=lambda text: prompts.append(text) or True).run()
    assert "deleted on 2026-10-31T12:00:00Z" in prompts[0]
    assert vol.load(volume_id)["platform_deleted_at"] is None


# --- the mode table ------------------------------------------------------------------------------------


def disk_used_by(volume_id, key, *, generation=1, ext4=True, release="s0-2604.1"):
    """A disk a first use completed on with ``key`` (record ``generation``)."""
    disk = FakeDataDisk(volume_id)
    disk.format(key)
    disk.luks["ext4"] = ext4
    disk.luks["record"] = {"volume_id": volume_id, "generation": generation, "stage0_release": release,
                           "written_at": 1792250000, "ext4_kbytes_written": 4096, "jbd2_sequence": 7}
    return disk


def local(world, volume_id, *, state="new", floor=0, key=None, pins=None, backup=True):
    value = vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(), vm_id=VM_ID,
                          mount_path="/data")
    value.update(state=state, generation_floor=floor, key=key or value["key"])
    if pins:
        value.update(luks_uuid=pins["uuid"], header_sha256=pins["header_sha256"], header_bytes=pins["header_bytes"])
    vol.create(value)
    if backup:
        keyring(world)
    return vol.load(volume_id)


@pytest.mark.parametrize("disk_state", ["luks2", "other"])
def test_no_state_and_a_used_disk_is_volume_key_missing_without_a_prompt(make_world, disk_state):
    world = make_world()
    volume_id = new_volume_id()
    disk = disk_used_by(volume_id, vol.b64(b"k" * 32)) if disk_state == "luks2" else FakeDataDisk(volume_id)
    disk.other = disk_state == "other"
    attach(world, volume_id, disk=disk)
    prompts = []
    error = refused("volume_key_missing", client(world, confirm=lambda text: prompts.append(text) or True).run)
    assert "key-restore" in error.text and prompts == [] and posts(world.stage0, "claim") == []


def test_new_and_a_luks2_disk_is_recover_never_a_format(make_world):
    """A key whose first-use result never reached this computer (a stale copy, say)."""
    world = make_world()
    volume_id = new_volume_id()
    key = vol.b64(b"q" * 32)
    disk = disk_used_by(volume_id, key, generation=3)
    attach(world, volume_id, disk=disk)
    local(world, volume_id, key=key)
    assert client(world).run().kind == "unlocked"
    entry = world.stage0.keys["volumes"][0]
    assert entry["mode"] == "recover" and entry["expected_header_sha256"] == disk.luks["header_sha256"]
    after = vol.load(volume_id)
    assert after["state"] == "initialised" and after["generation_floor"] == 4 and disk.formats == 1


@pytest.mark.parametrize("disk_kind, formats, read", [("blank", 1, 0), ("zeros", 2, 0), ("used", 1, 1)])
def test_first_use_started_resumes_and_never_reformats_once_a_record_exists(make_world, disk_kind, formats, read):
    world = make_world()
    volume_id = new_volume_id()
    key = vol.b64(b"r" * 32)
    disk = FakeDataDisk(volume_id)
    if disk_kind != "blank":
        disk = disk_used_by(volume_id, key)
        if disk_kind == "zeros":
            disk.luks["record"], disk.luks["ext4"] = None, False  # formatted, interrupted before the record
    attach(world, volume_id, disk=disk)
    local(world, volume_id, state="first_use_started", key=key)
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["mode"] == "resume_first_use"
    got = world.stage0.result["volumes"][0]
    assert (got["generation_read"], got["status"]) == (read, "mounted") and disk.formats == formats
    assert vol.load(volume_id)["state"] == "initialised"


def test_initialised_with_another_header_or_a_blank_disk_is_refused_before_the_claim(make_world):
    world = make_world()
    volume_id = initialise(world)
    disk = world.data_disks[vol.device_name(volume_id)]
    disk.luks["header_sha256"] = "9" * 64
    refused("volume_data_header_mismatch", client(world).run)
    disk.luks = None
    refused("volume_data_blank", client(world).run)
    disk.other = True
    refused("volume_data_luks_policy", client(world).run)
    assert posts(world.stage0, "claim") == []


def test_unknown_and_luks2_is_recover_with_the_observed_header(make_world):
    world = make_world()
    volume_id = new_volume_id()
    key = vol.b64(b"u" * 32)
    disk = disk_used_by(volume_id, key, generation=5)
    attach(world, volume_id, disk=disk)
    local(world, volume_id, state="unknown", floor=2, key=key)
    assert client(world).run().kind == "unlocked"
    entry = world.stage0.keys["volumes"][0]
    assert (entry["mode"], entry["expected_header_sha256"], entry["generation_floor"]) == (
        "recover", disk.luks["header_sha256"], 2)
    after = vol.load(volume_id)
    assert after["state"] == "initialised" and after["generation_floor"] == 6


def test_unknown_and_blank_is_refused_unless_the_owner_accepts_reinitialising(make_world):
    world = make_world()
    volume_id = new_volume_id()
    attach(world, volume_id)
    local(world, volume_id, state="unknown", floor=3)
    error = refused("volume_blank_after_use", client(world).run)
    assert f"--accept-reinitialise-volume {volume_id}" in error.text and posts(world.stage0, "claim") == []
    assert client(world, volumes=options(accept_reinitialise=[volume_id])).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["mode"] == "first_use"
    after = vol.load(volume_id)
    assert after["state"] == "initialised" and after["generation_floor"] == 1  # the floor restarted


def test_a_wrong_key_closes_only_the_volume_and_the_os_still_unlocks(make_world):
    world = make_world()
    volume_id = new_volume_id()
    disk = disk_used_by(volume_id, vol.b64(b"a" * 32))
    attach(world, volume_id, disk=disk)
    local(world, volume_id, state="unknown", key=vol.b64(b"b" * 32))
    assert client(world).run().kind == "unlocked"
    assert world.stage0.result["volumes"][0]["refusal"] == "volume_data_key_rejected"
    assert vol.load(volume_id)["state"] == "unknown"
    assert any(line.startswith("volume data1: closed (volume_data_key_rejected)") for line in world.lines)


def test_recover_on_zeros_is_unused_then_the_first_use_is_confirmed_and_finished(make_world):
    """An interrupted first use, then a restore: never a format by recover; the next unlock
    asks to finish the first use and sends resume_first_use."""
    world = make_world()
    volume_id = new_volume_id()
    key = vol.b64(b"z" * 32)
    disk = disk_used_by(volume_id, key)
    disk.luks["record"], disk.luks["ext4"] = None, False
    attach(world, volume_id, disk=disk)
    local(world, volume_id, state="unknown", key=key)
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["mode"] == "recover"
    assert world.stage0.result["volumes"][0]["refusal"] == "volume_data_unused" and disk.formats == 1
    assert vol.load(volume_id)["state"] == "first_use_started"
    world.new_boot()
    refused("volume_unconfirmed", client(world).run)
    prompts = []
    assert client(world, confirm=lambda text: prompts.append(text) or True).run().kind == "unlocked"
    assert "never finished" in prompts[0]
    assert world.stage0.keys["volumes"][0]["mode"] == "resume_first_use" and disk.formats == 2
    assert vol.load(volume_id)["state"] == "initialised"


def test_a_counter_regression_stays_open_until_accepted_once(make_world):
    world = make_world()
    volume_id = initialise(world)
    disk = world.data_disks[vol.device_name(volume_id)]
    disk.luks["counters_low"] = True
    assert client(world).run().kind == "unlocked"
    got = world.stage0.result["volumes"][0]
    assert (got["status"], got["fs_counters_ok"], got["generation_written"]) == ("open", False, got["generation_read"])
    assert any(f"--accept-volume-counters {volume_id}" in line for line in world.lines)
    floor = vol.load(volume_id)["generation_floor"]
    assert floor == got["generation_read"]
    world.new_boot()
    assert client(world, volumes=options(accept_counters=[volume_id])).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["accept_counters"] is True
    got = world.stage0.result["volumes"][0]
    # fs_counters_ok stays false when the owner re-baselined; the volume mounts.
    assert (got["status"], got["fs_counters_ok"]) == ("mounted", False)
    assert any("counters re-baselined" in line for line in world.lines)
    assert vol.load(volume_id)["generation_floor"] == got["generation_written"]
    world.new_boot()
    assert client(world).run().kind == "unlocked"  # re-baselined: no flag needed again
    assert world.stage0.result["volumes"][0]["fs_counters_ok"] is True


@pytest.mark.parametrize("knob, status, refusal, line", [
    ("needs_repair", "open", None, "needs a repair: in your OS or in rescue, run e2fsck -f /dev/mapper/ovol-"),
    ("mount_failed", "open", None, "the mount at /data failed (mount_failed)"),
    ("io_error", "closed", "volume_data_io_error", "closed (volume_data_io_error)"),
])
def test_a_damaged_volume_never_blocks_the_os(make_world, knob, status, refusal, line):
    world = make_world()
    volume_id = initialise(world)
    disk = world.data_disks[vol.device_name(volume_id)]
    if knob == "needs_repair":
        disk.fsck = "needs_repair"
    elif knob == "mount_failed":
        disk.mount_error = "mount_failed"
    else:
        disk.io_error = True
    before = vol.load(volume_id)
    assert client(world).run().kind == "unlocked"
    got = world.stage0.result["volumes"][0]
    assert (got["status"], got["refusal"]) == (status, refusal)
    assert any(line in text for text in world.lines)
    after = vol.load(volume_id)
    if status == "closed":
        assert after["generation_floor"] == before["generation_floor"]
    else:
        assert after["generation_floor"] == before["generation_floor"] + 1


def test_a_stale_disk_copy_is_closed_by_the_floor(make_world):
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v.update(generation_floor=9))
    keyring(world)
    disk = world.data_disks[vol.device_name(volume_id)]
    assert client(world).run().kind == "unlocked"
    assert world.stage0.result["volumes"][0]["refusal"] == "volume_data_generation_stale"
    assert disk.luks["record"]["generation"] < 9


# --- the gates before the session -------------------------------------------------------------------------


@pytest.mark.parametrize("phase", ["attaching", "detaching"])
def test_a_pending_attachment_operation_refuses(make_world, phase):
    world = make_world()
    attach(world, phase=phase)
    refused("volume_operation_pending", client(world, volumes=options(without=True)).run)
    assert posts(world.stage0, "claim") == []


def test_stage_0_seeing_other_disks_than_the_platform_lists_is_a_discovery_mismatch(make_world):
    world = make_world()
    volume_id = attach(world)
    world.listing = []
    refused("volume_discovery_mismatch", client(world).run)
    refused("volume_discovery_mismatch", client(world, volumes=options(without=True)).run)
    world.data_disks.clear()
    attach(world, volume_id)
    world.data_disks.clear()
    refused("volume_discovery_mismatch", client(world).run)
    assert posts(world.stage0, "claim") == []


def test_more_data_disks_than_stage_0_takes_is_relayed(make_world):
    world = make_world()
    attach(world)
    extra = FakeDataDisk(new_volume_id())
    world.data_disks[extra.device_name] = extra
    refused("volume_data_too_many", client(world).run)
    assert posts(world.stage0, "claim") == []


def test_a_bound_volume_that_is_not_listed_is_named_with_the_platforms_message(make_world):
    """A matter of availability, not custody: the unlock continues."""
    world = make_world()
    volume_id = initialise(world)
    detach(world, volume_id, message="owner_vm_volume_index_unstable")
    assert client(world).run().kind == "unlocked"
    assert any("volume data1, bound to this VM at /data, is not attached (the platform: available, Google Cloud "
               "did not place the disk where the VM's measurement expects it" in line
               and line.endswith("[owner_vm_volume_index_unstable])") for line in world.lines)
    assert ("volume-get", {"volume_id": volume_id}) in world.platform.calls


def test_a_tombstone_marks_the_volume_and_never_shreds_its_key(make_world):
    """The platform's word alone never shreds a key."""
    world = make_world()
    volume_id = initialise(world)
    key = vol.load(volume_id)["key"]
    detach(world, volume_id, state="deleted")
    assert client(world).run().kind == "unlocked"
    after = vol.load(volume_id)
    assert after["platform_deleted_at"] is not None and after["key"] == key
    assert any("list --prune" in line for line in world.lines)


# --- the TDX topology by count ----------------------------------------------------------------------------


def pd2_rtmr0():
    return fw.evaluate_rtmr0_template(PD2_TEMPLATE, hashlib.sha384(TDX_CFV).hexdigest())


def test_tdx_with_one_volume_expects_the_pd2_template(make_world):
    world = make_world(tee="tdx")
    world.hw_tdx["rtmr0"] = pd2_rtmr0()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    assert client(world).run().kind == "unlocked"
    measurements = world.verifier.manifests[-1].measurements
    assert measurements.rtmr0.upper() == pd2_rtmr0()
    assert getattr(measurements, "rtmr0_alternatives", None) is None
    assert any(line.startswith("RTMR0: 1 data volume attached (tdx-c3-standard-4-acpi3-pd2") for line in world.lines)
    # --without-volumes on TDX: the attached volume still counts (n = 1), no key is sent.
    world.new_boot()
    assert client(world, volumes=options(without=True)).run().kind == "unlocked"
    assert world.verifier.manifests[-1].measurements.rtmr0.upper() == pd2_rtmr0()
    assert world.stage0.keys["volumes"] == []


def test_tdx_without_a_volume_on_a_v2_release_expects_the_zero_volume_template(make_world):
    world = make_world(tee="tdx")
    assert client(world).run().kind == "unlocked"
    assert world.verifier.manifests[-1].measurements.rtmr0.upper() == gcp_tdx_template_rtmr0()


@pytest.mark.parametrize("listed, hardware_pd2", [(True, False), (False, True)])
def test_tdx_rtmr0_of_another_count_is_a_topology_mismatch(make_world, listed, hardware_pd2):
    world = make_world(tee="tdx")
    if hardware_pd2:
        world.hw_tdx["rtmr0"] = pd2_rtmr0()  # a disk attached that the platform does not list
    if listed:
        world.listing.append({"volume_id": (vid := new_volume_id()), "name": "data1",
                              "device_name": vol.device_name(vid), "size_gb": 20, "mount_path": "/data",
                              "phase": "attached"})
    error = refused("volume_topology_mismatch", client(world, volumes=options(without=True)).run)
    assert "no key was sent" in error.text
    assert world.verifier.manifests == [] and posts(world.stage0, "claim") == []


def test_tdx_with_a_volume_on_a_release_without_the_feature_is_release_unsupported(make_world):
    world = make_world(tee="tdx", data_volumes=False)
    world.hw_tdx["rtmr0"] = pd2_rtmr0()
    attach(world)
    error = refused("volume_release_unsupported", client(world).run)
    assert "boot-update" in error.text and posts(world.stage0, "claim") == []


def test_tdx_with_a_volume_on_an_unsigned_host_names_the_remedies(make_world):
    world = make_world(tee="tdx")
    world.hw_tdx["rtmr0"] = "ee" * 48  # a host whose ACPI tables no signed pd2 template gives
    attach(world)
    error = refused("evidence_failed", client(world).run)
    assert "rtmr0" in error.text and "Stop and Start" in error.text and "--without-volumes does not help" in error.text
    assert posts(world.stage0, "claim") == []


# --- the attached-later and detached layouts -------------------------------------------------------------


LAYOUT_OPTIONS = {"rtmr0_alternatives": [ACPI3_TEMPLATE, PD1_DETACHED_TEMPLATE], "pd2_alternatives": [PD2_ATTACHED_TEMPLATE]}


def rtmr0_of(template):
    return fw.evaluate_rtmr0_template(template, hashlib.sha384(TDX_CFV).hexdigest())


def test_a_volume_attached_after_create_unlocks_on_the_signed_attached_layout(make_world):
    world = make_world(tee="tdx", **LAYOUT_OPTIONS)
    world.hw_tdx["rtmr0"] = rtmr0_of(PD2_ATTACHED_TEMPLATE)
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    assert client(world).run().kind == "unlocked"
    measurements = world.verifier.manifests[-1].measurements
    # The count's template and its alternative go to the verifier, as the zero-volume ones do.
    assert measurements.rtmr0.upper() == pd2_rtmr0()
    assert [value.upper() for value in measurements.rtmr0_alternatives] == [rtmr0_of(PD2_ATTACHED_TEMPLATE)]
    assert ("RTMR0: 1 data volume attached (tdx-c3-standard-4-acpi3-pd2-attached, a signed value of the release)"
            in world.lines)
    # The create-time layout unlocks under the same entry.
    keyring(world)
    world.new_boot()
    world.hw_tdx["rtmr0"] = pd2_rtmr0()
    assert client(world).run().kind == "unlocked"
    assert "RTMR0: 1 data volume attached (tdx-c3-standard-4-acpi3-pd2, a signed value of the release)" in world.lines


def test_a_detached_vm_unlocks_without_a_volume_on_the_signed_detached_layout(make_world):
    world = make_world(tee="tdx", **LAYOUT_OPTIONS)
    world.hw_tdx["rtmr0"] = rtmr0_of(PD1_DETACHED_TEMPLATE)
    assert client(world).run().kind == "unlocked"
    assert world.verifier.manifests[-1].measurements.rtmr0.upper() == gcp_tdx_template_rtmr0()
    assert ("RTMR0: tdx-c3-standard-4-acpi3-pd1-detached, a VM created with a data volume booted after its detach "
            "(a signed alternative of the release)") in world.lines


@pytest.mark.parametrize("template, listed", [(PD2_ATTACHED_TEMPLATE, False), (PD1_DETACHED_TEMPLATE, True)])
def test_a_new_layout_of_another_count_is_a_topology_mismatch(make_world, template, listed):
    """An attached-later value with no volume listed is a disk the platform does not list; a
    detached value with one listed, a listed disk that is not attached."""
    world = make_world(tee="tdx", **LAYOUT_OPTIONS)
    world.hw_tdx["rtmr0"] = rtmr0_of(template)
    if listed:
        world.listing.append({"volume_id": (vid := new_volume_id()), "name": "data1",
                              "device_name": vol.device_name(vid), "size_gb": 20, "mount_path": "/data",
                              "phase": "attached"})
    error = refused("volume_topology_mismatch", client(world, volumes=options(without=True)).run)
    assert "no key was sent" in error.text
    assert world.verifier.manifests == [] and posts(world.stage0, "claim") == []


def test_the_attached_layout_needs_a_chutes_attest_that_reads_alternatives(make_world, monkeypatch):
    monkeypatch.setattr(ovm, "verifier_reads_rtmr0_alternatives", lambda: False)
    world = make_world(tee="tdx", **LAYOUT_OPTIONS)
    world.hw_tdx["rtmr0"] = rtmr0_of(PD2_ATTACHED_TEMPLATE)
    attach(world)
    error = refused("verifier_unsupported", client(world, volumes=options(without=True)).run)
    assert "tdx-c3-standard-4-acpi3-pd2-attached" in error.text
    assert world.verifier.manifests == [] and posts(world.stage0, "claim") == []


def test_a_volume_attached_after_create_on_a_release_without_that_layout_names_create_with_the_volume(make_world):
    """Stop and Start does not change the layout; the remedy is to create the VM with the volume."""
    world = make_world(tee="tdx")
    world.hw_tdx["rtmr0"] = rtmr0_of(PD2_ATTACHED_TEMPLATE)
    attach(world)
    error = refused("evidence_failed", client(world).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_ATTACHED_LATER_REMEDY
    assert "create the VM with the volume attached" in error.text and "Stop and Start" in error.text
    assert posts(world.stage0, "claim") == []
    # A release that signs the attached-later value names only the host remedy for a value it lacks.
    signed = make_world(tee="tdx", **LAYOUT_OPTIONS)
    signed.hw_tdx["rtmr0"] = "ee" * 48
    attach(signed)
    error = refused("evidence_failed", client(signed).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_VOLUME_REMEDY


def test_a_detached_vm_on_a_release_without_that_layout_names_attaching_a_volume_again(make_world):
    """A VM created with a volume, booted after its detach."""
    world = make_world(tee="tdx")
    world.hw_tdx["rtmr0"] = rtmr0_of(PD1_DETACHED_TEMPLATE)
    error = refused("evidence_failed", client(world).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_DETACHED_REMEDY
    assert "attach a data volume to it again" in error.text
    assert "Stop and Start the VM to move it to another host" in error.text


def test_a_count_0_rtmr0_refusal_names_moving_hosts(make_world):
    """With no volume, an unsigned host is moved by Stop and Start; on a release that
    signs the detached layout, a VM created with a volume boots without it only on its hosts."""
    signed = make_world(tee="tdx", **LAYOUT_OPTIONS)
    signed.hw_tdx["rtmr0"] = "ee" * 48
    error = refused("evidence_failed", client(signed).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_DETACHED_HOSTS_REMEDY.format(
        profiles="tdx-c3-standard-4-acpi3-pd1-detached")
    assert "Stop and Start the VM to move it to another host" in error.text
    assert "only on hosts of the signed detached layout (tdx-c3-standard-4-acpi3-pd1-detached)" in error.text
    assert "attach a data volume to it again" in error.text
    # A release without volumes: the host remedy alone.
    plain = make_world(tee="tdx", data_volumes=False)
    plain.hw_tdx["rtmr0"] = "ee" * 48
    assert refused("evidence_failed", client(plain).run).text == "verification failed: rtmr0" + ovm.TDX_HOST_REMEDY
    assert posts(signed.stage0, "claim") == [] and posts(plain.stage0, "claim") == []


def test_a_re_signed_release_that_accepts_the_layout_names_boot_update(make_world):
    """The catalog re-signs the VM's release to add the layouts after the owner
    approved its older entry. The client keeps verifying against the approved values, so the
    attached-later boot is refused, but the remedy is to approve the new variant (boot-update);
    after that approval it unlocks."""
    world = make_world(tee="tdx")  # the owner approved the release's entry without these layouts
    release = world.entry_dict["owner_vm"]["release"]
    resigned = world.publisher.entry("gcp", "tdx", data_volumes=True, artifact_id=world.selector["artifact_id"],
                                     **LAYOUT_OPTIONS)
    world.catalog_entries = [resigned]
    world.hw_tdx["rtmr0"] = rtmr0_of(PD2_ATTACHED_TEMPLATE)
    volume_id = attach(world)
    error = refused("evidence_failed", client(world).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_UNAPPROVED_REMEDY.format(
        release=release, profile="tdx-c3-standard-4-acpi3-pd2-attached", vm_id=VM_ID)
    assert f"chutes vm boot-update {VM_ID}" in error.text
    assert world.verifier.manifests[-1].measurements.rtmr0.upper() == pd2_rtmr0()  # still the approved values
    assert posts(world.stage0, "claim") == []
    # A re-signed entry that does not accept this boot leaves the layout remedy.
    world.catalog_entries = [world.publisher.entry("gcp", "tdx", data_volumes=True,
                                                   artifact_id=world.selector["artifact_id"],
                                                   rtmr0_alternatives=[ACPI3_TEMPLATE, PD1_DETACHED_TEMPLATE])]
    error = refused("evidence_failed", client(world).run)
    assert error.text == "verification failed: rtmr0" + ovm.TDX_ATTACHED_LATER_REMEDY
    # The owner approves the re-signed variant (what boot-update does): the attached layout unlocks.
    world.catalog_entries = [resigned]
    fresh = rel.fresh_entries(world.connection_answer()["trust_catalog"], profile="vms")
    plan = rel.plan_boot_update(world.state(), world.selector, fresh)
    assert plan.kind == "variant"
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    assert client(world).run().kind == "unlocked"
    assert "RTMR0: 1 data volume attached (tdx-c3-standard-4-acpi3-pd2-attached, a signed value of the release)" in (
        world.lines)


# --- persisted decisions and the crash points around the claim ---------------------------------------------


def test_the_decisions_are_persisted_before_the_claim(make_world, monkeypatch):
    world = make_world()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    monkeypatch.setattr(ovm.Stage0Client, "claim", lambda *args, **kwargs: (_ for _ in ()).throw(Crash()))
    with pytest.raises(Crash):
        client(world).run()
    pending = world.state()["pending_claim"]
    assert pending["volumes"] == [{"volume_id": volume_id, "mode": "first_use", "expected_header_sha256": None,
                                   "generation_floor": 0, "mount_path": "/data", "accept_counters": False}]
    assert vol.load(volume_id)["state"] == "first_use_started"


@pytest.mark.parametrize("point", ["volume_files", "commit"])
def test_a_crash_between_the_result_and_the_commit_resumes_from_the_persisted_decisions(make_world, monkeypatch, point):
    world = make_world()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    real_persist, real_commit = vol.persist_results, ovm.Stage0Client.commit
    if point == "volume_files":
        monkeypatch.setattr(vol, "persist_results", lambda *args: (_ for _ in ()).throw(Crash()))
    else:
        monkeypatch.setattr(ovm.Stage0Client, "commit", lambda *args, **kwargs: (_ for _ in ()).throw(Crash()))
    with pytest.raises(Crash):
        client(world).run()
    state = world.state()
    assert state["pending_claim"]["result_sha256"] is not None and state["pending_claim"]["volumes"]
    expected = "first_use_started" if point == "volume_files" else "initialised"
    assert vol.load(volume_id)["state"] == expected
    monkeypatch.setattr(vol, "persist_results", real_persist)
    monkeypatch.setattr(ovm.Stage0Client, "commit", real_commit)
    assert client(world).run().kind == "unlocked"
    assert posts(world.stage0, "keys") == [("POST", "/owner-vm/v1/keys")]  # never sent twice
    assert vol.load(volume_id)["state"] == "initialised" and "volumes" not in world.state()["pending_claim"]


def test_a_volume_file_changed_during_the_session_refuses_the_commit(make_world, monkeypatch):
    world = make_world()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    real_persist, real_commit = vol.persist_results, ovm.Stage0Client.commit
    monkeypatch.setattr(ovm.Stage0Client, "commit", lambda *args, **kwargs: (_ for _ in ()).throw(Crash()))
    monkeypatch.setattr(vol, "persist_results", lambda *args: (_ for _ in ()).throw(Crash()))
    with pytest.raises(Crash):
        client(world).run()
    monkeypatch.setattr(vol, "persist_results", real_persist)
    monkeypatch.setattr(ovm.Stage0Client, "commit", real_commit)
    vol.update(volume_id, lambda v: v.update(state="unknown"))  # another process meddled
    refused("volume_state_changed", client(world).run)
    assert world.stage0.committed is None


def tamper(world, change):
    def apply(result):
        change(result["volumes"][0])
        return result

    world.stage0.tamper_result = apply


@pytest.mark.parametrize("change, code", [
    (lambda v: v.update(mode="open"), "result_invalid"),
    (lambda v: v.update(volume_id=new_volume_id()), "result_invalid"),
    (lambda v: v.update(device_name="ovol-" + "0" * 32), "result_invalid"),
    (lambda v: v.update(generation_read=1, generation_written=2), "result_invalid"),
    (lambda v: v.update(mount_path="/srv"), "result_invalid"),
    (lambda v: v.update(status="mounted", fs_check="needs_repair"), "result_invalid"),
    (lambda v: v.update(refusal="volume_data_foreign"), "result_invalid"),
    (lambda v: v.update(generation_record={"volume_id": "x"}), "result_invalid"),
    (lambda v: v.pop("mount_error"), "result_invalid"),
])
def test_a_first_use_result_is_checked_per_volume_before_anything_is_saved(make_world, change, code):
    world = make_world()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    tamper(world, change)
    refused(code, client(world).run)
    assert world.state()["pending_claim"]["result_sha256"] is None and vol.load(volume_id)["state"] == "first_use_started"
    assert world.stage0.committed is None


@pytest.mark.parametrize("change, code", [
    (lambda v: v.update(header_sha256="7" * 64), "volume_data_header_mismatch"),
    (lambda v: v.update(generation_read=0, generation_written=1), "generation_stale"),
    (lambda v: v.update(status="closed", refusal="volume_data_unused", generation_written=None), "result_invalid"),
])
def test_an_open_result_keeps_its_pins_and_floor(make_world, change, code):
    world = make_world()
    initialise(world)
    tamper(world, change)
    refused(code, client(world).run)
    assert world.stage0.committed is None


def test_a_missing_or_extra_volume_outcome_is_refused(make_world):
    world = make_world()
    initialise(world)
    world.stage0.tamper_result = lambda result: {**result, "volumes": []}
    refused("result_invalid", client(world).run)
    world.new_boot()
    world.stage0.tamper_result = lambda result: {k: v for k, v in result.items() if k != "volumes"}
    refused("result_invalid", client(world).run)


def test_a_volume_key_equal_to_the_os_key_is_never_sent(make_world):
    world = make_world()
    volume_id = attach(world)
    value = vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(), vm_id=VM_ID,
                          mount_path="/data")
    value["key"] = world.state()["keys"]["volume_key"]
    vol.create(value)
    keyring(world)
    refused("volume_key_reused", client(world).run)
    assert posts(world.stage0, "claim") == []


# --- rescue -----------------------------------------------------------------------------------------------


def test_rescue_sends_an_initialised_volume_as_open_and_reports_it(make_world):
    world = make_world()
    volume_id = initialise(world)
    outcome = client(world).run(rescue=True)
    assert outcome.kind == "rescue"
    sent = world.stage0.keys["volumes"]
    assert [item["volume_id"] for item in sent] == [volume_id] and sent[0]["mode"] == "open"
    got = world.stage0.result["volumes"][0]
    assert got["status"] == "open" and got["mount_path"] == "/data" and got["generation_written"] == 2
    assert vol.load(volume_id)["generation_floor"] == 2
    assert any(line.startswith("volume data1: open in rescue (fs_check clean)") for line in world.lines)


def test_rescue_never_starts_a_first_use(make_world):
    world = make_world()
    assert client(world).run().kind == "unlocked"  # the OS volume is initialised
    world.new_boot()
    volume_id = attach(world)
    assert client(world, volumes=options(accept=[volume_id])).run(rescue=True).kind == "rescue"
    assert world.stage0.keys["volumes"] == [] and not vol.exists(volume_id)
    assert any("not opened in rescue" in line for line in world.lines)


def test_the_connection_volumes_are_strict(make_world):
    world = make_world()
    state = world.state()
    volume_id = attach(world)
    good = world.connection_answer()
    assert ovm.validate_connection(good, state)
    for change in (
        lambda a: a["volumes"][0].update(extra=1),
        lambda a: a["volumes"][0].update(device_name="ovol-" + "0" * 32),
        lambda a: a["volumes"][0].update(volume_id=volume_id.upper()),
        lambda a: a["volumes"][0].update(phase="releasing"),
        lambda a: a["volumes"][0].update(size_gb=5),
        lambda a: a["volumes"][0].update(name="Bad Name"),
        lambda a: a.update(volumes=a["volumes"] * 2),
        lambda a: a.update(volumes=[]),
        lambda a: a.update(volumes={"volume_id": volume_id}),
    ):
        answer = copy.deepcopy(good)
        change(answer)
        refused("discovery_invalid", ovm.validate_connection, answer, state)
    bare = dict(copy.deepcopy(good), backend="bare-metal")
    refused("discovery_invalid", ovm.validate_connection, bare, {**state, "backend": "bare-metal"})


def test_the_pending_claim_volumes_are_strict():
    entry = {"volume_id": new_volume_id(), "mode": "open", "expected_header_sha256": "a" * 64, "generation_floor": 1,
             "mount_path": "/data", "accept_counters": False}
    vol.validate_pending([entry])
    for change in (dict(mode="first_use"), dict(generation_floor=0), dict(mount_path="/etc"),
                   dict(accept_counters=1), dict(extra=1)):
        with pytest.raises(ValueError):
            vol.validate_pending([{**entry, **change}])
    with pytest.raises(ValueError):
        vol.validate_pending([])


def test_the_platforms_free_text_is_never_printed(make_world):
    """The controller's message is shown as fixed text and its code; anything else prints the
    generic text only (never the platform's words, never a terminal sequence)."""
    from chutes.entrypoint import owner_vm_volume_broker as broker

    world = make_world()
    volume_id = initialise(world)
    detach(world, volume_id, message="detached\x1b[2J by the controller")
    assert client(world).run().kind == "unlocked"
    line = next(text for text in world.lines if "is not attached" in text)
    assert "\x1b" not in line and "by the controller" not in line and broker.GENERIC_TEXT in line


# --- the per-volume result rules, directly ---------------------------------------------------------------

_VID = "11111111-1111-4111-8111-111111111111"


def outcome(**changes):
    """A valid open-volume outcome of a counter regression (record unchanged) and the decision sent."""
    got = {"volume_id": _VID, "device_name": vol.device_name(_VID), "mode": "open", "status": "open", "refusal": None,
           "luks_uuid": "u", "header_sha256": "a" * 64, "header_bytes": 1, "generation_read": 3,
           "generation_written": 3, "generation_record": None, "fs_check": None, "fs_counters_ok": False,
           "mount_path": "/data", "mount_error": None, **changes}
    sent = {"volume_id": _VID, "mode": "open", "expected_header_sha256": "a" * 64, "generation_floor": 3,
            "mount_path": "/data", "accept_counters": False}
    return [got], [sent]


def test_a_counter_regression_keeps_its_record_unchanged():
    assert vol.result_problem(*outcome(), rescue=False) is None
    for change in (dict(generation_written=4),  # the record advanced, yet no fs_check: not this outcome
                   dict(fs_counters_ok=True)):  # no fs_check and counters passed: no reason given
        problem = vol.result_problem(*outcome(**change), rescue=False)
        assert problem is not None and problem[0] == "result_invalid", change


@pytest.mark.parametrize("value", [None, 0, "false"])
def test_fs_counters_ok_is_always_a_boolean_also_on_a_closed_volume(value):
    closed = dict(status="closed", refusal="volume_data_key_rejected", generation_read=None, generation_written=None)
    assert vol.result_problem(*outcome(**closed, fs_counters_ok=True), rescue=False) is None
    problem = vol.result_problem(*outcome(**closed, fs_counters_ok=value), rescue=False)
    assert problem is not None and problem[0] == "result_invalid"


# --- names, the stale gate, closed volumes, owners and the floors -----------------------------------------


def test_a_known_volume_is_shown_by_this_clients_name_and_size(make_world):
    """A platform that relabels a known volume (another name and size) never sets the words the
    owner confirms on: the prompt, the refusal and the lines after the commit use this computer's
    name and size, and say what the platform calls it."""
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v["binding"].update(vm_id=OTHER_VM))
    world.listing[0].update(name="scratch-tmp", size_gb=10)
    error = refused("volume_vm_changed", client(world).run)
    assert error.text.startswith(f"volume data1 (20 GiB, {volume_id}) [the platform calls it scratch-tmp, 10 GiB]")
    prompts = []
    assert client(world, confirm=lambda text: prompts.append(text) or True).run().kind == "unlocked"
    assert f"volume data1 (20 GiB, {volume_id}) [the platform calls it scratch-tmp, 10 GiB]" in prompts[0]
    assert "volume scratch-tmp" not in prompts[0]
    assert any(line.startswith("volume data1: mounted at /data") for line in world.lines)
    assert not any(line.startswith("volume scratch-tmp") for line in world.lines)


def test_an_unknown_volume_goes_by_the_platforms_name_and_says_so(make_world):
    world = make_world()
    volume_id = attach(world, name="data9", size_gb=30)
    error = refused("volume_unconfirmed", client(world).run)
    assert f"volume data9 (30 GiB, {volume_id}; the platform's name, this computer has never seen it)" in error.text


def test_the_stale_gate_runs_again_after_a_confirmation_in_the_same_session(make_world):
    """A volume bound to another VM, confirmed here in this session, whose keyring backup is not
    current, is refused key_backup_stale before the claim; no key is sent."""
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v["binding"].update(vm_id=OTHER_VM))
    vol.update(volume_id, lambda v: v["backup"].update(header_sha256="0" * 64))  # its keyring holds another pin
    error = refused("key_backup_stale", client(world, volumes=options(accept=[volume_id])).run)
    assert "data1" in error.text and posts(world.stage0, "claim") == []
    assert vol.load(volume_id)["binding"]["vm_id"] == VM_ID  # confirmed: no second prompt after a key-backup
    keyring(world)
    assert client(world).run().kind == "unlocked" and world.stage0.keys["volumes"][0]["mode"] == "open"


@pytest.mark.parametrize("case", ["key_missing", "header_mismatch", "rescue_header_mismatch", "volume_unconfirmed",
                                  "blank_after_use"])
def test_a_refusal_that_stops_the_unlock_names_without_volumes(make_world, case):
    """A refusal that stops the unlock names --without-volumes, rescue included."""
    world = make_world()
    rescue = False
    if case == "key_missing":
        volume_id = new_volume_id()
        attach(world, volume_id, disk=disk_used_by(volume_id, vol.b64(b"k" * 32)))
        code = "volume_key_missing"
    elif case in ("header_mismatch", "rescue_header_mismatch"):
        volume_id = initialise(world)
        world.data_disks[vol.device_name(volume_id)].luks["header_sha256"] = "9" * 64
        code, rescue = "volume_data_header_mismatch", case.startswith("rescue")
    elif case == "volume_unconfirmed":
        attach(world)
        code = "volume_unconfirmed"
    else:
        volume_id = new_volume_id()
        attach(world, volume_id)
        local(world, volume_id, state="unknown", floor=3)
        code = "volume_blank_after_use"
    error = refused(code, client(world).run, rescue=rescue)
    assert vol.WITHOUT_TEXT in error.text and error.text.count("--without-volumes") == 1
    assert posts(world.stage0, "claim") == []


def test_a_closed_first_use_whose_record_advanced_keeps_its_state_and_resumes(make_world):
    """Stage 0 closes a first use whose e2fsck raised after record 1 (volume_data_io_error,
    read 0, written 1). The client takes no floor from it; the volume stays first_use_started and
    the next unlock resumes it without a format."""
    world = make_world()
    volume_id = attach(world)
    refused("key_backup_required", client(world, volumes=options(accept=[volume_id])).run)
    keyring(world)
    disk = world.data_disks[vol.device_name(volume_id)]
    disk.io_error_after_record = True
    assert client(world).run().kind == "unlocked"
    got = world.stage0.result["volumes"][0]
    assert (got["status"], got["refusal"], got["generation_read"], got["generation_written"]) == (
        "closed", "volume_data_io_error", 0, 1)
    after = vol.load(volume_id)
    assert (after["state"], after["generation_floor"], after["header_sha256"]) == ("first_use_started", 0, None)
    disk.io_error_after_record = False
    world.new_boot()
    assert client(world).run().kind == "unlocked"
    assert world.stage0.keys["volumes"][0]["mode"] == "resume_first_use" and disk.formats == 1
    assert vol.load(volume_id)["state"] == "initialised"


def test_a_closed_rescue_whose_record_advanced_never_raises_the_floor(make_world):
    """Stage 0 closes a rescue whose e2fsck -n raised after G+1. The floor stays; the next
    normal unlock opens the volume (its record is above the floor)."""
    world = make_world()
    volume_id = initialise(world)
    floor = vol.load(volume_id)["generation_floor"]
    disk = world.data_disks[vol.device_name(volume_id)]
    disk.io_error_after_record = True
    assert client(world).run(rescue=True).kind == "rescue"
    got = world.stage0.result["volumes"][0]
    assert (got["status"], got["refusal"], got["generation_written"]) == ("closed", "volume_data_io_error",
                                                                          got["generation_read"] + 1)
    assert vol.load(volume_id)["generation_floor"] == floor
    disk.io_error_after_record = False
    world.new_boot()
    assert client(world).run().kind == "unlocked"
    assert world.stage0.result["volumes"][0]["status"] == "mounted"


@pytest.mark.parametrize("refusal, accepted", [("volume_data_io_error", True), ("volume_data_foreign", False),
                                               ("volume_data_key_rejected", False),
                                               ("volume_data_generation_stale", False)])
def test_only_an_io_error_closes_a_volume_whose_record_advanced(refusal, accepted):
    """An advanced record in a closed outcome only with volume_data_io_error; and never a floor."""
    got, sent = outcome(status="closed", refusal=refusal, fs_counters_ok=True, generation_read=3,
                        generation_written=4)
    problem = vol.result_problem(got, sent, rescue=False)
    assert (problem is None) is accepted
    volume = {"state": "initialised", "luks_uuid": "u", "header_sha256": "a" * 64, "header_bytes": 1,
              "generation_floor": 3, "binding": {"vm_id": VM_ID, "mount_path": "/data", "confirmed_at": None}}
    assert vol.result_target(volume, sent[0], got[0])["generation_floor"] == 3


def test_a_recover_below_the_restored_floor_is_generation_stale():
    """The client's own backstop (stage 0 closes such a volume itself)."""
    got, sent = outcome(mode="recover", status="mounted", fs_check="clean", fs_counters_ok=True, generation_read=2,
                        generation_written=3,
                        generation_record={"volume_id": _VID, "generation": 2, "stage0_release": "s0",
                                           "written_at": 1, "ext4_kbytes_written": 1, "jbd2_sequence": 1})
    sent[0].update(mode="recover", generation_floor=5)
    assert vol.result_problem(got, sent, rescue=False)[0] == "generation_stale"
    sent[0]["generation_floor"] = 2
    assert vol.result_problem(got, sent, rescue=False) is None


def test_a_reinitialised_volume_restarts_its_floor_at_the_claim(make_world, monkeypatch):
    """A keyring written between the claim and the result must not carry the old floor, or a later
    recover of the reinitialised disk would be generation_stale."""
    world = make_world()
    volume_id = new_volume_id()
    attach(world, volume_id)
    local(world, volume_id, state="unknown", floor=3)
    monkeypatch.setattr(ovm.Stage0Client, "claim", lambda *args, **kwargs: (_ for _ in ()).throw(Crash()))
    with pytest.raises(Crash):
        client(world, volumes=options(accept_reinitialise=[volume_id])).run()
    after = vol.load(volume_id)
    assert (after["state"], after["generation_floor"]) == ("first_use_started", 0)


def test_a_volume_of_another_owner_or_profile_is_never_released(make_world):
    """A key goes only to a VM of the volume's own owner and website profile."""
    world = make_world()
    volume_id = initialise(world)
    vol.update(volume_id, lambda v: v.update(owner="55555555-5555-4555-8555-555555555555"))
    error = refused("volume_owner_mismatch", client(world).run)
    assert vol.WITHOUT_TEXT in error.text and posts(world.stage0, "claim") == []


# --- session refusals and stop causes, as the website words them -----------------------------------------


@pytest.mark.parametrize("code", ovm.VOLUME_SESSION_REFUSALS)
def test_a_volume_session_refusal_names_its_remedy(make_world, code):
    """The same remedy the website shows: Stop and Start, --without-volumes, or detach."""
    world = make_world()
    world.stage0.stage, world.stage0.refusal = "refused", code
    error = refused(code, client(world).run)
    assert "a data volume was not as your client expected, so the boot stage used no key" in error.text
    assert f"chutes vm stop {VM_ID}" in error.text and f"chutes vm unlock {VM_ID} --without-volumes" in error.text
    assert "detach it while the VM is stopped" in error.text


def test_more_data_disks_than_stage_0_takes_names_the_detach(make_world):
    world = make_world()
    attach(world)
    extra = FakeDataDisk(new_volume_id())
    world.data_disks[extra.device_name] = extra
    error = refused("volume_data_too_many", client(world).run)
    assert "detach the extra volume" in error.text and posts(world.stage0, "claim") == []


def test_the_connect_wait_says_why_the_platform_stopped_the_vm(make_world):
    """A stopped VM's cause, read once per stop from the website's VM answer."""
    world = make_world()
    world.platform_state = "stopped"
    world.stop_fields = {"stop_cause": "start_failed", "stop_detail": "owner_vm_volume_index_reseat"}
    runner = client(world)
    error = refused("vm_not_running", runner.run)
    assert error.text == "the VM is stopped (Stopped to re-seat the data volume. Start the VM again.)"
    refused("vm_not_running", runner.run)
    assert [op for op, _ in world.platform.calls].count("status") == 1  # once per stop, not every --watch pass
    world.stop_fields = {}
    assert refused("vm_not_running", client(world).run).text == "the VM is stopped"
