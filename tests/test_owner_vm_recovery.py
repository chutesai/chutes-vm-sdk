"""The key backup restores access (a restored or blank state never silently re-claims a disk
whose first unlock completed); the releaser refuses a revoked release; the old release's approval
is dropped at the first result under the new one; delete removes every local file of the VM.
"""

from __future__ import annotations

import datetime as dt
import os

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_trust
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_state as st
from owner_vm_support import (
    GCP_FIRMWARE,
    HW_TDX,
    NEXT_RELEASE,
    RELEASE,
    VM_ID,
    World,
    endorsement,
    gce_pki,
    install_endorsement,
    read_grant,
    store_record,
)

PASSPHRASE = "correct horse battery"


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


def refused(code, function, *args, **kwargs):
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        function(*args, **kwargs)
    assert caught.value.code == code, caught.value
    return caught.value


def posts(stage0, path):
    return [entry for entry in stage0.requests if entry == ("POST", f"/owner-vm/v1/{path}")]


def backup(world, name="vm.backup"):
    out = world.tmp / name
    ovm.key_backup(VM_ID, out, PASSPHRASE)
    return out


def lose_and_restore(world, path, **options):
    st.delete(VM_ID)
    return ovm.key_restore(path, PASSPHRASE, platform=world.platform, echo=world.lines.append, **options)


# --- the backup --------------------------------------------------------------------------------------


def test_the_backup_must_be_made_again_after_the_first_unlock(tdx):
    assert st.backup_current(tdx.state())  # before the first claim any verified backup restores
    pre_claim = backup(tdx)
    assert st.backup_current(tdx.state())
    assert tdx.client().run().kind == "unlocked"
    state = tdx.state()
    assert state["volume"]["state"] == "initialised" and not st.backup_current(state)
    backup(tdx, "after.backup")
    state = tdx.state()
    assert st.backup_current(state)
    assert state["backup"]["header_sha256"] == state["volume"]["header_sha256"]
    assert state["backup"]["generation_floor"] == 1
    assert st.decrypt_backup(pre_claim.read_bytes(), PASSPHRASE)["volume"]["state"] == "blank"
    held = st.decrypt_backup((tdx.tmp / "after.backup").read_bytes(), PASSPHRASE)["volume"]
    assert held["header_sha256"] == state["volume"]["header_sha256"] and held["luks_uuid"]


def test_key_backup_status_and_connect_blocks_until_the_backup_is_made_again(tdx, monkeypatch):
    status = CliRunner().invoke(app, ["vm", "key-backup", VM_ID, "--status"])
    assert status.exit_code == 0 and "Key backup: current" in status.output
    tdx.client().run()
    status = CliRunner().invoke(app, ["vm", "key-backup", VM_ID, "--status"])
    assert status.exit_code == 1 and "Key backup: stale" in status.output
    assert "volume header none (taken before the first unlock)" in status.output
    tunnels = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda *args, **kwargs: tunnels.append(args))
    monkeypatch.setattr(ovm.OwnerVmClient, "run", lambda self, **kwargs: pytest.fail("no unlock while stale"))
    outcome = CliRunner().invoke(app, ["vm", "connect", VM_ID])
    assert outcome.exit_code == 2 and "key_backup_stale" in outcome.output and tunnels == []
    outcome = CliRunner().invoke(app, ["vm", "key-backup", VM_ID, "--out", str(tdx.tmp / "b2")],
                                 input=f"{PASSPHRASE}\n{PASSPHRASE}\n")
    assert outcome.exit_code == 0 and "the volume's pins, header digest" in outcome.output
    status = CliRunner().invoke(app, ["vm", "key-backup", VM_ID, "--status"])
    assert status.exit_code == 0 and "Key backup: current" in status.output


def test_connect_blocks_right_after_the_first_unlock(tdx, monkeypatch):
    real_init = ovm.OwnerVmClient.__init__

    def init(self, vm_id, **kwargs):
        kwargs.update(platform=tdx.platform, verify=tdx.verifier, sleep=lambda seconds: None)
        real_init(self, vm_id, **kwargs)

    monkeypatch.setattr(ovm.OwnerVmClient, "__init__", init)
    tunnels = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda *args, **kwargs: tunnels.append(args))
    outcome = CliRunner().invoke(app, ["vm", "connect", VM_ID])
    assert outcome.exit_code == 2, outcome.output
    assert "Unlocked" in outcome.output  # the unlock completed (its commit cannot wait)
    assert "key_backup_stale" in outcome.output and "Your VM is unlocked, but your key backup" in outcome.output
    assert tunnels == [] and tdx.state()["volume"]["state"] == "initialised"


def test_a_pre_claim_backup_of_an_image_vm_restores(tdx):
    image = {
        "type": "image", "os": "ubuntu-24.04", "image_id": "77777777-7777-4777-8777-777777777777",
        "header_sha256": "1" * 64, "ciphertext_sha256": "2" * 64, "plaintext_sha256": "3" * 64,
        "plaintext_bytes": 3 * 1024**3, "image_key": st.b64(b"i" * 32),
    }
    st.update(VM_ID, lambda value: value.update(source=dict(image)))
    path = backup(tdx)
    state = lose_and_restore(tdx, path)
    assert state["source"] == image and state["volume"]["state"] == "unknown"
    # The first claim is made from the restored state (the platform says it never completed).
    tdx.first_claim_completed = False
    tdx.image_record = read_grant(store_record(image["image_id"], header_sha256=image["header_sha256"],
                                               ciphertext_sha256=image["ciphertext_sha256"],
                                               plaintext_sha256=image["plaintext_sha256"],
                                               plaintext_bytes=image["plaintext_bytes"]), VM_ID)
    assert tdx.client().run().kind == "unlocked"
    assert tdx.stage0.keys["source"]["image_key"] == image["image_key"]


# --- recovery by proof of ownership ------------------------------------------------------------------


def test_a_restored_pre_claim_backup_recovers_by_proof_of_ownership(tdx):
    """Back up before the first claim, first claim, delete the state, key-restore, new boot,
    run(): recovered by proof of ownership."""
    path = backup(tdx)
    tdx.client().run()
    tdx.new_boot()
    tdx.client().run()  # a second unlock: generation 2 on disk
    disk_header = tdx.disk.header()
    state = lose_and_restore(tdx, path)
    assert state["volume"]["state"] == "unknown" and state["volume"]["generation_floor"] == 0
    assert any("proves ownership" in line for line in tdx.lines)
    tdx.new_boot()
    outcome = tdx.client().run()
    assert outcome.kind == "unlocked"
    claim = tdx.stage0.claim
    assert claim["mode"] == "recover" and claim["expected_header_sha256"] == disk_header
    assert tdx.stage0.keys["generation_floor"] == 0  # the floor restarts from the backup's
    state = tdx.state()
    assert state["volume"]["state"] == "initialised" and state["volume"]["header_sha256"] == disk_header
    assert state["volume"]["luks_uuid"] == tdx.disk.luks["uuid"]
    assert state["volume"]["generation_floor"] == 3
    assert not st.backup_current(state)  # the restored backup holds no pins: make it again
    # A later boot is a normal unlock against the new pins.
    tdx.new_boot()
    assert tdx.client().run().kind == "unlocked" and tdx.stage0.claim["mode"] == "unlock"


def test_recovery_sends_the_key_only_after_the_exact_own_event(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.stage0.foreign_claim()
    refused("ownership_event_foreign", tdx.client().run)
    assert tdx.stage0.keys is None


def test_recovery_of_a_disk_your_key_does_not_open_is_refused(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.disk.luks["volume_key"] = st.b64(b"x" * 32)  # another owner's (or a swapped) LUKS disk
    error = refused("key_rejected", tdx.client().run)
    assert "recovery failed: your volume key does not open this disk" in error.text
    state = tdx.state()
    assert state["volume"]["state"] == "unknown" and state["volume"]["header_sha256"] is None


def test_recovery_of_another_vms_volume_is_refused(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.disk.luks["record"]["vm_id"] = "99999999-9999-4999-8999-999999999999"
    refused("volume_foreign", tdx.client().run)
    assert tdx.state()["volume"]["state"] == "unknown"


def test_recovery_result_must_name_the_header_stage_0_reported(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.stage0.tamper_result = lambda r: dict(r, header_sha256="0" * 64)
    refused("header_mismatch", tdx.client().run)
    assert tdx.state()["volume"]["state"] == "unknown"


def test_recovery_into_rescue(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    assert tdx.client().run(rescue=True).kind == "rescue"
    assert tdx.stage0.claim["mode"] == "recover" and tdx.stage0.claim["rescue"] is True
    assert tdx.state()["volume"]["state"] == "initialised"


def test_bare_metal_snp_recovery_needs_a_new_launch(make_world):
    snp = make_world(backend="bare-metal", tee="sev-snp")
    path = backup(snp)
    snp.client().run()  # launch 1
    lose_and_restore(snp, path)
    assert snp.state()["instance"]["last_claimed_launch_generation"] == 1  # max(backup 0, API 1)
    snp.new_boot(relaunch=False)
    refused("launch_already_claimed", snp.client().run)
    snp.new_boot()  # launch 2
    assert snp.client().run().kind == "unlocked" and snp.stage0.claim["mode"] == "recover"


def test_gcp_snp_recovery(make_world):
    gcp = make_world(backend="gcp", tee="sev-snp")
    blob, uefi = endorsement({4: GCP_FIRMWARE.lower()}, endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), blob, uefi)
    root = gce_pki()["root_der"]
    path = backup(gcp)
    gcp.client(firmware_root_der=root).run()
    lose_and_restore(gcp, path)
    install_endorsement(fw.firmware_dir(), blob, uefi)
    gcp.new_boot()
    assert gcp.client(firmware_root_der=root).run().kind == "unlocked"
    assert gcp.stage0.claim["mode"] == "recover"
    assert gcp.state()["volume"]["state"] == "initialised"


# --- a blank disk after a completed first claim ----------------------------------------------------


@pytest.mark.parametrize("completed", [True, "absent"])
def test_a_restored_state_never_reclaims_a_blank_disk_silently(tdx, completed):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.disk.luks = None  # the restored state now faces a blank disk
    tdx.first_claim_completed = completed
    error = refused("volume_blank_after_claim", tdx.client().run)
    assert "--accept-reinitialise" in error.text
    assert posts(tdx.stage0, "claim") == []


def test_accept_reinitialise_initialises_the_blank_disk_again(tdx):
    path = backup(tdx)
    tdx.client().run()
    tdx.new_boot()
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.disk.luks = None
    tdx.first_claim_completed = True
    assert tdx.client().run(accept_reinitialise=True).kind == "unlocked"
    assert tdx.stage0.claim["mode"] == "first_claim"
    assert tdx.state()["volume"]["generation_floor"] == 1


def test_a_restored_state_makes_the_first_claim_when_the_platform_says_none_completed(tdx):
    path = backup(tdx)
    lose_and_restore(tdx, path)
    tdx.first_claim_completed = False
    assert tdx.client().run().kind == "unlocked" and tdx.stage0.claim["mode"] == "first_claim"


def test_a_blank_state_refuses_a_blank_disk_the_platform_says_was_claimed(tdx):
    tdx.first_claim_completed = True
    refused("volume_blank_after_claim", tdx.client().run)
    assert tdx.client().run(accept_reinitialise=True).kind == "unlocked"


def test_a_restored_state_facing_an_initialised_disk_never_first_claims(tdx):
    path = backup(tdx)
    tdx.client().run()
    lose_and_restore(tdx, path)
    tdx.new_boot()
    tdx.client().run()
    assert tdx.stage0.claim["mode"] == "recover"  # never "first_claim" on a LUKS disk


def test_reinitialise_prompt_explains_the_replacement(tdx, monkeypatch):
    monkeypatch.setattr(ovm.OwnerVmClient, "run", lambda self, **kwargs: pytest.fail("declined"))
    outcome = CliRunner().invoke(app, ["vm", "unlock", VM_ID, "--accept-reinitialise"], input="n\n")
    assert outcome.exit_code == 1
    assert "Whatever the VM held is replaced" in outcome.output


def test_a_restore_never_leaves_a_blank_state(tdx):
    path = backup(tdx)
    state = lose_and_restore(tdx, path)
    assert state["volume"]["state"] == "unknown"
    merged = st.restore_merge(st.load(VM_ID), st.decrypt_backup(path.read_bytes(), PASSPHRASE), 0)
    assert merged["volume"]["state"] == "unknown"


def test_a_merge_keeps_the_pins_and_a_current_backup_record(tdx):
    path = backup(tdx)
    tdx.client().run()
    backup(tdx, "current.backup")
    before = tdx.state()
    merged = ovm.key_restore(path, PASSPHRASE, platform=tdx.platform, echo=lambda text: None)
    assert merged["volume"]["header_sha256"] == before["volume"]["header_sha256"]
    assert merged["backup"] == before["backup"] and st.backup_current(merged)


# --- revocation in the releaser ---------------------------------------------------------------------


@pytest.mark.parametrize("status,allowed", [("revoked", False), ("inactive", False), ("active", True),
                                            ("unlisted", True), (None, True), ("garbled", False)])
def test_the_releaser_enforces_revocation(tdx, status, allowed):
    entry = rel.verify_entry(tdx.entry_dict)
    state = tdx.state()
    evidence = ovm.Evidence(True, (), tdx.stage0.spki, "pem", None, None, "Intel TDX")
    connection = tdx.connection_answer()
    obs = ovm.Observation(
        connection=connection, entry=entry, evidence=evidence, log=[],
        status={"stage": "locked", "boot_id": tdx.stage0.boot_id, "launch_generation": 1},
        identity={"vm_id": VM_ID, "owner_user_id": state["owner"], "launch_generation": 1},
        volume={"state": "blank"}, rescue_requested=False, catalog_status=status,
    )
    decision = ovm.Releaser().decide(obs, state, ovm.Session())
    if allowed:
        assert decision.action == "claim"
    else:
        assert decision.action == "refuse" and decision.code == "stage0_revoked"


def test_no_fresh_catalog_warns_that_a_revocation_does_not_reach_the_client(make_world):
    world = make_world(backend="bare-metal", tee="tdx", fresh_catalog=False)
    world.client().run()
    assert any("Without the catalog, a revocation does not reach this client" in line for line in world.lines)


# --- no downgrade window after a lost commit response --------------------------------------------------


def _boot_update(world):
    newer = world.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE],
                                  hw_tdx={**HW_TDX, "rtmr2": "88" * 48})
    plan = rel.plan_boot_update(world.state(), world.selector,
                                rel.fresh_entries(world.publisher.envelope([world.entry_dict, newer]),
                                                  profile="vms"))
    st.update(VM_ID, lambda value: value.update(stage0=plan.stage0))
    world.booted_release = NEXT_RELEASE
    world.new_boot()
    world.catalog_entries, world.selector = [world.entry_dict, newer], dict(newer["selector"])
    world.hw_tdx["rtmr2"] = "88" * 48
    return newer


def test_the_old_release_is_dropped_even_when_the_commit_answer_is_lost(tdx):
    tdx.client().run()
    _boot_update(tdx)

    class Lost(ovm.Stage0Client):
        def commit(self, context, message, *, rescue):
            super().commit(context, message, rescue=rescue)
            raise ovm.Stage0Unreachable("the answer was lost")

    def factory(conn):
        endpoint = conn["endpoint"]
        return Lost(endpoint["host"], endpoint["attest_port"], endpoint["owner_port"], conn["claim_token"], 5.0)

    tdx.stage0.vanish_after_commit = True
    with pytest.raises(ovm.Stage0Unreachable):
        # The run ends at the lost answer (no automatic resume, which would recognise the handover).
        tdx.client(stage0_factory=factory, resume_attempts=0).run()
    stage0 = tdx.state()["stage0"]
    assert [a["entry"]["owner_vm"]["release"] for a in stage0["approved"]] == [NEXT_RELEASE]
    assert stage0["next_boot"] is None
    # The superseded release then boots: it is not approved.
    tdx.booted_release = RELEASE
    tdx.new_boot()
    tdx.catalog_entries, tdx.selector = [tdx.entry_dict], dict(tdx.entry_dict["selector"])
    tdx.hw_tdx["rtmr2"] = HW_TDX["rtmr2"]
    with pytest.raises(rel.ReleaseRefusal) as caught:
        tdx.client().run()
    assert caught.value.code == "stage0_not_approved"


def test_a_result_under_the_new_release_is_reconciled_on_the_next_connect(tdx):
    tdx.client().run()
    _boot_update(tdx)
    client = tdx.client()
    client._commit = lambda *args, **kwargs: (_ for _ in ()).throw(KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        client.run()
    # A state whose promotion was not written is reconciled.
    def unpromote(value):
        value["stage0"]["next_boot"] = value["stage0"]["approved"][0]
        value["stage0"]["approved"] = [rel.approval_for(rel.verify_entry(tdx.entry_dict))]

    st.update(VM_ID, unpromote)
    assert rel.reconcile(tdx.state()) is not None
    tdx.client().run()
    stage0 = tdx.state()["stage0"]
    assert [a["entry"]["owner_vm"]["release"] for a in stage0["approved"]] == [NEXT_RELEASE]
    assert any("approval of your previous boot stage was dropped" in line for line in tdx.lines)


# --- delete removes every file of the VM ----------------------------------------------------------------


def test_delete_removes_every_file_of_the_vm(tdx, monkeypatch, tmp_path):
    home = tmp_path / "home"
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "trust"))
    state = tdx.state()
    config = ovm.wireguard_config_path()
    config.parent.mkdir(parents=True)
    config.write_text(f"[Interface]\nPrivateKey = {state['keys']['wireguard_private_key']}\n")
    os.chmod(config, 0o600)
    trust = owner_trust.trust_dir()
    trust.mkdir(mode=0o700)
    (trust / f"{VM_ID}.json").write_text("{}")
    (st.state_dir() / f"{VM_ID}.session.lock").write_text("")
    backup(tdx)
    state = tdx.state()
    removed = ovm.forget(state)
    assert not config.exists() and not (trust / f"{VM_ID}.json").exists() and not st.exists(VM_ID)
    assert not [name for name in os.listdir(st.state_dir()) if name.startswith(VM_ID) or name.startswith(f".{VM_ID}")]
    assert config in removed
    assert "still holds this VM's keys: destroy every copy of it" in ovm.backup_reminder(state)


def test_delete_keeps_another_vms_tunnel_config(tdx, monkeypatch, tmp_path):
    home = tmp_path / "home"
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: home))
    config = ovm.wireguard_config_path()
    config.parent.mkdir(parents=True)
    config.write_text("[Interface]\nPrivateKey = " + st.b64(b"o" * 32) + "\n")
    os.chmod(config, 0o600)
    ovm.forget(tdx.state())
    assert config.exists()


def test_read_only_snp_copy_names_why_it_cannot_connect(make_world):
    snp = make_world(backend="bare-metal", tee="sev-snp")
    st.update(VM_ID, lambda value: value["instance"].update(snp_releaser=False))
    error = refused("snp_single_releaser", snp.client().run)
    assert "holds no tunnel for this boot" in error.text


# --- the recovery result's re-pin fields ----------------------------------------------------------


def _restored_and_rebooted(world, *, unlocks=1):
    path = backup(world)
    for index in range(unlocks):
        if index:
            world.new_boot()
        world.client().run()
    lose_and_restore(world, path)
    world.new_boot()


def test_recovery_repins_from_the_reported_record_and_launch(make_world):
    snp = make_world(backend="bare-metal", tee="sev-snp")
    _restored_and_rebooted(snp, unlocks=2)  # launches 1 and 2; restore -> last claimed 2; launch 3
    assert snp.client().run().kind == "unlocked"
    result = snp.stage0.result
    assert result["generation_record"]["generation"] == 2 and result["launch_generation"] == 3
    state = snp.state()
    assert state["volume"]["generation_floor"] == 3  # max(backup 0, record 2, written 3)
    assert state["instance"]["last_claimed_launch_generation"] == 3
    assert (state["volume"]["luks_uuid"], state["volume"]["header_bytes"]) == (
        snp.disk.luks["uuid"], snp.disk.luks["header_bytes"])


def test_a_reported_record_below_the_backups_floor_is_refused(tdx):
    _restored_and_rebooted(tdx, unlocks=2)  # the disk's record is 2
    st.update(VM_ID, lambda value: value["volume"].update(generation_floor=2))  # the backup's floor
    tdx.stage0.tamper_result = lambda r: dict(r, generation_record=dict(r["generation_record"], generation=1))
    error = refused("generation_stale", tdx.client().run)
    assert "below your backup's floor 2" in error.text
    assert tdx.state()["volume"]["state"] == "unknown" and posts(tdx.stage0, "commit") == []


@pytest.mark.parametrize(
    "tamper",
    [
        lambda r: {k: v for k, v in r.items() if k != "generation_record"},
        lambda r: {k: v for k, v in r.items() if k != "launch_generation"},
        lambda r: dict(r, generation_record=dict(r["generation_record"], generation=r["generation_written"])),
        lambda r: dict(r, launch_generation=r["launch_generation"] + 1),
        lambda r: dict(r, generation_record=r["generation_read"]),
        lambda r: dict(r, generation_record=dict(r["generation_record"], extra=1)),
        lambda r: dict(r, generation_record=dict(r["generation_record"], generation="2")),
    ],
)
def test_a_malformed_recovery_result_is_refused_before_anything_is_saved(tdx, tamper):
    _restored_and_rebooted(tdx, unlocks=2)
    tdx.stage0.tamper_result = tamper
    refused("result_invalid", tdx.client().run)
    assert tdx.state()["volume"]["state"] == "unknown" and posts(tdx.stage0, "commit") == []


def test_a_recovery_record_naming_another_vm_is_foreign(tdx):
    _restored_and_rebooted(tdx, unlocks=2)
    other = "99999999-9999-4999-8999-999999999999"
    tdx.stage0.tamper_result = lambda r: dict(r, generation_record=dict(r["generation_record"], vm_id=other))
    refused("volume_foreign", tdx.client().run)
    assert tdx.state()["volume"]["state"] == "unknown"


def test_only_a_recovery_result_carries_the_re_pin_fields(tdx):
    tdx.stage0.tamper_result = lambda r: dict(r, generation_record=0, launch_generation=1)
    refused("result_invalid", tdx.client().run)


def test_a_gcp_recovery_result_names_no_launch(make_world):
    gcp = make_world(backend="gcp", tee="sev-snp")
    blob, uefi = endorsement({4: GCP_FIRMWARE.lower()}, endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), blob, uefi)
    root = gce_pki()["root_der"]
    path = backup(gcp)
    gcp.client(firmware_root_der=root).run()
    lose_and_restore(gcp, path)
    install_endorsement(fw.firmware_dir(), blob, uefi)
    gcp.new_boot()
    gcp.stage0.tamper_result = lambda r: dict(r, launch_generation=1)
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        gcp.client(firmware_root_der=root).run()
    assert caught.value.code == "result_invalid"


def test_a_tdx_recovery_records_the_reported_launch(tdx):
    _restored_and_rebooted(tdx, unlocks=1)  # restore: last claimed = max(backup 0, API 1); launch 2
    assert tdx.state()["instance"]["last_claimed_launch_generation"] == 1
    tdx.client().run()
    assert tdx.stage0.result["launch_generation"] == 2
    assert tdx.state()["instance"]["last_claimed_launch_generation"] == 2


# --- the platform's optional first_claim_completed ---------------------------------------------------


@pytest.mark.parametrize("value,ok", [("absent", True), (True, True), (False, True), (None, False),
                                      ("yes", False), (1, False)])
def test_first_claim_completed_is_an_optional_boolean(tdx, value, ok):
    tdx.first_claim_completed = value
    answer = tdx.connection_answer()
    assert ("first_claim_completed" in answer) is (value != "absent")
    if ok:
        assert ovm.validate_connection(answer, tdx.state()) == answer
    else:
        with pytest.raises(ovm.OwnerVmRefusal) as caught:
            ovm.validate_connection(answer, tdx.state())
        assert caught.value.code == "discovery_invalid"
