"""``chutes vm volume create|list [--prune]|get|attach|detach|delete [--new-backup]|key-backup|
key-restore`` relayed by the website (faked behind
``website_auth.owner_vm_volume_request``), and the unlock/connect flags: ``--without-volumes``,
``--accept-volume``, ``--accept-volume-counters``, ``--accept-reinitialise-volume``, the prompt and
its non-interactive refusal, the connect gate after the session, and the BYOVM refusals."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_volumes as vol
from chutes.entrypoint import vm
from chutes.entrypoint import website_auth as auth
from owner_vm_support import GCP_FIRMWARE, VM_ID, World, endorsement, gce_pki, install_endorsement
from owner_vm_volume_support import FakeVolumeBroker, attach, be_view

PASS = "correct horse battery"
PROMPTED = f"{PASS}\n{PASS}\n"


def run(*args, **kwargs):
    return CliRunner().invoke(app, list(args), **kwargs)


@pytest.fixture
def world(tmp_path, monkeypatch):
    import datetime as dt

    from chutes.entrypoint import owner_vm_firmware as fw

    value = World(tmp_path / "w", monkeypatch, backend="gcp", tee="sev-snp", data_volumes=True)
    blob, uefi = endorsement({4: GCP_FIRMWARE.lower()}, endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), blob, uefi)
    yield value
    value.close()


@pytest.fixture
def broker(monkeypatch, world):
    fake = FakeVolumeBroker(vm_ids=[VM_ID])
    monkeypatch.setattr(auth, "owner_vm_volume_request", fake)
    monkeypatch.setattr(vm, "_sleep", lambda seconds: None)
    return fake


@pytest.fixture
def cli_client(monkeypatch, world):
    """``chutes vm unlock|connect`` build their client; the world's fakes stand in for the network."""
    built = []
    real = ovm.OwnerVmClient

    def factory(vm_id, **kwargs):
        built.append(kwargs)
        return real(vm_id, platform=world.platform, verify=world.verifier, sleep=lambda seconds: None, timeout=5.0,
                    firmware_root_der=gce_pki()["root_der"], echo=kwargs.get("echo", print),
                    volumes=kwargs.get("volumes"), confirm=kwargs.get("confirm"))

    monkeypatch.setattr(ovm, "OwnerVmClient", factory)
    return built


def created(broker, name="data1", size=20):
    outcome = run("vm", "volume", "create", name, "--size", str(size), "--zone", "us-central1-a",
                  "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    return next(view["volume_id"] for view in broker.views.values() if view["name"] == name)


# --- the volume verbs ---------------------------------------------------------------------------------


def test_create_list_and_get_show_the_platform_and_this_computer(broker):
    volume_id = created(broker)
    assert broker.calls[0] == ("create", {"name": "data1", "size_gb": 20, "zone": "us-central1-a"})
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert outcome.exit_code == 0 and volume_id in outcome.output and "no key on this computer" in outcome.output
    outcome = run("vm", "volume", "get", volume_id, "--profile", "vms")
    assert outcome.exit_code == 0 and "available" in outcome.output
    # A name the website reports is never resolved: only an id or this computer's own names.
    outcome = run("vm", "volume", "get", "data1", "--profile", "vms")
    assert outcome.exit_code == 5 and "volume_unknown" in outcome.output


@pytest.mark.parametrize("args, code", [
    (("bad name", "--size", "20"), "volume_name_invalid"),
    (("data1", "--size", "9"), "volume_size_invalid"),
    (("data1", "--size", "1025"), "volume_size_invalid"),
])
def test_create_checks_its_input_before_calling(broker, args, code):
    outcome = run("vm", "volume", "create", *args, "--zone", "us-central1-a", "--profile", "vms")
    assert outcome.exit_code == 1 and code in outcome.output and broker.calls == []


def test_attach_checks_the_path_pins_an_existing_binding_and_states_the_exposure(broker, world):
    volume_id = created(broker)
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--path", "/etc/x", "--profile", "vms")
    assert outcome.exit_code == 1 and "volume_mount_path_invalid" in outcome.output
    assert [op for op, _ in broker.calls] == ["create"]
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert vol.EXPOSURE_TEXT in outcome.output and "holds no key for it yet" in outcome.output
    assert ("attach", {"vm_id": VM_ID, "volume_id": volume_id, "mount_path": "/data"}) in broker.calls
    assert not vol.exists(volume_id)  # no key until the owner confirms at an unlock
    # With a key here (bound elsewhere), the owner's own attach re-pins the binding.
    value = vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(),
                          vm_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", mount_path="/srv")
    vol.create(value)
    run("vm", "volume", "detach", VM_ID, volume_id, "--profile", "vms")
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--path", "/srv/data", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    binding = vol.load(volume_id)["binding"]
    assert (binding["vm_id"], binding["mount_path"]) == (VM_ID, "/srv/data") and binding["confirmed_at"]


@pytest.mark.parametrize("attachment", [None, {"mount_path": "/home", "phase": "attaching"},
                                        {"mount_path": "/data", "phase": "detaching"}])
def test_an_attach_whose_answer_does_not_show_it_is_not_pinned(broker, world, attachment):
    volume_id = created(broker)
    vol.create(vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(),
                             vm_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", mount_path="/srv"))
    broker.attach_answer = lambda body: broker._operation(body, attachment)
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 1 and "broker_answer_invalid" in outcome.output
    assert vol.load(volume_id)["binding"]["vm_id"] == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


@pytest.mark.parametrize("change", [
    lambda a: a.update(volume_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
    lambda a: a.update(schema="chutes-owner-vm/v1/volume"),
    lambda a: a.update(extra=1),
    lambda a: a["attachment"].update(phase="releasing"),
])
def test_an_invalid_operation_answer_is_refused(broker, world, change):
    volume_id = created(broker)

    def answer(body):
        value = broker._operation(body, {"mount_path": "/data", "phase": "attaching"})
        change(value)
        return value

    broker.attach_answer = answer
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 1 and "broker_answer_invalid" in outcome.output


def test_the_records_are_strict(broker):
    from chutes.entrypoint import owner_vm_volume_broker as broker_module

    volume_id = created(broker)
    good = broker.views[volume_id]
    assert broker_module.validate_record(good, "get", volume_id=volume_id)["volume_id"] == volume_id
    for change in (dict(kind="owner_vm"), dict(custody="chutes_escrow"), dict(device_name="ovol-" + "0" * 32),
                   dict(message="Free text from the validator"), dict(state="attached"), dict(extra=1),
                   dict(size_gb=2048), dict(owner_id="nobody")):
        with pytest.raises(vol.VolumeRefusal) as caught:
            broker_module.validate_record({**good, **change}, "get")
        assert caught.value.code == "broker_answer_invalid"
    deleted = {**good, "state": "deleted"}
    with pytest.raises(vol.VolumeRefusal):
        broker_module.validate_list({"schema": "chutes-owner-vm/v1/volume-list", "enabled": True, "items": [deleted]})


def test_the_kill_switch_refuses_writes_and_list_says_so(broker, world):
    volume_id = created(broker)
    broker.enabled = False
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 1 and "owner_vm_volumes_closed" in outcome.output
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert outcome.exit_code == 0 and "not open for new volumes" in outcome.output and volume_id in outcome.output


def test_attach_and_detach_are_refused_while_the_vm_runs(broker):
    volume_id = created(broker)
    broker.vm_state = "running"
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 1 and "Stop the VM first" in outcome.output


def test_detach_clears_this_vms_binding(broker, world):
    volume_id = created(broker)
    vol.create(vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(), vm_id=VM_ID,
                             mount_path="/data"))
    run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    outcome = run("vm", "volume", "detach", VM_ID, "data1", "--profile", "vms")  # a local name resolves
    assert outcome.exit_code == 0, outcome.output
    assert vol.load(volume_id)["binding"] == {"vm_id": None, "mount_path": None, "confirmed_at": None}


def keyed(broker, world, name="data1"):
    volume_id = created(broker, name)
    vol.create(vol.new_state(volume_id=volume_id, name=name, size_gb=20, vm_state=world.state(), vm_id=VM_ID,
                             mount_path="/data"))
    return volume_id


def test_key_backup_and_key_restore_through_the_cli(broker, world, tmp_path):
    volume_id = keyed(broker, world)
    out = tmp_path / "volumes.keyring"
    outcome = run("vm", "volume", "key-backup", "--out", str(out), "--profile", "vms", input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    assert "Keyring backup verified" in outcome.output
    outcome = run("vm", "volume", "key-backup", "--out", str(out), "--profile", "vms", input=PROMPTED)
    assert outcome.exit_code == 1 and "backup_exists" in outcome.output
    vol.shred(volume_id)
    outcome = run("vm", "volume", "key-restore", str(out), input=f"{PASS}\n")
    assert outcome.exit_code == 0, outcome.output
    assert f"Restored volume {volume_id}: unknown." in outcome.output and "nothing is formatted" in outcome.output
    assert vol.load(volume_id)["state"] == "unknown"
    outcome = run("vm", "volume", "key-restore", str(out), input="a wrong passphrase\n")
    assert outcome.exit_code == 1 and "backup_invalid" in outcome.output


def test_delete_needs_a_detached_volume_waits_for_the_erase_then_shreds_and_asks_for_a_new_keyring(
        broker, world, tmp_path):
    one, two = keyed(broker, world, "data1"), keyed(broker, world, "data2")
    run("vm", "volume", "key-backup", "--out", str(tmp_path / "old.keyring"), "--profile", "vms",
        input=PROMPTED)
    run("vm", "volume", "attach", VM_ID, one, "--profile", "vms")
    outcome = run("vm", "volume", "delete", "--yes", one, "--profile", "vms")
    assert outcome.exit_code == 1 and "Detach it first" in outcome.output and vol.exists(one)
    run("vm", "volume", "detach", VM_ID, one, "--profile", "vms")
    broker.erase_ticks = 2
    outcome = run("vm", "volume", "delete", "--yes", one, "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert "Shredded its key" in outcome.output and not vol.exists(one)
    assert "now reads stale" in outcome.output and "destroy" in outcome.output  # no file listed yet
    assert "Destroy these older keyring backups" not in outcome.output
    assert vol.load_index()["rewrite_required"] == {"vms": [one]}
    outcome = run("vm", "volume", "key-backup", "--out", str(tmp_path / "new.keyring"), "--profile", "vms",
                  input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    old_sha = vol.load_index()["files"][0]["file_sha256"]
    assert f"sha256 {old_sha}" in outcome.output and "Destroy these older keyring backups" in outcome.output
    assert vol.backup_current(vol.load(two), vol.load_index())


def test_delete_with_new_backup_rewrites_at_once_and_lists_the_old_files(broker, world, tmp_path):
    one, two = keyed(broker, world, "data1"), keyed(broker, world, "data2")
    run("vm", "volume", "key-backup", "--out", str(tmp_path / "old.keyring"), "--profile", "vms",
        input=PROMPTED)
    old_sha = vol.load_index()["files"][0]["file_sha256"]
    outcome = run("vm", "volume", "delete", "--yes", one, "--new-backup", str(tmp_path / "new.keyring"), "--profile",
                  "vms", input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    assert "New keyring backup verified" in outcome.output and f"sha256 {old_sha}" in outcome.output
    assert vol.load_index()["rewrite_required"] == {} and vol.backup_current(vol.load(two), vol.load_index())
    assert "now reads stale" not in outcome.output
    content = vol.decrypt_keyring((tmp_path / "new.keyring").read_bytes(), PASS)
    assert [item["volume_id"] for item in content["volumes"]] == [two]
    assert vol.CRYPTO_ERASE_TEXT in outcome.output


def test_a_delete_still_erasing_keeps_the_key(broker, world, monkeypatch):
    one = keyed(broker, world)
    broker.erase_ticks = 10**6
    clock = iter(range(0, 10**6, 60))
    monkeypatch.setattr(vm, "_monotonic", lambda: next(clock))
    outcome = run("vm", "volume", "delete", "--yes", one, "--profile", "vms")
    assert outcome.exit_code == 0 and "run this command again" in outcome.output and vol.exists(one)


def test_list_marks_a_tombstone_and_only_prune_forgets_the_key(broker, world, tmp_path):
    """A website delete is reconciled, but the key is shredded only on the owner's word."""
    one = keyed(broker, world)
    broker.views[one].update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert "deleted on the platform" in outcome.output and "--prune" in outcome.output
    assert vol.exists(one) and vol.load(one)["platform_deleted_at"]
    outcome = run("vm", "volume", "list", "--profile", "vms", "--prune")
    assert outcome.exit_code == 0, outcome.output
    assert f"Forgot the key of volume {one}" in outcome.output and not vol.exists(one)


# --- unlock and connect with volumes ---------------------------------------------------------------------


def test_the_volume_flags_are_for_owner_vms_only(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    other = "12345678-1234-4234-8234-123456789abc"
    for flags in (["--without-volumes"], ["--accept-volume", other]):
        outcome = run("vm", "connect", other, *flags)
        assert outcome.exit_code == 2 and "owner-administered" in outcome.output


@pytest.mark.parametrize("flag", ["--accept-volume", "--accept-volume-counters", "--accept-reinitialise-volume"])
def test_watch_never_takes_an_accept_volume_flag(world, flag):
    outcome = run("vm", "unlock", VM_ID, "--watch", flag, "data1")
    assert outcome.exit_code == 2 and "--watch runs unattended" in outcome.output


def test_an_unknown_volume_name_in_a_flag_is_refused(world, cli_client):
    outcome = run("vm", "unlock", VM_ID, "--accept-volume", "website-name")
    assert outcome.exit_code == 5 and "volume_unknown" in outcome.output and cli_client == []


def test_unlock_asks_at_a_terminal_and_refuses_without_one(world, cli_client, monkeypatch):
    volume_id = attach(world)
    monkeypatch.setattr(vm, "_interactive", lambda: False)
    outcome = run("vm", "unlock", VM_ID)
    assert outcome.exit_code == 1 and "volume_unconfirmed" in outcome.output and not vol.exists(volume_id)
    assert cli_client[-1]["confirm"] is None
    monkeypatch.setattr(vm, "_interactive", lambda: True)
    outcome = run("vm", "unlock", VM_ID, input="n\n")
    assert outcome.exit_code == 1 and "volume_unconfirmed" in outcome.output and not vol.exists(volume_id)
    outcome = run("vm", "unlock", VM_ID, input="y\n")
    assert outcome.exit_code == 1 and "key_backup_required" in outcome.output and vol.exists(volume_id)
    assert "formats the whole disk" in outcome.output


def test_unlock_with_accept_volume_by_id_then_a_keyring_unlocks(world, cli_client, monkeypatch, tmp_path):
    volume_id = attach(world)
    monkeypatch.setattr(vm, "_interactive", lambda: False)
    outcome = run("vm", "unlock", VM_ID, "--accept-volume", volume_id)
    assert outcome.exit_code == 1 and "key_backup_required" in outcome.output
    assert cli_client[-1]["volumes"].accept == frozenset({volume_id})
    vol.key_backup("vms", tmp_path / "k.keyring", PASS)
    outcome = run("vm", "unlock", VM_ID)
    assert outcome.exit_code == 0, outcome.output
    assert "volume data1: mounted at /data" in outcome.output
    assert "Warning: Your VM is unlocked, but your keyring backup" in outcome.output  # pinned in this session


def test_connect_refuses_before_the_tunnel_for_a_volume_pinned_in_the_session(world, monkeypatch, tmp_path):
    volume_id = attach(world)
    state = world.state()
    value = vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=state, vm_id=VM_ID,
                          mount_path="/data")
    value.update(state="initialised", luks_uuid="u", header_sha256="ab" * 32, header_bytes=1, generation_floor=1)
    vol.create(value)
    tunnels = []
    state["boot"] = {"boot_id": "b", "launch_generation": None, "rescue": False,
                     "server_public_key": vol.b64(b"s" * 32), "listen_port": 51820,
                     "overlay_server_ip": "10.66.0.1", "client_address": "10.66.0.2/32", "result_sha256": "a" * 64}

    def fake_run(self, rescue=False, accept_reinitialise=False):
        return ovm.Outcome("unlocked", state, world.connection_answer())

    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(ovm, "tunnel_up", lambda *args, **kwargs: tunnels.append(args))
    monkeypatch.setattr(ovm, "userspace_tunnel", lambda *args, **kwargs: tunnels.append(args) or tmp_path / "t.json")
    monkeypatch.setattr(vm, "_backup_current_or_refuse", lambda state, after_unlock: None)
    outcome = run("vm", "connect", VM_ID)
    assert outcome.exit_code == 1 and "key_backup_stale" in outcome.output and tunnels == []
    outcome = run("vm", "connect", VM_ID, "--without-volumes", "--tunnel-only")
    assert outcome.exit_code == 0, outcome.output
    assert len(tunnels) == 1


def test_prune_never_forgets_a_volume_the_platform_lists_again(broker, world):
    one = keyed(broker, world)
    vol.mark_platform_deleted(one, "2026-10-31T12:00:00Z")  # an earlier tombstone, now contradicted
    outcome = run("vm", "volume", "list", "--profile", "vms", "--prune")
    assert outcome.exit_code == 0, outcome.output
    assert "lists it again; its key is kept" in outcome.output and vol.exists(one)


# The Chutes API's real message forms (``volume_<op>_<outcome>:<GCE code>``, ``controller_<ExceptionClass>``
# notes, the index codes) and failure codes (GCE codes, provider codes).
REAL_MESSAGES = [
    ("volume_attach_uncertain:RESOURCE_IN_USE_BY_ANOTHER_RESOURCE", "the attach did not confirm"),
    ("volume_detach_failed:RESOURCE_NOT_READY", "the detach did not complete"),
    ("volume_attach_failed:412", "the attach did not complete"),
    ("volume_attach_completed_late", "a cancelled attach completed after all"),
    ("owner_vm_volume_index_unstable", "Google Cloud did not place the disk"),
    ("owner_vm_volume_index_reseat", "re-seating the volume"),
    ("controller_TimeoutError", "deferred this volume's work"),
    ("controller_timeout", "deferred this volume's work"),
    ("provider_vol_retries_exhausted", "reported a change for this volume"),
]


@pytest.mark.parametrize("message, text", REAL_MESSAGES)
def test_the_apis_real_messages_are_accepted_and_shown_as_fixed_text(broker, world, message, text):
    volume_id = created(broker)
    broker.views[volume_id]["message"] = message
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    line = next(item for item in outcome.output.splitlines() if item.startswith(volume_id))
    assert text in line and f"[{message}]" in line


@pytest.mark.parametrize("failure_code", ["RESOURCE_NOT_FOUND", "provider_disk_mismatch", "QUOTA_EXCEEDED", "412"])
def test_the_apis_failure_codes_are_accepted(broker, failure_code):
    volume_id = created(broker)
    broker.views[volume_id].update(state="failed", failure_code=failure_code, message=failure_code)
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert f"failed: {failure_code}" in outcome.output


@pytest.mark.parametrize("message", ["attach failed: disk busy", "volume_attach_failed:RESOURCE IN USE",
                                     "volume_attach_failed:", ":RESOURCE", "x" * 65, "volume_attach_failed:" + "A" * 129])
def test_a_message_that_is_not_a_code_is_refused(broker, message):
    from chutes.entrypoint import owner_vm_volume_broker as broker_module

    volume_id = created(broker)
    with pytest.raises(vol.VolumeRefusal) as caught:
        broker_module.validate_record({**broker.views[volume_id], "message": message}, "get")
    assert caught.value.code == "broker_answer_invalid"


# --- keyrings, prompts and refusals through the CLI ---------------------------------------------------


def test_deletes_and_a_prune_through_the_cli_never_list_the_last_cover(broker, world, tmp_path):
    """Delete W with --new-backup k3, then delete Y on the website and prune: k3 (X's only
    unlisted keyring) is never listed, and the client asks for a new keyring."""
    w, x = keyed(broker, world, "data-w"), keyed(broker, world, "data-x")
    run("vm", "volume", "key-backup", "--out", str(tmp_path / "k1"), "--profile", "vms", input=PROMPTED)
    y = keyed(broker, world, "data-y")
    run("vm", "volume", "key-backup", "--out", str(tmp_path / "k2"), "--profile", "vms", input=PROMPTED)
    outcome = run("vm", "volume", "delete", "--yes", w, "--new-backup", str(tmp_path / "k3"), "--profile", "vms",
                  input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    sha = {name: vol.sha256_hex((tmp_path / name).read_bytes()) for name in ("k1", "k2", "k3")}
    assert f"sha256 {sha['k1']}" in outcome.output and f"sha256 {sha['k2']}" in outcome.output
    broker.views[y].update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
    assert run("vm", "volume", "list", "--profile", "vms").exit_code == 0
    outcome = run("vm", "volume", "list", "--profile", "vms", "--prune")
    assert outcome.exit_code == 0, outcome.output
    assert f"Forgot the key of volume {y}" in outcome.output
    assert sha["k3"] not in outcome.output and "now reads stale" in outcome.output
    assert not vol.backup_current(vol.load(x), vol.load_index())
    outcome = run("vm", "volume", "key-backup", "--out", str(tmp_path / "k4"), "--profile", "vms",
                  input=PROMPTED)
    assert outcome.exit_code == 0 and f"sha256 {sha['k3']}" in outcome.output
    assert vol.backup_current(vol.load(x), vol.load_index())


def test_delete_new_backup_refuses_a_short_passphrase_before_the_platform_delete(broker, world, tmp_path):
    """The passphrase is checked before the erase, not after it."""
    one = keyed(broker, world)
    outcome = run("vm", "volume", "delete", "--yes", one, "--new-backup", str(tmp_path / "k"), "--profile", "vms",
                  input="short\nshort\n")
    assert outcome.exit_code == 1 and "backup_passphrase" in outcome.output
    assert [op for op, _ in broker.calls] == ["create"] and vol.exists(one)


def test_attach_refuses_a_volume_of_another_profile_or_owner(broker, world):
    """The owner's attach never pins a binding across profiles or owners."""
    volume_id = keyed(broker, world)
    vol.update(volume_id, lambda v: v.update(owner="55555555-5555-4555-8555-555555555555"))
    outcome = run("vm", "volume", "attach", VM_ID, volume_id, "--profile", "vms")
    assert outcome.exit_code == 1 and "volume_owner_mismatch" in outcome.output
    assert [op for op, _ in broker.calls] == ["create"]


def test_the_reinitialise_prompt_names_the_volume(world, cli_client):
    volume_id = attach(world)
    vol.create(vol.new_state(volume_id=volume_id, name="data1", size_gb=20, vm_state=world.state(), vm_id=VM_ID,
                             mount_path="/data"))
    outcome = run("vm", "unlock", VM_ID, "--accept-reinitialise-volume", "data1", input="n\n")
    assert outcome.exit_code == 1 and f"--accept-reinitialise-volume data1 ({volume_id})" in outcome.output
    assert cli_client == []


def test_watch_never_prompts_even_at_a_terminal(world, monkeypatch):
    """--watch runs unattended: its client never gets a confirm."""
    seen = []

    class Client:
        def __init__(self, vm_id, **kwargs):
            seen.append(kwargs)

        def run(self, **kwargs):
            raise ovm.OwnerVmRefusal("volume_unconfirmed", "needs a confirmation")

    monkeypatch.setattr(vm, "_interactive", lambda: True)
    monkeypatch.setattr(ovm, "OwnerVmClient", Client)
    outcome = run("vm", "unlock", VM_ID, "--watch")
    assert outcome.exit_code == 1 and "volume_unconfirmed" in outcome.output
    assert seen and seen[0]["confirm"] is None
    seen.clear()
    run("vm", "unlock", VM_ID)
    assert seen[0]["confirm"] is not None  # the same terminal without --watch asks


def test_the_cli_never_prints_local_variables_in_a_traceback():
    """The root app disables typer's locals in pretty tracebacks (the states in a frame hold keys)."""
    from chutes import cli

    assert cli.app.pretty_exceptions_show_locals is False


# --- the platform's erase, forget, detach and stop answers ----------------------------------------------


def test_a_prune_while_the_platform_still_erases(broker, world, tmp_path):
    """Right after a website delete the platform still erases (deleting): the client keeps the
    key, says so, says nothing was pruned yet and to prune again once the volume reads deleted."""
    one = keyed(broker, world)
    broker.views[one].update(state="deleting")
    broker.erase_ticks = 10**6
    outcome = run("vm", "volume", "list", "--profile", "vms", "--prune")
    assert outcome.exit_code == 0, outcome.output
    assert "is erasing on the platform: run chutes vm volume list --profile vms --prune again" in outcome.output
    assert "Nothing was pruned yet" in outcome.output and "Forgot the key" not in outcome.output
    assert vol.exists(one)
    outcome = run("vm", "volume", "list", "--profile", "vms")
    assert "is erasing on the platform" in outcome.output and "Nothing was pruned" not in outcome.output
    broker.views[one].update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
    run("vm", "volume", "list", "--profile", "vms")
    outcome = run("vm", "volume", "list", "--profile", "vms", "--prune")
    assert f"Forgot the key of volume {one}" in outcome.output and not vol.exists(one)


def test_forget_is_refused_while_the_platform_lists_the_volume_as_live(broker, world):
    one = keyed(broker, world)
    outcome = run("vm", "volume", "forget", one, "--profile", "vms", "--yes")
    assert outcome.exit_code == 1 and "volume_live" in outcome.output and vol.exists(one)


@pytest.mark.parametrize("platform", ["tombstone", "not_found", "revoked", "no_pairing"])
def test_forget_after_the_platform_no_longer_shows_the_volume(broker, world, monkeypatch, tmp_path, platform):
    """Local only, confirmed by the typed name; marks the keyrings for rewrite as a delete does."""
    one, two = keyed(broker, world, "data1"), keyed(broker, world, "data2")
    run("vm", "volume", "key-backup", "--out", str(tmp_path / "k1"), "--profile", "vms", input=PROMPTED)
    if platform == "tombstone":
        broker.views[one].update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
    elif platform == "not_found":
        broker.views.pop(one)
    else:
        def refuse(profile, operation, body):
            if platform == "no_pairing":
                raise ValueError("The CLI session ended. Run vms auth login --profile vms.")
            raise auth.BrokerRefusal(f"owner-vm/volumes/{operation}", 403, "compute_access_required")

        monkeypatch.setattr(auth, "owner_vm_volume_request", refuse)
    outcome = run("vm", "volume", "forget", "data1", "--profile", "vms", input="data2\n")
    assert outcome.exit_code == 1 and "volume_forget_unconfirmed" in outcome.output and vol.exists(one)
    outcome = run("vm", "volume", "forget", "data1", "--profile", "vms", input="data1\n")
    assert outcome.exit_code == 0, outcome.output
    assert f"Forgot the key of volume {one}" in outcome.output and not vol.exists(one)
    assert vol.rewrite_pending(vol.load_index(), "vms") == [one]
    assert not vol.backup_current(vol.load(two), vol.load_index()) and "now reads stale" in outcome.output
    assert not any(op in ("delete", "detach") for op, _ in broker.calls)


def test_forget_needs_the_id_with_yes_and_an_answer_from_the_website(broker, world, monkeypatch):
    one = keyed(broker, world)
    broker.views[one].update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
    outcome = run("vm", "volume", "forget", "data1", "--profile", "vms", "--yes")
    assert outcome.exit_code == 5 and "with --yes, name the volume by its id" in outcome.output and vol.exists(one)
    import requests

    def unavailable(profile, operation, body):
        raise requests.ConnectionError("down")

    monkeypatch.setattr(auth, "owner_vm_volume_request", unavailable)
    outcome = run("vm", "volume", "forget", one, "--profile", "vms", "--yes")
    assert outcome.exit_code == 12 and "volume_platform_unanswered" in outcome.output and vol.exists(one)
    monkeypatch.setattr(auth, "owner_vm_volume_request", broker)
    outcome = run("vm", "volume", "forget", one, "--profile", "vms", "--yes")
    assert outcome.exit_code == 0 and not vol.exists(one)
    outcome = run("vm", "volume", "forget", one, "--profile", "vms", "--yes")
    assert outcome.exit_code == 5 and "volume_unknown" in outcome.output


def test_a_detach_the_platform_no_longer_holds_clears_the_binding(broker, world):
    """A retried detach after a lost answer: volume_not_available has a detach text, and the
    client reads the volume and clears its binding to this VM."""
    one = keyed(broker, world)
    run("vm", "volume", "attach", VM_ID, one, "--profile", "vms")
    assert vol.load(one)["binding"]["vm_id"] == VM_ID
    broker.views[one] = be_view(one, "data1", state="available")  # the first detach landed; its answer was lost
    outcome = run("vm", "volume", "detach", VM_ID, one, "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert "is not attached to VM" in outcome.output and "(it reads available)" in outcome.output
    assert vol.load(one)["binding"] == {"vm_id": None, "mount_path": None, "confirmed_at": None}
    from chutes.entrypoint import owner_vm_volume_broker as broker_module

    refusal = broker_module._refused("detach", 409, "volume_not_available")
    assert "not attached to this VM" in refusal.text
    assert "attached, still being created" in broker_module._refused("attach", 409, "volume_not_available").text


def test_a_tdx_layout_refusal_prints_the_websites_remedy_and_keeps_the_binding(broker, world):
    """The website's TDX layout refusals (409 on attach and detach) print its sentences, not only
    the code."""
    one = keyed(broker, world)
    before = vol.load(one)["binding"]
    broker.layout_refused = {"attach"}
    outcome = run("vm", "volume", "attach", VM_ID, one, "--profile", "vms")
    assert outcome.exit_code != 0
    assert ("On this release, an Intel TDX VM takes a data volume only when it is created with one. Create the VM "
            "with the volume.") in " ".join(outcome.output.split())
    assert vol.load(one)["binding"] == before  # nothing attached, nothing pinned
    broker.layout_refused = {"detach"}
    run("vm", "volume", "attach", VM_ID, one, "--profile", "vms")
    outcome = run("vm", "volume", "detach", VM_ID, one, "--profile", "vms")
    assert outcome.exit_code != 0
    assert "This VM can't boot without its volume on this release." in " ".join(outcome.output.split())
    assert vol.load(one)["binding"]["vm_id"] == VM_ID


def test_a_detach_refused_while_the_volume_is_still_on_this_vm_keeps_the_binding(broker, world, monkeypatch):
    one = keyed(broker, world)
    run("vm", "volume", "attach", VM_ID, one, "--profile", "vms")
    original = broker.__call__

    def busy(profile, operation, body):
        if operation == "detach":
            raise auth.BrokerRefusal("owner-vm/volumes/detach", 409, "volume_not_available")
        return original(profile, operation, body)

    monkeypatch.setattr(auth, "owner_vm_volume_request", busy)
    outcome = run("vm", "volume", "detach", VM_ID, one, "--profile", "vms")
    assert outcome.exit_code == 1 and "volume_not_available" in outcome.output
    assert vol.load(one)["binding"]["vm_id"] == VM_ID


@pytest.mark.parametrize("message, text", [
    ("owner_vm_volumes_not_enabled", "VM data volumes are switched off on the platform; this waits"),
    ("provider_volume_still_attached", "still attached at Google Cloud"),
    ("provider_disk_identity_mismatch", "not the one this volume recorded"),
    ("provider_http_503", "Google Cloud answered HTTP 503"),
    ("provider_http_x", "reported a change for this volume"),
])
def test_the_controllers_other_codes_have_texts(message, text):
    """Every other controller code has a text."""
    from chutes.entrypoint import owner_vm_volume_broker as broker_module

    shown = broker_module.message_text(message)
    assert text in shown and shown.endswith(f" [{message}]")


def test_an_owner_vm_refusal_names_signing_in_again_only_for_an_ended_session():
    """A Start's 409 ``owner_vm_volume_operation_pending`` is a pending attach or detach, not
    the session; the website answers an ended CLI session with 401."""
    from chutes.entrypoint import owner_vm_volume_broker as broker_module

    pending = auth.BrokerRefusal("owner-vm", 409, "owner_vm_volume_operation_pending")
    assert str(pending) == ("CLI owner-vm refused (HTTP 409, owner_vm_volume_operation_pending): a data volume attach "
                            "or detach of this VM is still in progress; try again once it ends.")
    assert ovm.BrokerRefused(pending).text == str(pending)
    assert str(auth.BrokerRefusal("owner-vm", 409, "other_code")) == "CLI owner-vm refused (HTTP 409, other_code)."
    assert str(auth.BrokerRefusal("owner-vm/images/list", 503, None)) == "CLI owner-vm/images/list refused (HTTP 503)."
    assert str(auth.BrokerRefusal("owner-vm/volumes/get", 500, None)) == "CLI owner-vm/volumes/get refused (HTTP 500)."
    for path in ("owner-vm", "owner-vm/images/list", "owner-vm/volumes/get"):
        assert str(auth.BrokerRefusal(path, 401, None)).endswith("(HTTP 401). Sign in again if the session ended.")
    # The container-volume paths keep their own text.
    assert str(auth.BrokerRefusal("volumes/list", 500, "weird_code")).endswith("Sign in again if the session ended.")
    assert broker_module._refused("attach", 500, "weird_code").text == (
        "CLI owner-vm/volumes/attach refused (HTTP 500, weird_code).")
    assert broker_module._refused("attach", 401, None).text == (
        "CLI owner-vm/volumes/attach refused (HTTP 401). Sign in again if the session ended.")


@pytest.mark.parametrize("answer, line", [
    ({"state": "stopped", "stop_cause": "start_failed", "stop_detail": "owner_vm_volume_index_reseat"},
     "Stopped to re-seat the data volume. Start the VM again."),
    ({"state": "stopped", "stop_cause": "start_failed", "stop_detail": "provider_disk_identity_mismatch"},
     "Stopped: the disk under the data volume's name at Google Cloud is not the volume's own. Detach the volume, "
     "then Start the VM."),
    ({"state": "stopped", "stop_cause": "start_failed", "stop_detail": "provider_http_503"},
     "Stopped: Start did not complete (provider_http_503). Start it again."),
    ({"state": "stopped", "stop_cause": "start_failed", "stop_detail": None},
     "Stopped: Start did not complete. Start it again."),
    ({"state": "stopped", "stop_cause": "guest_poweroff"}, "Stopped from inside (poweroff)."),
    ({"state": "stopped", "stop_cause": "start_failed", "stop_detail": "free text"},
     "Stopped: Start did not complete. Start it again."),
    ({"state": "starting", "stop_cause": "start_failed"}, None),
    ({"state": "stopped"}, None),
    ({"state": "stopped", "stop_cause": "Bad Cause"}, None),
])
def test_the_stop_line_follows_the_websites_texts(answer, line):
    assert ovm.stop_line(answer) == line


def test_vm_start_shows_why_the_platform_stopped_it(world, monkeypatch):
    """When the website's answer names the stop's cause, chutes vm start (and stop) print it."""
    answers = iter([{"schema": ovm.VM_SCHEMA, "vm_id": VM_ID, "state": "stopped", "stop_cause": "start_failed",
                     "stop_detail": "owner_vm_volume_index_reseat"},
                    {"schema": ovm.VM_SCHEMA, "vm_id": VM_ID, "state": "starting"}])
    monkeypatch.setattr(ovm.BrokerPlatform, "act", lambda self, state, op, **body: next(answers))
    outcome = run("vm", "start", VM_ID)
    assert outcome.exit_code == 0 and "Stopped to re-seat the data volume. Start the VM again." in outcome.output
    outcome = run("vm", "start", VM_ID)
    assert outcome.exit_code == 0 and "Stopped" not in outcome.output
