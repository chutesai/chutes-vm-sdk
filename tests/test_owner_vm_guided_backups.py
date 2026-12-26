"""``chutes vm connect|unlock VM --backup-dir DIR``, the guided first unlock: the client writes
each required key backup into new files of DIR (one passphrase, each verified by decrypting it); no
key leaves before a verified backup of it exists, and without the option every refusal stands. End
to end with the owner-VM world (``owner_vm_support.World``)."""

from __future__ import annotations

import datetime as dt
import os

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_shared
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import owner_vm_volumes as vol
from chutes.entrypoint import vm
from owner_vm_support import GCP_FIRMWARE, VM_ID, World, endorsement, gce_pki, install_endorsement
from owner_vm_volume_support import attach

PASS = "correct horse battery"
PROMPTED = f"{PASS}\n{PASS}\n"


def run(*args, **kwargs):
    return CliRunner().invoke(app, list(args), **kwargs)


def make_world(tmp_path, monkeypatch, *, backup):
    from chutes.entrypoint import owner_vm_firmware as fw

    value = World(tmp_path / "w", monkeypatch, backend="gcp", tee="sev-snp", data_volumes=True, backup=backup)
    blob, uefi = endorsement({4: GCP_FIRMWARE.lower()}, endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), blob, uefi)
    return value


@pytest.fixture
def world(tmp_path, monkeypatch):
    value = make_world(tmp_path, monkeypatch, backup=False)
    yield value
    value.close()


@pytest.fixture
def client(monkeypatch, world):
    """``chutes vm connect|unlock`` build their client on the world's fakes; every option they pass
    (the backups included) reaches it."""
    built = []
    real = ovm.OwnerVmClient

    def factory(vm_id, **kwargs):
        built.append(kwargs)
        return real(vm_id, platform=world.platform, verify=world.verifier, sleep=lambda seconds: None, timeout=5.0,
                    firmware_root_der=gce_pki()["root_der"], echo=kwargs.get("echo", print),
                    volumes=kwargs.get("volumes"), confirm=kwargs.get("confirm"), backups=kwargs.get("backups"))

    monkeypatch.setattr(ovm, "OwnerVmClient", factory)
    monkeypatch.setattr(vm, "_interactive", lambda: False)
    return built


@pytest.fixture
def tunnel(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda state, conn, use_sudo=True: seen.append("tunnel"))
    monkeypatch.setattr(ovm, "userspace_tunnel", lambda state, conn: seen.append("tunnel") or tmp_path / "t.json")
    monkeypatch.setattr(owner_vm_shared, "possible", lambda: True)
    monkeypatch.setattr(owner_vm_shared, "running", lambda state, status=None: None)
    monkeypatch.setattr(owner_vm_shared, "start", lambda state, tunnel, identity, **kwargs: "the connection")
    monkeypatch.setattr(owner_vm_shared, "session", lambda state, at, command=None, **kwargs: seen.append("ssh") or 0)
    return seen


@pytest.fixture
def backups(tmp_path):
    directory = tmp_path / "removable"
    directory.mkdir()
    return directory


def files(directory, suffix):
    return sorted(path for path in directory.iterdir() if path.name.endswith(suffix))


def test_one_run_makes_every_backup_at_its_gate_and_connects(world, client, tunnel, backups):
    volume_id = attach(world)
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(backups), "--accept-volume", volume_id,
                  input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    assert tunnel == ["tunnel", "ssh"]
    # Before the claim: the VM's backup and the new volume key's keyring; after the commit, both again.
    vm_files, keyrings = files(backups, ".vm-backup"), files(backups, ".json")
    assert len(vm_files) == 2 and len(keyrings) == 2
    assert all(path.name.startswith(f"{VM_ID}-") for path in vm_files)
    assert all(path.name.startswith("vms-keyring-") for path in keyrings)
    for path in vm_files:
        assert st.decrypt_backup(path.read_bytes(), PASS)["vm_id"] == VM_ID
        assert f"{path} (sha256 {vol.sha256_hex(path.read_bytes())})" in outcome.output
    for path in keyrings:
        assert vol.decrypt_keyring(path.read_bytes(), PASS)["volumes"][0]["volume_id"] == volume_id
    # The second VM backup holds the disk's pins; the newest keyring holds the volume's.
    state = st.load(VM_ID)
    assert state["volume"]["state"] == "initialised" and st.backup_current(state)
    assert st.decrypt_backup(vm_files[-1].read_bytes(), PASS)["volume"]["header_sha256"] == state["volume"]["header_sha256"]
    assert vol.backup_current(vol.load(volume_id), vol.load_index())
    assert ovm.GUIDED_SUPERSEDED in outcome.output
    # One passphrase prompt (with its confirmation) for all four files.
    assert outcome.output.count("Backup passphrase") == 1
    # The order: each backup before the step its gate guards.
    text = outcome.output
    first_vm, first_ring = text.index(str(vm_files[0])), text.index(str(keyrings[0]))
    unlocked = text.index("Unlocked")
    assert first_vm < first_ring < unlocked < text.index(str(vm_files[1])) < text.index("Tunnel:")
    assert text.index(str(keyrings[1])) < text.index("Tunnel:")


def test_without_backup_dir_every_gate_still_refuses(world, client, tunnel, backups):
    volume_id = attach(world)
    outcome = run("vm", "connect", VM_ID, "--accept-volume", volume_id)
    assert outcome.exit_code == 1 and "key_backup_required" in outcome.output
    assert world.stage0.claim is None and world.stage0.keys is None and tunnel == []
    assert client[-1]["backups"] is None and list(backups.iterdir()) == []


def test_a_refused_passphrase_stops_before_any_key_or_claim(world, client, tunnel, backups):
    attach(world)
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(backups), "--without-volumes",
                  input="short\nshort\n")
    assert outcome.exit_code == 1 and "backup_passphrase" in outcome.output
    assert world.stage0.claim is None and world.stage0.keys is None and tunnel == []
    assert list(backups.iterdir()) == []


def test_a_failed_backup_after_the_commit_stops_before_the_tunnel(world, client, tunnel, backups, monkeypatch):
    volume_id = attach(world)
    real, calls = ovm.key_backup, []

    def failing(vm_id, out, passphrase, **kwargs):
        calls.append(out)
        if len(calls) > 1:
            raise st.StateError("backup_invalid", "The written backup does not read back as this state.")
        return real(vm_id, out, passphrase, **kwargs)

    monkeypatch.setattr(ovm, "key_backup", failing)
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(backups), "--accept-volume", volume_id,
                  input=PROMPTED)
    assert outcome.exit_code == 1 and "backup_invalid" in outcome.output
    assert "Unlocked" in outcome.output and tunnel == []
    assert not st.backup_current(st.load(VM_ID))


def test_a_reconnect_with_a_stale_backup_writes_new_ones_instead_of_refusing(world, client, tunnel, backups):
    """A first unlock done by hand leaves both backups without the pins; ``connect --backup-dir``
    makes them, then connects."""
    volume_id = attach(world)
    ovm.key_backup(VM_ID, backups / "by-hand.vm-backup", PASS)
    assert run("vm", "connect", VM_ID, "--accept-volume", volume_id).exit_code == 1  # key_backup_required
    vol.key_backup("vms", backups / "by-hand.keyring", PASS)
    outcome = run("vm", "connect", VM_ID)
    assert outcome.exit_code == 1 and "key_backup_stale" in outcome.output and tunnel == []
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(backups), input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    assert tunnel == ["tunnel", "ssh"]
    assert len(files(backups, ".vm-backup")) == 2 and len(files(backups, ".json")) == 1
    assert st.backup_current(st.load(VM_ID)) and vol.backup_current(vol.load(volume_id), vol.load_index())


def test_unlock_takes_the_same_guided_backups(world, client, tunnel, backups):
    volume_id = attach(world)
    outcome = run("vm", "unlock", VM_ID, "--backup-dir", str(backups), "--accept-volume", volume_id,
                  input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    assert len(files(backups, ".vm-backup")) == 2 and len(files(backups, ".json")) == 2
    assert "Warning:" not in outcome.output and tunnel == []
    assert st.backup_current(st.load(VM_ID))


@pytest.mark.parametrize("where", ["missing", "a file", "a symlink", "the state directory", "under ~/.chutes"])
def test_the_backup_directory_must_be_a_directory_outside_the_clients_state(world, client, tmp_path, where,
                                                                            monkeypatch):
    target = tmp_path / "target"
    if where == "a file":
        target.write_text("x")
    elif where == "a symlink":
        real = tmp_path / "real"
        real.mkdir()
        target.symlink_to(real)
    elif where == "the state directory":
        target = st.state_dir()
        target.mkdir(parents=True, exist_ok=True)
    elif where == "under ~/.chutes":
        home = tmp_path / "home"
        monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: home))
        target = home / ".chutes" / "backups"
        target.mkdir(parents=True)
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(target), input=PROMPTED)
    assert outcome.exit_code == 1 and "backup_dir_invalid" in outcome.output
    assert client == []


def test_watch_and_a_byovm_take_no_backup_dir(world, tmp_path, monkeypatch):
    outcome = run("vm", "unlock", VM_ID, "--watch", "--backup-dir", str(tmp_path))
    assert outcome.exit_code == 2 and "--watch runs unattended" in outcome.output
    other = "12345678-1234-4234-8234-123456789abc"
    outcome = run("vm", "connect", other, "--backup-dir", str(tmp_path))
    assert outcome.exit_code == 2 and "owner-administered" in outcome.output


def test_a_backup_never_overwrites_a_file(tmp_path):
    directory = tmp_path / "d"
    directory.mkdir()
    guided = ovm.GuidedBackups(directory, lambda: PASS, now=lambda: 1793000000.0)
    first = guided._path(VM_ID, ".vm-backup")
    first.write_text("an earlier file")
    second = guided._path(VM_ID, ".vm-backup")
    assert second != first and second.name == first.name.replace(".vm-backup", "-2.vm-backup")
    assert first.read_text() == "an earlier file" and not os.path.lexists(second)


def test_a_reboot_with_a_stale_keyring_writes_it_before_the_claim(world, client, tunnel, backups):
    """The pre-claim keyring gate (``key_backup_stale`` for an ``open`` volume): after a first unlock
    done by hand, the VM reboots; ``connect --backup-dir`` writes the VM's backup before the run and
    the keyring before the claim, not after it."""
    volume_id = attach(world)
    ovm.key_backup(VM_ID, backups / "by-hand.vm-backup", PASS)
    assert run("vm", "connect", VM_ID, "--accept-volume", volume_id).exit_code == 1  # key_backup_required
    vol.key_backup("vms", backups / "by-hand.keyring", PASS)
    assert run("vm", "unlock", VM_ID).exit_code == 0  # the first unlock: both backups now lack the pins
    world.new_boot()
    outcome = run("vm", "connect", VM_ID)
    assert outcome.exit_code == 1 and "key_backup_stale" in outcome.output and tunnel == []
    outcome = run("vm", "connect", VM_ID, "--backup-dir", str(backups), input=PROMPTED)
    assert outcome.exit_code == 0, outcome.output
    (keyring,) = files(backups, ".json")
    assert outcome.output.index(str(keyring)) < outcome.output.index("Unlocked")
    assert world.stage0.keys["volumes"][0]["mode"] == "open"
    assert ovm.GUIDED_SUPERSEDED not in outcome.output  # nothing needed replacing after this unlock
