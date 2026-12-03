"""The owner state file: permissions, atomic replace with a monotonic revision, the closed
schema, the key backup (scrypt + AES-256-GCM, verified once before the first claim), restore and
copy merge (never lowering the floor; the launch generation is the
max of state, backup and the API's current value), and delete (overwrite, fsync, unlink)."""

from __future__ import annotations

import copy
import json
import os

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import website_auth as auth
from owner_vm_support import OWNER, SSH_KEY, VM_ID, Publisher

PASSPHRASE = "correct horse battery"


@pytest.fixture
def made(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    publisher = Publisher(tmp_path, monkeypatch)

    def make(backend="bare-metal", tee="sev-snp", **changes):
        entry = rel.verify_entry(publisher.entry(backend, tee))
        state = ovm.new_state(
            vm_id=VM_ID, owner=OWNER, profile="vms", origin=auth.SITES["vms"], backend=backend,
            tee_type=tee, trust_file_sha256="c" * 64, entry=entry, os_volume_gb=64,
            ssh_public_key=SSH_KEY, source={"type": "seed", "os": "ubuntu-26.04"},
            zone="us-central1-a" if backend == "gcp" else None,
        )
        state.update(changes)
        return st.create(state)

    return make


def test_the_state_is_0600_in_a_0700_directory_and_create_only(made):
    made()
    path = st.state_path(VM_ID)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert st.load(VM_ID)["revision"] == 1
    with pytest.raises(st.StateError) as caught:
        made()
    assert caught.value.code == "state_exists"


@pytest.mark.parametrize("problem", ["group_readable", "symlink", "directory_mode"])
def test_an_unsafe_state_file_or_directory_is_refused(made, problem, tmp_path):
    made()
    path = st.state_path(VM_ID)
    if problem == "group_readable":
        os.chmod(path, 0o640)
        code = "state_unreadable"
    elif problem == "symlink":
        target = tmp_path / "elsewhere.json"
        os.replace(path, target)
        os.symlink(target, path)
        code = "state_unreadable"
    else:
        os.chmod(path.parent, 0o755)
        code = "state_dir_unsafe"
    with pytest.raises(st.StateError) as caught:
        st.load(VM_ID) if problem != "directory_mode" else st.update(VM_ID, lambda value: None)
    assert caught.value.code == code


def test_updates_replace_atomically_with_a_monotonic_revision(made):
    made()
    st.update(VM_ID, lambda value: value["volume"].update(generation_floor=3))
    assert st.load(VM_ID)["revision"] == 2
    with pytest.raises(st.StateError):
        st.update(VM_ID, lambda value: value.update(revision=7))
    with pytest.raises(st.StateError):
        st.update(VM_ID, lambda value: value.update(extra=True))  # closed schema
    assert st.load(VM_ID)["revision"] == 2


@pytest.mark.parametrize("step", ["_write", "_fsync", "_replace"])
def test_an_interrupted_update_leaves_the_previous_state_and_no_temp(made, monkeypatch, step):
    made()
    before = st.state_path(VM_ID).read_bytes()

    def fail(*args, **kwargs):
        raise OSError("disk full")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(st, step, fail)
        with pytest.raises(OSError):
            st.update(VM_ID, lambda value: value["volume"].update(generation_floor=9))
    assert st.state_path(VM_ID).read_bytes() == before
    assert not [name for name in os.listdir(st.state_dir()) if name.endswith(".tmp")]


def test_the_schema_is_closed_and_pins_go_with_an_initialised_volume(made):
    state = made()
    broken = copy.deepcopy(state)
    broken["volume"]["header_sha256"] = "a" * 64
    with pytest.raises(st.StateError):
        st.validate(broken)
    broken = copy.deepcopy(state)
    broken["keys"]["claim_key_set"] = ["b" * 64, "a" * 64]  # not sorted
    with pytest.raises(st.StateError):
        st.validate(broken)


def test_the_claim_key_set_digest_is_labelled_canonical_json():
    import hashlib

    value = ["a" * 64]
    assert st.claim_key_set_sha256(value) == hashlib.sha256(
        b"chutes-owner-vm/v1/claim-key-set\0" + json.dumps(value, separators=(",", ":")).encode()
    ).hexdigest()


# --- the backup ------------------------------------------------------------------------------------


def test_a_backup_is_written_create_only_verified_and_recorded(made, tmp_path):
    made()
    out = tmp_path / "usb" / "vm.backup"
    out.parent.mkdir()
    state = ovm.key_backup(VM_ID, out, PASSPHRASE)
    assert out.stat().st_mode & 0o777 == 0o600
    assert state["backup"]["verified_at"] is not None
    import hashlib

    assert state["backup"]["file_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    outer = json.loads(out.read_bytes())
    assert outer["schema"] == "chutes-owner-vm/v1/key-backup"
    assert outer["kdf"] == {"name": "scrypt", "n": 2**17, "r": 8, "p": 1, "salt": outer["kdf"]["salt"]}
    content = st.decrypt_backup(out.read_bytes(), PASSPHRASE)
    assert content["claim_key"] == state["keys"]["claim_key"]
    assert content["volume_key"] == state["keys"]["volume_key"]
    assert "wireguard_private_key" not in json.dumps(content)
    with pytest.raises(FileExistsError):
        ovm.key_backup(VM_ID, out, PASSPHRASE)


def test_a_backup_holds_the_image_key_the_vm_was_created_from(made, tmp_path):
    """A backup taken before the first claim must be able to make that first claim."""
    made()
    image = {"type": "image", "os": "ubuntu-24.04", "image_id": "11111111-1111-4111-8111-111111111111",
             "header_sha256": "1" * 64, "ciphertext_sha256": "2" * 64, "plaintext_sha256": "3" * 64,
             "plaintext_bytes": 10, "image_key": st.b64(b"k" * 32)}
    st.update(VM_ID, lambda value: value.update(source=image))
    content = st.backup_content(st.load(VM_ID))
    assert content["source"] == image


@pytest.mark.parametrize("problem", ["passphrase", "ciphertext", "aad", "kdf"])
def test_a_wrong_or_changed_backup_is_refused(made, tmp_path, problem):
    made()
    out = tmp_path / "vm.backup"
    ovm.key_backup(VM_ID, out, PASSPHRASE)
    outer = json.loads(out.read_bytes())
    passphrase = PASSPHRASE
    if problem == "passphrase":
        passphrase = "another passphrase"
    elif problem == "ciphertext":
        raw = bytearray(st.unb64(outer["ciphertext"], "c"))
        raw[0] ^= 1
        outer["ciphertext"] = st.b64(bytes(raw))
    elif problem == "aad":
        outer["vm_id"] = "99999999-9999-4999-8999-999999999999"
    else:
        outer["kdf"]["n"] = 2**10
    with pytest.raises(st.StateError) as caught:
        st.decrypt_backup(json.dumps(outer).encode(), passphrase)
    assert caught.value.code == "backup_invalid"


# --- restore and merge -------------------------------------------------------------------------------


class ApiGeneration:
    def __init__(self, generation):
        self.generation = generation

    def connection(self, state):
        return {"bare_metal": {"launch_generation": self.generation, "sealed": False, "stage0_spki_sha256": None}}


def _backup_at(tmp_path, floor, last_claimed, name):
    def mutate(value):
        value["volume"].update(state="initialised", luks_uuid="u", header_sha256=f"{floor:064x}",
                               header_bytes=16, generation_floor=floor)
        value["instance"].update(last_claimed_launch_generation=last_claimed)

    st.update(VM_ID, mutate)
    out = tmp_path / name
    ovm.key_backup(VM_ID, out, PASSPHRASE)
    return out


def test_restore_keeps_the_higher_floor_and_the_max_launch_generation(made, tmp_path):
    made()
    old = _backup_at(tmp_path, 3, 4, "old.backup")
    _backup_at(tmp_path, 5, 2, "unused.backup")
    st.update(VM_ID, lambda value: value["instance"].update(snp_releaser=False))
    state = ovm.key_restore(old, PASSPHRASE, platform=ApiGeneration(6), echo=lambda text: None)
    assert state["volume"]["generation_floor"] == 5  # never lowered by an older backup
    assert state["volume"]["header_sha256"] == f"{5:064x}"
    assert state["instance"]["last_claimed_launch_generation"] == 6  # max(state 2, backup 4, API 6)
    assert state["instance"]["snp_releaser"] is True  # the restored copy unlocks the VM
    assert state["pending_claim"] is None


def test_restore_takes_the_newer_pins_of_a_newer_backup(made, tmp_path):
    made()
    newer = _backup_at(tmp_path, 7, 1, "newer.backup")
    st.update(VM_ID, lambda value: value["volume"].update(generation_floor=5, header_sha256=f"{5:064x}"))
    state = ovm.key_restore(newer, PASSPHRASE, platform=ApiGeneration(None), echo=lambda text: None)
    assert state["volume"]["generation_floor"] == 7
    assert state["volume"]["header_sha256"] == f"{7:064x}"


def test_restore_without_state_rebuilds_it_from_the_backup(made, tmp_path):
    made()
    backup = _backup_at(tmp_path, 4, 3, "vm.backup")
    keys = st.load(VM_ID)["keys"]
    st.delete(VM_ID)
    lines = []
    state = ovm.key_restore(backup, PASSPHRASE, platform=ApiGeneration(5), echo=lines.append)
    assert state["keys"]["claim_key"] == keys["claim_key"]
    assert state["keys"]["wireguard_private_key"] != keys["wireguard_private_key"]
    assert state["volume"]["generation_floor"] == 4
    assert state["instance"]["last_claimed_launch_generation"] == 5
    assert state["backup"]["verified_at"] is not None
    assert any("restarts from the backup's floor" in line for line in lines)
    assert any("must restart before it can be unlocked" in line for line in lines)


def test_restore_refuses_another_vms_keys(made, tmp_path):
    made()
    backup = _backup_at(tmp_path, 1, 1, "vm.backup")
    st.update(VM_ID, lambda value: value["keys"].update(volume_key=st.b64(b"x" * 32)))
    with pytest.raises(st.StateError) as caught:
        ovm.key_restore(backup, PASSPHRASE, platform=ApiGeneration(1), echo=lambda text: None)
    assert caught.value.code == "backup_other_vm"


def test_restore_merge_never_lowers_the_floor_whatever_the_order(made):
    state = made()
    for state_floor, backup_floor in ((2, 9), (9, 2), (4, 4)):
        current = copy.deepcopy(state)
        current["volume"].update(state="initialised", luks_uuid="u", header_sha256="a" * 64,
                                 header_bytes=1, generation_floor=state_floor)
        content = st.backup_content(copy.deepcopy(current))
        content["volume"]["generation_floor"] = backup_floor
        merged = st.restore_merge(current, content, 0)
        assert merged["volume"]["generation_floor"] == max(state_floor, backup_floor)


# --- delete ------------------------------------------------------------------------------------------


def test_delete_overwrites_then_unlinks(made, monkeypatch):
    made()
    path = st.state_path(VM_ID)
    size = path.stat().st_size
    written = []
    real_write = st._write

    def spy(descriptor, data):
        written.append(bytes(data))
        return real_write(descriptor, data)

    monkeypatch.setattr(st, "_write", spy)
    st.delete(VM_ID)
    assert not path.exists() and not st.exists(VM_ID)
    assert sum(len(chunk) for chunk in written) == size and set(b"".join(written)) == {0}


def test_a_read_only_restore_never_becomes_the_snp_releaser(made, tmp_path):
    made()
    backup = _backup_at(tmp_path, 2, 2, "vm.backup")
    state = ovm.key_restore(backup, PASSPHRASE, platform=ApiGeneration(3), echo=lambda text: None,
                            read_only=True)
    assert state["instance"]["snp_releaser"] is False
    assert state["instance"]["last_claimed_launch_generation"] == 3
