"""Owner-VM data volumes on this computer: the mount-path rule and its shared vectors, the
per-volume state, the keyring backup and its index, the restore (only ``initialised`` or
``unknown``, ``backup_other_volume``), and the delete's keyring rewrite. Every test runs in a
temporary owner-VM directory; no real ``~/.chutes`` state is read."""

from __future__ import annotations

import copy
import json

import pytest

from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import owner_vm_volumes as vol
from chutes.entrypoint import website_auth as auth
from owner_vm_volume_support import load_vectors, new_volume_id

OWNER = "44444444-4444-4444-8444-444444444444"
VM_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
VM_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
PASS = "correct horse battery"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    # A second built-in website profile, ``other``, for the per-profile rules.
    monkeypatch.setitem(auth.SITES, "other", "https://other.example")
    monkeypatch.setitem(auth.PUBLISHERS, "other", auth.PUBLISHERS["vms"])
    return tmp_path


def vm_state(profile="vms"):
    return {"owner": OWNER, "profile": profile, "origin": auth.SITES[profile],
            "instance": {"project_id": "example-project", "zone": "us-central1-a", "instance_id": None}}


def make(volume_id=None, *, name="data1", state="new", floor=0, pins=None, vm_id=VM_A, path="/data",
         profile="vms"):
    volume_id = volume_id or new_volume_id()
    value = vol.new_state(volume_id=volume_id, name=name, size_gb=20, vm_state=vm_state(profile), vm_id=vm_id,
                          mount_path=path, now=1792250000)
    value.update(state=state, generation_floor=floor)
    if pins:
        value.update(luks_uuid=pins[0], header_sha256=pins[1], header_bytes=pins[2])
    return vol.create(value)


PINS = ("11111111-2222-4333-8444-555555555555", "ab" * 32, 16777216)
PINS2 = ("66666666-2222-4333-8444-555555555555", "cd" * 32, 16777216)


def code_of(function, *args, **kwargs):
    with pytest.raises(ValueError) as caught:
        function(*args, **kwargs)
    return getattr(caught.value, "code", None)


# --- the mount path and the shared vectors -------------------------------------------------------------


def test_the_mount_path_vectors_load():
    vectors = load_vectors()
    assert vectors["schema"] == "chutes-owner-vm/v1/volume-mount-path-vectors"
    assert len(vectors["accept"]) == 41 and len(vectors["refuse"]) == 63


def test_the_mount_path_rule_matches_every_shared_vector():
    vectors = load_vectors()
    assert [path for path in vectors["accept"] if vol.mount_path_problem(path) is not None] == []
    assert [path for path in vectors["refuse"] if vol.mount_path_problem(path) is None] == []


@pytest.mark.parametrize("path", [None, 7, b"/data", ["/data"], "/lib/x", "/libx32/x", "/var/lock/x"])
def test_non_text_and_the_system_subtrees_are_refused(path):
    assert vol.mount_path_problem(path) is not None


@pytest.mark.parametrize("path", ["/library/data", "/libvirt/images", "/libfoo/bar"])
def test_lib_star_is_the_four_lib_directories_only(path):
    # The rule's ``/lib*/``, as the shared vectors read it: /lib, /lib32, /lib64 and /libx32.
    assert vol.mount_path_problem(path) is None


def test_a_refused_path_is_volume_mount_path_invalid():
    assert code_of(vol.check_mount_path, "/var/lib") == "volume_mount_path_invalid"
    assert vol.check_mount_path("/var/lib/docker") == "/var/lib/docker"


# --- the per-volume state ----------------------------------------------------------------------------


def test_a_state_is_0600_in_a_0700_directory_and_create_only(home):
    value = make()
    path = vol.state_path(value["volume_id"])
    assert path.stat().st_mode & 0o777 == 0o600 and vol.volume_dir().stat().st_mode & 0o777 == 0o700
    assert path.parent == home / "owner-vm" / "volumes"
    assert code_of(vol.create, value) == "volume_state_exists"
    assert vol.load(value["volume_id"]) == value


@pytest.mark.parametrize("change", [
    lambda v: v.update(state="blank"),
    lambda v: v.update(state="initialised"),  # no pins
    lambda v: v.update(luks_uuid=PINS[0]),  # pins without initialised
    lambda v: v.update(state="initialised", luks_uuid=PINS[0], header_sha256=PINS[1], header_bytes=PINS[2],
                       generation_floor=0),  # initialised with floor 0
    lambda v: v.update(device_name="ovol-" + "0" * 32),
    lambda v: v["gcp"].update(disk_name="chutes-ovm-x"),
    lambda v: v.update(size_gb=9),
    lambda v: v.update(key="AAAA"),
    lambda v: v["binding"].update(vm_id=None),  # a path without a VM
    lambda v: v["binding"].update(mount_path="/etc"),
    lambda v: v.update(extra=True),
    lambda v: v.update(backend="bare-metal"),
    lambda v: v.update(platform_deleted_at="yesterday"),
    lambda v: v.update(backup={"file_sha256": "a" * 64, "verified_at": None, "header_sha256": None,
                               "generation_floor": 0}),
])
def test_the_state_schema_is_closed(change):
    value = make()
    candidate = copy.deepcopy(value)
    change(candidate)
    assert code_of(vol.validate_state, candidate) == "volume_state_invalid"


def test_a_shared_or_symlinked_state_is_unreadable(home):
    value = make()
    path = vol.state_path(value["volume_id"])
    path.chmod(0o644)
    assert code_of(vol.load, value["volume_id"]) == "volume_state_unreadable"
    path.chmod(0o600)
    other = vol.volume_dir() / f"{new_volume_id()}.json"
    other.symlink_to(path)
    assert code_of(vol.load, other.stem) == "volume_state_unreadable"


def test_an_update_never_changes_the_key():
    value = make()
    assert code_of(vol.update, value["volume_id"], lambda v: v.update(key=vol.b64(b"k" * 32))) == "volume_state_invalid"


def test_flags_resolve_ids_and_this_computers_names_only():
    """A name resolves against this client's own volume states, never the API's names."""
    one = make(name="data1")
    assert vol.resolve_ref(one["volume_id"].upper()) == one["volume_id"]
    assert vol.resolve_ref("data1") == one["volume_id"]
    assert code_of(vol.resolve_ref, "website-only-name") == "volume_unknown"
    make(name="data1")
    assert code_of(vol.resolve_ref, "data1") == "volume_unknown"  # ambiguous


# --- the keyring backup and its index -----------------------------------------------------------------


def backup(home, name="k1", **kwargs):
    return vol.key_backup("vms", home / f"{name}.keyring", PASS, **kwargs)


def test_key_backup_writes_every_key_of_the_profile_verified_and_indexed(home):
    one = make(name="data1")
    two = make(name="data2", state="initialised", floor=3, pins=PINS)
    outcome = backup(home)
    raw = (home / "k1.keyring").read_bytes()
    assert (home / "k1.keyring").stat().st_mode & 0o777 == 0o600
    outer = json.loads(raw)
    assert outer["schema"] == vol.KEYRING_SCHEMA and outer["owner"] == OWNER
    assert outer["kdf"] == {"name": "scrypt", "n": 2**17, "r": 8, "p": 1, "salt": outer["kdf"]["salt"]}
    content = vol.decrypt_keyring(raw, PASS)
    assert [item["volume_id"] for item in content["volumes"]] == sorted([one["volume_id"], two["volume_id"]])
    assert all("state" not in item for item in content["volumes"])  # no state in the keyring
    assert all(set(item["binding"]) == {"vm_id", "mount_path"} for item in content["volumes"])
    index = vol.load_index()
    assert index["files"] == [{"file_sha256": outcome.file_sha256, "profile": "vms",
                               "exported_at": index["files"][0]["exported_at"],
                               "verified_at": index["files"][0]["verified_at"], "volume_ids": outcome.volume_ids,
                               "destroy_listed_at": None}]
    for volume in (vol.load(one["volume_id"]), vol.load(two["volume_id"])):
        assert volume["backup"]["file_sha256"] == outcome.file_sha256
        assert vol.backup_current(volume, index)
    with pytest.raises(FileExistsError):
        backup(home)  # always a new file


def test_a_keyring_refuses_other_kdf_parameters_another_owner_and_a_wrong_passphrase(home):
    make()
    backup(home)
    raw = (home / "k1.keyring").read_bytes()
    outer = json.loads(raw)
    weak = dict(outer, kdf={**outer["kdf"], "n": 2**14})
    assert code_of(vol.decrypt_keyring, json.dumps(weak).encode(), PASS) == "backup_invalid"
    other_owner = dict(outer, owner="55555555-5555-4555-8555-555555555555")
    assert code_of(vol.decrypt_keyring, json.dumps(other_owner).encode(), PASS) == "backup_invalid"  # AAD
    assert code_of(vol.decrypt_keyring, raw, "wrong passphrase") == "backup_invalid"


def test_backup_currency_follows_the_pin_and_the_pending_rewrite(home):
    volume = make()
    assert not vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())  # no keyring yet
    backup(home)
    assert vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())  # no pin yet: current
    vol.update(volume["volume_id"], lambda v: v.update(state="initialised", luks_uuid=PINS[0], header_sha256=PINS[1],
                                                       header_bytes=PINS[2], generation_floor=1))
    assert not vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())  # pinned after the keyring
    backup(home, "k2")
    assert vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())
    vol.update_index(lambda v: v["rewrite_required"].setdefault("vms", []).append(new_volume_id()))
    assert not vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())
    # A rewrite pending under another profile never blocks this one.
    vol.update_index(lambda v: v.update(rewrite_required={"other": [new_volume_id()]}))
    assert vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())


def test_a_backup_record_naming_a_listed_or_unknown_keyring_is_never_current(home):
    """A keyring listed for destruction (or one this index does not hold) never counts as cover."""
    volume = make()
    outcome = backup(home)
    assert vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())

    def listed(value):
        value["files"][0]["destroy_listed_at"] = "2026-11-01T00:00:00Z"

    vol.update_index(listed)
    assert not vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())
    vol.update_index(lambda value: value.update(files=[]))
    assert not vol.backup_current(vol.load(volume["volume_id"]), vol.load_index())
    assert vol.load(volume["volume_id"])["backup"]["file_sha256"] == outcome.file_sha256


def test_key_backup_refuses_an_empty_profile_and_mixed_owners(home):
    assert code_of(backup, home) == "volume_keys_none"
    make()
    other = make(name="data2")
    vol.update(other["volume_id"], lambda v: v.update(owner="55555555-5555-4555-8555-555555555555"))
    assert code_of(backup, home, "k2") == "keyring_owner_ambiguous"


# --- the restore -----------------------------------------------------------------------------------------


def restore(home, name="k1", **kwargs):
    return vol.key_restore((home / f"{name}.keyring").read_bytes(), PASS, **kwargs)


@pytest.mark.parametrize("state, pins, floor, expected", [
    ("new", None, 0, "unknown"),
    ("first_use_started", None, 0, "unknown"),
    ("unknown", None, 2, "unknown"),
    ("initialised", PINS, 4, "initialised"),
])
def test_a_restore_onto_an_empty_computer_is_initialised_or_unknown_never_new(home, state, pins, floor, expected):
    volume = make(state=state, pins=pins, floor=floor)
    backup(home)
    vol.shred(volume["volume_id"])
    outcome = restore(home)
    restored = vol.load(volume["volume_id"])
    assert outcome.restored == [(volume["volume_id"], expected)] and restored["state"] == expected
    assert restored["key"] == volume["key"] and restored["generation_floor"] == floor
    assert restored["binding"] == {"vm_id": VM_A, "mount_path": "/data", "confirmed_at": None}
    assert restored["profile"] == "vms" and restored["owner"] == OWNER
    assert (restored["header_sha256"] is not None) is (expected == "initialised")
    # The restored file is in the index and backs the volume.
    index = vol.load_index()
    assert any(item["file_sha256"] == outcome.file_sha256 for item in index["files"])
    assert restored["backup"]["file_sha256"] == outcome.file_sha256
    assert vol.backup_current(restored, index)


@pytest.mark.parametrize("local, theirs, expected_pins, expected_floor, expected_state", [
    # (local state, floor, pins) x (backup floor, pins): the higher floor's pins; pinless never replaces pins.
    (("initialised", 5, PINS), (3, PINS2), PINS, 5, "initialised"),
    (("initialised", 3, PINS), (5, PINS2), PINS2, 5, "initialised"),
    (("initialised", 3, PINS), (3, PINS2), PINS, 3, "initialised"),
    (("initialised", 3, PINS), (7, None), PINS, 7, "initialised"),
    (("new", 0, None), (2, PINS2), PINS2, 2, "initialised"),
    (("first_use_started", 0, None), (0, None), None, 0, "unknown"),
    (("unknown", 4, None), (1, None), None, 4, "unknown"),
])
def test_a_restore_merges_floors_and_pins(home, local, theirs, expected_pins, expected_floor, expected_state):
    volume = make(state="initialised" if theirs[1] else "unknown", floor=theirs[0], pins=theirs[1])
    backup(home)
    state, floor, pins = local

    def to_local(value):
        value.update(state=state, generation_floor=floor, luks_uuid=None, header_sha256=None, header_bytes=None)
        if pins:
            value.update(luks_uuid=pins[0], header_sha256=pins[1], header_bytes=pins[2])

    vol.update(volume["volume_id"], to_local)
    restore(home)
    merged = vol.load(volume["volume_id"])
    assert merged["state"] == expected_state and merged["generation_floor"] == expected_floor
    assert (merged["luks_uuid"], merged["header_sha256"], merged["header_bytes"]) == (expected_pins or (None,) * 3)


def test_a_restore_with_another_key_is_backup_other_volume_and_writes_nothing(home):
    volume = make()
    backup(home)
    path = vol.state_path(volume["volume_id"])
    # This computer's state for that volume holds another key (another client's volume, say).
    raw = json.loads(path.read_bytes())
    raw["key"] = vol.b64(b"x" * 32)
    st.write_atomic(path, st.canonical(raw))
    state_before, index_before = vol.load(volume["volume_id"]), vol.load_index()
    assert code_of(restore, home) == "backup_other_volume"
    assert vol.load_index() == index_before and vol.load(volume["volume_id"]) == state_before


def test_a_restore_keeps_the_local_binding_and_restricts_to_one_volume(home):
    one, two = make(name="data1"), make(name="data2")
    backup(home)
    vol.update(one["volume_id"], lambda v: v.update(binding={"vm_id": VM_B, "mount_path": "/srv", "confirmed_at": None}))
    vol.shred(two["volume_id"])
    outcome = restore(home, volume=one["volume_id"])
    assert [item[0] for item in outcome.restored] == [one["volume_id"]] and not vol.exists(two["volume_id"])
    assert vol.load(one["volume_id"])["binding"]["vm_id"] == VM_B
    assert code_of(restore, home, volume=new_volume_id()) == "volume_not_in_backup"


def test_a_keyring_with_a_state_field_or_shared_keys_is_invalid(home):
    one = make(name="data1")
    content = vol.keyring_content(OWNER, [vol.load(one["volume_id"])])
    content["volumes"][0]["state"] = "new"
    assert code_of(vol.validate_keyring_content, content) == "backup_invalid"
    two = make(name="data2")
    content = vol.keyring_content(OWNER, [vol.load(one["volume_id"]), vol.load(two["volume_id"])])
    content["volumes"][1]["key"] = content["volumes"][0]["key"]
    assert code_of(vol.validate_keyring_content, content) == "backup_invalid"


# --- delete and the keyring rewrite ------------------------------------------------------------------------


def listed_files(index=None):
    index = index or vol.load_index()
    return {item["file_sha256"] for item in index["files"] if item["destroy_listed_at"] is not None}


def current(volume_id):
    return vol.backup_current(vol.load(volume_id), vol.load_index())


def test_a_delete_makes_every_remaining_backup_stale_until_a_new_keyring_then_lists_the_old_files(home):
    one, two = make(name="data1"), make(name="data2")
    old = backup(home)
    forgotten = vol.forget(one["volume_id"])
    assert forgotten.destroy == [] and forgotten.pending  # data2 shares the old keyring: never listed yet
    assert vol.rewrite_pending(vol.load_index(), "vms") == [one["volume_id"]]
    assert not current(two["volume_id"])
    new = backup(home, "k2")
    assert [item["file_sha256"] for item in new.destroy] == [old.file_sha256]
    assert one["volume_id"] not in new.volume_ids
    assert vol.rewrite_pending(vol.load_index(), "vms") == [] and current(two["volume_id"])
    assert listed_files() == {old.file_sha256}
    assert vol.load(two["volume_id"])["backup"]["file_sha256"] == new.file_sha256
    assert not vol.exists(one["volume_id"]) and not (vol.volume_dir() / f"{one['volume_id']}.lock").exists()
    assert "destroyed" in " ".join(vol.destroy_lines(new.destroy))


def test_deleting_the_only_volume_of_a_keyring_lists_its_files_at_once(home):
    """The one case listed at delete time: the files that held the key hold no remaining volume, so
    destroying them takes no remaining volume's cover (and no key-backup could follow: none remains)."""
    one = make(name="data1")
    old = backup(home)
    forgotten = vol.forget(one["volume_id"])
    assert [item["file_sha256"] for item in forgotten.destroy] == [old.file_sha256] and not forgotten.pending
    assert vol.rewrite_pending(vol.load_index(), "vms") == []


def test_deletes_never_list_every_keyring_of_a_remaining_volume(home):
    """W, X in k1; Y joins in k2; W deleted with a new keyring k3 (k1, k2 listed); then Y deleted
    without one. k3 is X's only unlisted cover, so it is not listed and X reads stale until k4; only
    then is k3 listed."""
    w, x = make(name="data-w"), make(name="data-x")
    k1 = backup(home, "k1")
    y = make(name="data-y")
    k2 = backup(home, "k2")
    assert vol.forget(w["volume_id"]).pending
    k3 = backup(home, "k3")
    assert {item["file_sha256"] for item in k3.destroy} == {k1.file_sha256, k2.file_sha256}
    forgotten = vol.forget(y["volume_id"])
    assert forgotten.destroy == [] and forgotten.pending
    assert listed_files() == {k1.file_sha256, k2.file_sha256}  # k3 still covers X
    assert not current(x["volume_id"])  # stale: connect and unlock ask for a new keyring
    k4 = backup(home, "k4")
    assert [item["file_sha256"] for item in k4.destroy] == [k3.file_sha256]
    assert current(x["volume_id"]) and vol.load(x["volume_id"])["backup"]["file_sha256"] == k4.file_sha256
    assert k4.file_sha256 not in listed_files()


def test_a_pre_first_use_keyring_never_settles_the_rewrite_at_once(home):
    """k1 = {Y} (the pre-first-use keyring), k2 = {X, Y}; deleting X never lists k2 at delete time
    (Y would be left with only its pin-less k1); Y reads stale until k3."""
    y = make(name="data-y")
    k1 = backup(home, "k1")
    vol.update(y["volume_id"], lambda v: v.update(state="initialised", luks_uuid=PINS[0], header_sha256=PINS[1],
                                                  header_bytes=PINS[2], generation_floor=4))
    x = make(name="data-x")
    k2 = backup(home, "k2")
    forgotten = vol.forget(x["volume_id"])
    assert forgotten.destroy == [] and forgotten.pending and listed_files() == set()
    assert not current(y["volume_id"])
    k3 = backup(home, "k3")
    assert [item["file_sha256"] for item in k3.destroy] == [k2.file_sha256]
    assert listed_files() == {k2.file_sha256} and k1.file_sha256 not in listed_files()
    after = vol.load(y["volume_id"])
    assert current(y["volume_id"]) and after["backup"] == {
        "file_sha256": k3.file_sha256, "verified_at": after["backup"]["verified_at"], "header_sha256": PINS[1],
        "generation_floor": 4}


def test_a_restored_listed_keyring_stays_listed_and_never_covers(home):
    y = make(name="data-y")
    x = make(name="data-x")
    k1 = backup(home, "k1")
    vol.forget(x["volume_id"])
    backup(home, "k2")  # lists k1
    assert k1.file_sha256 in listed_files()
    vol.shred(y["volume_id"])
    restore(home, "k1", volume=y["volume_id"])
    assert k1.file_sha256 in listed_files()
    restored = vol.load(y["volume_id"])
    assert restored["backup"]["file_sha256"] == k1.file_sha256 and not current(y["volume_id"])


def test_a_rewrite_is_pending_per_profile_and_names_its_own_key_backup(home):
    """A delete under vms never makes another profile's volume stale, and the stale text names
    the key-backup of the profile whose rewrite is pending."""
    one, two = make(name="data-1"), make(name="data-2")
    other = make(name="data-other", profile="other")
    backup(home, "one")
    vol.key_backup("other", home / "other.keyring", PASS)
    vol.forget(one["volume_id"])
    assert vol.rewrite_pending(vol.load_index(), "vms") == [one["volume_id"]]
    assert vol.rewrite_pending(vol.load_index(), "other") == []
    assert current(other["volume_id"]) and not current(two["volume_id"])
    text = vol.stale_text([vol.load(two["volume_id"])], after_unlock=False)
    assert "key-backup --profile vms" in text and "--profile other" not in text
    assert "was deleted" in text and vol.WITHOUT_TEXT in text


def test_forget_records_the_rewrite_before_it_shreds_the_key(home, monkeypatch):
    """If the shred fails, the rewrite is already recorded, so the old keyrings stay unlisted
    and the remaining volumes stale."""
    one, two = make(name="data1"), make(name="data2")
    backup(home)

    def broken(volume_id):
        raise OSError(5, "I/O error")

    monkeypatch.setattr(vol, "shred", broken)
    with pytest.raises(OSError):
        vol.forget(one["volume_id"])
    assert vol.rewrite_pending(vol.load_index(), "vms") == [one["volume_id"]]
    assert not current(two["volume_id"]) and listed_files() == set()


def test_a_short_passphrase_is_refused_before_anything_is_written(home):
    make()
    assert code_of(vol.key_backup, "vms", home / "k.keyring", "short") == "backup_passphrase"
    assert not (home / "k.keyring").exists()


def test_the_cover_property_holds_over_any_sequence(home, monkeypatch):
    """After any sequence of create, pin (a first use), delete, prune and key-backup over two profiles,
    no remaining volume that a keyring ever held ends with every keyring that holds it listed; a
    volume reading current names an unlisted keyring that holds it; and once every profile with
    volumes has a fresh keyring, every keyring holding a deleted key is listed."""
    import hashlib
    import random

    from chutes.entrypoint import owner_vm_state as st

    # The key derivation only (scrypt 2^17 per keyring would make hundreds of keyrings slow); the
    # file still names the fixed parameters and is AES-GCM encrypted and verified.
    monkeypatch.setattr(st, "_aesgcm_key", lambda passphrase, salt: hashlib.sha256(passphrase.encode() + salt).digest())
    profiles = ("vms", "other")
    for seed in range(40):
        rng = random.Random(seed)
        live, deleted, counter = {}, set(), [0]
        for _ in range(rng.randint(6, 18)):
            op = rng.choice(["create", "create", "pin", "delete", "prune", "backup", "backup"])
            if op == "create" or not live and op in ("pin", "delete", "prune"):
                counter[0] += 1
                profile = rng.choice(profiles)
                volume = make(name=f"v{seed}-{counter[0]}", profile=profile)
                live[volume["volume_id"]] = profile
            elif op == "pin":
                volume_id = rng.choice(sorted(live))
                vol.update(volume_id, lambda v: v.update(state="initialised", luks_uuid=PINS[0],
                                                         header_sha256=secrets_hex(rng),
                                                         header_bytes=1, generation_floor=v["generation_floor"] + 1))
            elif op in ("delete", "prune"):
                volume_id = rng.choice(sorted(live))
                if op == "prune":
                    vol.mark_platform_deleted(volume_id, None)
                vol.forget(volume_id)
                deleted.add(volume_id)
                live.pop(volume_id)
            else:
                profile = rng.choice(profiles)
                if any(value == profile for value in live.values()):
                    counter[0] += 1
                    vol.key_backup(profile, home / f"s{seed}-{counter[0]}.keyring", PASS)
            check_cover(live)
        for profile in profiles:
            if any(value == profile for value in live.values()):
                counter[0] += 1
                vol.key_backup(profile, home / f"s{seed}-{counter[0]}.keyring", PASS)
        check_cover(live)
        index = vol.load_index()
        assert not any(index["rewrite_required"].values()), seed
        for item in index["files"]:
            if set(item["volume_ids"]) & deleted:
                assert item["destroy_listed_at"] is not None, (seed, item)
        for volume_id in live:
            assert current(volume_id), (seed, volume_id)
        for volume_id in list(live):  # a fresh start for the next seed
            vol.shred(volume_id)
        vol.index_path().unlink(missing_ok=True)


def secrets_hex(rng):
    return "".join(rng.choice("0123456789abcdef") for _ in range(64))


def check_cover(live):
    index = vol.load_index()
    for volume_id in live:
        holding = [item for item in index["files"] if volume_id in item["volume_ids"]]
        if holding:
            assert any(item["destroy_listed_at"] is None for item in holding), (volume_id, holding)
        volume = vol.load(volume_id)
        if vol.backup_current(volume, index):
            item = vol.index_file(index, volume["backup"]["file_sha256"])
            assert item["destroy_listed_at"] is None and volume_id in item["volume_ids"]


def test_mark_platform_deleted_keeps_the_key(home):
    volume = make()
    marked = vol.mark_platform_deleted(volume["volume_id"], "2026-10-31T12:00:00Z")
    assert marked["platform_deleted_at"] == "2026-10-31T12:00:00Z" and marked["key"] == volume["key"]
    assert vol.mark_platform_deleted(volume["volume_id"], "2026-11-01T00:00:00Z")["platform_deleted_at"] == \
        "2026-10-31T12:00:00Z"
