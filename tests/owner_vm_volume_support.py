"""Test support for owner-VM data volumes: ``FakeDataDisk`` (one ``ovol-<hex>`` disk across
boots), stage 0's side of keys v2 (``keys_v2_problem``, ``session_refusal``, ``open_volume``),
``attach`` and ``FakeVolumeBroker`` (the website's ``owner-vm/volumes/<operation>`` endpoints).
"""

from __future__ import annotations

import copy
import json
import secrets
import uuid
from pathlib import Path
from uuid import UUID

from chutes.entrypoint import owner_vm_volumes as vol

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "owner_vm_volumes"
# The mount-path vectors, as stage 0 (their only producer) ships them.
VECTORS_PATH = FIXTURES / "owner-vm-volume-mount-paths.v1.json"
PD2_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi3-pd2", "profile_sha256": "ae" * 32,
                "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a3" * 48, "44" * 48, "d2" * 48]}
# The boot-order variants (only BootOrder differs, here the third event): the attached-later layout
# of PD2_TEMPLATE and the detached layout of owner_vm_support's ACPI3_TEMPLATE.
PD2_ATTACHED_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi3-pd2-attached", "profile_sha256": "af" * 32,
                         "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a3" * 48, "4a" * 48, "d2" * 48]}
PD1_DETACHED_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi3-pd1-detached", "profile_sha256": "a1" * 32,
                         "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a3" * 48, "4d" * 48]}
# Another ACPI host variant of the pd2 layout (the ACPI event differs, here the second) and its attached-later
# layout.
PD2_ACPI4_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi4-pd2", "profile_sha256": "b4" * 32,
                      "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a4" * 48, "44" * 48, "d2" * 48]}
PD2_ACPI4_ATTACHED_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi4-pd2-attached", "profile_sha256": "b5" * 32,
                               "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a4" * 48, "4a" * 48, "d2" * 48]}
LAYOUT_VECTORS = json.loads((FIXTURES / "gcp-tdx-boot-order-layouts.json").read_text())
ZONE = "us-central1-a"


def new_volume_id() -> str:
    return str(uuid.uuid4())


class FakeDataDisk:
    def __init__(self, volume_id, size_gb=20):
        self.volume_id = volume_id
        self.device_name = vol.device_name(volume_id)
        self.size_gb = size_gb
        self.luks = None  # None: blank
        self.other = False
        self.io_error = False  # an unexpected error while stage 0 opens the volume
        # Stage 0's two places where an error closes a volume after its record advanced: e2fsck -p
        # raising after a first use's record 1, and e2fsck -n raising after a rescue's G+1.
        self.io_error_after_record = False
        self.mount_error = None  # path_not_directory | mount_failed
        self.fsck = "clean"  # clean | repaired | needs_repair (e2fsck -p)
        self.formats = 0
        self.mkfs = 0
        self.uses = []  # (boot, mode, status)

    def discovery(self):
        if self.other:
            state, pins = "other", (None, None, None)
        elif self.luks is None:
            state, pins = "blank", (None, None, None)
        else:
            state = "luks2"
            pins = (self.luks["header_sha256"], self.luks["header_bytes"], self.luks["uuid"])
        return {"device_name": self.device_name, "size_bytes": self.size_gb * 2**30, "state": state,
                "header_sha256": pins[0], "header_bytes": pins[1], "luks_uuid": pins[2]}

    def format(self, key):
        """luksFormat with integrity: a new header and a wiped (all-zero) record region."""
        self.formats += 1
        self.luks = {"uuid": str(uuid.uuid4()), "header_sha256": secrets.token_hex(32),
                     "header_bytes": 16 * 1024 * 1024, "key": key, "record": None, "ext4": False,
                     "counters_low": False}

    def mkfs_and_record(self, release):
        """mkfs first, then record 1."""
        self.mkfs += 1
        self.luks["ext4"] = True
        self.luks["record"] = record(self.volume_id, 1, release)


def record(volume_id, generation, release):
    return {"volume_id": volume_id, "generation": generation, "stage0_release": release,
            "written_at": 1792250000 + generation, "ext4_kbytes_written": 4096 * generation, "jbd2_sequence": 7}


# --- stage 0 (the fake) -----------------------------------------------------------------------------

KEYS_ENTRY_KEYS = frozenset({"volume_id", "device_name", "mode", "expected_header_sha256", "volume_key",
                             "generation_floor", "mount_path", "accept_counters"})


def keys_v2_problem(message, max_volumes, os_key) -> bool:
    """Any shape failure is ``claim_key_mismatch``, refused unread."""
    entries = message.get("volumes")
    if not isinstance(entries, list) or len(entries) > max_volumes:
        return True
    ids = []
    for item in entries:
        if not isinstance(item, dict) or set(item) != KEYS_ENTRY_KEYS:
            return True
        try:
            if str(UUID(item["volume_id"])) != item["volume_id"]:
                return True
        except (ValueError, TypeError, AttributeError):
            return True
        if item["device_name"] != vol.device_name(item["volume_id"]) or item["mode"] not in vol.MODES:
            return True
        if vol.mount_path_problem(item["mount_path"]) is not None:
            return True
        mode = item["mode"]
        if mode in ("open", "recover"):
            if not isinstance(item["expected_header_sha256"], str):
                return True
        elif item["expected_header_sha256"] is not None or item["generation_floor"] != 0:
            return True
        if mode == "open" and item["generation_floor"] < 1:
            return True
        if item["accept_counters"] and mode not in ("open", "recover"):
            return True
        ids.append(item["volume_id"])
    keys = [os_key, *(item["volume_key"] for item in entries)]
    return ids != sorted(set(ids)) or len(set(keys)) != len(keys)


def session_refusal(world, entries):
    """Stage 0's checks before any key is used. Returns a session refusal or None."""
    disks = world.data_disks
    for item in entries:
        disk = disks.get(item["device_name"])
        if disk is None:
            return "volume_data_absent"
        state = disk.discovery()["state"]
        mode = item["mode"]
        if mode == "first_use" and state != "blank":
            return "volume_data_initialised"
        if mode == "resume_first_use" and state == "other":
            return "volume_data_luks_policy"
        if mode in ("open", "recover"):
            if state == "blank":
                return "volume_data_blank"
            if state == "other":
                return "volume_data_luks_policy"
            if disk.luks["header_sha256"] != item["expected_header_sha256"]:
                return "volume_data_header_mismatch"
    return None


def _outcome(item, disk, **values):
    pins = disk.luks or {}
    result = {
        "volume_id": item["volume_id"], "device_name": item["device_name"], "mode": item["mode"],
        "status": "closed", "refusal": None, "luks_uuid": pins.get("uuid"),
        "header_sha256": pins.get("header_sha256"), "header_bytes": pins.get("header_bytes"),
        "generation_read": None, "generation_written": None, "generation_record": None, "fs_check": None,
        "fs_counters_ok": True, "mount_path": item["mount_path"], "mount_error": None,
    }
    result.update(values)
    if values.get("status", "closed") != "closed":
        result.update(luks_uuid=disk.luks["uuid"], header_sha256=disk.luks["header_sha256"],
                      header_bytes=disk.luks["header_bytes"])
    return result


def _closed(item, disk, code, read=None):
    # As stage 0: read and written are the record's generation once it was read (unchanged), else null.
    return _outcome(item, disk, status="closed", refusal=code, generation_read=read, generation_written=read)


def _first_use(item, disk, release):
    disk.format(item["volume_key"])
    disk.mkfs_and_record(release)
    if disk.io_error_after_record:
        return _outcome(item, disk, status="closed", refusal="volume_data_io_error", generation_read=0,
                        generation_written=1)
    return _mount(item, disk, read=0, written=1, fs_check="clean")


def _mount(item, disk, *, read, written, fs_check):
    if disk.mount_error:
        return _outcome(item, disk, status="open", generation_read=read, generation_written=written,
                        fs_check=fs_check, mount_error=disk.mount_error)
    return _outcome(item, disk, status="mounted", generation_read=read, generation_written=written, fs_check=fs_check)


def _open_checks(item, disk, read, release, *, rescue):
    """record → floor → superblock → counters → e2fsck → record G+1 → mount, as stage 0 checks
    and rescues a volume: ``fs_counters_ok`` is false after a counter regression, also one
    re-baselined, and when no superblock is readable."""
    luks = disk.luks
    if read < item["generation_floor"]:
        return _closed(item, disk, "volume_data_generation_stale", read)
    if not luks["ext4"]:
        luks["record"] = record(disk.volume_id, read + 1, release)
        return _outcome(item, disk, status="open", generation_read=read, generation_written=read + 1,
                        fs_check="needs_repair", fs_counters_ok=False)
    counters = not luks["counters_low"]
    if rescue:
        # Rescue: G+1, a counter regression reported, e2fsck -n; the result names the entry's path
        # (the mount at /mnt/volumes/<id> follows the rescue-commit).
        luks["record"] = record(disk.volume_id, read + 1, release)
        if disk.io_error_after_record:
            return _outcome(item, disk, status="closed", refusal="volume_data_io_error", generation_read=read,
                            generation_written=read + 1)
        return _outcome(item, disk, status="open", generation_read=read, generation_written=read + 1,
                        fs_check="needs_repair" if disk.fsck == "needs_repair" else "clean",
                        fs_counters_ok=counters)
    if not counters and not item["accept_counters"]:
        return _outcome(item, disk, status="open", generation_read=read, generation_written=read,
                        fs_counters_ok=False)
    luks["counters_low"] = False
    if disk.fsck == "needs_repair":
        luks["record"] = record(disk.volume_id, read + 1, release)
        return _outcome(item, disk, status="open", generation_read=read, generation_written=read + 1,
                        fs_check="needs_repair", fs_counters_ok=counters)
    luks["record"] = record(disk.volume_id, read + 1, release)
    outcome = _mount(item, disk, read=read, written=read + 1, fs_check=disk.fsck)
    outcome["fs_counters_ok"] = counters
    return outcome


def open_volume(item, disk, release, *, rescue=False):
    """Stage 0's open of one volume; its outcome never refuses the session."""
    mode = item["mode"]
    if disk.io_error:
        return _closed(item, disk, "volume_data_io_error")
    if mode == "first_use" or (mode == "resume_first_use" and disk.luks is None):
        return _first_use(item, disk, release)
    luks = disk.luks
    if luks["key"] != item["volume_key"]:
        return _closed(item, disk, "volume_data_key_rejected")
    current = luks["record"]
    if mode == "resume_first_use":
        if current is None:  # all zeros: no filesystem, hence no data
            return _first_use(item, disk, release)
        if current["volume_id"] != disk.volume_id:
            return _closed(item, disk, "volume_data_foreign")
        if not luks["ext4"]:
            luks["record"] = record(disk.volume_id, current["generation"] + 1, release)
            return _outcome(item, disk, status="open", generation_read=current["generation"],
                            generation_written=current["generation"] + 1, fs_check="needs_repair")
        return _open_checks({**item, "generation_floor": 0}, disk, current["generation"], release, rescue=rescue)
    if current is None:
        if mode == "recover":
            return _closed(item, disk, "volume_data_unused", 0)  # never a format; read 0, written 0
        return _closed(item, disk, "volume_data_foreign")
    if current["volume_id"] != disk.volume_id:
        return _closed(item, disk, "volume_data_foreign")
    outcome = _open_checks(item, disk, current["generation"], release, rescue=rescue)
    if mode == "recover" and outcome["status"] != "closed":
        outcome["generation_record"] = copy.deepcopy(current)
    return outcome


# --- the world's volumes ------------------------------------------------------------------------------


def be_view(volume_id, name, *, state="available", vm_id=None, mount_path=None, phase=None, message=None,
            size_gb=20, zone=ZONE, owner_id="44444444-4444-4444-8444-444444444444"):
    """The validator's view of a volume as the website relays it (``chutes-owner-vm/v1/volume``)."""
    attachment = None
    if state in ("attached", "releasing"):
        attachment = {"vm_id": vm_id, "vm_name": "my-vm", "mount_path": mount_path,
                      "phase": phase if state == "attached" else None,
                      "requested_at": "2026-10-31T12:00:00Z", "attached_at": "2026-10-31T12:01:00Z"}
    disk = vol.device_name(volume_id)
    return {"schema": "chutes-owner-vm/v1/volume", "volume_id": volume_id, "kind": "owner_vm_volume",
            "owner_id": owner_id, "name": name, "backend": "gcp", "project_id": "example-project", "zone": zone,
            "size_gb": size_gb, "state": state, "custody": "owner", "disk_name": disk, "device_name": disk,
            "attachment": attachment, "message": message, "failure_code": None,
            "created_at": "2026-10-31T12:00:00Z", "updated_at": "2026-10-31T12:00:00Z",
            "deleted_at": "2026-10-31T13:00:00Z" if state == "deleted" else None}


def attach(world, volume_id=None, *, name="data1", mount_path="/data", phase="attached", size_gb=20, disk=None):
    """A volume attached to the world's VM: its disk (blank unless ``disk``), the connection's
    ``volumes`` entry and the website's view. Returns the volume id."""
    volume_id = volume_id or new_volume_id()
    disk = disk or world.data_disks.get(vol.device_name(volume_id)) or FakeDataDisk(volume_id, size_gb)
    world.data_disks[disk.device_name] = disk
    world.listing = [item for item in world.listing if item["volume_id"] != volume_id]
    world.listing.append({"volume_id": volume_id, "name": name, "device_name": disk.device_name,
                          "size_gb": size_gb, "mount_path": mount_path, "phase": phase})
    world.api_views[volume_id] = be_view(volume_id, name, state="attached", vm_id=world.vm_id,
                                         mount_path=mount_path, phase=phase, size_gb=size_gb)
    return volume_id


def detach(world, volume_id, *, keep_disk=False, state="available", message=None):
    """The platform detaches the volume from the world's VM (the disk leaves the instance)."""
    world.listing = [item for item in world.listing if item["volume_id"] != volume_id]
    disk = world.data_disks.pop(vol.device_name(volume_id), None)
    if keep_disk and disk is not None:
        world.spare_disks[disk.device_name] = disk
    view = world.api_views.get(volume_id)
    if view is not None:
        world.api_views[volume_id] = be_view(volume_id, view["name"], state=state, message=message,
                                             size_gb=view["size_gb"])
    return disk


def load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text())


# --- the website's VM volume endpoints ------------------------------------------------------------------


class FakeVolumeBroker:
    """``owner-vm/volumes/<operation>`` as the website answers it under the validator's rules:
    ownership first; attach and detach only while the VM is stopped; delete only while not
    attached; erase after a tick."""

    def __init__(self, vm_ids=(), vm_state="stopped"):
        self.views = {}
        self.vm_ids = set(vm_ids)
        self.vm_state = vm_state
        self.enabled = True
        self.calls = []
        self.erase_ticks = 0  # gets until a deleting volume reads deleted
        self.attach_answer = None  # override what attach answers
        self.layout_refused = set()  # "attach"/"detach": refused, the VM's release signs no layout for it

    def _operation(self, body, attachment):
        return {"schema": "chutes-owner-vm/v1/volume-operation", "vm_id": body["vm_id"],
                "volume_id": body["volume_id"], "vm_state": self.vm_state, "attachment": attachment}

    def __call__(self, profile, operation, body):
        from chutes.entrypoint import website_auth as auth

        self.calls.append((operation, copy.deepcopy(body)))

        def refuse(status, code):
            raise auth.BrokerRefusal(f"owner-vm/volumes/{operation}", status, code)

        if operation in ("create", "attach") and not self.enabled:
            refuse(409, "owner_vm_volumes_closed")
        if operation == "create":
            volume_id = new_volume_id()
            if any(view["name"] == body["name"] and view["state"] != "deleted" for view in self.views.values()):
                refuse(409, "volume_name_taken")
            self.views[volume_id] = be_view(volume_id, body["name"], state="available", size_gb=body["size_gb"],
                                            zone=body["zone"])
            return copy.deepcopy(self.views[volume_id])
        if operation == "list":
            return {"schema": "chutes-owner-vm/v1/volume-list", "enabled": self.enabled,
                    "items": [copy.deepcopy(view) for view in self.views.values() if view["state"] != "deleted"]}
        view = self.views.get(body["volume_id"])
        if view is None:
            refuse(404, "volume_not_found")
        if operation == "get":
            if view["state"] == "deleting":
                if self.erase_ticks <= 0:
                    view.update(state="deleted", deleted_at="2026-10-31T13:00:00Z")
                self.erase_ticks -= 1
            return copy.deepcopy(view)
        if operation in ("attach", "detach"):
            if body["vm_id"] not in self.vm_ids:
                refuse(404, "owner_vm_not_found")
            if self.vm_state != "stopped":
                refuse(409, "vm_not_stopped" if operation == "attach" else "volume_in_use")
            if operation in self.layout_refused:
                refuse(409, f"owner_vm_volume_{operation}_layout")
        if operation == "attach":
            if view["state"] != "available":
                refuse(409, "volume_not_available")
            if vol.mount_path_problem(body["mount_path"]) is not None:
                refuse(422, "volume_mount_path_invalid")
            self.views[body["volume_id"]] = be_view(body["volume_id"], view["name"], state="attached",
                                                    vm_id=body["vm_id"], mount_path=body["mount_path"],
                                                    phase="attaching", size_gb=view["size_gb"], zone=view["zone"])
            if self.attach_answer is not None:
                return self.attach_answer(body)
            return self._operation(body, {"mount_path": body["mount_path"], "phase": "attaching"})
        if operation == "detach":
            attachment = view["attachment"]
            if view["state"] != "attached" or attachment["vm_id"] != body["vm_id"]:
                refuse(409, "volume_not_available")
            self.views[body["volume_id"]] = be_view(body["volume_id"], view["name"], state="available",
                                                    size_gb=view["size_gb"], zone=view["zone"])
            return self._operation(body, None)
        if operation == "delete":
            if view["state"] in ("attached", "releasing"):
                refuse(409, "volume_in_use")
            if view["state"] not in ("deleting", "deleted"):
                view.update(state="deleting")
            return copy.deepcopy(view)
        raise AssertionError(operation)
