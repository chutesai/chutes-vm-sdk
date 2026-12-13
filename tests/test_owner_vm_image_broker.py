"""Customer images through the website for a client whose only credential is the website
pairing: registration idempotent by the client's import id, answers sent again only where the
website allows it, every store answer checked (record, session, parts, read grant),
``image list|delete --profile``, the first claim's read grant, and the ACPI power-key
compatibility note."""

from __future__ import annotations

import asyncio
import copy
import uuid

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_image as img
from chutes.entrypoint import website_auth as auth
from owner_vm_support import VM_ID, FakeStore, pair, read_grant, store_record
from runtime_statement_support import fake_session

PLAIN = 10 * 1024 * 1024
BODY = {
    "name": "noble", "os": "ubuntu-24.04", "plaintext_bytes": PLAIN, "plaintext_sha256": "a1" * 32,
    "ciphertext_bytes": PLAIN + 21 * 3 + 300, "ciphertext_sha256": "b2" * 32, "header_sha256": "c3" * 32,
}


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    store = FakeStore()
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(auth.requests, "Session", fake_session(store.broker))
    return store


async def _no_sleep(seconds):
    return None


def run(coroutine):
    return asyncio.run(coroutine)


# --- registration by import id ------------------------------------------------------------------


def test_registration_is_idempotent_by_the_import_id(site):
    store = img.BrokerImageStore("vms")
    import_id = str(uuid.uuid4())
    first = run(img.register(store, import_id, BODY, sleep=_no_sleep))
    again = run(img.register(store, import_id, BODY, sleep=_no_sleep))
    assert first == again and len(site.images) == 1
    other = dict(BODY, ciphertext_sha256="d4" * 32)
    with pytest.raises(img.StoreRefusal) as caught:
        run(img.register(store, import_id, other, sleep=_no_sleep))
    assert caught.value.store_code == "owner_vm_image_import_conflict" and caught.value.status == 409
    assert [op for op, _ in site.broker_calls].count("register") == 3  # a conflict is never retried


def test_a_lost_registration_answer_is_sent_again_unchanged(site):
    site.lose_register = True
    import_id = str(uuid.uuid4())
    record = run(img.register(img.BrokerImageStore("vms"), import_id, BODY, sleep=_no_sleep))
    registers = [body for op, body in site.broker_calls if op == "register"]
    assert len(registers) == 2 and registers[0] == registers[1] == {"import_id": import_id, **BODY}
    assert len(site.images) == 1 and record["image_id"] in site.images


def test_the_chutes_api_registration_is_sent_once():
    calls = []

    class Store(img.ApiImageStore):
        async def register(self, import_id, body):
            calls.append(body)
            raise img.StoreRefusal(None, None, "no answer", unreachable=True)

    with pytest.raises(img.StoreRefusal):
        run(img.register(Store(), str(uuid.uuid4()), BODY, sleep=_no_sleep))
    assert len(calls) == 1


def test_an_uncertain_completion_is_sent_again(site, tmp_path, monkeypatch):
    from chutes.entrypoint import vm_upload

    store = img.BrokerImageStore("vms")
    stream = tmp_path / "image.stream"
    stream.write_bytes(b"x" * BODY["ciphertext_bytes"])
    import hashlib

    body = dict(BODY, ciphertext_sha256=hashlib.sha256(stream.read_bytes()).hexdigest())
    import_id = str(uuid.uuid4())
    record = run(img.register(store, import_id, body, sleep=_no_sleep))

    async def upload_part(http, url, path, offset, count):
        return '"e"'

    monkeypatch.setattr(vm_upload, "upload_part", upload_part)
    site.uncertain_once = True
    (tmp_path / "owner-vm").mkdir(exist_ok=True)
    checkpoint = tmp_path / "owner-vm" / "c.json"
    session = run(img.upload(store, record["image_id"], stream, body["ciphertext_sha256"],
                             body["ciphertext_bytes"], checkpoint, import_id, sleep=_no_sleep))
    completes = [b for op, b in site.broker_calls if op == "complete"]
    assert session["state"] == "completed" and len(completes) == 2 and completes[0] == completes[1]
    assert vm_upload.read_checkpoint(checkpoint)["import_id"] == import_id


def test_a_resume_file_of_another_import_is_refused(site, tmp_path):
    from chutes.entrypoint import vm_upload

    checkpoint = tmp_path / "c.json"
    vm_upload.checkpoint(checkpoint, {"image_id": "i", "import_id": "other", "ciphertext_sha256": "x",
                                      "request_id": str(uuid.uuid4()), "parts": {"image": []}})
    with pytest.raises(img.ImageRefusal) as caught:
        run(img.upload(img.BrokerImageStore("vms"), "i", tmp_path / "s", "x", 10, checkpoint, "mine"))
    assert caught.value.code == "image_upload_state"


# --- every answer checked ---------------------------------------------------------------------------


IMAGE_ID = "6c000000-0000-4000-8000-000000000001"


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.pop("format"),
        lambda r: r.update(extra=1),
        lambda r: r.update(format="other"),
        lambda r: r.update(state="half"),
        lambda r: r.update(os="Ubuntu 24.04"),
        lambda r: r.update(part_size=1),
        lambda r: r.update(plaintext_sha256="AB" * 32),
        lambda r: r.update(name="a\nb"),
    ],
)
def test_a_malformed_store_record_is_refused(change):
    record = store_record(IMAGE_ID)
    change(record)
    with pytest.raises(img.ImageRefusal) as caught:
        img.validate_record(record, image_id=IMAGE_ID)
    assert caught.value.code == "image_store_answer_invalid"


def test_a_registration_answer_naming_other_values_is_refused():
    record = store_record(IMAGE_ID, state="registered", name=BODY["name"], os_label=BODY["os"],
                          plaintext_bytes=PLAIN, plaintext_sha256=BODY["plaintext_sha256"],
                          ciphertext_bytes=BODY["ciphertext_bytes"], ciphertext_sha256="ee" * 32,
                          header_sha256=BODY["header_sha256"])
    with pytest.raises(img.ImageRefusal) as caught:
        img.check_registered(img.validate_record(record), BODY)
    assert caught.value.code == "image_digest_mismatch"
    with pytest.raises(img.ImageRefusal):
        img.validate_record(record, image_id="6c000000-0000-4000-8000-000000000002")


def test_sessions_and_part_pages_are_checked():
    session = {"image_id": IMAGE_ID, "session_id": "s", "state": "uploading", "part_size": img.PART_BYTES,
               "files": {"image": {"size_bytes": 100, "parts": 1, "completed": False}}}
    assert img.validate_session(session, IMAGE_ID, "s", 100) is session
    for broken in (dict(session, session_id="t"), dict(session, state="done"),
                   dict(session, files={"image": {"size_bytes": 99, "parts": 1, "completed": False}}),
                   {**session, "extra": 1}):
        with pytest.raises(img.ImageRefusal):
            img.validate_session(broken, IMAGE_ID, "s", 100)
    page = {"image_id": IMAGE_ID, "session_id": "s", "file": "image", "part_size": img.PART_BYTES,
            "parts": [{"part_number": 3, "url": "https://objects.example/x?partNumber=3"}]}
    assert img.validate_parts(page, IMAGE_ID, "s", 3, 1)
    for parts in ([{"part_number": 4, "url": "https://o.example/x"}],
                  [{"part_number": 3, "url": "http://o.example/x"}],
                  [{"part_number": 3, "url": "https://user:pw@o.example/x"}],
                  [{"part_number": 3, "url": "https://o.example/a"}, {"part_number": 4, "url": "https://o.example/b"}],
                  []):
        with pytest.raises(img.ImageRefusal):
            img.validate_parts(dict(page, parts=parts), IMAGE_ID, "s", 3, 1)


@pytest.mark.parametrize(
    "change",
    [
        lambda g: g.update(vm_id="99999999-9999-4999-8999-999999999999"),
        lambda g: g.update(state="uploading"),
        lambda g: g.update(download_url="http://objects.example/i"),
        lambda g: g.update(download_expires_in=7200),
        lambda g: g.update(schema="other"),
        lambda g: g.pop("expires_at"),
        lambda g: g.update(image_id="6c000000-0000-4000-8000-000000000002"),
    ],
)
def test_a_read_grant_must_be_this_vms_ready_image_over_https(change):
    grant = read_grant(store_record(IMAGE_ID), VM_ID)
    assert img.validate_grant(copy.deepcopy(grant), VM_ID, IMAGE_ID)
    change(grant)
    with pytest.raises(img.ImageRefusal):
        img.validate_grant(grant, VM_ID, IMAGE_ID)


def test_the_first_claims_read_grant_goes_through_the_paired_session(site):
    record = site.api("POST", "/vm-images", BODY)
    site.images[record["image_id"]]["state"] = "ready"
    state = {"vm_id": VM_ID, "profile": "vms"}
    platform = ovm.BrokerPlatform("vms")
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        platform.image(state, record["image_id"])
    assert caught.value.code == "image_unavailable" and "owner_vm_image_not_this_vm" in caught.value.text
    site.grant_vms[VM_ID] = record["image_id"]
    grant = platform.image(state, record["image_id"])
    assert grant["download_url"].startswith("https://objects.example/") and grant["vm_id"] == VM_ID
    assert site.broker_calls[-1] == ("read-grant", {"vm_id": VM_ID, "image_id": record["image_id"]})


# --- the CLI ---------------------------------------------------------------------------------------


def test_image_list_and_delete_with_a_profile_use_the_website(site, monkeypatch):
    from chutes.entrypoint import vm

    def no_api(*args, **kwargs):
        raise AssertionError("no Chutes API call with a website pairing")

    monkeypatch.setattr(vm, "request", no_api)
    record = site.api("POST", "/vm-images", BODY)
    image_id = record["image_id"]
    outcome = CliRunner().invoke(app, ["vm", "image", "list", "--profile", "vms"])
    assert outcome.exit_code == 0, outcome.output
    assert f"{image_id} registered noble ubuntu-24.04 (no key here)" in outcome.output
    outcome = CliRunner().invoke(app, ["vm", "image", "delete", "--yes", image_id, "--profile", "vms"])
    assert outcome.exit_code == 0, outcome.output
    assert "is deleted in the store" in outcome.output
    assert [op for op, _ in site.broker_calls] == ["list", "delete"]


def test_image_delete_also_removes_the_upload_checkpoint(site, monkeypatch):
    from chutes.entrypoint import owner_vm_state as st
    from chutes.entrypoint import vm_upload

    record = site.api("POST", "/vm-images", BODY)
    image_id = record["image_id"]
    st.ensure_dir()
    st.ensure_dir(img.images_dir())
    checkpoint = img.checkpoint_path(image_id)
    assert checkpoint == img.images_dir() / f"{image_id}.upload.json"
    vm_upload.checkpoint(checkpoint, {"image_id": image_id, "parts": {"image": [{"part_number": 1, "etag": '"e"'}]}})
    other = img.checkpoint_path(str(uuid.uuid4()))
    vm_upload.checkpoint(other, {"image_id": "another"})
    outcome = CliRunner().invoke(app, ["vm", "image", "delete", "--yes", image_id, "--profile", "vms"])
    assert outcome.exit_code == 0, outcome.output
    assert f"Removed the local key and upload checkpoint of image {image_id}." in outcome.output
    assert not checkpoint.exists() and other.exists()
    with pytest.raises(img.ImageRefusal):
        img.checkpoint_path("../escape")


def test_image_list_without_a_profile_uses_the_chutes_api(tmp_path, monkeypatch):
    from chutes.entrypoint import vm

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    store = FakeStore()
    store.api("POST", "/vm-images", BODY)
    monkeypatch.setattr(vm, "_request_async", store.request)
    outcome = CliRunner().invoke(app, ["vm", "image", "list"])
    assert outcome.exit_code == 0, outcome.output
    assert store.calls[-1] == ("GET", "/vm-images", None)


def test_a_website_refusal_names_its_code(site):
    outcome = CliRunner().invoke(app, ["vm", "image", "delete", "--yes", "6c000000-0000-4000-8000-0000000000ff",
                                       "--profile", "vms"])
    assert outcome.exit_code == 5 and "vm_image_not_found" in outcome.output and "HTTP 404" in outcome.output


# --- the ACPI power key ---------------------------------------------------------------------------


from test_owner_vm_image import _ext4, _tree, needs_e2fs  # noqa: E402


def _root(tmp_path, *, logind=True, conf=None, dropins=(), masked=False):
    tree = _tree(tmp_path / "root", logind=logind)
    if conf is not None:
        (tree / "etc" / "systemd").mkdir(parents=True, exist_ok=True)
        (tree / "etc" / "systemd" / "logind.conf").write_text(conf)
    for directory, name, text in dropins:
        path = tree / directory.lstrip("/")
        path.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    if masked:
        units = tree / "etc" / "systemd" / "system"
        units.mkdir(parents=True, exist_ok=True)
        (units / "systemd-logind.service").symlink_to("/dev/null")
    fs = tmp_path / "root.ext4"
    _ext4(fs, tree)
    return fs


@needs_e2fs
@pytest.mark.parametrize(
    "options,reason",
    [
        ({}, None),
        ({"conf": "[Login]\n#HandlePowerKey=ignore\n"}, None),
        ({"conf": "[Login]\nHandlePowerKey=ignore\n"}, "HandlePowerKey=ignore"),
        ({"conf": "[Login]\nHandlePowerKey=ignore\n",
          "dropins": [("/etc/systemd/logind.conf.d", "50-power.conf", "[Login]\nHandlePowerKey=poweroff\n")]}, None),
        ({"dropins": [("/usr/lib/systemd/logind.conf.d", "10-vendor.conf", "[Login]\nHandlePowerKey=suspend\n")]},
         "HandlePowerKey=suspend"),
        ({"dropins": [("/usr/lib/systemd/logind.conf.d", "10-a.conf", "[Login]\nHandlePowerKey=suspend\n"),
                      ("/etc/systemd/logind.conf.d", "10-a.conf", "[Login]\nHandlePowerKey=poweroff\n")]}, None),
        ({"conf": "[Other]\nHandlePowerKey=ignore\n"}, None),
        ({"logind": False}, "not installed"),
        ({"masked": True}, "masked"),
    ],
)
def test_the_power_key_note_names_a_root_that_would_not_power_off(tmp_path, options, reason):
    fs = _root(tmp_path, **options)
    note = img.power_key_note(fs)
    if reason is None:
        assert note is None
    else:
        assert reason in note and "falls back to SIGTERM after 120 s" in note
        info = img.check_root(fs)  # a warning, never a refusal
        assert note in info["notes"]
