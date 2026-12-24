"""``chutes image upload|list|delete|key`` against a mocked website and image builder
(``container_image_support.FakeBroker``): registration, the multipart upload and its resume, the
wait for ``ready``, the final-document checks, the key store and the website's refusals."""

from __future__ import annotations

import base64
import json
import os
import stat

import pytest
from typer.testing import CliRunner

from chutes.entrypoint import container_image as ci
from chutes.entrypoint import ocicrypt_layers as ocl
from chutes.entrypoint import vm_upload
from chutes.entrypoint import website_auth as auth
from container_image_support import (
    FakeBroker,
    app_layer,
    base_layer,
    bundle_pin,
    install,
    pair,
    pin_table,
    write_oci_archive,
)

PROFILE = "vms"


@pytest.fixture
def site(monkeypatch, tmp_path):
    profiles = pair(monkeypatch, tmp_path)
    pin = pin_table(monkeypatch, tmp_path)
    broker = FakeBroker(tmp_path)
    install(monkeypatch, broker)
    archive = tmp_path / "app.tar"
    info = write_oci_archive(archive, [base_layer(), app_layer()])
    monkeypatch.setattr(ci, "READY_POLL_SECONDS", 0)
    return type("Site", (), {"broker": broker, "archive": archive, "info": info,
                             "profiles": profiles, "tmp": tmp_path, "pin": pin})


def _upload(site, **kwargs):
    lines = []
    summary = ci.upload(site.archive, profile=PROFILE, name="demo-app", tag="v1",
                        echo=lines.append, sleep=lambda _: None, **kwargs)
    return summary, lines


def test_an_upload_registers_uploads_waits_and_checks_the_final_image(site):
    summary, lines = _upload(site)
    broker = site.broker
    assert broker.operations() == ["register", "upload-session", "parts", "complete", "get"]
    register = broker.calls[0][1]
    assert register["import_id"] == register["idempotency_key"]
    (record,) = broker.records.values()
    assert summary["image_id"] == record["image_id"]
    assert summary["final_manifest_digest"] == record["final_manifest_digest"]
    assert summary["config_digest"] == record["encryption"]["config_digest"]
    # The uploaded bytes are exactly the archive the client registered.
    uploaded = b"".join(broker.parts[n] for n in sorted(broker.parts))
    assert len(uploaded) == record["archive_bytes"]
    # The key: profile/image-keys/<image_id>.pem, 0600 in a 0700 directory, the recipient.
    path = site.profiles / PROFILE / "image-keys" / f"{record['image_id']}.pem"
    assert summary["key_path"] == str(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    key = ocl.load_private_key(path.read_bytes())
    assert ocl.spki_sha256(key.public_key()) == record["recipient_spki_sha256"]
    # The staging directory is gone, and no file there kept a URL.
    assert list((site.profiles / PROFILE / "image-uploads").iterdir()) == []
    assert any(line == ci.CONFIG_WARNING for line in lines)  # the configuration warning


def test_an_image_for_gpu_machines_says_so(site):
    _upload(site, gpu=True)
    register = site.broker.calls[0][1]
    assert register["compute_type"] == "gpu"
    # Any other upload is as it was.
    site.broker.calls.clear()
    ci.upload(site.archive, profile=PROFILE, name="demo-app", tag="v2", echo=lambda _: None,
              sleep=lambda _: None)
    assert "compute_type" not in site.broker.calls[0][1]


def test_an_image_registered_for_another_kind_of_machine_is_refused(site):
    site.broker.record_override = lambda record: {k: v for k, v in record.items() if k != "compute_type"}
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site, gpu=True)
    assert "did not register the image for the kind of machine you chose" in caught.value.text
    assert site.broker.operations() == ["register"]
    # Its resume keeps the kind it began with; one that began for CPU machines doesn't change.
    (staging,) = (site.profiles / PROFILE / "image-uploads").iterdir()
    state = json.loads((staging / "state.json").read_text())
    assert state["body"]["compute_type"] == "gpu"
    del state["body"]["compute_type"]
    (staging / "state.json").write_text(json.dumps(state))
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site, gpu=True, resume=state["import_id"])
    assert "began without --gpu" in caught.value.text


def test_the_upload_resumes_from_its_last_part(site, monkeypatch):
    monkeypatch.setattr(ci, "PART_BYTES", 1024)
    monkeypatch.setattr(vm_upload, "PART_BYTES", 1024)
    original = site.broker._session

    def session(image_id):
        value = original(image_id)
        value["part_size"] = 1024
        size = value["files"]["archive"]["size_bytes"]
        value["files"]["archive"]["parts"] = -(-size // 1024)
        return value

    monkeypatch.setattr(site.broker, "_session", session)
    original_parts = site.broker.op_parts
    monkeypatch.setattr(site.broker, "op_parts", lambda body: {**original_parts(body), "part_size": 1024})
    put, sent = site.broker.put, []

    def failing_put(url, data):
        number = int(url.rsplit("/", 1)[1])
        if number == 3 and not sent:
            sent.append(number)
            raise vm_upload.PartTransferInterrupted("interrupted")
        return put(url, data)

    monkeypatch.setattr(site.broker, "put", failing_put)
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "image_upload_interrupted"
    (record,) = site.broker.records.values()
    assert f"--resume {record['image_id']}" in caught.value.text
    # The key is kept already; the staging directory holds the archive and the state, no key.
    assert ci.key_spki(PROFILE, record["image_id"]) == record["recipient_spki_sha256"]
    (staging,) = (site.profiles / PROFILE / "image-uploads").iterdir()
    assert sorted(path.name for path in staging.iterdir()) == ["archive.oci.tar", "lock", "state.json"]
    state = json.loads((staging / "state.json").read_text())
    assert [part["part_number"] for part in state["parts"]] == [1, 2]
    assert "https://" not in (staging / "state.json").read_text()
    site.broker.calls.clear()
    summary, _ = _upload(site, resume=record["image_id"])
    numbers = [body["first"] for operation, body in site.broker.calls if operation == "parts"]
    assert numbers[0] == 3 and numbers == list(range(3, numbers[-1] + 1))
    assert summary["image_id"] == record["image_id"]
    # The registration was replayed with the same import id (idempotent), not a new one.
    registers = [body for operation, body in site.broker.calls if operation == "register"]
    assert registers[0]["import_id"] == state["import_id"]


def test_a_resume_needs_the_same_input_archive(site):
    site.broker.refuse["complete"] = auth.BrokerRefusal(
        "container-images/complete", 400, "vm_upload_part_manifest_invalid"
    )
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    (record,) = site.broker.records.values()
    assert f"--resume {record['image_id']}" in caught.value.text
    other = site.tmp / "other.tar"
    write_oci_archive(other, [base_layer()])
    with pytest.raises(ci.ImageRefusal, match="is not the archive of upload"):
        ci.upload(other, profile=PROFILE, resume=record["image_id"], echo=lambda _: None,
                  sleep=lambda _: None)
    summary = ci.upload(site.archive, profile=PROFILE, resume=record["image_id"],
                        echo=lambda _: None, sleep=lambda _: None)
    assert summary["image_id"] == record["image_id"]


def test_an_image_builder_failure_names_its_error_code(site):
    site.broker.fail_with = "layer_not_encrypted"
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "image_failed" and "layer_not_encrypted" in caught.value.text


@pytest.mark.parametrize(
    "change, problem",
    [
        (lambda m, c: (dict(m, layers=[{**m["layers"][0], "size": m["layers"][0]["size"] + 1}, *m["layers"][1:]]), c),
         "layers are not the uploaded encrypted layers"),
        (lambda m, c: (dict(m, layers=m["layers"][:-1]), c), "layers are not the uploaded"),
        (lambda m, c: (dict(m, layers=[*m["layers"][:-1], dict(m["layers"][0])]), c), "layers are not the uploaded"),
        (lambda m, c: (m, {**c, "rootfs": {"type": "layers", "diff_ids": list(reversed(c["rootfs"]["diff_ids"]))}}),
         "diff_ids are not the uploaded ones plus the pinned runtime layer's"),
        (lambda m, c: (dict(m, config={"mediaType": "x", "digest": "sha256:" + "0" * 64, "size": 1}), c),
         "config is not sha256(final_config)"),
    ],
    ids=["altered-descriptor", "dropped-layer", "encrypted-last-layer", "diff-ids", "config-digest"],
)
def test_the_final_documents_are_checked(site, change, problem):
    site.broker.final_override = change
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "final_image_mismatch" and problem in caught.value.text


def test_a_final_manifest_digest_that_is_not_its_sha256_is_refused(site):
    site.broker.record_override = lambda record: (
        {**record, "final_manifest_digest": "sha256:" + "1" * 64} if record["state"] == "ready" else record
    )
    with pytest.raises(ci.ImageRefusal, match="not final_manifest_digest"):
        _upload(site)


def test_a_validator_config_digest_that_differs_is_refused(site):
    def override(record):
        if record["state"] == "ready":
            record = {**record, "encryption": {**record["encryption"], "config_digest": "sha256:" + "2" * 64}}
        return record

    site.broker.record_override = override
    with pytest.raises(ci.ImageRefusal, match="config_digest is not sha256"):
        _upload(site)


@pytest.mark.parametrize("name", ["archive_sha256", "manifest_digest", "recipient_spki_sha256", "tag"])
def test_a_registration_that_names_another_identity_is_refused(site, name):
    def override(record):
        value = "sha256:" + "3" * 64 if name == "manifest_digest" else "3" * 64 if name != "tag" else "other"
        return {**record, name: value}

    site.broker.record_override = override
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "image_store_other_image"
    assert "upload-session" not in site.broker.operations()


@pytest.mark.parametrize(
    "status, code, text",
    [
        (409, "encrypted_image_limit", "already has 5 encrypted images"),
        (413, "encrypted_image_too_large", "over 4 GiB"),
        (507, "encrypted_image_site_budget", "upload budget"),
        (429, "beta_storage_limit", "256 GB"),
        (409, "update_program_client", "newer program client"),
    ],
)
def test_a_registration_refusal_names_its_limit_and_is_not_retried(site, status, code, text):
    site.broker.refuse["register"] = auth.BrokerRefusal("container-images/register", status, code)
    with pytest.raises(ci.StoreRefusal) as caught:
        _upload(site)
    assert caught.value.store_code == code and text in caught.value.text
    assert site.broker.operations() == ["register"]
    # The encrypted archive is kept for a resume by its import id (no image id yet).
    (staging,) = (site.profiles / PROFILE / "image-uploads").iterdir()
    assert f"--resume {staging.name}" in caught.value.text


@pytest.mark.parametrize("code", ["image_identity_used", "image_name_conflict"])
def test_a_used_name_and_tag_says_to_choose_a_new_tag(site, code):
    """The site never takes a name and tag twice (even after a delete): the refusal says to
    upload again with a new --tag, offers no resume (it would be refused again) and leaves no
    staged upload behind."""
    site.broker.refuse["register"] = auth.BrokerRefusal("container-images/register", 409, code)
    result = CliRunner().invoke(
        __import__("chutes.cli", fromlist=["app"]).app,
        ["image", "upload", str(site.archive), "--profile", PROFILE, "--name", "demo-app", "--tag", "v1"],
    )
    assert result.exit_code == 6, result.output
    text = " ".join(result.output.split())
    assert (
        "Image refused (image_store_refused): the website refused container-images/register "
        f"(HTTP 409, {code})"
    ) in text
    assert "choose a new tag and upload again with --tag" in text
    assert "--resume" not in text
    assert site.broker.operations() == ["register"]
    assert list((site.profiles / PROFILE / "image-uploads").iterdir()) == []


def test_a_rate_limit_is_waited_out(site):
    site.broker.refuse["register"] = auth.BrokerRefusal(
        "container-images/register", 429, "container_image_rate_limited", retry_after=7
    )
    waits = []
    ci.upload(site.archive, profile=PROFILE, name="demo-app", tag="v1", echo=lambda _: None,
              sleep=waits.append)
    assert waits[0] == 7 and site.broker.operations()[:2] == ["register", "register"]


def test_the_website_paths_name_the_capability_and_relay_refusals(monkeypatch):
    sent = []

    class Response:
        status_code = 409
        headers = {"X-Compute-Problem": "image_in_use"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None, **kwargs):
            sent.append((url, headers, json))
            return Response()

    import requests

    monkeypatch.setattr(requests, "Session", Session)
    monkeypatch.setattr(auth, "_load", lambda profile: {"access_token": "cwc_" + "t" * 43})
    with pytest.raises(auth.BrokerRefusal) as caught:
        auth.container_image_request(PROFILE, "delete", {"image_id": "x"})
    assert caught.value.code == "image_in_use" and caught.value.status == 409
    url, headers, _ = sent[0]
    assert url == auth.SITES["vms"] + "/api/compute/cli/container-images/delete"
    assert "encrypted-images/v1" in headers["X-Chutes-Client-Capabilities"].split(", ")
    with pytest.raises(ValueError, match="Unsupported container image operation"):
        auth.container_image_request(PROFILE, "../connect", {})


# --- list, delete and the keys -------------------------------------------------------------------


def test_list_marks_the_keys_this_computer_holds(site):
    summary, _ = _upload(site)
    result = CliRunner().invoke(__import__("chutes.cli", fromlist=["app"]).app,
                                ["image", "list", "--profile", PROFILE])
    assert result.exit_code == 0, result.output
    assert summary["image_id"] in result.output and "key: this computer" in result.output
    os.unlink(summary["key_path"])
    result = CliRunner().invoke(__import__("chutes.cli", fromlist=["app"]).app,
                                ["image", "list", "--profile", PROFILE])
    assert "key: not on this computer" in result.output


@pytest.mark.parametrize("options, kind", [({}, "cpu"), ({"gpu": True}, "gpu")])
def test_list_names_the_kind_of_machine_an_image_is_for(site, options, kind):
    _upload(site, **options)
    result = CliRunner().invoke(__import__("chutes.cli", fromlist=["app"]).app,
                                ["image", "list", "--profile", PROFILE])
    assert result.exit_code == 0, result.output
    assert f"  {kind}  ready  " in result.output


def test_delete_removes_the_image_and_this_computers_key(site):
    summary, _ = _upload(site)
    result = CliRunner().invoke(__import__("chutes.cli", fromlist=["app"]).app,
                                ["image", "delete", "--yes", summary["image_id"], "--profile", PROFILE])
    assert result.exit_code == 0, result.output
    assert site.broker.records[summary["image_id"]]["state"] == "deleted"
    assert not os.path.lexists(summary["key_path"])


def test_a_refused_delete_keeps_the_key(site):
    summary, _ = _upload(site)
    site.broker.refuse["delete"] = auth.BrokerRefusal("container-images/delete", 409, "image_in_use")
    result = CliRunner().invoke(__import__("chutes.cli", fromlist=["app"]).app,
                                ["image", "delete", "--yes", summary["image_id"], "--profile", PROFILE])
    assert result.exit_code == 6 and "stop or delete it first" in result.output
    assert os.path.exists(summary["key_path"])


def test_key_export_and_import(site):
    summary, _ = _upload(site)
    image_id = summary["image_id"]
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, image_id, out)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    exported = json.loads(out.read_text())
    assert set(exported) == {"schema", "image_id", "private_key_pem", "facts"}
    assert exported["facts"] == {
        name: ci.checked_facts(PROFILE, image_id)[name] for name in ci.EXPORTED_FACTS
    }
    with pytest.raises(FileExistsError):
        ci.export_key(PROFILE, image_id, out)  # never over an existing file
    os.unlink(summary["key_path"])
    os.unlink(ci.facts_path(PROFILE, image_id))
    assert ci.key_spki(PROFILE, image_id) is None
    ci.import_key(PROFILE, image_id, out, echo=lambda _: None)
    assert ci.key_spki(PROFILE, image_id) == summary["recipient_spki_sha256"]

def test_a_key_of_a_deleted_image_with_the_same_name_is_moved_aside(site):
    summary, _ = _upload(site)
    path = summary["key_path"]
    old = open(path, "rb").read()
    site.broker.records.clear()
    site.broker.sessions.clear()
    site.broker.parts.clear()
    lines = []
    second = ci.upload(site.archive, profile=PROFILE, name="demo-app", tag="v1", echo=lines.append,
                       sleep=lambda _: None)
    assert second["image_id"] == summary["image_id"]  # uuid5 of the name and tag
    assert open(path, "rb").read() != old
    replaced = sorted(p.name.rsplit(".", 1)[1] for p in (site.profiles / PROFILE / "image-keys").iterdir()
                      if "replaced" in p.name)
    assert replaced == ["json", "pem"]  # the old key and the final image it was checked for
    aside = [p for p in (site.profiles / PROFILE / "image-keys").iterdir() if p.name.endswith("pem") and "replaced" in p.name]
    assert aside[0].read_bytes() == old
    assert any("now" in line and "replaced" in line for line in lines)


def test_the_key_store_refuses_a_directory_others_can_read(site):
    keys = site.profiles / PROFILE / "image-keys"
    keys.mkdir(parents=True, mode=0o700)
    (site.profiles / PROFILE).chmod(0o700)
    keys.chmod(0o755)
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.key_path(PROFILE, "11111111-1111-4111-8111-111111111111")
    assert caught.value.code == "image_key_store_invalid"


def test_the_cli_upload_prints_the_digests(site):
    result = CliRunner().invoke(
        __import__("chutes.cli", fromlist=["app"]).app,
        ["image", "upload", str(site.archive), "--profile", PROFILE, "--name", "demo-app", "--tag", "v1", "--gpu"],
    )
    assert result.exit_code == 0, result.output
    (record,) = site.broker.records.values()
    assert record["compute_type"] == "gpu"
    assert record["final_manifest_digest"] in result.output
    assert record["encryption"]["config_digest"] in result.output
    assert base64.b64encode(b"PRIVATE").decode() not in result.output
    assert "PRIVATE KEY" not in result.output


# --- the checked final image, imports and the website's answers -----------------------------------


def test_the_upload_keeps_the_checked_final_image_beside_the_key(site):
    summary, _ = _upload(site)
    facts = ci.checked_facts(PROFILE, summary["image_id"])
    staged = site.broker.records[summary["image_id"]]
    assert facts == {
        "schema": ci.FACTS_SCHEMA,
        "image_id": summary["image_id"],
        "config_digest": summary["config_digest"],
        "final_manifest_digest": summary["final_manifest_digest"],
        "recipient_spki_sha256": summary["recipient_spki_sha256"],
        "diff_ids": json.loads(base64.b64decode(staged["final_config_b64"]))["rootfs"]["diff_ids"][:-1],
        "layers": json.loads(base64.b64decode(staged["final_manifest_b64"]))["layers"][:-1],
        "owner_config_b64": facts["owner_config_b64"],
        "runtime_bundle_pin": site.pin,
        "checked": "upload",
    }
    assert facts["diff_ids"][:-1] == site.info["diff_ids"]
    uploaded = json.loads(base64.b64decode(facts["owner_config_b64"]))
    assert uploaded["rootfs"]["diff_ids"] == facts["diff_ids"] and "history" not in uploaded
    assert stat.S_IMODE(ci.facts_path(PROFILE, summary["image_id"]).stat().st_mode) == 0o600


def test_a_mismatching_final_image_is_not_recorded_and_names_its_deletion(site):
    site.broker.final_override = lambda m, c: (dict(m, layers=m["layers"][:-1]), c)
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    (record,) = site.broker.records.values()
    assert f"chutes image delete {record['image_id']}" in caught.value.text
    assert ci.checked_facts(PROFILE, record["image_id"]) is None


def test_an_import_keeps_the_uploading_computers_facts(site):
    summary, _ = _upload(site)
    uploaded = ci.checked_facts(PROFILE, summary["image_id"])
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    os.unlink(summary["key_path"])
    os.unlink(ci.facts_path(PROFILE, summary["image_id"]))
    ci.import_key(PROFILE, summary["image_id"], out, echo=lambda _: None)
    facts = ci.checked_facts(PROFILE, summary["image_id"])
    assert facts["checked"] == "import"
    assert {k: v for k, v in facts.items() if k != "checked"} == {
        k: v for k, v in uploaded.items() if k != "checked"
    }

def test_the_website_answers_awaiting_with_an_array_and_nothing_else(monkeypatch):
    answers = {"awaiting": [], "list": []}

    class Response:
        status_code = 200
        headers = {}

        def __init__(self, body):
            self._raw = json.dumps(body).encode()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_content(self, size):
            yield self._raw

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None, **kwargs):
            return Response(answers[url.rsplit("/", 1)[1]])

    import requests

    monkeypatch.setattr(requests, "Session", Session)
    monkeypatch.setattr(auth, "_load", lambda profile: {"access_token": "cwc_" + "t" * 43})
    assert auth.container_image_request(PROFILE, "awaiting", {}) == []
    with pytest.raises(ValueError, match="Invalid website CLI answer"):
        auth.container_image_request(PROFILE, "list", {})
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.ImageStore(PROFILE).call("list", {})
    assert caught.value.code == "image_store_answer_invalid"


def test_a_malformed_final_config_descriptor_is_a_clean_refusal():
    manifest = json.dumps({"config": "not a descriptor", "layers": []}).encode()
    view = {
        "final_manifest_digest": "sha256:" + __import__("hashlib").sha256(manifest).hexdigest(),
        "final_manifest_b64": base64.b64encode(manifest).decode(),
        "final_config_b64": base64.b64encode(b"{}").decode(),
    }
    local = {
        "diff_ids": [],
        "layers": [],
        "owner_config_b64": base64.b64encode(b'{"rootfs": {"diff_ids": []}}').decode(),
        "runtime_bundle_pin": bundle_pin(),
    }
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.check_final(view, local, {"recipient_spki_sha256": "a" * 64})
    assert caught.value.code == "final_image_mismatch"
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.check_final(view, dict(local, runtime_bundle_pin=None), {"recipient_spki_sha256": "a" * 64})
    assert caught.value.code == "runtime_bundle_unpinned"


# --- the uploading computer's facts, export and import ---------------------------------------------


def test_an_import_without_the_uploading_computers_facts_is_refused(site):
    summary, _ = _upload(site)
    bare = site.tmp / "bare.pem"
    bare.write_bytes(open(summary["key_path"], "rb").read())
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], bare)
    assert caught.value.code == "image_key_export_invalid"
    assert "export again from the uploading computer" in caught.value.text
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    document = json.loads(out.read_text())
    del document["facts"]["diff_ids"]
    stripped = site.tmp / "stripped.json"
    stripped.write_text(json.dumps(document))
    with pytest.raises(ci.ImageRefusal, match="export again from the uploading computer"):
        ci.import_key(PROFILE, summary["image_id"], stripped)


def _other_owner_config(facts):
    config = json.loads(base64.b64decode(facts["owner_config_b64"]))
    config["config"]["Env"] = [*config["config"]["Env"], "INJECTED=1"]
    return base64.b64encode(json.dumps(config).encode()).decode()


def _reversed_diff_ids(facts):
    # Self-consistent facts (the uploaded config names the same DiffIDs), not the store's.
    facts["diff_ids"].reverse()
    config = json.loads(base64.b64decode(facts["owner_config_b64"]))
    config["rootfs"]["diff_ids"] = facts["diff_ids"]
    facts["owner_config_b64"] = base64.b64encode(json.dumps(config).encode()).decode()


@pytest.mark.parametrize(
    "change",
    [
        _reversed_diff_ids,
        lambda facts: facts["layers"][0].update(size=facts["layers"][0]["size"] + 1),
        lambda facts: facts.update(config_digest="sha256:" + "4" * 64),
        lambda facts: facts.update(final_manifest_digest="sha256:" + "4" * 64),
        lambda facts: facts["runtime_bundle_pin"].update(layer_size=facts["runtime_bundle_pin"]["layer_size"] + 1),
        lambda facts: facts["runtime_bundle_pin"].update(bundle_sha256="5" * 64),
        lambda facts: facts.update(owner_config_b64=_other_owner_config(facts)),
    ],
    ids=["diff-ids", "descriptor", "config-digest", "manifest-digest", "pin-layer", "pin-bundle",
         "uploaded-config"],
)
def test_facts_that_do_not_match_the_stores_record_are_refused(site, change):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    document = json.loads(out.read_text())
    change(document["facts"])
    changed = site.tmp / "changed.json"
    changed.write_text(json.dumps(document))
    os.unlink(ci.facts_path(PROFILE, summary["image_id"]))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], changed)
    assert caught.value.code == "image_facts_mismatch"
    assert ci.checked_facts(PROFILE, summary["image_id"]) is None


def test_a_store_record_changed_after_the_upload_is_refused_at_import(site):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    record = site.broker.records[summary["image_id"]]
    manifest = json.loads(base64.b64decode(record["final_manifest_b64"]))
    manifest["layers"][-1]["size"] += 1  # another runtime layer, the documents self-consistent
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    record["final_manifest_b64"] = base64.b64encode(manifest_bytes).decode()
    record["final_manifest_digest"] = "sha256:" + __import__("hashlib").sha256(manifest_bytes).hexdigest()
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], out)
    assert caught.value.code == "image_facts_mismatch"


def test_an_export_needs_the_checked_final_image(site):
    summary, _ = _upload(site)
    os.unlink(ci.facts_path(PROFILE, summary["image_id"]))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.export_key(PROFILE, summary["image_id"], site.tmp / "backup.json")
    assert caught.value.code == "image_not_checked"


def test_the_configuration_warning_names_what_chutes_sees_and_runs():
    text = ci.CONFIG_WARNING
    for words in (
        # What Chutes sees: every layer's DiffID and the whole configuration.
        "the digests of every layer's unencrypted contents",
        "its whole image configuration, including environment, entrypoint, command, labels, "
        "working directory, user, exposed ports, healthcheck, volumes, created time and author",
        "identify public base layers",
        "squash the image",
        "full /etc/passwd and /etc/group",
        # What Chutes adds, what the client checks, and what runs with the decrypted files.
        "Chutes adds its runtime layer and a fixed configuration change; before it sends the key, "
        "your client checks both against the runtime version pinned in the client. That published "
        "runtime code runs with your decrypted files.",
        "Container output is not collected for encrypted images: read logs inside the container",
        "never put a secret in ENV",
    ):
        assert words in text, words
    assert "chooses" not in text


def test_an_export_whose_key_is_not_its_facts_recipient_is_refused(site):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    document = json.loads(out.read_text())
    document["private_key_pem"] = ocl.private_pem(ocl.generate_image_key()).decode()
    other = site.tmp / "other.json"
    other.write_text(json.dumps(document))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], other)
    assert caught.value.code == "image_key_export_invalid"


# --- the runtime layer the client pins -------------------------------------------------------------


def _final(site):
    (record,) = site.broker.records.values()
    manifest = json.loads(base64.b64decode(record["final_manifest_b64"]))
    config = json.loads(base64.b64decode(record["final_config_b64"]))
    return record, manifest, config


def test_the_final_check_passes_the_exact_shape(site):
    summary, _ = _upload(site)
    record, manifest, config = _final(site)
    facts = ci.checked_facts(PROFILE, summary["image_id"])
    # The uploaded encrypted layers, the uploaded accounts layer, the pinned bundle layer.
    *encrypted, accounts, bundle = manifest["layers"]
    assert len(encrypted) == 2 and all(item["mediaType"].endswith("+encrypted") for item in encrypted)
    assert accounts == facts["layers"][-1] and set(accounts) == {"mediaType", "digest", "size"}
    assert bundle == {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                      "digest": site.pin["layer_digest"], "size": site.pin["layer_size"]}
    # The image builder's configuration change, spelled out.
    assert config["rootfs"]["diff_ids"] == [*site.info["diff_ids"], facts["diff_ids"][-1], site.pin["layer_diff_id"]]
    process = config["config"]
    assert process["Env"] == ["PATH=/chutes/bin:/usr/local/bin:/usr/bin:/bin", "PYTHONPATH=/opt/app", "LD_PRELOAD="]
    assert process["User"] == "1000:1000" and process["WorkingDir"] == "/app"
    assert "Entrypoint" not in process and "Cmd" not in process
    assert process["Labels"] == {
        "org.example": "demo",
        "ai.chutes.runtime-bundle.sha256": site.pin["bundle_sha256"],
        "ai.chutes.runtime-bundle.version": site.pin["version"],
        "ai.chutes.runtime-bundle.sdk": site.pin["sdk_version"],
    }
    assert config["history"] == [{
        "created_by": f"chutes runtime bundle {site.pin['version']} sha256:{site.pin['bundle_sha256']}",
        "comment": "added by the Chutes forge without running image code",
    }]
    assert facts["runtime_bundle_pin"] == site.pin


def _layers(change):
    return lambda m, c: (dict(m, layers=change(m["layers"])), c)


def _process(change):
    def apply(m, c):
        c = json.loads(json.dumps(c))
        change(c["config"])
        return m, c

    return apply


def _env(process, old, new):
    process["Env"] = [new if item.startswith(old) else item for item in process["Env"]]


@pytest.mark.parametrize(
    "change",
    [
        _layers(lambda layers: [*layers[:-1], {**layers[-1], "digest": "sha256:" + "6" * 64}]),
        _layers(lambda layers: [*layers[:-1], {**layers[-1], "size": layers[-1]["size"] + 1}]),
        _layers(lambda layers: [*layers[:-1], {**layers[-1], "annotations": {"a": "b"}}]),
        _layers(lambda layers: [*layers, dict(layers[-1])]),
        _layers(lambda layers: [*layers[:-1], dict(layers[-2]), layers[-1]]),
        _layers(lambda layers: [*layers[:-2], layers[-1]]),
        _layers(lambda layers: [*layers[:-2], {**layers[-2], "digest": "sha256:" + "7" * 64}, layers[-1]]),
        _layers(lambda layers: [*layers[:-2], {**layers[-2], "size": layers[-2]["size"] + 1}, layers[-1]]),
        _process(lambda p: p["Env"].append("EXTRA=1")),
        _process(lambda p: _env(p, "PATH=", "PATH=/usr/bin:/chutes/bin")),
        _process(lambda p: _env(p, "LD_PRELOAD=", "LD_PRELOAD=/chutes/lib/hook.so")),
        _process(lambda p: p.update(Cmd=["cat", "/secret.txt"])),
        _process(lambda p: p.update(Entrypoint=["/bin/sh", "-c"])),
        _process(lambda p: p.update(User="0:0")),
        _process(lambda p: p.update(WorkingDir="/")),
        _process(lambda p: p["Labels"].update({"ai.chutes.runtime-bundle.sha256": "8" * 64})),
        _process(lambda p: p["Labels"].update({"ai.chutes.extra": "1"})),
        _process(lambda p: p.update(Volumes={"/data": {}})),
        lambda m, c: (m, {**c, "extra": 1}),
        lambda m, c: (m, {**c, "history": []}),
        lambda m, c: (dict(m, annotations={"a": "b"}), c),
    ],
    ids=[
        "bundle-digest", "bundle-size", "bundle-annotations", "extra-layer-last", "extra-layer-between",
        "accounts-layer-missing", "accounts-layer-digest", "accounts-layer-size",
        "env", "path", "ld-preload", "cmd", "entrypoint", "user", "workdir", "bundle-label",
        "extra-label", "extra-process-key", "extra-config-key", "history", "manifest-key",
    ],
)
def test_the_final_check_refuses_anything_but_the_pinned_change(site, change):
    site.broker.final_override = change
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "final_image_mismatch"
    (record,) = site.broker.records.values()
    assert ci.checked_facts(PROFILE, record["image_id"]) is None


def _duplicate_key(document: bytes) -> bytes:
    first = json.loads(document)
    name = sorted(first)[0]
    return b"{" + json.dumps(name).encode() + b":" + json.dumps(first[name]).encode() + b"," + document[1:]


@pytest.mark.parametrize("where", ["config", "manifest"])
def test_duplicate_json_keys_in_the_final_documents_are_refused(site, where):
    import hashlib

    def override(manifest_bytes, config_bytes):
        if where == "config":
            config_bytes = _duplicate_key(config_bytes)
            manifest = json.loads(manifest_bytes)
            manifest["config"].update(digest="sha256:" + hashlib.sha256(config_bytes).hexdigest(),
                                      size=len(config_bytes))
            manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        else:
            manifest_bytes = _duplicate_key(manifest_bytes)
        return manifest_bytes, config_bytes

    site.broker.final_bytes_override = override
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "final_image_mismatch" and "duplicate JSON key" in caught.value.text


def test_an_image_builder_with_another_bundle_is_refused(site):
    site.broker.bundle_manifest = {**site.broker.bundle_manifest, "bundle_version": "2026.11.07-other"}
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "final_image_mismatch"


# The `vms` pin: the layer pin of the runtime bundle this tree builds (runtime-bundle/layer_pin.py,
# equal to the Chutes validator's). The second pin is a withdrawn one.
VMS_PIN = {
    "bundle_sha256": "fe54f0b79afff8a1a56cc4f943aab8e8bf537172ef8fbfe459fe7215140f18f8",
    "layer_diff_id": "sha256:095682d490e48a1cd7eb5faf577a2f4250db7ebd4b61fc374de43964d568a57e",
    "layer_digest": "sha256:96d3628d12dd1bb392bcd039b32e4f5851f0454c4108a197c7bb053aafb2af1c",
    "layer_size": 140515451,
    "schema": "chutes.runtime-bundle-layer-pin.v1",
    "sdk_version": "0.7.1+vms.1",
    "source_date_epoch": 1792540800,
    "version": "2",
}
WITHDRAWN_VMS_PIN = {
    "bundle_sha256": "fae4c7d958fc51c898fd78eda4f6e2ad7bb0be7dcfb2ecb689f16f117e4a307e",
    "layer_diff_id": "sha256:9b76b5d349d1b77e2258055e7faef8bbd7aceda95182b041f639298abf01ecac",
    "layer_digest": "sha256:ad187c3f5e15e091d8de5dffedcd15e7b800262372c79537dfefa74c0d0e9858",
    "layer_size": 139619140,
    "schema": "chutes.runtime-bundle-layer-pin.v1",
    "sdk_version": "0.7.1",
    "source_date_epoch": 1792540800,
    "version": "2",
}


def test_the_shipped_pin_table_pins_the_vms_site_only():
    from pathlib import Path

    shipped = Path(ci.__file__).with_name("runtime_bundle_pins.json")
    assert ci.PINS_PATH == shipped
    assert json.loads(shipped.read_text()) == {
        "schema": "chutes.runtime-bundle-pins.v1",
        "profiles": {"vms": VMS_PIN},
        "withdrawn": {"vms": [WITHDRAWN_VMS_PIN["bundle_sha256"]]},
    }
    assert ci.valid_pin(VMS_PIN) and ci.runtime_pin("vms") == VMS_PIN
    assert VMS_PIN["sdk_version"] == "0.7.1+vms.1"
    # An image checked under the withdrawn pin gets no key and no import from this client.
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.check_not_withdrawn("vms", "11111111-1111-4111-8111-111111111111", WITHDRAWN_VMS_PIN)
    assert caught.value.code == "runtime_bundle_withdrawn"
    ci.check_not_withdrawn("vms", "11111111-1111-4111-8111-111111111111", VMS_PIN)
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.runtime_pin("other")
    assert caught.value.code == "runtime_bundle_unpinned"


@pytest.mark.parametrize(
    "table",
    [
        {"schema": "chutes.runtime-bundle-pins.v1", "profiles": {}},
        {"schema": "chutes.runtime-bundle-pins.v1", "profiles": {"other": "pin"}},
        {"schema": "other", "profiles": {PROFILE: "PIN"}},
        {"schema": "chutes.runtime-bundle-pins.v1", "profiles": {PROFILE: {"schema": "x"}}},
    ],
    ids=["empty", "other-profile", "other-schema", "invalid-pin"],
)
def test_an_upload_without_a_pin_refuses_before_anything(site, table):
    text = json.dumps(table).replace('"PIN"', json.dumps(site.pin)).replace('"pin"', json.dumps(site.pin))
    ci.PINS_PATH.write_text(text)
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "runtime_bundle_unpinned"
    assert site.broker.calls == []
    assert not (site.profiles / PROFILE / "image-uploads").exists() or not list(
        (site.profiles / PROFILE / "image-uploads").iterdir()
    )


def test_a_pin_table_with_duplicate_keys_pins_nothing(site):
    pin = json.dumps(site.pin)
    ci.PINS_PATH.write_text(
        '{"schema": "chutes.runtime-bundle-pins.v1", "profiles": {"%s": %s, "%s": %s}}' % (PROFILE, pin, PROFILE, pin)
    )
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.runtime_pin(PROFILE)
    assert caught.value.code == "runtime_bundle_unpinned"


def test_an_import_and_a_resume_without_a_pin_are_refused(site):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    os.unlink(summary["key_path"])
    os.unlink(ci.facts_path(PROFILE, summary["image_id"]))
    ci.PINS_PATH.write_text(json.dumps({"schema": "chutes.runtime-bundle-pins.v1", "profiles": {}}))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], out, echo=lambda _: None)
    assert caught.value.code == "runtime_bundle_unpinned"
    assert ci.key_spki(PROFILE, summary["image_id"]) is None
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.upload(site.archive, profile=PROFILE, resume=summary["image_id"], echo=lambda _: None,
                  sleep=lambda _: None)
    assert caught.value.code == "runtime_bundle_unpinned"


def test_a_resume_checks_against_the_pin_the_client_holds_now(site, monkeypatch):
    site.broker.refuse["complete"] = auth.BrokerRefusal(
        "container-images/complete", 400, "vm_upload_part_manifest_invalid"
    )
    with pytest.raises(ci.ImageRefusal):
        _upload(site)
    (record,) = site.broker.records.values()
    other = dict(site.pin, layer_size=site.pin["layer_size"] + 1)
    pin_table(monkeypatch, site.tmp, pin=other)
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.upload(site.archive, profile=PROFILE, resume=record["image_id"], echo=lambda _: None,
                  sleep=lambda _: None)
    assert caught.value.code == "final_image_mismatch"


def test_the_expected_final_config_is_the_image_builders_change():
    pin = bundle_pin()
    uploaded = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["A=1", "PATH=/usr/bin:/chutes/bin:/bin", "LD_PRELOAD=/x.so", "PATH=/ignored"],
            "Entrypoint": ["/entry"],
            "Cmd": ["serve"],
            "User": "root",
            "WorkingDir": "/srv",
            "Labels": {"k": "v", "ai.chutes.runtime-bundle.sha256": "owner"},
            "ExposedPorts": {"80/tcp": {}},
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "1" * 64, "sha256:" + "2" * 64]},
    }
    assert ci.expected_final_config(uploaded, pin) == {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["A=1", "PATH=/chutes/bin:/usr/bin:/bin", "LD_PRELOAD="],
            "User": "1000:1000",
            "WorkingDir": "/app",
            "Labels": {
                "k": "v",
                "ai.chutes.runtime-bundle.sha256": pin["bundle_sha256"],
                "ai.chutes.runtime-bundle.version": pin["version"],
                "ai.chutes.runtime-bundle.sdk": pin["sdk_version"],
            },
            "ExposedPorts": {"80/tcp": {}},
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "1" * 64, "sha256:" + "2" * 64, pin["layer_diff_id"]]},
        "history": [{
            "created_by": f"chutes runtime bundle {pin['version']} sha256:{pin['bundle_sha256']}",
            "comment": "added by the Chutes forge without running image code",
        }],
    }


def test_facts_whose_uploaded_config_names_other_diff_ids_are_not_an_export(site):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    document = json.loads(out.read_text())
    document["facts"]["diff_ids"].reverse()
    changed = site.tmp / "changed.json"
    changed.write_text(json.dumps(document))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], changed)
    assert caught.value.code == "image_key_export_invalid"


# --- withdrawn runtime pins ------------------------------------------------------------------------


def _withdraw(site, monkeypatch, *entries, current=None):
    from container_image_support import pin_table

    return pin_table(monkeypatch, site.tmp, pin=current or site.pin, withdrawn=entries)


@pytest.mark.parametrize("by", ["layer_diff_id", "bundle_sha256"])
def test_an_upload_refuses_a_withdrawn_current_pin(site, monkeypatch, by):
    _withdraw(site, monkeypatch, site.pin[by])
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert caught.value.code == "runtime_bundle_withdrawn"
    assert site.broker.calls == []


@pytest.mark.parametrize(
    "withdrawn",
    [
        [],  # a list where the map belongs
        {PROFILE: "sha256:" + "a" * 64},
        {PROFILE: ["not a digest"]},
        {PROFILE: ["sha256:" + "A" * 64]},
        {"vms": [1]},  # any malformed list, for any profile
    ],
    ids=["not-a-map", "not-a-list", "not-a-digest", "upper-case", "other-profile-malformed"],
)
def test_a_malformed_withdrawn_list_pins_nothing(site, withdrawn):
    ci.PINS_PATH.write_text(json.dumps({
        "schema": "chutes.runtime-bundle-pins.v1", "profiles": {PROFILE: site.pin}, "withdrawn": withdrawn,
    }))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.runtime_pin(PROFILE)
    assert caught.value.code == "runtime_bundle_unpinned"
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.check_not_withdrawn(PROFILE, "11111111-1111-4111-8111-111111111111", site.pin)
    assert caught.value.code == "runtime_bundle_unpinned"


def test_an_empty_withdrawn_list_changes_nothing(site, monkeypatch):
    _withdraw(site, monkeypatch)
    assert ci.runtime_pin(PROFILE) == site.pin
    ci.check_not_withdrawn(PROFILE, "11111111-1111-4111-8111-111111111111", site.pin)


def _exported(site):
    summary, _ = _upload(site)
    out = site.tmp / "backup.json"
    ci.export_key(PROFILE, summary["image_id"], out)
    os.unlink(summary["key_path"])
    os.unlink(ci.facts_path(PROFILE, summary["image_id"]))
    return summary, out


@pytest.mark.parametrize("by", ["layer_diff_id", "bundle_sha256"])
def test_an_import_of_an_image_checked_under_a_withdrawn_runtime_is_refused(site, monkeypatch, by):
    from container_image_support import other_pin

    summary, out = _exported(site)
    _withdraw(site, monkeypatch, site.pin[by], current=other_pin())
    asked = len(site.broker.calls)
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], out, echo=lambda _: None)
    assert caught.value.code == "runtime_bundle_withdrawn"
    assert "this image was checked under a withdrawn runtime; delete it and upload it again" in caught.value.text
    assert ci.key_spki(PROFILE, summary["image_id"]) is None
    assert ci.checked_facts(PROFILE, summary["image_id"]) is None
    assert len(site.broker.calls) == asked  # refused before the store was asked


def test_an_image_checked_under_an_older_pin_still_imports(site, monkeypatch):
    from container_image_support import other_pin

    summary, out = _exported(site)
    _withdraw(site, monkeypatch, current=other_pin())
    ci.import_key(PROFILE, summary["image_id"], out, echo=lambda _: None)
    assert ci.checked_facts(PROFILE, summary["image_id"])["runtime_bundle_pin"] == site.pin


def _export_with_key(site, out, pem):
    document = json.loads(out.read_text())
    document["private_key_pem"] = pem if isinstance(pem, str) else pem.decode()
    changed = site.tmp / "changed.json"
    changed.write_text(json.dumps(document))
    return changed


def test_an_imported_key_over_the_guests_size_is_refused_before_anything_is_stored(site):
    summary, out = _exported(site)
    pem = json.loads(out.read_text())["private_key_pem"]
    padded = _export_with_key(site, out, pem + "\n" * (ci.MAX_IMPORT_PEM - len(pem) + 1))
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], padded, echo=lambda _: None)
    assert caught.value.code == "image_key_too_large" and "3584" in caught.value.text
    assert ci.key_spki(PROFILE, summary["image_id"]) is None
    assert ci.checked_facts(PROFILE, summary["image_id"]) is None


def _pem(key, *, traditional=False, password=None):
    from cryptography.hazmat.primitives import serialization

    encryption = (
        serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL if traditional else serialization.PrivateFormat.PKCS8,
        encryption,
    )


def _ec256():
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.generate_private_key(ec.SECP256R1())


@pytest.mark.parametrize(
    "make",
    [
        lambda: _pem(__import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["x"]).generate_private_key(65537, 2048)),
        lambda: _pem(__import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).generate_private_key(
            __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).SECP521R1())),
        lambda: _pem(__import__("cryptography.hazmat.primitives.asymmetric.ed25519", fromlist=["x"]).Ed25519PrivateKey.generate()),
        lambda: _pem(ocl.generate_image_key(), password=b"secret"),
        lambda: _pem(_ec256()) + _pem(_ec256()),
        lambda: b"note: my key\n" + _pem(ocl.generate_image_key()),
        lambda: __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).load_pem_private_key(
            _pem(ocl.generate_image_key()), None).public_key().public_bytes(
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.PEM,
            __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat.SubjectPublicKeyInfo),
    ],
    ids=["rsa-2048", "ec-p521", "ed25519", "encrypted", "two-blocks", "leading-text", "public-key"],
)
def test_an_imported_key_the_guest_would_refuse_is_refused(site, make):
    summary, out = _exported(site)
    changed = _export_with_key(site, out, make())
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.import_key(PROFILE, summary["image_id"], changed, echo=lambda _: None)
    assert caught.value.code == "image_key_unsupported"
    assert ci.key_spki(PROFILE, summary["image_id"]) is None


@pytest.mark.parametrize(
    "make",
    [
        lambda: ocl.generate_image_key(),
        lambda: __import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["x"]).generate_private_key(65537, 4096),
        lambda: __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).generate_private_key(
            __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).SECP256R1()),
        lambda: __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).generate_private_key(
            __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).SECP384R1()),
    ],
    ids=["rsa-3072", "rsa-4096", "ec-p256", "ec-p384"],
)
@pytest.mark.parametrize("traditional", [False, True], ids=["pkcs8", "traditional"])
def test_the_keys_the_guest_takes_are_importable(make, traditional):
    key = make()
    pem = _pem(key, traditional=traditional)
    loaded, data = ci.importable_key(pem.decode(), "backup.json")
    assert data == pem and len(data) <= ci.MAX_IMPORT_PEM
    assert ocl.spki_sha256(loaded.public_key()) == ocl.spki_sha256(key.public_key())


# --- without --profile, chutes image takes the installation's website -----------------------------


def test_the_image_commands_take_the_installation_s_default_website(site, monkeypatch):
    """With the site marker installed, every ``chutes image`` command uses that website when it
    names none, as every other website command does."""
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {PROFILE})
    app = __import__("chutes.cli", fromlist=["app"]).app
    result = CliRunner().invoke(
        app, ["image", "upload", str(site.archive), "--name", "demo-app", "--tag", "v1"]
    )
    assert result.exit_code == 0, result.output
    (image_id,) = site.broker.records
    result = CliRunner().invoke(app, ["image", "list"])
    assert result.exit_code == 0, result.output
    assert image_id in result.output and "key: this computer" in result.output
    out = site.tmp / "default-website-backup.json"
    result = CliRunner().invoke(app, ["image", "key", "export", image_id, "--out", str(out)])
    assert result.exit_code == 0, result.output
    result = CliRunner().invoke(app, ["image", "delete", "--yes", image_id])
    assert result.exit_code == 0, result.output
    assert site.broker.records[image_id]["state"] == "deleted"


def test_without_a_default_website_the_image_commands_need_profile(site, monkeypatch):
    """No site marker and no ``--profile``: every ``chutes image`` command refuses with
    ``NO_PROFILE`` (exit 2) before anything reaches the website."""
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set())
    app = __import__("chutes.cli", fromlist=["app"]).app
    image_id = "11111111-1111-4111-8111-111111111111"
    backup = site.tmp / "missing-backup.json"
    for args in (
        ["image", "upload", str(site.archive)],
        ["image", "list"],
        ["image", "delete", "--yes", image_id],
        ["image", "key", "export", image_id, "--out", str(backup)],
        ["image", "key", "import", image_id, str(backup)],
        ["image", "unlock", "a-deployment"],
        ["image", "unlock", "--watch"],
    ):
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 2, (args, result.output)
        assert "this client has no default website" in result.output, args
    assert site.broker.calls == []


@pytest.mark.parametrize(
    ("installed", "flag"),
    [({PROFILE}, ""), (set(), f" --profile {PROFILE}")],
    ids=["default", "named"],
)
def test_a_resume_hint_names_profile_only_when_it_is_not_the_default(
    site, monkeypatch, installed, flag
):
    """The printed resume command works as shown: ``--profile`` only off the default website."""
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set(installed))
    site.broker.refuse["complete"] = auth.BrokerRefusal(
        "container-images/complete", 400, "vm_upload_part_manifest_invalid"
    )
    with pytest.raises(ci.ImageRefusal) as caught:
        _upload(site)
    assert f"Resume with: chutes image upload <archive>{flag} --resume " in caught.value.text
