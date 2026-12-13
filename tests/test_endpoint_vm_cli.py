"""``chutes endpoint vm`` and ``chutes endpoint trust save`` for a TDX VM endpoint: the
image upload (the archive read here, its disk size declared, the key proof signed for the paired
account, the signed multipart protocol, resume), measurement registration (checked here first),
deploy, replicas, delete and the status (the coarse view's label). The website is a fake
(``vm_endpoint_support.Site``) that answers each command; part uploads are recorded."""

import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from typer.testing import CliRunner

from chutes.cli import app
from chutes.endpoint import vm_verify
from chutes.entrypoint import vm_endpoint
from vm_endpoint_support import (
    CALLER,
    ENDPOINT_ID,
    IMAGE_ID,
    MEASUREMENT_KEY,
    MEASUREMENT_KEY_B64,
    MEASUREMENT_KEY_SHA256,
    REVIEW_ID,
    VECTORS,
    FakeResponse,
    Site,
    document,
    exact_entry,
)

ARCHIVE_CASE = next(
    c for c in VECTORS["archive.json"]["cases"] if c["name"].startswith("GNU tar 1.35")
)
ARCHIVE = base64.b64decode(ARCHIVE_CASE["archive_b64"])
ARCHIVE_SHA256 = hashlib.sha256(ARCHIVE).hexdigest()


@pytest.fixture
def site(monkeypatch, tmp_path):
    from chutes.entrypoint import website_auth as auth

    # The site's own client: its default website is vms (no --profile needed).
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms"})
    value = Site(monkeypatch, tmp_path)
    value.install(monkeypatch)
    value.store = Store(value)
    return value


def image_view(body, state="registered", image_id=IMAGE_ID, **extra):
    return {
        "image_id": image_id,
        "name": body["name"],
        "version_label": body["version_label"],
        "state": state,
        "format": "gce-tdx-archive/v1",
        "archive_bytes": body["archive_bytes"],
        "archive_sha256": body["archive_sha256"],
        "disk_size_gb": body["disk_size_gb"],
        "measurement_key": body["measurement_key"],
        "measurement_key_sha256": hashlib.sha256(
            base64.b64decode(body["measurement_key"])
        ).hexdigest(),
        "part_size": 67108864,
        "parts": 1,
        "gce_image": None,
        "failure_code": None,
        "created_at": "2026-11-16T00:00:00Z",
        "upload_expires_at": "2026-11-23T00:00:00Z",
        "uploaded_at": None,
        "ready_at": None,
        "deleted_at": None,
        **extra,
    }


class Store:
    """The website's image operations for one image (``vm-endpoint-images/<op>``)."""

    def __init__(self, site):
        self.site, self.body, self.state, self.completed, self.import_id = (
            site,
            None,
            "registered",
            None,
            None,
        )
        self.documents = []
        for op in (
            "register",
            "upload-session",
            "parts",
            "complete",
            "get",
            "list",
            "delete",
            "measurements-add",
            "measurements-list",
        ):
            site.handlers[f"vm-endpoint-images/{op}"] = getattr(self, op.replace("-", "_"))

    def register(self, body):
        if self.import_id not in (None, body["import_id"]):
            return FakeResponse(409, headers={"X-Compute-Problem": "vm_endpoint_import_conflict"})
        self.import_id = body["import_id"]
        self.body = {
            k: v for k, v in body.items() if k not in ("import_id", "measurement_key_proof")
        }
        return FakeResponse(
            200, {**image_view(self.body, self.state), "import_id": body["import_id"]}
        )

    def session(self, body_or_ref, size):
        return {
            "image_id": IMAGE_ID,
            "session_id": body_or_ref,
            "state": "uploading" if self.state != "uploaded" else "completed",
            "part_size": 67108864,
            "files": {"archive": {"size_bytes": size, "parts": 1, "completed": False}},
        }

    def upload_session(self, body):
        self.session_id = body["request_id"]
        assert body["sizes"] == {"archive": len(ARCHIVE)} and body["part_size"] == 67108864
        return FakeResponse(200, self.session(body["request_id"], body["sizes"]["archive"]))

    def parts(self, body):
        assert body["file"] == "archive" and body["count"] == 1
        return FakeResponse(
            200,
            {
                "image_id": IMAGE_ID,
                "session_id": body["session_id"],
                "file": "archive",
                "part_size": 67108864,
                "parts": [
                    {"part_number": body["first"], "url": f"https://store.example/p{body['first']}"}
                ],
            },
        )

    def complete(self, body):
        self.completed = body["parts"]
        self.state = "uploaded"
        return FakeResponse(200, image_view(self.body, "uploaded"))

    def get(self, body):
        return FakeResponse(
            200,
            image_view(
                self.body,
                self.state,
                measurements=[
                    {
                        "document_id": "11111111-2222-4333-8444-555555555555",
                        "document_sha256": hashlib.sha256(raw).hexdigest(),
                        "created_at": "2026-11-16T00:00:00Z",
                    }
                    for raw in self.documents
                ],
            ),
        )

    def list(self, body):
        return FakeResponse(200, {"items": [image_view(self.body, self.state)]})

    def delete(self, body):
        return FakeResponse(200, image_view(self.body, "deleting"))

    def measurements_add(self, body):
        raw = base64.b64decode(body["document_b64"])
        self.documents.append(raw)
        return FakeResponse(
            200,
            {
                "document_id": "11111111-2222-4333-8444-555555555555",
                "document_sha256": hashlib.sha256(raw).hexdigest(),
                "created_at": "2026-11-16T00:00:00Z",
            },
        )

    def measurements_list(self, body):
        return FakeResponse(200, {"items": []})


def run(*args):
    return CliRunner().invoke(app, ["endpoint", *args])


@pytest.fixture
def archive(tmp_path):
    path = tmp_path / "disk.tar.gz"
    path.write_bytes(ARCHIVE)
    return path


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "measurement-key.pem"
    path.write_bytes(
        MEASUREMENT_KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return path


@pytest.fixture
def puts(monkeypatch):
    sent = []

    def put(path, url, offset, size):
        sent.append((url, offset, size))
        return '"etag-1"'

    monkeypatch.setattr(vm_endpoint, "_put", put)
    return sent


def calls(site, prefix):
    return [(path, body) for path, body, _ in site.requests if path.startswith(prefix)]


# --- image upload ----------------------------------------------------------------------------------


def test_upload_declares_the_disk_size_and_signs_the_key_proof(site, archive, key_file, puts):
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "my-service",
        "--version-label",
        "1.0.0",
        "--measurement-key-file",
        str(key_file),
    )
    assert outcome.exit_code == 0, outcome.output
    ((_, register),) = calls(site, "vm-endpoint-images/register")
    assert {
        k: register[k]
        for k in (
            "name",
            "version_label",
            "archive_sha256",
            "archive_bytes",
            "disk_size_gb",
            "measurement_key",
        )
    } == {
        "name": "my-service",
        "version_label": "1.0.0",
        "archive_sha256": ARCHIVE_SHA256,
        "archive_bytes": len(ARCHIVE),
        "disk_size_gb": 1,
        "measurement_key": MEASUREMENT_KEY_B64,
    }
    # The proof binds the paired account (the credential's user id) and this archive.
    assert vm_verify.verify_key_proof(
        base64.b64decode(MEASUREMENT_KEY_B64),
        register["measurement_key_proof"],
        CALLER,
        ARCHIVE_SHA256,
    )
    assert puts == [("https://store.example/p1", 0, len(ARCHIVE))]
    assert site.store.completed == {"archive": [{"part_number": 1, "etag": '"etag-1"'}]}
    assert [path for path, _ in calls(site, "vm-endpoint-images/")] == [
        "vm-endpoint-images/register",
        "vm-endpoint-images/upload-session",
        "vm-endpoint-images/parts",
        "vm-endpoint-images/complete",
        "vm-endpoint-images/get",
    ]
    assert f"Uploaded image {IMAGE_ID}: uploaded" in outcome.output
    assert MEASUREMENT_KEY_SHA256 in outcome.output


def test_a_bad_archive_is_refused_before_the_website(site, tmp_path, key_file):
    bad = next(c for c in VECTORS["archive.json"]["cases"] if c["name"] == "two members")
    path = tmp_path / "bad.tar.gz"
    path.write_bytes(base64.b64decode(bad["archive_b64"]))
    outcome = run(
        "vm",
        "image",
        "upload",
        str(path),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key-file",
        str(key_file),
    )
    assert outcome.exit_code == 1 and "archive_format_invalid" in outcome.output
    assert calls(site, "vm-endpoint-images/") == []


def test_a_key_file_readable_by_others_is_refused(site, archive, key_file):
    key_file.chmod(0o644)
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key-file",
        str(key_file),
    )
    assert outcome.exit_code == 1 and "vm_measurement_key_file" in outcome.output
    assert calls(site, "vm-endpoint-images/") == []


def test_an_hsm_key_proof_is_checked_here(site, archive, puts):
    proof = vm_verify.key_proof(MEASUREMENT_KEY, CALLER, ARCHIVE_SHA256)
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key",
        MEASUREMENT_KEY_B64,
        "--key-proof",
        proof,
    )
    assert outcome.exit_code == 0, outcome.output
    other = vm_verify.key_proof(
        MEASUREMENT_KEY, "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f0", ARCHIVE_SHA256
    )
    site.store.import_id = None
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key",
        MEASUREMENT_KEY_B64,
        "--key-proof",
        other,
    )
    assert outcome.exit_code == 1 and "vm_measurement_key_proof_invalid" in outcome.output
    assert len(calls(site, "vm-endpoint-images/register")) == 1


def test_print_proof_message(site, archive):
    outcome = run("vm", "image", "upload", str(archive), "--print-proof-message")
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output.strip() == vm_verify.key_proof_message(CALLER, ARCHIVE_SHA256).hex()
    assert calls(site, "vm-endpoint-images/") == []


def test_an_interrupted_upload_resumes(site, archive, key_file, monkeypatch):
    from chutes.entrypoint import vm_upload

    def fail(path, url, offset, size):
        raise vm_upload.PartTransferInterrupted("interrupted")

    monkeypatch.setattr(vm_endpoint, "_put", fail)
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key-file",
        str(key_file),
    )
    assert outcome.exit_code == 1 and "--resume" in outcome.output
    import_id = site.store.import_id
    monkeypatch.setattr(vm_endpoint, "_put", lambda path, url, offset, size: '"etag-2"')
    outcome = run("vm", "image", "upload", str(archive), "--resume", import_id)
    assert outcome.exit_code == 0, outcome.output
    registers = calls(site, "vm-endpoint-images/register")
    assert [body["import_id"] for _, body in registers] == [import_id, import_id]
    assert registers[0][1] == registers[1][1]
    assert site.store.completed == {"archive": [{"part_number": 1, "etag": '"etag-2"'}]}


def test_a_resumed_upload_of_a_changed_archive_is_refused(site, archive, key_file, monkeypatch):
    from chutes.entrypoint import vm_upload

    monkeypatch.setattr(
        vm_endpoint,
        "_put",
        lambda *a: (_ for _ in ()).throw(vm_upload.PartTransferInterrupted("x")),
    )
    run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key-file",
        str(key_file),
    )
    archive.write_bytes(ARCHIVE + b"\x00")
    outcome = run("vm", "image", "upload", str(archive), "--resume", site.store.import_id)
    assert outcome.exit_code == 1 and "vm_endpoint_archive_changed" in outcome.output


def test_a_registration_answer_for_other_bytes_is_refused(site, archive, key_file, puts):
    original = site.store.register

    def register(body):
        answer = original(body)
        value = json.loads(answer._chunks[0])
        value["archive_sha256"] = "0" * 64
        return FakeResponse(200, value)

    site.handlers["vm-endpoint-images/register"] = register
    outcome = run(
        "vm",
        "image",
        "upload",
        str(archive),
        "--name",
        "x",
        "--version-label",
        "1",
        "--measurement-key-file",
        str(key_file),
    )
    assert outcome.exit_code == 1 and "vm_endpoint_other_image" in outcome.output
    assert puts == []


# --- measurements ----------------------------------------------------------------------------------


def _uploaded(site):
    site.store.body = {
        "name": "x",
        "version_label": "1",
        "archive_sha256": "0" * 64,
        "archive_bytes": 10,
        "disk_size_gb": 1,
        "measurement_key": MEASUREMENT_KEY_B64,
    }


def test_measurements_add_checks_the_document_first(site, tmp_path):
    _uploaded(site)
    site.store.body["archive_sha256"] = VECTORS["measurements.json"]["image_sha256"]
    raw, signature = document([exact_entry()])
    (tmp_path / "m.json").write_bytes(raw)
    (tmp_path / "m.json.sig").write_text(signature)
    outcome = run(
        "vm",
        "measurements",
        "add",
        IMAGE_ID,
        str(tmp_path / "m.json"),
        str(tmp_path / "m.json.sig"),
    )
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "vm-endpoint-images/measurements-add")
    assert base64.b64decode(body["document_b64"]) == raw and body["signature_b64"] == signature


def test_measurements_add_refuses_an_all_zero_rtmr2(site, tmp_path):
    """A document with an all-zero RTMR2 (systemd-stub 255) is refused here, before any upload."""
    _uploaded(site)
    site.store.body["archive_sha256"] = VECTORS["measurements.json"]["image_sha256"]
    raw, signature = document([exact_entry(rtmr2=vm_verify.ZERO_REGISTER)])
    (tmp_path / "m.json").write_bytes(raw)
    (tmp_path / "m.json.sig").write_text(signature)
    outcome = run(
        "vm",
        "measurements",
        "add",
        IMAGE_ID,
        str(tmp_path / "m.json"),
        str(tmp_path / "m.json.sig"),
    )
    assert outcome.exit_code == 1 and "vm_measurement_document_invalid" in outcome.output
    assert "rtmr2 is all zero" in outcome.output
    assert calls(site, "vm-endpoint-images/measurements-add") == []


def test_measurements_add_refuses_a_document_for_another_image(site, tmp_path):
    _uploaded(site)
    raw, signature = document([exact_entry()])
    (tmp_path / "m.json").write_bytes(raw)
    (tmp_path / "m.json.sig").write_text(signature + "\n")
    outcome = run(
        "vm",
        "measurements",
        "add",
        IMAGE_ID,
        str(tmp_path / "m.json"),
        str(tmp_path / "m.json.sig"),
    )
    assert outcome.exit_code == 1 and "vm_measurement_document_image_mismatch" in outcome.output
    assert calls(site, "vm-endpoint-images/measurements-add") == []


# --- deploy, replicas, delete, status ---------------------------------------------------------------


def _review(state="launched", endpoint=True, needs_approval=False):
    return {
        "review": {
            "review_id": REVIEW_ID,
            "state": state,
            "needs_approval": needs_approval,
            "image": {"measurement_key_sha256": MEASUREMENT_KEY_SHA256},
        },
        "endpoint": {"endpoint_id": ENDPOINT_ID} if endpoint else None,
    }


def test_deploy_sends_the_review_body(site):
    site.handlers["endpoints/vm-deploy"] = lambda body: FakeResponse(200, _review())
    outcome = run(
        "vm",
        "deploy",
        "--name",
        "my-service",
        "--image-id",
        IMAGE_ID,
        "--region",
        "us-central1",
        "--replicas",
        "2",
        "--mode",
        "isolated",
        "--route",
        "/v1/generate",
        "--route",
        "/v1/stream:stream",
        "--caller",
        CALLER.upper(),
        "--key-target",
        "keys.example.com:443",
        "--key-deadline-s",
        "900",
    )
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body == {
        "review": {
            "name": "my-service",
            "image_id": IMAGE_ID,
            "machine_type": "c3-standard-4",
            "region": "us-central1",
            "replicas": 2,
            "health_path": "/health",
            "endpoint": {
                "mode": "isolated",
                "routes": [
                    {"path": "/v1/generate", "stream": False},
                    {"path": "/v1/stream", "stream": True},
                ],
                "callers": [CALLER],
            },
            "key_window": {"target": "keys.example.com:443", "deadline_s": 900},
        }
    }
    assert f"--measurement-key-sha256 {MEASUREMENT_KEY_SHA256}" in outcome.output


def test_deploy_needing_approval_says_how_to_launch(site):
    site.handlers["endpoints/vm-deploy"] = lambda body: FakeResponse(
        200, _review(state="needs_approval", endpoint=False, needs_approval=True)
    )
    outcome = run(
        "vm",
        "deploy",
        "--name",
        "c",
        "--image-id",
        IMAGE_ID,
        "--region",
        "us-central1",
        "--mode",
        "owner",
        "--route",
        "/v1/generate",
        "--key-target",
        "keys.example.com:8443",
    )
    assert outcome.exit_code == 0, outcome.output
    assert f"--review-id {REVIEW_ID}" in outcome.output
    site.handlers["endpoints/vm-deploy"] = lambda body: FakeResponse(200, _review())
    assert run("vm", "deploy", "--review-id", REVIEW_ID).exit_code == 0
    assert calls(site, "endpoints/vm-deploy")[-1][1] == {"review_id": REVIEW_ID}


DEPLOY_ARGS = (
    "vm",
    "deploy",
    "--name",
    "c",
    "--image-id",
    IMAGE_ID,
    "--region",
    "us-central1",
    "--mode",
    "owner",
    "--route",
    "/v1/generate",
    "--key-target",
    "keys.example.com:443",
)


def _reviewed_window(body):
    """The review answer for ``body`` with its key window as the website shows it (each unset
    limit the site's default)."""
    window = body["review"]["key_window"]
    answer = _review()
    answer["review"]["vm"] = {
        "key_window": {
            "mode": "pull",
            "target": window["target"],
            "host": "keys.example.com",
            "port": 443,
            "deadline_s": window.get("deadline_s", 600),
            "max_bytes_to_vm": window.get("max_bytes_to_vm", 64 * 1024 * 1024),
            "max_bytes_from_vm": window.get("max_bytes_from_vm", 1024 * 1024),
            "approval": None,
        }
    }
    return FakeResponse(200, answer)


def test_deploy_sends_each_direction_s_key_window_limit_and_prints_the_review_s(site):
    site.handlers["endpoints/vm-deploy"] = _reviewed_window
    outcome = run(
        *DEPLOY_ARGS,
        "--key-deadline-s",
        "900",
        "--key-max-bytes-to-vm",
        str(256 * 1024 * 1024),
        "--key-max-bytes-from-vm",
        "65536",
    )
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body["review"]["key_window"] == {
        "target": "keys.example.com:443",
        "deadline_s": 900,
        "max_bytes_to_vm": 256 * 1024 * 1024,
        "max_bytes_from_vm": 65536,
    }
    assert (
        "Key window: keys.example.com:443, open up to 15 min; at most 256 MiB to your VM, "
        "64 KiB from it."
    ) in outcome.output


def test_deploy_sends_only_the_limit_given_and_shows_the_site_s_defaults(site):
    site.handlers["endpoints/vm-deploy"] = _reviewed_window
    outcome = run(*DEPLOY_ARGS, "--key-max-bytes-to-vm", str(1024**3))
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body["review"]["key_window"] == {
        "target": "keys.example.com:443",
        "max_bytes_to_vm": 1024**3,
    }
    assert "open up to 10 min; at most 1 GiB to your VM, 1 MiB from it." in outcome.output


def test_key_max_bytes_sets_both_directions(site):
    site.handlers["endpoints/vm-deploy"] = _reviewed_window
    outcome = run(*DEPLOY_ARGS, "--key-max-bytes", str(2 * 1024 * 1024))
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body["review"]["key_window"] == {
        "target": "keys.example.com:443",
        "max_bytes_to_vm": 2 * 1024 * 1024,
        "max_bytes_from_vm": 2 * 1024 * 1024,
    }
    assert "at most 2 MiB to your VM, 2 MiB from it." in outcome.output


@pytest.mark.parametrize("flag", ["--key-max-bytes-to-vm", "--key-max-bytes-from-vm"])
def test_key_max_bytes_with_a_direction_is_refused_before_the_website(site, flag):
    outcome = run(*DEPLOY_ARGS, "--key-max-bytes", "1048576", flag, "1048576")
    assert outcome.exit_code == 1
    assert "--key-max-bytes sets both directions" in outcome.output
    assert calls(site, "endpoints/vm-deploy") == []


LEASE_URL = "https://tickets.example.com/v1/lease?endpoint=my-service"


def _reviewed_lease(body, details=True):
    """The review answer for ``body`` with its lease as the website shows it: the URL and, with
    ``details``, the deploy form's lease block (interval, fetch address, path)."""
    answer = _review()
    lease_url = body["review"].get("lease_url")
    answer["review"]["lease_url"] = lease_url
    if details and lease_url is not None:
        answer["review"]["lease"] = {
            "interval_s": 60,
            "max_bytes": 8192,
            "fetch_address": "198.51.100.7",
            "path": "/lease",
        }
    return FakeResponse(200, answer)


def test_deploy_sends_the_lease_url_and_prints_the_site_s_lease(site):
    site.handlers["endpoints/vm-deploy"] = _reviewed_lease
    outcome = run(*DEPLOY_ARGS, "--lease-url", LEASE_URL)
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body["review"]["lease_url"] == LEASE_URL
    assert body["review"]["key_window"] == {"target": "keys.example.com:443"}
    assert (
        f"Lease: {LEASE_URL}, fetched every 60 s from 198.51.100.7; delivered to /lease on each "
        "ready VM."
    ) in outcome.output


def test_deploy_prints_the_lease_url_alone_when_the_review_names_no_details(site):
    site.handlers["endpoints/vm-deploy"] = lambda body: _reviewed_lease(body, details=False)
    outcome = run(*DEPLOY_ARGS, "--lease-url", "https://tickets.example.com:443/lease")
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert body["review"]["lease_url"] == "https://tickets.example.com:443/lease"
    assert "Lease: https://tickets.example.com:443/lease." in outcome.output
    assert "None" not in outcome.output


def test_deploy_without_a_lease_url_sends_none_and_prints_no_lease(site):
    site.handlers["endpoints/vm-deploy"] = _reviewed_lease
    outcome = run(*DEPLOY_ARGS)
    assert outcome.exit_code == 0, outcome.output
    ((_, body),) = calls(site, "endpoints/vm-deploy")
    assert "lease_url" not in body["review"]
    assert "Lease" not in outcome.output and "None" not in outcome.output


@pytest.mark.parametrize(
    "url",
    [
        "http://tickets.example.com/lease",
        "HTTPS://tickets.example.com/lease",
        "https://tickets.example.com:8443/lease",
        "https://user:secret@tickets.example.com/lease",
        "https://tickets.example.com/lease#ticket",
        "https:///lease",
        "https://tickets.example.com/a lease",
        "https://tickets.example.com/" + "a" * 2030,
    ],
)
def test_a_bad_lease_url_is_refused_before_the_website(site, url):
    outcome = run(*DEPLOY_ARGS, "--lease-url", url)
    assert outcome.exit_code == 1
    assert "--lease-url is an https:// URL" in outcome.output
    assert "secret" not in outcome.output
    assert calls(site, "endpoints/vm-deploy") == []


def test_replicas_and_delete(site):
    site.handlers["endpoints/vm-replicas"] = lambda body: FakeResponse(
        200, {"endpoint_id": ENDPOINT_ID, "vm": {"replicas": body["replicas"], "held_instances": 2}}
    )
    outcome = run("vm", "replicas", ENDPOINT_ID, "0")
    assert outcome.exit_code == 0 and "0 replica(s)" in outcome.output
    assert calls(site, "endpoints/vm-replicas") == [
        ("endpoints/vm-replicas", {"endpoint_id": ENDPOINT_ID, "replicas": 0})
    ]
    site.handlers["endpoints/vm-delete"] = lambda body: FakeResponse(
        409, headers={"X-Compute-Problem": "cvm_endpoint_not_stopped"}
    )
    outcome = run("vm", "delete", ENDPOINT_ID, "--yes")
    assert outcome.exit_code == 6 and "wait for its VMs to be deleted" in outcome.output
    site.handlers["endpoints/vm-delete"] = lambda body: FakeResponse(
        200, {"deleted": True, "endpoint_id": ENDPOINT_ID}
    )
    assert run("vm", "delete", ENDPOINT_ID, "--yes").exit_code == 0


@pytest.mark.parametrize("lease_url", [LEASE_URL, None])
def test_replicas_shows_the_endpoint_s_lease_url(site, lease_url):
    site.handlers["endpoints/vm-replicas"] = lambda body: FakeResponse(
        200,
        {
            "endpoint_id": ENDPOINT_ID,
            "vm": {"replicas": body["replicas"], "held_instances": 1, "lease_url": lease_url},
        },
    )
    outcome = run("vm", "replicas", ENDPOINT_ID, "1")
    assert outcome.exit_code == 0, outcome.output
    assert (f"Lease: {LEASE_URL}" in outcome.output) is (lease_url is not None)
    assert "None" not in outcome.output


def test_the_owner_s_coarse_status_is_labelled(site):
    coarse = {
        "endpoint_id": ENDPOINT_ID,
        "coarse": True,
        "snapshot_at": "2026-11-16T10:05:00Z",
        "replicas": 2,
        "held_instances": 2,
        "instance_count": 2,
        "hold": None,
        "budget": {
            "windows_24h": 3,
            "windows_limit": 64,
            "window_bytes_to_vm_24h": 157286491,
            "window_bytes_to_vm_limit": 34359738368,
            "window_bytes_from_vm_24h": 65564,
            "window_bytes_from_vm_limit": 67108864,
            "reserved_bytes_to_vm": 0,
            "reserved_bytes_from_vm": 0,
            "deferred": None,
        },
        "metered": {"month": "2026-11", "instance_hours": 12},
        "instances": [
            {
                "row_id": "r",
                "zone": "us-central1-a",
                "state": "ready",
                "failure_code": None,
                "observed": None,
                "created_at": "2026-11-16T10:00:00Z",
                "ready_at": "2026-11-16T10:00:00Z",
                "failed_at": None,
                "deleted_at": None,
            }
        ],
    }
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(200, coarse)
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert "Updated every 5 minutes, times rounded to the hour" in outcome.output
    assert "5813945712345678901" not in outcome.output and "backoff" not in outcome.output
    assert "Key windows in 24 h: 3/64" in outcome.output
    assert (
        "Key traffic in 24 h: to the VM 150.0 MiB (157286491 bytes) of 32 GiB; "
        "from the VM 64.0 KiB (65564 bytes) of 64 MiB"
    ) in outcome.output
    assert "None" not in outcome.output and "Reserved" not in outcome.output


def test_the_exact_status_shows_instances_and_observed_registers(site):
    exact = {
        "endpoint_id": ENDPOINT_ID,
        "coarse": False,
        "replicas": 1,
        "held_instances": 1,
        "consecutive_failures": 1,
        "backoff_level": 1,
        "next_create_after": None,
        "hold": None,
        "budget": {
            "windows_24h": 2,
            "windows_limit": 64,
            "window_bytes_to_vm_24h": 1048597,
            "window_bytes_to_vm_limit": 34359738368,
            "window_bytes_from_vm_24h": 1048576,
            "window_bytes_from_vm_limit": 67108864,
            "reserved_bytes_to_vm": 268435456,
            "reserved_bytes_from_vm": 1048576,
            "deferred": {"until": "2026-11-16T11:00:00Z"},
        },
        "metered": {"month": "2026-11", "instance_hours": 0.5},
        "instances": [
            {
                "row_id": "r",
                "gce_id": "5813945712345678901",
                "zone": "us-central1-a",
                "state": "failed",
                "failure_code": "attest_refused:measurements",
                "observed": {
                    "mrtd": "a" * 96,
                    "rtmr0": "b" * 96,
                    "rtmr1": "c" * 96,
                    "rtmr2": "d" * 96,
                    "rtmr3": "e" * 96,
                },
                "created_at": "2026-11-16T10:00:00Z",
                "ready_at": None,
                "failed_at": None,
                "deleted_at": None,
                "window": {
                    "opened_at": "2026-11-16T10:00:05Z",
                    "closed_at": "2026-11-16T10:01:00Z",
                    "close_reason": "byte_cap",
                    "bytes_in": 1048597,
                    "bytes_out": 1048576,
                    "connections": 1,
                },
            }
        ],
    }
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(200, exact)
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert "attest_refused:measurements" in outcome.output and "mrtd " + "a" * 96 in outcome.output
    assert (
        "Key traffic in 24 h: to the VM 1.0 MiB (1048597 bytes) of 32 GiB; "
        "from the VM 1 MiB of 64 MiB"
    ) in outcome.output
    assert (
        "Reserved by open windows: to the VM 256 MiB, from the VM 1 MiB" in outcome.output
    )
    assert "New VMs wait for the key window allowance until 2026-11-16T11:00:00Z" in outcome.output
    assert (
        "key window opened 2026-11-16T10:00:05Z, closed 2026-11-16T10:01:00Z (byte_cap); "
        "to the VM 1.0 MiB (1048597 bytes), from the VM 1 MiB, connections 1"
    ) in outcome.output
    assert "None" not in outcome.output


def _instance(**extra):
    return {
        "row_id": "r",
        "gce_id": "5813945712345678901",
        "zone": "us-central1-a",
        "state": "ready",
        "failure_code": None,
        "observed": None,
        "created_at": "2026-11-30T10:00:00Z",
        "ready_at": "2026-11-30T10:02:00Z",
        "failed_at": None,
        "deleted_at": None,
        **extra,
    }


def _exact_status(**extra):
    return {
        "endpoint_id": ENDPOINT_ID,
        "coarse": False,
        "replicas": 2,
        "held_instances": 2,
        "consecutive_failures": 0,
        "backoff_level": 0,
        "next_create_after": None,
        "hold": None,
        "budget": None,
        "metered": None,
        **extra,
    }


def test_the_exact_status_shows_the_lease_and_each_instance_s_deliveries(site):
    exact = _exact_status(
        lease={
            "url": LEASE_URL,
            "interval_s": 60,
            "last_fetch": {"at": "2026-11-30T10:05:00Z", "ok": True, "code": "ok", "bytes": 512},
            "delivered": 9,
            "failed": 1,
        },
        instances=[
            _instance(
                lease={
                    "delivered": 5,
                    "failed": 1,
                    "last_at": "2026-11-30T10:05:01Z",
                    "last_code": "http_503",
                }
            ),
            _instance(lease={"delivered": 4, "failed": 0, "last_at": None, "last_code": None}),
        ],
    )
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(200, exact)
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert (
        f"Lease: {LEASE_URL} · last fetch 2026-11-30T10:05:00Z ok (512 bytes) · delivered 9, "
        "failed 1"
    ) in outcome.output
    assert "    lease: delivered 5, failed 1, last http_503 at 2026-11-30T10:05:01Z\n" in (
        outcome.output
    )
    assert "    lease: delivered 4, failed 0\n" in outcome.output
    assert "None" not in outcome.output


def test_the_exact_status_names_a_failed_fetch_and_one_not_made_yet(site):
    lease = {
        "url": LEASE_URL,
        "interval_s": 60,
        "last_fetch": {
            "at": "2026-11-30T10:05:00Z",
            "ok": False,
            "code": "tls_failed",
            "bytes": None,
        },
        "delivered": 0,
        "failed": 0,
    }
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(
        200, _exact_status(lease=lease, instances=[])
    )
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert (
        f"Lease: {LEASE_URL} · last fetch 2026-11-30T10:05:00Z tls_failed · delivered 0, failed 0"
    ) in outcome.output
    lease["last_fetch"] = None
    outcome = run("vm", "status", ENDPOINT_ID)
    assert f"Lease: {LEASE_URL} · not fetched yet · delivered 0, failed 0" in outcome.output
    assert "None" not in outcome.output


def test_the_coarse_status_shows_the_hourly_fetch_without_deliveries(site):
    coarse = {
        "endpoint_id": ENDPOINT_ID,
        "coarse": True,
        "snapshot_at": "2026-11-30T10:05:00Z",
        "replicas": 1,
        "held_instances": 1,
        "instance_count": 1,
        "hold": None,
        "budget": None,
        "metered": None,
        "lease": {
            "url": LEASE_URL,
            "interval_s": 60,
            "last_fetch": {"at": "2026-11-30T10:00:00Z", "ok": True, "code": "ok"},
        },
        "instances": [{key: value for key, value in _instance().items() if key not in ("gce_id",)}],
    }
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(200, coarse)
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert f"Lease: {LEASE_URL} · last fetch 2026-11-30T10:00:00Z ok\n" in outcome.output
    assert "delivered" not in outcome.output and "failed" not in outcome.output
    assert "lease:" not in outcome.output and "None" not in outcome.output
    coarse["lease"]["last_fetch"] = {"at": "2026-11-30T10:00:00Z", "ok": False, "code": "http_404"}
    outcome = run("vm", "status", ENDPOINT_ID)
    assert f"Lease: {LEASE_URL} · last fetch 2026-11-30T10:00:00Z http_404\n" in outcome.output
    assert "delivered" not in outcome.output and "None" not in outcome.output


@pytest.mark.parametrize("present", [False, True])
def test_a_status_without_a_lease_shows_none(site, present):
    exact = _exact_status(instances=[_instance()])
    if present:
        exact["lease"] = None
    site.handlers["endpoints/vm-status"] = lambda body: FakeResponse(200, exact)
    outcome = run("vm", "status", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert "Lease" not in outcome.output and "lease" not in outcome.output
    assert "None" not in outcome.output


# --- trust save -------------------------------------------------------------------------------------


def test_trust_save_requires_the_measurement_key_fingerprint(site):
    outcome = run("trust", "save", ENDPOINT_ID)
    assert outcome.exit_code == 2 and "endpoint_trust_measurement_key_required" in outcome.output
    assert not site.path.exists()
    outcome = run(
        "trust",
        "save",
        ENDPOINT_ID,
        "--measurement-key-sha256",
        MEASUREMENT_KEY_SHA256,
        "--output-check",
        "extractive-v1",
        "--marker",
        "[…]",
    )
    assert outcome.exit_code == 0, outcome.output
    assert "your own TDX VM" in outcome.output and "Output check: extractive" in outcome.output
    request = calls(site, "endpoints/trust-record")[-1]
    headers = next(h for p, _, h in site.requests if p == "endpoints/trust-record")
    assert "tdx-vm-endpoint/v1" in headers["X-Chutes-Client-Capabilities"]
    assert request[1] == {"endpoint_id": ENDPOINT_ID}
    # Written once: the same pins read back; other pins refused.
    assert (
        run(
            "trust", "save", ENDPOINT_ID, "--measurement-key-sha256", MEASUREMENT_KEY_SHA256
        ).exit_code
        == 0
    )
    outcome = run("trust", "save", ENDPOINT_ID, "--measurement-key-sha256", "0" * 64)
    assert outcome.exit_code == 2 and "endpoint_trust_exists" in outcome.output


def test_trust_save_refuses_container_pins_for_a_vm_endpoint(site):
    outcome = run(
        "trust",
        "save",
        ENDPOINT_ID,
        "--measurement-key-sha256",
        MEASUREMENT_KEY_SHA256,
        "--image-digest",
        "sha256:" + "a" * 64,
    )
    assert outcome.exit_code == 1 and "--measurement-key-sha256" in outcome.output


def test_trust_save_refuses_vm_flags_for_a_container_endpoint(site):
    record = site.record()
    record["schema"] = "chutes.endpoint-trust-record.v1"
    site.answers["endpoints/trust-record"] = FakeResponse(200, copy.deepcopy(record))
    outcome = run("trust", "save", ENDPOINT_ID, "--measurement-key-sha256", MEASUREMENT_KEY_SHA256)
    assert outcome.exit_code == 1 and "container endpoint" in outcome.output


def test_the_website_s_capability_refusal_is_named(site):
    site.answers["endpoints/trust-record"] = FakeResponse(
        409, headers={"X-Compute-Problem": "update_program_client"}
    )
    outcome = run("trust", "save", ENDPOINT_ID, "--measurement-key-sha256", MEASUREMENT_KEY_SHA256)
    assert outcome.exit_code == 6 and "newer program client" in outcome.output


def test_trust_save_takes_a_grouped_upper_case_fingerprint_and_markers_in_any_order(site):
    """The fingerprint as the website groups it, in upper case; saving again
    with the same markers in another order reads the file back."""
    grouped = " ".join(MEASUREMENT_KEY_SHA256[i : i + 8].upper() for i in range(0, 64, 8))
    outcome = run(
        "trust",
        "save",
        ENDPOINT_ID,
        "--measurement-key-sha256",
        grouped,
        "--output-check",
        "extractive-v1",
        "--marker",
        "[a]",
        "--marker",
        "[b]",
    )
    assert outcome.exit_code == 0, outcome.output
    again = run(
        "trust",
        "save",
        ENDPOINT_ID,
        "--measurement-key-sha256",
        MEASUREMENT_KEY_SHA256.upper(),
        "--output-check",
        "extractive-v1",
        "--marker",
        "[b]",
        "--marker",
        "[a]",
    )
    assert again.exit_code == 0 and "already saved" in again.output, again.output
    outcome = run("trust", "save", ENDPOINT_ID, "--measurement-key-sha256", "xyz")
    assert outcome.exit_code == 1 and "64 hex digits" in outcome.output


def test_a_fingerprint_mismatch_never_prints_the_website_s_value(site):
    """The refusal names the flag, never the endpoint's fingerprint."""
    outcome = run("trust", "save", ENDPOINT_ID, "--measurement-key-sha256", "0" * 64)
    assert outcome.exit_code == 2 and "endpoint_trust_measurement_key_mismatch" in outcome.output
    assert MEASUREMENT_KEY_SHA256 not in outcome.output.replace("\n", "")
    assert not site.path.exists()
