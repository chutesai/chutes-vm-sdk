"""``chutes trust save`` / ``chutes trust show`` for a Google Cloud job and the v2 trust file
loader, against a fake website with a test-signed catalog. No network.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import time
from uuid import UUID, uuid5

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from chutes.entrypoint import owner_trust
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import FakeResponse, fake_session

OWNER = "44444444-4444-4444-8444-444444444444"
REVIEW = "8b7a6c1e-2f3d-4e5a-9b8c-7d6e5f4a3b2c"
OTHER_REVIEW = "8b7a6c1e-2f3d-4e5a-9b8c-7d6e5f4a3b2d"
JOB = str(uuid5(UUID(OWNER), REVIEW))
TOKEN = "cwc_" + "t" * 43
SNP_SELECTOR = {
    "runtime": "job",
    "tee_type": "sev-snp",
    "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0+deploy-4vcpu",
    "image_version": "1.14.0+deploy-snp-4vcpu",
}
# The tdx-4 Deploy offer's selector: the plain GCP TDX image entry, without +deploy.
TDX4_SELECTOR = {
    "runtime": "job",
    "tee_type": "tdx",
    "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0-4vcpu",
    "image_version": "1.14.0-tdx-4vcpu",
}
SNP_IMAGE = "87ad2bcf9ceb32a6c3ef71d8b54735c31b01b679e0b38fe098bdcbb81d5818ce"
TDX_IMAGE = hashlib.sha256(b"tdx image").hexdigest()


def _pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _manifest(selector, **changes):
    tdx = selector["tee_type"] == "tdx"
    value = {
        "schema_version": 1,
        "image": selector["image"],
        "image_version": selector["image_version"],
        "provider": "gcp",
        "tee_type": selector["tee_type"],
        "image_sha256": TDX_IMAGE if tdx else SNP_IMAGE,
        "measurement_name": "cpu-gcp-tdx-1.14.0-4vcpu" if tdx else "cpu-gcp-snp-milan-1.14.0+deploy-4vcpu",
    }
    if tdx:
        value["measurements"] = {"mrtd": "A" * 96}
        value["gcp_tdx"] = {"identity_key_ids": ["a" * 64]}
    else:
        value["snp"] = {"measurement": "A" * 96, "vtpm_pcrs": {"4": "0" * 64}}
    value.update(changes)
    return json.dumps(value, sort_keys=True).encode()


def _record(selector=SNP_SELECTOR, *, created=True, review=REVIEW, owner=OWNER, manifest=None):
    tdx = selector["tee_type"] == "tdx"
    document = json.loads(manifest or _manifest(selector))
    return {
        "schema": "chutes.gcp-deploy-trust-record.v1",
        "review_id": review,
        "job_id": str(uuid5(UUID(owner), review)),
        "reviewed_at": 1792250000.25,
        "expires_at": 1792250600.25,
        "artifact_digest": "a" * 64,
        "owner": owner,
        "offer": {
            "id": "gcp-tdx-4-v2-20261015" if tdx else "gcp-snp-4-v2-20261016",
            "policy_sha256": "b" * 64,
            "zone": "us-central1-a",
            "provider_identity_assurance": "unassured" if tdx else "google-ak",
            "image": selector["image"],
            "image_version": selector["image_version"],
        },
        "workload": {
            "source": "created" if created else "definition",
            "chute_id": None if created else "22222222-2222-4222-8222-222222222222",
            "chute_version": None if created else "v1",
            "image_id": "66666666-6666-4666-8666-666666666666",
            "container_manifest_digest": "sha256:" + "d" * 64,
            "code_sha256": "c" * 64,
        },
        "platform": {
            "provider": "gcp",
            "tee_type": selector["tee_type"],
            "deployment_model": "model-a",
            "release_id": "rel-1",
            "image_sha256": document["image_sha256"],
            "measurement_name": document["measurement_name"],
        },
    }


class Website:
    """The website's two trust operations behind the real request function."""

    def __init__(self, monkeypatch, tmp_path):
        self.monkeypatch, self.tmp_path = monkeypatch, tmp_path
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        root_path = tmp_path / "publisher.pem"
        root_path.write_bytes(_pem(self.root))
        self.publisher_pem = _pem(self.root)
        original = auth._profile
        monkeypatch.setattr(
            auth, "_profile", lambda name: {**original(name), "publisher": root_path}
        )
        monkeypatch.delenv("CHUTES_TRUST_DIR", raising=False)
        monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        self.trust_dir = home / ".chutes" / "trust"
        auth._save(
            "vms",
            {
                "profile": "vms",
                "access_token": TOKEN,
                "expires_at": time.time() + 600,
                "username": "admin",
                "owner_id": OWNER,
            },
        )
        self.selector = dict(SNP_SELECTOR)
        self.manifest = _manifest(self.selector)
        self.record = _record(self.selector)
        self.entries = None
        self.catalog_changes = {}
        self.signing_root = self.root
        self.trust_answer = None  # a callable (body) -> FakeResponse, else the default
        self.saved_answer = None
        self.requests = []

    def use(self, selector, **record_options):
        self.selector = dict(selector)
        self.manifest = _manifest(self.selector)
        self.record = _record(self.selector, **record_options)

    def envelope(self):
        now = time.time()
        entries = self.entries or [
            {
                "selector": dict(self.selector),
                "manifest": _b64(self.manifest),
                "manifest_signature": _b64(self.manifest_key.sign(self.manifest)),
                "manifest_key": _pem(self.manifest_key).decode(),
            }
        ]
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": entries,
            **self.catalog_changes,
        }
        raw = json.dumps(catalog).encode()
        return {"payload": _b64(raw), "signature": _b64(self.signing_root.sign(raw))}, raw

    def handle(self, url, body):
        operation = url.rsplit("/", 1)[1]
        self.requests.append((operation, copy.deepcopy(body)))
        if operation == "trust":
            if self.trust_answer is not None:
                return self.trust_answer(body)
            envelope, _ = self.envelope()
            return FakeResponse(
                200,
                {
                    "schema": "chutes.gcp-deploy-trust-answer.v1",
                    "review_id": body["review_id"],
                    "record": copy.deepcopy(self.record),
                    "trust_catalog": envelope,
                },
            )
        assert operation == "trust-saved", operation
        if self.saved_answer is not None:
            return self.saved_answer(body)
        return FakeResponse(
            200,
            {
                "schema": "chutes.gcp-deploy-trust-saved.v1",
                "review_id": body["review_id"],
                "saved_at": 1792250010.0,
            },
        )

    def save(self, review=REVIEW):
        from chutes.cli import app

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(auth.requests, "Session", fake_session(self.handle))
            return CliRunner().invoke(
                app, ["trust", "save", "--profile", "vms", "--review", review]
            )

    def operations(self):
        return [operation for operation, _ in self.requests]

    @property
    def path(self):
        return self.trust_dir / f"{JOB}.json"


@pytest.fixture
def website(monkeypatch, tmp_path):
    return Website(monkeypatch, tmp_path)


def _refused(outcome, code):
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(f"Trust file refused ({code}): "), outcome.output


# --- save ----------------------------------------------------------------------------------------


def test_a_save_writes_the_checked_file_and_confirms_its_sha(website):
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    path = website.path
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    # Named by the job id the client computed, equal to the record's.
    assert path.name == f"{JOB}.json" and website.record["job_id"] == JOB
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    value = json.loads(raw)
    # Canonical JSON.
    assert raw == json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert set(value) == owner_trust.TOP_KEYS
    assert value["schema"] == "chutes.owner-trust.v2" and value["mode"] == "gcp-manifest-statement"
    assert value["review"] == {
        "review_id": REVIEW,
        "job_id": JOB,
        "reviewed_at": 1792250000.25,
        "artifact_digest": "a" * 64,
        "offer_id": "gcp-snp-4-v2-20261016",
        "policy_sha256": "b" * 64,
    }
    assert value["owner"] == OWNER and value["anchors"] is None
    assert value["workload"] == website.record["workload"]
    assert value["platform"] == website.record["platform"]
    assert value["instance_policy"] == {
        "provider": "gcp",
        "tee_type": "sev-snp",
        "zone": "us-central1-a",
        "provider_identity_assurance": "google-ak",
    }
    assert base64.b64decode(value["manifest"]["manifest_b64"]) == website.manifest
    assert value["manifest"]["selector"] == SNP_SELECTOR
    assert re.fullmatch(r"[0-9a-f]{64}", value["manifest"]["catalog"]["payload_sha256"])
    assert value["manifest"]["catalog"]["publisher_key_sha256"] == hashlib.sha256(
        website.publisher_pem
    ).hexdigest()
    assert value["saved"]["profile"] == "vms" and value["saved"]["origin"] == auth.SITES["vms"]
    # Two calls: the read, then the confirm with the file's sha256.
    assert website.requests == [
        ("trust", {"review_id": REVIEW}),
        ("trust-saved", {"review_id": REVIEW, "trust_file_sha256": sha}),
    ]
    manifest_sha = hashlib.sha256(website.manifest).hexdigest()
    assert outcome.output.splitlines() == [
        f"Saved trust file: {path}",
        f"sha256: {sha}",
        f"Review {REVIEW} · job {JOB} · GCP AMD SEV-SNP · offer gcp-snp-4-v2-20261016 · zone "
        "us-central1-a",
        "Base image: cpu-gcp-snp-milan-1.14.0+deploy-4vcpu (manifest sha256 "
        f"{manifest_sha}, signed by this site's catalog key "
        f"{hashlib.sha256(website.publisher_pem).hexdigest()})",
        f"Workload: image digest sha256:{'d' * 64} · code sha256 {'c' * 64} · definition "
        "created after review",
        "These values come from Chutes at this review. Your client refuses a later change to the "
        "base image, confidential-computing type, job, image digest, code hash, account or zone "
        "(the offer name and policy hash are recorded, not compared); later catalog publications "
        f"do not replace them. Connect with: chutes connect --job {JOB} --profile vms "
        f"--trust-file {path}",
    ]
    # The written file loads with the Connect loader.
    trust = owner_trust.load(path)
    assert trust.sha256 == sha and trust.job_id == JOB and trust.review_id == REVIEW


def test_a_definition_source_pins_the_chute(website):
    website.use(SNP_SELECTOR, created=False)
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    value = json.loads(website.path.read_bytes())
    assert value["workload"]["chute_id"] == "22222222-2222-4222-8222-222222222222"
    assert "definition 22222222-2222-4222-8222-222222222222" in outcome.output


def test_the_tdx_4_offer_without_deploy_in_its_selector_saves_and_loads(website):
    website.use(TDX4_SELECTOR)
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    trust = owner_trust.load(website.path)
    value = trust.value
    assert value["manifest"]["selector"] == TDX4_SELECTOR
    assert "+deploy" not in json.dumps(value["manifest"]["selector"])
    # The selector's TEE and the instance policy's come from the record's platform.
    assert value["manifest"]["selector"]["tee_type"] == value["platform"]["tee_type"] == "tdx"
    assert value["instance_policy"]["tee_type"] == "tdx"
    assert value["instance_policy"]["provider_identity_assurance"] == "unassured"
    assert "GCP Intel TDX · offer gcp-tdx-4-v2-20261015" in outcome.output


def test_the_selector_s_tee_type_comes_from_the_record_s_platform(website, monkeypatch):
    seen = []
    real = auth.catalog_entry

    def recorded(envelope, selector, **kwargs):
        seen.append(dict(selector))
        return real(envelope, selector, **kwargs)

    monkeypatch.setattr(auth, "catalog_entry", recorded)
    website.use(TDX4_SELECTOR)
    assert website.save().exit_code == 0
    assert seen == [TDX4_SELECTOR]


def test_a_record_whose_offer_carries_a_tee_type_is_refused(website):
    website.record["offer"]["tee_type"] = "tdx"
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert "record.offer must carry exactly the keys" in outcome.output
    assert not website.path.exists() and website.operations() == ["trust"]


INCONSISTENT = {
    "wrong publisher": lambda w: setattr(w, "signing_root", ed25519.Ed25519PrivateKey.generate()),
    "expired catalog": lambda w: w.catalog_changes.update(
        issued_at=time.time() - 700, expires_at=time.time() - 1
    ),
    "unknown selector": lambda w: w.record["offer"].update(image_version="1.14.0+deploy-other"),
    "duplicate selector": lambda w: setattr(
        w, "entries", [w.envelope_entry(), w.envelope_entry()]
    ),
    "manifest image digest": lambda w: w.record["platform"].update(image_sha256="7" * 64),
    "manifest measurement": lambda w: w.record["platform"].update(measurement_name="other"),
    "manifest without vTPM PCRs": lambda w: _manifest_change(w, snp={"measurement": "A" * 96}),
    "manifest of another provider": lambda w: _manifest_change(w, provider="bare-metal"),
    "another owner": lambda w: w.record.update(
        owner="77777777-7777-4777-8777-777777777777",
        job_id=str(uuid5(UUID("77777777-7777-4777-8777-777777777777"), REVIEW)),
    ),
    "a job id not uuid5(owner, review)": lambda w: w.record.update(
        job_id="99999999-9999-4999-8999-999999999999"
    ),
    "another review in the record": lambda w: w.record.update(review_id=OTHER_REVIEW),
    "the answer names another review": lambda w: setattr(
        w, "trust_answer", lambda body: _answer(w, review_id=OTHER_REVIEW)
    ),
    "another answer schema": lambda w: setattr(
        w, "trust_answer", lambda body: _answer(w, schema="chutes.gcp-deploy-trust-answer.v2")
    ),
    "an extra answer key": lambda w: setattr(
        w, "trust_answer", lambda body: _answer(w, extra=1)
    ),
    "an extra record key": lambda w: w.record.update(extra=1),
    "a created source with a chute": lambda w: w.record["workload"].update(chute_id="c"),
}


def _manifest_change(website, **changes):
    website.manifest = _manifest(website.selector, **changes)


def _answer(website, **changes):
    envelope, _ = website.envelope()
    return FakeResponse(
        200,
        {
            "schema": "chutes.gcp-deploy-trust-answer.v1",
            "review_id": REVIEW,
            "record": copy.deepcopy(website.record),
            "trust_catalog": envelope,
            **changes,
        },
    )


def _entry(website):
    return {
        "selector": dict(website.selector),
        "manifest": _b64(website.manifest),
        "manifest_signature": _b64(website.manifest_key.sign(website.manifest)),
        "manifest_key": _pem(website.manifest_key).decode(),
    }


Website.envelope_entry = _entry


@pytest.mark.parametrize("name", sorted(INCONSISTENT))
def test_an_inconsistent_record_or_catalog_writes_nothing_and_says_do_not_deploy(website, name):
    INCONSISTENT[name](website)
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert outcome.output.rstrip().endswith(
        "Nothing was written. Do not deploy this review; review the configuration again."
    )
    assert not website.path.exists()
    assert website.operations() == ["trust"]
    assert not any(website.trust_dir.iterdir())


def test_a_tdx_manifest_without_identity_key_ids_is_inconsistent(website):
    website.use(TDX4_SELECTOR)
    _manifest_change(website, gcp_tdx={})
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert "gcp_tdx.identity_key_ids" in outcome.output


@pytest.mark.parametrize(
    "status,code,text",
    [
        (404, "trust_record_not_found",
         "The website has no trust record for this review. Only Google Cloud and bare-metal pool "
         "job reviews have one. Review the configuration again."),
        (409, "review_closed", "This review was used or expired. Review the configuration again."),
        (503, None, "CLI trust refused (HTTP 503). Sign in again if the session ended."),
    ],
)
def test_website_refusals_of_the_read_print_their_text_and_write_nothing(
    website, status, code, text
):
    website.trust_answer = lambda body: FakeResponse(
        status, headers={"X-Compute-Problem": code} if code else {}
    )
    outcome = website.save()
    assert outcome.exit_code == {404: 5, 409: 6, 503: 12}[status], outcome.output
    assert outcome.output.splitlines() == [text]
    assert not website.path.exists() and website.operations() == ["trust"]


def test_an_invalid_review_id_and_an_unknown_profile_exit_2(website):
    outcome = website.save(review="not-a-review")
    assert outcome.exit_code == 2 and "--review must be the review id" in outcome.output
    from chutes.cli import app

    outcome = CliRunner().invoke(app, ["trust", "save", "--profile", "prod", "--review", REVIEW])
    assert outcome.exit_code == 2 and "vms" in outcome.output
    assert website.requests == []


def test_a_non_canonical_review_spelling_is_sent_canonical(website):
    outcome = website.save(review=REVIEW.upper())
    assert outcome.exit_code == 0, outcome.output
    assert website.requests[0] == ("trust", {"review_id": REVIEW})
    assert website.path.exists()


# --- ensure: an existing file is only re-confirmed ------------------------------------------------


def test_an_existing_valid_file_is_only_reconfirmed(website):
    assert website.save().exit_code == 0
    raw = website.path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    website.requests.clear()
    # The website's record changes after the save: never read again.
    website.record["workload"]["code_sha256"] = "8" * 64
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert website.requests == [("trust-saved", {"review_id": REVIEW, "trust_file_sha256": sha})]
    assert website.path.read_bytes() == raw
    assert outcome.output.splitlines() == [
        f"Trust file already saved: {website.path}",
        f"sha256: {sha}",
    ]


def test_a_closed_review_after_an_existing_file_exits_0_with_the_closed_sentence(website):
    assert website.save().exit_code == 0
    raw = website.path.read_bytes()
    website.requests.clear()
    website.saved_answer = lambda body: FakeResponse(
        409, headers={"X-Compute-Problem": "review_closed"}
    )
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert website.operations() == ["trust-saved"]
    assert outcome.output.splitlines() == [
        f"Trust file already saved: {website.path}",
        f"sha256: {hashlib.sha256(raw).hexdigest()}",
        f"This review is closed. If it was deployed, the file is valid for job {JOB}; if it "
        "expired, review the configuration again.",
    ]


def test_an_existing_file_naming_another_review_is_never_overwritten(website):
    assert website.save().exit_code == 0
    value = json.loads(website.path.read_bytes())
    value["saved"]["client"] = "edited"
    value["review"]["artifact_digest"] = "e" * 64
    # Still this job's name, but the file is not valid for it (its review differs: job id
    # mismatch), or it is simply corrupt.
    for content in (
        json.dumps({**value, "review": {**value["review"], "review_id": OTHER_REVIEW}}).encode(),
        b"{corrupt",
    ):
        website.path.write_bytes(content)
        website.requests.clear()
        outcome = website.save()
        assert outcome.exit_code == 2, outcome.output
        assert outcome.output.splitlines() == [
            f"Trust file refused (trust_file_invalid): A trust file for this job exists and is "
            f"not valid: {website.path}. It is not overwritten. Do not deploy this review; review "
            "the configuration again."
        ]
        assert website.path.read_bytes() == content and website.requests == []


def test_an_existing_file_saved_under_another_profile_is_never_confirmed_here(website):
    """The same job's existing file saved under another profile or
    origin is neither confirmed to this website nor overwritten."""
    assert website.save().exit_code == 0
    value = json.loads(website.path.read_bytes())
    value["saved"].update(profile="other", origin="https://other.example")
    raw = json.dumps(value).encode()
    website.path.write_bytes(raw)
    website.requests.clear()
    outcome = website.save()
    _refused(outcome, "trust_file_other_profile")
    assert outcome.output.splitlines() == [
        "Trust file refused (trust_file_other_profile): A trust file for this job exists, saved under "
        f"--profile other (https://other.example), not --profile vms ({auth.SITES['vms']}): {website.path}. "
        "It is neither confirmed to this website nor overwritten. Do not deploy this review; review the "
        "configuration again."
    ]
    assert website.requests == [] and website.path.read_bytes() == raw


@pytest.mark.parametrize(
    "answer",
    [
        lambda body: FakeResponse(502),
        lambda body: FakeResponse(409, headers={"X-Compute-Problem": "review_closed"}),
        lambda body: FakeResponse(200, {"schema": "other", "review_id": body["review_id"]}),
        lambda body: FakeResponse(
            200, {"schema": "chutes.gcp-deploy-trust-saved.v1", "review_id": OTHER_REVIEW}
        ),
    ],
)
def test_a_failed_confirm_says_do_not_deploy_yet_and_a_rerun_confirms_only(website, answer):
    website.saved_answer = answer
    outcome = website.save()
    assert outcome.exit_code == 1, outcome.output
    assert outcome.output.splitlines() == [
        "The trust file is saved, but the website has not recorded it. Do not deploy yet: run the "
        "same command again."
    ]
    raw = website.path.read_bytes()
    website.requests.clear()
    website.saved_answer = None
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert website.operations() == ["trust-saved"] and website.path.read_bytes() == raw


# --- the atomic, create-only writer --------------------------------------------------------------


@pytest.mark.parametrize("step", ["write", "fsync", "link"])
def test_an_interrupted_write_leaves_no_trust_file_and_a_rerun_saves(website, monkeypatch, step):
    def broken(*args):
        raise OSError(28, "No space left on device")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(owner_trust, f"_{step}", broken)
        outcome = website.save()
    assert outcome.exit_code == 1, outcome.output
    assert "No space left on device" in outcome.output
    assert not os.path.lexists(website.path)
    assert website.operations() == ["trust"]
    assert [entry.name for entry in website.trust_dir.iterdir()] == []
    website.requests.clear()
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert website.operations() == ["trust", "trust-saved"]


def test_the_link_never_replaces_an_existing_name(tmp_path):
    directory = tmp_path / "trust"
    directory.mkdir(mode=0o700)
    (directory / f"{JOB}.json").write_bytes(b"first")
    with pytest.raises(FileExistsError):
        owner_trust.write_create_only(directory, JOB, b"second")
    assert (directory / f"{JOB}.json").read_bytes() == b"first"
    assert sorted(entry.name for entry in directory.iterdir()) == [f"{JOB}.json"]


def test_an_oversized_trust_file_is_refused_before_it_is_published(website):
    """A signed, valid manifest padded with 200 KiB of JSON whitespace makes a
    file over the loader's 256 KiB limit. The save refuses before linking: no final file, no
    temp file, no confirm; once the website answers a normal manifest the same command saves."""
    website.manifest = website.manifest[:-1] + b" " * (200 * 1024) + b"}"
    assert len(website.manifest) < owner_trust.MAX_MANIFEST_BYTES
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert f"{owner_trust.MAX_FILE_BYTES}" in outcome.output
    assert "Nothing was written." in outcome.output
    assert not os.path.lexists(website.path)
    assert list(website.trust_dir.iterdir()) == []
    assert website.operations() == ["trust"]
    website.manifest = _manifest(website.selector)
    website.requests.clear()
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert website.operations() == ["trust", "trust-saved"]


def test_the_save_enforces_the_loader_s_size_limit_at_its_boundary(website, monkeypatch):
    """At the boundary: a file of exactly MAX_FILE_BYTES is saved and loads; one byte
    over is refused before any file (final or temp) exists."""
    fixed = float(int(time.time())) + 0.5
    monkeypatch.setattr(time, "time", lambda: fixed)
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    size = len(website.path.read_bytes())
    website.path.unlink()
    website.requests.clear()
    monkeypatch.setattr(owner_trust, "MAX_FILE_BYTES", size - 1)
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert not os.path.lexists(website.path)
    assert list(website.trust_dir.iterdir()) == []
    assert website.operations() == ["trust"]
    website.requests.clear()
    monkeypatch.setattr(owner_trust, "MAX_FILE_BYTES", size)
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert len(website.path.read_bytes()) == size
    assert owner_trust.load(website.path).job_id == JOB
    assert website.operations() == ["trust", "trust-saved"]


def test_stale_temp_files_are_removed_by_save_and_ignored_by_the_loader_and_binding(
    website, monkeypatch
):
    website.trust_dir.mkdir(parents=True, mode=0o700)
    old = website.trust_dir / f".{JOB}.{'0' * 16}.tmp"
    fresh = website.trust_dir / f".{JOB}.{'1' * 16}.tmp"
    other = website.trust_dir / f".{OTHER_REVIEW}.{'2' * 16}.tmp"
    for path in (old, fresh, other):
        path.write_bytes(b"{partial")
    stale = time.time() - 3600
    os.utime(old, (stale, stale))
    os.utime(other, (stale, stale))
    # A temp file alone is not this job's trust file.
    assert owner_trust.local_file(JOB) is None
    assert website.save().exit_code == 0
    names = {entry.name for entry in website.trust_dir.iterdir()}
    assert names == {f"{JOB}.json", fresh.name, other.name}
    assert owner_trust.load(website.path).job_id == JOB


def test_the_trust_directory_must_be_private(website):
    website.trust_dir.mkdir(parents=True, mode=0o755)
    os.chmod(website.trust_dir, 0o755)
    outcome = website.save()
    assert outcome.exit_code == 1, outcome.output
    assert "must be owned by you with mode 0700" in outcome.output
    assert website.requests == []


def test_chutes_trust_dir_names_the_directory(website, monkeypatch, tmp_path):
    directory = tmp_path / "elsewhere"
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(directory))
    assert owner_trust.trust_dir() == directory
    assert website.save().exit_code == 0
    assert (directory / f"{JOB}.json").exists() and not website.path.exists()


# --- the loader ----------------------------------------------------------------------------------


@pytest.fixture
def saved(website):
    assert website.save().exit_code == 0
    return website.path, json.loads(website.path.read_bytes())


def _write(path, value):
    path.write_bytes(json.dumps(value).encode())
    os.chmod(path, 0o600)


BLOCKS = ("saved", "review", "workload", "platform", "instance_policy", "manifest")


@pytest.mark.parametrize("block", BLOCKS + ("manifest.selector", "manifest.catalog", "top"))
@pytest.mark.parametrize("change", ["extra", "missing"])
def test_every_block_is_a_closed_key_set(saved, block, change):
    path, value = saved
    if block == "top":
        target = value
    else:
        target = value
        for name in block.split("."):
            target = target[name]
    if change == "extra":
        target["extra"] = 1
    else:
        target.pop(sorted(target)[0])
    _write(path, value)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_invalid"


@pytest.mark.parametrize(
    "path_in_file,value",
    [
        ("saved.at", "now"),
        ("saved.client", ""),
        ("owner", "not-a-uuid"),
        ("review.reviewed_at", True),
        ("review.artifact_digest", "A" * 64),
        ("review.policy_sha256", 1),
        ("workload.source", "template"),
        ("workload.container_manifest_digest", "d" * 64),
        ("platform.tee_type", "snp"),
        ("platform.deployment_model", "model-b"),
        ("instance_policy.provider_identity_assurance", "google-attested"),
        ("instance_policy.zone", 7),
        ("manifest.selector.runtime", "vm"),
        ("manifest.manifest_b64", "!!"),
        ("manifest.manifest_signature", 1),
        ("manifest.manifest_key_pem", ""),
        ("manifest.catalog.expires_at", -1),
        ("anchors", {}),
    ],
)
def test_types_are_strict(saved, path_in_file, value):
    path, document = saved
    target = document
    *parents, name = path_in_file.split(".")
    for parent in parents:
        target = target[parent]
    target[name] = value
    _write(path, document)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_invalid"


@pytest.mark.parametrize("name", ["profile", "origin"])
def test_a_file_that_names_no_profile_is_refused_with_save_again(saved, name):
    """Every v2 file records the profile and origin it was saved under (its closed ``saved``
    block); one without them is refused, never read as the current profile's."""
    path, value = saved
    del value["saved"][name]
    _write(path, value)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_invalid"
    assert refused.value.text == (
        "The trust file is not valid: saved names no website profile and origin, so this client cannot "
        "tell which website it was saved from; review the configuration again and save its trust file "
        "with chutes trust save --profile <profile> --review <review id>."
    )


def test_a_job_id_not_derived_from_owner_and_review_is_invalid(saved):
    path, value = saved
    value["review"]["review_id"] = OTHER_REVIEW
    _write(path, value)
    with pytest.raises(owner_trust.TrustFileRefusal, match=r"uuid5\(owner, review_id\)") as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_invalid"


def test_another_mode_is_refused_before_its_blocks(saved):
    # bare-metal-receipt-statement is the other defined mode (test_owner_trust_bare_metal.py);
    # any other mode is refused before its blocks are read.
    path, value = saved
    value.update(mode="another-mode", review=None, manifest=None, anchors={})
    _write(path, value)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_mode_unsupported"
    assert "another-mode" in str(refused.value)


def test_the_loader_s_file_checks(saved, tmp_path, monkeypatch):
    path, value = saved
    link = tmp_path / "link.json"
    link.symlink_to(path)
    for target, reason in ((link, "a symbolic link"), (tmp_path / "absent.json", "Cannot read")):
        with pytest.raises(owner_trust.TrustFileRefusal, match=reason) as refused:
            owner_trust.load(target)
        assert refused.value.code == "trust_file_unreadable"
    os.chmod(path, 0o666)
    with pytest.raises(owner_trust.TrustFileRefusal, match="writable by others"):
        owner_trust.load(path)
    os.chmod(path, 0o640)  # group-readable, not writable: allowed
    owner_trust.load(path)
    os.chmod(path, 0o600)
    path.write_bytes(path.read_bytes() + b" " * (256 * 1024))
    with pytest.raises(owner_trust.TrustFileRefusal, match="exceeds") as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_unreadable"
    _write(path, value)
    real = os.getuid()
    monkeypatch.setattr(owner_trust.os, "getuid", lambda: real + 1)
    with pytest.raises(owner_trust.TrustFileRefusal, match="not owned by you"):
        owner_trust.load(path)


def test_classify_dispatches_v1_and_v2_and_refuses_the_rest(saved, tmp_path):
    path, _ = saved
    assert isinstance(owner_trust.classify(path), owner_trust.OwnerTrust)
    v1 = tmp_path / "v1.json"
    v1.write_text('{"schema":"chutes.connection-trust.v1"}')
    assert owner_trust.classify(v1) is None
    other = tmp_path / "other.json"
    for content in ('{"schema":"chutes.other"}', "[]", "not json"):
        other.write_text(content)
        with pytest.raises(owner_trust.TrustFileRefusal) as refused:
            owner_trust.classify(other)
        assert refused.value.code == "trust_file_invalid"
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.classify(tmp_path / "absent.json")
    assert refused.value.code == "trust_file_unreadable"
    # website_auth._own_references dispatches on the schema too.
    assert isinstance(auth._own_references(path, "job"), owner_trust.OwnerTrust)


def test_names_and_the_local_file(monkeypatch, tmp_path):
    assert owner_trust.job_id_for(OWNER, REVIEW) == JOB
    assert owner_trust.job_id_for(OWNER, REVIEW.upper()) == JOB
    for spelling in (JOB, JOB.upper(), JOB.replace("-", ""), "{" + JOB + "}", "urn:uuid:" + JOB):
        assert owner_trust.canonical_uuid(spelling) == JOB
    for value in ("job1", "", None, 7, JOB + "0"):
        assert owner_trust.canonical_uuid(value) is None
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path))
    assert owner_trust.local_file(JOB.upper()) is None
    (tmp_path / f"{JOB}.json").symlink_to(tmp_path / "dangling")
    # Any entry counts (lexists), under the canonical name only.
    assert owner_trust.local_file("urn:uuid:" + JOB.upper()) == tmp_path / f"{JOB}.json"
    assert owner_trust.local_file("job1") is None


# --- show ----------------------------------------------------------------------------------------


def test_show_prints_the_pins_and_the_recorded_provenance(saved):
    from chutes.cli import app

    path, value = saved
    raw = path.read_bytes()
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    assert lines[:4] == [
        f"Trust file: {path}",
        f"sha256: {hashlib.sha256(raw).hexdigest()}",
        "Schema: chutes.owner-trust.v2 (mode gcp-manifest-statement)",
        f"Review {REVIEW} · job {JOB} · owner {OWNER}",
    ]
    assert "Compared at Connect:" in lines and "Recorded, not compared at Connect:" in lines
    text = outcome.output
    for fragment in (
        "zone us-central1-a · assurance google-ak",
        "definition created after review",
        "Offer gcp-snp-4-v2-20261016, policy sha256 " + "b" * 64,
        "artifact digest " + "a" * 64,
    ):
        assert fragment in text
    path.write_bytes(b"{")
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 2
    assert "Trust file refused (trust_file_invalid)" in outcome.output


def test_the_trust_commands_are_in_the_cli():
    from chutes.cli import app

    outcome = CliRunner().invoke(app, ["trust", "--help"])
    assert outcome.exit_code == 0 and "save" in outcome.output and "show" in outcome.output


def test_a_fifo_or_a_symlinked_v2_file_is_refused_without_blocking(saved, tmp_path):
    path, _ = saved
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.classify(fifo)
    assert refused.value.code == "trust_file_unreadable"
    link = tmp_path / "link.json"
    link.symlink_to(path)
    # website_auth's own reader never follows a symlink to a v2 file either.
    with pytest.raises(owner_trust.TrustFileRefusal, match="a symbolic link") as refused:
        auth._own_references(link, "job")
    assert refused.value.code == "trust_file_unreadable"
