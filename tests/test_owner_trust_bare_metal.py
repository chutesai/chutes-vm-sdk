"""``chutes trust save`` for a bare-metal pool job review and the loader of mode
``bare-metal-receipt-statement``, against a fake website with a test-signed catalog and receipt. No
network, no cosign on PATH."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from bare_metal_support import (
    CHUTE_IMAGE,
    JOB_P1,
    NAME_4,
    NAME_8,
    REVIEW_P1,
    REVIEW_P2,
    b64,
    catalog_manifest,
    install_anchors,
    kit,
    no_cosign_fixture,
    pem,
    pool_record,
    selector,
    trust_document,
    write_file,
)
from chutes.entrypoint import owner_trust
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import (  # noqa: F401 - attest_fixture is a fixture
    OWNER,
    FakeResponse,
    attest_fixture,
    fake_session,
)

TOKEN = "cwc_" + "t" * 43


class PoolWebsite:
    """The website's two trust operations for a pool job review, behind the real client."""

    def __init__(self, monkeypatch, tmp_path, receipt_kit=None):
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        root_path = tmp_path / "publisher.pem"
        root_path.write_text(pem(self.root.public_key()))
        self.publisher_pem = root_path.read_bytes()
        original = auth._profile
        monkeypatch.setattr(auth, "_profile", lambda name: {**original(name), "publisher": root_path})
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
        self.kit = receipt_kit or kit()
        self.anchors_path = install_anchors(monkeypatch, tmp_path, self.kit)
        self.receipt = self.kit.receipt()
        self.receipts = None  # None: [self.receipt]
        self.record = pool_record(self.receipt)
        self.entries = None  # None: the default catalog
        self.extra_answer = {}
        self.trust_answer = None
        self.saved_answer = None
        self.requests = []

    def entry(self, vcpus=4, *, manifest=None, chosen=None, key=None, signature=None):
        manifest = manifest if manifest is not None else catalog_manifest(vcpus)
        key = key or self.manifest_key
        return {
            "selector": chosen or selector(vcpus),
            "manifest": b64(manifest),
            "manifest_signature": signature or b64(key.sign(manifest)),
            "manifest_key": pem(key.public_key()),
        }

    def default_entries(self):
        """The 15-entry catalog's relevant shapes: the release's 8- and 4-vCPU entries, a 1.13.x
        bare-metal entry (another image), a GCP job entry, a TDX entry, a VM entry and an entry
        whose manifest signature does not verify."""
        old = json.loads(catalog_manifest(4))
        old.update(
            image_sha256="1" * 64,
            image="chutes-cpu-snp-cpu-baremetal-snp-genoa-1.13.4-4vcpu",
            image_version="1.13.4-snp-4vcpu",
            measurement_name="cpu-baremetal-snp-genoa-1.13.4-4vcpu",
        )
        gcp = {
            "runtime": "job",
            "tee_type": "sev-snp",
            "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0-4vcpu",
            "image_version": "1.14.0-snp-4vcpu",
        }
        gcp_manifest = json.dumps(
            {"image": gcp["image"], "image_version": gcp["image_version"], "tee_type": "sev-snp",
             "provider": "gcp"}
        ).encode()
        tdx = {
            "runtime": "job",
            "tee_type": "tdx",
            "image": "chutes-cpu-tee-1.14.0-4vcpu",
            "image_version": "1.14.0-tdx-4vcpu",
        }
        tdx_manifest = json.dumps(
            {"image": tdx["image"], "image_version": tdx["image_version"], "tee_type": "tdx",
             "provider": "bare-metal"}
        ).encode()
        forged = self.entry(2, signature=b64(self.manifest_key.sign(b"other bytes")))
        return [
            self.entry(8),
            self.entry(4),
            self.entry(
                manifest=json.dumps(old, sort_keys=True).encode(),
                chosen={"runtime": "job", "tee_type": "sev-snp", "image": old["image"],
                        "image_version": old["image_version"]},
            ),
            self.entry(manifest=gcp_manifest, chosen=gcp),
            self.entry(manifest=tdx_manifest, chosen=tdx),
            {
                "selector": {"runtime": "vm", "tee_type": "sev-snp", "artifact_id": "a",
                             "vcpus": 4, "memory_mib": 4096},
                "manifest": b64(b"{}"),
                "manifest_signature": b64(b"x"),
                "manifest_key": "k",
            },
            forged,
        ]

    def envelope(self):
        now = time.time()
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": self.entries if self.entries is not None else self.default_entries(),
        }
        raw = json.dumps(catalog).encode()
        return {"payload": b64(raw), "signature": b64(self.root.sign(raw))}

    def answer(self, body):
        return {
            "schema": "chutes.pool-job-trust-answer.v1",
            "review_id": body["review_id"],
            "record": copy.deepcopy(self.record),
            "trust_catalog": self.envelope(),
            "receipts": copy.deepcopy(self.receipts if self.receipts is not None else [self.receipt]),
            **self.extra_answer,
        }

    def handle(self, url, body):
        operation = url.rsplit("/", 1)[1]
        self.requests.append((operation, copy.deepcopy(body)))
        if operation == "trust":
            if self.trust_answer is not None:
                return self.trust_answer(body)
            return FakeResponse(200, self.answer(body))
        assert operation == "trust-saved", operation
        if self.saved_answer is not None:
            return self.saved_answer(body)
        return FakeResponse(
            200,
            {"schema": "chutes.gcp-deploy-trust-saved.v1", "review_id": body["review_id"],
             "saved_at": 1792250010.0},
        )

    def save(self, review=REVIEW_P1):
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
        return self.trust_dir / f"{JOB_P1}.json"


@pytest.fixture
def website(monkeypatch, tmp_path, attest, no_cosign):
    return PoolWebsite(monkeypatch, tmp_path)


def _refused(outcome, code):
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(f"Trust file refused ({code}): "), outcome.output


# --- save --------------------------------------------------------------------------------------


def test_the_genuine_package_anchors_refuse_a_receipt_of_test_keys(website, monkeypatch):
    from chutes.entrypoint import receipt_anchors

    genuine = Path(receipt_anchors.__file__).with_name("vms-receipt-anchors.json")
    monkeypatch.setattr(receipt_anchors, "anchors_path", lambda profile: genuine)
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert "does not verify under this site's receipt keys built into this client" in outcome.output
    assert "receipt_envelope_signature" in outcome.output
    assert not website.path.exists() and website.operations() == ["trust"]


@pytest.mark.usefixtures("no_cosign")
def test_a_google_cloud_save_needs_no_cosign(monkeypatch, tmp_path):
    """The Google Cloud save works with no cosign on PATH and starts no subprocess."""
    from test_owner_trust import JOB, Website

    gcp = Website(monkeypatch, tmp_path)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("a subprocess was started"))
    outcome = gcp.save()
    assert outcome.exit_code == 0, outcome.output
    trust = owner_trust.load(gcp.trust_dir / f"{JOB}.json")
    assert trust.mode == "gcp-manifest-statement" and not trust.bare_metal
    assert trust.value["anchors"] is None


# --- the loader ---------------------------------------------------------------------------------


@pytest.fixture
def saved(website):
    """A bare-metal trust file of the kit's receipt, written as ``chutes trust save`` writes one."""
    write_file(website.path, trust_document(website.kit, publisher=website.manifest_key))
    return website.path, json.loads(website.path.read_bytes())


def _write(path, value):
    path.write_bytes(json.dumps(value).encode())
    os.chmod(path, 0o600)


def _invalid(path, value, match=None):
    _write(path, value)
    with pytest.raises(owner_trust.TrustFileRefusal, match=match) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_invalid", refused.value
    return refused.value


BM_BLOCKS = (
    "saved",
    "review",
    "workload",
    "platform",
    "manifest",
    "manifest.catalog",
    "manifest.entries.0",
    "manifest.entries.0.selector",
    "anchors",
    "anchors.source",
    "anchors.policy",
    "anchors.provenance_public_key",
    "anchors.receipts.0",
    "top",
)


def _target(value, block):
    target = value
    if block != "top":
        for name in block.split("."):
            target = target[int(name)] if name.isdigit() else target[name]
    return target


@pytest.mark.parametrize("block", BM_BLOCKS)
@pytest.mark.parametrize("change", ["extra", "missing"])
def test_every_bare_metal_block_is_a_closed_key_set(saved, block, change):
    path, value = saved
    target = _target(value, block)
    if change == "extra":
        target["extra"] = 1
    else:
        target.pop(sorted(target)[0])
    _invalid(path, value)


def _set(value, dotted, item):
    *parents, name = dotted.split(".")
    target = value
    for parent in parents:
        target = target[int(parent)] if parent.isdigit() else target[parent]
    if name.isdigit():
        target[int(name)] = item
    else:
        target[name] = item


LOADER_RULES = {
    "instance_policy not null": ("instance_policy", {"provider": "bare-metal"}, "instance_policy"),
    "provider gcp": ("platform.provider", "gcp", "platform.provider"),
    "deployment model not bare metal's": ("platform.deployment_model", "model-a", "deployment_model"),
    "tee tdx": ("platform.tee_type", "tdx", "platform.tee_type"),
    "duplicate measurement names": ("platform.measurement_names", [NAME_4, NAME_4], "distinct"),
    "a measurement name without its entry": (
        "platform.measurement_names",
        [NAME_4, NAME_8, "cpu-baremetal-snp-genoa-1.14.0-2vcpu"],
        "exactly once",
    ),
    "a manifest of another image": (
        "manifest.entries.0.manifest_b64",
        b64(catalog_manifest(4, image_sha256="7" * 64)),
        "image_sha256",
    ),
    "a GCP manifest": (
        "manifest.entries.0.manifest_b64",
        b64(catalog_manifest(4, provider="gcp")),
        "provider",
    ),
    "a manifest of another measurement": (
        "manifest.entries.0.manifest_b64",
        b64(catalog_manifest(4, measurement_name="cpu-baremetal-snp-genoa-1.14.0-2vcpu")),
        "measurement_name",
    ),
    "a manifest that is not JSON": (
        "manifest.entries.0.manifest_b64",
        b64(b"{not json"),
        "JSON manifest",
    ),
    "a TDX selector": ("manifest.entries.0.selector.tee_type", "tdx", "selector.tee_type"),
    "no entries": ("manifest.entries", [], "1 to 8"),
    "a transparency checkpoint": (
        "anchors.transparency_checkpoint",
        {"log_index": 1},
        "transparency_checkpoint",
    ),
    "receipt ids that are not the receipts'": ("anchors.receipt_ids", ["e" * 64], "receipts' ids"),
    "no receipt": ("anchors.receipts", [], "exactly one receipt"),
    "a policy flag that is not a boolean": ("anchors.policy.require_reproduced", 0, "true or false"),
    "an anchors source that is not a digest": (
        "anchors.source.anchors_sha256",
        "x",
        "anchors_sha256",
    ),
    "a receipt key without a key id": ("anchors.receipt_public_keys.0.key_id", "", "key_id"),
    "a review id that is not canonical": ("review.review_id", REVIEW_P1.upper(), "review_id"),
}


@pytest.mark.parametrize("name", sorted(LOADER_RULES))
def test_each_bare_metal_loader_rule(saved, name):
    path, value = saved
    dotted, item, match = LOADER_RULES[name]
    _set(value, dotted, item)
    _invalid(path, value, match)


def test_the_receipt_is_content_addressed_at_load(saved):
    """A field of the saved receipt document's ``l0`` block edited, its id kept: the loader
    refuses (receipt_id != sha256(canonical(document))) before any request."""
    path, value = saved
    value["anchors"]["receipts"][0]["document"]["l0"]["generation"] = 18
    _invalid(path, value, r"sha256\(canonical\(document\)\)")


def test_duplicate_selectors_and_too_many_entries_are_refused(saved):
    path, value = saved
    entries = value["manifest"]["entries"]
    duplicate = copy.deepcopy(value)
    duplicate["manifest"]["entries"][1]["selector"] = copy.deepcopy(entries[0]["selector"])
    _invalid(path, duplicate, "distinct selectors")
    many = copy.deepcopy(value)
    many["manifest"]["entries"] = entries * 5
    _invalid(path, many, "1 to 8")


def test_a_job_id_not_derived_from_owner_and_review_is_invalid(saved):
    path, value = saved
    value["review"]["review_id"] = REVIEW_P2
    _invalid(path, value, r"uuid5\(owner, review_id\)")


def test_an_envelope_signature_edit_passes_the_loader(saved):
    """The envelope's signature zeroed (document and id unchanged): structural, so the loader
    passes it on; the receipt row refuses it at Connect."""
    path, value = saved
    value["anchors"]["receipts"][0]["receipt_signature"]["signature"] = base64.b64encode(
        bytes(64)
    ).decode()
    _write(path, value)
    assert owner_trust.load(path).bare_metal


def test_gcp_files_still_load_and_a_gcp_only_reader_refuses_the_mode(saved, monkeypatch, tmp_path):
    from runtime_statement_support import MANIFEST_BYTES, trust_document as gcp_document, write_trust

    gcp_path = tmp_path / "gcp.json"
    write_trust(
        gcp_path,
        gcp_document(manifest=MANIFEST_BYTES, publisher=ed25519.Ed25519PrivateKey.generate()),
    )
    assert owner_trust.load(gcp_path).mode == "gcp-manifest-statement"
    path, _ = saved
    # A reader of mode gcp-manifest-statement only refuses this file's mode with its fixed text,
    # before reading its blocks.
    monkeypatch.setattr(owner_trust, "MODES", (owner_trust.MODE,))
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        owner_trust.load(path)
    assert refused.value.code == "trust_file_mode_unsupported"
    assert refused.value.text == (
        "This client checks trust files of mode gcp-manifest-statement only, not "
        "bare-metal-receipt-statement. Install the current program client."
    )
    assert owner_trust.load(gcp_path).mode == "gcp-manifest-statement"


def test_a_written_bare_metal_document_loads_and_classifies(tmp_path):
    publisher = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "trust" / f"{JOB_P1}.json"
    write_file(path, trust_document(kit(), publisher=publisher))
    trust = owner_trust.classify(path)
    assert isinstance(trust, owner_trust.OwnerTrust) and trust.bare_metal
    assert [entry[0] for entry in trust.manifest_entries()] == [selector(4), selector(8)]
    assert auth._own_references(path, "job").bare_metal
    gcp = owner_trust.OwnerTrust(path, b"", {"mode": "gcp-manifest-statement"})
    with pytest.raises(ValueError, match="one manifest"):
        gcp.manifest_entries()


# --- show --------------------------------------------------------------------------------------


def test_show_prints_the_bare_metal_pins_and_provenance(saved, website):
    from chutes.cli import app

    path, value = saved
    raw = path.read_bytes()
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    assert lines[:5] == [
        f"Trust file: {path}",
        f"sha256: {hashlib.sha256(raw).hexdigest()}",
        "Schema: chutes.owner-trust.v2 (mode bare-metal-receipt-statement)",
        f"Review {REVIEW_P1} · job {JOB_P1} · owner {OWNER}",
        "Compared at Connect:",
    ]
    text = outcome.output
    for fragment in (
        "bare metal AMD SEV-SNP (this site's pool, host not pinned)",
        f"measurements {NAME_4}, {NAME_8}",
        f"Release receipt: {website.receipt['receipt_id']}",
        "Policy: waivers: no transparency log; measurements predicted, not hardware-captured; "
        "image not independently reproduced; development build accepted",
        f"image sha256 {CHUTE_IMAGE}",
        "Recorded, not compared at Connect:",
        "Anchors copied from the client's file sha256 "
        + value["anchors"]["source"]["anchors_sha256"],
    ):
        assert fragment in text, fragment
    assert sum(line.startswith("  Base image: ") for line in lines) == 2
