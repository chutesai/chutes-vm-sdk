"""``chutes trust save`` and the loader of mode ``bare-metal-receipt-statement`` for a bare-metal
TDX pool job review, mirroring ``test_owner_trust_bare_metal`` (SEV-SNP): a kept entry's MRTD and
RTMR0-3 must equal the receipt pin's, verified by chutes-attest's real ``verify_receipt``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from bare_metal_support import ( # noqa: F401 - no_cosign_fixture is a fixture
    JOB_P1,
    b64,
    catalog_manifest,
    no_cosign_fixture,
    pem,
    selector,
    write_file,
)
from bare_metal_tdx_support import (
    TDX_CHUTE_IMAGE,
    TDX_NAME_4,
    TDX_NAME_8,
    TdxReceiptKit,
    quote_registers,
    tdx_catalog_manifest,
    tdx_kit,
    tdx_name,
    tdx_pool_record,
    tdx_selector,
    tdx_trust_document,
)
from chutes.entrypoint import owner_trust
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import attest_fixture  # noqa: F401 - attest_fixture is a fixture
from test_owner_trust_bare_metal import (
    BM_BLOCKS,
    PoolWebsite,
    _invalid,
    _refused,
    _set,
    _target,
)


class TdxPoolWebsite(PoolWebsite):
    """``PoolWebsite`` for a TDX pool review: the TDX kit's receipt and anchors, a TDX pool
    record, and TDX catalog entries."""

    def __init__(self, monkeypatch, tmp_path, receipt_kit=None):
        super().__init__(monkeypatch, tmp_path, receipt_kit or tdx_kit())
        self.record = tdx_pool_record(self.receipt)

    def entry(self, vcpus=4, *, manifest=None, chosen=None, key=None, signature=None):
        manifest = manifest if manifest is not None else tdx_catalog_manifest(vcpus)
        key = key or self.manifest_key
        return {
            "selector": chosen or tdx_selector(vcpus),
            "manifest": b64(manifest),
            "manifest_signature": signature or b64(key.sign(manifest)),
            "manifest_key": pem(key.public_key()),
        }

    def snp_entry(self, vcpus):
        manifest = catalog_manifest(vcpus)
        return {
            "selector": selector(vcpus),
            "manifest": b64(manifest),
            "manifest_signature": b64(self.manifest_key.sign(manifest)),
            "manifest_key": pem(self.manifest_key.public_key()),
        }

    def default_entries(self):
        """The release's 8- and 4-vCPU TDX entries, the SEV-SNP pool's two, a TDX entry of
        another image, a GCP TDX job entry, a VM entry and an entry whose signature fails."""
        old = json.loads(tdx_catalog_manifest(4))
        old.update(
            image_sha256="1" * 64,
            image="chutes-cpu-tdx-cpu-baremetal-tdx-1.13.4-4vcpu",
            image_version="1.13.4-tdx-4vcpu",
            measurement_name="cpu-baremetal-tdx-1.13.4-4vcpu",
        )
        gcp = {
            "runtime": "job",
            "tee_type": "tdx",
            "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0+deploy-4vcpu",
            "image_version": "1.14.0+deploy-tdx-4vcpu",
        }
        gcp_manifest = json.dumps(
            {"image": gcp["image"], "image_version": gcp["image_version"], "tee_type": "tdx",
             "provider": "gcp", "image_sha256": TDX_CHUTE_IMAGE, "measurement_name": TDX_NAME_4,
             "measurements": quote_registers(TDX_NAME_4)}
        ).encode()
        forged = self.entry(2, signature=b64(self.manifest_key.sign(b"other bytes")))
        return [
            self.entry(8),
            self.entry(4),
            self.snp_entry(8),
            self.snp_entry(4),
            self.entry(
                manifest=json.dumps(old, sort_keys=True).encode(),
                chosen={"runtime": "job", "tee_type": "tdx", "image": old["image"],
                        "image_version": old["image_version"]},
            ),
            self.entry(manifest=gcp_manifest, chosen=gcp),
            {
                "selector": {"runtime": "vm", "tee_type": "tdx", "artifact_id": "a",
                             "vcpus": 2, "memory_mib": 8192},
                "manifest": b64(b"{}"),
                "manifest_signature": b64(b"x"),
                "manifest_key": "k",
            },
            forged,
        ]


@pytest.fixture
def website(monkeypatch, tmp_path, attest, no_cosign):
    return TdxPoolWebsite(monkeypatch, tmp_path)


# --- save --------------------------------------------------------------------------------------


def test_the_genuine_package_anchors_refuse_a_tdx_receipt_of_test_keys(website, monkeypatch):
    from chutes.entrypoint import receipt_anchors

    genuine = Path(receipt_anchors.__file__).with_name("vms-receipt-anchors.json")
    monkeypatch.setattr(receipt_anchors, "anchors_path", lambda profile: genuine)
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert "receipt_envelope_signature" in outcome.output
    assert not website.path.exists()


# --- the loader --------------------------------------------------------------------------------


@pytest.fixture
def saved(website):
    """A TDX bare-metal trust file of the kit's receipt, written as ``chutes trust save`` writes
    one."""
    write_file(website.path, tdx_trust_document(website.kit, publisher=website.manifest_key))
    return website.path, json.loads(website.path.read_bytes())


@pytest.mark.parametrize("block", BM_BLOCKS)
@pytest.mark.parametrize("change", ["extra", "missing"])
def test_every_tdx_bare_metal_block_is_a_closed_key_set(saved, block, change):
    path, value = saved
    target = _target(value, block)
    if change == "extra":
        target["extra"] = 1
    else:
        target.pop(sorted(target)[0])
    _invalid(path, value)


TDX_LOADER_RULES = {
    "tee sev-snp on a TDX file": ("platform.tee_type", "sev-snp", "platform.tee_type"),
    "an unknown tee": ("platform.tee_type", "sev-es", "platform.tee_type must be one of"),
    "an SEV-SNP selector": ("manifest.entries.0.selector.tee_type", "sev-snp", "selector.tee_type"),
    "an SEV-SNP manifest": (
        "manifest.entries.0.manifest_b64",
        b64(catalog_manifest(4, image_sha256=TDX_CHUTE_IMAGE, measurement_name=TDX_NAME_4)),
        "tee_type is not tdx",
    ),
    "a manifest of another image": (
        "manifest.entries.0.manifest_b64",
        b64(tdx_catalog_manifest(4, image_sha256="7" * 64)),
        "image_sha256",
    ),
    "a GCP manifest": (
        "manifest.entries.0.manifest_b64",
        b64(tdx_catalog_manifest(4, provider="gcp")),
        "provider",
    ),
    "a manifest of another measurement": (
        "manifest.entries.0.manifest_b64",
        b64(tdx_catalog_manifest(4, measurement_name=tdx_name(2))),
        "measurement_name",
    ),
}


@pytest.mark.parametrize("name", sorted(TDX_LOADER_RULES))
def test_each_tdx_bare_metal_loader_rule(saved, name):
    path, value = saved
    dotted, item, match = TDX_LOADER_RULES[name]
    _set(value, dotted, item)
    _invalid(path, value, match)


def test_a_tdx_receipt_is_content_addressed_at_load(saved):
    path, value = saved
    value["anchors"]["receipts"][0]["document"]["expected_measurements"][0]["mrtd"] = "F" * 96
    _invalid(path, value, r"sha256\(canonical\(document\)\)")


def test_a_written_tdx_document_loads_and_classifies(tmp_path):
    publisher = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "trust" / f"{JOB_P1}.json"
    write_file(path, tdx_trust_document(tdx_kit(), publisher=publisher))
    trust = owner_trust.classify(path)
    assert isinstance(trust, owner_trust.OwnerTrust) and trust.bare_metal
    assert trust.tee_type == "tdx"
    assert [entry[0] for entry in trust.manifest_entries()] == [tdx_selector(4), tdx_selector(8)]
    assert auth._own_references(path, "job").bare_metal


def test_show_prints_the_tdx_pins_and_provenance(saved, website):
    from chutes.cli import app

    path, value = saved
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 0, outcome.output
    text = outcome.output
    for fragment in (
        "bare metal Intel TDX (this site's pool, host not pinned)",
        f"measurements {TDX_NAME_4}, {TDX_NAME_8}",
        f"Release receipt: {website.receipt['receipt_id']}",
        f"image sha256 {TDX_CHUTE_IMAGE}",
    ):
        assert fragment in text, fragment
