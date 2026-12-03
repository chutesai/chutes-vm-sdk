"""GCP SEV-SNP firmware for owner VMs: the vendored endorsement verifier (Google's real bytes
under Google's embedded root), the owner's firmware index, the signed floor, the vCPU match and
refresh (a test PKI signs the way Google does)."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

import pytest

from chutes.entrypoint import owner_vm_firmware as fw
from owner_vm_support import endorsement, gce_pki, install_endorsement

FIXTURES = Path(__file__).parent / "fixtures" / "gce"
JUNE = "0e017d2fba7c4964575fdd8c770061abf07f0753148d030f94e969a2d1fa5a5747ba0ced9174f2d44b5f6663fa2de00f"
NOW = dt.datetime(2026, 10, 19, 12, tzinfo=dt.timezone.utc)
BLOCK = {"project_id": "p", "zones": ["z"], "min_endorsed_at": "2026-01-01T00:00:00Z"}


@pytest.fixture
def index_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    (tmp_path / "owner-vm").mkdir(mode=0o700)
    return fw.firmware_dir()


def root():
    return gce_pki()["root_der"]


def test_googles_real_endorsement_verifies_under_the_embedded_root():
    blob = (FIXTURES / f"{JUNE}.binarypb").read_bytes()
    verified = fw.verify_launch_endorsement(blob, now=NOW)
    assert verified.uefi_sha384 == (
        "a315a017d8815c680574d2d6c7c593685ef8a8565779217dc6f88835425c54ca12633af3c3aa731e1a2fbf55839a3970"
    )
    assert verified.snp.svn == 2 and verified.snp.family_id == fw.GCE_UEFI_FAMILY_ID
    assert verified.snp.measurement(2) == JUNE
    assert verified.timestamp.date() == dt.date(2026, 6, 19)
    # One flipped payload byte no longer verifies.
    tampered = bytearray(blob)
    tampered[40] ^= 1
    with pytest.raises(fw.GceEndorsementError):
        fw.verify_launch_endorsement(bytes(tampered), now=NOW)


def test_the_real_endorsement_indexes_and_displays(index_dir):
    install_endorsement(index_dir, (FIXTURES / f"{JUNE}.binarypb").read_bytes(),
                        "a315a017d8815c680574d2d6c7c593685ef8a8565779217dc6f88835425c54ca12633af3c3aa731e1a2fbf55839a3970")
    index = fw.load_index(now=NOW)
    admission = fw.check_measurement(index, JUNE, 2, BLOCK, now=NOW)
    assert admission.display().startswith("Google firmware a315a017") and admission.display().endswith("endorsed 2026-06-19")
    document = index.document()
    assert document["schema"] == "chutes.gce-firmware-index.v1"
    assert set(document) == {"schema", "root_sha256", "valid_until", "builds"}
    assert set(document["builds"][0]) == {"uefi_sha384", "endorsement_sha256", "signer_not_after", "snp", "tdx", "cfv_sha384"}
    assert document["root_sha256"] == fw.GCE_CC_TCB_ROOT_SHA256


def test_an_endorsed_measurement_is_admitted_for_its_vcpu_count_only(index_dir):
    blob, uefi = endorsement({2: "aa" * 48, 4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    install_endorsement(index_dir, blob, uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    assert fw.check_measurement(index, "BB" * 48, 4, BLOCK, now=NOW).vcpus == 4
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_measurement(index, "bb" * 48, 8, BLOCK, now=NOW)
    assert caught.value.code == "firmware_vcpu_mismatch"
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_measurement(index, "cc" * 48, 4, BLOCK, now=NOW)
    assert caught.value.code == "firmware_unendorsed"


def test_key_1_and_other_families_are_never_indexed(index_dir):
    blob, uefi = endorsement({1: "aa" * 48, 2: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    install_endorsement(index_dir, blob, uefi)
    other, other_uefi = endorsement({2: "cc" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc),
                                    family=b"\x01" * 16)
    install_endorsement(index_dir, other, other_uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    assert not index.admissions("aa" * 48) and not index.admissions("cc" * 48)
    assert index.admissions("bb" * 48)


@pytest.mark.parametrize(
    "block,code",
    [
        ({**BLOCK, "min_endorsed_at": "2026-06-01T00:00:00Z"}, "firmware_below_floor"),
        ({**BLOCK, "min_svn": 3}, "firmware_below_floor"),
        ({"project_id": "p", "zones": ["z"]}, "firmware_below_floor"),
    ],
)
def test_the_signed_floor_refuses_older_endorsed_firmware(index_dir, block, code):
    blob, uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc), svn=2)
    install_endorsement(index_dir, blob, uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_measurement(index, "bb" * 48, 4, block, now=NOW)
    assert caught.value.code == code


def test_the_newest_admissible_build_is_chosen(index_dir):
    old, old_uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2025, 5, 1, tzinfo=dt.timezone.utc))
    new, new_uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    install_endorsement(index_dir, old, old_uefi)
    install_endorsement(index_dir, new, new_uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    assert fw.check_measurement(index, "bb" * 48, 4, BLOCK, now=NOW).build.uefi_sha384 == new_uefi


@pytest.mark.parametrize("problem", ["stray", "misnamed", "symlink", "tampered", "foreign_signer"])
def test_any_bad_entry_refuses_the_whole_index(index_dir, problem):
    blob, uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    path = install_endorsement(index_dir, blob, uefi)
    if problem == "stray":
        (index_dir / "index.json").write_text("{}")
    elif problem == "misnamed":
        path.rename(index_dir / f"{'0' * 96}.binarypb")
    elif problem == "symlink":
        path.rename(index_dir / "elsewhere")
        os.symlink(index_dir / "elsewhere", path)
    elif problem == "tampered":
        data = bytearray(blob)
        data[-5] ^= 1
        path.write_bytes(bytes(data))
    else:
        from cryptography.hazmat.primitives.asymmetric import rsa

        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        forged, forged_uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc),
                                          key=other)
        install_endorsement(index_dir, forged, forged_uefi)
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.load_index(now=NOW, trusted_root_der=root())
    assert caught.value.code == "firmware_index_invalid"


def test_refresh_fetches_verifies_and_writes_only_a_listing_endorsement(index_dir):
    urls = []
    blob, uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))

    def fetch(url, limit):
        urls.append(url)
        assert limit == fw.MAX_ENDORSEMENT_BYTES
        return blob

    index, lines = fw.refresh(["BB" * 48], now=NOW, fetch=fetch, trusted_root_der=root())
    assert urls == [fw.GCE_TCB_INTEGRITY_BASE_URL + "ovmf_x64_csm/sevsnp/" + "bb" * 48 + ".binarypb"]
    assert (index_dir / f"{uefi}.binarypb").read_bytes() == blob
    assert (index_dir / f"{uefi}.binarypb").stat().st_mode & 0o777 == 0o600
    assert index.admissions("bb" * 48) and lines[-1].startswith("index sha256 ")
    # A second refresh (no value) re-fetches the stored build by its measurement.
    urls.clear()
    fw.refresh([], now=NOW, fetch=fetch, trusted_root_der=root())
    assert urls == [fw.GCE_TCB_INTEGRITY_BASE_URL + "ovmf_x64_csm/sevsnp/" + "bb" * 48 + ".binarypb"]


def test_refresh_refuses_an_endorsement_that_does_not_list_the_value_or_verify(index_dir):
    other, _ = endorsement({4: "cc" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.refresh(["bb" * 48], now=NOW, fetch=lambda url, limit: other, trusted_root_der=root())
    assert caught.value.code == "firmware_refresh_failed"
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.refresh(["bb" * 48], now=NOW, fetch=lambda url, limit: b"\x0a\x00", trusted_root_der=root())
    assert caught.value.code == "firmware_refresh_failed"

    def offline(url, limit):
        raise OSError("no network")

    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.refresh(["bb" * 48], now=NOW, fetch=offline, trusted_root_der=root())
    assert caught.value.code == "firmware_refresh_failed"
    assert not index_dir.exists() or not list(index_dir.glob("*.binarypb"))


def test_refresh_drops_a_stored_build_whose_signer_expired(index_dir):
    blob, uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    install_endorsement(index_dir, blob, uefi)
    later = dt.datetime(2032, 1, 1, tzinfo=dt.timezone.utc)  # past the test signer's not_after
    index, lines = fw.refresh([], now=later, fetch=lambda url, limit: blob, trusted_root_der=root())
    assert not index.builds and any(line.startswith("removed ") for line in lines)
