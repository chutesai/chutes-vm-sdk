"""The GCP container firmware floor: the signed block, the floor (never lowered by the catalog),
admission through the owner's firmware index, the firmware-field substitution, the current-catalog
raise and Connect's hook.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import secrets
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.entrypoint import container_firmware as cf
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import website_auth as auth
from owner_vm_support import GCE_FAMILY, PSS32, field, gce_pki, synthetic_tdvf
from runtime_statement_support import attest_fixture  # noqa: F401 - registers the attest fixture

FIXTURES = Path(__file__).parent / "fixtures" / "gce"
NOW = dt.datetime(2026, 11, 2, 12, tzinfo=dt.timezone.utc)
AUGUST = dt.datetime(2026, 8, 28, 12, 54, tzinfo=dt.timezone.utc)
NEW_CL = 972529506  # abd40f8b
SNP_FLOOR = 934695515  # a315a017
TDX_FLOOR = 957008435  # 624ac419
ABD40F8B = "abd40f8b110602404abcf39cbf215fc0897587c92194f4d7b692754d5459ae112265df306e7f08b32657cdf5a28b96d8"
ABD_4VCPU = "9fc6d42b3005958a32056a75f2ecf1d28a5b9f2a3b5b93a9eb7a67e10be295c235f74fd6c4ab3522b9a588740708b8cf"
A315_4VCPU = "21199b36f500cc26a5d26c92c699fe2820ce217458bf219be18efd761f636b4145fdecbd7249c4b566797b4afd339546"
PCRS = {str(index): f"{index:02X}" * 32 for index in (4, 7, 8, 9)}
KEY_ID = "fca9da33c0b4057df4559b686122f2332e86e05d1dadc2949a17cc163d76808a"


def template(byte: int, profile="tdx-c3-standard-4") -> dict:
    return {"profile_id": profile, "profile_sha256": "ab" * 32, "before_cfv": f"{byte:02X}" * 48,
            "after_cfv": [f"{byte + 1:02X}" * 48, f"{byte + 2:02X}" * 48]}


BASE, ACPI3 = template(0x11), template(0x21, "tdx-c3-standard-4-acpi3")


def snp_document(*, floor_changes=None, vcpus=4, pin_vcpus=4, pcrs=None) -> dict:
    floor = {"schema": cf.FLOOR_SCHEMA, "min_cl_spec": SNP_FLOOR, "min_svn": 2, "denied_builds": [],
             "reference_uefi_sha384": "a315a017" + "0" * 88, "vcpus": vcpus}
    floor.update(floor_changes or {})
    return {
        "schema_version": 1, "image": f"chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0+vms1-{vcpus}vcpu",
        "image_version": "1.14.0+vms1-snp-4vcpu", "provider": "gcp", "tee_type": "sev-snp",
        "measurement_name": f"cpu-gcp-snp-milan-1.14.0+vms1-{vcpus}vcpu", "image_sha256": "66" * 32,
        "snp": {"measurement": A315_4VCPU.upper(), "policy": 196608, "processor_model": "Milan",
                "min_tcb": {"bootloader": 4, "microcode": 222, "snp": 29, "tee": 0}, "expected_vmpl": 0,
                "id_key_digest": None, "vtpm_pcrs": dict(pcrs or PCRS),
                "vtpm_security_flags": {"2": True, "3": False, "4": False, "5": False}},
        "exact_pin": {"gcp_firmware": {"acceptance": "endorsed", "min_svn": 2, "vcpus": pin_vcpus,
                                       "reference_svn": 2}},
        cf.FLOOR_KEY: floor,
    }


def tdx_document(*, templates=(BASE, ACPI3), floor_changes=None) -> dict:
    floor = {"schema": cf.FLOOR_SCHEMA, "min_cl_spec": TDX_FLOOR, "min_svn": 2, "denied_builds": [],
             "reference_uefi_sha384": "624ac419" + "0" * 88, "rtmr0_template": templates[0]}
    if len(templates) > 1:
        floor["rtmr0_alternatives"] = list(templates[1:])
    floor.update(floor_changes or {})
    return {
        "schema_version": 1, "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0+vms1-4vcpu",
        "image_version": "1.14.0+vms1-tdx-4vcpu", "provider": "gcp", "tee_type": "tdx",
        "measurement_name": "cpu-gcp-tdx-1.14.0+vms1-4vcpu", "image_sha256": "83" * 32,
        "measurements": {"mrtd": "F2" * 48, "rtmr0": "E9" * 48, "rtmr0_alternatives": ["10" * 48],
                         "rtmr1": "9E" * 48, "rtmr2": "26" * 48, "rtmr3": "91" * 48,
                         "td_identity": {"mr_owner_binding": "model-a-identity"}},
        "gcp_tdx": {"identity_key_ids": [KEY_ID]},
        "exact_pin": {"gcp_firmware": {"acceptance": "endorsed", "min_svn": 2},
                      "gcp_rtmr0_template": templates[0], "gcp_rtmr0_alternatives": list(templates[1:])},
        cf.FLOOR_KEY: floor,
    }


def snp_blob(measurements: dict, *, when=AUGUST, cl_spec=NEW_CL, svn=2, uefi=None) -> tuple[bytes, str]:
    pki = gce_pki()
    uefi = uefi or secrets.token_bytes(48)
    entries = b"".join(field(2, 2, field(1, 0, vcpus) + field(2, 2, bytes.fromhex(value)))
                       for vcpus, value in sorted(measurements.items()))
    snp = field(1, 0, svn) + entries + field(3, 2, GCE_FAMILY) + field(4, 2, b"\x11" * 16) + field(5, 0, 0x70000)
    golden = (field(1, 2, field(1, 0, int(when.timestamp()))) + (field(2, 0, cl_spec) if cl_spec else b"")
              + (b"" if cl_spec else field(3, 2, b"\x01" * 20))
              + field(4, 2, pki["signer_der"]) + field(5, 2, uefi) + field(7, 2, snp))
    signature = pki["signer_key"].sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), uefi.hex()


def tdx_blob(mrtds, *, binary, when=AUGUST, cl_spec=NEW_CL, svn=2) -> tuple[bytes, str]:
    pki = gce_pki()
    uefi = hashlib.sha384(binary).digest()
    entries = b"".join(field(2, 2, (field(1, 0, gib) if gib else b"") + (field(2, 0, 1) if early else b"")
                             + field(3, 2, bytes.fromhex(value))) for gib, early, value in mrtds)
    golden = (field(1, 2, field(1, 0, int(when.timestamp()))) + field(2, 0, cl_spec)
              + field(4, 2, pki["signer_der"]) + field(5, 2, uefi) + field(8, 2, field(1, 0, svn) + entries))
    signature = pki["signer_key"].sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), uefi.hex()


@pytest.fixture
def index_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    (tmp_path / "owner-vm").mkdir(mode=0o700)
    return fw.firmware_dir()


@pytest.fixture
def test_root(monkeypatch):
    """The test PKI as the embedded root (the code under test passes no root)."""
    monkeypatch.setattr(fw, "GCE_CC_TCB_ROOT_DER", gce_pki()["root_der"])


class Bucket:
    """Google's bucket: object path -> bytes (missing: 404, as urllib raises it)."""

    def __init__(self):
        self.objects, self.calls = {}, []

    def __call__(self, url, max_bytes):
        self.calls.append(url)
        name = url.removeprefix(fw.GCE_TCB_INTEGRITY_BASE_URL)
        if name not in self.objects:
            raise OSError("HTTP Error 404: Not Found")
        return self.objects[name]

    def snp(self, value, blob):
        self.objects[fw.gce_endorsement_object_name("sev-snp", value)] = blob

    def tdx(self, mrtd, blob, binary):
        self.objects[fw.gce_endorsement_object_name("tdx", mrtd)] = blob
        self.objects[fw.gce_firmware_binary_object_name(hashlib.sha384(binary).hexdigest())] = binary


# --- the block ---------------------------------------------------------------------------------------


def test_a_snp_and_a_tdx_block_parse():
    floor = cf.parse_floor(snp_document())
    assert (floor.tee, floor.min_cl_spec, floor.min_svn, floor.vcpus) == ("sev-snp", SNP_FLOOR, 2, 4)
    tdx = cf.parse_floor(tdx_document())
    assert tdx.tee == "tdx" and tdx.templates == (BASE, ACPI3) and tdx.vcpus is None
    assert cf.parse_floor({k: v for k, v in snp_document().items() if k != cf.FLOOR_KEY}) is None


@pytest.mark.parametrize("change, text", [
    (lambda d: d[cf.FLOOR_KEY].pop("denied_builds"), "carries exactly"),
    (lambda d: d[cf.FLOOR_KEY].update(extra=1), "carries exactly"),
    (lambda d: d[cf.FLOOR_KEY].update(schema="v2"), "schema"),
    (lambda d: d[cf.FLOOR_KEY].update(min_cl_spec=0), "min_cl_spec"),
    (lambda d: d[cf.FLOOR_KEY].update(min_cl_spec="1"), "min_cl_spec"),
    (lambda d: d[cf.FLOOR_KEY].update(min_svn=1), "min_svn"),
    (lambda d: d[cf.FLOOR_KEY].update(denied_builds=["AB" * 48]), "denied_builds"),
    (lambda d: d[cf.FLOOR_KEY].update(denied_builds=["ab" * 48] * 2), "denied_builds"),
    (lambda d: d[cf.FLOOR_KEY].update(reference_uefi_sha384="xx"), "reference_uefi_sha384"),
    (lambda d: d[cf.FLOOR_KEY].update(vcpus=8), "vCPU count"),
    (lambda d: d["exact_pin"]["gcp_firmware"].update(vcpus=8), "vCPU count"),
    (lambda d: d["exact_pin"]["gcp_firmware"].update(acceptance="exact"), "endorsed"),
    (lambda d: d.update(provider="bare-metal"), "provider gcp"),
    (lambda d: d.update(gpu={"count": 1}), "GPU"),
    (lambda d: d.update({cf.FLOOR_KEY: []}), "not an object"),
])
def test_a_malformed_snp_block_is_refused(change, text):
    document = snp_document()
    change(document)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.parse_floor(document)
    assert caught.value.code == "firmware_floor_invalid" and text in caught.value.text


@pytest.mark.parametrize("change, text", [
    (lambda d: d[cf.FLOOR_KEY].update(rtmr0_template={**BASE, "after_cfv": []}), "RTMR0 template"),
    (lambda d: d[cf.FLOOR_KEY].update(rtmr0_alternatives=[]), "1 to 8"),
    (lambda d: d[cf.FLOOR_KEY].update(rtmr0_alternatives=[BASE]), "repeats"),
    (lambda d: d[cf.FLOOR_KEY].update(vcpus=4), "carries exactly"),
    (lambda d: d["exact_pin"].update(gcp_rtmr0_alternatives=[]), "served pin"),
])
def test_a_malformed_tdx_block_is_refused(change, text):
    document = tdx_document()
    change(document)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.parse_floor(document)
    assert text in caught.value.text


# --- the floor ---------------------------------------------------------------------------------------


def build(**changes):
    values = {"uefi_sha384": "cd" * 48, "svn": 2, "cl_spec": NEW_CL, "endorsed_at": AUGUST}
    values.update(changes)
    return SimpleNamespace(**values)


def test_the_floor_is_keyed_on_the_changelist_with_code_floors():
    floor = cf.parse_floor(snp_document())
    assert floor.refusal(build()) is None
    assert floor.refusal(build(cl_spec=SNP_FLOOR - 1)) == "firmware_below_floor"
    assert floor.refusal(build(cl_spec=0)) == "firmware_below_floor"
    assert floor.refusal(build(svn=1)) == "firmware_below_floor"
    # a re-endorsement's fresh signing time does not lift an old changelist
    assert floor.refusal(build(cl_spec=919307640, endorsed_at=NOW)) == "firmware_below_floor"
    low = cf.parse_floor(snp_document(floor_changes={"min_cl_spec": 1}))
    assert low.refusal(build(cl_spec=882812715)) == "firmware_below_floor"  # March, under the code floor
    assert low.refusal(build(endorsed_at=dt.datetime(2026, 3, 1, tzinfo=dt.timezone.utc))) == "firmware_below_floor"
    denied = cf.parse_floor(snp_document(floor_changes={"denied_builds": ["cd" * 48]}))
    assert denied.refusal(build()) == "firmware_denied"


def test_the_current_catalog_only_raises_the_floor():
    """The larger changelist and SVN, the union of denied builds; nothing is lowered and the
    vCPU count and templates stay the trust file's."""
    trust = cf.parse_floor(snp_document(floor_changes={"denied_builds": ["aa" * 48]}))
    lower = cf.parse_floor(snp_document(floor_changes={"min_cl_spec": 1, "denied_builds": ["bb" * 48]}))
    effective = cf.effective_floor(trust, lower)
    assert effective.min_cl_spec == SNP_FLOOR and effective.min_svn == 2
    assert effective.denied_builds == {"aa" * 48, "bb" * 48}
    higher = cf.parse_floor(snp_document(floor_changes={"min_cl_spec": NEW_CL + 1, "min_svn": 3}))
    effective = cf.effective_floor(trust, higher)
    assert (effective.min_cl_spec, effective.min_svn, effective.vcpus) == (NEW_CL + 1, 3, 4)
    assert cf.effective_floor(trust, None) is None
    with pytest.raises(cf.ContainerFirmwareRefusal):
        cf.effective_floor(trust, cf.parse_floor(tdx_document()))


# --- the current catalog -----------------------------------------------------------------------------


class Catalog:
    def __init__(self, tmp_path, monkeypatch):
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        self.public = self.root.public_key().public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo)

    def entry(self, document, selector, **changes):
        raw = json.dumps(document, sort_keys=True).encode()
        entry = {"selector": selector, "manifest": base64.b64encode(raw).decode(),
                 "manifest_signature": base64.b64encode(self.manifest_key.sign(raw)).decode(),
                 "manifest_key": self.manifest_key.public_key().public_bytes(
                     serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
        entry.update(changes)
        return entry

    def envelope(self, entries, **changes):
        now = time.time()
        catalog = {"schema": "chutes.connection-trust-catalog.v1", "environment": "vms",
                   "audience": auth.SITES["vms"], "issued_at": now - 10, "expires_at": now + 600,
                   "entries": entries, **changes}
        raw = json.dumps(catalog).encode()
        return {"payload": base64.b64encode(raw).decode(), "signature": base64.b64encode(self.root.sign(raw)).decode()}


def selector_of(document):
    return {"runtime": "job", "tee_type": document["tee_type"], "image": document["image"],
            "image_version": document["image_version"]}


def test_the_current_entry_floor_is_read_from_the_verified_catalog(tmp_path, monkeypatch):
    catalog = Catalog(tmp_path, monkeypatch)
    document = snp_document(floor_changes={"min_cl_spec": NEW_CL})
    selector = selector_of(document)
    envelope = catalog.envelope([catalog.entry(document, selector)])
    floor = cf.current_floor(envelope, selector, profile="vms", public_key=catalog.public)
    assert floor.min_cl_spec == NEW_CL
    literal = {k: v for k, v in document.items() if k != cf.FLOOR_KEY}
    envelope = catalog.envelope([catalog.entry(literal, selector)])
    assert cf.current_floor(envelope, selector, profile="vms", public_key=catalog.public) is None


@pytest.mark.parametrize("case", ["absent", "foreign-key", "expired", "no-entry", "inactive", "two", "tampered"])
def test_a_current_catalog_that_cannot_be_read_refuses(tmp_path, monkeypatch, case):
    catalog = Catalog(tmp_path, monkeypatch)
    document = snp_document()
    selector = selector_of(document)
    entry = catalog.entry(document, selector)
    envelope = {
        "absent": None,
        "foreign-key": Catalog(tmp_path, monkeypatch).envelope([entry]),
        "expired": catalog.envelope([entry], issued_at=time.time() - 1000, expires_at=time.time() - 10),
        "no-entry": catalog.envelope([catalog.entry(document, {**selector, "image_version": "other"})]),
        "inactive": catalog.envelope([catalog.entry(document, selector, status="revoked")]),
        "two": catalog.envelope([entry, entry]),
        "tampered": catalog.envelope([{**entry, "manifest_signature": base64.b64encode(b"x" * 64).decode()}]),
    }[case]
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.current_floor(envelope, selector, profile="vms", public_key=catalog.public)
    assert caught.value.code == "firmware_floor_catalog_unavailable"


# --- admission ---------------------------------------------------------------------------------------


def test_googles_real_august_build_is_admitted_under_the_embedded_root(index_dir):
    """abd40f8b's 4-vCPU MEASUREMENT under the SNP floor, Google's own endorsement, the embedded
    GCE root (no test root)."""
    bucket = Bucket()
    bucket.snp(ABD_4VCPU, (FIXTURES / f"{ABD_4VCPU}.binarypb").read_bytes())
    floor = cf.parse_floor(snp_document())
    admission = cf.admit_snp(ABD_4VCPU.upper(), floor, now=NOW, fetch=bucket)
    assert admission.build.uefi_sha384 == ABD40F8B
    assert (admission.build.cl_spec, admission.build.svn) == (NEW_CL, 2)
    assert admission.endorsement == (FIXTURES / f"{ABD_4VCPU}.binarypb").read_bytes()
    assert "changelist 972529506" in admission.display()
    # above the build: refused
    high = cf.parse_floor(snp_document(floor_changes={"min_cl_spec": NEW_CL + 1}))
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_snp(ABD_4VCPU, high, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_below_floor"


def test_snp_admission_refusals(index_dir, test_root):
    bucket = Bucket()
    value = "aa" * 48
    blob, uefi = snp_blob({4: value, 8: "bb" * 48})
    bucket.snp(value, blob)
    bucket.snp("bb" * 48, blob)
    floor = cf.parse_floor(snp_document())
    assert cf.admit_snp(value, floor, now=NOW, fetch=bucket).build.uefi_sha384 == uefi
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_snp("bb" * 48, floor, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_vcpu_mismatch"
    denied = cf.parse_floor(snp_document(floor_changes={"denied_builds": [uefi]}))
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_snp(value, denied, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_denied"
    old, _ = snp_blob({4: "cc" * 48}, cl_spec=919307640, when=NOW)  # an old build re-endorsed today
    bucket.snp("cc" * 48, old)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_snp("cc" * 48, floor, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_below_floor"
    with pytest.raises(fw.FirmwareRefusal) as caught:
        cf.admit_snp("dd" * 48, floor, now=NOW, fetch=bucket)  # Google publishes nothing
    assert caught.value.code == "firmware_refresh_failed"


def test_tdx_admission_uses_only_ram_independent_mrtds_and_the_cfv(index_dir, test_root):
    bucket = Bucket()
    binary = synthetic_tdvf(b"\xc4" * 0x2000)
    cfv = hashlib.sha384(b"\xc4" * 0x2000).hexdigest()
    mrtd = "85" * 48
    blob, uefi = tdx_blob([(0, False, mrtd)], binary=binary)
    bucket.tdx(mrtd, blob, binary)
    floor = cf.parse_floor(tdx_document())
    observed = fw.evaluate_rtmr0_template(ACPI3, cfv)
    admission = cf.admit_tdx(mrtd.upper(), observed, floor, now=NOW, fetch=bucket)
    assert admission.build.uefi_sha384 == uefi and admission.build.cfv_sha384 == cfv
    assert admission.rtmr0_values == (fw.evaluate_rtmr0_template(BASE, cfv), observed)
    # an MRTD Google lists only for one RAM size is never admitted for a container
    ram = "86" * 48
    blob, _ = tdx_blob([(16, False, ram)], binary=synthetic_tdvf(b"\xc5" * 0x2000))
    bucket.tdx(ram, blob, synthetic_tdvf(b"\xc5" * 0x2000))
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_tdx(ram, None, floor, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_unendorsed"
    below = "87" * 48
    blob, _ = tdx_blob([(0, False, below)], binary=synthetic_tdvf(b"\xc6" * 0x2000), cl_spec=SNP_FLOOR)
    bucket.tdx(below, blob, synthetic_tdvf(b"\xc6" * 0x2000))
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.admit_tdx(below, None, floor, now=NOW, fetch=bucket)
    assert caught.value.code == "firmware_below_floor"


# --- substitution and its re-derivation --------------------------------------------------------------


def test_the_snp_substitution_changes_only_the_measurement_and_adds_pcr0(index_dir):
    bucket = Bucket()
    bucket.snp(ABD_4VCPU, (FIXTURES / f"{ABD_4VCPU}.binarypb").read_bytes())
    document = snp_document()
    admission = cf.admit_snp(ABD_4VCPU, cf.parse_floor(document), now=NOW, fetch=bucket)
    effective = cf.substitute(document, admission)
    assert effective["snp"]["measurement"] == ABD_4VCPU.upper()
    assert effective["snp"]["vtpm_pcrs"]["0"] == "50597A27846E91D025EEF597ABBC89F72BFF9AF849094DB97B0684D8BC4C515E"
    changed = cf._changed_paths(document, effective)
    assert changed == {("snp", "measurement"), ("snp", "vtpm_pcrs", "0")}
    from chutes_attest.manifest import MeasurementManifest

    loaded = MeasurementManifest.model_validate(effective)
    assert loaded.snp.measurement_upper() == ABD_4VCPU.upper() and loaded.snp.vtpm_pcrs["4"] == PCRS["4"]
    # a signed PCR0 is never overwritten
    pinned = snp_document(pcrs={**PCRS, "0": "00" * 32})
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.substitute(pinned, admission)
    assert caught.value.code == "firmware_pcr0_pinned"
    # the record re-derives the same manifest from the signed bytes
    record = cf.substitution_record(admission)
    assert cf.rederive(json.dumps(document).encode(), record, now=NOW) == effective


def test_the_tdx_substitution_and_its_rederivation(index_dir, test_root):
    bucket = Bucket()
    binary = synthetic_tdvf(b"\xc7" * 0x2000)
    cfv = hashlib.sha384(b"\xc7" * 0x2000).hexdigest()
    mrtd = "88" * 48
    blob, _ = tdx_blob([(0, False, mrtd)], binary=binary)
    bucket.tdx(mrtd, blob, binary)
    document = tdx_document()
    admission = cf.admit_tdx(mrtd, None, cf.parse_floor(document), now=NOW, fetch=bucket)
    effective = cf.substitute(document, admission)
    assert effective["measurements"]["mrtd"] == mrtd.upper()
    assert effective["measurements"]["rtmr0"] == fw.evaluate_rtmr0_template(BASE, cfv)
    assert effective["measurements"]["rtmr0_alternatives"] == [fw.evaluate_rtmr0_template(ACPI3, cfv)]
    for name in ("rtmr1", "rtmr2", "rtmr3", "td_identity"):
        assert effective["measurements"][name] == document["measurements"][name]
    record = cf.substitution_record(admission)
    assert cf.rederive(json.dumps(document).encode(), record, now=NOW) == effective
    single = tdx_document(templates=(BASE,))
    one = cf.admit_tdx(mrtd, None, cf.parse_floor(single), now=NOW, fetch=bucket)
    assert "rtmr0_alternatives" not in cf.substitute(single, one)["measurements"]
    tampered = {**record, "rtmr0_values": [record["rtmr0_values"][0]]}
    with pytest.raises(cf.ContainerFirmwareRefusal):
        cf.rederive(json.dumps(document).encode(), tampered, now=NOW)


def test_a_record_that_does_not_rederive_is_refused(index_dir, test_root):
    bucket = Bucket()
    value = "ab" * 48
    blob, uefi = snp_blob({4: value})
    bucket.snp(value, blob)
    document = snp_document()
    admission = cf.admit_snp(value, cf.parse_floor(document), now=NOW, fetch=bucket)
    record = cf.substitution_record(admission)
    raw = json.dumps(document).encode()
    cases = [
        {**record, "value": "ac" * 48},
        {**record, "vcpus": 8},
        {**record, "endorsement_b64": base64.b64encode(blob[:-1] + bytes([blob[-1] ^ 1])).decode()},
        {**record, "floor": {"min_cl_spec": NEW_CL + 1, "min_svn": 2, "denied_builds": []}},
        {**record, "floor": {"min_cl_spec": SNP_FLOOR, "min_svn": 2, "denied_builds": [uefi]}},
        {**record, "extra": 1},
    ]
    for case in cases:
        with pytest.raises(cf.ContainerFirmwareRefusal):
            cf.rederive(raw, case, now=NOW)
    # a recorded floor below the block's is raised back to the block's
    low = {**record, "floor": {"min_cl_spec": 1, "min_svn": 2, "denied_builds": []}}
    assert cf.rederive(raw, low, now=NOW) == cf.substitute(document, admission)
    with pytest.raises(cf.ContainerFirmwareRefusal):
        cf.rederive(json.dumps({k: v for k, v in document.items() if k != cf.FLOOR_KEY}).encode(), record, now=NOW)


def test_a_record_with_a_lower_floor_never_replays_a_build_below_the_block(index_dir, test_root):
    """A capture whose recorded floor is lower than the block's names a build between the code
    floor and the block (53c558fe's changelist on SEV-SNP): the block's floor still refuses it."""
    bucket = Bucket()
    value = "ad" * 48
    blob, _ = snp_blob({4: value})
    bucket.snp(value, blob)
    document = snp_document()
    record = cf.substitution_record(cf.admit_snp(value, cf.parse_floor(document), now=NOW, fetch=bucket))
    may = dt.datetime(2026, 5, 21, 12, tzinfo=dt.timezone.utc)
    old, _ = snp_blob({4: value}, cl_spec=cf.CL_SPEC_CODE_FLOOR, when=may)
    forged = {**record, "endorsement_b64": base64.b64encode(old).decode(),
              "floor": {"min_cl_spec": cf.CL_SPEC_CODE_FLOOR, "min_svn": 2, "denied_builds": []}}
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.rederive(json.dumps(document).encode(), forged, now=NOW)
    assert caught.value.code == "firmware_below_floor"


def test_a_ram_specific_mrtd_never_replays(index_dir, test_root):
    """A capture whose endorsement lists the MRTD only for one RAM size is refused."""
    bucket = Bucket()
    binary = synthetic_tdvf(b"\xc8" * 0x2000)
    mrtd = "89" * 48
    blob, _ = tdx_blob([(0, False, mrtd)], binary=binary)
    bucket.tdx(mrtd, blob, binary)
    document = tdx_document()
    record = cf.substitution_record(cf.admit_tdx(mrtd, None, cf.parse_floor(document), now=NOW, fetch=bucket))
    sized, _ = tdx_blob([(16, False, mrtd)], binary=binary)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.rederive(json.dumps(document).encode(), {**record, "endorsement_b64": base64.b64encode(sized).decode()},
                    now=NOW)
    assert caught.value.code == "firmware_unendorsed"


def test_a_recorded_cfv_is_checked_against_the_local_binary(index_dir, test_root):
    """The CFV is recorded, not endorsed. A forged capture names another CFV with the
    templates evaluated at it; with the build's binary in the evaluator's index the replay refuses
    it, without the binary (or without an index) the recorded CFV stands."""
    bucket = Bucket()
    binary = synthetic_tdvf(b"\xc9" * 0x2000)
    mrtd = "8a" * 48
    blob, _ = tdx_blob([(0, False, mrtd)], binary=binary)
    bucket.tdx(mrtd, blob, binary)
    document = tdx_document()
    admission = cf.admit_tdx(mrtd, None, cf.parse_floor(document), now=NOW, fetch=bucket)
    record = cf.substitution_record(admission)
    other = hashlib.sha384(b"another CFV").hexdigest()
    forged = {**record, "cfv_sha384": other,
              "rtmr0_values": [fw.evaluate_rtmr0_template(item, other) for item in (BASE, ACPI3)]}
    raw = json.dumps(document).encode()
    index = fw.load_index(now=NOW)
    assert any(build.cfv_sha384 == record["cfv_sha384"] for build in index.tdx_builds)
    assert cf.rederive(raw, record, now=NOW, index=index) == cf.substitute(document, admission)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.rederive(raw, forged, now=NOW, index=index)
    assert caught.value.code == "firmware_cfv_mismatch"
    assert cf.rederive(raw, forged, now=NOW)["measurements"]["rtmr0"] == forged["rtmr0_values"][0]
    for path in index_dir.glob("*.fd"):
        path.unlink()
    assert cf.rederive(raw, forged, now=NOW, index=fw.load_index(now=NOW))["measurements"]["mrtd"] == mrtd.upper()


# --- removal is not revocation -------------------------------------------------------------------------


def test_refresh_keeps_a_stored_build_google_no_longer_serves(index_dir, test_root):
    bucket = Bucket()
    value = "ae" * 48
    blob, uefi = snp_blob({4: value})
    bucket.snp(value, blob)
    fw.refresh([value], now=NOW, fetch=bucket)
    bucket.objects.clear()
    index, lines = fw.refresh(now=NOW, fetch=bucket)  # the explicit refresh of every stored build
    assert [build.uefi_sha384 for build in index.builds] == [uefi]
    assert any(line.startswith(f"kept {value[:16]}") for line in lines)
    with pytest.raises(fw.FirmwareRefusal):
        fw.refresh(["af" * 48], now=NOW, fetch=bucket)  # a new value still needs Google


# --- Connect ------------------------------------------------------------------------------------------


def test_connect_without_a_floor_is_unchanged(monkeypatch):
    from chutes.entrypoint import confidential

    document = {k: v for k, v in snp_document().items() if k != cf.FLOOR_KEY}
    sentinel = object()
    monkeypatch.setattr(cf, "admit_at_connect", lambda *a, **k: pytest.fail("no admission without a floor"))
    manifest, admission = confidential._firmware_floor_manifest(
        sentinel, json.dumps(document).encode(), None, "h", 8443, 5.0)
    assert manifest is sentinel and admission is None


def test_connect_substitutes_under_the_effective_floor(monkeypatch, index_dir):
    from chutes.entrypoint import confidential
    from chutes_attest.manifest import MeasurementManifest

    bucket = Bucket()
    bucket.snp(ABD_4VCPU, (FIXTURES / f"{ABD_4VCPU}.binarypb").read_bytes())
    seen = []

    def connection_floor(trust_floor):
        seen.append(trust_floor)
        return trust_floor.raised_by(cf.parse_floor(snp_document(floor_changes={"min_cl_spec": NEW_CL})))

    monkeypatch.setattr(auth, "connection_firmware_floor", connection_floor)
    real = cf.admit_at_connect
    monkeypatch.setattr(cf, "admit_at_connect", lambda host, port, floor, **kw: real(
        host, port, floor, timeout=kw["timeout"], read=lambda h, p, tee, timeout: (ABD_4VCPU, None),
        fetch=bucket, now=NOW))
    raw = json.dumps(snp_document()).encode()
    manifest, admission = confidential._firmware_floor_manifest(
        MeasurementManifest.model_validate_json(raw), raw, MeasurementManifest, "h", 8443, 5.0)
    assert seen[0].min_cl_spec == SNP_FLOOR and admission.floor.min_cl_spec == NEW_CL
    assert manifest.snp.measurement_upper() == ABD_4VCPU.upper()
    assert manifest.snp.vtpm_pcrs["0"] == cf.gce_pcr0(2, "sev-snp")


@pytest.mark.parametrize("code, exit_code", [("firmware_floor_catalog_unavailable", 10),
                                             ("firmware_below_floor", 10), ("firmware_preread_failed", 1)])
def test_connect_refusals_exit_before_any_verification(monkeypatch, code, exit_code):
    from chutes.entrypoint import confidential

    def refuse(*args, **kwargs):
        raise cf.ContainerFirmwareRefusal(code, "refused")

    monkeypatch.setattr(auth, "connection_firmware_floor", lambda floor: floor)
    monkeypatch.setattr(cf, "admit_at_connect", refuse)
    if code == "firmware_floor_catalog_unavailable":
        monkeypatch.setattr(auth, "connection_firmware_floor", refuse)
    with pytest.raises(typer.Exit) as caught:
        confidential._firmware_floor_manifest(None, json.dumps(snp_document()).encode(), None, "h", 1, 1.0)
    assert caught.value.exit_code == exit_code


def test_connect_compares_literally_when_the_site_turned_the_floor_off(monkeypatch):
    from chutes.entrypoint import confidential

    monkeypatch.setattr(auth, "connection_firmware_floor", lambda floor: None)
    sentinel = object()
    manifest, admission = confidential._firmware_floor_manifest(
        sentinel, json.dumps(snp_document()).encode(), None, "h", 1, 1.0)
    assert manifest is sentinel and admission is None


def test_the_connection_floor_reads_the_current_catalog_of_a_trust_file_connection(tmp_path, monkeypatch):
    catalog = Catalog(tmp_path, monkeypatch)
    document = snp_document()
    selector = selector_of(document)
    raised = snp_document(floor_changes={"min_cl_spec": NEW_CL, "denied_builds": ["ee" * 48]})
    path = tmp_path / "publisher.pem"
    path.write_bytes(catalog.public)
    original = auth._profile
    monkeypatch.setattr(auth, "_profile", lambda name: {**original(name), "publisher": path})
    trust = SimpleNamespace(bare_metal=False, owner_vm=False, value={"manifest": {"selector": selector}})
    tokens = [auth._active_trust.set(trust), auth._presentation.set({"profile": "vms"}),
              auth._active.set({"trust_catalog": catalog.envelope([catalog.entry(raised, selector)])})]
    try:
        effective = auth.connection_firmware_floor(cf.parse_floor(document))
        assert effective.min_cl_spec == NEW_CL and effective.denied_builds == {"ee" * 48}
        auth._active.set({"trust_catalog": None})
        with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
            auth.connection_firmware_floor(cf.parse_floor(document))
        assert caught.value.code == "firmware_floor_catalog_unavailable"
    finally:
        auth._active.reset(tokens[2])
        auth._presentation.reset(tokens[1])
        auth._active_trust.reset(tokens[0])
    # no trust-file connection: the manifest's own floor
    floor = cf.parse_floor(document)
    assert auth.connection_firmware_floor(floor) is floor


# --- the runtime statement context v4 and trust save ------------------------------------------------------


def test_a_v4_context_without_a_record_object_is_refused():
    from chutes.entrypoint import runtime_statement_check as check

    context = {key: None for key in check.CONTEXT_KEYS_V4}
    context.update(schema=check.CONTEXT_SCHEMA_V4, firmware="not a record")
    with pytest.raises(ValueError, match="firmware"):
        check.validate_context(context)
    assert check.CONTEXT_KEYS_V4 - check.CONTEXT_KEYS == {"firmware"}


def test_trust_save_refuses_an_unreadable_floor_and_prints_a_readable_one():
    from chutes.entrypoint import owner_trust

    platform = {"tee_type": "sev-snp", "image_sha256": "66" * 32,
                "measurement_name": "cpu-gcp-snp-milan-1.14.0+vms1-4vcpu"}
    good = snp_document()
    assert owner_trust._manifest_problems(json.dumps(good).encode(), platform) == []
    bad = snp_document(floor_changes={"schema": "v9"})
    assert owner_trust._manifest_problems(json.dumps(bad).encode(), platform) == ["firmware_floor"]
    trust = SimpleNamespace(manifest_bytes=json.dumps(good).encode())
    line = owner_trust.firmware_floor_line(trust)
    assert line.startswith("Firmware: any Google-endorsed build at or above changelist 934695515 and SVN 2")
    assert owner_trust.firmware_floor_line(SimpleNamespace(manifest_bytes=b"{}")) is None


# --- the runtime statement check on a firmware-floor manifest (context v4) -----------------------------


def test_evaluate_rederives_the_substituted_manifest_for_the_hardware_rows(attest, monkeypatch, index_dir, test_root):
    import asyncio

    from chutes.entrypoint import runtime_statement_check as check
    from runtime_statement_support import MANIFEST, Placement, context, failing, pins

    statement_now = dt.datetime(2026, 10, 16, 18, 0, 0, tzinfo=dt.timezone.utc)
    document = copy.deepcopy(MANIFEST)
    document["exact_pin"] = {"gcp_firmware": {"acceptance": "endorsed", "min_svn": 2, "vcpus": 4,
                                              "reference_svn": 2}}
    document[cf.FLOOR_KEY] = {"schema": cf.FLOOR_SCHEMA, "min_cl_spec": SNP_FLOOR, "min_svn": 2,
                              "denied_builds": [], "reference_uefi_sha384": "ab" * 48, "vcpus": 4}
    raw = json.dumps(document, sort_keys=True).encode()
    bucket = Bucket()
    value = "ba" * 48
    blob, uefi = snp_blob({4: value})
    bucket.snp(value, blob)
    admission = cf.admit_snp(value, cf.parse_floor(document), now=statement_now, fetch=bucket)
    seen = []
    Check = attest.verifier.Check

    async def hardware_checks(bundle, manifest, **kwargs):
        seen.append(manifest)
        return ([Check("hardware_signature", True), Check("not_debug", True), Check("statement_binding", True),
                 Check("provider_root", True), Check("provider_measurements", True)],
                {"amd": "verified", "google": "verified"}, None)

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    value_v4 = context(a, nonce, manifest_bytes=base64.b64encode(raw).decode("ascii"),
                       owner_trust=pins(a.job_id, manifest_sha256=hashlib.sha256(raw).hexdigest()),
                       schema=check.CONTEXT_SCHEMA_V4, firmware=cf.substitution_record(admission))
    passed, rows, _ = asyncio.run(check.evaluate(a.evidence(attest, nonce, now=statement_now), value_v4,
                                                 now=statement_now))
    assert passed is True, failing(rows)
    (manifest,) = seen
    assert manifest.snp.measurement_upper() == value.upper()
    assert manifest.snp.vtpm_pcrs["0"] == cf.gce_pcr0(2, "sev-snp")
    assert manifest.snp.vtpm_pcrs["4"] == document["snp"]["vtpm_pcrs"]["4"]
    # a record of another build does not re-derive: refused before any row
    other, _ = snp_blob({4: "bb" * 48})
    broken = {**cf.substitution_record(admission), "endorsement_b64": base64.b64encode(other).decode()}
    with pytest.raises(ValueError, match="does not re-derive"):
        asyncio.run(check.evaluate(a.evidence(attest, nonce, now=statement_now), {**value_v4, "firmware": broken},
                                   now=statement_now))


# --- edge cases of the floor and the substitution ------------------------------------------------------


def test_a_lower_current_svn_floor_never_lowers_the_trust_files():
    trust = cf.parse_floor(snp_document(floor_changes={"min_svn": 3}))
    lower = cf.parse_floor(snp_document(floor_changes={"min_svn": 2, "min_cl_spec": NEW_CL}))
    effective = cf.effective_floor(trust, lower)
    assert (effective.min_svn, effective.min_cl_spec) == (3, NEW_CL)


def test_the_snp_vcpus_must_be_the_images_even_when_the_pin_agrees():
    document = snp_document(floor_changes={"vcpus": 8}, pin_vcpus=8)
    document["image"] = document["image"].replace("-8vcpu", "-4vcpu")
    document["measurement_name"] = document["measurement_name"].replace("-8vcpu", "-4vcpu")
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.parse_floor(document)
    assert "image's vCPU count" in caught.value.text


def test_a_substitution_that_would_change_another_path_is_refused():
    """The guard behind the substitution: a manifest without vtpm_pcrs would gain a whole PCR map."""
    document = snp_document()
    del document["snp"]["vtpm_pcrs"]
    admission = cf.Admission("sev-snp", SimpleNamespace(svn=2, uefi_sha384="cd" * 48), "ab" * 48, b"",
                             cf.parse_floor(snp_document()))
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        cf.substitute(document, admission)
    assert caught.value.code == "firmware_floor_invalid"
