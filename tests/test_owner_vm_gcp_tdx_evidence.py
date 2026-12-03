"""GCP TDX owner-VM evidence pieces: Google's PZID vectors, the TD quote's PCK chain and PPID,
Google's host registry answers, the owner's firmware index for TDX and the GCP TDX catalog block.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

import pytest

from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_tdx as tdx
from owner_vm_support import (
    PZID_VECTORS,
    RTMR0_TEMPLATE,
    TDX_MRTD,
    Publisher,
    gce_pki,
    install_tdx_build,
    make_td_quote,
    synthetic_tdvf,
    tdx_endorsement,
    tdx_pki,
)

FIXTURES = Path(__file__).parent / "fixtures"
REAL_QUOTE = FIXTURES / "owner_vm_gcp_tdx" / "gcp-tdx-quote.bin"
REAL_TDX_ENDORSEMENT = FIXTURES / "gce" / f"{TDX_MRTD}.binarypb"
BUILD_53C5 = "53c558fe06714203d7428484c46ee7c0b9df748a9789e173421c28d097115b30efb8476304617532488ab40c3122db88"
QUOTE_NOW = dt.datetime(2026, 10, 27, 1, tzinfo=dt.timezone.utc)
# The MR_OWNER the real quote carries: the SHA-384 of Google's PZID payload for its instance (the
# vectors' ids are synthetic).
REAL_QUOTE_MR_OWNER = "7472a5c421e5bf4c621b5cac364769d4921cda4811854c523ef9c576b85a1176eb51cfdbebe2794eb6a8e4f652cf2630"
# An anonymous GET of Google's confidential-host-registry/d337627e…, byte for byte.
REAL_REGISTRY_BODY = b'{\n\t"timestamp" : "2026-10-23T19:39:42Z",\n\t"zone" : "us-central1-a"\n}'
NOW = dt.datetime.now(dt.timezone.utc)
GCP_BLOCK = {"project_id": "p", "project_number": 1, "zones": ["us-central1-a"],
             "min_endorsed_at": "2026-01-01T00:00:00Z", "rtmr0_template": RTMR0_TEMPLATE}


# --- the PZID ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("vector", PZID_VECTORS["vectors"], ids=lambda v: v["source"].split("/")[-2])
def test_the_pzid_is_each_vector_s_mr_owner(vector):
    payload = tdx.pzid_payload(vector["project_number"], vector["zone"], vector["instance_id"])
    assert payload.decode("ascii") == vector["payload"]
    assert tdx.pzid_mr_owner(vector["project_number"], vector["zone"], vector["instance_id"]) == vector["mr_owner"]


def test_every_pzid_negative_differs_and_json_dumps_would_be_wrong():
    vector = PZID_VECTORS["vectors"][0]
    base = PZID_VECTORS["negatives"]["base"]
    assert base == vector["payload"]
    for name, negative in PZID_VECTORS["negatives"]["variants"].items():
        assert hashlib.sha384(negative["payload"].encode()).hexdigest() == negative["sha384"], name
        assert negative["sha384"] != vector["mr_owner"], name
    # Python's default encoding adds spaces: the PZID is built with a format string.
    default = json.dumps({"instanceId": vector["instance_id"], "numericalProjectId": vector["project_number"],
                          "zone": vector["zone"]})
    assert default == PZID_VECTORS["negatives"]["variants"]["json_with_spaces"]["payload"]
    assert tdx.pzid_payload(vector["project_number"], vector["zone"], vector["instance_id"]).decode() != default


@pytest.mark.parametrize("args", [
    (123456789012, "US-central1-a", 1), (123456789012, "us central1", 1), (123456789012, "", 1),
    (-1, "us-central1-a", 1), (123456789012, "us-central1-a", 1 << 64), (True, "us-central1-a", 1),
    ("123456789012", "us-central1-a", 1),
])
def test_the_pzid_refuses_inputs_google_would_not_encode(args):
    with pytest.raises(ValueError):
        tdx.pzid_payload(*args)


# --- the TD quote: a real quote, then the refusals ---------------------------------------------------


def test_the_real_quote_verifies_under_the_pinned_intel_root_and_names_its_ppid():
    raw = REAL_QUOTE.read_bytes()
    vector = PZID_VECTORS["vectors"][0]
    assert hashlib.sha256(raw).hexdigest() == vector["quote_sha256"]
    verified = tdx.verify_quote(tdx.parse_quote(raw), root_der=tdx.intel_root_der(), now=QUOTE_NOW)
    assert verified.ppid == vector["ppid"] == "d337627e32faedb9026518376de442c8"
    assert verified.body["mr_owner"] == REAL_QUOTE_MR_OWNER
    assert verified.body["mrtd"] == TDX_MRTD
    assert verified.body["mr_config_id"] == verified.body["mr_owner_config"] == tdx.ZERO_MR
    assert verified.body["xfam"] == "e702060000000000"


def test_the_real_quote_is_refused_under_another_root_or_when_changed():
    raw = REAL_QUOTE.read_bytes()
    with pytest.raises(tdx.TdxHostRefusal) as caught:
        tdx.verify_quote(tdx.parse_quote(raw), root_der=tdx_pki("00" * 16)["root_der"], now=QUOTE_NOW)
    assert caught.value.code == "tdx_quote_invalid"
    for offset in (48 + 232, 48 + 520, 632 + 4 + 200):  # MR_OWNER, report_data, the QE report
        changed = bytearray(raw)
        changed[offset] ^= 1
        with pytest.raises(tdx.TdxHostRefusal) as caught:
            tdx.verify_quote(tdx.parse_quote(bytes(changed)), root_der=tdx.intel_root_der(), now=QUOTE_NOW)
        assert caught.value.code == "tdx_quote_invalid"
    for bad in (raw[:600], b"", raw[:2] + b"\x05" + raw[3:]):
        with pytest.raises(tdx.TdxHostRefusal):
            tdx.verify_quote(tdx.parse_quote(bad), root_der=tdx.intel_root_der(), now=QUOTE_NOW)


def _body(**changes):
    body = {"td_attributes": "0000001000000000", "xfam": "e702060000000000", "mrtd": TDX_MRTD,
            "mr_config_id": tdx.ZERO_MR, "mr_owner": "ab" * 48, "mr_owner_config": tdx.ZERO_MR,
            "rtmr0": "01" * 48, "rtmr1": "02" * 48, "rtmr2": "03" * 48, "rtmr3": "04" * 48,
            "report_data": tdx.public_quote_slot("5a" * 32) + "c" * 64}
    body.update(changes)
    return body


def test_a_test_pki_quote_verifies_and_its_chain_is_checked():
    pki = tdx_pki("0123456789abcdef0123456789abcdef")
    raw = make_td_quote(_body(), pki)
    verified = tdx.verify_quote(tdx.parse_quote(raw), root_der=pki["root_der"], now=NOW)
    assert verified.ppid == pki["ppid"] and verified.body["mr_owner"] == "ab" * 48
    # A leaf of another chain (another platform CA) does not verify under this root.
    other = tdx_pki("0123456789abcdef0123456789abcdef", "other")
    with pytest.raises(tdx.TdxHostRefusal):
        tdx.verify_quote(tdx.parse_quote(make_td_quote(_body(), other)), root_der=pki["root_der"], now=NOW)
    # The chain's validity is checked at "now".
    with pytest.raises(tdx.TdxHostRefusal):
        tdx.verify_quote(tdx.parse_quote(raw), root_der=pki["root_der"], now=NOW + dt.timedelta(days=4000))


def test_observe_host_binds_the_nonce_and_the_pinned_key_then_asks_the_registry():
    pki = tdx_pki("0123456789abcdef0123456789abcdef")
    raw = make_td_quote(_body(), pki)
    calls = []

    def fetch(url, limit):
        calls.append((url, limit))
        return 200, REAL_REGISTRY_BODY

    seen = tdx.observe_host(raw, nonce="5a" * 32, spki_sha256="c" * 64, now=NOW, expected_rtmr3="04" * 48,
                            root_der=pki["root_der"], fetch=fetch)
    assert seen.problem is None and seen.ppid == pki["ppid"] and seen.zone == "us-central1-a"
    assert seen.registered_at == "2026-10-23T19:39:42Z"
    assert calls == [(tdx.REGISTRY_BASE_URL + pki["ppid"], tdx.REGISTRY_MAX_BYTES)]
    for nonce, spki, rtmr3 in (("5b" * 32, "c" * 64, "04" * 48), ("5a" * 32, "d" * 64, "04" * 48),
                               ("5a" * 32, "c" * 64, "05" * 48), ("5a" * 32, "c" * 64, None),
                               ("5a" * 32, "c" * 64, "04" * 47)):
        other = tdx.observe_host(raw, nonce=nonce, spki_sha256=spki, now=NOW, expected_rtmr3=rtmr3,
                                 root_der=pki["root_der"], fetch=fetch)
        assert other.problem[0] == "tdx_quote_invalid"
    assert len(calls) == 1  # nothing is looked up for an unbound quote or another RTMR3


@pytest.mark.parametrize("answer, code", [
    ((404, b""), "tdx_host_unregistered"),
    ((500, b""), "tdx_host_registry_unavailable"),
    ((403, b"denied"), "tdx_host_registry_unavailable"),
    ((302, b""), "tdx_host_registry_unavailable"),
    (OSError("offline"), "tdx_host_registry_unavailable"),
    ((200, b"not json"), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t"}'), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t", "zone": "US"}'), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t", "zone": "us-central1"}'), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t", "zone": "us-central1-ab"}'), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t", "zone": 1}'), "tdx_host_registry_invalid"),
    ((200, b'["us-central1-a"]'), "tdx_host_registry_invalid"),
    ((200, b'{"timestamp": "t", "zone": "us-central1-a"}' + b" " * 5000), "tdx_host_registry_invalid"),
])
def test_every_registry_answer_but_a_host_document_refuses(answer, code):
    def fetch(url, limit):
        if isinstance(answer, BaseException):
            raise answer
        return answer

    with pytest.raises(tdx.TdxHostRefusal) as caught:
        tdx.registry_entry("d337627e32faedb9026518376de442c8", fetch=fetch)
    assert caught.value.code == code


@pytest.mark.parametrize("zone, region", [
    ("us-central1-a", "us-central1"),
    ("us-central1-f", "us-central1"),
    ("europe-west4-a", "europe-west4"),
    ("europe-west4-b", "europe-west4"),
    ("northamerica-northeast1-c", "northamerica-northeast1"),
    ("europe-west12-a", "europe-west12"),
    ("us-central1", None),
    ("us-central1-", None),
    ("us-central1-ab", None),
    ("us-central1-ai1a", None),
    ("us-central-a", None),
    ("uscentral1-a", None),
    ("US-CENTRAL1-A", None),
    ("us-central1-a\n", None),
    ("", None),
    (None, None),
    (1, None),
])
def test_a_zones_region_is_the_zone_minus_its_last_letter(zone, region):
    """The releaser compares regions, not zones."""
    assert tdx.zone_region(zone) == region


def test_the_real_registry_document_is_a_host_document():
    entry = tdx.registry_entry("d337627e32faedb9026518376de442c8", fetch=lambda url, limit: (200, REAL_REGISTRY_BODY))
    assert entry == tdx.RegistryEntry(zone="us-central1-a", timestamp="2026-10-23T19:39:42Z")
    with pytest.raises(tdx.TdxHostRefusal):
        tdx.registry_entry("D337627E32FAEDB9026518376DE442C8", fetch=lambda url, limit: (200, REAL_REGISTRY_BODY))


# --- the firmware index for TDX -----------------------------------------------------------------------


@pytest.fixture
def index_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    (tmp_path / "owner-vm").mkdir(mode=0o700)
    return fw.firmware_dir()


def root():
    return gce_pki()["root_der"]


def test_googles_real_tdx_endorsement_lists_the_real_mrtd_for_any_ram(index_dir):
    blob = REAL_TDX_ENDORSEMENT.read_bytes()
    verified = fw.verify_launch_endorsement(blob, now=QUOTE_NOW)
    assert verified.uefi_sha384 == BUILD_53C5 and verified.tdx.svn == 2
    assert [(m.ram_gib, m.early_accept, m.mrtd) for m in verified.tdx.measurements] == [(0, False, TDX_MRTD)]
    # Without Google's binary of the build there is no CFV: the MRTD is never admitted.
    install_tdx_build(index_dir, blob, b"", BUILD_53C5, with_binary=False)
    index = fw.load_index(now=QUOTE_NOW)
    assert index.tdx_builds[0].cfv_sha384 is None
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_mrtd(index, TDX_MRTD, 16, GCP_BLOCK, now=QUOTE_NOW)
    assert caught.value.code == "firmware_unendorsed"


def test_a_build_with_its_binary_admits_its_mrtd_with_the_derived_cfv(index_dir):
    cfv = bytes(range(256)) * 32
    blob, binary, uefi = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
                                         binary=synthetic_tdvf(cfv))
    install_tdx_build(index_dir, blob, binary, uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    assert index.tdx_builds[0].cfv_sha384 == hashlib.sha384(cfv).hexdigest()
    (admission,) = fw.check_mrtd(index, "07" * 48, 16, GCP_BLOCK, now=NOW)
    assert admission.build.uefi_sha384 == uefi
    assert admission.display().startswith(f"Google firmware {uefi}, endorsed 2026-06-01 (TDX MRTD 0707")
    document = index.document()
    assert document["builds"][0]["tdx"] == {"svn": 2, "mrtds": ["07" * 48]}
    assert document["builds"][0]["cfv_sha384"] == hashlib.sha384(cfv).hexdigest()
    assert document["builds"][0]["snp"] is None


def test_the_tdx_floor_and_the_ram_rule(index_dir):
    old = dt.datetime(2025, 6, 1, tzinfo=dt.timezone.utc)
    blob, binary, uefi = tdx_endorsement([(0, False, "07" * 48), (32, False, "08" * 48), (0, True, "09" * 48)],
                                         endorsed_at=old)
    install_tdx_build(index_dir, blob, binary, uefi)
    index = fw.load_index(now=NOW, trusted_root_der=root())
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_mrtd(index, "07" * 48, 16, GCP_BLOCK, now=NOW)  # endorsed before min_endorsed_at
    assert caught.value.code == "firmware_below_floor"
    early = dict(GCP_BLOCK, min_endorsed_at="2025-01-01T00:00:00Z")
    assert fw.check_mrtd(index, "07" * 48, 16, early, now=NOW)
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_mrtd(index, "07" * 48, 16, dict(early, min_svn=3), now=NOW)
    assert caught.value.code == "firmware_below_floor"
    # An MRTD endorsed for one RAM size only: that size, never another; early accept: never.
    assert fw.check_mrtd(index, "08" * 48, 32, early, now=NOW)
    for mrtd, ram in (("08" * 48, 16), ("08" * 48, None), ("09" * 48, 16)):
        with pytest.raises(fw.FirmwareRefusal) as caught:
            fw.check_mrtd(index, mrtd, ram, early, now=NOW)
        assert caught.value.code == "firmware_unendorsed"


def test_a_binary_that_is_not_the_build_or_has_no_endorsement_refuses_the_index(index_dir):
    blob, binary, uefi = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_tdx_build(index_dir, blob, synthetic_tdvf(b"\x01" * 0x2000), uefi)
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.load_index(now=NOW, trusted_root_der=root())
    assert caught.value.code == "firmware_index_invalid"
    (index_dir / f"{uefi}.fd").unlink()
    (index_dir / f"{uefi}.binarypb").unlink()
    stray = index_dir / f"{'ab' * 48}.fd"
    stray.write_bytes(binary)
    stray.chmod(0o600)
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.load_index(now=NOW, trusted_root_der=root())
    assert caught.value.code == "firmware_index_invalid"


def test_refresh_fetches_the_tdx_endorsement_then_googles_binary(index_dir):
    blob, binary, uefi = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    urls = []

    def fetch(url, limit):
        urls.append((url, limit))
        return binary if url.endswith(".fd") else blob

    index, lines = fw.refresh(mrtds=["07" * 48], now=NOW, fetch=fetch, trusted_root_der=root())
    assert urls == [
        (fw.GCE_TCB_INTEGRITY_BASE_URL + "ovmf_x64_csm/tdx/" + "07" * 48 + ".binarypb", fw.MAX_ENDORSEMENT_BYTES),
        (fw.GCE_TCB_INTEGRITY_BASE_URL + f"ovmf_x64_csm/{uefi}.fd", fw.MAX_BINARY_BYTES),
    ]
    assert (index_dir / f"{uefi}.fd").read_bytes() == binary
    assert (index_dir / f"{uefi}.fd").stat().st_mode & 0o777 == 0o600
    assert fw.check_mrtd(index, "07" * 48, 16, GCP_BLOCK, now=NOW) and "with its binary" in lines[0]
    # A second refresh re-fetches the stored endorsement, never the binary it holds.
    urls.clear()
    fw.refresh(now=NOW, fetch=fetch, trusted_root_der=root())
    assert urls == [(fw.GCE_TCB_INTEGRITY_BASE_URL + "ovmf_x64_csm/tdx/" + "07" * 48 + ".binarypb",
                     fw.MAX_ENDORSEMENT_BYTES)]


def test_refresh_writes_nothing_for_a_binary_that_is_not_the_build(index_dir):
    blob, binary, uefi = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))

    def fetch(url, limit):
        return synthetic_tdvf(b"\x02" * 0x2000) if url.endswith(".fd") else blob

    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.refresh(mrtds=["07" * 48], now=NOW, fetch=fetch, trusted_root_der=root())
    assert caught.value.code == "firmware_refresh_failed"
    assert not index_dir.exists() or not list(index_dir.iterdir())
    other, _, _ = tdx_endorsement([(0, False, "0a" * 48)], endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.refresh(mrtds=["07" * 48], now=NOW, fetch=lambda url, limit: other, trusted_root_der=root())
    assert caught.value.code == "firmware_refresh_failed"


def test_builds_sharing_an_mrtd_select_the_rtmr0_of_the_observed_cfv(index_dir):
    when = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
    first = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=when, binary=synthetic_tdvf(b"\xa1" * 0x2000))
    second = tdx_endorsement([(0, False, "07" * 48)], endorsed_at=when + dt.timedelta(days=1),
                             binary=synthetic_tdvf(b"\xb2" * 0x2000))
    for blob, binary, uefi in (first, second):
        install_tdx_build(index_dir, blob, binary, uefi)
    admissions = fw.check_mrtd(fw.load_index(now=NOW, trusted_root_der=root()), "07" * 48, 16, GCP_BLOCK, now=NOW)
    assert [a.build.uefi_sha384 for a in admissions] == [second[2], first[2]]  # newest first
    first_rtmr0 = fw.evaluate_rtmr0_template(RTMR0_TEMPLATE, hashlib.sha384(b"\xa1" * 0x2000).hexdigest())
    selection = fw.select_rtmr0(admissions, [RTMR0_TEMPLATE], first_rtmr0.lower())
    assert selection.admission.build.uefi_sha384 == first[2] and selection.values == (first_rtmr0,)
    assert selection.matched == 0
    selection = fw.select_rtmr0(admissions, [RTMR0_TEMPLATE], "00" * 48)
    assert selection.admission.build.uefi_sha384 == second[2]  # the newest; the verifier's RTMR0 compare decides
    assert selection.matched is None


def test_the_template_folds_the_cfv_and_the_events_after_it():
    """RTMR0 is ``before_cfv`` extended (SHA-384) with the CFV, then with each event after it."""
    template = {"profile_id": "tdx-test", "profile_sha256": "ab" * 32, "before_cfv": "11" * 48,
                "after_cfv": ["22" * 48, "33" * 48]}
    cfv = "44" * 48
    register = hashlib.sha384(b"\x11" * 48 + bytes.fromhex(cfv)).digest()
    register = hashlib.sha384(register + b"\x22" * 48).digest()
    register = hashlib.sha384(register + b"\x33" * 48).digest()
    assert fw.evaluate_rtmr0_template(template, cfv) == register.hex().upper()
    assert fw.derive_cfv_sha384(synthetic_tdvf(bytes(range(256)) * 32)) == hashlib.sha384(bytes(range(256)) * 32).hexdigest()
    for bad in (synthetic_tdvf(b"\x01" * 0x2000, cfv_sections=2), synthetic_tdvf(b"\x01" * 0x2000).replace(b"TDVF", b"XDVF")):
        with pytest.raises(fw.GceFirmwareBundleError):
            fw.derive_cfv_sha384(bad)


# --- the GCP TDX catalog block ------------------------------------------------------------------------


@pytest.fixture
def publisher(tmp_path, monkeypatch):
    return Publisher(tmp_path, monkeypatch)


def test_a_gcp_tdx_entry_signs_the_project_number_and_the_rtmr0_template(publisher):
    entry = rel.verify_entry(publisher.entry("gcp", "tdx"))
    values = entry.values
    assert "mrtd" not in values and "rtmr0" not in values
    assert values["rtmr0_template"]["before_cfv"] == "11" * 48
    assert values["project_number"] == PZID_VECTORS["vectors"][0]["project_number"]
    assert entry.block["ownership_binding"] == "rtmr3"


@pytest.mark.parametrize("change", [
    lambda gcp: gcp.pop("project_number"),
    lambda gcp: gcp.pop("rtmr0_template"),
    lambda gcp: gcp.update(project_number="123456789012"),
    lambda gcp: gcp.update(project_number=0),
    lambda gcp: gcp["rtmr0_template"].update(after_cfv=[]),
    lambda gcp: gcp["rtmr0_template"].update(after_cfv=["22" * 48] * 33),
    lambda gcp: gcp["rtmr0_template"].update(before_cfv="11" * 47),
    lambda gcp: gcp["rtmr0_template"].pop("profile_sha256"),
    lambda gcp: gcp["rtmr0_template"].update(extra=1),
    lambda gcp: gcp.update(zones=["US-CENTRAL1-A"]),
])
def test_a_gcp_tdx_block_without_its_signed_identity_inputs_is_refused(publisher, change):
    entry = publisher.entry("gcp", "tdx")
    change(entry["owner_vm"]["gcp"])
    with pytest.raises(rel.ReleaseRefusal) as caught:
        rel.verify_entry(entry)
    assert caught.value.code == "stage0_entry_invalid"


def test_a_gcp_snp_block_never_carries_the_tdx_keys(publisher):
    entry = publisher.entry("gcp", "sev-snp")
    entry["owner_vm"]["gcp"]["rtmr0_template"] = dict(RTMR0_TEMPLATE)
    with pytest.raises(rel.ReleaseRefusal):
        rel.verify_entry(entry)


def test_a_gcp_tdx_manifest_pins_no_owner_register(publisher, monkeypatch):
    import owner_vm_support as support

    for identity in ({"xfam": "e702060000000000", "mr_owner": "ab" * 48},
                     {"mr_config_id": "00" * 48}):
        original = support.manifest_document

        def patched(backend, tee, artifact_id, _identity=identity, **kwargs):
            document = original(backend, tee, artifact_id, **kwargs)
            document["measurements"]["td_identity"] = _identity
            return document

        monkeypatch.setattr(support, "manifest_document", patched)
        with pytest.raises(rel.ReleaseRefusal) as caught:
            rel.verify_entry(publisher.entry("gcp", "tdx"))
        assert "pins only XFAM" in caught.value.text
        monkeypatch.setattr(support, "manifest_document", original)
