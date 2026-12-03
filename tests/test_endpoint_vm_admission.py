"""The client's firmware admission of a TDX VM's MRTD: the trust file's platform floor and deny
list over the owner's firmware index (builds that list the MRTD as a RAM-independent entry),
refreshed once from Google's bucket for an unknown MRTD; an endorsement whose build binary cannot
be fetched still admits exact entries; an index that cannot be read or refreshed is no verdict."""

import datetime as dt

import pytest

from chutes.endpoint import vm_verify
from chutes.entrypoint import owner_vm_firmware as fw

NOW = dt.datetime(2026, 11, 16, tzinfo=dt.timezone.utc)
MRTD = "a" * 96
FLOOR = {"min_cl_spec": 957008435, "min_svn": 2, "denied_builds": []}


def build(
    uefi="1",
    *,
    cl_spec=957008435,
    svn=2,
    endorsed=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
    cfv="c" * 96,
    mrtds=((0, MRTD),)
):
    return fw.TdxBuild(
        uefi_sha384=uefi * 96,
        endorsement_sha256="e" * 64,
        endorsed_at=endorsed,
        signer_not_after=dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc),
        svn=svn,
        mrtds=tuple(mrtds),
        cfv_sha384=cfv,
        cl_spec=cl_spec,
    )


def test_the_floor_and_the_deny_list_apply_to_each_build():
    good = build("1", cfv="1" * 96)
    assert vm_verify.admitted_cfvs([good], FLOOR) == ["1" * 96]
    assert vm_verify.admitted_cfvs([build(cl_spec=957008434)], FLOOR) == []
    assert vm_verify.admitted_cfvs([build(cl_spec=919307639)], {**FLOOR, "min_cl_spec": 1}) == []
    assert vm_verify.admitted_cfvs([build(svn=1)], {**FLOOR, "min_svn": 2}) == []
    assert vm_verify.admitted_cfvs([build(svn=3)], {**FLOOR, "min_svn": 4}) == []
    assert (
        vm_verify.admitted_cfvs(
            [build(endorsed=dt.datetime(2026, 5, 20, tzinfo=dt.timezone.utc))], FLOOR
        )
        == []
    )
    assert vm_verify.admitted_cfvs([good], {**FLOOR, "denied_builds": ["1" * 96]}) == []
    assert vm_verify.admitted_cfvs([good, build("2", cfv=None)], FLOOR) == ["1" * 96, None]


class Index:
    def __init__(self, builds):
        self.tdx_builds = builds

    def tdx_admissions(self, mrtd, ram_gib):
        return [
            fw.TdxAdmission(b, mrtd)
            for b in self.tdx_builds
            if any(item == mrtd and gib in (0, ram_gib) for gib, item in b.mrtds)
        ]


@pytest.fixture
def firmware(monkeypatch):
    state = {
        "index": Index([]),
        "refreshed": Index([]),
        "refresh_error": None,
        "endorsement": None,
        "endorsement_error": None,
        "current_error": None,
        "calls": [],
    }

    def load_index(directory=None, *, now, trusted_root_der=None):
        state["calls"].append("load")
        return state["index"]

    def refresh(
        measurements=(),
        *,
        mrtds=(),
        directory=None,
        now,
        fetch=None,
        trusted_root_der=None,
        refetch_stored=True
    ):
        state["calls"].append(("refresh", tuple(mrtds), refetch_stored))
        if state["refresh_error"] is not None:
            raise state["refresh_error"]
        return state["refreshed"], []

    def fetch_verified(fetch, url, now, trusted_root_der):
        state["calls"].append(("endorsement", url))
        if state["endorsement_error"] is not None:
            raise state["endorsement_error"]
        return b"blob", state["endorsement"]

    def tdx_build(verified, cfv):
        return verified

    def require_current(index, now):
        if state["current_error"] is not None:
            raise state["current_error"]

    monkeypatch.setattr(fw, "load_index", load_index)
    monkeypatch.setattr(fw, "refresh", refresh)
    monkeypatch.setattr(fw, "_fetch_verified", fetch_verified)
    monkeypatch.setattr(fw, "_tdx_build", tdx_build)
    monkeypatch.setattr(fw, "_require_current", require_current)
    return state


def test_an_indexed_build_is_admitted_without_a_refresh(firmware):
    firmware["index"] = Index([build(cfv="1" * 96)])
    assert vm_verify.admit_mrtd(MRTD.upper(), FLOOR, now=NOW) == ["1" * 96]
    assert firmware["calls"] == ["load"]


def test_a_ram_specific_entry_is_not_admitted(firmware):
    firmware["index"] = Index([build(mrtds=((16, MRTD),))])
    assert vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW) == []


def test_an_unknown_mrtd_refreshes_the_index_once(firmware):
    firmware["refreshed"] = Index([build(cfv="2" * 96)])
    assert vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW) == ["2" * 96]
    assert firmware["calls"] == ["load", ("refresh", (MRTD,), False)]


def test_an_endorsement_without_its_binary_admits_exact_entries(firmware):
    """The refresh failed (the binary); the endorsement alone verifies and lists the MRTD."""
    firmware["refresh_error"] = fw.FirmwareRefusal("firmware_refresh_failed", "binary 404")
    firmware["endorsement"] = build(cfv=None)
    assert vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW) == [None]
    assert firmware["calls"][-1][0] == "endorsement"
    assert firmware["calls"][-1][1].endswith(fw.gce_endorsement_object_name("tdx", MRTD))


def test_an_endorsement_listing_another_mrtd_admits_nothing(firmware):
    firmware["refresh_error"] = fw.FirmwareRefusal("firmware_refresh_failed", "binary 404")
    firmware["endorsement"] = build(cfv=None, mrtds=((0, "b" * 96),))
    assert vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW) == []


@pytest.mark.parametrize("failure", ["load", "refresh", "current"])
def test_no_index_is_no_verdict(firmware, monkeypatch, failure):
    refusal = fw.FirmwareRefusal("firmware_index_invalid", "broken")
    if failure == "load":
        monkeypatch.setattr(fw, "load_index", lambda *a, **k: (_ for _ in ()).throw(refusal))
    elif failure == "refresh":
        firmware["refresh_error"] = fw.FirmwareRefusal("firmware_refresh_failed", "offline")
        firmware["endorsement_error"] = fw.FirmwareRefusal("firmware_refresh_failed", "offline")
    else:
        firmware["index"] = Index([build()])
        firmware["current_error"] = refusal
    with pytest.raises(vm_verify.AdmissionUnavailable):
        vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW)


class NotFound(Exception):
    code = 404


def refreshing(firmware):
    """A refresh that fetches the endorsement first, as ``fw.refresh`` does."""

    def refresh(
        measurements=(),
        *,
        mrtds=(),
        directory=None,
        now,
        fetch=None,
        trusted_root_der=None,
        refetch_stored=True
    ):
        firmware["calls"].append(("refresh", tuple(mrtds), refetch_stored))
        url = fw.GCE_TCB_INTEGRITY_BASE_URL + fw.gce_endorsement_object_name("tdx", mrtds[0])
        try:
            fetch(url, 1)
        except Exception as exc:  # noqa: BLE001 - as fw._fetch_verified
            raise fw.FirmwareRefusal("firmware_refresh_failed", type(exc).__name__) from None
        return firmware["refreshed"], []

    return refresh


def test_an_mrtd_google_does_not_endorse_is_an_empty_admission(firmware, monkeypatch):
    """A 404 for the MRTD's endorsement is Google's answer (firmware refused), asked once; no
    endorsement-only retry."""
    monkeypatch.setattr(fw, "refresh", refreshing(firmware))
    fetched = []

    def fetch(url, max_bytes):
        fetched.append(url)
        raise NotFound()

    assert vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW, fetch=fetch) == []
    assert len(fetched) == 1 and not any(call[0] == "endorsement" for call in firmware["calls"][1:])


def test_a_transport_failure_of_the_endorsement_is_no_verdict(firmware, monkeypatch):
    monkeypatch.setattr(fw, "refresh", refreshing(firmware))
    firmware["endorsement_error"] = fw.FirmwareRefusal("firmware_refresh_failed", "offline")

    def fetch(url, max_bytes):
        raise OSError("connection reset")

    with pytest.raises(vm_verify.AdmissionUnavailable):
        vm_verify.admit_mrtd(MRTD, FLOOR, now=NOW, fetch=fetch)
