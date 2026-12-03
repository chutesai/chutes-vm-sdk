"""Releasing an owner VM's keys on GCP TDX end to end, the claim's ``source_sha256`` and the
bare-metal SEV-SNP rules, against a fake stage 0 with a test PCK chain, a mocked host registry and
a test-PKI firmware endorsement. Every refusal asserts that no claim (or no key) was sent.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json

import pytest

import owner_vm_support
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import owner_vm_tdx as tdx
from owner_vm_support import (
    PROJECT,
    PZID_VECTOR,
    RTMR0_TEMPLATE,
    TDX_CFV,
    TDX_INSTANCE_ID,
    TDX_MRTD,
    TDX_PPID,
    TDX_PROJECT_NUMBER,
    VM_ID,
    ZONE,
    World,
    gcp_tdx_template_rtmr0,
    install_tdx_build,
    read_grant,
    store_record,
    synthetic_tdvf,
    tdx_endorsement,
    tdx_pki,
)


@pytest.fixture
def make_world(tmp_path, monkeypatch):
    worlds = []

    def make(**options):
        world = World(tmp_path / f"w{len(worlds)}", monkeypatch, **options)
        worlds.append(world)
        return world

    yield make
    for world in worlds:
        world.close()


ENDORSED_AT = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)


@pytest.fixture
def gtdx(make_world):
    """A GCP TDX owner VM (c3-standard-4, 16 GiB) on endorsed firmware."""
    world = make_world(backend="gcp", tee="tdx")
    world.hw_tdx.update(mrtd=TDX_MRTD, rtmr0=gcp_tdx_template_rtmr0())
    blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=ENDORSED_AT,
                                         binary=synthetic_tdvf(TDX_CFV))
    install_tdx_build(fw.firmware_dir(), blob, binary, uefi)
    world.uefi = uefi
    return world


@pytest.fixture
def tdx_bm(make_world):
    return make_world(backend="bare-metal", tee="tdx")


@pytest.fixture
def snp(make_world):
    return make_world(backend="bare-metal", tee="sev-snp")


def refused(code, function, *args, **kwargs):
    with pytest.raises(ValueError) as caught:
        function(*args, **kwargs)
    assert getattr(caught.value, "code", None) == code, caught.value
    return caught.value


def posts(stage0, path):
    return [entry for entry in stage0.requests if entry == ("POST", f"/owner-vm/v1/{path}")]


# --- GCP TDX: the honest path ---------------------------------------------------------------------


def test_gcp_tdx_first_claim_then_unlock(gtdx):
    outcome = gtdx.client().run()
    assert outcome.kind == "unlocked"
    manifest = gtdx.verifier.manifests[-1]
    measurements = manifest.measurements
    # MRTD = Google-endorsed, RTMR0 = the signed template at the endorsed build's CFV, MR_OWNER = the
    # SHA-384 of the PZID payload.
    assert measurements.mrtd.upper() == TDX_MRTD.upper()
    assert measurements.rtmr0.upper() == fw.evaluate_rtmr0_template(
        RTMR0_TEMPLATE, hashlib.sha384(TDX_CFV).hexdigest())
    assert measurements.td_identity.pinned() == {"xfam": "E702060000000000", "mr_owner": PZID_VECTOR["mr_owner"].upper()}
    # RTMR3 = the replay: [] before the claim, [own] after it; the log is the exact own event.
    assert gtdx.verifier.manifests[0].measurements.rtmr3.upper() == gtdx.stage0.baseline.upper()
    assert [label for label, _, _ in gtdx.stage0.events] == [ovm.OWNERSHIP_EVENT, ovm.HANDOVER_EVENT]
    state = gtdx.state()
    assert state["instance"] == {"project_id": PROJECT, "zone": ZONE, "instance_id": TDX_INSTANCE_ID}
    assert ("report", {"stage": "unlocked"}) in gtdx.platform.calls
    # The Google host check ran once for this boot's attested key (each observation reuses it).
    assert gtdx.registry_calls == [tdx.REGISTRY_BASE_URL + TDX_PPID]
    assert f"identity: GCP {PROJECT}/{ZONE}/{TDX_INSTANCE_ID} (Google-set identity: MR_OWNER = SHA-384 of " \
           "the PZID of project, zone, instance)" in gtdx.lines
    assert f"host: Google TDX host {TDX_PPID} in {ZONE} (Google's host registry, registered " \
           "2026-10-23T19:39:42Z)" in gtdx.lines
    assert any(line.startswith(f"Google firmware {gtdx.uefi}, endorsed 2026-06-01") for line in gtdx.lines)
    # An in-place reset: a new boot (new TLS key) is checked again and unlocks.
    gtdx.new_boot()
    assert gtdx.client().run().kind == "unlocked"
    assert gtdx.state()["volume"]["generation_floor"] == 2
    assert len(gtdx.registry_calls) == 2


def test_gcp_tdx_refreshes_the_index_once_for_unknown_firmware(gtdx):
    for path in fw.firmware_dir().iterdir():
        path.unlink()
    blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=ENDORSED_AT,
                                         binary=synthetic_tdvf(TDX_CFV))
    fetched = []

    def fetch(url, limit):
        fetched.append(url)
        return binary if url.endswith(".fd") else blob

    assert gtdx.client(endorsement_fetch=fetch).run().kind == "unlocked"
    assert fetched == [fw.GCE_TCB_INTEGRITY_BASE_URL + f"ovmf_x64_csm/tdx/{TDX_MRTD}.binarypb",
                       fw.GCE_TCB_INTEGRITY_BASE_URL + f"ovmf_x64_csm/{uefi}.fd"]


# --- GCP TDX: the refusals (no claim is sent) ----------------------------------------------------


def test_a_foreign_mr_owner_is_another_instance(gtdx):
    """Another instance answers at this endpoint: Google set its own PZID as MR_OWNER."""
    gtdx.mr_owner = tdx.pzid_mr_owner(TDX_PROJECT_NUMBER, ZONE, TDX_INSTANCE_ID + 1)
    error = refused("instance_identity_mismatch", gtdx.client().run)
    assert "MR_OWNER" in error.text
    assert posts(gtdx.stage0, "claim") == []


def test_a_pinned_instance_id_that_differs_is_refused_before_any_read(gtdx):
    assert gtdx.client().run().kind == "unlocked"
    gtdx.new_boot()
    st.update(VM_ID, lambda value: value["instance"].update(instance_id=TDX_INSTANCE_ID + 1))
    refused("instance_identity_mismatch", gtdx.client().run)
    assert posts(gtdx.stage0, "claim") == []


def test_an_unendorsed_mrtd_is_refused(gtdx):
    gtdx.hw_tdx["mrtd"] = "6d" * 48

    def fetch(url, limit):
        raise OSError("404 Not Found")  # Google has no endorsement of this MRTD

    refused("firmware_refresh_failed", gtdx.client(endorsement_fetch=fetch).run)
    assert posts(gtdx.stage0, "claim") == []
    with pytest.raises(fw.FirmwareRefusal) as caught:
        fw.check_mrtd(fw.load_index(now=dt.datetime.now(dt.timezone.utc), trusted_root_der=gtdx_root()),
                      "6d" * 48, 16, {"min_endorsed_at": "2026-01-01T00:00:00Z"}, now=dt.datetime.now(dt.timezone.utc))
    assert caught.value.code == "firmware_unendorsed"


def gtdx_root():
    from owner_vm_support import gce_pki

    return gce_pki()["root_der"]


def test_firmware_below_the_signed_floor_is_refused(gtdx):
    for path in fw.firmware_dir().iterdir():
        path.unlink()
    blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=dt.datetime(2025, 6, 1, tzinfo=dt.timezone.utc),
                                         binary=synthetic_tdvf(TDX_CFV))
    install_tdx_build(fw.firmware_dir(), blob, binary, uefi)
    refused("firmware_below_floor", gtdx.client().run)
    assert posts(gtdx.stage0, "claim") == []


def test_rtmr0_off_the_template_fails_the_evidence(gtdx):
    gtdx.hw_tdx["rtmr0"] = gcp_tdx_template_rtmr0(b"\x77" * 0x2000)  # another CFV: not the endorsed build
    error = refused("evidence_failed", gtdx.client().run)
    assert "rtmr0" in error.text
    assert posts(gtdx.stage0, "claim") == []


def test_a_non_exact_log_is_refused_on_gcp_tdx(gtdx):
    gtdx.stage0.after_claim = lambda s0: s0.extend(ovm.HANDOVER_EVENT, {"vm_id": VM_ID, "boot_id": s0.boot_id,
                                                                       "result_sha256": "0" * 64})
    refused("ownership_event_not_exact", gtdx.client().run)
    assert gtdx.stage0.keys is None and posts(gtdx.stage0, "keys") == []


@pytest.mark.parametrize("answer, code", [
    ((404, b""), "tdx_host_unregistered"),
    ((200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": "europe-west4-a"}).encode()), "tdx_host_region_mismatch"),
    ((200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": "us-central2-a"}).encode()), "tdx_host_region_mismatch"),
    ((200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": "us-central1"}).encode()), "tdx_host_registry_invalid"),
    ((200, b"<html>"), "tdx_host_registry_invalid"),
    ((503, b""), "tdx_host_registry_unavailable"),
    (OSError("offline"), "tdx_host_registry_unavailable"),
])
def test_the_google_host_check_is_required(gtdx, answer, code):
    gtdx.registry[TDX_PPID] = answer
    refused(code, gtdx.client().run)
    assert posts(gtdx.stage0, "claim") == []


def test_a_host_listed_under_another_zone_of_the_vms_region_unlocks(gtdx):
    """The VM runs in us-central1-a; Google's registry lists its host under us-central1-b, the same
    region, so the host check passes."""
    gtdx.registry[TDX_PPID] = (200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": "us-central1-b"}).encode())
    assert gtdx.client().run().kind == "unlocked"
    assert f"host: Google TDX host {TDX_PPID} in us-central1-b (Google's host registry, registered " \
           "2026-10-23T19:39:42Z)" in gtdx.lines


def _gtdx_in(make_world, monkeypatch, zone):
    """The gtdx world with the VM (its release zones, discovery, state and PZID) in ``zone``."""
    monkeypatch.setattr(owner_vm_support, "ZONE", zone)
    world = make_world(backend="gcp", tee="tdx")
    world.hw_tdx.update(mrtd=TDX_MRTD, rtmr0=gcp_tdx_template_rtmr0())
    blob, binary, uefi = tdx_endorsement([(0, False, TDX_MRTD)], endorsed_at=ENDORSED_AT,
                                         binary=synthetic_tdvf(TDX_CFV))
    install_tdx_build(fw.firmware_dir(), blob, binary, uefi)
    world.uefi = uefi
    return world


def test_the_europe_west4_a_vm_on_a_host_google_lists_as_europe_west4_b_unlocks(make_world, monkeypatch):
    """A europe-west4-a VM whose host Google's registry lists as europe-west4-b: the same region,
    so it unlocks."""
    world = _gtdx_in(make_world, monkeypatch, "europe-west4-a")
    world.registry[TDX_PPID] = (200, json.dumps({"timestamp": "2026-11-03T20:32:53Z", "zone": "europe-west4-b"}).encode())
    assert world.client().run().kind == "unlocked"
    assert world.state()["instance"]["zone"] == "europe-west4-a"
    assert world.registry_calls == [tdx.REGISTRY_BASE_URL + TDX_PPID]


@pytest.mark.parametrize("registry_zone", ["europe-west3-a", "europe-west1-b", "us-central1-a"])
def test_a_europe_west4_a_vm_on_a_host_in_another_region_is_refused(make_world, monkeypatch, registry_zone):
    world = _gtdx_in(make_world, monkeypatch, "europe-west4-a")
    world.registry[TDX_PPID] = (200, json.dumps({"timestamp": "2026-11-03T20:32:53Z", "zone": registry_zone}).encode())
    error = refused("tdx_host_region_mismatch", world.client().run)
    assert registry_zone in error.text and "europe-west4" in error.text
    assert posts(world.stage0, "claim") == []


@pytest.mark.parametrize("zone", ["us-central1", "us-central1-ab"])
def test_a_vm_zone_that_is_not_region_and_letter_is_refused_before_any_claim(make_world, monkeypatch, zone):
    """A VM whose zone is not <region>-<letter> (its release and discovery name it so) has no region to compare the
    registry's with: instance_identity_mismatch, and no claim is sent. The registry answers a well-formed entry (the
    world's own would carry the malformed zone, which is tdx_host_registry_invalid first)."""
    world = _gtdx_in(make_world, monkeypatch, zone)
    world.registry[TDX_PPID] = (200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": "us-central1-a"}).encode())
    error = refused("instance_identity_mismatch", world.client().run)
    assert zone in error.text and "<region>-<letter>" in error.text
    assert posts(world.stage0, "claim") == []


def test_a_registry_outage_is_waited_through_by_watch():
    assert "tdx_host_registry_unavailable" in ovm.TRANSIENT
    assert "tdx_host_unregistered" not in ovm.TRANSIENT and "tdx_host_region_mismatch" not in ovm.TRANSIENT


def test_a_host_the_registry_does_not_know_is_refused_even_with_the_right_pzid(gtdx):
    """A non-Google TDX platform whose VMM sets the expected PZID: a valid Intel chain, an unknown PPID."""
    gtdx.pck = tdx_pki("f" * 32)
    refused("tdx_host_unregistered", gtdx.client(intel_root_der=gtdx.pck["root_der"]).run)
    assert posts(gtdx.stage0, "claim") == []


def _after_handover(body):
    """This TD's quote once its owner OS runs: RTMR3 extended with a handover event."""
    event = {"vm_id": VM_ID, "boot_id": "b" * 32, "result_sha256": "0" * 64}
    digest = ovm.event_digest(ovm.HANDOVER_EVENT, st.canonical(event), "sha384")
    return {**body, "rtmr3": hashlib.sha384(bytes.fromhex(body["rtmr3"]) + bytes.fromhex(digest)).hexdigest()}


@pytest.mark.parametrize("tamper", [
    lambda body: {**body, "mr_owner": tdx.pzid_mr_owner(TDX_PROJECT_NUMBER, ZONE, 1)},  # another TD's quote
    lambda body: {**body, "rtmr1": "99" * 48},
    lambda body: {**body, "report_data": "00" * 64},  # not bound to this request and key
    _after_handover,  # only RTMR3 differs: a later boot stage of this same TD answers
])
def test_a_second_quote_that_is_not_this_tds_is_refused(gtdx, tamper):
    gtdx.stage0.quote_tamper = tamper
    error = refused("tdx_quote_invalid", gtdx.client().run)
    assert posts(gtdx.stage0, "claim") == []
    if tamper is _after_handover:
        assert "RTMR3" in error.text and gtdx.registry_calls == []  # refused before the registry


def test_the_host_check_is_cached_after_it_passed_so_rtmr3_moves_after_the_claim(gtdx):
    """The RTMR3 compare belongs to the observation of the host check only: after the claim
    (RTMR3 = [own]) the client reuses the check made before it, whose RTMR3 was the baseline, and
    unlocks."""
    assert gtdx.client().run().kind == "unlocked"
    assert gtdx.stage0.quotes == 2  # the firmware pre-read and one host check for this boot
    assert len(gtdx.registry_calls) == 1


def test_a_pck_chain_under_another_root_is_refused(gtdx):
    refused("tdx_quote_invalid", gtdx.client(intel_root_der=tdx_pki("0" * 32, "intel")["root_der"]).run)
    assert posts(gtdx.stage0, "claim") == [] and gtdx.registry_calls == []


def test_the_release_decision_requires_zero_owner_config_and_a_checked_host(gtdx):
    """``Releaser.decide`` is pure: the TD identity rows on a hand-made observation."""
    from chutes.entrypoint import owner_vm_release as rel

    entry = rel.verify_entry(gtdx.entry_dict)
    spki = gtdx.stage0.spki
    quote = {"mrtd": TDX_MRTD, "rtmr0": "01" * 48, "rtmr1": "02" * 48, "rtmr2": "03" * 48,
             "xfam": "e702060000000000", "mr_config_id": tdx.ZERO_MR, "mr_owner": PZID_VECTOR["mr_owner"],
             "mr_owner_config": tdx.ZERO_MR}
    host = tdx.HostObservation(body=dict(quote), ppid=TDX_PPID, zone=ZONE, registered_at="t")

    def decide(quote=quote, host=host):
        evidence = ovm.Evidence(True, (), spki, "pem", None, None, "Intel TDX", td_quote=quote)
        obs = ovm.Observation(
            connection=gtdx.connection_answer(), entry=entry, evidence=evidence, log=[],
            status={"stage": "locked", "boot_id": "b", "launch_generation": None}, identity=None,
            volume={"state": "blank"}, rescue_requested=False, catalog_status="active", tdx_host=host,
        )
        return ovm.Releaser().decide(obs, gtdx.state(), ovm.Session())

    assert decide().action == "claim"
    foreign = {**quote, "mr_owner": tdx.pzid_mr_owner(TDX_PROJECT_NUMBER, "us-central1-b", TDX_INSTANCE_ID)}
    assert decide(quote=foreign, host=tdx.HostObservation(body=dict(foreign), ppid=TDX_PPID, zone=ZONE)).code \
        == "instance_identity_mismatch"
    assert decide(quote={**quote, "mr_config_id": "01" * 48}).code == "instance_identity_mismatch"
    assert decide(quote={**quote, "mr_owner_config": "01" * 48}).code == "instance_identity_mismatch"
    assert decide(host=None).code == "tdx_quote_invalid"
    assert decide(host=tdx.HostObservation(problem=("tdx_host_unregistered", "x"))).code == "tdx_host_unregistered"
    assert decide(host=tdx.HostObservation(body={**quote, "xfam": "00" * 8}, ppid=TDX_PPID, zone=ZONE)).code \
        == "tdx_quote_invalid"


def test_gcp_tdx_verifies_without_an_expected_gcp_identity(gtdx):
    """chutes-attest refuses an expected GCP identity for TDX (no vTPM step); the fake asserts it."""
    seen = []
    verifier = gtdx.verifier

    def spy(connection, manifest, expected):
        seen.append(expected)
        return verifier(connection, manifest, expected)

    assert gtdx.client(verify=spy).run().kind == "unlocked"
    assert seen and set(seen) == {None}


# --- the claim's source_sha256 ---------------------------------------------------------------------

IMAGE = {
    "type": "image", "os": "ubuntu-24.04", "image_id": "77777777-7777-4777-8777-777777777777",
    "header_sha256": "1" * 64, "ciphertext_sha256": "2" * 64, "plaintext_sha256": "3" * 64,
    "plaintext_bytes": 3 * 1024**3, "image_key": st.b64(b"i" * 32),
}
IMAGE_SOURCE_SHA256 = hashlib.sha256(
    b'{"ciphertext_sha256":"' + b"2" * 64 + b'","header_sha256":"' + b"1" * 64
    + b'","plaintext_bytes":3221225472,"plaintext_sha256":"' + b"3" * 64 + b'","type":"image"}'
).hexdigest()


def _with_image(world):
    st.update(VM_ID, lambda value: value.update(source=dict(IMAGE)))
    record = store_record(IMAGE["image_id"], header_sha256=IMAGE["header_sha256"],
                          ciphertext_sha256=IMAGE["ciphertext_sha256"], plaintext_sha256=IMAGE["plaintext_sha256"],
                          plaintext_bytes=IMAGE["plaintext_bytes"])
    world.image_record = read_grant(record, VM_ID, "https://storage.googleapis.com/owner-vm-images/x?X-Goog-Signature=s")


def test_source_sha256_is_the_canonical_digest_of_the_image_digests():
    assert ovm.image_source_sha256(IMAGE) == IMAGE_SOURCE_SHA256
    assert ovm.image_source_sha256({**IMAGE, "url": "https://other", "image_key": "x"}) == IMAGE_SOURCE_SHA256


def test_an_image_first_claim_binds_its_source_in_the_ownership_event(tdx_bm):
    _with_image(tdx_bm)
    assert tdx_bm.client().run().kind == "unlocked"
    assert tdx_bm.stage0.claim["source_sha256"] == IMAGE_SOURCE_SHA256
    label, raw, _ = tdx_bm.stage0.events[0]
    assert label == ovm.OWNERSHIP_EVENT and json.loads(raw)["source_sha256"] == IMAGE_SOURCE_SHA256
    assert ovm.image_source_sha256(tdx_bm.stage0.keys["source"]) == IMAGE_SOURCE_SHA256
    # An unlock binds no source.
    tdx_bm.new_boot()
    assert tdx_bm.client().run().kind == "unlocked"
    assert tdx_bm.stage0.claim["source_sha256"] is None
    assert json.loads(tdx_bm.stage0.events[0][1])["source_sha256"] is None


def test_a_seed_first_claim_binds_no_source(gtdx):
    assert gtdx.client().run().kind == "unlocked"
    assert gtdx.stage0.claim["source_sha256"] is None
    assert gtdx.stage0.keys["source"] == {"type": "seed"}


@pytest.mark.parametrize("world_name", ["tdx_bm", "gtdx"])
def test_an_ownership_event_binding_another_source_is_refused_before_any_key(world_name, request):
    world = request.getfixturevalue(world_name)
    _with_image(world)
    world.stage0.lie_source_sha256 = "9" * 64
    refused("image_source_mismatch", world.client().run)
    assert world.stage0.keys is None and posts(world.stage0, "keys") == []


def test_stage_0_refuses_keys_whose_source_is_not_the_claimed_one(tdx_bm, monkeypatch):
    """On the stage-0 side, a keys message whose source does not hash to the claim's
    ``source_sha256`` is refused unread."""
    _with_image(tdx_bm)
    original = ovm.build_keys

    def edited(state, **kwargs):
        source = dict(kwargs["source"], plaintext_sha256="4" * 64)
        return original(state, **{**kwargs, "source": source})

    monkeypatch.setattr(ovm, "build_keys", edited)
    refused("image_source_mismatch", tdx_bm.client().run)
    assert tdx_bm.stage0.keys is None


def test_the_client_never_sends_a_source_its_claim_did_not_bind(tdx_bm, monkeypatch):
    _with_image(tdx_bm)
    real = ovm.OwnerVmClient._source

    def swapped(self, state, pending):
        source = real(self, state, pending)
        return {**source, "ciphertext_sha256": "8" * 64}

    monkeypatch.setattr(ovm.OwnerVmClient, "_source", swapped)
    refused("image_source_mismatch", tdx_bm.client().run)
    assert posts(tdx_bm.stage0, "keys") == []


# --- bare-metal SEV-SNP (one releasing copy, claim once, the API cross-check, restore) ------------


def test_bare_metal_snp_refuses_a_stale_launch_generation(snp):
    st.update(VM_ID, lambda value: value["instance"].update(last_claimed_launch_generation=5))
    snp.launch_generation = 3
    snp.new_boot(relaunch=False)
    snp.stage0.launch_generation = 3
    refused("launch_already_claimed", snp.client().run)
    assert posts(snp.stage0, "claim") == []


def test_bare_metal_snp_a_read_only_copy_never_claims(snp):
    st.update(VM_ID, lambda value: value["instance"].update(snp_releaser=False))
    error = refused("snp_single_releaser", snp.client().run)
    assert "read-only" in error.text and posts(snp.stage0, "claim") == []


def test_bare_metal_snp_refuses_a_launch_already_handed_over(snp):
    snp.sealed = True
    refused("launch_already_handed_over", snp.client().run)
    assert posts(snp.stage0, "claim") == []


def test_bare_metal_snp_needs_the_platform_to_name_the_launch(snp, monkeypatch):
    answer = snp.connection_answer

    def unnamed():
        value = answer()
        value["bare_metal"]["launch_generation"] = None
        return value

    monkeypatch.setattr(snp, "connection_answer", unnamed)
    refused("launch_unconfirmed", snp.client().run)
    assert posts(snp.stage0, "claim") == []
    assert "launch_unconfirmed" in ovm.TRANSIENT  # --watch waits for the platform to name it


def test_bare_metal_snp_key_restore_takes_the_max_launch_then_needs_a_restart(snp, tmp_path):
    """``last_claimed = max(state, backup, API current)``; the restored copy is the one that
    releases keys and the current launch counts as claimed, so the VM restarts before it unlocks."""
    assert snp.client().run().kind == "unlocked"
    backup = tmp_path / "vm.backup"
    ovm.key_backup(VM_ID, backup, "correct horse battery")
    snp.new_boot()  # launch 2 (unlocked by this copy; then the state is lost)
    assert snp.client().run().kind == "unlocked"
    st.delete(VM_ID)
    snp.new_boot()  # launch 3 waits for its unlock
    ovm.key_restore(backup, "correct horse battery", platform=snp.platform, echo=lambda line: None)
    state = st.load(VM_ID)
    assert state["instance"] == {"last_claimed_launch_generation": 3, "snp_releaser": True}
    refused("launch_already_claimed", snp.client().run)
    assert posts(snp.stage0, "claim") == []
    snp.new_boot()  # launch 4: the restored copy unlocks it with the backup's pins
    assert snp.client().run().kind == "unlocked"
    assert st.load(VM_ID)["instance"]["last_claimed_launch_generation"] == 4


def test_bare_metal_snp_persists_the_claimed_launch_before_the_claim(snp):
    seen = []

    def watch(s0):
        seen.append(st.load(VM_ID)["instance"]["last_claimed_launch_generation"])

    snp.stage0.after_claim = watch
    assert snp.client().run().kind == "unlocked"
    assert seen == [1]
