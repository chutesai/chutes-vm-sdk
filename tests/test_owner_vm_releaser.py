"""The owner-VM releaser end to end against a fake stage 0 (``owner_vm_support``): a negative test
for every releaser rule.
"""

from __future__ import annotations

import datetime as dt

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_state as st
from owner_vm_support import (
    at_once,
    read_grant,
    store_record,
    GCP_FIRMWARE,
    INSTANCE_ID,
    RELEASE,
    VM_ID,
    World,
    endorsement,
    gce_pki,
    install_endorsement,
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


@pytest.fixture
def tdx(make_world):
    return make_world(backend="bare-metal", tee="tdx")


@pytest.fixture
def snp(make_world):
    return make_world(backend="bare-metal", tee="sev-snp")


@pytest.fixture
def gcp(make_world):
    world = make_world(backend="gcp", tee="sev-snp")
    blob, uefi = endorsement({4: GCP_FIRMWARE.lower(), 8: "6e" * 48},
                             endorsed_at=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), blob, uefi)
    return world


def gcp_client(world, **kwargs):
    return world.client(firmware_root_der=gce_pki()["root_der"], **kwargs)


def refused(code, function, *args, **kwargs):
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        function(*args, **kwargs)
    assert caught.value.code == code, caught.value
    return caught.value


def posts(stage0, path):
    return [entry for entry in stage0.requests if entry == ("POST", f"/owner-vm/v1/{path}")]


class Crash(BaseException):
    """A client process dying at a chosen point (not an exception the client handles)."""


def crash(*args, **kwargs):
    raise Crash()


# --- the honest paths ----------------------------------------------------------------------------


def test_first_claim_then_unlock_on_bare_metal_tdx(tdx):
    outcome = tdx.client().run()
    assert outcome.kind == "unlocked"
    state = tdx.state()
    assert state["volume"]["state"] == "initialised"
    assert state["volume"]["generation_floor"] == 1
    assert state["pending_claim"]["committed"] is True
    assert state["boot"]["server_public_key"] == tdx.wg_server_public
    labels = [label for label, _, _ in tdx.stage0.events]
    assert labels == [ovm.OWNERSHIP_EVENT, ovm.HANDOVER_EVENT]
    # Replay-first: the first manifest's RTMR3 is the baseline replay of []; the second's is [own].
    rtmr3 = [manifest.measurements.rtmr3.upper() for manifest in tdx.verifier.manifests]
    assert rtmr3[0] == tdx.stage0.baseline.upper()
    assert len(set(rtmr3)) == 2
    assert "event log: []" in tdx.lines and "event log: [own]" in tdx.lines
    assert "tee: Intel TDX verified (hardware vendor chain, bound to this channel)" in tdx.lines
    assert f"stage0 {RELEASE} (approved)" in tdx.lines
    assert f"identity: VM {VM_ID} launch 1 (validator-signed claims)" in tdx.lines
    assert any(line.startswith("first claim: claiming boot ") for line in tdx.lines)
    # The claim carried the pinned TLS key; the keys went to that claiming session only.
    assert tdx.stage0.claim["stage0_spki_sha256"] == tdx.stage0.spki
    assert tdx.stage0.keys["generation_floor"] == 0
    assert tdx.stage0.keys["authorized_keys"]["root"] == state["ssh"]["authorized_keys"]["root"]
    # A cold boot: unlock with the pinned header; generation +1; the floor rides in the keys.
    tdx.new_boot()
    assert tdx.client().run().kind == "unlocked"
    assert tdx.state()["volume"]["generation_floor"] == 2
    assert tdx.stage0.claim["mode"] == "unlock"
    assert tdx.stage0.claim["expected_header_sha256"] == tdx.state()["volume"]["header_sha256"]
    assert tdx.stage0.keys["generation_floor"] == 1
    assert tdx.stage0.keys["source"] is None


def test_the_claim_and_keys_are_signed_by_the_owner_claim_key(tdx):
    tdx.client().run()
    state = tdx.state()
    public = ovm.claim_private_key(state).public_key()
    assert ovm.verify_signature(tdx.stage0.claim, public)
    assert ovm.verify_signature(tdx.stage0.keys, public)
    assert ovm.verify_signature(tdx.stage0.committed, public)
    assert tdx.stage0.keys["claim_sha256"] == ovm.message_sha256(tdx.stage0.claim)
    # A changed body does not verify (the signature covers schema and canonical body).
    changed = dict(tdx.stage0.keys, generation_floor=99)
    assert not ovm.verify_signature(changed, public)


# --- the exact log -------------------------------------------------------------------------------


def test_an_extra_event_after_the_claim_is_not_exact_and_no_key_is_sent(tdx):
    tdx.stage0.after_claim = lambda s0: s0.extend(
        ovm.HANDOVER_EVENT, {"vm_id": VM_ID, "boot_id": s0.boot_id, "result_sha256": "f" * 64}
    )
    refused("ownership_event_not_exact", tdx.client().run)
    assert tdx.stage0.keys is None and posts(tdx.stage0, "keys") == []


def test_a_second_ownership_event_is_not_exact(tdx):
    tdx.stage0.after_claim = lambda s0: s0.extend(ovm.OWNERSHIP_EVENT, {"vm_id": VM_ID, "again": True})
    refused("ownership_event_not_exact", tdx.client().run)
    assert tdx.stage0.keys is None


def test_a_responder_after_switch_root_with_a_result_we_never_saved_is_not_exact(tdx):
    client = tdx.client()
    client._persist_result = crash  # the client dies after the keys, before saving the result
    with pytest.raises(Crash):
        client.run()
    # Stage 0 handed over by itself (impossible honestly): the log now ends with a handover.
    tdx.stage0.extend(ovm.HANDOVER_EVENT,
                      {"vm_id": VM_ID, "boot_id": tdx.stage0.boot_id, "result_sha256": "a" * 64})
    refused("ownership_event_not_exact", tdx.client().run)
    assert posts(tdx.stage0, "commit") == []


def test_a_log_that_does_not_replay_to_the_quote_is_event_log_mismatch(tdx):
    tdx.stage0.extra_log_events = [(ovm.HANDOVER_EVENT, {"invented": True})]
    refused("event_log_mismatch", tdx.client().run)
    assert posts(tdx.stage0, "claim") == []


def test_a_register_race_is_retried_up_to_three_times(tdx):
    tdx.stage0.extend("chutes-owner-vm/v1/ownership-event", {"vm_id": VM_ID})
    tdx.stage0.log_lag = 3
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        tdx.client().run()
    # The log caught up after three lagging reads: it is then judged (foreign), not a mismatch.
    assert caught.value.code == "ownership_event_foreign"
    tdx.stage0.log_lag = 4
    refused("event_log_mismatch", tdx.client().run)


# --- a foreign claim -----------------------------------------------------------------------------


def test_the_first_unlock_says_how_long_it_takes_and_that_it_goes_on(tdx):
    """The keys are sent, and the boot stage writes the whole new disk; a later unlock has nothing to say."""
    clock = [0.0]

    def sleep(seconds):
        clock[0] += seconds

    def client():
        tdx.stage0.polls_needed = tdx.stage0.progress_polls + 60
        return tdx.client(sleep=sleep, monotonic=lambda: clock[0], first_unlock=lambda: {"first_unlock": {"base_seconds": 0, "seconds_per_gb": 6, "measured_gb": 1000}, "free_until": None}, beside=at_once)

    assert client().run().kind == "unlocked"
    size = tdx.state()["volume"]["size_gb"]
    after = tdx.lines[tdx.lines.index("keys sent to the attested stage 0; waiting for its result …") + 1:]
    first, *more = [line for line in after if not line.startswith("event log: ")]
    assert first == f"This first unlock prepares the whole new disk: about {max(2, int(size / 10 + 0.5))} minutes for {size} GiB. You are charged for this time too. Leave this command running."
    assert more[:3] == ["stage 0: writing the volume", "stage 0: writing the volume, 1 minute so far", "stage 0: writing the volume, 2 minutes so far"]
    tdx.lines.clear()
    tdx.new_boot()
    assert client().run().kind == "unlocked"
    assert "stage 0: writing the volume, 1 minute so far" in tdx.lines and not any("first unlock" in line for line in tdx.lines)


def test_a_foreign_first_claim_is_refused_before_any_claim(tdx):
    tdx.stage0.foreign_claim()
    refused("ownership_event_foreign", tdx.client().run)
    assert posts(tdx.stage0, "claim") == [] and posts(tdx.stage0, "keys") == []


def test_a_foreign_claim_hash_with_our_pending_claim_is_refused(tdx):
    client = tdx.client()
    client._send_keys = crash
    with pytest.raises(Crash):
        client.run()
    # Our pending claim names one hash; the boot now shows another (a foreign claim of a fresh
    # boot reusing the boot id, which an honest stage 0 never shows; the ownership event differs).
    tdx.new_boot(relaunch=False)
    stale = tdx.state()["pending_claim"]
    tdx.stage0.boot_id = stale["boot_id"]
    tdx.stage0.foreign_claim()
    refused("ownership_event_foreign", tdx.client().run)


# --- keys only from the claiming session; recovery -----------------------------------------------


def test_keys_are_never_sent_by_a_session_that_did_not_claim(tdx):
    client = tdx.client()
    client._send_keys = crash  # the claiming session dies before sending keys
    with pytest.raises(Crash):
        client.run()
    assert posts(tdx.stage0, "claim") and tdx.stage0.stage == "claimed"
    refused("claim_session_lost", tdx.client().run)
    assert posts(tdx.stage0, "keys") == []


def test_a_second_state_copy_never_sends_keys_for_a_claim_it_did_not_make(tdx):
    client = tdx.client()
    client._send_keys = crash
    with pytest.raises(Crash):
        client.run()
    # The other copy (a restored backup elsewhere) has no pending claim: the claim is foreign.
    st.update(VM_ID, lambda value: value.update(pending_claim=None))
    refused("ownership_event_foreign", tdx.client().run)
    assert posts(tdx.stage0, "keys") == []


def test_recovery_rereads_the_result_and_commits_without_resending_keys(tdx):
    tdx.stage0.polls_needed = 3  # stage 0 is still writing when the client looks
    client = tdx.client()
    client._wait = crash  # dies after the keys, while stage 0 works
    with pytest.raises(Crash):
        client.run()
    assert len(posts(tdx.stage0, "keys")) == 1
    outcome = tdx.client().run()
    assert outcome.kind == "unlocked"
    assert len(posts(tdx.stage0, "keys")) == 1  # never resent
    assert tdx.state()["volume"]["generation_floor"] == 1


def test_recovery_never_overwrites_a_saved_result(tdx):
    client = tdx.client()
    client._commit = crash  # the result is saved; the client dies before the commit
    with pytest.raises(Crash):
        client.run()
    saved = tdx.state()
    assert saved["pending_claim"]["result_sha256"] == tdx.stage0.result_sha
    # The re-read result differs (stage 0, or whoever answers, changed it).
    tdx.stage0.result = dict(tdx.stage0.result, header_bytes=tdx.stage0.result["header_bytes"] + 1)
    refused("result_mismatch", tdx.client().run)
    assert tdx.state()["pending_claim"]["result_sha256"] == saved["pending_claim"]["result_sha256"]
    assert tdx.state()["volume"] == saved["volume"]
    assert posts(tdx.stage0, "commit") == []


# --- result sanity -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tamper,code",
    [
        (lambda r: dict(r, generation_written=r["generation_read"] + 2), "result_generation_invalid"),
        (lambda r: dict(r, vm_id="99999999-9999-4999-8999-999999999999"), "result_invalid"),
        (lambda r: dict(r, stage0_release="s0-other"), "result_invalid"),
        (lambda r: dict(r, wireguard=dict(r["wireguard"], peers=[])), "result_invalid"),
        (lambda r: dict(r, ssh_host_keys=["ssh-rsa AAAA"]), "result_invalid"),
        (lambda r: dict(r, rescue_host_key="ssh-ed25519 AAAA"), "result_invalid"),
        (lambda r: dict(r, image_plaintext_sha256="0" * 64), "image_digest_mismatch"),
        (lambda r: {k: v for k, v in r.items() if k != "fs_check"}, "result_invalid"),
    ],
)
def test_result_sanity_is_checked_before_anything_is_saved(tdx, tamper, code):
    tdx.stage0.tamper_result = tamper
    refused(code, tdx.client().run)
    state = tdx.state()
    assert state["pending_claim"]["result_sha256"] is None
    assert state["volume"]["generation_floor"] == 0 and state["boot"] is None
    assert posts(tdx.stage0, "commit") == []


def test_a_result_below_the_floor_is_generation_stale(tdx):
    tdx.client().run()
    tdx.new_boot()
    # A stage 0 that reads an older generation than the floor (reports read 0, written 1).
    tdx.stage0.tamper_result = lambda r: dict(r, generation_read=0, generation_written=1)
    refused("generation_stale", tdx.client().run)
    assert tdx.state()["volume"]["generation_floor"] == 1


def test_a_changed_header_in_an_unlock_result_is_refused(tdx):
    tdx.client().run()
    tdx.new_boot()
    tdx.stage0.tamper_result = lambda r: dict(r, header_sha256="0" * 64)
    refused("header_mismatch", tdx.client().run)


def test_a_whole_disk_rollback_is_refused_by_stage_0_with_the_floor(tdx):
    tdx.client().run()
    tdx.new_boot()
    tdx.disk.luks["record"]["generation"] = 0  # the record restored from before the last unlock
    refused("generation_stale", tdx.client().run)
    # The key went only to the attested stage 0 with the exact own log.
    assert len(posts(tdx.stage0, "keys")) == 1


# --- own completion and the lost commit -----------------------------------------------------------


def test_own_completion_is_recognised_without_a_fetch_keys_or_commit(tdx):
    tdx.client().run()
    before = list(tdx.stage0.requests)
    outcome = tdx.client().run()
    assert outcome.kind == "already_unlocked"
    after = tdx.stage0.requests[len(before):]
    assert not [entry for entry in after if entry[0] == "POST" or entry[1] == "/owner-vm/v1/result"]


def test_a_restart_from_inside_is_unlocked_once_it_waits(tdx):
    """The client takes the VM for unlocked while it restarts. Looking again waits, and unlocks the new
    boot, with every check, as soon as its boot stage answers; the old boot got its keys only once."""
    tdx.stage0.vanish_after_commit = True
    tdx.client().run()
    client, first = tdx.client(), tdx.stage0
    assert client.run().kind == "already_unlocked"
    assert client.look_again() is None  # it still restarts: nothing to do but wait
    tdx.new_boot(relaunch=False)
    with pytest.raises(ovm.UnlockedAgain) as again:
        client.look_again()
    assert again.value.outcome.kind == "unlocked" and again.value.outcome.state["boot"] != {}
    assert len(posts(first, "keys")) == len(posts(tdx.stage0, "keys")) == 1
    assert client.look_again() is None  # its SSH server is still starting


@pytest.mark.parametrize("state", ["stopped", "requested"])
def test_looking_again_ends_the_wait_for_a_stopped_vm_only(tdx, state):
    tdx.stage0.vanish_after_commit = True
    tdx.client().run()
    tdx.platform_state = state
    if state == "stopped":
        assert refused("vm_not_running", tdx.client().look_again).state == "stopped"
    else:
        assert tdx.client().look_again() is None


def test_a_refusal_that_waiting_does_not_change_ends_the_wait(tdx):
    tdx.client().run()
    tdx.new_boot()
    tdx.disk.luks["record"]["generation"] = 0
    refused("generation_stale", tdx.client().look_again)


def test_a_lost_commit_response_is_recognised_as_own_completion(tdx):
    class LostAnswer(ovm.Stage0Client):
        def commit(self, context, message, *, rescue):
            super().commit(context, message, rescue=rescue)
            raise ovm.Stage0Unreachable("the answer was lost")

    def factory(conn):
        endpoint = conn["endpoint"]
        return LostAnswer(endpoint["host"], endpoint["attest_port"], endpoint["owner_port"],
                          conn["claim_token"], 5.0)

    tdx.stage0.vanish_after_commit = True
    with pytest.raises(ovm.Stage0Unreachable):
        # The re-run path: no automatic resume (the same run resumes by default, below).
        tdx.client(stage0_factory=factory, resume_attempts=0).run()
    # Stage 0 handed over (it stops answering); the sealed launch is this client's own.
    outcome = tdx.client().run()
    assert outcome.kind == "already_unlocked"
    assert len(posts(tdx.stage0, "commit")) == 1


def test_a_commit_lost_before_stage_0_is_resent_on_the_exact_log(tdx):
    class Lost(ovm.Stage0Client):
        def commit(self, context, message, *, rescue):
            raise ovm.Stage0Unreachable("the request was lost")

    def factory(conn):
        endpoint = conn["endpoint"]
        return Lost(endpoint["host"], endpoint["attest_port"], endpoint["owner_port"],
                    conn["claim_token"], 5.0)

    with pytest.raises(ovm.Stage0Unreachable):
        tdx.client(stage0_factory=factory).run()
    assert tdx.stage0.stage == "ready_for_commit"
    outcome = tdx.client().run()
    assert outcome.kind == "unlocked"
    assert len(posts(tdx.stage0, "commit")) == 1 and len(posts(tdx.stage0, "keys")) == 1


# --- volume and identity ---------------------------------------------------------------------------


def test_the_first_claim_needs_a_verified_backup(make_world):
    world = make_world(backend="bare-metal", tee="tdx", backup=False)
    refused("key_backup_required", world.client().run)
    assert posts(world.stage0, "claim") == []


def test_a_swapped_or_blank_volume_is_refused_before_the_claim(tdx):
    tdx.client().run()
    tdx.new_boot()
    tdx.disk.luks["header_sha256"] = "0" * 64
    refused("header_mismatch", tdx.client().run)
    tdx.new_boot()
    tdx.disk.luks = None
    refused("volume_blank", tdx.client().run)
    assert all(not posts(stage0, "claim") for stage0 in tdx.stages[1:])


def test_another_vms_identity_or_tls_key_is_refused(tdx):
    tdx.identity_vm_id = "99999999-9999-4999-8999-999999999999"
    refused("instance_identity_mismatch", tdx.client().run)
    tdx.identity_vm_id = VM_ID
    original = tdx.connection_answer

    def other_key():
        answer = original()
        answer["bare_metal"]["stage0_spki_sha256"] = "0" * 64
        return answer

    tdx.connection_answer = other_key
    refused("instance_identity_mismatch", tdx.client().run)
    assert posts(tdx.stage0, "claim") == []


def test_unapproved_measurements_fail_the_evidence(tdx):
    tdx.hw_tdx["mrtd"] = "99" * 48
    error = refused("evidence_failed", tdx.client().run)
    assert "mrtd" in error.text and posts(tdx.stage0, "claim") == []


def test_a_concurrent_unlock_on_this_computer_refuses_at_once(tdx):
    with ovm.session_lock(VM_ID):
        refused("unlock_in_progress", tdx.client().run)


def test_stage_0_refuses_a_second_claim_of_the_boot(tdx):
    first = tdx.client()
    first._send_keys = crash
    with pytest.raises(Crash):
        first.run()
    other = tdx.client()
    state = tdx.state()
    message = ovm.build_claim(state, mode="first_claim", rescue=False, resume_first_claim=False,
                              stage0_spki_sha256=tdx.stage0.spki, expected_header_sha256=None)
    guest = other.stage0_factory(tdx.connection_answer())
    from chutes_attest.verifier import pinned_ssl_context

    with pytest.raises(ovm.Stage0Refused) as caught:
        guest.claim(pinned_ssl_context(tdx.stage0.cert_pem), message)
    assert caught.value.code == "claim_already_made"


# --- rescue ----------------------------------------------------------------------------------------


def test_rescue_fetches_the_result_under_the_exact_log_then_rescue_commits(tdx):
    tdx.client().run()
    tdx.new_boot()
    outcome = tdx.client().run(rescue=True)
    assert outcome.kind == "rescue"
    state = tdx.state()
    assert state["boot"]["rescue"] is True and state["ssh"]["rescue_host_key"]
    assert [label for label, _, _ in tdx.stage0.events] == [ovm.OWNERSHIP_EVENT, ovm.RESCUE_EVENT]
    assert posts(tdx.stage0, "rescue-commit") and not posts(tdx.stage0, "commit")
    assert state["volume"]["generation_floor"] == 2
    # A reconnect is recognised as own completion ([own, rescue] with this result).
    assert tdx.client().run().kind == "rescue_running"


def test_rescue_needs_an_unlocked_before_volume(tdx):
    refused("rescue_needs_initialised_volume", tdx.client().run, rescue=True)


# --- bare-metal SEV-SNP ---------------------------------------------------------------------------


def test_bare_metal_snp_binds_host_data_and_claims_each_launch_once(snp):
    outcome = snp.client().run()
    assert outcome.kind == "unlocked"
    state = snp.state()
    assert state["instance"]["last_claimed_launch_generation"] == 1
    assert state["pending_claim"]["launch_generation"] == 1
    assert snp.stage0.events == []  # no runtime register
    # The same launch answering locked again (a restarted stage 0 without a relaunch): refused.
    snp.new_boot(relaunch=False)
    refused("launch_already_claimed", snp.client().run)
    assert posts(snp.stage0, "claim") == []
    # A real relaunch (generation 2) unlocks.
    snp.new_boot()
    assert snp.client().run().kind == "unlocked"
    assert snp.state()["instance"]["last_claimed_launch_generation"] == 2


def test_bare_metal_snp_persists_the_launch_before_claiming(snp):
    client = snp.client()
    client._send_keys = crash
    with pytest.raises(Crash):
        client.run()
    assert snp.state()["instance"]["last_claimed_launch_generation"] == 1
    refused("claim_session_lost", snp.client().run)


def test_bare_metal_snp_read_only_copy_never_claims(snp):
    st.update(VM_ID, lambda value: value["instance"].update(snp_releaser=False))
    refused("snp_single_releaser", snp.client().run)
    assert posts(snp.stage0, "claim") == []


def test_bare_metal_snp_refuses_a_launch_the_api_shows_sealed(snp):
    snp.sealed = True
    refused("launch_already_handed_over", snp.client().run)
    assert posts(snp.stage0, "claim") == []


def test_bare_metal_snp_refuses_another_host_data(snp):
    snp.host_data = lambda generation: ovm.snp_host_data("0" * 64, VM_ID, generation)
    refused("host_data_mismatch", snp.client().run)


def test_bare_metal_snp_recognises_its_own_sealed_launch(snp):
    snp.stage0.vanish_after_commit = True
    assert snp.client().run().kind == "unlocked"
    assert snp.client().run().kind == "already_unlocked"


# --- stage 0 not answering after the keys (outcome unknown) --------------------------------------


def stage0_factory(client_class):
    def factory(conn):
        endpoint = conn["endpoint"]
        return client_class(endpoint["host"], endpoint["attest_port"], endpoint["owner_port"],
                            conn["claim_token"], 5.0)

    return factory


def flaky(world, method, failures, *, path, when=lambda s0: s0.keys is not None):
    """A stage-0 client whose ``method`` drops (``RemoteProtocolError``) the first ``failures``
    calls made while ``when(the current stage 0)`` holds (by default: once it received keys)."""
    left = [failures]

    def dropping(self, *args, **kwargs):
        if when(world.stage0) and left[0] > 0:
            left[0] -= 1
            raise ovm.Stage0Unreachable(f"{path}: RemoteProtocolError")
        return getattr(ovm.Stage0Client, method)(self, *args, **kwargs)

    return stage0_factory(type("Flaky", (ovm.Stage0Client,), {method: dropping}))


def flaky_identity(world, failures):
    """A stage-0 client whose ``/vm/identity`` drops (``RemoteProtocolError``, as on hardware during
    the 8-vCPU first format) the first ``failures`` reads after the current stage 0 received keys."""
    return flaky(world, "identity", failures, path="/vm/identity")


def resume_sleeps(sleeps):
    return [seconds for seconds in sleeps if seconds == ovm.RESUME_DELAY_SECONDS]


def test_snp_stage_0_dropping_after_the_keys_resumes_the_same_claim_in_the_same_run(snp):
    snp.stage0.polls_needed = 3  # the format takes a while
    sleeps = []
    outcome = snp.client(stage0_factory=flaky_identity(snp, 1), sleep=sleeps.append).run()
    assert outcome.kind == "unlocked"
    assert resume_sleeps(sleeps) == [ovm.RESUME_DELAY_SECONDS]
    assert (
        "stage 0 did not answer after your keys were sent (stage0_unreachable: /vm/identity: "
        "RemoteProtocolError): the outcome is unknown. Resuming your claim of launch 1 in 15 s "
        "(1 of 3); your keys are never sent again."
    ) in snp.lines
    # One claim, one key release, then the result and the commit of that same claim and launch.
    assert [len(posts(snp.stage0, path)) for path in ("claim", "keys", "commit")] == [1, 1, 1]
    state = snp.state()
    assert state["pending_claim"]["claim_sha256"] == snp.stage0.claim_sha
    assert state["pending_claim"]["committed"] is True and state["pending_claim"]["launch_generation"] == 1
    assert state["instance"]["last_claimed_launch_generation"] == 1
    assert state["volume"]["state"] == "initialised" and state["volume"]["generation_floor"] == 1


def test_the_resume_is_bounded_and_the_owners_re_run_still_completes(snp):
    sleeps = []
    refused("stage0_unreachable", snp.client(stage0_factory=flaky_identity(snp, 99), sleep=sleeps.append).run)
    assert resume_sleeps(sleeps) == [ovm.RESUME_DELAY_SECONDS] * ovm.RESUME_ATTEMPTS
    assert any("(3 of 3)" in line for line in snp.lines)
    assert any(line.startswith("The outcome of the unlock is still unknown") for line in snp.lines)
    assert [len(posts(snp.stage0, path)) for path in ("claim", "keys", "commit")] == [1, 1, 0]
    # The re-run resumes the same claim (as on hardware): the result and the commit, the keys never resent.
    assert snp.client().run().kind == "unlocked"
    assert [len(posts(snp.stage0, path)) for path in ("claim", "keys", "commit")] == [1, 1, 1]


def test_a_resume_never_claims_or_sends_keys_to_another_launch(snp):
    relaunched = []

    def sleep(seconds):
        if seconds == ovm.RESUME_DELAY_SECONDS and not relaunched:
            relaunched.append(snp.new_boot())  # the VM restarted meanwhile: launch 2 waits, locked

    error = refused("stage0_unreachable", snp.client(stage0_factory=flaky_identity(snp, 1), sleep=sleep).run)
    assert isinstance(error, ovm.ResumeEnded)
    assert "(launch 2), not the boot that received your keys: nothing more was sent" in error.text
    assert posts(relaunched[0], "claim") == [] and posts(relaunched[0], "keys") == []
    assert snp.state()["pending_claim"]["launch_generation"] == 1
    assert snp.state()["instance"]["last_claimed_launch_generation"] == 1


def test_a_resume_stops_when_the_pending_claim_changed_on_this_computer(snp):
    def sleep(seconds):
        if seconds == ovm.RESUME_DELAY_SECONDS:
            st.update(VM_ID, lambda value: value["pending_claim"].update(claim_sha256="1" * 64))

    error = refused("stage0_unreachable", snp.client(stage0_factory=flaky_identity(snp, 1), sleep=sleep).run)
    assert isinstance(error, ovm.ResumeEnded) and "pending claim on this computer changed" in error.text
    assert posts(snp.stage0, "commit") == []


def test_a_lost_commit_response_resumes_to_own_completion_in_the_same_run(tdx):
    class LostAnswer(ovm.Stage0Client):
        def commit(self, context, message, *, rescue):
            super().commit(context, message, rescue=rescue)
            raise ovm.Stage0Unreachable("the answer was lost")

    def factory(conn):
        endpoint = conn["endpoint"]
        return LostAnswer(endpoint["host"], endpoint["attest_port"], endpoint["owner_port"],
                          conn["claim_token"], 5.0)

    tdx.stage0.vanish_after_commit = True
    sleeps = []
    assert tdx.client(stage0_factory=factory, sleep=sleeps.append).run().kind == "already_unlocked"
    assert resume_sleeps(sleeps) == [ovm.RESUME_DELAY_SECONDS]
    assert len(posts(tdx.stage0, "commit")) == 1 and len(posts(tdx.stage0, "keys")) == 1


def test_stage_0_not_answering_before_any_key_is_not_resumed(snp):
    snp.stage0.reachable = False
    sleeps = []
    error = refused("stage0_unreachable", snp.client(sleep=sleeps.append).run)
    assert not isinstance(error, ovm.KeysOutcomeUnknown)
    assert sleeps == [] and posts(snp.stage0, "claim") == []


def test_the_resume_line_prints_a_refusals_text_inert(snp):
    """From the second try the resume line names a transient refusal, whose text
    can embed third-party text (chutes-attest's VerifierUnavailable): printed inert, never raw.
    A transient refusal that is not stage 0's counts as a try (2 of 3)."""
    from chutes_attest.tdx_verify import VerifierUnavailable

    hostile = "collateral \x1b]52;c;Y3VybA==\x07 stale"
    armed = []

    def sleep(seconds):
        if seconds == ovm.RESUME_DELAY_SECONDS and not armed:
            armed.append(True)

    def verify(connection, manifest, gcp_identity):
        if armed == [True]:
            armed.append(False)  # once, on the first resumed attempt
            raise VerifierUnavailable(hostile)
        return snp.verifier(connection, manifest, gcp_identity)

    outcome = snp.client(stage0_factory=flaky_identity(snp, 1), verify=verify, sleep=sleep).run()
    assert outcome.kind == "unlocked"
    printed = [line for line in snp.lines if line.startswith("the resume did not complete")]
    assert printed == [
        "the resume did not complete (verifier_unavailable: no verdict: collateral \\x1b]52;c;Y3VybA==\\x07 "
        "stale): the outcome is unknown. Resuming your claim of launch 1 in 15 s (2 of 3); your keys are "
        "never sent again."
    ]
    assert not any("\x1b" in line or "\x07" in line for line in snp.lines)
    assert [len(posts(snp.stage0, path)) for path in ("claim", "keys", "commit")] == [1, 1, 1]


def _closed_port() -> int:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def lost_keys(*, delivered=False, unsent=False):
    """A stage-0 client whose keys request fails. ``unsent``: its connection is refused (a port no
    one listens on; httpx ConnectError, so no byte left). Otherwise its answer is lost
    (``ReadTimeout``) after the request reached stage 0 (``delivered``) or not: the outcome is
    unknown to the client."""
    port = _closed_port()

    class Lost(ovm.Stage0Client):
        def keys(self, context, message):
            if unsent:
                self.owner_port, saved = port, self.owner_port
                try:
                    return super().keys(context, message)
                finally:
                    self.owner_port = saved
            if delivered:
                super().keys(context, message)
            raise ovm.Stage0Unreachable("/owner-vm/v1/keys: ReadTimeout")

    return stage0_factory(Lost)


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
def test_a_keys_request_that_never_left_refuses_once_stage_0_still_waits_for_keys(make_world, monkeypatch, tee):
    """The keys request's connection failed before any byte was sent, so stage 0 cannot
    hold the keys. The resumed session finds it still "waiting for keys" and refuses at once
    (``keys_not_delivered``: Stop and Start) instead of waiting 4 hours; the keys are never resent.
    (A simulated clock and a short limit: a client that waits instead fails fast, stage0_timeout.)"""
    monkeypatch.setattr(ovm, "WAIT_LIMIT_SECONDS", 60)
    world = make_world(backend="bare-metal", tee=tee)
    sleeps, clock = [], [0.0]

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    client = world.client(stage0_factory=lost_keys(unsent=True), sleep=sleep, monotonic=lambda: clock[0])
    error = refused("keys_not_delivered", client.run)
    assert error.text == ovm.keys_not_delivered_text(VM_ID)
    assert f"Stop the VM and Start it (vms vm stop {VM_ID}, vms vm start {VM_ID})" in error.text
    assert sleeps == [ovm.RESUME_DELAY_SECONDS]  # one resume, and no wait poll
    assert (
        "your keys request did not reach stage 0 (stage0_unreachable: /owner-vm/v1/keys: ConnectError): its "
        "connection failed before anything was sent. Resuming your claim of launch 1 in 15 s (1 of 3); your "
        "keys are never sent again."
    ) in world.lines
    assert "stage 0: waiting for keys" not in world.lines
    assert world.stage0.keys is None and posts(world.stage0, "keys") == []
    assert world.state()["pending_claim"]["keys_sent"] is True and posts(world.stage0, "commit") == []


def test_a_keys_request_that_never_left_with_stage_0_silent_names_stop_and_start(snp):
    """The keys request never left and stage 0 does not answer again: after the last try the client
    says so (nothing was released) and names Stop and Start, not a re-run."""
    gone = []

    def sleep(seconds):
        if not gone:
            gone.append(True)
            snp.stage0.reachable = False

    refused("stage0_unreachable", snp.client(stage0_factory=lost_keys(unsent=True), sleep=sleep).run)
    assert snp.lines[-1] == ovm.RESUME_UNSENT_LAST.format(vm_id=VM_ID)
    assert any("(3 of 3)" in line and "the keys never left this computer" in line for line in snp.lines)
    assert posts(snp.stage0, "keys") == []


@pytest.mark.parametrize("delivered", [True, False], ids=["reached stage 0", "did not reach stage 0"])
def test_a_keys_request_whose_outcome_is_unknown_keeps_resuming(snp, monkeypatch, delivered):
    """The keys request may have left (its answer was lost): the outcome is unknown, so the client
    keeps resuming. It waits while stage 0 works and commits, or, while stage 0 says "waiting for
    keys", keeps waiting up to the wait limit (stage0_timeout); never keys_not_delivered."""
    monkeypatch.setattr(ovm, "WAIT_LIMIT_SECONDS", 30)
    clock = [0.0]

    def sleep(seconds):
        clock[0] += seconds

    client = snp.client(stage0_factory=lost_keys(delivered=delivered), sleep=sleep, monotonic=lambda: clock[0])
    if delivered:
        assert client.run().kind == "unlocked"
        assert [len(posts(snp.stage0, path)) for path in ("keys", "commit")] == [1, 1]
    else:
        refused("stage0_timeout", client.run)
        assert "stage 0: waiting for keys" in snp.lines and posts(snp.stage0, "keys") == []
    assert any(
        "(stage0_unreachable: /owner-vm/v1/keys: ReadTimeout): the outcome is unknown. Resuming" in line
        for line in snp.lines
    )


@pytest.mark.parametrize(("tee", "code"), [("sev-snp", "launch_already_claimed"), ("tdx", "stage0_unreachable")])
def test_a_resume_finding_a_new_boot_of_the_same_launch_sends_nothing(make_world, tee, code):
    """Stage 0 restarted within the same launch (a new boot and TLS key). SNP refuses
    ``launch_already_claimed`` (each launch is claimed once), the register backends end the resume
    (``ResumeEnded``); nothing reaches the new stage 0."""
    world = make_world(backend="bare-metal", tee=tee)
    restarted = []

    def sleep(seconds):
        if seconds == ovm.RESUME_DELAY_SECONDS and not restarted:
            restarted.append(world.new_boot(relaunch=False))

    error = refused(code, world.client(stage0_factory=flaky_identity(world, 1), sleep=sleep).run)
    first, new = world.stages[0], restarted[0]
    assert new.launch_generation == first.launch_generation == 1 and new.spki != first.spki
    if tee == "sev-snp":
        assert error.text == "launch 1 was already claimed once; restart the VM"
    else:
        assert isinstance(error, ovm.ResumeEnded) and f"boot {new.boot_id} (launch 1), not the boot" in error.text
    assert new.requests and posts(new, "claim") == [] and posts(new, "keys") == []
    assert len(posts(first, "keys")) == 1 and world.state()["pending_claim"]["boot_id"] == first.boot_id


@pytest.mark.parametrize("name", ["tdx", "gcp"])
def test_a_resume_never_claims_or_sends_keys_after_a_restart_on_the_register_backends(request, name):
    """Bare-metal TDX (a relaunch) and GCP SEV-SNP (an in-place reset) restarted
    during the wait. The new boot's log is empty, so the releaser decides a claim: ResumeEnded."""
    world = request.getfixturevalue(name)
    restarted = []

    def sleep(seconds):
        if seconds == ovm.RESUME_DELAY_SECONDS and not restarted:
            restarted.append(world.new_boot())

    options = dict(stage0_factory=flaky(world, "status", 1, path="/owner-vm/v1/status"), sleep=sleep)
    client = gcp_client(world, **options) if name == "gcp" else world.client(**options)
    error = refused("stage0_unreachable", client.run)
    assert isinstance(error, ovm.ResumeEnded) and "not the boot that received your keys" in error.text
    new = restarted[0]
    assert new.requests and posts(new, "claim") == [] and posts(new, "keys") == []
    assert len(posts(world.stages[0], "keys")) == 1


def test_a_resume_never_sends_keys_even_when_the_releaser_decides_to(snp):
    """The guard's send_keys half (an honest releaser never reaches it): a releaser
    deciding send_keys in a resumed session gets ResumeEnded; the keys went to stage 0 once."""

    class Eager(ovm.Releaser):
        def decide(self, obs, state, session):
            decision = super().decide(obs, state, session)
            if session.claim_sha256 is None and decision.action in ovm.RELEASED_ACTIONS:
                return ovm.Decision("send_keys")
            return decision

    error = refused("stage0_unreachable",
                    snp.client(stage0_factory=flaky_identity(snp, 1), releaser=Eager()).run)
    assert isinstance(error, ovm.ResumeEnded)
    assert len(posts(snp.stage0, "keys")) == 1 and posts(snp.stage0, "commit") == []


def test_a_non_transient_refusal_during_a_resume_ends_it_at_once(snp):
    """During a resume only transient refusals count as tries; stage 0 refusing the
    boot ends it at once."""
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        snp.stage0.stage, snp.stage0.refusal = "refused", "key_rejected"

    refused("key_rejected", snp.client(stage0_factory=flaky_identity(snp, 1), sleep=sleep).run)
    assert resume_sleeps(sleeps) == [ovm.RESUME_DELAY_SECONDS]
    assert not any("(2 of 3)" in line for line in snp.lines)
    assert len(posts(snp.stage0, "keys")) == 1 and posts(snp.stage0, "commit") == []


def test_another_unlock_holding_the_lock_ends_the_resume_with_the_outcome_unknown(snp):
    """The session lock is free during the 15 s wait; a connect started in
    another terminal meanwhile ends the resume (unlock_in_progress), whose text says the outcome is
    still unknown. Nothing more is sent."""
    import contextlib

    sleeps = []
    with contextlib.ExitStack() as held:

        def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 1:
                held.enter_context(ovm.session_lock(VM_ID))

        error = refused("unlock_in_progress", snp.client(stage0_factory=flaky_identity(snp, 1), sleep=sleep).run)
    assert error.text == ovm.RESUME_LOCKED and "the outcome of your unlock is still unknown" in error.text
    assert resume_sleeps(sleeps) == [ovm.RESUME_DELAY_SECONDS]
    assert len(posts(snp.stage0, "keys")) == 1 and posts(snp.stage0, "commit") == []


@pytest.mark.parametrize("case", ["after the claim, before the keys", "a previous boot's committed claim"])
def test_a_drop_before_this_session_released_keys_is_never_resumed(tdx, case):
    """Only a session that released keys resumes. A pending claim whose keys were not sent, or an
    earlier boot's committed claim, ends at the drop."""
    if case == "a previous boot's committed claim":
        assert tdx.client().run().kind == "unlocked"
        tdx.new_boot()

        def when(s0):
            return True
    else:

        def when(s0):
            return s0.claim is not None and s0.keys is None

    sleeps = []
    factory = flaky(tdx, "status", 99, path="/owner-vm/v1/status", when=when)
    error = refused("stage0_unreachable", tdx.client(stage0_factory=factory, sleep=sleeps.append).run)
    assert not isinstance(error, (ovm.KeysOutcomeUnknown, ovm.ResumeEnded))
    assert sleeps == [] and posts(tdx.stage0, "keys") == []


@pytest.mark.parametrize("after_keys", [False, True], ids=["before the keys", "after the keys"])
def test_a_state_removed_meanwhile_keeps_the_original_refusal(snp, after_keys):
    """A state removed while stage 0 drops (``chutes vm forget`` in another terminal)
    never replaces the refusal with a state error; the cheap checks come first."""

    class Gone(ovm.Stage0Client):
        def identity(self, context):
            if (snp.stage0.keys is not None) == after_keys:
                st.state_path(VM_ID).unlink()
                raise ovm.Stage0Unreachable("/vm/identity: RemoteProtocolError")
            return super().identity(context)

    sleeps = []
    error = refused("stage0_unreachable", snp.client(stage0_factory=stage0_factory(Gone), sleep=sleeps.append).run)
    assert type(error) is ovm.Stage0Unreachable and error.text == "/vm/identity: RemoteProtocolError"
    assert sleeps == []


# --- owner_fs_needs_repair: the client names the remedy -------------------------------------------


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
def test_owner_fs_needs_repair_names_rescue_e2fsck_and_a_normal_unlock(make_world, tee):
    world = make_world(backend="bare-metal", tee=tee)
    assert world.client().run().kind == "unlocked"
    world.new_boot()
    stage0, honest = world.stage0, world.stage0.handle_keys

    def needs_repair(message):
        # Stage 0 opens the volume with the keys, then refuses the handover (as on hardware).
        answer = honest(message)
        stage0.stage, stage0.refusal = "refused", "owner_fs_needs_repair"
        return answer

    stage0.handle_keys = needs_repair
    error = refused("owner_fs_needs_repair", world.client().run)
    assert error.text == (
        "stage 0 refused this boot: your OS's filesystem needs a repair, and this boot stays refused. "
        f"Stop the VM and Start it (vms vm stop {VM_ID}, vms vm start {VM_ID}), then unlock it "
        f"into rescue: vms vm unlock {VM_ID} --rescue. In the rescue shell (vms vm connect {VM_ID}) "
        f"run e2fsck -y /dev/mapper/owner-root, then reboot; then unlock it normally (vms vm connect {VM_ID})."
    )
    assert posts(stage0, "commit") == []
    # Any other refusal keeps the generic text.
    world.new_boot()
    world.stage0.stage, world.stage0.refusal = "refused", "generation_stale"
    assert refused("generation_stale", world.client().run).text == "stage 0 refused this boot"


# --- GCP SEV-SNP -----------------------------------------------------------------------------------


def test_gcp_snp_unlock_replays_pcr15_and_uses_the_endorsed_firmware(gcp):
    outcome = gcp_client(gcp).run()
    assert outcome.kind == "unlocked"
    manifest = gcp.verifier.manifests[-1]
    assert manifest.snp.measurement_upper() == GCP_FIRMWARE.upper()
    label, _, digest = gcp.stage0.events[0]
    assert label == ovm.OWNERSHIP_EVENT
    own = ovm.replay("00" * 32, [ovm.Event(label, {}, digest)], "sha256")
    assert manifest.snp.vtpm_pcrs["15"].upper() == own  # after the claim: PCR15 = replay([own])
    assert gcp.verifier.manifests[0].snp.vtpm_pcrs["15"] == "0" * 64  # before the claim: the zero baseline
    assert set(manifest.snp.vtpm_pcrs) == {"4", "7", "8", "9", "15"}
    assert gcp.state()["instance"]["instance_id"] == INSTANCE_ID
    assert ("report", {"stage": "unlocked"}) in gcp.platform.calls
    assert any(line.startswith("Google firmware ") and "endorsed 2026-06-01" in line for line in gcp.lines)


def test_gcp_snp_refreshes_the_index_once_on_unknown_firmware(gcp):
    gcp.stage0.firmware_measurement = "7f" * 48
    fetched = []

    def fetch(url, limit):
        fetched.append(url)
        blob, _ = endorsement({4: "7f" * 48}, endorsed_at=dt.datetime(2026, 7, 1, tzinfo=dt.timezone.utc))
        return blob

    assert gcp_client(gcp, endorsement_fetch=fetch).run().kind == "unlocked"
    assert fetched == ["https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/sevsnp/" + "7f" * 48 + ".binarypb"]


def test_gcp_snp_refuses_firmware_below_the_signed_floor(gcp):
    gcp.stage0.firmware_measurement = "70" * 48
    old, uefi = endorsement({4: "70" * 48}, endorsed_at=dt.datetime(2025, 6, 1, tzinfo=dt.timezone.utc))
    install_endorsement(fw.firmware_dir(), old, uefi)
    with pytest.raises(fw.FirmwareRefusal) as caught:
        gcp_client(gcp).run()
    assert caught.value.code == "firmware_below_floor"
    assert posts(gcp.stage0, "claim") == []


def test_gcp_snp_refuses_firmware_endorsed_for_another_vcpu_count(gcp):
    gcp.stage0.firmware_measurement = "6e" * 48  # endorsed for 8 vCPUs; the shape has 4
    with pytest.raises(fw.FirmwareRefusal) as caught:
        gcp_client(gcp).run()
    assert caught.value.code == "firmware_vcpu_mismatch"


def test_gcp_snp_refuses_another_instance(gcp):
    gcp_client(gcp).run()
    gcp.new_boot()
    st.update(VM_ID, lambda value: value["instance"].update(instance_id=INSTANCE_ID + 1))
    refused("instance_identity_mismatch", gcp_client(gcp).run)
    assert posts(gcp.stage0, "claim") == []


def test_gcp_snp_in_place_reset_unlocks_again(gcp):
    assert gcp_client(gcp).run().kind == "unlocked"
    gcp.new_boot()  # GCP resets in place: a new boot of the same instance
    assert gcp_client(gcp).run().kind == "unlocked"
    assert gcp.state()["volume"]["generation_floor"] == 2


# --- the pure releaser ------------------------------------------------------------------------------


def test_the_releaser_decides_without_side_effects(tdx):
    """``Releaser.decide`` is the one interface: a recovering session (no claim in memory) never
    gets ``send_keys``, whatever the observation."""
    client = tdx.client()
    client._send_keys = crash
    with pytest.raises(Crash):
        client.run()
    state = tdx.state()
    pending = state["pending_claim"]
    entry = __import__("chutes.entrypoint.owner_vm_release", fromlist=["x"]).verify_entry(tdx.entry_dict)
    event = ovm.Event(label=ovm.OWNERSHIP_EVENT, body={
        "vm_id": VM_ID, "stage0_release": RELEASE,
        "claim_key_set_sha256": st.claim_key_set_sha256(state["keys"]["claim_key_set"]),
        "claim_key_spki_sha256": ovm.claim_key_spki_sha256(state), "boot_id": pending["boot_id"],
        "stage0_spki_sha256": pending["stage0_spki_sha256"], "claim_sha256": pending["claim_sha256"],
        "source_sha256": None,
    }, digest="0" * 96)
    evidence = ovm.Evidence(True, (), pending["stage0_spki_sha256"], "pem", None, None, "Intel TDX")
    obs = ovm.Observation(
        connection=tdx.connection_answer(), entry=entry, evidence=evidence, log=[event],
        status={"stage": "claimed", "boot_id": pending["boot_id"], "launch_generation": 1},
        identity={"vm_id": VM_ID, "owner_user_id": state["owner"], "launch_generation": 1},
        volume=None, rescue_requested=False, catalog_status="active",
    )
    obs.connection["bare_metal"]["stage0_spki_sha256"] = pending["stage0_spki_sha256"]
    releaser = ovm.Releaser()
    same = ovm.Session(claim_sha256=pending["claim_sha256"])
    assert releaser.decide(obs, state, same).action == "send_keys"
    assert releaser.decide(obs, state, ovm.Session()).code == "claim_session_lost"
    other = ovm.Session(claim_sha256="1" * 64)
    assert releaser.decide(obs, state, other).code == "claim_session_lost"


# --- an imported image as the first-claim source ---------------------------------------------------

IMAGE = {
    "type": "image", "os": "ubuntu-24.04", "image_id": "77777777-7777-4777-8777-777777777777",
    "header_sha256": "1" * 64, "ciphertext_sha256": "2" * 64, "plaintext_sha256": "3" * 64,
    "plaintext_bytes": 3 * 1024**3, "image_key": st.b64(b"i" * 32),
}


def _with_image(world):
    st.update(VM_ID, lambda value: value.update(source=dict(IMAGE)))
    record = store_record(IMAGE["image_id"], header_sha256=IMAGE["header_sha256"],
                          ciphertext_sha256=IMAGE["ciphertext_sha256"],
                          plaintext_sha256=IMAGE["plaintext_sha256"],
                          plaintext_bytes=IMAGE["plaintext_bytes"])
    world.image_record = read_grant(record, VM_ID, "https://store.example/chutes-owner-vm/v1/images/u/i?sig=x")


def test_an_image_first_claim_sends_the_image_source_to_the_attested_stage_0(tdx):
    _with_image(tdx)
    assert tdx.client().run().kind == "unlocked"
    source = tdx.stage0.keys["source"]
    assert source == {"type": "image", "url": tdx.image_record["download_url"],
                      "ciphertext_sha256": "2" * 64, "plaintext_sha256": "3" * 64,
                      "plaintext_bytes": 3 * 1024**3, "header_sha256": "1" * 64,
                      "image_key": IMAGE["image_key"]}
    # The read grant names this VM and image; the image key never reaches the platform.
    assert ("read-grant", {"vm_id": VM_ID, "image_id": IMAGE["image_id"]}) in tdx.platform.calls
    assert IMAGE["image_key"] not in repr(tdx.platform.calls)


def test_an_edited_image_digest_in_the_store_is_refused_before_any_key(tdx):
    _with_image(tdx)
    tdx.image_record["ciphertext_sha256"] = "9" * 64
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        tdx.client().run()
    assert caught.value.code == "image_digest_mismatch"
    assert tdx.stage0.keys is None and posts(tdx.stage0, "keys") == []


def test_an_image_larger_than_the_volume_is_refused_before_the_claim(tdx):
    _with_image(tdx)
    st.update(VM_ID, lambda value: value["source"].update(plaintext_bytes=65 * 1024**3))
    refused("image_too_large", tdx.client().run)
    assert posts(tdx.stage0, "claim") == []
