"""``EndpointClient`` on a TDX VM endpoint: the view row from the listing, the VM's evidence for a
fresh nonce, the rows in order with their refusal codes, the verdict cache per (instance, key),
affinity, E2E v2 through the gateway's relay, and the extractive-output check. The VM, the
validator and Google's and Intel's verifiers are fakes (``vm_endpoint_support``); the client, the
trust file v3 and the E2E code are the real ones."""

import base64
import copy
import json
import logging

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from chutes.endpoint import client as client_module  # noqa: E402
from chutes.endpoint import vm_verify  # noqa: E402
from chutes.endpoint.client import (  # noqa: E402
    EndpointClient,
    EndpointHTTPError,
    EndpointOutputRefused,
    EndpointRefusal,
    EndpointVerificationFailed,
)
from vm_endpoint_support import (  # noqa: E402
    CALLER,
    CFV_A,
    CFV_B,
    DEBUG,
    INSTANCE,
    INSTANCE_2,
    KEY,
    OTHER_CALLER,
    OTHER_PROJECT,
    REGISTERS,
    SEPT_VE_DISABLE,
    VALIDATOR,
    Site,
    Vm,
    VmValidator,
    document,
    exact_entry,
    follow_entry,
    install_verifiers,
    measurement_key,
    save_vm_trust,
)

BODY = {
    "model": "m",
    "messages": [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "please read the following report carefully"},
    ],
}


@pytest.fixture
def site(monkeypatch, tmp_path):
    return Site(monkeypatch, tmp_path)


@pytest.fixture
def verifiers(monkeypatch):
    return install_verifiers(monkeypatch)


def make_client(site, validator, *, check=None, markers=(), **kwargs):
    trust = save_vm_trust(site, output_check=check, markers=markers)
    return EndpointClient(
        VALIDATOR, trust.endpoint_id, KEY, trust, session=validator.session(), **kwargs
    )


def failed(exc_info):
    rows = exc_info.value.rows
    return exc_info.value.code, [row["row"] for row in rows if row["status"] == "fail"]


# --- a pass ----------------------------------------------------------------------------------------


def test_a_verified_vm_answers_the_call(site, verifiers):
    vm = Vm()
    validator = VmValidator([vm])
    client = make_client(site, validator)
    answer = client.call("/v1/compress", BODY)
    assert answer["messages"][1]["content"] == "please the report"
    assert [row["row"] for row in client.last_rows] == ["view", *vm_verify.ROWS]
    assert all(row["status"] == "pass" for row in client.last_rows)
    assert validator.events == ["instances", "evidence", "e2e"]
    # The evidence nonce is 32 fresh random bytes; the E2E envelope is bound to the GCE instance id.
    nonce = validator.requests[1]["params"]["nonce"]
    assert len(bytes.fromhex(nonce)) == 32 and vm.attest_calls == [nonce]
    assert validator.requests[2]["headers"]["X-Instance-Id"] == INSTANCE
    assert verifiers.provenance == [("487213596071", "us-central1-a", INSTANCE)]


def test_a_firmware_following_entry_verifies(site, verifiers):
    vm = Vm()
    vm.quote_options["registers"] = {
        **REGISTERS,
        "rtmr0": vm_verify.fold(follow_entry()["rtmr0_template"], CFV_A),
    }
    validator = VmValidator([vm], documents=[document([follow_entry()])])
    assert make_client(site, validator).call("/v1/compress", BODY)["messages"]


# --- the view row (from the listing) ----------------------------------------------------------------


@pytest.mark.parametrize(
    "change, code",
    [
        ({"callers": [OTHER_CALLER]}, "endpoint_callers_changed"),
        ({"owner_id": "11111111-1111-4111-8111-111111111111"}, "endpoint_view_changed"),
        ({"routes": [{"path": "/v1/other", "stream": False}]}, "endpoint_view_changed"),
        ({"vm": "image_sha256"}, "endpoint_view_changed"),
        ({"vm": "measurement_key_sha256"}, "endpoint_view_changed"),
        ({"vm": "machine_type"}, "endpoint_view_changed"),
        ({"vm": "region"}, "endpoint_view_changed"),
    ],
)
def test_the_listing_must_name_the_trust_file_s_endpoint(site, verifiers, change, code):
    """The vm block is compared (image, key fingerprint, machine type, region)."""
    vm = Vm()
    validator = VmValidator([vm])
    if "vm" in change:
        name = change["vm"]
        other = {
            "image_sha256": "f" * 64,
            "measurement_key_sha256": "e" * 64,
            "machine_type": "c3-standard-8",
            "region": "us-east4",
        }[name]
        validator.listing["vm"][name] = other
    else:
        validator.listing.update(change)
    client = make_client(site, validator)
    with pytest.raises(EndpointRefusal) as exc:
        client.call("/v1/compress", BODY)
    assert exc.value.code == code
    assert "evidence" not in validator.events and "e2e" not in validator.events


# --- the listing row ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"instance_id": INSTANCE_2},  # differs from gce.instance_id
        {"gce": {"project_number": "0487", "zone": "us-central1-a", "instance_id": INSTANCE}},
        {"gce": {"project_number": "487213596071", "zone": "uscentral1", "instance_id": INSTANCE}},
        {
            "gce": {
                "project_number": "487213596071",
                "zone": "us-central1-a",
                "instance_id": INSTANCE,
                "x": 1,
            }
        },
        {"e2e_pubkey": base64.b64encode(b"k" * 1183).decode()},
        {
            "instance_id": "18446744073709551616",
            "gce": {
                "project_number": "487213596071",
                "zone": "us-central1-a",
                "instance_id": "18446744073709551616",
            },
        },
    ],
)
def test_a_malformed_listing_entry_is_refused_before_any_evidence(site, verifiers, changes):
    vm = Vm()
    validator = VmValidator([vm])
    validator.entry_changes[INSTANCE] = changes
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_vm_listing_invalid"
    assert validator.events == ["instances"]


def test_a_listed_document_that_is_not_canonical_base64_is_refused(site, verifiers):
    validator = VmValidator([Vm()])
    validator.listing_changes = {
        "measurements": [{"document_b64": "e30", "signature_b64": "x", "document_sha256": "0" * 64}]
    }
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_vm_listing_invalid"


def test_the_listing_bound_is_4_mib(site, verifiers, monkeypatch):
    assert client_module.MAX_VM_LISTING_BYTES == 4 * 1024 * 1024
    validator = VmValidator([Vm()])
    seen = []
    original = client_module.EndpointClient._get_json

    def spy(self, suffix, params, limit):
        seen.append((suffix, limit))
        return original(self, suffix, params, limit)

    monkeypatch.setattr(client_module.EndpointClient, "_get_json", spy)
    make_client(site, validator).discover()
    assert seen == [("/instances", 4 * 1024 * 1024)]


# --- evidence and quote ------------------------------------------------------------------------------


def test_an_attest_answer_breaking_the_reader_rules_is_refused(site, verifiers):
    vm = Vm()
    vm.mutate_attest = lambda value: {**value, "extra": 1}
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_attest_invalid", ["evidence"])


def test_a_debug_td_is_refused_by_the_quote_row(site, verifiers):
    """A debug TD fails the quote row's not_debug check."""
    vm = Vm()
    vm.quote_options["attributes"] = SEPT_VE_DISABLE | DEBUG
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_quote_refused", ["quote"])
    quote = next(row for row in exc.value.rows if row["row"] == "quote")
    assert [c["name"] for c in quote["checks"] if c["status"] == "fail"] == ["not_debug"]


def test_td_attributes_outside_production_are_refused(site, verifiers):
    """TD attributes without SEPT_VE_DISABLE fail the quote row's td_attributes check."""
    vm = Vm()
    vm.quote_options["attributes"] = 0
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    quote = next(row for row in exc.value.rows if row["row"] == "quote")
    assert exc.value.code == "endpoint_vm_quote_refused"
    assert [c["name"] for c in quote["checks"] if c["status"] == "fail"] == ["td_attributes"]


def test_a_tcb_status_out_of_date_is_refused(site, verifiers):
    verifiers.status = "OutOfDate"
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_quote_refused", ["quote"])


def test_intel_refusing_the_quote_is_decided_and_no_verdict_is_incomplete(site, verifiers):
    verifiers.quote_error = verifiers.rejected("Intel DCAP verification failed: bad signature")
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_quote_refused", ["quote"])
    assert verifiers.provenance == []  # provider_root only after every other row passed


def test_no_quote_verdict_is_check_incomplete(site, verifiers, monkeypatch, tmp_path):
    verifiers.quote_error = verifiers.unavailable("collateral unavailable")
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_check_incomplete"
    assert not isinstance(exc.value, EndpointVerificationFailed)


def test_a_decided_failure_wins_over_no_verdict(site, verifiers):
    verifiers.quote_error = verifiers.unavailable("collateral unavailable")
    vm = Vm(project=OTHER_PROJECT)
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_vm_platform_mismatch"


# --- binding -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("form", ["no separator", "swapped", "draft tag"])
def test_the_binding_rule_is_exact(site, verifiers, form):
    """Only SHA-512(tag || 0x00 || nonce || key) binds."""
    import hashlib

    vm = Vm()

    def wrong(nonce, key):
        return {
            "no separator": hashlib.sha512(vm_verify.TAG + nonce + key),
            "swapped": hashlib.sha512(vm_verify.TAG + b"\x00" + key + nonce),
            "draft tag": hashlib.sha512(b"chutes-byovm-attest-v1\x00" + nonce + key),
        }[form].digest()

    original = vm.attest

    def attest(nonce_hex):
        from vm_endpoint_support import b64, pzid_mr_owner, quote_bytes

        quote = quote_bytes(
            report_data=wrong(bytes.fromhex(nonce_hex), vm.key_bytes), owner=pzid_mr_owner()
        )
        return json.dumps({"quote": b64(quote), "public_key": vm.e2e_pubkey}).encode()

    vm.attest = attest
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_binding_mismatch", ["binding"])
    assert original  # the real gate's form passes (test_a_verified_vm_answers_the_call)


def test_an_evidence_key_other_than_the_listing_s_is_refused(site, verifiers):
    """The quote binds the evidence key, which must be the listed one."""
    vm, other = Vm(), Vm()

    def attest(nonce_hex):
        from vm_endpoint_support import b64, pzid_mr_owner, quote_bytes

        quote = quote_bytes(
            report_data=vm_verify.reportdata(bytes.fromhex(nonce_hex), other.key_bytes),
            owner=pzid_mr_owner(),
        )
        return json.dumps({"quote": b64(quote), "public_key": other.e2e_pubkey}).encode()

    vm.attest = attest
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_binding_mismatch", ["binding"])


def test_a_quote_of_another_version_is_refused(site, verifiers):
    vm = Vm()
    vm.quote_options["version"] = 5
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_vm_binding_mismatch"


# --- platform ----------------------------------------------------------------------------------------


def test_an_instance_in_another_project_is_refused(site, verifiers):
    """The project number is pinned."""
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm(project=OTHER_PROJECT)])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_platform_mismatch", ["platform"])


def test_an_instance_in_another_region_is_refused(site, verifiers):
    """The zone's region must be the endpoint's."""
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm(zone="us-east4-a")])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_platform_mismatch", ["platform"])


# --- measurements ------------------------------------------------------------------------------------


def test_documents_signed_by_another_key_are_unsigned(site, verifiers):
    """Documents verify under the trust file's key only."""
    validator = VmValidator(
        [Vm()], documents=[document([exact_entry()], signer=measurement_key("measurement-key-2"))]
    )
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_measurements_unsigned", ["measurements"])


def test_documents_for_another_image_are_unsigned(site, verifiers):
    """A document's image_sha256 must be the endpoint's image."""
    validator = VmValidator([Vm()], documents=[document([exact_entry()], image_sha256="ab" * 32)])
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_measurements_unsigned", ["measurements"])


def test_an_all_zero_rtmr2_document_is_refused_even_when_the_quote_matches(site, verifiers):
    """systemd-stub 255 leaves RTMR2 all zero: a document with such an entry pins no command line
    and is invalid, so a VM whose quote matches it is still unsigned."""
    zero = vm_verify.ZERO_REGISTER
    vm = Vm()
    vm.quote_options["registers"] = {**REGISTERS, "rtmr2": zero}
    validator = VmValidator([vm], documents=[document([exact_entry(rtmr2=zero)])])
    client = make_client(site, validator)
    with pytest.raises(EndpointVerificationFailed) as exc:
        client.call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_measurements_unsigned", ["measurements"])
    row = next(row for row in exc.value.rows if row["row"] == "measurements")
    assert row["checks"][0]["status"] == "fail"
    assert row["checks"][0]["detail"].startswith("document_invalid: an entry's rtmr2 is all zero")


def test_one_all_zero_rtmr2_entry_refuses_the_whole_document(site, verifiers):
    """The good entry beside it does not rescue the document."""
    entries = [exact_entry(), follow_entry(rtmr2=vm_verify.ZERO_REGISTER)]
    validator = VmValidator([Vm()], documents=[document(entries)])
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_measurements_unsigned", ["measurements"])


def test_an_invalid_first_document_is_skipped_and_named(site, verifiers):
    good = document([exact_entry()])
    bad = (good[0] + b" ", good[1])
    client = make_client(site, VmValidator([Vm()], documents=[bad, good]))
    client.call("/v1/compress", BODY)
    row = next(row for row in client.last_rows if row["row"] == "measurements")
    assert row["checks"][0] == {
        "name": "document 0",
        "status": "fail",
        "detail": "document_signature_invalid",
    }


def test_an_mrtd_not_admitted_is_firmware_refused_for_an_exact_entry(site, verifiers):
    """The firmware floor applies to the exact form too."""
    verifiers.admitted = []
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_firmware_refused", ["measurements"])


def test_an_mrtd_not_admitted_is_firmware_refused_for_a_following_entry(site, verifiers):
    """The firmware-following form's floor."""
    verifiers.admitted = []
    vm = Vm()
    vm.quote_options["registers"] = {
        **REGISTERS,
        "rtmr0": vm_verify.fold(follow_entry()["rtmr0_template"], CFV_A),
    }
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm], documents=[document([follow_entry()])])).call(
            "/v1/compress", BODY
        )
    assert failed(exc) == ("endpoint_vm_firmware_refused", ["measurements"])


def test_rtmr0_of_a_build_not_admitted_is_unmatched(site, verifiers):
    verifiers.admitted = [CFV_B]
    vm = Vm()
    vm.quote_options["registers"] = {
        **REGISTERS,
        "rtmr0": vm_verify.fold(follow_entry()["rtmr0_template"], CFV_A),
    }
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm], documents=[document([follow_entry()])])).call(
            "/v1/compress", BODY
        )
    assert failed(exc) == ("endpoint_vm_measurements_unmatched", ["measurements"])


def test_the_admission_uses_the_trust_file_s_floor(site, verifiers):
    client = make_client(site, VmValidator([Vm()]))
    client.call("/v1/compress", BODY)
    mrtd, floor = verifiers.admits[0]
    assert mrtd == REGISTERS["mrtd"]
    assert floor == {"min_cl_spec": 957008435, "min_svn": 2, "denied_builds": []}


def test_no_firmware_index_is_check_incomplete(site, verifiers):
    verifiers.admission_error = vm_verify.AdmissionUnavailable("the firmware index is unavailable")
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_check_incomplete"


def test_an_unmatched_register_is_unmatched(site, verifiers):
    vm = Vm()
    vm.quote_options["registers"] = {**REGISTERS, "rtmr1": "a" * 96}
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_measurements_unmatched", ["measurements"])


# --- provider_root ----------------------------------------------------------------------------------


def test_mrconfigid_set_is_refused(site, verifiers):
    """A non-zero MR_CONFIG_ID fails provider_root before Google's provenance is asked."""
    vm = Vm()
    vm.quote_options["config_id"] = b"\x01" + bytes(47)
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_provider_refused", ["provider_root"])
    assert verifiers.provenance == []


def test_mrownerconfig_set_is_refused(site, verifiers):
    """A non-zero MR_OWNER_CONFIG fails provider_root."""
    vm = Vm()
    vm.quote_options["owner_config"] = bytes(47) + b"\x01"
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_provider_refused", ["provider_root"])


def test_google_s_provenance_is_required(site, verifiers):
    """provider_root is never skipped; MR_OWNER of another instance is refused."""
    from vm_endpoint_support import pzid_mr_owner

    vm = Vm()
    vm.quote_options["owner"] = pzid_mr_owner(instance_id=INSTANCE_2)
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    assert failed(exc) == ("endpoint_vm_provider_refused", ["provider_root"])
    assert verifiers.provenance == [("487213596071", "us-central1-a", INSTANCE)]


def test_no_registry_verdict_is_check_incomplete(site, verifiers):
    verifiers.provenance_error = verifiers.provenance_unavailable("timeout")
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_check_incomplete"


def test_provider_root_runs_last_and_only_after_every_other_row(site, verifiers):
    vm = Vm()
    vm.quote_options["registers"] = {**REGISTERS, "rtmr2": "b" * 96}
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([vm])).call("/v1/compress", BODY)
    provider = exc.value.rows[-1]
    assert provider["row"] == "provider_root" and provider["status"] == "not_run"
    assert "measurements" in provider["detail"] and verifiers.provenance == []


# --- the verdict cache, affinity ---------------------------------------------------------------------


def test_the_verdict_is_kept_per_instance_and_key(site, verifiers):
    """A listing naming another key for the instance is verified again first."""
    vm = Vm()
    validator = VmValidator([vm])
    client = make_client(site, validator)
    client.call("/v1/compress", BODY)
    client.call("/v1/compress", BODY)
    assert validator.events.count("evidence") == 1
    client.forget()
    client._verdicts  # noqa: B018 - the cache is per client
    client.call("/v1/compress", BODY)
    assert validator.events.count("evidence") == 2
    # The VM reboots with a new key: the cached verdict does not cover it.
    client._listing = None
    vm.handle = type(vm.handle)()
    vm.e2e_pubkey = vm.handle.e2e_init()
    vm.replay = type(vm.replay)()
    client.call("/v1/compress", BODY)
    assert validator.events.count("evidence") == 3


def test_affinity_keeps_a_session_on_one_listed_instance(site, verifiers):
    vms = [Vm(INSTANCE), Vm(INSTANCE_2)]
    validator = VmValidator(vms)
    client = make_client(site, validator)
    chosen = vm_verify.rendezvous("session-7", [INSTANCE, INSTANCE_2])
    for _ in range(3):
        client.call("/v1/compress", BODY, affinity="session-7")
    targets = {r["headers"]["X-Instance-Id"] for r in validator.requests if r["route"] == "/e2e"}
    assert targets == {chosen}
    assert sum(1 for event in validator.events if event == "evidence") == 1


def test_rendezvous_remaps_only_the_leaving_instance_s_sessions():
    ids = [str(5813945712345678901 + n) for n in range(6)]
    keys = [f"session-{n}" for n in range(200)]
    before = {key: vm_verify.rendezvous(key, ids) for key in keys}
    after = {key: vm_verify.rendezvous(key, ids[1:]) for key in keys}
    assert all(after[key] == before[key] for key in keys if before[key] != ids[0])
    assert any(before[key] == ids[0] for key in keys)


def test_affinity_is_bounded(site, verifiers):
    client = make_client(site, VmValidator([Vm()]))
    for bad in ("", "x" * 257, "a\nb"):
        with pytest.raises(EndpointRefusal) as exc:
            client.call("/v1/compress", BODY, affinity=bad)
        assert exc.value.code == "endpoint_affinity_invalid"


# --- E2E v2 through the relay -----------------------------------------------------------------------


def test_a_vm_refusal_is_an_unsealed_refusal_with_its_code(site, verifiers):
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    client.call("/v1/compress", BODY)
    from vm_endpoint_support import FakeResponse

    validator.answers["e2e"] = FakeResponse(
        503,
        b'{"detail":{"code":"e2e_v2_busy"}}',
        headers={"Content-Type": "application/json", "Retry-After": "7"},
    )
    with pytest.raises(EndpointHTTPError) as exc:
        client.call("/v1/compress", BODY)
    assert exc.value.code == "e2e_v2_busy" and exc.value.retryable and exc.value.retry_after == 7


def test_a_sealed_error_of_the_vm_is_raised_encrypted(site, verifiers):
    validator = VmValidator([Vm()], app=lambda path, body: (418, {"error": "teapot"}))
    with pytest.raises(EndpointHTTPError) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert (
        exc.value.status == 418 and exc.value.encrypted and exc.value.detail == {"error": "teapot"}
    )


def test_plaintext_calls_are_refused_for_a_vm_endpoint(site, verifiers):
    validator = VmValidator([Vm()], mode="owner", callers=())
    site.view.update(mode="owner", callers=[])
    trust = save_vm_trust(site)
    client = EndpointClient(VALIDATOR, trust.endpoint_id, KEY, trust, session=validator.session())
    with pytest.raises(EndpointRefusal) as exc:
        client.call_plain("/v1/compress", BODY)
    assert exc.value.code == "endpoint_e2e_required" and validator.events == []


# --- the extractive-output check --------------------------------------------------------------------


def test_with_the_check_on_the_answer_is_rebuilt_and_other_fields_dropped(site, verifiers):
    client = make_client(site, VmValidator([Vm()]), check="extractive-v1")
    answer = client.call("/v1/compress", BODY)
    assert answer == {
        "messages": [
            {"role": "system", "content": "be"},
            {"role": "user", "content": "please the report"},
        ]
    }


def test_with_the_check_on_a_non_extractive_answer_is_refused_logged_and_counted(
    site, verifiers, caplog
):
    validator = VmValidator(
        [Vm()], app=lambda path, body: {"messages": [{"role": "user", "content": "secret words"}]}
    )
    client = make_client(site, validator, check="extractive-v1")
    with caplog.at_level(logging.WARNING, logger="chutes.endpoint"):
        with pytest.raises(EndpointOutputRefused) as exc:
            client.call("/v1/compress", BODY)
    assert (exc.value.code, exc.value.reason, exc.value.message_index, exc.value.instance_id) == (
        "endpoint_output_not_extractive",
        "message_unmatched",
        0,
        INSTANCE,
    )
    assert client.output_refusals[INSTANCE] == 1
    lines = [record.getMessage() for record in caplog.records if record.name == "chutes.endpoint"]
    assert lines == [
        f"endpoint_output_refused endpoint={client.endpoint_id} instance={INSTANCE} "
        "rule=chutes.extractive-output.v1 reason=message_unmatched message=0"
    ]
    assert "secret" not in caplog.text
    assert validator.events.count("e2e") == 1  # never sent again


def test_with_the_check_on_a_sealed_error_keeps_no_detail(site, verifiers):
    """With the extractive check on, the application's error body is discarded."""
    validator = VmValidator(
        [Vm()], app=lambda path, body: (500, {"error": "the prompt was: secret"})
    )
    with pytest.raises(EndpointHTTPError) as exc:
        make_client(site, validator, check="extractive-v1").call("/v1/compress", BODY)
    assert exc.value.encrypted and exc.value.detail is None and "secret" not in str(exc.value)


def test_with_the_check_on_an_invalid_request_is_refused_before_sending(site, verifiers):
    validator = VmValidator([Vm()])
    client = make_client(site, validator, check="extractive-v1")
    with pytest.raises(EndpointOutputRefused) as exc:
        client.call("/v1/compress", {"model": "m"})
    assert exc.value.code == "endpoint_output_check_request_invalid" and validator.events == []


def test_with_the_check_on_a_stream_is_refused_before_sending(site, verifiers):
    """The extractive check does not apply to streams: a stream call is refused before sending."""
    validator = VmValidator([Vm()])
    client = make_client(site, validator, check="extractive-v1")
    client.trust.value["endpoint"]["routes"] = [{"path": "/v1/compress", "stream": True}]
    with pytest.raises(EndpointOutputRefused) as exc:
        client.call("/v1/compress", BODY, stream=True)
    assert exc.value.code == "endpoint_output_check_stream" and validator.events == []


def test_with_the_check_off_the_answer_is_the_application_s(site, verifiers):
    answer = make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert answer["metrics"] == {"kept": 2}


def test_require_output_check_refuses_a_file_without_it(site, verifiers):
    """``require_output_check`` refuses a trust file that names no output check."""
    with pytest.raises(EndpointRefusal) as exc:
        make_client(site, VmValidator([Vm()]), require_output_check=True)
    assert exc.value.code == "endpoint_output_check_required"
    site.directory.joinpath(f"{site.view['endpoint_id']}.json").unlink()
    client = make_client(
        site, VmValidator([Vm()]), check="extractive-v1", require_output_check=True
    )
    assert client.trust.output_check == {"rule": "chutes.extractive-output.v1", "markers": []}


def test_markers_are_admitted_between_kept_words(site, verifiers):
    app = lambda path, body: {
        "messages": [{"role": "user", "content": "please […] carefully"}]
    }  # noqa: E731
    client = make_client(
        site, VmValidator([Vm()], app=app), check="extractive-v1", markers=("[…]",)
    )
    assert client.call("/v1/compress", BODY) == {
        "messages": [{"role": "user", "content": "please […] carefully"}]
    }


def test_the_cache_key_never_carries_a_serving_spki(site, verifiers):
    client = make_client(site, VmValidator([Vm()]))
    client.call("/v1/compress", BODY)
    (verdict,) = client._verdicts.values()
    assert verdict.serving_spki_sha256 is None and verdict.instance_id == INSTANCE


def test_a_vm_listing_has_no_container_fields(site, verifiers):
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    listing = client.discover()
    assert set(listing["instances"][INSTANCE]) == {"instance_id", "e2e_pubkey", "nonces", "vm"}
    copy.deepcopy(listing["vm_listing"]["vm"])
    assert listing["callers"] == [CALLER]


def test_a_stream_route_answers_sealed_chunks(site, verifiers):
    """The second answer form: a sealed stream, numbered to its sealed end."""
    from vm_endpoint_support import STREAM_ROUTES

    site.view["routes"] = copy.deepcopy(STREAM_ROUTES)
    validator = VmValidator(
        [Vm()],
        routes=STREAM_ROUTES,
        app=lambda path, body: [b"data: one\n\n", b"data: two\n\n"] if path == "/v1/stream" else {},
    )
    client = make_client(site, validator)
    chunks = list(client.call("/v1/stream", {"messages": []}, stream=True))
    assert b"".join(chunks) == b"data: one\n\ndata: two\n\n"
    assert validator.received["stream"] is True


# --- refusals and the extractive check's edge cases ------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b'{"messages":[{"role":"\\ud800","content":"please"}]}',
        b'{"messages":[{"role":"user","content":"please","x":"\\udfff"}]}',
        b'{"messages":[{"role":"user","content":[{"type":"text","text":"\\ud83d"}]}]}',
        b'{"messages":[{"role":"user","content":"please \\ud800"}]}',
        b'{"messages":[{"role":"user","content":"please"}],"\\ud800":1}',
    ],
    ids=["role", "another key", "a non-text message", "content", "a top-level key"],
)
def test_a_lone_surrogate_anywhere_in_the_answer_is_an_extractive_refusal(
    site, verifiers, caplog, raw
):
    """EndpointOutputRefused, logged and counted; never a bare
    UnicodeEncodeError, and nothing of the VM's answer in the error."""
    validator = VmValidator([Vm()], app=lambda path, body: (200, raw))
    client = make_client(site, validator, check="extractive-v1")
    with caplog.at_level(logging.WARNING, logger="chutes.endpoint"):
        with pytest.raises(EndpointOutputRefused) as exc:
            client.call("/v1/compress", BODY)
    assert (exc.value.code, exc.value.reason) == (
        "endpoint_output_not_extractive",
        "answer_not_object",
    )
    assert exc.value.__cause__ is None and exc.value.__context__ is None
    assert client.output_refusals[INSTANCE] == 1
    assert "reason=answer_not_object" in caplog.text


def test_any_other_failure_of_the_check_is_an_extractive_refusal(
    site, verifiers, monkeypatch, caplog
):
    """Whatever the check raises on the VM's bytes is the same refusal, with no
    text of it."""
    from chutes.endpoint import extractive

    def broken(*args, **kwargs):
        raise RuntimeError("the prompt was: secret")

    client = make_client(site, VmValidator([Vm()]), check="extractive-v1")
    monkeypatch.setattr(extractive, "check", broken)
    with caplog.at_level(logging.WARNING, logger="chutes.endpoint"):
        with pytest.raises(EndpointOutputRefused) as exc:
            client.call("/v1/compress", BODY)
    assert exc.value.reason == "answer_not_object" and client.output_refusals[INSTANCE] == 1
    assert "secret" not in str(exc.value) and "secret" not in caplog.text
    assert exc.value.__context__ is None


def test_a_request_with_a_lone_surrogate_is_refused_before_sending(site, verifiers):
    validator = VmValidator([Vm()])
    client = make_client(site, validator, check="extractive-v1")
    body = {"messages": [{"role": "user", "content": "a \ud800 b"}]}
    with pytest.raises(EndpointOutputRefused) as exc:
        client.call("/v1/compress", body)
    assert exc.value.code == "endpoint_output_check_request_invalid" and validator.events == []


@pytest.mark.parametrize("failing", ["quote", "binding"])
def test_no_firmware_is_fetched_for_a_quote_that_did_not_verify(site, verifiers, failing):
    """The firmware admission (Google's bucket) is fetched only after quote and binding passed."""
    vm = Vm()
    if failing == "quote":
        verifiers.quote_error = verifiers.rejected("bad signature")
    else:
        vm.quote_options["version"] = 5
    client = make_client(site, VmValidator([vm]))
    with pytest.raises(EndpointVerificationFailed):
        client.call("/v1/compress", BODY)
    assert verifiers.admits == []
    row = next(row for row in client.last_rows if row["row"] == "measurements")
    assert row["status"] == "not_run" and "not fetched" in row["detail"]


def test_an_unendorsed_mrtd_is_firmware_refused_not_incomplete(site, verifiers):
    """Google endorses no such firmware (the admission is empty): a refusal, not incomplete."""
    verifiers.admitted = []
    with pytest.raises(EndpointVerificationFailed) as exc:
        make_client(site, VmValidator([Vm()])).call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_vm_firmware_refused"


def _unsealed(client, validator, status, body, headers=None):
    from vm_endpoint_support import FakeResponse

    validator.answers["e2e"] = FakeResponse(
        status, body, headers={"Content-Type": "application/json", **(headers or {})}
    )
    with pytest.raises(EndpointHTTPError) as exc:
        client.call("/v1/compress", BODY)
    return exc.value


def test_only_the_15_exact_refusals_carry_a_code(site, verifiers):
    """Each of the 15 bodies with its status keeps its code; anything else from the
    VM's side keeps only the status, with no code and no detail."""
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    for code, status in client_module.VM_REFUSALS.items():
        body = json.dumps({"detail": {"code": code}}, separators=(",", ":")).encode()
        error = _unsealed(client, validator, status, body)
        assert (error.status, error.code, error.detail) == (status, code, {"code": code})
    for status, body in (
        (409, b'{"detail":{"code":"e2e_v2_stale"}}'),  # another code's status
        (400, b'{"detail": {"code": "e2e_v2_stale"}}'),  # not the compact bytes
        (400, b'{"detail":{"code":"e2e_v2_stale","x":1}}'),
        (503, b'{"detail":{"code":"e2e_v2_busyy"}}'),
        (400, b'{"detail":{"code":"app_says_hello"}}'),
        (500, b'{"detail":"the prompt was: secret"}'),
        (500, b"the prompt was: secret"),
    ):
        error = _unsealed(client, validator, status, body)
        assert (error.status, error.code, error.detail) == (status, None, None), body
        assert "secret" not in str(error)


def test_the_validator_s_own_codes_are_kept(site, verifiers):
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    error = _unsealed(
        client, validator, 503, b'{"detail":{"code":"endpoint_busy"}}', {"Retry-After": "3"}
    )
    assert error.code == "endpoint_busy" and error.retry_after == 3 and error.retryable


@pytest.mark.parametrize(
    "status, code, value, kept",
    [
        (503, "e2e_v2_busy", "180", 180),
        (503, "e2e_v2_busy", "181", None),
        (503, "e2e_v2_busy", "0", None),
        (503, "e2e_v2_busy", "999999", None),
        (400, "e2e_v2_stale", "5", None),
        (503, "e2e_v2_identity_unknown", "5", None),
    ],
)
def test_retry_after_only_with_busy_and_at_most_180(site, verifiers, status, code, value, kept):
    """Retry-After is kept only with a busy refusal, and only from 1 to 180 seconds."""
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    body = json.dumps({"detail": {"code": code}}, separators=(",", ":")).encode()
    error = _unsealed(client, validator, status, body, {"Retry-After": value})
    assert error.code == code and error.retry_after == kept


def test_a_vm_s_sealed_error_carries_no_retry_after(site, verifiers):
    validator = VmValidator([Vm()], app=lambda path, body: (503, {"error": "later"}))
    original = validator.handle

    def handle(method, url, params, headers, data):
        response = original(method, url, params, headers, data)
        if url.endswith("/e2e"):
            response.headers["Retry-After"] = "60"
        return response

    validator.handle = handle
    with pytest.raises(EndpointHTTPError) as exc:
        make_client(site, validator).call("/v1/compress", BODY)
    assert exc.value.encrypted and exc.value.retry_after is None


def test_a_view_source_is_compared_for_a_vm_endpoint(site, verifiers):
    """With view= the website's view is compared too (compare_view: kind, vm)."""
    validator = VmValidator([Vm()])
    trust = save_vm_trust(site)
    view = copy.deepcopy(site.view)
    client = EndpointClient(
        VALIDATOR,
        trust.endpoint_id,
        KEY,
        trust,
        session=validator.session(),
        view=lambda endpoint_id: copy.deepcopy(view),
    )
    assert client.call("/v1/compress", BODY)["messages"]
    assert "the view's" in client.last_rows[0]["detail"]
    view["vm"]["image_sha256"] = "f" * 64
    client.forget()
    with pytest.raises(EndpointRefusal) as exc:
        client.call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_view_changed" and "vm" in str(exc.value)
    view["vm"]["image_sha256"] = site.view["vm"]["image_sha256"]
    view["callers"] = [OTHER_CALLER]
    client.forget()
    with pytest.raises(EndpointRefusal) as exc:
        client.call("/v1/compress", BODY)
    assert exc.value.code == "endpoint_callers_changed"


# --- the validator's refusals ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "status, code, value, kept",
    [
        (429, "endpoint_rate_limited", "60", 60),
        (503, "endpoint_no_instance", "5", 5),
        (429, "endpoint_nonce_limit", "30", 30),
        (429, "endpoint_rate_limited", "181", None),
        (503, "endpoint_no_instance", "0", None),
    ],
)
def test_the_validator_s_own_refusals_keep_a_bounded_retry_after(
    site, verifiers, status, code, value, kept
):
    """The validator's rate limit, no instance and nonce limit stay retryable with
    their Retry-After, within the same 1 to 180 bound; nothing else of the body is kept."""
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    body = json.dumps({"detail": {"code": code, "x": "y"}}).encode()
    error = _unsealed(client, validator, status, body, {"Retry-After": value})
    assert (error.code, error.detail, error.retry_after) == (code, {"code": code}, kept)
    assert error.retryable == (kept is not None)


def test_a_refusal_nested_beyond_the_bound_is_text_and_never_recursed(site, verifiers):
    """A body nested deeper than MAX_REFUSAL_DEPTH keeps no code (it is not
    parsed), and a very deep one is an EndpointHTTPError, not a RecursionError."""
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    pad = b"[" * 40 + b"]" * 40
    deep = b'{"detail":{"code":"endpoint_busy"},"pad":' + pad + b"}"
    error = _unsealed(client, validator, 503, deep, {"Retry-After": "3"})
    assert (error.code, error.detail, error.retry_after) == (None, None, None)
    error = _unsealed(client, validator, 503, b"[" * 200_000 + b"]" * 200_000)
    assert (error.status, error.code, error.detail) == (503, None, None)
    from vm_endpoint_support import FakeResponse

    container = client_module._http_error(FakeResponse(400), b"[" * 200_000)
    assert container.code is None and container.detail.startswith("[[[")


@pytest.mark.parametrize(
    "inside",
    [b"[" * 40, b'\\"' + b"[" * 40, b"\\\\" + b"x" * 3],
    ids=["brackets in a string", "an escaped quote then brackets", "an escaped backslash"],
)
def test_brackets_inside_strings_do_not_count_toward_the_depth(site, verifiers, inside):
    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    body = (
        b'{"detail":{"code":"endpoint_busy","note":"' + inside + b'"},"n":[' + b"[]," * 40 + b"[]]}"
    )
    assert client_module._nested_beyond(body, client_module.MAX_REFUSAL_DEPTH) is False
    error = _unsealed(client, validator, 503, body, {"Retry-After": "3"})
    assert (error.code, error.retry_after) == ("endpoint_busy", 3)
    closed = b'{"detail":{"code":"endpoint_busy","note":"\\\\"' + b"[" * 40 + b"]" * 40 + b"}}"
    assert client_module._nested_beyond(closed, client_module.MAX_REFUSAL_DEPTH) is True


def test_a_listing_nested_too_deep_is_an_endpoint_error(site, verifiers):
    from chutes.endpoint.errors import EndpointError
    from vm_endpoint_support import FakeResponse

    validator = VmValidator([Vm()])
    client = make_client(site, validator)
    validator.answers["instances"] = FakeResponse(200, b"[" * 200_000 + b"]" * 200_000)
    with pytest.raises(EndpointError) as exc:
        client.discover()
    assert "not JSON" in str(exc.value)
