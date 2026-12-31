"""GPUs by the hour from the command line and over MCP: ``vms offers`` lists the sizes, ``vms run`` and
``vms vm create`` order one only when it is named, what the site refuses is said before anything is
made and in the site's words, and the commands after the order show the charge, the end and the disk.
The site is the stand-in of tests/vms_api_support.py with its catalog of GPUs."""

from __future__ import annotations

import copy
import json
import re
import time
import types
import uuid

import pytest
import requests

from chutes import cli_contract
from chutes.entrypoint import first_unlock, vms_account, vms_containers, vms_gpus, vms_vms
from test_owner_vm_gpu import gpus
from test_vms_api_cli import Saved, api, document, error, no_terminal, run  # noqa: F401 - fixtures
from vms_api_support import (
    GPU_IMAGE_ID, IMAGE_ID, KEY, POLICY, Refusal, Response, container_rental, paid_start, start_charge, vm_rental,
)

REVIEWS = "/api/v1/containers/reviews"
LAUNCH = "/api/v1/containers/reviews/{review_id}/launch"
VM_REVIEWS = "/api/v1/vms/reviews"
VM_LAUNCH = "/api/v1/vms/reviews/{review_id}/launch"


@pytest.fixture
def site(api, monkeypatch):  # noqa: F811
    """A site that offers GPUs, on a computer whose verifier can check them."""
    from chutes.entrypoint import confidential

    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: None)
    monkeypatch.setattr(vms_vms, "_sleep", lambda seconds: None)
    return api.offer_gpus()


@pytest.fixture
def saved(monkeypatch, tmp_path):
    """``trust save`` and the machine's check, faked; the machine has as many GPUs as was ordered."""
    found = Saved(monkeypatch, tmp_path)
    found.count, found.kind = None, "h200"

    def verify_job(job, profile=None, trust_file=None, server_id=None, **options):
        found.verifications.append((job, trust_file, server_id))
        return {"verified": True, "job_id": job, "tee": "tdx", "gpu_count": found.count, "gpu_identifiers": [found.kind], "checks": []}

    from chutes.entrypoint import vms_verify

    monkeypatch.setattr(vms_verify, "verify_job", verify_job)
    return found


def order(*arguments):
    return run("container", "create", *arguments, "--profile", "vms", "--json")


# --- the list -----------------------------------------------------------------------------------


def test_offers_list_the_sizes_of_both_kinds_with_price_and_what_is_free(site):
    outcome = run("offers", "--kind", "gpu", "--profile", "vms", "--json")
    items = document(outcome)["items"]
    assert [(item["workload"], item["id"], item["hourly_usd"], item["available"]) for item in items] == [
        ("container", "h200:1", 3.95, True), ("container", "h200:8", 31.6, True),
        ("vm", "h200:1", 3.95, True), ("vm", "h200:8", 31.6, True),
    ]
    whole = items[1]
    assert whole["gpu"] == {"identifier": "h200", "count": 8, "model": "NVIDIA H200", "vram_gb": 141}
    assert whole["full_day_usd"] == 758.4 and whole["balance_needed_usd"] == 36.6
    assert whole["seconds"] == {"min": 3600, "max": 86400, "default": 86400}
    assert whole["images"]["ready_made"]["name"] == "pytorch" and whole["images"]["os"] == ["ubuntu-24-04"]
    assert items[3]["disk_gb"] == {"min": 20, "max": 600, "default": 100} and items[3]["disk_keep_hours"] == 24
    text = run("offers", "--kind", "gpu", "--profile", "vms").stdout
    assert "h200:8  container  8 × NVIDIA H200  116 vCPU 1684 GiB  $31.60/hr  Free now." in text
    assert "h200:1  vm  1 × NVIDIA H200  14 vCPU 224 GiB  $3.95/hr  3 GPUs free now." in text
    assert "for 1 to 24 hours at a time" in text and "pytorch (Ubuntu with PyTorch and CUDA), ubuntu-24-04" in text


def test_the_other_lists_name_no_gpus_and_say_where_they_are(site):
    """A script takes the first offer of a list: that is never a machine with GPUs, also when nothing
    else is offered."""
    site.offers.update(available=False)
    site.cloud["enabled"] = False
    site.offers["owner_vm"]["destinations"]["bare_metal"].update(available=False)
    for kind in ("container", "vm"):
        listed = document(run("offers", "--kind", kind, "--profile", "vms", "--json"))
        assert listed["items"] == [] and vms_gpus.LISTED in listed["notes"]


@pytest.mark.parametrize("command, flag", [("container", "--offer"), ("vm", "--size")])
def test_the_id_of_a_size_alone_orders_nothing(site, saved, make, command, flag):
    outcome = order("pytorch", flag, "h200:1") if command == "container" else make(flag, "h200:1")
    assert outcome.exit_code == 2 and "name it with --gpu h200:1" in error(outcome)["message"]
    assert not any(method != "GET" for method, _ in site.calls())


def test_a_site_or_account_without_gpus_lists_none(api):  # noqa: F811
    listed = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))
    assert listed["items"] == [] and listed["notes"] == [vms_gpus.NOT_OFFERED]
    outcome = order("pytorch", "--gpu", "h200")
    assert outcome.exit_code == 9 and error(outcome)["message"] == "The site offers no h200:1 for a container now."


def test_a_size_that_is_taken_says_until_when(site):
    size = site.offers["gpu_rental"]["sizes"][1]
    size["availability"] = {"state": "in_use", "available": False, "free": None, "until": "2026-12-25T18:00:00Z",
                            "text": "In use until about 18:00 UTC."}
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert items[1]["available"] is False and items[1]["reason"] == "In use until about 18:00 UTC."
    assert "$31.60/hr  In use until about 18:00 UTC." in run("offers", "--kind", "gpu", "--profile", "vms").stdout


def test_a_closed_catalog_says_why_once(site):
    site.offers["gpu_rental"].update(available=False, reason="H200 GPUs could not be loaded.", images=[])
    for size in site.offers["gpu_rental"]["sizes"]:
        size["availability"] = None
    listed = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))
    assert listed["notes"] == ["GPUs: H200 GPUs could not be loaded."]
    outcome = order("pytorch", "--gpu", "h200")
    assert outcome.exit_code == 9 and "could not be loaded" in error(outcome)["message"]


# --- a container --------------------------------------------------------------------------------------


def test_an_order_names_the_size_its_time_and_the_whole_disk(site, saved):
    saved.count = 1
    outcome = order("pytorch", "--gpu", "h200", "--ttl", "3h", "--root", "--egress", "--label", "run=1")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    (body,) = site.bodies(REVIEWS)
    assert body["destination"] == "gpu_h200" and body["gpu_count"] == 1 and body["image_id"] == GPU_IMAGE_ID
    assert body["scratch_gb"] == 100 and body["container_root"] is True and body["allow_external_egress"] is True
    assert site.bodies(LAUNCH) == [{"ttl_seconds": 10800, "labels": {"run": "1"}}]
    # No trust file: the published reference, on the machine the site names.
    assert saved.saves == [] and saved.verifications == [(result["id"], None, "chute-1")]
    assert result["verified"] is True and result["trust_file"] is None
    assert result["policy"]["trust_mode"] == "catalog-manifest" and result["ttl_seconds"] == 10800
    assert result["price"]["hourly_usd"] == 3.95 and result["price"]["full_day_usd"] == 94.8
    # The most it can cost, said before the launch.
    assert result["price"]["at_most_usd"] == 11.85
    said = outcome.stderr
    assert said.index("$3.95/hr for 3 hours: $11.85 at most.") < said.index("Container ")
    assert result["gpu"]["count"] == 1 and result["rental"]["ends_at"] == "2026-12-25T16:50:00Z"
    assert "The rental ends by itself after the time you choose." in outcome.stderr
    assert "$3.95/hr since 2026-12-25T13:50:00Z. It ends at 2026-12-25T16:50:00Z, and everything on it is erased then." in outcome.stderr


@pytest.mark.parametrize("arguments", [["--gpu", "h200:8"], ["--gpu", "H200:8"], ["--gpu", "h200:8", "--offer", "h200:8"]])
def test_eight_gpus_by_name_or_by_offer(site, saved, arguments):
    saved.count = 8
    outcome = order("ubuntu-24.04", *arguments)
    assert outcome.exit_code == 0, outcome.output
    (body,) = site.bodies(REVIEWS)
    assert body["gpu_count"] == 8 and body["os_template_id"] == "ubuntu-24-04" and body["scratch_gb"] == 400
    # Without --ttl the site's own length, which the result names.
    assert site.bodies(LAUNCH) == [None] and document(outcome)["ttl_seconds"] == 86400
    assert "$31.60/hr for 24 hours: $758.40 at most." in outcome.stderr


def test_without_its_name_no_gpu_is_ever_ordered(site, saved):
    """Also when nothing else is offered."""
    assert order("ubuntu-24.04").exit_code == 0
    assert "gpu_count" not in site.bodies(REVIEWS)[0]
    site.offers.update(available=False)
    site.cloud["enabled"] = False
    outcome = order("ubuntu-24.04")
    assert outcome.exit_code == 9 and len(site.bodies(REVIEWS)) == 1


@pytest.mark.parametrize("arguments, code, exit_code, words", [
    (["--gpu", "h200:4"], "gpu_size_unavailable", 9, "Use --gpu h200:1 (1 × NVIDIA H200), $3.95 an hour, or --gpu h200:8 (8 × "
                                                     "NVIDIA H200), $31.60 an hour."),
    (["--gpu", "h200:"], "usage_error", 2, "e.g. h200:8 (h200 is one GPU)"),
    (["--gpu", "h200", "--offer", "h200:8"], "usage_error", 2, "different sizes"),
    (["--gpu", "h200", "--offer", "bare-metal-tdx"], "usage_error", 2, "different sizes"),
    (["--gpu", "h200", "--ttl", "25h"], "gpu_rental_too_long", 2, "1 to 24 hours"),
    (["--gpu", "h200", "--ttl", "59m"], "gpu_rental_too_long", 2, "1 to 24 hours"),
    (["--gpu", "h200", "--disk", "101"], "usage_error", 2, "10 to 100 GiB"),
    (["--gpu", "h200", "--vcpus", "8", "--memory", "64"], "usage_error", 2, "--vcpus, --memory"),
    (["--gpu", "h200", "--where", "cloud", "--tee", "snp"], "usage_error", 2, "--where cloud, --tee snp"),
])
def test_what_the_size_does_not_have_is_refused_before_anything_is_sent(site, saved, arguments, code, exit_code, words):
    outcome = order("pytorch", *arguments)
    assert outcome.exit_code == exit_code and error(outcome)["code"] == code, outcome.output
    assert words in error(outcome)["message"]
    assert not any(method != "GET" for method, _ in site.calls())


@pytest.mark.parametrize("kind", ["container", "VM"])
def test_a_size_that_is_not_offered_names_the_one_that_is_with_its_price(site, saved, make, kind):
    """``--gpu h200`` is one GPU, also where only eight are offered: that is said, and never ordered."""
    block = site.offers["gpu_rental"] if kind == "container" else site.offers["owner_vm"]["gpu"]
    whole = block["sizes"].pop()
    block["sizes"] = [whole]
    whole["price"].update(hourly=20.0, per_gpu_hour=2.5)

    def refused():
        outcome = order("pytorch", "--gpu", "h200") if kind == "container" else make("--gpu", "h200")
        found = error(outcome)
        assert outcome.exit_code == 9 and found["code"] == "gpu_size_unavailable" and found["retryable"] is False
        assert "asks its user" in found["hint"] and not any(method != "GET" for method, _ in site.calls())
        return found["message"]

    none = f"The site offers no h200:1 for a {kind} now."
    assert refused() == f"{none} Use --gpu h200:8 (8 × NVIDIA H200), $20.00 an hour."
    # Taken, its price is no reason to order it now.
    said = {"state": "in_use", "available": False, "free": None, "until": None, "text": "In use until about 18:00 UTC."}
    free, whole["availability"] = whole["availability"], said
    assert refused() == f"{none} --gpu h200:8 (8 × NVIDIA H200), $20.00 an hour, can't be ordered now: In use until about 18:00 UTC."
    whole["availability"] = free
    whole["price"]["hourly"] = None
    assert refused() == f"{none} Use --gpu h200:8 (8 × NVIDIA H200), price not published."


@pytest.mark.parametrize("state, code, exit_code, soon", [
    ("in_use", "gpu_machine_taken", 9, False), ("restarting", "gpu_machine_freeing", 9, True), ("freeing", "gpu_machine_freeing", 9, True),
    ("unavailable", "gpu_size_unavailable", 9, False), ("yours", "gpu_rental_open", 6, False), ("wait", "gpu_rental_wait", 6, False),
    ("unknown", "gpu_availability_unknown", 12, True),
    # A state of a later site, or none that can be read: nothing is claimed about it.
    ("reserved", "gpu_size_unavailable", 9, False), (None, "gpu_size_unavailable", 9, False), (["in_use"], "gpu_size_unavailable", 9, False),
])
def test_a_size_that_is_not_free_is_refused_in_the_sites_words_before_an_import(site, saved, state, code, exit_code, soon):
    site.offers["gpu_rental"]["sizes"][0]["availability"] = {
        "state": state, "available": False, "free": None, "until": None, "text": "The site's own sentence."}
    outcome = order("ghcr.io/acme/train:1", "--gpu", "h200")
    assert outcome.exit_code == exit_code
    found = error(outcome)
    assert found["code"] == code and found["message"].endswith("The site's own sentence.")
    assert found["retryable"] is soon and "taken" not in f"{found.get('hint')} {found['message']}"
    assert not any(method != "GET" for method, _ in site.calls())
    # The list says the same sentence, and nothing of its own beside it.
    line = next(line for line in run("offers", "--kind", "gpu", "--profile", "vms").stdout.splitlines() if line.startswith("h200:1  container"))
    assert line.endswith("/hr  The site's own sentence.")


@pytest.mark.parametrize("state, own, shown, code, soon", [
    # Closed for a reason of its own: its GPUs' state doesn't matter, and trying again brings nothing.
    ("free", "Your program is too old.", "Your program is too old.", "gpu_size_unavailable", False),
    ("restarting", "VMs with GPUs are not offered.", "VMs with GPUs are not offered.", "gpu_size_unavailable", False),
    ("freeing", "VMs with GPUs are not offered.", "VMs with GPUs are not offered.", "gpu_size_unavailable", False),
    ("in_use", "Your program is too old.", "Your program is too old.", "gpu_size_unavailable", False),
    # The site repeats what it says about the GPUs, or says nothing of its own.
    ("restarting", "About the GPUs.", "About the GPUs.", "gpu_machine_freeing", True),
    ("freeing", None, "About the GPUs.", "gpu_machine_freeing", True),
    # It couldn't read the offers, so "not offered" may not be so.
    ("unknown", "VMs with GPUs are not offered.", "About the GPUs.", "gpu_availability_unknown", True),
])
def test_a_vm_size_s_own_reason_goes_before_the_state_of_its_gpus(state, own, shown, code, soon):
    size = {"gpu": {"identifier": "h200", "count": 1}, "available": False, "reason": own,
            "availability": {"state": state, "available": False, "free": None, "until": None, "text": "About the GPUs."}}
    items, _ = vms_gpus.vm_offers({"owner_vm": {"gpu": {"sizes": [size]}}})
    with pytest.raises(cli_contract.CliError) as refused:
        vms_gpus.choose((items, []), "h200:1", "vm")
    assert str(refused.value).endswith(f"for a VM: {shown}") and refused.value.code == code and refused.value.retryable is soon


def test_the_same_command_with_its_key_answers_the_first_result(site, saved):
    """Also when those GPUs are the last ones, or all that the account may have."""
    saved.count = 8
    first = order("pytorch", "--gpu", "h200:8", "--idempotency-key", "run-1")
    size = site.offers["gpu_rental"]["sizes"][1]
    size["availability"] = {"state": "yours", "available": False, "free": None, "until": None,
                            "text": "You are renting 8 of these GPUs now."}
    again = order("pytorch", "--gpu", "h200:8", "--idempotency-key", "run-1")
    assert again.exit_code == 0 and document(again)["id"] == document(first)["id"] and len(site.containers) == 1
    # Without a wait too, and it says how the container is now, not how it was at the launch.
    again = document(order("pytorch", "--gpu", "h200:8", "--idempotency-key", "run-1", "--no-wait"))
    assert again["phase"] == "running" and again["rental"]["running_at"] and len(site.containers) == 1
    # Another command is refused by the site itself, or here without a key.
    site.answers.append(("POST", REVIEWS, Refusal(409, "gpu_rental_open", "You are renting 8 of these GPUs now.")))
    other = order("pytorch", "--gpu", "h200:8", "--idempotency-key", "run-2")
    assert other.exit_code == 6 and error(other)["code"] == "gpu_rental_open"
    assert error(order("pytorch", "--gpu", "h200:8"))["code"] == "gpu_rental_open"


@pytest.mark.parametrize("status, code, exit_code", [
    (402, "chutes_balance_required", 7), (409, "gpu_machine_taken", 9), (409, "gpu_rental_open", 6),
    (409, "gpu_references_unavailable", 9), (422, "gpu_disk_out_of_range", 2),
])
def test_the_sites_refusal_passes_through(site, saved, status, code, exit_code):
    site.answers.append(("POST", REVIEWS, Refusal(status, code, "Launching needs at least $8.95.")))
    outcome = order("pytorch", "--gpu", "h200")
    assert outcome.exit_code == exit_code and error(outcome)["message"] == "Launching needs at least $8.95."


def test_an_image_of_ones_own_is_imported_for_gpus(site, saved):
    saved.count = 1
    reference = "ghcr.io/acme/train:1"
    site.images.append({"import_id": str(uuid.uuid4()), "reference": reference, "image_id": str(uuid.uuid4()), "state": "ready"})
    assert order(reference, "--gpu", "h200", "--command", "sleep infinity").exit_code == 0
    # The import of the same reference for CPU machines is another one.
    assert site.bodies("/api/v1/images")[-1] == {"reference": reference, "compute_type": "gpu"}
    (body,) = site.bodies(REVIEWS)
    assert body["image_id"] == IMAGE_ID and body["container_command"] == ["sleep", "infinity"]
    site.images[-1]["compute_type"] = "gpu"
    assert order(reference, "--gpu", "h200").exit_code == 0
    assert len([1 for method, path in site.calls() if (method, path) == ("POST", "/api/v1/images")]) == 1


def test_an_import_for_gpus(site):
    result = document(run("image", "import", "ghcr.io/acme/train:1", "--gpu", "--profile", "vms", "--json"))
    assert result["compute_type"] == "gpu" and result["state"] == "ready"
    assert site.bodies("/api/v1/images")[-1]["compute_type"] == "gpu"
    site.images[-1]["compute_type"] = "gpu"
    assert "for GPUs" in run("image", "imports", "--profile", "vms").stdout


def test_an_operating_system_that_does_not_run_on_gpus(site, saved):
    outcome = order("debian-13", "--gpu", "h200")
    assert outcome.exit_code == 9 and error(outcome)["code"] == "os_template_not_ready"
    assert "is not offered on GPUs now. Choose pytorch, ubuntu-24-04." in error(outcome)["message"]
    outcome = order("ubuntu-24.04", "--gpu", "h200", "--command", "true")
    assert outcome.exit_code == 2 and site.bodies(REVIEWS) == []


def test_an_encrypted_image_or_an_endpoint_keeps_its_trust_file(site, saved):
    site.gpu_trust_mode, saved.count = "bare-metal-receipt-statement", 1
    result = document(order(str(uuid.uuid4()), "--gpu", "h200"))
    assert saved.saves == [result["review_id"]] and saved.verifications[0][1] == result["trust_file"]


def test_a_machine_with_other_gpus_than_ordered_does_not_verify(site, saved):
    saved.count = 1
    outcome = order("pytorch", "--gpu", "h200:8")
    assert outcome.exit_code == 10 and error(outcome)["code"] == "verification_failed"
    assert "You ordered 8 × NVIDIA H200" in error(outcome)["message"]


def test_a_container_without_a_trust_file_verifies_only_on_gpus(site, saved):
    saved.count = 1
    rented = document(order("pytorch", "--gpu", "h200", "--no-wait"))["id"]
    assert run("wait", rented, "--for", "verified", "--profile", "vms").exit_code == 0
    assert run("verify", rented, "--profile", "vms").exit_code == 0
    assert saved.verifications == [(rented, None, "chute-1")] * 2
    other = str(uuid.uuid4())
    site.containers[other] = {**copy.deepcopy(site.containers[rented]), "id": other, "gpu": None, "rental": None}
    for command in (["verify", other], ["wait", other, "--for", "verified"]):
        outcome = run(*command, "--profile", "vms", "--json")
        assert outcome.exit_code == 2 and error(outcome)["code"] == "trust_file_required"


def test_how_long_a_command_waits_for_gpus(site, saved, monkeypatch):
    seen = []
    monkeypatch.setattr(vms_containers, "wait_for", lambda *args, **options: seen.append(args[3]) or pytest.exit("stop"))
    minutes = {}
    for name, arguments in {"one": ["--gpu", "h200"], "eight": ["--gpu", "h200:8"], "none": [], "own": ["--gpu", "h200", "--timeout", "5m", "--label", "own=1"]}.items():
        with pytest.raises(BaseException):  # noqa: B017 - the wait is cut short
            raise SystemExit(order("ubuntu-24.04", *arguments).exit_code or 1)
        minutes[name] = seen[-1] // 60 + 1
    assert minutes == {"one": 30, "eight": 70, "none": 10, "own": 5}


def test_a_wait_that_ends_before_the_start_does_not_advise_to_remove_it(site, saved, monkeypatch):
    site.reads_until_running = 10**6
    outcome = order("pytorch", "--gpu", "h200", "--timeout", "30")
    hint = error(outcome)["hint"]
    assert outcome.exit_code == 8 and hint.endswith("Starting is free. If you stop it before it runs, you can't rent GPUs again for 1 hour.")


def test_where_the_site_asks_for_no_wait_none_is_said(site, saved, monkeypatch):
    """``early_end_wait_seconds`` is 0 where the account can order again at once. Only a site that doesn't name it means an hour."""
    again = "rent GPUs again"
    for value, words in ((0, None), (1800, f"{again} for 30 minutes"), (None, f"{again} for 1 hour")):
        limits = {"early_end_wait_seconds": value}
        said = {
            "starting": vms_gpus.container_lines({"phase": "starting", "rental": {**container_rental(8, 3600, **limits), "step": None}}),
            "ended": vms_gpus.container_lines({"phase": "deleted", "rental": {
                **container_rental(8, 3600, end_reason="stopped", message="You ended this rental.", **limits), "step": None}}),
            "order": vms_gpus.review_lines({"limits": limits}, 3600),
            "vm": vms_gpus.vm_lines({"rental": vms_gpus.vm_rental({"rental": {
                **vm_rental(8, 100, "stopped", ended_at="x", end_reason="stopped", message="You stopped this VM."), "limits": limits}})}),
        }
        for name, lines in said.items():
            text = " ".join(lines)
            assert (words in text) if words else (again not in text and " 0 " not in text and "None" not in text), (name, text)
    assert said["starting"][0] == "Starting. Starting is free. If you stop it before it runs, you can't rent GPUs again for 1 hour."
    # The wait that the program gives up on.
    site.reads_until_running = 10**6
    made = site.op_container_launch

    def launch(args, params, body, headers):
        status, answer = made(args, params, body, headers)
        for container in site.containers.values():
            container["rental"]["early_end_wait_seconds"] = 0
        return status, answer

    site.op_container_launch = launch
    outcome = order("pytorch", "--gpu", "h200", "--timeout", "30")
    assert outcome.exit_code == 8 and error(outcome)["hint"].endswith("Starting is free.")


@pytest.mark.parametrize("reason, again", [
    ("machine_not_ready", True), ("machine_failed", False), ("not_started", False), ("stopped", False), ("time_up", False),
    ("of_a_later_site", False),
])
def test_an_order_whose_machine_failed_before_it_ran_can_be_ordered_again(site, saved, reason, again):
    made = site.op_container_launch

    def launch(args, params, body, headers):
        status, answer = made(args, params, body, headers)
        for container in site.containers.values():
            container.update(state="failed", rental=container_rental(8, 3600, end_reason=reason, message="The site's own sentence."))
        return status, answer

    site.op_container_launch = launch
    outcome = order("pytorch", "--gpu", "h200:8")
    found = error(outcome)
    assert outcome.exit_code == 1 and found["message"] == "The site's own sentence." and found["retryable"] is again
    assert ("new idempotency key" in (found["hint"] or "")) is again
    # With a named key the same command would only find this order again.
    outcome = order("pytorch", "--gpu", "h200:8", "--idempotency-key", "mine-1")
    found = error(outcome)
    assert found["message"] == "The site's own sentence." and found["retryable"] is False
    assert ("new idempotency key" in (found["hint"] or "")) is again
    # A wait for the same container only ends the same way again.
    rented = next(iter(site.containers))
    assert error(run("wait", rented, "--profile", "vms", "--json"))["retryable"] is False


def test_ps_and_get_name_the_gpus_the_price_and_the_end(site, saved):
    saved.count = 1
    rented = document(order("pytorch", "--gpu", "h200", "--no-wait"))["id"]
    site.reads_until_running = 10**6
    text = run("get", rented, "--profile", "vms").stdout
    assert "1 × NVIDIA H200" in text and "Getting a GPU. Starting is free." in text and "for 1 hour" in text
    assert "$3.95/hr once it runs. It ends about 2026-12-25T16:50:00Z." in text
    site.containers[rented].update(state="running", rental=container_rental(1, 10800, running=True, low_balance=True))
    assert "1 × NVIDIA H200  ends at 2026-12-25T16:50:00Z" in run("ps", "--profile", "vms").stdout
    assert "less than one more hour" in run("get", rented, "--profile", "vms").stdout
    site.containers[rented].update(state="deleted", desired_state="completed", rental=container_rental(
        1, 10800, running=True, end_reason="time_up", message="The rental reached its end time."))
    assert run("get", rented, "--profile", "vms").stdout.splitlines()[-1] == "The rental reached its end time."
    outcome = run("wait", rented, "--profile", "vms", "--json")
    assert outcome.exit_code == 1 and error(outcome)["message"] == "The rental reached its end time."


def test_a_launch_without_a_wait_and_a_stop_say_what_they_cost(site, saved):
    outcome = run("container", "create", "pytorch", "--gpu", "h200", "--no-wait", "--profile", "vms")
    assert "Getting a GPU. Starting is free." in outcome.stdout
    (rented,) = site.containers
    stopping = {"state": "deletion_pending", "desired_state": "stopping", "actions": []}
    site.op_container_action = lambda args, params, body, headers: site.containers[rented].update(
        stopping, rental=container_rental(1, 86400, end_reason="stopped", message="You ended this rental.")) or (200, {})
    text = run("stop", rented, "--profile", "vms").stdout
    assert "You ended this rental." in text and "you pay nothing, and you can't rent GPUs again for 1 hour" in text
    # Between its stop and its end nothing is said of a start or a charge.
    assert vms_gpus.container_lines({"phase": "stopping", "rental": {**container_rental(1, 3600), "step": "Ending"}}) == []


def test_the_end_of_a_container_or_vm_can_be_moved(site, saved):
    saved.count = 1
    rented = document(order("pytorch", "--gpu", "h200"))["id"]
    outcome = run("container", "ttl", rented, "90m", "--profile", "vms", "--json")
    assert document(outcome)["ttl"]["expires_at"] == "2026-12-25T15:00:00Z"
    assert site.bodies("/api/v1/containers/{resource_id}/ttl") == [{"ttl_seconds": 5400}]
    site.answers.append(("PUT", None, Refusal(422, "gpu_rental_too_long", "These GPUs are rented for 1 to 24 hours.")))
    outcome = run("container", "ttl", rented, "30h", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "gpu_rental_too_long" and error(outcome)["hint"] is None
    # Less than an hour is taken only once the site has counted the start.
    site.containers[rented]["rental"] = {**container_rental(1, 10800), "ends_at_estimated": True}
    site.op_container = lambda args, params, body, headers: (200, copy.deepcopy(site.containers[rented]))
    site.answers.append(("PUT", None, Refusal(422, "gpu_rental_too_long", "These GPUs are rented for 1 to 24 hours.")))
    outcome = run("container", "ttl", rented, "50m", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and "run the command again" in error(outcome)["hint"]
    del site.op_container
    saved.policy = POLICY
    cloud = document(order("ubuntu-24.04", "--where", "cloud", "--no-wait"))["id"]
    assert run("container", "ttl", cloud, "2h", "--profile", "vms").exit_code == 0
    assert site.bodies("/api/v1/traditional-cloud/containers/{resource_id}/ttl") == [{"ttl_seconds": 7200}]
    vm_id = rented_vm(site)
    assert "ends at 2026-12-25T15:00:00Z" in run("vm", "ttl", vm_id, "1h", "--profile", "vms").stdout
    assert site.bodies("/api/v1/vms/{resource_id}/ttl") == [{"ttl_seconds": 3600}]


# --- a VM ------------------------------------------------------------------------------------------------


def rented_vm(site, count=1, state="stopped", **rental):
    vm_id = str(uuid.uuid4())
    site.vms[vm_id] = {
        "vm_id": vm_id, "name": "trainer", "backend": "bare-metal", "tee_type": "tdx", "state": state, "os_volume_gb": 100,
        "actions": ["start", "delete"] if state == "stopped" else ["stop"], "gpu": {"identifier": "h200", "count": count}, "rental": vm_rental(count, 100, **{"phase": state, **rental}),
    }
    return vm_id


@pytest.fixture
def make(tmp_path):
    keys, passphrase = tmp_path / "keys", tmp_path / "pass.txt"
    keys.mkdir()
    passphrase.write_text("a long passphrase for the test\n")
    return lambda *arguments: run("vm", "create", "--profile", "vms", "--backup-dir", str(keys), "--passphrase-file",
                                  str(passphrase), *arguments, "--json")


@pytest.mark.parametrize("count", [1, 8])
def test_a_vm_with_gpus_is_reviewed_saved_launched_and_unlocked(site, make, monkeypatch, tmp_path, count):
    """With the real trust file: the GPUs ordered are the ones the signed release names."""
    from owner_vm_support import OWNER, REVIEW, VM_ID, World
    from chutes.entrypoint import owner_vm as ovm
    from chutes.entrypoint import owner_vm_state as st

    world = World(tmp_path / "world", monkeypatch, backup=False, gpu=gpus(count))
    try:
        st.delete(VM_ID)
        site.user = OWNER
        ordered = {"identifier": "h200", "count": count}
        record = {
            "schema": ovm.TRUST_RECORD_SCHEMA, "review_id": REVIEW, "vm_id": VM_ID, "reviewed_at": 1792250000.0,
            "expires_at": 1792250600.0, "owner": OWNER, "backend": "bare-metal", "tee_type": "tdx",
            "selector": dict(world.selector), "release": "s0-2604.1", "os_volume_gb": 300, "source": {"type": "seed"},
            "ssh_public_key": None, "zone": None, "gpu": ordered,
        }
        reviewed = site.op_vm_review

        def review(args, params, body, headers):
            status, answer = reviewed(args, params, body, headers)
            site.vm_reviews[REVIEW] = {**site.vm_reviews.pop(answer["review_id"]), "review_id": REVIEW, "vm_id": VM_ID}
            record["ssh_public_key"] = body["ssh_public_key"]
            return status, site.vm_reviews[REVIEW]

        def broker(method, path, body, headers):
            assert headers["Authorization"] == "Bearer " + KEY
            if path == "/api/v1/trust":
                return Response(200, {"schema": ovm.TRUST_ANSWER_SCHEMA, "review_id": REVIEW, "record": copy.deepcopy(record),
                                      "trust_catalog": world.publisher.envelope(world.catalog_entries)})
            assert path == "/api/v1/trust-saved"
            return Response(200, {"schema": ovm.TRUST_SAVED_SCHEMA, "review_id": REVIEW})

        def unlock(self, rescue=False, accept_reinitialise=False):
            site.vms[VM_ID].update(state="running", rental=vm_rental(
                count, 300, "running", charged_from="2026-12-25T14:00:00Z", charged_now=True, ends_at="2026-12-25T19:00:00Z",
                ends_at_estimated=False, new_disk=False, wait_until=None))
            return ovm.Outcome("unlocked", st.load(VM_ID), {"endpoint": {"host": "h"}})

        site.op_vm_review, site.broker = review, broker
        site.offers["owner_vm"]["gpu"]["notice"] = NOTICE
        monkeypatch.setattr(ovm.OwnerVmClient, "run", unlock)
        outcome = make("--gpu", f"h200:{count}", "--name", "trainer", "--os-volume", "300", "--ttl", "5h")
        assert outcome.exit_code == 0, outcome.output
        result = document(outcome)
        (body,) = site.bodies(VM_REVIEWS)
        # The site chooses the part of the machine and its boot stage.
        assert body["gpu_count"] == count and "artifact_id" not in body and body["os_volume_gb"] == 300
        assert site.bodies(VM_LAUNCH) == [{"ttl_seconds": 18000}]
        assert result["unlocked"] is True and result["gpu"]["count"] == count and result["ttl_seconds"] == 18000
        assert result["price"] == {"hourly_usd": round(3.95 * count, 2), "currency": "USD", "per_gpu_hourly_usd": 3.95,
                                   "full_day_usd": round(94.8 * count, 2), "disk_day_usd": 0.1, "start_charge": None,
                                   "at_most_usd": round(19.75 * count, 2)}
        assert f"for 5 hours: ${19.75 * count:.2f} at most, and its disk after the stop." in outcome.stderr
        assert result["rental"]["run"]["charged_from"] == "2026-12-25T14:00:00Z"
        for words in ("that hour is charged", "It stops 5 hours after the charge started",
                      "24 hours after it stops, the VM and everything on its disk are deleted for good. Until then the disk costs $0.10 a day.",
                      "since 2026-12-25T14:00:00Z. It stops at 2026-12-25T19:00:00Z."):
            assert words in outcome.stderr
        assert result["notice"] == NOTICE and outcome.stderr.count(f"Please note: {NOTICE}") == 1
        prepares = "The first unlock prepares the whole disk: about 5 minutes for 300 GiB"
        prepares += "" if count == 8 else ", longer when other VMs prepare theirs at the same time"
        prepares += ". A larger disk takes longer, and this time is free.\n"
        assert outcome.stderr.index(NOTICE) < outcome.stderr.index(prepares) < outcome.stderr.index("The charge starts when")
        assert "With your own image" not in outcome.stderr
        # The command launches the VM and writes the backups itself: no next step of the website's.
        assert "Your client created this VM's keys; they never leave this computer" in outcome.stderr
        assert "Launch the VM on the website" not in outcome.stderr
    finally:
        world.close()


@pytest.mark.parametrize("arguments, exit_code, words", [
    (["--gpu", "h200:4"], 9, "no h200:4 for a VM now. Use --gpu h200:1 (1 × NVIDIA H200), $3.95 an hour, or --gpu h200:8 "),
    (["--gpu", "h200", "--ttl", "2d"], 2, "1 to 24 hours"),
    (["--gpu", "h200", "--os-volume", "601"], 2, "20 to 600 GiB"),
    (["--gpu", "h200", "--size", "h200:8"], 2, "different sizes"),
    (["--gpu", "h200", "--os", "debian-13"], 9, "starts with ubuntu-26.04"),
    (["--gpu", "h200", "--where", "cloud"], 2, "runs on bare metal with Intel TDX"),
])
def test_what_a_vm_with_gpus_does_not_have_is_refused_before_its_review(site, make, arguments, exit_code, words):
    outcome = make(*arguments)
    assert outcome.exit_code == exit_code and words in error(outcome)["message"], outcome.output
    assert not any(method != "GET" for method, _ in site.calls())


def test_a_vm_size_without_room_says_the_sites_reason(site, make):
    site.offers["owner_vm"]["gpu"]["sizes"][0].update(available=False, reason="These GPUs were just taken.")
    outcome = make("--gpu", "h200")
    assert outcome.exit_code == 9 and error(outcome)["message"].endswith("These GPUs were just taken.")
    assert make("--gpu", "h200:8", "--size", "h200:8", "--ttl", "2d").exit_code == 2


def test_a_vm_without_its_name_never_has_gpus(site, make, monkeypatch):
    make()
    assert "gpu_count" not in site.bodies(VM_REVIEWS)[0]
    site.offers["owner_vm"]["destinations"]["bare_metal"].update(available=False, reason="Closed.")
    outcome = make()
    assert outcome.exit_code == 9 and len(site.bodies(VM_REVIEWS)) == 1


def test_get_says_the_charge_the_end_and_the_disk_of_a_vm(site):
    texts = {
        rented_vm(site, state="creating", phase="waiting_for_gpu"): "It waits for a free GPU until 2026-12-25T14:46:41Z.",
        rented_vm(site, state="starting"): "$3.95/hr from when its new disk is ready. It stops about 2026-12-25T16:13:21Z.",
        rented_vm(site, 8, state="starting", new_disk=False):
            "$31.60/hr from when it waits for your unlock. It stops about 2026-12-25T16:13:21Z.",
        rented_vm(site, state="waiting_for_unlock", phase="preparing_disk"): "being prepared, which costs nothing",
        rented_vm(site, 8, state="running", charged_from="2026-12-25T14:00:00Z", ends_at_estimated=False):
            "$31.60/hr since 2026-12-25T14:00:00Z. It stops at 2026-12-25T16:13:21Z.",
        rented_vm(site, ended_at="2026-12-25T15:00:00Z", new_disk=False, erased_at="2026-12-26T15:00:00Z",
                  message="Nobody unlocked the VM within an hour, so it was stopped. The time it waited is charged."):
            "At 2026-12-26T15:00:00Z, the VM and everything on its disk are deleted for good. Until then the disk costs $0.10 a day. "
            "Starting it before that keeps both, but needs a free GPU.",
        rented_vm(site, ended_at="2026-12-25T15:00:00Z", erased_at="2026-12-26T15:00:00Z", message="You stopped this VM."):
            "Nothing is on its disk yet, so the disk costs nothing. The VM is deleted at 2026-12-26T15:00:00Z if it isn't started before.",
    }
    for vm_id, words in texts.items():
        site.op_vm = lambda args, params, body, headers: (200, copy.deepcopy(site.vms[args["vm_id"]]))
        text = run("vm", "get", vm_id, "--profile", "vms").stdout
        assert words in text, text
    assert "1 × NVIDIA H200" in run("vm", "list", "--profile", "vms").stdout
    # An own image is written after the disk is ready, when the charge has begun.
    own, image = rented_vm(site, state="waiting_for_unlock", phase="preparing_disk"), "With your own image, you also pay while the image is written"
    assert image not in run("vm", "get", own, "--profile", "vms").stdout
    site.vms[own]["source"] = {"type": "image", "image_id": str(uuid.uuid4())}
    assert image in run("vm", "get", own, "--profile", "vms").stdout
    early = rented_vm(site, ended_at="2026-12-25T13:50:00Z", end_reason="stopped", message="You stopped this VM.")
    assert "can't rent GPUs again for 1 hour" in run("vm", "get", early, "--profile", "vms").stdout


@pytest.mark.parametrize("new_disk, wait_until, words", [
    (True, "2026-12-25T14:46:41Z", "If nobody unlocks it by 2026-12-25T14:46:41Z, it stops, and the time it waited is charged. If you unlock it "
                                   "before then, the wait is free."),
    (True, None, "If nobody unlocks it within an hour, it stops, and that hour is charged. If you unlock it before then, the wait is free."),
    (False, "2026-12-25T14:46:41Z", "You pay from when it waits, so unlock it soon. If nobody unlocks it by 2026-12-25T14:46:41Z, it stops, "
                                    "and the time it waited is charged."),
])
def test_the_first_wait_for_the_unlock_says_what_it_costs(site, new_disk, wait_until, words):
    vm_id = rented_vm(site, 8, state="waiting_for_unlock", new_disk=new_disk, wait_until=wait_until)
    lines = run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:]
    from_when = "its new disk is ready" if new_disk else "it waits for your unlock"
    assert lines == [f"It waits for your unlock. {words}", f"$31.60/hr from when {from_when}. It stops about 2026-12-25T16:13:21Z."]


@pytest.mark.parametrize("new_disk, source, access, charged_now, words", [
    (True, "image", "client", True, "Your image is being written to the disk. You are charged for this time. Leave the terminal open"),
    (True, "seed", "client", True, "The system is being written to the disk. You are charged for this time. Leave the terminal open"),
    # The site has not counted the charge yet, and an older one doesn't name the access.
    (False, "seed", None, False, "It is unlocked and starts. Leave the terminal open"),
    (True, "image", "ssh", True, "Your image is being written to the disk. You are charged for this time. You don't have to do anything."),
    (False, "seed", "ssh", True, "It is unlocked and starts. You are charged for this time. You don't have to do anything."),
])
def test_after_the_unlock_nobody_is_asked_to_unlock_again(site, new_disk, source, access, charged_now, words):
    """Its own system isn't up yet, and the VM's state stays ``waiting_for_unlock``."""
    vm_id = rented_vm(site, 8, state="waiting_for_unlock", phase="unlocked", new_disk=new_disk, charged_from="2026-12-25T14:00:00Z",
                      charged_now=charged_now, ends_at_estimated=False, wait_until=None)
    site.vms[vm_id].update(source={"type": source}, access=access)
    text, end = run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:]
    backup = " --backup-dir DIR --passphrase-file FILE" if new_disk else ""
    if access != "ssh":
        words += (f" in which you unlocked it. You don't have to do anything else. If you closed it, run vms vm unlock {vm_id}{backup} again, "
                  "on the same computer. Otherwise the VM stops after an hour, and that hour is charged.")
    assert text == words and end == "$31.60/hr since 2026-12-25T14:00:00Z. It stops at 2026-12-25T16:13:21Z."
    # While the disk is prepared, the same command has to go on.
    site.vms[vm_id]["rental"]["run"].update(phase="preparing_disk", charged_from=None, charged_now=False, ends_at_estimated=True)
    text = run("vm", "get", vm_id, "--profile", "vms").stdout
    assert ("Otherwise the VM stops an hour after the disk is ready, and that hour is charged." in text) is (access != "ssh")
    # Unless its charge began with the start, as it does after five whose disk was never ready.
    site.vms[vm_id]["rental"]["run"].update(charged_from="2026-12-25T14:00:00Z", charged_now=True, ends_at_estimated=False)
    text, end = run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:]
    assert text.startswith("Its new disk is being prepared. You are charged for this time.") and "nothing" not in text
    assert ("Otherwise the VM stops an hour after the disk is ready, and that hour is charged." in text) is (access != "ssh")
    assert end == "$31.60/hr since 2026-12-25T14:00:00Z. It stops at 2026-12-25T16:13:21Z."
    # The command that has just unlocked it doesn't say it of itself.
    view = vms_vms.vm_view(site.vms[vm_id])
    assert "terminal" not in " ".join(vms_gpus.vm_lines({**view, "unlocked": True}))


@pytest.mark.parametrize("ends_at, charged_now, lines", [
    # The rental ends before the wait for the unlock does, or with it: only its end is named.
    ("2026-12-28T08:25:18Z", True, ["It waits for your unlock. You are charged while it waits.",
                                    "$3.95/hr since 2026-12-28T07:25:18Z. It stops at 2026-12-28T08:25:18Z."]),
    ("2026-12-28T08:30:06Z", True, ["It waits for your unlock. You are charged while it waits.",
                                    "$3.95/hr since 2026-12-28T07:25:18Z. It stops at 2026-12-28T08:30:06Z."]),
    # Just back, and the site hasn't seen it wait yet.
    ("2026-12-28T08:25:18Z", False, ["It waits for your unlock. You pay again from when it waits for your unlock, so unlock it soon.",
                                     "Its end stays: at 2026-12-28T08:25:18Z."]),
    # The wait ends first: that is when it stops if nobody unlocks it.
    ("2026-12-28T09:25:18Z", True, ["It waits for your unlock. You are charged while it waits. If nobody unlocks it by 2026-12-28T08:30:06Z, "
                                    "it stops.",
                                    "$3.95/hr since 2026-12-28T07:25:18Z. It stops at 2026-12-28T09:25:18Z."]),
    ("2026-12-28T09:25:18Z", False, ["It waits for your unlock. You pay again from when it waits for your unlock, so unlock it soon. If "
                                     "nobody unlocks it by 2026-12-28T08:30:06Z, it stops.",
                                     "Its end stays: at 2026-12-28T09:25:18Z."]),
])
def test_a_restarted_vm_names_no_wait_beyond_its_end(site, ends_at, charged_now, lines):
    vm_id = rented_vm(site, state="waiting_for_unlock", new_disk=False, charged_from="2026-12-28T07:25:18Z", charged_now=charged_now,
                      ends_at=ends_at, ends_at_estimated=False, wait_until="2026-12-28T08:30:06Z")
    site.op_vm = lambda args, params, body, headers: (200, copy.deepcopy(site.vms[args["vm_id"]]))
    assert run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:] == lines


def test_a_restart_says_that_it_costs_nothing(site):
    """In the website's words, and without the price since the start beside them."""
    vm_id = rented_vm(site, state="restarting", new_disk=False, charged_from="2026-12-28T07:25:18Z", ends_at="2026-12-28T08:25:18Z",
                      ends_at_estimated=False, wait_until=None)
    site.op_vm = lambda args, params, body, headers: (200, copy.deepcopy(site.vms[args["vm_id"]]))
    assert run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:] == [
        "It is restarting. It gets the GPU back, and you are not charged until it is back. Then unlock it again.",
        "Its end stays: at 2026-12-28T08:25:18Z.",
    ]
    several = {**vms_vms.vm_view(site.vms[vm_id]), "gpu": {"identifier": "h200", "count": 2}}
    assert vms_gpus.vm_lines(several)[0] == (
        "It is restarting. It gets the GPUs back, and you are not charged until it is back. Then unlock it again.")


def test_a_restart_with_eight_gpus_says_that_the_whole_machine_restarts(site):
    # The run says "restarting" the whole time, also once the VM's own state is "starting".
    vm_id = rented_vm(site, 8, state="starting", phase="restarting", new_disk=False, charged_from="2026-12-28T07:25:18Z",
                      ends_at="2026-12-28T11:25:18Z", ends_at_estimated=False, wait_until=None)
    site.op_vm = lambda args, params, body, headers: (200, copy.deepcopy(site.vms[args["vm_id"]]))
    first, end = run("vm", "get", vm_id, "--profile", "vms").stdout.splitlines()[1:]
    assert first == ("It is restarting. It gets the GPUs back, and you are not charged until it is back. With eight GPUs the whole machine "
                     "restarts, which takes longer. Then unlock it again.")
    assert end == "Its end stays: at 2026-12-28T11:25:18Z."


def test_the_wait_for_a_deletion_goes_on_while_it_is_deleted(site, monkeypatch):
    vm_id = rented_vm(site, state="deleting")
    states = iter(["deleting", "delete_waiting_host", "deleted"])

    def read(args, params, body, headers):
        site.vms[vm_id]["state"] = next(states)
        return 200, copy.deepcopy(site.vms[vm_id])

    site.op_vm = read
    monkeypatch.setattr(vms_vms, "_sleep", lambda seconds: None)
    outcome = run("vm", "wait", vm_id, "--for", "deleted", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and document(outcome)["state"] == "deleted"
    # Waiting for it to run, a deletion is the end.
    states = iter(["deleting"])
    assert run("vm", "wait", vm_id, "--profile", "vms", "--json").exit_code == 1


def test_the_wait_for_a_vm_outlives_a_lost_connection(site, monkeypatch):
    """A VM that waits for its unlock is stopped after an hour, and that hour is charged."""
    monkeypatch.setattr(vms_vms, "_sleep", lambda seconds: None)
    vm_id, reads = rented_vm(site, state="starting"), []

    def second_lost(args, params, body, headers):
        reads.append(1)
        if len(reads) == 2:
            raise requests.ConnectionError("lost")
        site.vms[vm_id]["state"] = "starting" if len(reads) < 3 else "waiting_for_unlock"
        return 200, copy.deepcopy(site.vms[vm_id])

    site.op_vm = second_lost
    assert run("vm", "wait", vm_id, "--for", "locked", "--profile", "vms").exit_code == 0 and len(reads) == 3
    # One without GPUs stops at once, retryable.
    reads.clear()
    del site.vms[vm_id]["gpu"]
    outcome = run("vm", "wait", vm_id, "--for", "locked", "--profile", "vms", "--json")
    assert outcome.exit_code == 12 and error(outcome)["retryable"] is True and len(reads) == 2


def test_the_sites_sentence_says_how_a_vm_ended(site):
    vm_id = rented_vm(site, ended_at="2026-12-25T15:00:00Z", message="No GPU came free. You were not charged for this start.")
    site.vms[vm_id]["failure_code"] = "vm_gpu_no_capacity"
    outcome = run("vm", "wait", vm_id, "--profile", "vms", "--json")
    assert outcome.exit_code == 1 and error(outcome)["message"].endswith("You were not charged for this start.")
    assert run("vm", "get", vm_id, "--profile", "vms").stdout.count("You were not charged") == 1


def reads(site, monkeypatch, vm_id, *views):
    """The VM as each read shows it, one after the other; the last one stays. ``(state, failure_code, run)``."""
    left = list(views)

    def read(args, params, body, headers):
        state, failure, times = left.pop(0) if len(left) > 1 else left[0]
        site.vms[vm_id].update(state=state, failure_code=failure, actions=["start", "delete"] if state == "stopped" else ["stop"])
        site.vms[vm_id]["rental"]["run"].update({"phase": state, "ended_at": None, "end_reason": None, "message": None, **times})
        return 200, copy.deepcopy(site.vms[vm_id])

    site.op_vm = read
    clock = iter(range(0, 10**6, 10))
    monkeypatch.setattr(vms_vms, "_monotonic", lambda: next(clock))
    return left


def ended(reason, launched_at="2026-12-25T13:46:41Z"):
    return {"ended_at": "2026-12-25T15:00:00Z", "end_reason": reason, "message": "The site's own sentence.", "launched_at": launched_at}


@pytest.mark.parametrize("failure, reason, again", [
    ("vm_gpu_no_capacity", "no_gpu", True), ("vm_gpu_single_rented", "other_size", True), ("vm_gpu_board_rented", "other_size", True),
    ("vm_gpu_board_restarts", "other_size", True), ("vm_gpu_freeing", "other_size", True), ("vm_gpu_size_closed", "size_closed", False),
    ("vm_gpu_unlock_timeout", "not_unlocked", False), ("vm_gpu_not_offered", "not_offered", False),
    ("vm_gpu_release_changed", "system_changed", False), ("vm_gpu_launch_failed", "machine_not_ready", True),
    ("vm_host_disk_full", "machine_not_ready", True), ("vm_image_invalid", "machine_not_ready", True),
    ("vm_image_start_timeout", "machine_not_ready", True), ("vm_heartbeat_lost", "machine_not_ready", True),
    ("vm_host_unavailable", "machine_lost", False), ("vm_of_a_later_validator", "of_a_later_site", False),
])
def test_the_wait_for_a_vm_ends_with_its_run(site, monkeypatch, failure, reason, again):
    """However it failed, also before the wait began: nothing brings it back but a Start."""
    for before in ([("starting", None, {})], []):
        vm_id = rented_vm(site, 8, state="starting")
        reads(site, monkeypatch, vm_id, *before, ("stopped", failure, ended(reason)))
        outcome = run("vm", "wait", vm_id, "--profile", "vms", "--json")
        found = error(outcome)
        assert outcome.exit_code == 1 and found["code"] == failure and found["message"] == f"VM {vm_id} is stopped. The site's own sentence."
        assert (f"vms vm start {vm_id} --ttl LENGTH" in (found["hint"] or "")) is again
        # Where the site offers no Start, none is advised.
        site.op_vm = lambda args, params, body, headers: (200, {**copy.deepcopy(site.vms[args["vm_id"]]), "actions": ["delete"]})
        assert error(run("vm", "wait", vm_id, "--profile", "vms", "--json"))["hint"] is None
    # Stopped, it is what this wait is for, and it can still be deleted.
    assert run("vm", "wait", vm_id, "--for", "stopped", "--profile", "vms").exit_code == 0
    assert run("vm", "wait", vm_id, "--for", "deleted", "--timeout", "1m", "--profile", "vms").exit_code == 8


@pytest.mark.parametrize("reason", ["stopped", "time_up", "shut_down", "stopped_by_chutes", "balance_used_up"])
def test_the_wait_for_a_vm_that_its_owner_stopped_goes_on_until_it_is_started(site, monkeypatch, reason):
    """A Stop from before the wait doesn't end it, whatever failure the VM still names: another terminal may start it. One of the
    run that this wait has seen ends it."""
    vm_id = rented_vm(site, 8)
    stopped = ("stopped", "vm_gpu_launch_failed", ended(reason, "2026-12-25T10:00:00Z"))
    reads(site, monkeypatch, vm_id, stopped, stopped, ("starting", None, {"launched_at": "2026-12-25T13:46:41Z"}), ("running", None, {}))
    assert run("vm", "wait", vm_id, "--profile", "vms").exit_code == 0
    reads(site, monkeypatch, vm_id, stopped)
    assert run("vm", "wait", vm_id, "--timeout", "1m", "--profile", "vms").exit_code == 8
    left = reads(site, monkeypatch, vm_id, ("starting", None, {"launched_at": "2026-12-25T13:46:41Z"}), ("stopped", None, ended(reason)))
    outcome = run("vm", "wait", vm_id, "--profile", "vms", "--json")
    assert outcome.exit_code == 1 and error(outcome)["code"] == "vm_stopped" and len(left) == 1
    assert error(outcome)["message"].endswith("The site's own sentence.") and error(outcome)["hint"] is None


def test_the_wait_for_a_vm_ends_while_its_machine_still_stops(site, monkeypatch):
    """The site ends the run at once; eight GPUs need many minutes until the VM's own state is ``stopped``."""
    vm_id = rented_vm(site, 8, state="starting")
    left = reads(site, monkeypatch, vm_id, ("starting", None, {}), ("stopping", None, ended("machine_not_ready")), ("stopped", None, {}))
    outcome = run("vm", "wait", vm_id, "--profile", "vms", "--json")
    assert outcome.exit_code == 1 and error(outcome)["message"] == f"VM {vm_id} is stopping. The site's own sentence." and len(left) == 1
    # Its owner stopped the run before: another Start may follow.
    old = ended("stopped", "2026-12-25T10:00:00Z")
    reads(site, monkeypatch, vm_id, ("stopping", None, old), ("stopped", None, old), ("starting", None, {}), ("running", None, {}))
    assert run("vm", "wait", vm_id, "--profile", "vms").exit_code == 0
    for wanted in ("stopped", "deleted"):
        reads(site, monkeypatch, vm_id, ("stopping", None, ended("machine_not_ready")), ("deleted", None, ended("machine_not_ready")))
        assert run("vm", "wait", vm_id, "--for", wanted, "--profile", "vms").exit_code == 0, wanted


def test_an_order_that_ended_does_not_say_that_it_still_costs():
    """``after_order`` says what goes on costing; a VM that is being stopped isn't charged any more."""
    record = {"kind": "vm", "id": "x", "result": {"gpu": {"count": 8}}}
    costs = vms_gpus.goes_on("vm", "x", 31.6)
    for state, said in (("starting", True), ("waiting_for_unlock", True), ("stopping", False), ("stopped", False)):
        with pytest.raises(cli_contract.CliError) as failed:
            with vms_containers.after_order(types.SimpleNamespace(record=record, key="k"), costs=costs):
                raise cli_contract.CliError("vm_failed", "It ended.", details={"resource": {"kind": "vm", "id": "x", "state": state}})
        assert ("still exists and costs" in (failed.value.hint or "")) is said, state


def test_the_wait_for_a_vm_tells_the_runs_apart(site, monkeypatch):
    """A Start that the site refused shows the run before it again: that isn't the end of the one that was seen."""
    vm_id = rented_vm(site, 8)
    old = ("stopped", None, ended("stopped", "2026-12-25T10:00:00Z"))
    reads(site, monkeypatch, vm_id, ("starting", None, {"launched_at": "2026-12-25T13:46:41Z"}), old, old,
          ("starting", None, {"launched_at": "2026-12-25T13:50:00Z"}), ("running", None, {}))
    assert run("vm", "wait", vm_id, "--profile", "vms").exit_code == 0
    # Stopped, but its end isn't written down yet.
    reads(site, monkeypatch, vm_id, ("stopped", "vm_gpu_launch_failed", {}), ("stopped", "vm_gpu_launch_failed", ended("machine_not_ready")))
    assert run("vm", "wait", vm_id, "--profile", "vms").exit_code == 1


def test_the_time_until_the_charge_is_the_sizes_own(site, make, monkeypatch, tmp_path):
    """With eight GPUs a disk is ready sooner. A site can also name one number for all sizes."""
    whole = site.offers["owner_vm"]["gpu"]["sizes"][1]
    whole["first_unlock"] = {"base_seconds": 60.0, "seconds_per_gb": 0.7, "measured_gb": 1800.0}
    one, eight = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"][2:]
    assert one["first_unlock"] is None and eight["first_unlock"] == whole["first_unlock"]
    assert vms_gpus.prepare_seconds(one, 600) == 600 and vms_gpus.prepare_seconds(eight, 600) == 480
    assert vms_gpus.wait_seconds(eight, 600) == 1200 + 2 * 1500 + 2 * 480
    assert vms_gpus.prepare_seconds({"first_unlock": {"base_seconds": None}, "format_seconds_per_gb": 1.0}, 100) == 100
    # A container has no such disk.
    assert vms_gpus.wait_seconds({"start_seconds": 300}) == 1800
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    monkeypatch.setattr(vms_gpus.time, "time", lambda: 1_798_000_000.0)
    ((failed, told),) = calls(("vm_create", {"backup_dir": str(tmp_path / "keys"), "passphrase_file": str(tmp_path / "pass.txt"),
                                             "gpu": "h200:8", "ttl": "1h", "os_volume_gib": 600}))
    assert failed and told["error"]["details"]["quote"]["ends_at"] == vms_gpus._iso(-(-(1_798_000_000 + 1500 + 480 + 3600) // 300) * 300)


def test_start_takes_a_length_and_says_what_is_charged(site):
    vm_id = rented_vm(site)
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["state"] == "starting" and "$3.95/hr for 2 hours: $7.90 at most, and" in outcome.stderr
    assert site.bodies("/api/v1/vms/{vm_id}/{action}") == [{"ttl_seconds": 7200}]
    assert f"vms vm unlock {vm_id}" in outcome.stderr and "The charge starts then" in outcome.stderr
    outcome = run("vm", "start", vm_id, "--ttl", "26h", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "gpu_rental_too_long" and "at most" not in outcome.stderr
    outcome = run("vm", "start", vm_id, "--profile", "vms")
    assert outcome.exit_code == 0 and "for 24 hours: $94.80 at most, and" in outcome.stderr
    # The length that is shown is the one that is sent.
    assert site.bodies("/api/v1/vms/{vm_id}/{action}")[-1] == {"ttl_seconds": 86400}
    site.answers.append(("POST", None, Refusal(409, "gpu_machine_taken", "All GPUs are in use. The next one is free at about 18:00 UTC.")))
    outcome = run("vm", "start", vm_id, "--profile", "vms", "--json")
    assert outcome.exit_code == 9 and "free at about 18:00 UTC" in error(outcome)["message"]


NOTICE = "Something about these machines that their customers have to know."


def test_the_sites_notice_comes_before_an_order(site, saved, monkeypatch):
    """``notice`` on the site's block, on one size, in a review's or a VM's ``rental``: the list, the command and its result say it."""
    listed = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert [item["notice"] for item in listed] == [None] * 4 and "Please note" not in run("offers", "--kind", "gpu", "--profile", "vms").stdout
    site.offers["owner_vm"]["gpu"]["notice"] = f"{NOTICE}\x1b[2J"
    outcome = run("offers", "--kind", "gpu", "--profile", "vms", "--json")
    assert [bool(item["notice"]) for item in document(outcome)["items"]] == [item["workload"] == "vm" for item in listed]
    assert "\x1b" not in document(outcome)["items"][-1]["notice"]
    assert run("offers", "--kind", "gpu", "--profile", "vms").stdout.count(NOTICE) == 1
    # A container's order says its own, and nothing of the VMs'.
    saved.count = 1
    outcome = order("pytorch", "--gpu", "h200")
    assert outcome.exit_code == 0 and "Please note" not in outcome.stderr and document(outcome)["notice"] is None
    site.offers["gpu_rental"]["sizes"][0]["notice"] = NOTICE
    outcome = order("pytorch", "--gpu", "h200", "--name", "second")
    assert outcome.exit_code == 0 and f"Please note: {NOTICE}" in outcome.stderr and document(outcome)["notice"] == NOTICE
    vm_id = rented_vm(site)
    assert "Please note" not in run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms").stderr
    vm_id = rented_vm(site)
    site.vms[vm_id]["rental"]["notice"] = NOTICE
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms")
    assert outcome.exit_code == 0 and f"Please note: {NOTICE}" in outcome.stderr
    # The review is newer than the list.
    assert vms_gpus.notice({"notice": "New."}, {"notice": NOTICE}) == "New." and vms_gpus.notice({"notice": ""}, None, {"notice": 5}) is None


@pytest.mark.parametrize("named, root, egress", [
    ({}, False, False), ({"root": True, "egress": True}, True, True), ({"root": False, "egress": False}, "no", "no"),
])
def test_an_order_is_named_as_older_clients_named_it(site, saved, monkeypatch, named, root, egress):
    """Else a command would order GPUs again whose first order an older client had left unfinished."""
    from chutes.entrypoint import vms_containers

    told = []

    class Stop(Exception):
        pass

    def ordering(profile, kind, values, key, goes_on, *, gpus):
        told.append(values)
        raise Stop

    monkeypatch.setattr(vms_containers, "ordering", ordering)
    with pytest.raises(Stop):
        vms_containers.create_container("vms", "pytorch", gpu="h200", ttl="2h", **named)
    assert (told[0]["root"], told[0]["egress"]) == (root, egress)


@pytest.mark.parametrize("older, named, root, egress", [
    (False, [], True, True), (False, ["--no-root"], False, True),
    # A client before 0.7.1-vms.15 kept neither, and what wasn't named was off.
    (True, [], False, False), (True, ["--egress"], False, True),
])
def test_an_order_that_goes_on_says_its_root_and_internet_access(site, saved, monkeypatch, tmp_path, older, named, root, egress):
    saved.count, site.offers["gpu_rental"]["defaults"] = 1, {"root": True, "egress": True}
    key = ["--idempotency-key", "agent-run-1"]
    failing = [True]
    wait_for = vms_containers.wait_for

    def lost(*args, **kwargs):
        if failing:
            raise requests.ConnectionError("lost")
        return wait_for(*args, **kwargs)

    monkeypatch.setattr(vms_containers, "wait_for", lost)
    assert order("pytorch", "--gpu", "h200", *named, *key).exit_code == 12
    if older:
        (kept,) = tmp_path.rglob("orders/*.json")
        record = json.loads(kept.read_text())
        del record["result"]["container_root"], record["result"]["egress"]
        kept.write_text(json.dumps(record))
    failing.clear()
    outcome = order("pytorch", "--gpu", "h200", *named, *key)
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert (result["container_root"], result["egress"]) == (root, egress) and len(site.containers) == 1
    on = {True: "on", False: "off"}
    assert f"Root in the container: {on[root]}. Internet access: {on[egress]}. Neither can be changed later." in outcome.stderr


def test_an_agents_user_confirms_root_and_internet_access_with_the_price(site, saved, monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count, site.offers["gpu_rental"]["defaults"] = 1, {"root": True, "egress": True}
    one, yes = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}, {"confirm": True}
    answers = [document for _failed, document in calls(
        ("container_create", one),
        ("container_create", {**one, "egress": False, **yes}),       # not what was told
        ("container_create", {**one, "egress": False}), ("container_create", {**one, "egress": False, **yes}),
    )]
    assert [answer.get("error", {}).get("code") for answer in answers] == [*["confirmation_required"] * 3, None]
    first, last = answers[0]["error"], answers[2]["error"]
    assert ("Root in the container: on (root: false turns it off). Internet access: on (egress: false turns it off). "
            "Neither can be changed later.") in first["message"]
    assert (first["details"]["quote"]["root"], first["details"]["quote"]["egress"]) == (True, True)
    assert "Internet access: off. Neither" in last["message"] and last["details"]["quote"]["egress"] is False
    (body,) = site.bodies(REVIEWS)
    assert body["container_root"] is True and body["allow_external_egress"] is False
    assert (answers[3]["container_root"], answers[3]["egress"]) == (True, False)


def test_an_agents_user_confirms_the_notice_with_the_price(site, saved, monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count, block = 1, site.offers["gpu_rental"]
    one, yes = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}, {"confirm": True}
    answers = [document for _failed, document in calls(
        ("container_create", one),
        lambda: block.update(notice=NOTICE), ("container_create", {**one, **yes}),       # the notice is new since the price
        ("container_create", one), ("container_create", {**one, **yes}),
    )]
    assert [answer.get("error", {}).get("code") for answer in answers] == [*["confirmation_required"] * 3, None]
    told = answers[2]["error"]
    assert f"Please note: {NOTICE} This call ordered nothing" in told["message"] and told["details"]["quote"]["notice"] == NOTICE
    assert "the notice in full" in told["hint"] and "notice" not in answers[0]["error"]["hint"]
    assert answers[0]["error"]["details"]["quote"]["notice"] is None and len(site.containers) == 1
    vm_id = rented_vm(site)
    site.vms[vm_id]["rental"]["notice"] = NOTICE
    ((failed, told),) = calls(("vm_start", {"id": vm_id, "ttl": "2h"}))
    assert failed and NOTICE in told["error"]["message"]


@pytest.mark.parametrize("change", ["notice", "price", None])
def test_the_same_key_orders_again_only_what_was_told(site, saved, monkeypatch, change):
    """An agent tries a refused order again with its key: what is new since then is told first."""
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count, block = 1, site.offers["gpu_rental"]
    one, yes = {"image": "pytorch", "gpu": "h200", "ttl": "2h", "idempotency_key": "agent-run-1"}, {"confirm": True}
    site.answers.append(("POST", REVIEWS, Refusal(409, "gpu_machine_taken", "All GPUs are in use.")))

    def changes():
        if change == "notice":
            block.update(notice=NOTICE)
        elif change == "price":
            block["sizes"][0]["price"]["hourly"] = 4.95

    answers = [document for _failed, document in calls(
        ("container_create", one), ("container_create", {**one, **yes}), changes, ("container_create", {**one, **yes}),
        ("container_create", one), ("container_create", {**one, **yes}),
    )]
    codes = [answer.get("error", {}).get("code") for answer in answers]
    assert codes[:3] == ["confirmation_required", "gpu_machine_taken", "confirmation_required" if change else None]
    if change:
        assert codes[3:] == ["confirmation_required", None] and (NOTICE in answers[3]["error"]["message"]) is (change == "notice")
    assert len(site.containers) == 1


def test_start_of_a_vm_without_gpus_goes_through_the_broker_and_takes_no_length(site, monkeypatch):
    from chutes.entrypoint import owner_vm

    vm_id = rented_vm(site)
    del site.vms[vm_id]["gpu"], site.vms[vm_id]["rental"]
    asked = []
    monkeypatch.setattr(owner_vm.BrokerPlatform, "act", lambda self, state, op, **body: asked.append(op) or {"state": "starting"})
    assert run("vm", "start", vm_id, "--profile", "vms").exit_code == 0 and asked == ["start"]
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and "for a VM with GPUs" in error(outcome)["message"] and asked == ["start"]


def test_stop_says_when_the_vm_is_deleted(site, monkeypatch):
    from chutes.entrypoint import owner_vm

    vm_id = rented_vm(site, state="running", new_disk=False)
    monkeypatch.setattr(owner_vm.BrokerPlatform, "act", lambda self, state, op, **body: {"state": "stopping"})
    text = run("vm", "stop", rented_vm(site, state="starting"), "--profile", "vms").stdout
    assert "Nothing is on its disk yet, so the disk costs nothing. The VM is deleted 24 hours after the stop if" in text
    text = run("vm", "stop", vm_id, "--profile", "vms").stdout
    assert "24 hours after the stop, the VM and everything on its disk are deleted for good. Until then the disk costs $0.10 a day." in text
    assert f"vms vm get {vm_id} says when." in text
    del site.vms[vm_id]["gpu"]
    assert "disk" not in run("vm", "stop", vm_id, "--profile", "vms").stdout


def test_a_refused_start_through_the_broker_is_a_sentence_too():
    from chutes.entrypoint import website_auth as auth

    for code in ("gpu_machine_taken", "gpu_rental_open", "gpu_rental_wait", "gpu_availability_unknown", "gpu_vm_closed", "gpu_length_required",
                 "gpu_start_charge_missing", "gpu_start_charge_changed", "gpu_start_charge_unconfirmed"):
        assert str(auth.BrokerRefusal(auth.OWNER_VM_PATH, 409, code)).endswith(auth.OWNER_VM_PROBLEMS[code] + ".")


# --- over MCP ----------------------------------------------------------------------------------------------


def test_the_mcp_tools_order_gpus(site, saved, make, monkeypatch, tmp_path):
    from test_vms_mcp import call

    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count = 8
    failed, listed = call("offers", {"kind": "gpu"})
    assert not failed and len(listed["items"]) == 4
    wanted = {"image": "pytorch", "gpu": "h200:8", "ttl": "2h"}
    (failed, told), (again_failed, found) = calls(("container_create", wanted), ("container_create", {**wanted, "confirm": True}))
    assert failed and told["error"]["code"] == "confirmation_required" and told["error"]["exit_code"] == 2
    assert "8 × NVIDIA H200 in a container: $31.60/hr for 2 hours: $63.20 at most." in told["error"]["message"]
    assert "It would end about 20" in told["error"]["message"] and "This call ordered nothing and reserves nothing." in told["error"]["message"]
    quote = told["error"]["details"]["quote"]
    assert (quote["seconds"], quote["hourly_usd"], quote["at_most_usd"]) == (7200, 31.6, 63.2)
    assert not again_failed and found["gpu"]["count"] == 8 and len(site.containers) == 1
    vm_id = rented_vm(site)
    start = {"id": vm_id, "ttl": "2h"}
    (failed, told), (again_failed, started) = calls(("vm_start", start), ("vm_start", {**start, "confirm": True}))
    assert failed and "$7.90 at most, and its disk after the stop" in told["error"]["message"]
    assert not again_failed and started["state"] == "starting"
    failed, refused = call("vm_create", {"backup_dir": str(tmp_path / "keys"), "passphrase_file": str(tmp_path / "pass.txt"),
                                         "gpu": "h200", "ttl": "2d"})
    assert failed and refused["error"]["code"] == "gpu_rental_too_long"
    failed, found = call("image_import", {"reference": "ghcr.io/acme/train:1", "gpu": True})
    assert not failed and found["compute_type"] == "gpu"


def test_over_mcp_an_order_of_gpus_names_its_length(site, saved, make, monkeypatch, tmp_path):
    from test_vms_mcp import call

    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    vm = {"backup_dir": str(tmp_path / "keys"), "passphrase_file": str(tmp_path / "pass.txt")}
    rented = rented_vm(site)
    for name, arguments in (
        ("container_create", {"image": "pytorch", "gpu": "h200", "confirm": True}), ("vm_create", {**vm, "gpu": "h200:8"}),
        ("vm_start", {"id": rented}),
    ):
        failed, refused = call(name, arguments)
        assert failed and refused["error"]["code"] == "gpu_length_required" and refused["error"]["exit_code"] == 2, name
    assert not any(method != "GET" for method, _ in site.calls())
    # Without GPUs a length stays the agent's choice, and nothing is confirmed.
    failed, _found = call("container_create", {"image": "ubuntu-24.04"})
    assert not failed


def calls(*wanted):
    """Several tool calls to one server, as an agent makes them."""
    import asyncio

    from chutes.entrypoint import vms_mcp
    from mcp import Client

    async def main():
        async with Client(vms_mcp.build_server("vms")) as client:
            answers = []
            for item in wanted:
                # A list of calls goes out at once; a function runs in between.
                if callable(item):
                    item()
                elif isinstance(item, list):
                    answers += await asyncio.gather(*(client.call_tool(name, arguments) for name, arguments in item))
                else:
                    answers.append(await client.call_tool(*item))
            return answers

    return [(result.is_error, json.loads(result.content[0].text)) for result in asyncio.run(main())]


def test_a_confirmed_order_is_the_one_that_was_priced(site, saved, monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count = 1
    one = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}
    yes = {"confirm": True}
    answers = [document for _failed, document in calls(
        ("container_create", {**one, **yes}),                      # confirmed without having been told
        ("container_create", {**one, **yes}),                      # which doesn't tell a price for the next one
        ("container_create", one),
        ("container_create", {**one, "ttl": "3h", **yes}),         # another length
        ("container_create", {**one, "gpu": "h200:8", **yes}),     # another size
        ("container_create", {**one, "ttl": "120m", **yes}),       # the one that was told
        ("container_create", {**one, **yes}),                      # a second one needs its own price
        ("container_create", {**one, **yes}),
    )]
    assert [document.get("error", {}).get("code") for document in answers] == [
        *["confirmation_required"] * 5, None, "confirmation_required", "confirmation_required"]
    (made,) = site.containers
    assert "This price was not told before, so confirm did not count." in answers[0]["error"]["hint"]
    # The next price names what is there already: the call that ordered it may have been given up.
    assert f"The account has on GPUs already: container {made} (" in answers[-1]["error"]["message"]
    assert "already" not in answers[0]["error"]["message"]
    # Five confirmed calls at once for one price: one order.
    answers = calls(("container_create", one), [("container_create", {**one, **yes})] * 5)
    assert [failed for failed, _document in answers].count(False) == 1 and len(site.containers) == 2


@pytest.mark.parametrize("change", ["price", "an hour later"])
def test_a_told_price_counts_as_it_was_told(site, saved, monkeypatch, change):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count, now = 1, {"later": 0}
    monkeypatch.setattr(vms_gpus, "time", types.SimpleNamespace(time=lambda: time.time() + now["later"]))
    one = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}

    def changes():
        if change == "price":
            site.offers["gpu_rental"]["sizes"][0]["price"]["hourly"] = 4.95
        else:
            now["later"] = 3601

    _told, (failed, answered) = calls(("container_create", one), changes, ("container_create", {**one, "confirm": True}))
    assert failed and answered["error"]["code"] == "confirmation_required" and site.containers == {}
    assert ("$4.95/hr for 2 hours: $9.90 at most" in answered["error"]["message"]) is (change == "price")


@pytest.mark.parametrize("change", [{}, {"gpu": "h200:1"}, {"ttl": "120m"}, {"image": "ubuntu-24.04"}, {"egress": True}])
def test_after_a_lost_answer_a_confirmed_call_finds_that_order_or_answers_a_price(site, saved, monkeypatch, change):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    launch, read, lost = site.op_container_launch, site.op_container, [True]

    def lose(take):
        def taken(args, params, body, headers):
            answer = take(args, params, body, headers)
            if lost:
                raise requests.ConnectionError("lost")
            return answer
        return taken

    monkeypatch.setattr(site, "op_container_launch", lose(launch))
    monkeypatch.setattr(site, "op_container", lose(read))
    one = {"image": "pytorch", "gpu": "h200", "ttl": "2h", "wait": False}
    answers = [document for _failed, document in calls(
        ("container_create", one), ("container_create", {**one, "confirm": True}), lost.clear,
        ("container_create", {**one, **change}),                     # without a yes nothing goes on either
        ("container_create", {**one, **change, "confirm": True}),
        ("container_create", {**one, **change, "confirm": True}),
    )]
    codes = [document.get("error", {}).get("code") for document in answers]
    (first, *more) = site.containers
    assert codes == ["confirmation_required", "order_unconfirmed", "confirmation_required", None, "confirmation_required"]
    if set(change) <= {"gpu", "ttl"}:
        # The same order in other words.
        assert f"didn't finish: Container {first}. It is there. This call ordered nothing." in answers[2]["error"]["message"]
        assert answers[3]["id"] == first and more == []
    else:
        assert f"already: container {first} (" in answers[2]["error"]["message"]
        assert more == [answers[3]["id"]]


def test_a_later_end_is_priced_first_and_an_earlier_one_is_not(site, saved, monkeypatch):
    import time as clock

    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    now = clock.time()
    saved.count = 1
    rented = document(order("pytorch", "--gpu", "h200"))["id"]
    site.op_container = lambda args, params, body, headers: (200, copy.deepcopy(site.containers[rented]))
    times = {"ends_at": vms_gpus._iso(now + 3600), "latest_end": vms_gpus._iso(now + 80000)}
    site.containers[rented].update(state="running", rental={**container_rental(1, 7200, running=True), **times})
    moved = "/api/v1/containers/{resource_id}/ttl"
    (failed, _found), = calls(("container_ttl", {"id": rented, "length": "30m"}))
    assert not failed and site.bodies(moved) == [{"ttl_seconds": 1800}]
    later = {"id": rented, "length": "3h"}
    (failed, told), (again_failed, _found) = calls(("container_ttl", later), ("container_ttl", {**later, "confirm": True}))
    assert failed and "which costs up to $7.9" in told["error"]["message"] and "more at $3.95/hr" in told["error"]["message"]
    assert not again_failed and site.bodies(moved)[1:] == [{"ttl_seconds": 10800}]
    # Confirmed later, it ends when it was told to, and so costs what was told.
    ahead = {"seconds": 0}
    monkeypatch.setattr(vms_gpus, "time", types.SimpleNamespace(time=lambda: time.time() + ahead["seconds"]))
    calls(("container_ttl", later), lambda: ahead.update(seconds=1800), ("container_ttl", {**later, "confirm": True}))
    assert abs(site.bodies(moved)[-1]["ttl_seconds"] - 9000) <= 2
    _told, (failed, _again) = calls(
        ("container_ttl", later), lambda: ahead.update(seconds=1800 + 5400), ("container_ttl", {**later, "confirm": True}))
    assert failed and len(site.bodies(moved)) == 3
    ahead["seconds"] = 0
    (failed, refused), = calls(("container_ttl", {"id": rented, "length": "2d"}))
    assert failed and refused["error"]["code"] == "gpu_rental_too_long"
    vm_id = rented_vm(site, state="running", charged_from=vms_gpus._iso(now), ends_at_estimated=False, **times)
    site.op_vm = lambda args, params, body, headers: (200, copy.deepcopy(site.vms[vm_id]))
    later["id"] = vm_id
    (failed, told), (again_failed, _found) = calls(("vm_ttl", later), ("vm_ttl", {**later, "confirm": True}))
    assert failed and told["error"]["code"] == "confirmation_required" and not again_failed


def test_the_sites_refusal_of_a_keys_budget_is_its_sentence(site, saved):
    text = "This key's budget of $50.00 doesn't cover 24 hours of this order ($758.40)."
    site.answers.append(("POST", REVIEWS, Refusal(403, "key_budget_exceeded", text)))
    outcome = order("pytorch", "--gpu", "h200:8")
    assert outcome.exit_code == 4 and error(outcome)["message"] == text


def test_the_ready_made_image_has_the_sites_short_name(site, saved):
    saved.count = 1
    site.offers["gpu_rental"]["images"][0]["alias"] = "trainer"
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert items[0]["images"]["ready_made"]["name"] == "trainer"
    assert order("trainer", "--gpu", "h200").exit_code == 0
    assert site.bodies(REVIEWS)[-1]["image_id"] == GPU_IMAGE_ID
    assert "Choose trainer, ubuntu-24-04" in error(order("debian-13", "--gpu", "h200"))["message"]


# --- the words ----------------------------------------------------------------------------------------------


def test_the_size_a_command_names():
    assert vms_gpus.asked("h200", None, "--offer") == "h200:1" == vms_gpus.asked("h200", "h200:1", "--offer")
    assert vms_gpus.asked(None, None, "--offer") is None is vms_gpus.asked(None, "bare-metal-tdx", "--offer")
    # A VM size without GPUs has an id with two colons.
    assert vms_gpus.asked(None, "a7926ccf-36c7-4008-ad4b-c832597d5a57:4:16384", "--size") is None


def test_the_most_a_rental_can_cost_is_never_too_little():
    assert vms_gpus.at_most(3.95, 86400) == 94.8 and vms_gpus.at_most(31.6, 86400) == 758.4
    assert vms_gpus.at_most(3.95, 5400) == 5.93 and vms_gpus.at_most(None, 3600) is None
    assert vms_gpus.cost_line(31.6, 86400).startswith("$31.60/hr for 24 hours: $758.40 at most.")
    assert [vms_gpus.hours(value) for value in (3600, 5400, 86400, 3000, 3661)] == [
        "1 hour", "1.5 hours", "24 hours", "50 minutes", "3661 seconds"]


# --- a start charge ----------------------------------------------------------------------------------------

# What the program itself says of a time without a charge, or of a wait after an early stop: true only without a start charge.
WITHOUT = re.compile(
    r"starting is free|costs? nothing|pay nothing|not charged|(?:wait|time|this|that|(?<!whether )it) is free|charge starts|charge (?:begins|started)|five starts|"
    r"rent GPUs again for|once it runs|new disk is ready\.|less than one more hour", re.IGNORECASE)


def test_the_fixed_texts_are_right_with_and_without_a_start_charge():
    """The help, the guides, the skill and the MCP tools are the same with both kinds of terms: they name no time that costs nothing, no
    begin of the charge, no wait after an early stop, and no amount or minutes that the site didn't send."""
    import asyncio

    from chutes.entrypoint import vms_docs, vms_mcp
    from mcp import Client

    async def described():
        async with Client(vms_mcp.build_server("vms")) as client:
            return {tool.name: json.dumps([tool.description, tool.input_schema]) for tool in (await client.list_tools()).tools}

    guides = {name: vms_docs.markdown(vms_docs.find(name)) for name in ("agents", "mcp", "vm-commands", "skill")}
    texts = {
        **asyncio.run(described()), "instructions": vms_mcp.INSTRUCTIONS,
        "agents": guides["agents"].partition("## GPUs by the hour")[2].partition("\n## ")[0],
        "skill": guides["skill"].partition("## GPUs by the hour")[2].partition("\n## ")[0],
        "mcp": guides["mcp"].partition("### GPUs")[2].partition("\n### ")[0],
        "vm-commands": guides["vm-commands"].partition("orders a VM with all eight GPUs")[2].partition("[agents.md]")[0],
        **{" ".join(command): run(*command, "--help").output for command in (("run",), ("vm", "create"), ("vm", "start"), ("container", "ttl"))},
    }
    fixed = re.compile(WITHOUT.pattern + r"|billed (?:once|from when)|charged (?:once|from when)|hour's wait|about \d+ minutes|\$\d", re.IGNORECASE)
    assert all(texts.values()) and {"container_create", "vm_create", "vm_start"} <= set(texts)
    # A sentence that begins with "Without one" says itself that it is for a rental without a start charge.
    texts = {name: re.sub(r"Without one,? [^.]*\.", "", " ".join(text.split())) for name, text in texts.items()}
    found = {name: [match.group(0) for match in fixed.finditer(text)] for name, text in texts.items()}
    # What is said beside the name of the site's field, for where a start costs nothing.
    found["agents"] = [words for words in found["agents"] if words != "cost nothing"]
    assert {name: words for name, words in found.items() if words} == {}
    # The hour after an empty balance is not every rental's.
    limits = vms_docs.markdown(vms_docs.find("limits"))
    assert "stop one hour later unless credits arrive" not in limits or "with GPUs can end as soon as your balance is used up, without that hour" in limits


def test_offers_say_what_a_start_costs(site):
    listed = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert [item["start_charge"] for item in listed] == [None] * 4
    site.charge_starts()
    site.offers["owner_vm"]["gpu"]["notice"] = NOTICE
    listed = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert [item["start_charge"] for item in listed] == [
        {"amount_usd": amount, "back_hours": 4} for amount in (1.0, 10.0, 2.0, 12.0)]
    lines = [" ".join(start_charge(count, workload)["lines"]) for workload, count in (("container", 1), ("container", 8), ("vm", 1), ("vm", 8))]
    assert [item["notice"] for item in listed] == [*lines[:2], *(f"{NOTICE} {line}" for line in lines[2:])]
    text = run("offers", "--kind", "gpu", "--profile", "vms").stdout
    assert "$31.60/hr and $12.00 a start  Free now." in text and f"Please note for vm h200:8: {NOTICE} {lines[3]}" in text
    assert WITHOUT.search(text) is None


def test_a_container_with_a_start_charge_says_what_it_costs(site, saved):
    """The site's sentences once, and none of the program's own about a start that costs nothing."""
    site.charge_starts()
    saved.count = 8
    outcome = order("pytorch", "--gpu", "h200:8", "--ttl", "4h")
    assert outcome.exit_code == 0, outcome.output
    charge, result = start_charge(8, "container"), document(outcome)
    for line in charge["lines"]:
        assert outcome.stderr.count(line) == 1
    assert "The rental ends by itself after the time you choose." in outcome.stderr
    assert "$31.60/hr for 4 hours and $10.00 for the start, which you get back after 4 hours: $136.40 at most. If you stop it" in outcome.stderr
    assert result["price"]["start_charge"] == {"amount_usd": 10.0, "back_hours": 4} and result["price"]["at_most_usd"] == 136.4
    assert result["rental"]["start_charge"]["amount_usd"] == 10.0 and WITHOUT.search(outcome.output) is None
    outcome = order("pytorch", "--gpu", "h200:8", "--ttl", "2h", "--name", "short")
    assert ("$31.60/hr for 2 hours and $10.00 for the start: $73.20 at most. If you stop it earlier, you pay until then. You chose 2 hours, "
            "so you don't get the start charge back unless you extend the rental to 4 hours or more.") in outcome.stderr


@pytest.mark.parametrize("phase, rental, charge, lines", [
    ("starting", {}, {}, ["Getting a GPU. You get the $10.00 start charge back if you stop it before a machine starts for it.",
                          "$31.60/hr from when the machine is up. It ends about 2026-12-25T16:50:00Z."]),
    ("starting", {}, {"has_machine": True}, [
        "Getting a GPU. You paid the $10.00 start charge. The hourly price begins when the machine is up.",
        "$31.60/hr from when the machine is up. It ends about 2026-12-25T16:50:00Z."]),
    # Its image is loaded, or it waits for a key.
    ("starting", {"running_at": "2026-12-25T13:50:00Z", "ends_at_estimated": False}, {"has_machine": True}, [
        "Getting a GPU. You pay the hourly price for this time.",
        "$31.60/hr since 2026-12-25T13:50:00Z. It ends at 2026-12-25T16:50:00Z."]),
    ("running", {"running_at": "2026-12-25T13:50:00Z", "ends_at_estimated": False},
     {"has_machine": True, "back_at": "2026-12-25T16:50:00Z", "back_in_time": True}, [
         "$31.60/hr since 2026-12-25T13:50:00Z. It ends at 2026-12-25T16:50:00Z, and everything on it is erased then.",
         "You get the $10.00 start charge back at 2026-12-25T16:50:00Z if it runs until then."]),
    ("running", {"running_at": "2026-12-25T13:50:00Z", "ends_at_estimated": False, "low_balance": True, "balance_until": "2026-12-25T14:20:00Z"},
     {"has_machine": True, "back_at": "2026-12-25T17:50:00Z"}, [
         "$31.60/hr since 2026-12-25T13:50:00Z. It ends at 2026-12-25T16:50:00Z, and everything on it is erased then.",
         "It ends before 2026-12-25T17:50:00Z, when you would get the $10.00 start charge back.",
         "Your balance lasts until about 2026-12-25T14:20:00Z. Add credits before then, or the rental ends."]),
    ("running", {"running_at": "2026-12-25T13:50:00Z", "ends_at_estimated": False},
     {"has_machine": True, "outcome": "ran", "returned": True, "text": "The site says that it came back."}, [
         "$31.60/hr since 2026-12-25T13:50:00Z. It ends at 2026-12-25T16:50:00Z, and everything on it is erased then.",
         "The site says that it came back."]),
    ("stopped", {"end_reason": "stopped", "message": "You ended this rental."}, {"has_machine": True, "outcome": "kept"}, ["You ended this rental."]),
    ("stopped", {"end_reason": "balance_used_up", "message": "Your balance was used up, so the rental ended."}, {"outcome": "kept"},
     ["Your balance was used up, so the rental ended."]),
])
def test_what_a_container_with_a_start_charge_says_of_itself(phase, rental, charge, lines):
    raw = {"phase_label": "Getting a GPU", "rental": {
        **container_rental(8, 10800), "balance_until": None, "early_end_wait_seconds": 0, **rental, "start_charge": paid_start(8, "container", **charge)}}
    found = vms_gpus.container_lines({"phase": phase, "rental": vms_gpus.container_rental(raw)})
    assert found == lines and WITHOUT.search(" ".join(found)) is None


def test_a_vm_with_a_start_charge_says_what_it_costs(site):
    """The review's sentences come from the site; what the program adds is right with both kinds of terms."""
    rental = {"start_charge": start_charge(8, "vm"), "format_seconds": 300, "disk_keep_hours": 24, "disk_day": 0.1,
              "limits": {"early_end_wait_seconds": 0}}
    assert first_unlock.before_gpu_order(rental, 300, 8) is None
    assert "this time is free" in first_unlock.before_gpu_order({**rental, "start_charge": None}, 300, 8)
    for own_image in (False, True):
        said = vms_gpus.review_lines(rental, 18000, own_image=own_image)
        assert said[0] == "If nobody unlocks the VM within an hour, it stops, and you pay until then."
        assert said[1].startswith("It stops 5 hours after the machine is up. 24 hours after it stops, the VM and everything")
        assert len(said) == 2 and WITHOUT.search(" ".join(said)) is None
    assert vms_gpus.review_lines({**rental, "start_charge": None}, 18000)[0].startswith("The charge starts when the new disk is ready.")
    # Its next start is told by the VM's own rental, and the amount goes along.
    site.charge_starts()
    vm_id = rented_vm(site)
    site.vms[vm_id]["rental"] = site._vm_rental(1, 100, "stopped", ended_at="x", end_reason="stopped", message="You stopped this VM.")
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert site.bodies("/api/v1/vms/{vm_id}/{action}") == [{"ttl_seconds": 7200, "start_charge_usd": 2.0}]
    assert outcome.stderr.count(start_charge(1, "vm")["lines"][0]) == 1 and "$3.95/hr for 2 hours and $2.00 for the start: $9.90 at most, and" in outcome.stderr
    assert f"Unlock it as soon as it waits: vms vm unlock {vm_id}. You pay the hourly price from when the machine is up; if nobody" in outcome.stderr
    assert "You get the $2.00 start charge back if you stop it before a machine starts for it." in outcome.stderr
    assert WITHOUT.search(outcome.output) is None


@pytest.mark.parametrize("run_, charge, lines", [
    ({"phase": "waiting_for_gpu"}, {}, [
        "It waits for a free GPU until 2026-12-25T14:46:41Z. You get the $12.00 start charge back if you stop it before a machine starts for it.",
        "$31.60/hr from when the machine is up. It stops about 2026-12-25T16:13:21Z."]),
    ({"phase": "starting"}, {"has_machine": True}, [
        "It is starting. You paid the $12.00 start charge. The hourly price begins when the machine is up.",
        "$31.60/hr from when the machine is up. It stops about 2026-12-25T16:13:21Z."]),
    # The site has not counted the charge yet.
    ({"phase": "waiting_for_unlock"}, {"has_machine": True}, [
        "It waits for your unlock. You are charged while it waits. If nobody unlocks it by 2026-12-25T14:46:41Z, it stops.",
        "$31.60/hr from when the machine is up. It stops about 2026-12-25T16:13:21Z."]),
    ({"phase": "waiting_for_unlock", "charged_from": "T", "charged_now": True, "ends_at_estimated": False}, {
        "has_machine": True, "back_at": "2026-12-25T17:00:00Z"}, [
        "It waits for your unlock. You are charged while it waits. If nobody unlocks it by 2026-12-25T14:46:41Z, it stops.",
        "$31.60/hr since T. It stops at 2026-12-25T16:13:21Z.",
        "It ends before 2026-12-25T17:00:00Z, when you would get the $12.00 start charge back."]),
    ({"phase": "restarting", "charged_from": "T", "charged_now": True, "ends_at_estimated": False, "new_disk": False}, {"has_machine": True}, [
        "It is restarting. It gets the GPUs back. You pay the hourly price for this time. With eight GPUs the whole machine restarts, "
        "which takes longer. Then unlock it again.",
        "Its end stays: at 2026-12-25T16:13:21Z."]),
    ({"ended_at": "T", "phase": "stopped", "end_reason": "stopped", "message": "You stopped this VM.", "new_disk": False}, {"outcome": "kept"},
     ["You stopped this VM."]),
])
def test_what_a_vm_with_a_start_charge_says_of_itself(site, run_, charge, lines):
    site.charge_starts()
    vm_id = rented_vm(site, 8)
    site.vms[vm_id]["rental"] = site._vm_rental(8, 100, run_["phase"], **{name: value for name, value in run_.items() if name != "phase"})
    site.vms[vm_id]["rental"]["run"]["start_charge"] = paid_start(8, "vm", **charge)
    found = vms_gpus.vm_lines(vms_vms.vm_view(site.vms[vm_id]))
    assert found == lines and WITHOUT.search(" ".join(found)) is None


def test_the_new_disk_and_a_machine_that_restarts_by_itself(site):
    site.charge_starts()
    vm_id = rented_vm(site, 8)
    for own, image in ((True, "image"), (False, "seed")):
        site.vms[vm_id].update(source={"type": image}, access="client", rental=site._vm_rental(8, 100, "preparing_disk", charged_from="T", charged_now=True))
        first = vms_gpus.vm_lines(vms_vms.vm_view(site.vms[vm_id]))[0]
        assert first.startswith("Its new disk is being prepared. You are charged for this time. Leave the terminal open")
        assert first.endswith("Otherwise the VM stops an hour after the disk is ready, and that hour is charged.") and vms_gpus.OWN_IMAGE not in first
    # A restart that the machine caused is a pause.
    site.vms[vm_id]["rental"] = site._vm_rental(8, 100, "restarting", charged_from="T", charged_now=False, new_disk=False)
    assert "you are not charged until it is back" in vms_gpus.vm_lines(vms_vms.vm_view(site.vms[vm_id]))[0]


def test_a_rental_keeps_the_terms_that_it_was_ordered_with(site):
    """Ordered before a start cost something and shown after it: its own ``start_charge`` is null, the next start's isn't."""
    site.charge_starts()
    vm_id = rented_vm(site, new_disk=False, state="waiting_for_unlock")
    site.vms[vm_id]["rental"].update(start_charge=start_charge(1, "vm"), notice=" ".join(start_charge(1, "vm")["lines"]))
    site.vms[vm_id]["rental"]["run"]["start_charge"] = None
    view = vms_vms.vm_view(site.vms[vm_id])
    assert view["rental"]["start_charge"] == {"amount_usd": 2.0, "back_hours": 4} and view["rental"]["run"]["start_charge"] is None
    assert vms_gpus.vm_lines(view)[0].startswith("It waits for your unlock. You pay from when it waits")
    # An order that an older version of the program kept names no start charge at all.
    kept = {name: value for name, value in container_rental(8, 3600).items()}
    assert vms_gpus.container_lines({"phase": "starting", "rental": {**kept, "step": None}})[0].startswith("Starting. Starting is free.")


def test_a_start_charge_belongs_to_the_price_an_agents_user_confirms(site, saved, monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    saved.count = 1
    one, yes = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}, {"confirm": True}
    answers = [document for _failed, document in calls(
        ("container_create", one), site.charge_starts, ("container_create", {**one, **yes}),     # it costs something since the price
        ("container_create", one), ("container_create", {**one, **yes}),
    )]
    assert [answer.get("error", {}).get("code") for answer in answers] == [*["confirmation_required"] * 3, None]
    before, told = answers[0]["error"]["details"]["quote"], answers[2]["error"]["details"]["quote"]
    assert before["start_charge"] is None and before["at_most_usd"] == 7.9
    assert told["start_charge"] == {"amount_usd": 1.0, "back_hours": 4} and told["at_most_usd"] == 8.9
    assert "$3.95/hr for 2 hours and $1.00 for the start: $8.90 at most." in answers[2]["error"]["message"]
    assert start_charge(1, "container")["lines"][0] in told["notice"] and len(site.containers) == 1


@pytest.mark.parametrize("change", ["start", "price"])
def test_an_order_that_got_dearer_since_it_was_confirmed_is_not_sent(site, saved, monkeypatch, change):
    """The list is read, then the review: between the two the price can change."""
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    reviewed = site.op_container_review

    def review(args, params, body, headers):
        status, answer = reviewed(args, params, body, headers)
        if change == "price":
            answer["pricing"]["amount"] = 4.95
        else:
            answer["rental"]["start_charge"] = start_charge(1, "container")
        return status, answer

    site.op_container_review = review
    one = {"image": "pytorch", "gpu": "h200", "ttl": "2h"}
    _told, (failed, answered) = calls(("container_create", one), ("container_create", {**one, "confirm": True}))
    assert failed and answered["error"]["code"] == "gpu_price_changed" and "Nothing was ordered." in answered["error"]["message"]
    assert site.containers == {} and answered["error"]["exit_code"] == 6


@pytest.mark.parametrize("status, code, exit_code", [
    (409, "gpu_start_charge_unconfirmed", 6), (503, "gpu_start_charge_unconfirmed", 6), (500, "gpu_start_charge_of_a_later_site", 6),
    (503, "gpu_start_charge_missing", 9), (409, "gpu_start_charge_changed", 6),
])
def test_one_start_of_a_vm_makes_one_try_of_its_charge(site, status, code, exit_code):
    """A new try is a new charge. So a refused one is never sent again, whatever its status, and no script is told to do it. What is said
    of the charge is the site's sentence alone. Orders: test_vms_orders.py."""
    where = "/api/v1/vms/{vm_id}/{action}"
    site.charge_starts()
    vm_id = rented_vm(site)
    site.vms[vm_id]["rental"] = site._vm_rental(1, 100, "stopped", ended_at="x", end_reason="stopped", message="You stopped this VM.")
    # Each further try would be answered the same way.
    site.answers += [("POST", where, Refusal(status, code, "The site's own sentence.")) for _ in range(6)]
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms", "--json")
    found = error(outcome)
    assert (outcome.exit_code, found["code"], found["message"]) == (exit_code, code, "The site's own sentence.")
    assert found["retryable"] is False and site.calls().count(("POST", where)) == 1 and "sending the same order again" not in outcome.stderr


def test_what_is_said_of_a_start_charge_that_was_not_confirmed():
    """It may have been taken: nothing says that it wasn't, that an account is locked, or that a script can go on by itself."""
    from chutes.entrypoint import vms_docs, vms_mcp
    from chutes.entrypoint import website_auth as auth

    said = "Chutes didn't confirm the start charge, so nothing was started. If it was taken, you get it back. You can try again."
    assert str(auth.BrokerRefusal(auth.OWNER_VM_PATH, 409, "gpu_start_charge_unconfirmed")).endswith(f": {said}")
    guides = " ".join(" ".join(vms_docs.markdown(entry).split()) for entry in vms_docs.topics())
    texts = [guides, vms_mcp.INSTRUCTIONS, *cli_contract._CODE_HINTS.values(), *auth.OWNER_VM_PROBLEMS.values()]
    assert said.rstrip(".") in guides
    assert not [text for text in texts if re.search(r"could not (?:be taken|take)|account is locked|wait for staff", text)]


def test_the_usage_says_what_the_starts_cost(site):
    site.usage[:] = [{"name": "trainer", "id": "x", "runtime": "owner-vm", "destination": "bare_metal", "hours": 4.0, "cost": 126.4, "started_at": 0,
                      "start_charges": [{"started_at": "T", "amount": 12.0, "returned": True, "text": "The site says that it came back."}]}]
    lines = vms_account.usage_lines({"month": "2026-12", "month_to_date": 126.4, "items": site.usage})
    assert lines[-1] == "trainer: The site says that it came back."


def test_the_most_a_rental_with_a_start_charge_can_cost():
    start = {"amount_usd": 5.25, "back_hours": 4}
    # It comes back after four hours: stopping just before that costs more than those four hours alone.
    assert [vms_gpus.at_most(10.0, hours * 3600, start) for hours in (1, 2, 4, 5, 24)] == [15.25, 25.25, 45.25, 50.0, 240.0]
    assert vms_gpus.at_most(10.0, 86400, {"amount_usd": 5.25, "back_hours": None}) == 245.25
    assert vms_gpus.cost_line(10.0, 86400, start=start, vm=True) == (
        "$10.00/hr for 24 hours and $5.25 for the start, which you get back after 4 hours: $240.00 at most, and its disk after the stop. "
        "If you stop it earlier, you pay until then.")
    assert vms_gpus.start_charge(None) is vms_gpus.start_charge({"amount": None}) is vms_gpus.start_charge({"container": None}) is None


def test_the_lines_say_nothing_the_site_did_not():
    assert vms_gpus.container_lines({"rental": None}) == vms_gpus.vm_lines({}) == []
    assert vms_gpus.vm_lines({"rental": vms_gpus.vm_rental({"rental": {"run": None}})}) == []
    assert vms_gpus.kept_line({"rental": {"disk": {"keep_hours": 0}}}) is None
    # No Start is offered once its machine was lost.
    lost = {"rental": {"run": {**dict.fromkeys(vms_gpus.RUN_KEYS), "ended_at": "x"}, "disk": {"erased_at": "2026-12-26T15:00:00Z", "day": 0.1}}}
    assert vms_gpus.vm_lines(lost)[-1].endswith("Until then the disk costs $0.10 a day.")
    assert not vms_gpus.vm_lines({"rental": vms_gpus.vm_rental({"rental": {"run": {"phase": "of_a_later_site"}}})})
    assert vms_gpus.review_lines(None, None)[-2].startswith("It stops 24 hours after the charge started. A while after it stops, the VM and")
    assert "until you delete the VM" in vms_gpus.review_lines({"disk_keep_hours": 0}, 3600)[-2]
    assert vms_gpus.OWN_IMAGE not in " ".join(vms_gpus.review_lines(None, None))
    assert vms_gpus.review_lines(None, None, own_image=True)[0].endswith(f"preparing the disk cost nothing. {vms_gpus.OWN_IMAGE}")
    assert vms_vms.vm_view({"gpu": {"identifier": "h200", "count": 1}})["rental"] is None
    json.dumps(vms_containers.view({"id": "x", "gpu": {"count": 1}, "rental": container_rental(1, 3600)}, "job"))
