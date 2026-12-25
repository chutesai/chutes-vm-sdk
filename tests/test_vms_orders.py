"""One order for one command, also when the site's answer gets lost: containers and VMs, with and without
GPUs. The stand-in site takes the order and its answer doesn't arrive: a dropped connection, a 502 or a
504 of a gateway in between. And also when the command is stopped while it waits, or the site offers
something else by the time the command runs again. And what a failure after an order says: what exists,
that it costs, and what ends it."""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import time

import pytest
import requests

from chutes import vms_api
from chutes.entrypoint import owner_trust, owner_vm, owner_vm_state, vms_containers, vms_gpus, vms_orders, vms_vms
from test_vms_api_cli import api, document, error, no_terminal, run  # noqa: F401 - fixtures
from test_vms_gpus import VM_REVIEWS, rented_vm, saved, site  # noqa: F401 - fixtures
from vms_api_support import Refusal

LOST = {
    "connection": lambda: requests.ConnectionError("lost"),
    "bad gateway": lambda: Refusal(502, "upstream_unavailable", "Bad gateway."),
    "gateway timeout": lambda: Refusal(504, "upstream_timeout", "Gateway timeout."),
}
# What is ordered: the command, and where the stand-in site keeps what it makes.
ORDERS = {
    "container": (["container", "create", "ubuntu-24.04", "--no-wait"], "containers"),
    "container with GPUs": (["container", "create", "pytorch", "--gpu", "h200:8", "--no-wait"], "containers"),
    "cloud container": (["container", "create", "ubuntu-24.04", "--where", "cloud", "--no-wait"], "gcp"),
    "VM": (["vm", "create", "--no-wait", "--no-unlock"], "vms"),
    "VM with GPUs": (["vm", "create", "--gpu", "h200:8", "--no-wait", "--no-unlock"], "vms"),
}


@pytest.fixture
def shop(site, saved, monkeypatch, tmp_path):  # noqa: F811
    """Orders of every kind against the stand-in site, whose answers to a launch can get lost."""
    from vms_api_support import POLICY

    keys, passphrase = tmp_path / "keys", tmp_path / "pass.txt"
    keys.mkdir()
    passphrase.write_text("a long passphrase for the test\n")
    save, result = owner_trust.ensure_saved, owner_trust.saved_result

    def saved_result(trust, existed):
        review = site.vm_reviews.get(trust["review_id"])
        found = {**result(trust, existed), "policy_sha256": POLICY}
        return {**found, **({"gpu": review["gpu"]} if review and review.get("gpu") else {})}

    monkeypatch.setattr(owner_trust, "ensure_saved", lambda profile, review_id, approve=False: save(profile, review_id))
    monkeypatch.setattr(owner_trust, "saved_result", saved_result)
    monkeypatch.setattr(owner_vm_state, "load", lambda vm_id: {"vm_id": vm_id})
    monkeypatch.setattr(owner_vm_state, "backup_current", lambda state: True)

    class Shop:
        def __init__(self):
            self.site, self.lose, self.sent = site, [], 0

        def order(self, what, *more):
            command = ORDERS[what][0]
            secret = ["--backup-dir", str(keys), "--passphrase-file", str(passphrase)] if command[0] == "vm" else []
            return run(*command, *secret, *more, "--profile", "vms", "--json")

        def made(self, what):
            return list(getattr(site, ORDERS[what][1]))

    found = Shop()
    for name in ("op_container_launch", "op_vm_launch"):
        def launch(args, params, body, headers, take=getattr(site, name)):
            answer = take(args, params, body, headers)
            found.sent += 1
            if found.lose:
                raise found.lose.pop(0)()
            return answer

        monkeypatch.setattr(site, name, launch)
    return found


def out_of_reach(shop, monkeypatch, answer):
    """Every answer of the site's gets lost from the launch on; orders still arrive."""
    shop.lose = [answer] * 99
    for name in ("op_container", "op_gcp_container", "op_vm"):
        def read(args, params, body, headers, now=getattr(shop.site, name)):
            if shop.lose:
                raise answer()
            return now(args, params, body, headers)

        monkeypatch.setattr(shop.site, name, read)


def kept():
    from chutes.entrypoint import website_auth

    return list((website_auth._profile_path("vms").parent / "orders").glob("*.json"))


@pytest.mark.parametrize("answer", LOST)
@pytest.mark.parametrize("what", ORDERS)
def test_a_lost_answer_makes_no_second_order(shop, what, answer):
    shop.lose = [LOST[answer]]
    outcome = shop.order(what)
    assert outcome.exit_code == 0, outcome.output
    assert shop.sent == 2 and shop.made(what) == [document(outcome)["id"]] and kept() == []
    assert "sending the same order again" in outcome.stderr


@pytest.mark.parametrize("what", ORDERS)
def test_without_any_answer_what_the_site_shows_decides(shop, what):
    shop.lose = [LOST["bad gateway"]] * 99
    outcome = shop.order(what)
    assert outcome.exit_code == 0 and shop.made(what) == [document(outcome)["id"]] and kept() == []


@pytest.mark.parametrize("answer", LOST)
@pytest.mark.parametrize("what", ORDERS)
def test_the_same_command_finds_an_order_without_an_answer(shop, monkeypatch, what, answer):
    out_of_reach(shop, monkeypatch, LOST[answer])
    outcome = shop.order(what)
    found = error(outcome)
    assert outcome.exit_code == 12 and found["code"] == "order_unconfirmed" and found["retryable"] is True
    identifier = found["details"]["resource"]["id"]
    assert shop.made(what) == [identifier] and found["details"]["idempotency_key"]
    assert f"{identifier} may have been ordered" in found["message"] and "Run the same command again" in found["message"]
    (path,) = kept()
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    # Another order is another one.
    shop.lose = []
    other = shop.order(what, "--label", "run=2")
    assert document(other)["id"] != identifier and len(shop.made(what)) == 2
    # The same one is found, its machine taken or not, and nothing is left of it.
    for size in shop.site.offers["gpu_rental"]["sizes"] + shop.site.offers["owner_vm"]["gpu"]["sizes"]:
        size["availability"] = {"state": "yours", "available": False, "free": None, "until": None, "text": "Yours."}
    again = shop.order(what)
    assert document(again)["id"] == identifier and len(shop.made(what)) == 2 and kept() == []
    assert f"didn't finish: {'VM' if what.startswith('VM') else 'Container'} {identifier}. Going on with it" in again.stderr


@pytest.mark.parametrize("state", ["stopped", "stopping"])
@pytest.mark.parametrize("what", ["container", "container with GPUs", "VM", "VM with GPUs"])
def test_an_order_that_has_ended_since_is_over(shop, monkeypatch, what, state):
    out_of_reach(shop, monkeypatch, LOST["connection"])
    identifier = error(shop.order(what))["details"]["resource"]["id"]
    shop.lose = []
    for kind in (shop.site.containers, shop.site.vms):
        for value in kind.values():
            value["state"] = "deletion_pending" if state == "stopping" and "job_id" not in value and what.startswith("con") else state
    outcome = shop.order(what)
    assert document(outcome)["id"] != identifier and len(shop.made(what)) == 2 and kept() == []
    assert f"{identifier}. It has ended since, or is being ended, so this is a new order." in outcome.stderr


def test_a_named_key_wants_its_own_answer_also_when_that_has_ended(shop, monkeypatch):
    out_of_reach(shop, monkeypatch, LOST["connection"])
    named = ("--idempotency-key", "mine-1")
    identifier = error(shop.order("container", *named))["details"]["resource"]["id"]
    shop.lose = []
    shop.site.containers[identifier]["state"] = "stopped"
    outcome = shop.order("container", *named)
    assert document(outcome)["id"] == identifier and len(shop.made("container")) == 1 and kept() == []


def test_after_an_answer_the_same_command_is_a_new_order(shop):
    first, second = shop.order("container"), shop.order("container")
    assert document(first)["id"] != document(second)["id"] and len(shop.made("container")) == 2


def test_an_interrupted_command_is_found_again(shop, monkeypatch):
    class Killed(BaseException):
        pass

    shop.lose = [Killed]
    with pytest.raises(Killed):
        shop.order("container with GPUs")
    assert len(kept()) == 1
    assert document(shop.order("container with GPUs"))["id"] == shop.made("container with GPUs")[0]
    assert len(shop.made("container with GPUs")) == 1 and kept() == []


def test_an_order_that_never_arrived_is_forgotten(shop, monkeypatch):
    launch = shop.site.op_container_launch
    shop.lose = [LOST["connection"]] * 99
    monkeypatch.setattr(shop.site, "op_container_launch", lambda *args: (_ for _ in ()).throw(requests.ConnectionError("lost")))
    assert error(shop.order("container"))["code"] == "order_unconfirmed" and len(kept()) == 1

    def expired(args, params, body, headers):
        if args["review_id"] == first:
            raise Refusal(409, "review_closed", "This review was used or expired. Review the configuration again.")
        return launch(args, params, body, headers)

    (first,) = shop.site.reviews
    monkeypatch.setattr(shop.site, "op_container_launch", expired)
    outcome = shop.order("container")
    assert outcome.exit_code == 0 and shop.made("container") == [document(outcome)["id"]] and kept() == []
    assert "The site never took it, so this is a new order." in outcome.stderr


def test_an_order_that_never_arrived_goes_out_again_as_it_was(shop, monkeypatch):
    """Within its review's time: the very same launch, whatever the site offers by now."""
    launch = shop.site.op_container_launch
    monkeypatch.setattr(shop.site, "op_container_launch", lambda *args: (_ for _ in ()).throw(requests.ConnectionError("lost")))
    identifier = error(shop.order("container with GPUs"))["details"]["resource"]["id"]
    monkeypatch.setattr(shop.site, "op_container_launch", launch)
    shop.site.offers["gpu_rental"]["images"][0]["id"] = "00000000-0000-4000-8000-0000000000b2"
    outcome = shop.order("container with GPUs")
    assert document(outcome)["id"] == identifier and len(shop.site.reviews) == 1 and kept() == []
    assert "Sending that order again, not a second one." in outcome.stderr


@pytest.mark.parametrize("what, change", [
    ("container with GPUs", "image"), ("VM with GPUs", "release"), ("container", "place"), ("VM", "release")])
def test_the_site_offers_something_else_by_now(shop, monkeypatch, what, change):
    """Another ready-made image, boot stage or cheapest place: the first order is gone on with as it was."""
    out_of_reach(shop, monkeypatch, LOST["connection"])
    identifier = error(shop.order(what))["details"]["resource"]["id"]
    shop.lose = []
    offers = shop.site.offers
    if change == "image":
        offers["gpu_rental"]["images"][0]["id"] = "00000000-0000-4000-8000-0000000000b2"
    if change == "release":
        for size in offers["owner_vm"]["gpu"]["sizes"]:
            size["release"] = "s0-2604.2"
        for size in offers["owner_vm"]["destinations"]["bare_metal"]["sizes"]:
            size["release"] = "s0-2604.2"
    if change == "place":
        offers.update(available=False)
    outcome = shop.order(what)
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["id"] == identifier and shop.made(what) == [identifier] and kept() == []


@pytest.mark.parametrize("what", ["container", "container with GPUs", "VM", "VM with GPUs"])
@pytest.mark.parametrize("how", ["Ctrl+C", "told to end"])
def test_a_command_stopped_while_it_waits_is_gone_on_with(shop, saved, monkeypatch, what, how):  # noqa: F811
    """The answer came, and the container or VM starts: by hand, or by the time limit of an agent's shell."""
    saved.count = 8
    module, name = (vms_vms, "wait_vm") if what.startswith("VM") else (vms_containers, "wait_for")
    wait = getattr(module, name)

    def stopped(*args, **options):
        if how == "Ctrl+C":
            raise KeyboardInterrupt
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)

    monkeypatch.setattr(module, name, stopped)
    outcome = shop.order(what, "--wait")
    found, (identifier,) = error(outcome), shop.made(what)
    assert (outcome.exit_code, found["code"], found["retryable"]) == (130 if how == "Ctrl+C" else 143, "interrupted", True)
    assert found["details"]["resource"]["id"] == identifier and f"{identifier} was ordered" in found["message"]
    assert ("and costs $31.60/hr once it runs" in found["message"]) is ("GPUs" in what)
    ends = {"container": f"vms rm {identifier} --yes", "VM": f"vms vm delete {identifier} --yes", "VM with GPUs": f"vms vm stop {identifier}"}
    assert f"The same command goes on with it, {ends.get(what, ends['container'])} ends it." in found["message"]
    assert len(kept()) == 1 and signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
    monkeypatch.setattr(module, name, wait)
    again = shop.order(what, *([] if what.startswith("VM") else ["--wait"]))
    assert again.exit_code == 0, again.output
    assert document(again)["id"] == identifier and shop.made(what) == [identifier] and kept() == []


def test_a_command_stopped_before_it_orders_says_so(shop, monkeypatch):
    monkeypatch.setattr(vms_containers, "configuration", lambda *args, **options: os.kill(os.getpid(), signal.SIGTERM) or time.sleep(5))
    outcome = shop.order("container")
    assert outcome.exit_code == 143 and error(outcome)["message"] == "Stopped. Nothing was ordered." and kept() == []


def test_a_command_that_failed_after_it_ordered_is_gone_on_with(shop, saved):  # noqa: F811
    """A failed check leaves the container there: another one is not the answer to it."""
    saved.count = 1
    failed = shop.order("container with GPUs", "--wait")
    (identifier,) = shop.site.containers
    assert failed.exit_code == 10 and len(kept()) == 1
    saved.count = 8
    outcome = shop.order("container with GPUs", "--wait")
    assert document(outcome)["id"] == identifier and document(outcome)["verified"] is True and len(shop.site.containers) == 1


@pytest.mark.parametrize("typed, again", [
    (["--gpu", "h200", "--ttl", "2h"], ["--gpu", "H200:1", "--ttl", "120m"]),
    (["--gpu", "h200", "--ttl", "2h"], ["--gpu", "h200", "--offer", "h200:1", "--ttl", "7200"]),
    ([], ["--vcpus", "2", "--memory", "2"]),
])
def test_an_order_is_the_same_however_it_is_typed(shop, monkeypatch, typed, again):
    image = "pytorch" if typed else "ubuntu-24.04"
    out_of_reach(shop, monkeypatch, LOST["connection"])
    command = ["container", "create", image, "--no-wait", "--profile", "vms", "--json"]
    identifier = error(run(*command, *typed))["details"]["resource"]["id"]
    shop.lose = []
    assert document(run(*command, *again))["id"] == identifier and shop.made("container") == [identifier]


def test_the_sites_own_reason_is_said(shop, monkeypatch):
    sentence = "Compute is being updated. Try again in ten minutes."
    shop.site.op_container_launch = lambda *args: (_ for _ in ()).throw(Refusal(503, "compute_upgrade", sentence))
    outcome = shop.order("container")
    # Nothing came of it, and the site says so too.
    assert outcome.exit_code == 12 and error(outcome)["code"] == "compute_upgrade" and error(outcome)["message"] == sentence
    monkeypatch.setattr(shop.site, "op_container", lambda *args: (_ for _ in ()).throw(requests.ConnectionError("lost")))
    found = error(shop.order("container", "--label", "run=2"))
    assert found["code"] == "order_unconfirmed" and found["message"].startswith(f"The site answered the order with: {sentence} Container ")


def test_a_key_that_is_refused_after_a_lost_answer(shop, monkeypatch):
    """The first order may have been taken all the same."""
    def signed_out(*args):
        raise Refusal(401, "api_key_invalid", "This key was revoked.")

    launch, sent = shop.site.op_container_launch, []

    def once(*args):
        if sent:
            signed_out()
        sent.append(launch(*args))
        raise requests.ConnectionError("lost")

    monkeypatch.setattr(shop.site, "op_container_launch", once)
    monkeypatch.setattr(shop.site, "op_container", signed_out)
    outcome = shop.order("container")
    (identifier,), found = shop.made("container"), error(outcome)
    assert outcome.exit_code == 3 and found["code"] == "api_key_invalid" and len(kept()) == 1
    assert found["message"].startswith(f"The site answered the order with: This key was revoked. Container {identifier} may have been ordered")


def test_a_refusal_is_not_a_lost_answer(shop):
    shop.lose = [lambda: Refusal(409, "gpu_machine_taken", "Someone else just took the machine.")]
    outcome = shop.order("container with GPUs")
    assert outcome.exit_code == 9 and error(outcome)["message"].startswith("Someone else") and shop.sent == 1 and kept() == []


SOME = "11111111-2222-4333-8444-555555555555"


def one(key=None, goes_on=lambda order: True):
    return vms_orders.order("vms", "me", "container", {"image": "a"}, key, goes_on)


def _hold(folder, name, ready, end):
    current = vms_orders.Order(folder, name, "first")
    current.sending(kind="container", id=SOME, review_id=SOME, options=None, result={"id": SOME}, wait_seconds=600)
    ready.set()
    end.wait(20)
    os._exit(0)


def test_the_same_command_twice_at_once_makes_two(tmp_path, monkeypatch):
    """An order on its way in another process is no lost one; once that process is gone, it is."""
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    with one() as first:
        folder, name = first.folder, first.name
    context = multiprocessing.get_context("fork")
    ready, end = context.Event(), context.Event()
    other = context.Process(target=_hold, args=(folder, name, ready, end))
    other.start()
    assert ready.wait(20)
    with one() as mine:
        assert not mine.found and mine.key != "first"
    end.set()
    other.join(20)
    with one("another-key") as named:
        assert not named.found and named.key == "another-key" and named.named
    # Kept while its command fails, whatever the failure is.
    with pytest.raises(ZeroDivisionError), one() as mine:
        assert mine.found and mine.key == "first" and mine.record["sent_at"] <= time.time() and mine.record["result"] == {"id": SOME}
        raise ZeroDivisionError
    with pytest.raises(ZeroDivisionError), one(goes_on=lambda order: 1 / 0):
        pass
    with pytest.raises(ZeroDivisionError), one("first") as mine:
        assert mine.found and mine.named
        raise ZeroDivisionError
    # The site forgets a key after a day.
    (path,) = folder.glob("*.json")
    old = time.time() - vms_orders.KEEP_SECONDS - 1
    os.utime(path, (old, old))
    with one() as mine:
        assert not mine.found and not path.exists()


def test_a_kept_order_that_is_no_order_is_left_alone(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    with one() as first:
        folder, name = first.folder, first.name
    whole = {"schema": vms_orders.SCHEMA, "key": "k", "sent_at": 1, "id": SOME, "review_id": SOME, "result": {"id": SOME}}
    broken = [{**whole, "key": "no key!"}, {**whole, "review_id": "../../keys"}, {**whole, "result": {}}, {**whole, "sent_at": None}]
    for number, content in enumerate(("", "[]", '{"schema": "other"}', *map(json.dumps, broken))):
        (folder / f"{name}-{number}.json").write_text(content)
    with one() as mine:
        assert not mine.found and vms_api.idempotency_key(mine.key) == mine.key


# --- the same VM again ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("disk", [[], ["--os-volume", "300"]])
def test_a_repeated_vm_order_asks_for_the_same_disk(shop, disk):
    """The first order took room on the machine."""
    first = shop.order("VM with GPUs", *disk, "--idempotency-key", "vm-1")
    size = shop.site.offers["owner_vm"]["gpu"]["sizes"][1]
    size["disk_gb"] = {"min": 20, "max": 20, "default": 20}
    size.update(available=False, reason="These GPUs were just taken.")
    again = shop.order("VM with GPUs", *disk, "--idempotency-key", "vm-1")
    assert again.exit_code == 0 and document(again)["id"] == document(first)["id"] and len(shop.site.vms) == 1
    assert {body["os_volume_gb"] for body in shop.site.bodies(VM_REVIEWS)} == {300 if disk else vms_gpus.VM_DISK_GB}


def test_a_new_vms_disk_that_does_not_fit_is_refused_not_made_smaller(shop):
    shop.site.offers["owner_vm"]["gpu"]["sizes"][1]["disk_gb"] = {"min": 20, "max": 60, "default": 60}
    outcome = shop.order("VM with GPUs")
    assert outcome.exit_code == 2 and "20 to 60 GiB" in error(outcome)["message"] and shop.site.bodies(VM_REVIEWS) == []


# --- before the order, and after one that failed -----------------------------------------------------------------


@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_a_computer_that_cannot_check_gpus_orders_none(shop, monkeypatch, what):
    from chutes.entrypoint import confidential

    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: "chutes-attest 0.9.0 cannot check GPUs")
    outcome = shop.order(what)
    assert outcome.exit_code == 1 and error(outcome)["code"] == "verifier_unsupported"
    assert "Nothing was ordered." in error(outcome)["message"] and not any(method != "GET" for method, _ in shop.site.calls())


@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_a_review_of_other_gpus_is_not_launched(shop, monkeypatch, what):
    name = "op_container_review" if what.startswith("container") else "op_vm_review"

    def one(args, params, body, headers, take=getattr(shop.site, name)):
        return take(args, params, {**body, "gpu_count": 1}, headers)

    monkeypatch.setattr(shop.site, name, one)
    outcome = shop.order(what)
    assert outcome.exit_code == 6 and error(outcome)["code"] == "gpu_count_mismatch" and shop.sent == 0
    assert "You ordered 8 ×" in error(outcome)["message"] and "names 1. Nothing was launched." in error(outcome)["message"]


def test_a_container_that_does_not_verify_goes_on_costing_and_the_error_says_so(site, saved):  # noqa: F811
    saved.count = 1
    outcome = run("container", "create", "pytorch", "--gpu", "h200:8", "--profile", "vms", "--json")
    found = error(outcome)
    (identifier,) = site.containers
    assert outcome.exit_code == 10 and found["details"]["resource"]["id"] == identifier and found["details"]["idempotency_key"]
    words = f"Container {identifier} still exists and costs $31.60/hr while it runs. The same command goes on with it, vms rm {identifier} --yes ends it."
    assert words in found["hint"] and words in outcome.stderr
    for command in (["verify", identifier], ["wait", identifier, "--for", "verified"]):
        assert run(*command, "--profile", "vms").exit_code == 10


def test_a_vm_whose_unlock_fails_goes_on_costing_and_the_error_says_so(shop, monkeypatch):
    def refuse(self, rescue=False, accept_reinitialise=False):
        raise owner_vm.OwnerVmRefusal("evidence_failed", "NVIDIA refuses GPU 0")

    monkeypatch.setattr(owner_vm.OwnerVmClient, "__init__", lambda self, *args, **options: None)
    monkeypatch.setattr(owner_vm.OwnerVmClient, "run", refuse)
    outcome = shop.order("VM with GPUs", "--wait", "--unlock")
    found = error(outcome)
    (identifier,) = shop.site.vms
    assert outcome.exit_code != 0 and found["code"] == "evidence_failed" and found["details"]["resource"]["id"] == identifier
    assert f"vms vm unlock {identifier} or the same command goes on with it, vms vm stop {identifier} ends it." in outcome.stderr


# --- a Start -------------------------------------------------------------------------------------------------------


def test_a_start_asks_again_what_the_vm_has_and_never_guesses(site, monkeypatch):  # noqa: F811
    vm_id, read, reads, asked = rented_vm(site), site.op_vm, [], []
    monkeypatch.setattr(owner_vm.BrokerPlatform, "act", lambda self, state, op, **body: asked.append(op) or {"state": "starting"})

    def first_lost(args, params, body, headers):
        reads.append(1)
        if len(reads) < 3:
            raise requests.ConnectionError("lost")
        return read(args, params, body, headers)

    site.op_vm = first_lost
    outcome = run("vm", "start", vm_id, "--profile", "vms")
    assert outcome.exit_code == 0 and "for 24 hours: $94.80 at most" in outcome.stderr and asked == []
    site.op_vm = lambda *args: (_ for _ in ()).throw(requests.ConnectionError("lost"))
    for more in ([], ["--ttl", "2h"]):
        outcome = run("vm", "start", vm_id, *more, "--profile", "vms", "--json")
        assert outcome.exit_code == 12 and asked == [] and "for a VM with GPUs" not in error(outcome)["message"]


def test_a_lost_answer_to_a_start_is_looked_up(site, monkeypatch):  # noqa: F811
    vm_id, start, sent = rented_vm(site), site.op_vm_action, []

    def lost(args, params, body, headers):
        sent.append(start(args, params, body, headers))
        raise requests.ConnectionError("lost")

    site.op_vm_action = lost
    outcome = run("vm", "start", vm_id, "--ttl", "2h", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and document(outcome)["state"] == "starting" and kept() == []


@pytest.mark.parametrize("gpu", [True, False])
def test_what_this_computer_approved_says_whether_a_vm_has_gpus(site, monkeypatch, gpu):  # noqa: F811
    vm_id, asked = rented_vm(site), []
    monkeypatch.setattr(owner_vm.BrokerPlatform, "act", lambda self, state, op, **body: asked.append(op) or {"state": "starting"})
    monkeypatch.setattr(owner_vm_state, "exists", lambda wanted: True)
    state = {"vm_id": vm_id, "profile": "vms", "stage0": {"approved": [{"variants": [{"gpu": {"count": 1}} if gpu else {}]}]}}
    monkeypatch.setattr(owner_vm_state, "load", lambda wanted: state)
    site.op_vm = lambda *args: (_ for _ in ()).throw(requests.ConnectionError("lost"))
    outcome = run("vm", "start", vm_id, "--profile", "vms")
    assert (outcome.exit_code, asked) == ((12, []) if gpu else (0, ["start"]))
    # With GPUs a Start needs the key that names its length. A computer that keeps nothing of the VM can't
    # tell, and says so.
    monkeypatch.setattr(vms_api, "credential", lambda profile: None)
    outcome = run("vm", "start", vm_id, "--profile", "vms")
    assert outcome.exit_code == (3 if gpu else 0) and vms_vms.gpus_here(vm_id) is gpu
