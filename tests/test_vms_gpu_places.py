"""GPUs at several places, each at its own price: the list has a size once for each, ``--place`` names one, and without it an order
is for the cheapest place and for no other when that one is taken. The price that was shown is the one that is ordered, also at the
Start of a stopped VM. A site that says nothing of places is asked as before. The places and prices here are invented."""

from __future__ import annotations

import pytest
import requests

from chutes import cli_contract
from chutes.entrypoint import vms_containers, vms_gpus, vms_vms
from test_vms_api_cli import api, document, error, no_terminal, run  # noqa: F401 - fixtures
from test_vms_gpus import LAUNCH, REVIEWS, VM_LAUNCH, VM_REVIEWS, calls, rented_vm, saved, site  # noqa: F401 - fixtures
from test_vms_orders import ORDERS, kept, shop  # noqa: F401 - fixtures
from vms_api_support import Refusal

BOTH = ["container with GPUs", "VM with GPUs"]
START = "/api/v1/vms/{vm_id}/{action}"
TAKEN = {"state": "in_use", "available": False, "free": None, "until": None, "text": "In use until about 18:00 UTC."}
YES = {"confirm": True}


def workload(what):
    return "container" if what.startswith("container") else "vm"


def reviews(shop, what):  # noqa: F811
    return shop.site.bodies(REVIEWS if what.startswith("container") else VM_REVIEWS)


def launches(shop, what):  # noqa: F811
    return shop.site.bodies(LAUNCH if what.startswith("container") else VM_LAUNCH)


def take(shop, what, place, *, free=False):  # noqa: F811
    row = shop.site.row(workload(what), 8, place)
    row["availability"] = {**TAKEN, "available": free}
    row.update(available=free, reason=None if free else TAKEN["text"])


def lose(shop, place):  # noqa: F811
    """This place is not rented any more."""
    shop.site.places.pop(place)
    shop.site.name_places(**shop.site.places)


@pytest.fixture
def agent(monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)


def codes(answers):
    return [document.get("error", {}).get("code") for _failed, document in answers]


# --- the list -------------------------------------------------------------------------------------------------


def test_the_list_has_a_size_once_for_each_place_with_its_price(site):  # noqa: F811
    site.name_places(east=4.0, west=2.2)
    outcome = run("offers", "--kind", "gpu", "--profile", "vms", "--json")
    items = [item for item in document(outcome)["items"] if item["workload"] == "container"]
    assert [(item["id"], item["place"], item["hourly_usd"]) for item in items] == [
        ("h200:1", {"id": "west", "label": "West"}, 2.2), ("h200:1", {"id": "east", "label": "East"}, 4.0),
        ("h200:8", {"id": "west", "label": "West"}, 17.6), ("h200:8", {"id": "east", "label": "East"}, 32.0),
    ]
    shown = run("offers", "--kind", "gpu", "--profile", "vms").stdout
    assert "h200:8  container  8 × NVIDIA H200 at West (--place west)  116 vCPU 1684 GiB  $17.60/hr  Free now." in shown
    assert "h200:8  vm  8 × NVIDIA H200 at East (--place east)  120 vCPU 1792 GiB  $32.00/hr  Free now." in shown
    assert shown.count("Without --place, an order is for the cheapest place of its size, and for no other when that one is taken.") == 1


@pytest.mark.parametrize("names", [None, {}, {"west": 2.2}])
def test_without_a_choice_the_list_says_nothing_of_one(site, names):  # noqa: F811
    """A site that says nothing of places, one that has no names for them yet, and one with a single place."""
    if names is not None:
        site.name_places(**names)
    outcome = run("offers", "--kind", "gpu", "--profile", "vms")
    assert "Without --place" not in outcome.stdout and ("place" in outcome.stdout) is bool(names)
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert {(item["place"] or {}).get("id") for item in items} == {"west" if names else None}


def test_a_notice_names_the_place_that_it_is_for(site):  # noqa: F811
    site.name_places(east=4.0, west=2.2)
    site.row("container", 8, "east")["notice"], site.row("vm", 8, "west")["notice"] = "The first one.", "The second one."
    shown = run("offers", "--kind", "gpu", "--profile", "vms").stdout
    assert "Please note for container h200:8 at East: The first one." in shown
    assert "Please note for vm h200:8 at West: The second one." in shown


# --- an order --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("named, place, hourly", [
    ([], "west", 17.6), (["--place", "west"], "west", 17.6), (["--place", "east"], "east", 32.0), (["--place", " East"], "east", 32.0),
])
@pytest.mark.parametrize("what", BOTH)
def test_an_order_is_for_the_cheapest_place_or_the_named_one(shop, what, named, place, hourly):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    outcome = shop.order(what, "--ttl", "2h", *named)
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    # What is asked for is what was read: the site takes no other place by itself.
    assert [(body["gpu_count"], body["gpu_place"]) for body in reviews(shop, what)] == [(8, place)]
    assert result["place"] == {"id": place, "label": place.capitalize()} and result["rental"]["place"] == result["place"]
    assert result["price"]["hourly_usd"] == hourly and result["price"]["at_most_usd"] == 2 * hourly
    assert f"8 × NVIDIA H200 at {place.capitalize()}" in outcome.stderr and f"${hourly:.2f}/hr for 2 hours: ${2 * hourly:.2f} at most" in outcome.stderr


@pytest.mark.parametrize("names", [None, {}])
@pytest.mark.parametrize("what", BOTH)
def test_a_site_without_names_for_its_places_is_told_none(shop, what, names):  # noqa: F811
    if names is not None:
        shop.site.name_places(**names)
    outcome = shop.order(what)
    assert outcome.exit_code == 0 and "gpu_place" not in reviews(shop, what)[0] and document(outcome)["place"] is None
    assert " at " not in next(line for line in outcome.stderr.splitlines() if line.startswith("Reviewed")).replace("at most", "")
    outcome = shop.order(what, "--place", "west", "--name", "second")
    found = error(outcome)
    assert (outcome.exit_code, found["code"]) == (9, "gpu_place_unknown") and len(reviews(shop, what)) == 1
    assert found["message"] == "The site rents h200:8 without a choice of the place: leave out --place."


@pytest.mark.parametrize("what", BOTH)
def test_a_place_that_there_is_not_names_those_there_are(shop, what):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    take(shop, what, "east")
    outcome = shop.order(what, "--place", "north")
    found = error(outcome)
    kind = "container" if what.startswith("container") else "VM"
    assert (outcome.exit_code, found["code"], found["retryable"]) == (9, "gpu_place_unknown", False) and reviews(shop, what) == []
    assert found["message"] == (
        f"The site rents no h200:8 for a {kind} at north now. Use --gpu h200:8 --place west (8 × NVIDIA H200 at West), $17.60 an hour. "
        "--gpu h200:8 --place east (8 × NVIDIA H200 at East), $32.00 an hour, can't be ordered now: In use until about 18:00 UTC.")


@pytest.mark.parametrize("what", ["container", "VM"])
def test_a_place_is_for_gpus(shop, what):  # noqa: F811
    outcome = shop.order(what, "--place", "west")
    assert outcome.exit_code == 2 and "name their size with --gpu" in error(outcome)["message"] and shop.site.calls() == []


@pytest.mark.parametrize("named", [[], ["--place", "west"]])
@pytest.mark.parametrize("what", BOTH)
def test_the_cheaper_place_is_taken(shop, what, named):  # noqa: F811
    """Nothing is ordered at the dearer one: it is named, with its price."""
    shop.site.name_places(east=4.0, west=2.2)
    take(shop, what, "west")
    outcome = shop.order(what, *named)
    found = error(outcome)
    kind = "container" if what.startswith("container") else "VM"
    assert (outcome.exit_code, found["code"]) == (9, "gpu_machine_taken") and "asks its user" in found["hint"]
    assert found["message"] == (f"8 × NVIDIA H200 at West for a {kind}: In use until about 18:00 UTC. It is free at East for $32.00 an hour: "
                                "--place east.")
    assert not any(method != "GET" for method, _ in shop.site.calls())
    # Whoever names the other one gets it. While that is taken too, none is named.
    assert document(shop.order(what, "--place", "east"))["price"]["hourly_usd"] == 32.0
    take(shop, what, "east")
    found = error(shop.order(what, *named, "--name", "third"))
    assert found["message"].endswith("In use until about 18:00 UTC.") and "asks its user" not in found["hint"]


@pytest.mark.parametrize("what", BOTH)
def test_the_cheaper_place_is_taken_between_the_list_and_the_review(shop, monkeypatch, what):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    name = "op_container_review" if what.startswith("container") else "op_vm_review"
    review = getattr(shop.site, name)

    def late(*args):
        take(shop, what, "west")
        return review(*args)

    monkeypatch.setattr(shop.site, name, late)
    outcome = shop.order(what)
    assert outcome.exit_code == 9 and error(outcome)["code"] == "gpu_machine_taken" and launches(shop, what) == [] == kept()


@pytest.mark.parametrize("when", ["before the list", "before the review", "before the launch"])
@pytest.mark.parametrize("what", BOTH)
def test_the_cheaper_place_is_gone(shop, monkeypatch, what, when):  # noqa: F811
    """Without it the other one is the cheapest, and its price is said before the order. An order that is already on its way to the one
    that is gone goes nowhere else."""
    shop.site.name_places(east=4.0, west=2.2)
    if when == "before the list":
        lose(shop, "west")
        outcome = shop.order(what, "--ttl", "1h")
        assert document(outcome)["place"]["id"] == "east" and document(outcome)["price"]["hourly_usd"] == 32.0
        assert "$32.00/hr for 1 hour: $32.00 at most" in outcome.stderr
        assert error(shop.order(what, "--place", "west"))["code"] == "gpu_place_unknown"
        return
    name = f"op_{workload(what)}_{'review' if when == 'before the review' else 'launch'}"
    answer = getattr(shop.site, name)

    def late(*args):
        if "west" in shop.site.places:
            lose(shop, "west")
        return answer(*args)

    monkeypatch.setattr(shop.site, name, late)
    outcome = shop.order(what)
    found = error(outcome)
    assert (outcome.exit_code, found["code"]) == (9, "gpu_place_unknown") and "lists the places" in found["hint"]
    assert shop.made(what) == [] == kept() and len(reviews(shop, what)) == 1


@pytest.mark.parametrize("taken", [None, "east", "west"])
@pytest.mark.parametrize("what", BOTH)
def test_two_places_at_the_same_price(shop, what, taken):  # noqa: F811
    """The order goes to the one that is free."""
    shop.site.name_places(east=2.2, west=2.2)
    if taken:
        take(shop, what, taken)
    free = {None: "east", "east": "west", "west": "east"}[taken]
    outcome = shop.order(what)
    assert document(outcome)["place"]["id"] == free == reviews(shop, what)[0]["gpu_place"] and document(outcome)["price"]["hourly_usd"] == 17.6


@pytest.mark.parametrize("what", BOTH)
def test_the_same_key_at_two_places_with_the_same_price_answers_the_first_order(shop, what):  # noqa: F811
    """Its own order took the first place, so another one is free now: that is no second order."""
    shop.site.name_places(east=2.2, west=2.2)
    key = ["--idempotency-key", "run-1"]
    first = document(shop.order(what, *key))
    take(shop, what, "east")
    again = document(shop.order(what, *key))
    assert again["id"] == first["id"] and again["place"] == first["place"] == {"id": "east", "label": "East"} and len(shop.made(what)) == 1
    # A named place is told with a key too.
    document(shop.order(what, "--place", "west", "--idempotency-key", "run-2"))
    assert [body.get("gpu_place") for body in reviews(shop, what)] == [None, None, "west"]


@pytest.mark.parametrize("what", BOTH)
def test_a_review_for_another_place_is_not_launched(shop, monkeypatch, what):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    name = f"op_{workload(what)}_review"
    review = getattr(shop.site, name)
    monkeypatch.setattr(shop.site, name, lambda args, params, body, headers: review(args, params, {**body, "gpu_place": "east"}, headers))
    outcome = shop.order(what)
    found = error(outcome)
    assert (outcome.exit_code, found["code"]) == (6, "gpu_place_mismatch") and shop.sent == 0
    assert found["message"] == "You ordered 8 × NVIDIA H200 at West, and the site's review names East. Nothing was launched."


@pytest.mark.parametrize("what", BOTH)
def test_the_price_changes_between_the_review_and_the_launch(shop, monkeypatch, what):  # noqa: F811
    """The launch is the review's: at any other price the site refuses it, and the command doesn't order again by itself."""
    shop.site.name_places(east=4.0, west=2.2)
    name = f"op_{workload(what)}_launch"
    launch = getattr(shop.site, name)

    def late(*args):
        shop.site.name_places(east=4.0, west=3.0)
        return launch(*args)

    monkeypatch.setattr(shop.site, name, late)
    outcome = shop.order(what)
    assert outcome.exit_code == 6 and error(outcome)["code"] == "gpu_price_changed"
    assert shop.made(what) == [] == kept() and len(reviews(shop, what)) == len(launches(shop, what)) == 1


@pytest.mark.parametrize("what", BOTH)
def test_an_order_without_a_place_is_kept_as_older_programs_kept_it(shop, monkeypatch, what):  # noqa: F811
    """Else the same command would order GPUs again whose first order an older program had left unfinished."""
    told, (module, make) = [], (
        (vms_containers, lambda **more: vms_containers.create_container("vms", "pytorch", gpu="h200", **more)) if what.startswith("container")
        else (vms_vms, lambda **more: run(*ORDERS["VM"][0], "--gpu", "h200", *(["--place", more["place"]] if more else []),
                                          "--backup-dir", "/", "--passphrase-file", __file__, "--profile", "vms")))

    class Stop(Exception):
        pass

    def ordering(profile, kind, values, key, goes_on, *, gpus):
        told.append(values)
        raise Stop

    monkeypatch.setattr(module, "ordering", ordering)
    for more in ({}, {"place": "West"}):
        try:
            make(**more)
        except Stop:
            pass
    assert "place" not in told[0] and told[1] == {**told[0], "place": "west"}


# --- an agent's order -------------------------------------------------------------------------------------------


ONE = {"image": "pytorch", "gpu": "h200:8", "ttl": "2h", "wait": False}


def test_an_agents_order_without_a_place_tells_the_cheapest_and_its_price(shop, agent):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    answers = calls(("container_create", {**ONE, **YES}), ("container_create", ONE), ("container_create", {**ONE, **YES}))
    assert codes(answers) == ["confirmation_required", "confirmation_required", None]
    told, made = answers[1][1]["error"], answers[2][1]
    assert told["message"].startswith("8 × NVIDIA H200 at West in a container: $17.60/hr for 2 hours: $35.20 at most.")
    assert told["details"]["quote"]["place"] == {"id": "west", "label": "West"} == made["place"] and made["price"]["hourly_usd"] == 17.6
    assert [body["gpu_place"] for body in shop.site.bodies(REVIEWS)] == ["west"]


def test_an_agents_yes_counts_for_the_place_and_the_price_that_were_told(shop, agent):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    east = {**ONE, "place": "east"}
    answers = calls(
        ("container_create", ONE), ("container_create", {**east, **YES}),          # told for the other place
        ("container_create", east), ("container_create", {**east, **YES}),
        # Told as the cheapest, which is gone by now: the yes doesn't count for the dearer one.
        lambda: lose(shop, "west"), ("container_create", {**ONE, "name": "b", **YES}),
        ("container_create", {**ONE, "name": "b"}), ("container_create", {**ONE, "name": "b", **YES}),
    )
    assert codes(answers) == [*["confirmation_required"] * 3, None, "confirmation_required", "confirmation_required", None]
    assert "at East in a container: $32.00/hr" in answers[2][1]["error"]["message"]
    assert "at East in a container: $32.00/hr" in answers[4][1]["error"]["message"]
    assert [body["gpu_place"] for body in shop.site.bodies(REVIEWS)] == ["east", "east"]


def test_an_agents_order_where_the_cheapest_place_got_taken(shop, agent):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    answers = calls(("container_create", ONE), lambda: take(shop, "container", "west"), ("container_create", {**ONE, **YES}))
    assert codes(answers) == ["confirmation_required", "gpu_machine_taken"] and shop.site.bodies(REVIEWS) == []
    assert "It is free at East for $32.00 an hour: --place east." in answers[1][1]["error"]["message"]


def test_an_agents_order_where_the_place_changes_at_the_same_price(shop, agent):  # noqa: F811
    shop.site.name_places(east=2.2, west=2.2)
    answers = calls(
        ("container_create", ONE), lambda: take(shop, "container", "east"), ("container_create", {**ONE, **YES}),
        ("container_create", ONE), ("container_create", {**ONE, **YES}),
    )
    assert codes(answers) == [*["confirmation_required"] * 3, None] and answers[3][1]["place"]["id"] == "west"
    assert "at West in a container: $17.60/hr" in answers[1][1]["error"]["message"]


def test_an_agent_repeats_its_order_with_the_key_after_it_took_the_place(shop, agent):  # noqa: F811
    shop.site.name_places(east=2.2, west=2.2)
    one = {**ONE, "idempotency_key": "agent-run-1"}
    answers = calls(
        ("container_create", one), ("container_create", {**one, **YES}), lambda: take(shop, "container", "east"),
        ("container_create", {**one, **YES}),
    )
    assert codes(answers) == ["confirmation_required", None, None] and len(shop.site.containers) == 1
    assert answers[2][1]["id"] == answers[1][1]["id"] and answers[2][1]["place"]["id"] == "east"


def test_an_agents_vm_takes_a_place(shop, agent, tmp_path):  # noqa: F811
    shop.site.name_places(east=4.0, west=2.2)
    one = {"gpu": "h200:8", "ttl": "2h", "place": "east", "wait": False, "unlock": False,
           "backup_dir": str(tmp_path / "keys"), "passphrase_file": str(tmp_path / "pass.txt")}
    answers = calls(("vm_create", one), ("vm_create", {**one, **YES}))
    assert codes(answers) == ["confirmation_required", None]
    assert answers[0][1]["error"]["message"].startswith("8 × NVIDIA H200 at East in a VM: $32.00/hr for 2 hours")
    assert [body["gpu_place"] for body in shop.site.bodies(VM_REVIEWS)] == ["east"] and answers[1][1]["place"]["id"] == "east"


# --- the Start of a stopped VM -----------------------------------------------------------------------------------


def stopped(site, place, hourly=31.6):  # noqa: F811
    """A stopped VM whose disk is at ``place``; ``hourly``: what its last run cost an hour."""
    vm_id = rented_vm(site, 8, hourly=hourly, ended_at="2026-12-25T16:00:00Z", end_reason="stopped")
    site.vms[vm_id]["gpu_place"] = place
    return vm_id


def start(vm_id, *more):
    return run("vm", "start", vm_id, "--ttl", "2h", *more, "--profile", "vms", "--json")


@pytest.mark.parametrize("names, place, sent", [
    # A site that says nothing of places refuses the field.
    (None, None, {"ttl_seconds": 7200}),
    # From here on it wants the price: a VM from before the places had names, one after, and one at the dearer place.
    ({}, None, {"ttl_seconds": 7200, "hourly_usd": 31.6}), ({"east": 4.0, "west": 3.95}, "west", {"ttl_seconds": 7200, "hourly_usd": 31.6}),
    ({"east": 4.0, "west": 3.95}, "east", {"ttl_seconds": 7200, "hourly_usd": 32.0}),
])
def test_a_start_names_the_price_that_it_showed(site, names, place, sent):  # noqa: F811
    if names is not None:
        site.name_places(**names)
    outcome = start(stopped(site, place))
    assert outcome.exit_code == 0, outcome.output
    assert site.bodies(START) == [sent] and f"${sent.get('hourly_usd', 31.6):.2f}/hr for 2 hours" in outcome.stderr
    assert (f"It starts at {place.capitalize()}, where its disk is." if place else "It starts at") in outcome.stderr or not place
    assert "It starts at" not in outcome.stderr or place


def test_an_old_vm_without_a_place_starts_with_and_without_the_charge(site):  # noqa: F811
    """The rental of a VM that was made before there were places, on a site that has them: ``place`` is there, and null."""
    site.charge_starts()
    site.name_places()
    vm_id = stopped(site, None)
    site.vms[vm_id]["rental"] = {**site._vm_rental(8, 100, "stopped", ended_at="x", end_reason="stopped")}
    outcome = start(vm_id)
    assert outcome.exit_code == 0 and site.bodies(START) == [{"ttl_seconds": 7200, "hourly_usd": 31.6, "start_charge_usd": 12.0}]


@pytest.mark.parametrize("dearer", [True, False])
def test_the_price_changes_between_what_was_shown_and_the_start(site, monkeypatch, dearer):  # noqa: F811
    """The site refuses it and names the new price. The command sends nothing else: the next one shows that price first."""
    site.name_places(east=4.0, west=3.95)
    vm_id, action, new = stopped(site, "west"), site.op_vm_action, 4.2 if dearer else 3.0

    def late(*args):
        site.name_places(east=4.0, west=new)
        return action(*args)

    monkeypatch.setattr(site, "op_vm_action", late)
    outcome = start(vm_id)
    found = error(outcome)
    assert (outcome.exit_code, found["code"], found["retryable"]) == (6, "gpu_price_changed", False)
    assert f"costs ${8 * new:.2f} an hour now" in found["message"] and "names the new price first" in found["hint"]
    assert [body["hourly_usd"] for body in site.bodies(START)] == [31.6] and site.vms[vm_id]["state"] == "stopped"
    outcome = start(vm_id)
    assert outcome.exit_code == 0 and f"${8 * new:.2f}/hr for 2 hours" in outcome.stderr and site.bodies(START)[1]["hourly_usd"] == 8 * new


def test_an_agents_yes_to_a_start_counts_for_the_price_that_was_told(site, agent, monkeypatch):  # noqa: F811
    site.name_places(east=4.0, west=3.95)
    vm_id = stopped(site, "west")
    one = {"id": vm_id, "ttl": "2h"}
    answers = calls(
        ("vm_start", one), lambda: site.name_places(east=4.0, west=4.2), ("vm_start", {**one, **YES}), ("vm_start", {**one, **YES}),
        ("vm_start", one), ("vm_start", {**one, **YES}),
    )
    assert codes(answers) == [*["confirmation_required"] * 4, None]
    assert f"VM {vm_id} with 8 × NVIDIA H200 at West: $31.60/hr for 2 hours" in answers[0][1]["error"]["message"]
    assert "$33.60/hr" in answers[1][1]["error"]["message"] and [body["hourly_usd"] for body in site.bodies(START)] == [33.6]


def test_a_start_whose_answer_got_lost_is_sent_again_as_it_was(site, monkeypatch):  # noqa: F811
    """Also when the price changes in between: the same Start again, never one at the new price."""
    site.name_places(east=4.0, west=3.95)
    vm_id, action = stopped(site, "west"), site.op_vm_action

    def lost(*args):
        site.name_places(east=4.0, west=4.2)
        monkeypatch.setattr(site, "op_vm_action", action)
        raise requests.ConnectionError("lost")

    monkeypatch.setattr(site, "op_vm_action", lost)
    outcome = start(vm_id)
    found = error(outcome)
    assert outcome.exit_code == 12 and found["details"]["last_answer"] == "gpu_price_changed" and "costs $33.60 an hour now" in found["message"]
    assert f"Look first: vms vm get {vm_id}. If it is stopped, start it again." in found["message"]
    assert [body["hourly_usd"] for body in site.bodies(START)] == [31.6, 31.6]
    assert len({headers["Idempotency-Key"] for headers in site.headers(START)}) == 1


@pytest.mark.parametrize("lost, sent", [(False, 1), (True, 5)])
def test_a_start_that_is_on_its_way(site, monkeypatch, lost, sent):  # noqa: F811
    """After a lost answer it is the one that this command sent, so nobody can say that nothing was ordered; else another's."""
    vm_id, said = stopped(site, None), "This start is already on its way."
    answers = [requests.ConnectionError("lost")] if lost else []

    def action(*args):
        raise answers.pop() if answers else Refusal(409, "gpu_start_on_its_way", said)

    monkeypatch.setattr(site, "op_vm_action", action)
    outcome = start(vm_id)
    found = error(outcome)
    assert len(site.bodies(START)) == sent
    if lost:
        assert (outcome.exit_code, found["code"]) == (12, "order_unconfirmed") and found["message"].startswith(f"The site answered the order with: {said}")
    else:
        assert (outcome.exit_code, found["code"], found["message"]) == (6, "gpu_start_on_its_way", said)


@pytest.mark.parametrize("what", BOTH)
def test_an_order_that_is_on_its_way_after_a_lost_answer_was_taken(shop, monkeypatch, what):  # noqa: F811
    """The site doesn't show it yet, and still it isn't one that was never taken."""
    answers = [requests.ConnectionError("lost")]

    def launch(*args):
        raise answers.pop() if answers else Refusal(409, "gpu_start_on_its_way", "This start is already on its way.")

    monkeypatch.setattr(shop.site, f"op_{workload(what)}_launch", launch)
    for _ in range(2):
        found = error(shop.order(what))
        assert found["code"] == "order_unconfirmed" and "may have been ordered" in found["message"] and len(kept()) == 1
    assert len(reviews(shop, what)) == 1


@pytest.mark.parametrize("lost", [False, True])
def test_a_start_that_was_stopped_costs_what_the_site_says(site, monkeypatch, lost):  # noqa: F811
    vm_id, said = stopped(site, None), "This start was stopped before it went out, so nothing was started. It costs nothing."
    answers = [requests.ConnectionError("lost")] if lost else []

    def action(*args):
        raise answers.pop() if answers else Refusal(409, "gpu_start_stopped", said)

    monkeypatch.setattr(site, "op_vm_action", action)
    outcome = start(vm_id)
    found = error(outcome)
    assert (outcome.exit_code, found["code"], found["message"]) == (6, "gpu_start_stopped", said)


# --- what is there already -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("names, where", [(None, ""), ({}, ""), ({"west": 2.2}, " at West")])
def test_what_runs_says_where_it_is(shop, names, where):  # noqa: F811
    if names is not None:
        shop.site.name_places(**names)
    container, vm = (document(shop.order(what))["id"] for what in BOTH)
    for command in (["ps"], ["get", container], ["vm", "list"], ["vm", "get", vm]):
        outcome = run(*command, "--profile", "vms")
        assert outcome.exit_code == 0 and ("8 × NVIDIA H200 at" in outcome.stdout) is bool(where), outcome.output
        assert f"8 × NVIDIA H200{where}" in outcome.stdout or command[:2] == ["vm", "get"]
    for command in (["get", container], ["vm", "get", vm]):
        rental = document(run(*command, "--profile", "vms", "--json"))["rental"]
        assert ("place" in rental) is (names is not None) and (rental.get("place") or {}).get("label") == ("West" if where else None)


def test_the_usage_names_the_place():
    from chutes.entrypoint import vms_account

    gpu = {"model": "NVIDIA H200", "count": 8}
    line = {"runtime": "bare-metal", "destination": "bare_metal", "cls": "bare_metal_gpu", "gpu": gpu}
    assert vms_account.usage_what(line) == "Container, bare metal, 8 × NVIDIA H200"
    gpu["place"] = {"id": "west", "label": "West"}
    assert vms_account.usage_what(line) == "Container, bare metal, 8 × NVIDIA H200 at West"


@pytest.mark.parametrize("value", [None, "west", {}, {"id": None}, {"id": 5}, {"label": "West"}])
def test_a_place_without_an_id_is_none(value):
    assert vms_gpus.place_of(value) is None and vms_gpus.place_of({"id": "west", "label": 5}) == {"id": "west", "label": "west"}


def test_a_run_whose_offer_changed_while_it_waited(site):  # noqa: F811
    from chutes.entrypoint import owner_vm

    for code in ("gpu_place_required", "gpu_place_unknown", "vm_gpu_place_changed"):
        assert "Look at the price, then start it again." in owner_vm.stop_line({"state": "stopped", "failure_code": code})
