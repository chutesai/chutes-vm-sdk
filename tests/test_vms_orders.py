"""One order for one command, also when the site's answer gets lost: containers and VMs, with and without
GPUs. The stand-in site takes the order and its answer doesn't arrive: a dropped connection, a 502 or a
504 of a gateway in between, and the site may offer something else by the time the command runs again. Any
other run of the same words makes its own, as a script expects, unless it is one of GPUs and the run
before left its GPUs there. And what a failure after an order says: what exists, that it costs, and what
ends it."""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import time
import types
import uuid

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

    monkeypatch.setattr(owner_trust, "ensure_saved", lambda profile, review_id, approve=False, ordered_here=False: save(profile, review_id))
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
    assert document(again)["earlier_order"].endswith("Z")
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


@pytest.mark.parametrize("lost_first", [False, True])
@pytest.mark.parametrize("status, code, exit_code", [
    (409, "gpu_start_charge_unconfirmed", 6), (503, "gpu_start_charge_unconfirmed", 6), (500, "gpu_start_charge_of_a_later_site", 6),
    (503, "gpu_start_charge_missing", 9),
])
@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_one_command_makes_one_try_of_a_start_charge(shop, what, status, code, exit_code, lost_first):
    """A new try is a new charge. So a refused one is never sent again, whatever its status, and no script is told to do it. What is said
    of the charge is the site's sentence alone. Only a request without any answer goes out again, as the same one: with its own key."""
    shop.site.charge_starts()
    keys, answers = [], [requests.ConnectionError("lost")] if lost_first else []

    def launch(args, params, body, headers):
        keys.append(headers["Idempotency-Key"])
        raise answers.pop(0) if answers else Refusal(status, code, "The site's own sentence.")

    shop.site.op_container_launch = shop.site.op_vm_launch = launch
    outcome = shop.order(what)
    found = error(outcome)
    assert (outcome.exit_code, found["code"], found["message"]) == (exit_code, code, "The site's own sentence.")
    assert len(keys) == 1 + lost_first and len(set(keys)) == 1 and shop.made(what) == [] == kept()
    assert found["retryable"] is False and outcome.stderr.count("sending the same order again") == lost_first
    if code == "gpu_start_charge_unconfirmed":
        assert found["hint"] == "If you name an idempotency key, take a new one for the next try."
    # The next command is a try of its own.
    shop.order(what)
    assert len(set(keys)) == 2


def test_after_an_answer_the_same_command_is_a_new_order(shop):
    first, second = shop.order("container"), shop.order("container")
    assert document(first)["id"] != document(second)["id"] and len(shop.made("container")) == 2


class Killed(BaseException):
    """What SIGKILL leaves: no line after it runs."""


def stopped(monkeypatch, what, how):
    """The next wait of a command for ``what`` is cut short; returns what undoes that."""
    module, name = (vms_vms, "wait_vm") if what.startswith("VM") else (vms_containers, "wait_for")
    wait = getattr(module, name)

    def cut(*args, **options):
        if how == "told to end":
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)
        raise {"Ctrl+C": KeyboardInterrupt, "killed": Killed}.get(how, KeyboardInterrupt)

    monkeypatch.setattr(module, name, cut)
    return lambda: monkeypatch.setattr(module, name, wait)


@pytest.mark.parametrize("before", ["finished", "ended", "too slow", "failed its check", "Ctrl+C", "told to end", "killed"])
@pytest.mark.parametrize("what", ["container", "VM"])
def test_without_gpus_each_run_of_a_script_makes_its_own(shop, saved, monkeypatch, what, before):  # noqa: F811
    """The same words every hour: whatever became of the run before, except a lost answer to its order."""
    if before == "failed its check" and what == "container":
        monkeypatch.setattr(vms_containers, "_verify_running", lambda *args: (_ for _ in ()).throw(ValueError("does not verify")))
        assert shop.order(what, "--wait").exit_code != 0
        monkeypatch.undo()
        return
    if before in ("Ctrl+C", "told to end", "killed"):
        undo = stopped(monkeypatch, what, before)
        if before == "killed":
            with pytest.raises(Killed):
                shop.order(what, "--wait")
        else:
            assert shop.order(what, "--wait").exit_code == (130 if before == "Ctrl+C" else 143)
        undo()
    elif before == "too slow":
        shop.site.reads_until_running = 10**6
        monkeypatch.setattr(shop.site, "op_vm", lambda args, *_: (200, dict(shop.site.vms[args["vm_id"]])))
        assert shop.order(what, "--wait", "--timeout", "30").exit_code == 8
    else:
        assert shop.order(what).exit_code == 0
    if before == "ended":
        for table in (shop.site.containers, shop.site.vms):
            for value in table.values():
                value["state"] = "stopped"
    (first,) = shop.made(what)
    assert kept() == []
    outcome = shop.order(what)
    assert outcome.exit_code == 0 and document(outcome)["id"] != first and len(shop.made(what)) == 2
    assert "same command" not in outcome.stderr and "earlier_order" not in document(outcome)


def test_after_a_failed_check_without_gpus_the_same_command_tries_another_machine(shop, monkeypatch):
    from chutes.entrypoint import vms_verify

    def refuse(job, **options):
        raise vms_api.cli_contract.CliError("verification_failed", "The machine did not verify.", exit_code=10)

    monkeypatch.setattr(vms_verify, "verify_job", refuse)
    for number in range(1, 4):
        assert shop.order("container", "--wait").exit_code == 10 and len(shop.made("container")) == number and kept() == []


@pytest.mark.parametrize("before", ["Ctrl+C", "told to end", "killed", "failed", "killed as it ordered"])
@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_with_gpus_an_unfinished_order_is_neither_taken_over_nor_doubled(shop, saved, monkeypatch, what, before):  # noqa: F811
    saved.count = 8
    if before == "killed as it ordered":
        shop.lose, code = [Killed], None
    elif before == "failed":
        # The container doesn't verify, the VM can't be unlocked.
        saved.count, code = 1, 10
        monkeypatch.setattr(owner_vm.OwnerVmClient, "__init__", lambda self, *args, **options: None)
        monkeypatch.setattr(owner_vm.OwnerVmClient, "run", lambda self, **options: (_ for _ in ()).throw(
            owner_vm.OwnerVmRefusal("evidence_failed", "NVIDIA refuses GPU 0")))
    else:
        code = {"Ctrl+C": 130, "told to end": 143, "killed": None}[before]
        undo = stopped(monkeypatch, what, before)
    more = ["--unlock"] if what.startswith("VM") and before == "failed" else ["--wait"]
    if code is None:
        with pytest.raises(Killed):
            shop.order(what, *more)
    else:
        outcome = shop.order(what, *more)
        assert outcome.exit_code == code or before == "failed" and outcome.exit_code != 0
    if before in ("Ctrl+C", "told to end", "killed"):
        undo()
    (identifier,) = shop.made(what)
    assert len(kept()) == 1
    for _ in range(2):
        outcome = shop.order(what)
        found = error(outcome)
        assert (outcome.exit_code, found["code"], found["retryable"]) == (6, "order_unfinished", False)
        assert found["details"]["resource"]["id"] == identifier and shop.made(what) == [identifier]
        assert f"{identifier} is still there (" in found["message"] and "$31.60/hr), so nothing was ordered now." in found["message"]
        ways = (f"vms vm wait {identifier} --for locked, then vms vm unlock {identifier} --backup-dir DIR --passphrase-file FILE, go on with it, "
                f"vms vm stop {identifier} ends it."
                if what.startswith("VM") else f"vms wait {identifier} --for verified goes on with it, vms rm {identifier} --yes ends it.")
        assert ways in found["message"]
    # One beside it, for a run of its own.
    for more in (["--label", "run=2"], ["--name", "second"], ["--idempotency-key", "run-3"]):
        assert shop.order(what, *more).exit_code == 0
    assert len(shop.made(what)) == 4 and len(kept()) == 1
    # Once it ends, the same command makes a new one.
    getattr(shop.site, ORDERS[what][1])[identifier]["state"] = "stopped"
    outcome = shop.order(what)
    assert outcome.exit_code == 0 and len(shop.made(what)) == 5 and kept() == []


def test_going_on_by_hand_finishes_an_order(shop, saved, monkeypatch):  # noqa: F811
    saved.count = 8
    for command in (["wait", "{}", "--for", "verified"], ["wait", "{}"], ["verify", "{}"]):
        undo = stopped(monkeypatch, "container with GPUs", "Ctrl+C")
        found = error(shop.order("container with GPUs", "--wait"))
        undo()
        identifier = found["details"]["resource"]["id"]
        assert f"vms wait {identifier} --for verified goes on with it" in found["message"] and len(kept()) == 1
        run("wait", identifier, "--for", "stopped", "--timeout", "1", "--profile", "vms")
        assert len(kept()) == 1
        shop.site.containers[identifier].update(state="running", server_id="chute-1")
        assert run(*(part.format(identifier) for part in command), "--profile", "vms").exit_code == 0
        assert kept() == []
    before = len(shop.site.containers)
    assert shop.order("container with GPUs").exit_code == 0 and len(shop.site.containers) == before + 1


@pytest.mark.parametrize("what", ORDERS)
def test_a_lost_answer_is_remembered_for_minutes_not_for_an_hour(shop, monkeypatch, what):
    out_of_reach(shop, monkeypatch, LOST["connection"])
    identifier = error(shop.order(what))["details"]["resource"]["id"]
    now = {"later": vms_orders.RETRY_SECONDS + 1}
    monkeypatch.setattr(vms_orders, "time", types.SimpleNamespace(time=lambda: time.time() + now["later"]))
    shop.lose = []
    outcome = shop.order(what)
    if "GPUs" in what:
        assert outcome.exit_code == 6 and error(outcome)["code"] == "order_unfinished" and shop.made(what) == [identifier]
        now["later"] = 60
        outcome = shop.order(what)
        assert document(outcome)["id"] == identifier and document(outcome)["earlier_order"] and kept() == []
    else:
        assert outcome.exit_code == 0 and document(outcome)["id"] != identifier and len(shop.made(what)) == 2 and kept() == []
        assert f"{identifier}. It is still there. This is a new order." in outcome.stderr


@pytest.mark.parametrize("what", ["container", "container with GPUs", "VM", "VM with GPUs"])
def test_what_came_of_a_lost_order_was_removed(shop, monkeypatch, what):
    """The site doesn't know it any more, and would answer its launch as it did the first time."""
    out_of_reach(shop, monkeypatch, LOST["bad gateway"])
    identifier = error(shop.order(what))["details"]["resource"]["id"]
    shop.lose, table = [], getattr(shop.site, ORDERS[what][1])
    answer = {"vm": dict(table[identifier])} if what.startswith("VM") else {"state": "completed", "deployment": dict(table[identifier])}
    name = "op_vm_launch" if what.startswith("VM") else "op_container_launch"
    launch = getattr(shop.site, name)
    first = next(iter(shop.site.vm_reviews if what.startswith("VM") else shop.site.reviews))
    monkeypatch.setattr(shop.site, name, lambda args, *rest: (200, answer) if args["review_id"] == first else launch(args, *rest))
    del table[identifier]
    outcome = shop.order(what)
    assert outcome.exit_code == 0 and shop.made(what) == [document(outcome)["id"]] != [identifier] and kept() == []


def test_a_kept_order_of_gpus_that_was_removed(shop, saved):  # noqa: F811
    saved.count = 1
    assert shop.order("container with GPUs", "--wait").exit_code == 10
    shop.site.containers.clear()
    for number in (1, 2):
        assert shop.order("container with GPUs").exit_code == 0 and len(shop.site.containers) == number


@pytest.mark.parametrize("case", ["not writable", "0755", "a file in its place", "full"])
@pytest.mark.parametrize("what", ORDERS)
def test_a_computer_that_cannot_keep_an_order(shop, monkeypatch, tmp_path, what, case):
    """A job in a container of its own, for example: without GPUs it orders as it would anyway."""
    from chutes.entrypoint import website_auth

    monkeypatch.setattr(vms_vms, "_ssh_line", lambda path, profile: ("ssh-ed25519 AAAA test", None))
    folder = website_auth._profile_path("vms").parent
    if case == "not writable":
        (folder / "orders").mkdir(mode=0o500)
    elif case == "0755":
        folder.chmod(0o755)
    elif case == "a file in its place":
        (folder / "orders").write_text("")
    else:
        monkeypatch.setattr(vms_orders, "os", types.SimpleNamespace(**{
            **vars(os), "pwrite": lambda *args: (_ for _ in ()).throw(OSError(28, "No space left on device"))}))
    outcome = shop.order(what)
    if "GPUs" in what:
        found = error(outcome)
        assert outcome.exit_code == 1 and found["code"] == "order_not_kept" and "Nothing was ordered." in found["message"]
        assert "CHUTES_PROFILE_DIR" in found["hint"] and shop.sent == 0 and shop.made(what) == []
        return
    assert outcome.exit_code == 0 and len(shop.made(what)) == 1
    assert outcome.stderr.count("This computer can't keep the order (") == 1
    out_of_reach(shop, monkeypatch, LOST["connection"])
    found = error(shop.order(what))
    assert found["code"] == "order_unconfirmed" and found["retryable"] is False
    assert f"Look first: vms {'vm ' * (what == 'VM')}get {found['details']['resource']['id']}." in found["message"]
    assert "the same command makes one more" in found["message"]


@pytest.mark.parametrize("lost", [False, True])
@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_a_disk_that_is_full_after_the_order(shop, monkeypatch, what, lost):
    """What went out is kept already: the command goes on, and names what it ordered."""
    writes, write = [], os.pwrite

    def full(*args):
        writes.append(1)
        if len(writes) > 1:
            raise OSError(28, "No space left on device")
        return write(*args)

    monkeypatch.setattr(vms_orders, "os", types.SimpleNamespace(**{**vars(os), "pwrite": full}))
    if lost:
        out_of_reach(shop, monkeypatch, LOST["connection"])
    outcome = shop.order(what)
    assert len(writes) == 2 and len(shop.made(what)) == 1
    if not lost:
        assert outcome.exit_code == 0 and kept() == []
        return
    found = error(outcome)
    assert found["code"] == "order_unconfirmed" and found["details"]["resource"]["id"] == shop.made(what)[0] and len(kept()) == 1
    shop.lose = []
    assert error(shop.order(what))["code"] == "order_unfinished" and len(shop.made(what)) == 1


def test_an_order_on_its_way_is_never_seen_half_written(tmp_path, monkeypatch):
    """Another command with the same words looks at every step of the first one's write."""
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    seen = []

    def look(name):
        real = getattr(os, name)

        def step(*args, **options):
            answer = real(*args, **options)
            if not seen or seen[-1] != "looking":
                seen.append("looking")
                with one() as other:
                    seen[-1] = other.found
            return answer
        return step

    with one() as mine:
        monkeypatch.setattr(vms_orders, "os", types.SimpleNamespace(**{
            **vars(os), **{name: look(name) for name in ("open", "pwrite", "ftruncate", "fsync")}}))
        mine.sending(**{key: WHOLE[key] for key in ("kind", "id", "review_id", "options", "result", "wait_seconds")})
        monkeypatch.setattr(vms_orders, "os", os)
        assert len(seen) >= 4 and not any(seen) and mine.path.exists() and mine.path.suffix == ".json"
        assert [path.name for path in mine.folder.iterdir()] == [mine.path.name]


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


@pytest.mark.parametrize("named", [False, True])
@pytest.mark.parametrize("status, code, sent", [
    (409, "gpu_start_charge_unconfirmed", 1), (503, "gpu_start_charge_unconfirmed", 1), (409, "gpu_start_charge_waiting", 1),
    (409, "gpu_start_charge_not_taken", 1), (409, "gpu_start_charge_changed", 1), (503, "gpu_start_charge_missing", 1),
    (409, "gpu_machine_taken", 2),
])
@pytest.mark.parametrize("what", ["container with GPUs", "VM with GPUs"])
def test_the_same_command_after_a_lost_order_makes_one_try_of_a_start_charge(shop, monkeypatch, what, status, code, sent, named):
    """The first command got no answer at all, and the second one is refused: with any other refusal it makes
    a new order, but a new start charge takes a new command."""
    shop.site.charge_starts()
    keys, silent = [], [True]

    def launch(args, params, body, headers):
        keys.append(headers["Idempotency-Key"])
        raise requests.ConnectionError("lost") if silent[0] else Refusal(status, code, "The site's own sentence.")

    def read(name):
        now = getattr(shop.site, name)

        def step(*args):
            if silent[0]:
                raise requests.ConnectionError("lost")
            return now(*args)
        return step

    for name in ("op_container", "op_vm"):
        monkeypatch.setattr(shop.site, name, read(name))
    for name in ("op_container_launch", "op_vm_launch"):
        monkeypatch.setattr(shop.site, name, launch)
    more = ["--idempotency-key", str(uuid.uuid4())] if named else []
    assert error(shop.order(what, *more))["code"] == "order_unconfirmed" and len(kept()) == 1
    silent[0], before = False, len(keys)
    outcome = shop.order(what, *more)
    found = error(outcome)
    assert found["code"] == code and "The site's own sentence." in found["message"] and shop.made(what) == []
    assert len(keys) - before == sent and keys[before] == keys[0] and kept() == []
    assert ("so this is a new order" in outcome.stderr) == (sent == 2)
    if sent == 1:
        assert found["retryable"] is False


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
@pytest.mark.parametrize("how, paid", [("Ctrl+C", False), ("told to end", False), ("Ctrl+C", True)])
def test_a_command_stopped_while_it_waits_names_what_it_ordered(shop, monkeypatch, what, how, paid):
    """By hand, or by the time limit of an agent's shell. With a start charge GPUs cost before they run too."""
    if paid:
        shop.site.charge_starts()
    stopped(monkeypatch, what, how)
    outcome = shop.order(what, "--wait")
    found, (identifier,) = error(outcome), shop.made(what)
    assert (outcome.exit_code, found["code"], found["retryable"]) == (130 if how == "Ctrl+C" else 143, "interrupted", False)
    assert found["details"]["resource"]["id"] == identifier and f"{identifier} was ordered" in found["message"]
    assert (f"and costs $31.60/hr {'until it ends' if paid else 'once it runs'}" in found["message"]) is ("GPUs" in what)
    ends = {"VM": f"vms vm delete {identifier} --yes", "VM with GPUs": f"vms vm stop {identifier}"}
    assert f"go on with it, {ends[what]} ends it." in found["message"] if what in ends else (
        f"vms wait {identifier} --for verified goes on with it, vms rm {identifier} --yes ends it." in found["message"])
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL


def test_a_command_stopped_before_it_orders_says_so(shop, monkeypatch):
    monkeypatch.setattr(vms_containers, "configuration", lambda *args, **options: os.kill(os.getpid(), signal.SIGTERM) or time.sleep(5))
    outcome = shop.order("container")
    assert outcome.exit_code == 143 and error(outcome)["message"] == "Stopped. Nothing was ordered." and kept() == []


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
WHOLE = {
    "schema": vms_orders.SCHEMA, "key": "k", "sent_at": 1, "known": False, "repeat_until": None, "kind": "container", "id": SOME,
    "review_id": SOME, "options": None, "wait_seconds": 600,
    "result": {"id": SOME, "job_id": SOME, "runtime": "job", "price": {"hourly_usd": 3.95}, "trust_file": None, "gpu": {"count": 1}},
}


def one(key=None, goes_on=lambda order: True):
    return vms_orders.order("vms", "me", "container", {"image": "a"}, key, goes_on, gpus=True)


def _hold(folder, name, ready, end):
    current = vms_orders.Order(folder, name, "first", gpus=True)
    current.sending(**{key: WHOLE[key] for key in ("kind", "id", "review_id", "options", "result", "wait_seconds")})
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
        assert mine.found and mine.key == "first" and mine.record["sent_at"] <= time.time() and mine.record["result"] == WHOLE["result"]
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


def test_a_kept_order_that_cannot_be_read_is_none(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    with one() as first:
        folder, name = first.folder, first.name

    def without(*names):
        value = json.loads(json.dumps(WHOLE))
        inner = value
        for part in names[:-1]:
            inner = inner[part]
        del inner[names[-1]]
        return json.dumps(value)

    path = folder / f"{name}-1.json"
    broken = ["", "[]", "\x00", json.dumps(WHOLE)[:90], *(without(field) for field in WHOLE)]
    broken += [without("result", field) for field in ("id", "job_id", "runtime", "price", "trust_file")] + [without("result", "price", "hourly_usd")]
    broken += [json.dumps({**WHOLE, **changed}) for changed in (
        {"schema": "chutes.vms-order.v0"}, {"key": "no key!"}, {"review_id": "../../keys"}, {"sent_at": None}, {"wait_seconds": "10"}, {"kind": "pod"})]
    for content in broken:
        path.write_text(content)
        with one() as mine:
            assert not mine.found and vms_api.idempotency_key(mine.key) == mine.key, content
        assert "could not be read. vms ps and vms vm list show what runs." in capsys.readouterr().err and not path.exists()
    path.write_text(json.dumps(WHOLE))
    with pytest.raises(ZeroDivisionError), one() as mine:
        assert mine.found and mine.gpus and mine.key == "k"
        raise ZeroDivisionError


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


@pytest.mark.parametrize("paid, during", [(False, "while it runs"), (True, "until it ends")])
def test_a_container_that_does_not_verify_goes_on_costing_and_the_error_says_so(site, saved, paid, during):  # noqa: F811
    if paid:
        site.charge_starts()
    saved.count = 1
    outcome = run("container", "create", "pytorch", "--gpu", "h200:8", "--profile", "vms", "--json")
    found = error(outcome)
    (identifier,) = site.containers
    assert outcome.exit_code == 10 and found["details"]["resource"]["id"] == identifier and found["details"]["idempotency_key"]
    words = f"Container {identifier} still exists and costs $31.60/hr {during}. vms rm {identifier} --yes ends it."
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
    assert (f"vms vm unlock {identifier} --backup-dir DIR --passphrase-file FILE unlocks it, vms vm stop {identifier} ends it."
            in outcome.stderr)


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
