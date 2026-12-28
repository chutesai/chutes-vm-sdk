"""The first unlock of a new disk: how long it takes and whether it is charged, in the site's numbers and words, and a line
a minute while it runs."""

import threading
import time
from concurrent.futures import Future

import pytest

from chutes import vms_api
from chutes.entrypoint import first_unlock, owner_vm as ovm, vms_vms
from owner_vm_support import at_once

CLOUD = {"base_seconds": 64, "seconds_per_gb": 5.5, "measured_gb": 100}
RENTED = {"base_seconds": 0, "seconds_per_gb": 1, "measured_gb": 600}


@pytest.mark.parametrize("numbers, disk, words", [
    (CLOUD, 20, "about 3 minutes for 20 GiB"),
    (CLOUD, 64, "about 7 minutes for 64 GiB"),
    (CLOUD, 100, "about 10 minutes for 100 GiB"),
    # Nothing is measured there: never a number that a small disk would have.
    (CLOUD, 512, "more than 10 minutes for 512 GiB (100 GiB take about 10, and it grows with the size)"),
    (RENTED, 50, "about 2 minutes for 50 GiB"),
    (RENTED, 100, "about 2 minutes for 100 GiB"),
    (RENTED, 600, "about 10 minutes for 600 GiB"),
])
def test_the_site_s_words(numbers, disk, words):
    said = first_unlock.sentence({"first_unlock": numbers}, disk)
    assert said == f"This first unlock prepares the whole new disk: {words}. Leave this command running."
    assert first_unlock.before_order({"first_unlock": numbers}, {}, disk) == f"Its first unlock prepares the whole new disk: {words}."


@pytest.mark.parametrize("numbers", [
    None, {}, [], "7", {**CLOUD, "base_seconds": None}, {**CLOUD, "seconds_per_gb": "5.5"}, {**CLOUD, "measured_gb": True},
    {**CLOUD, "measured_gb": 0}, {**CLOUD, "base_seconds": -1}, {**CLOUD, "seconds_per_gb": float("nan")},
    {"base_seconds": 0, "seconds_per_gb": 0, "measured_gb": 100}, {**CLOUD, "base_seconds": 1e308}, {**CLOUD, "seconds_per_gb": 10**400},
    {**CLOUD, "measured_gb": float("inf")},
])
def test_no_number_without_a_usable_one(numbers):
    said = first_unlock.sentence({"first_unlock": numbers}, 64, image=True)
    assert said == ("This first unlock prepares the whole new disk. It takes minutes, and it grows with the size. "
                    "Writing your image comes on top. Leave this command running.")


@pytest.mark.parametrize("seconds, disk, count, words", [
    (1223, 1800, 8, "about 20 minutes for 1800 GiB"),
    (1260.4, 1800, 8, "about 21 minutes for 1800 GiB"),
    (72, 100, 1, "about 2 minutes for 100 GiB, longer when other VMs prepare theirs at the same time"),
    (0, 20, 1, "about 2 minutes for 20 GiB, longer when other VMs prepare theirs at the same time"),
])
def test_before_an_order_with_gpus(seconds, disk, count, words):
    assert first_unlock.before_gpu_order({"format_seconds": seconds}, disk, count) == (
        f"The first unlock prepares the whole disk: {words}. A larger disk takes longer, and this time is free.")


@pytest.mark.parametrize("rental", [None, {}, [], *({"format_seconds": value} for value in (None, "72", True, -1, float("nan"), 10**400))])
def test_nothing_before_an_order_with_gpus_without_a_usable_number(rental):
    assert first_unlock.before_gpu_order(rental, 100, 1) is None


FREE = {"minutes": 60, "starts": 5, "hours": 5}
UNTIL = "This is free until the disk is ready, at the latest until Dec 27, 15:20 UTC. Then you are charged."


@pytest.mark.parametrize("block, said", [
    ({"free_preparation": FREE}, " Until the disk is ready you pay nothing, for up to an hour, and up to 5 hours in 24 hours for all VMs of your account. After 5 starts in 24 hours whose disk was never ready, the wait is charged."),
    ({"free_preparation": {"minutes": 30, "starts": 1, "hours": 1}}, " Until the disk is ready you pay nothing, for up to 30 minutes, and up to 1 hour in 24 hours for all VMs of your account. After 1 start in 24 hours whose disk was never ready, the wait is charged."),
    ({"free_preparation": {"minutes": 120, "starts": 3, "hours": 8}}, " Until the disk is ready you pay nothing, for up to 2 hours, and up to 8 hours in 24 hours for all VMs of your account. After 3 starts in 24 hours whose disk was never ready, the wait is charged."),
    ({"free_preparation": None}, " You are charged from when the VM waits for your unlock, so for this time too."),
    # An older site, or an answer that can't be read: nothing is said about money.
    ({}, ""), (None, ""), ({"free_preparation": {"minutes": 60}}, ""), ({"free_preparation": {**FREE, "starts": 0}}, ""), ({"free_preparation": {**FREE, "hours": None}}, ""),
    ({"free_preparation": {**FREE, "minutes": 10**400}}, ""), ({"free_preparation": {**FREE, "starts": 1e308}}, ""), ({"free_preparation": "yes"}, ""),
])
def test_before_the_order_the_site_says_whether_it_is_charged(block, said):
    assert first_unlock.before_order({"first_unlock": CLOUD}, block, 20) == "Its first unlock prepares the whole new disk: about 3 minutes for 20 GiB." + said


@pytest.mark.parametrize("record, said", [
    ({"free_until": "2026-12-27T15:20:00Z"}, UNTIL), ({"free_until": "2026-12-27T17:20:59.5+02:00"}, UNTIL),
    ({"free_until": None}, first_unlock.CHARGED),
    ({"free_until": None, "gpu": {"count": 1}}, None),  # rented GPUs have a rule of their own
    ({}, None), (None, None), ({"free_until": "soon"}, None), ({"free_until": 1798384800}, None),
])
def test_while_it_waits_the_vm_s_own_record_says_it(record, said):
    assert first_unlock.charge(record) == said
    sentence = first_unlock.sentence(record, 64)
    assert sentence.endswith(f" {said} Leave this command running." if said else "size. Leave this command running.")


class Guest:
    """A boot stage that works on the keys for ``seconds``, in named steps."""

    def __init__(self, clock, seconds, phase):
        self.clock, self.seconds, self.phase = clock, seconds, phase

    def status(self, context):
        return {"stage": "claimed" if self.clock[0] < self.seconds else "ready_for_commit"}

    def progress(self, context):
        return self.phase(self.clock[0])


def waiting(seconds, phase):
    clock, lines = [0.0], []

    def sleep(more):
        clock[0] += more

    client = ovm.OwnerVmClient("vm", echo=lines.append, sleep=sleep, monotonic=lambda: clock[0])
    client._wait(Guest(clock, seconds, phase), None)
    return lines


def test_a_sign_of_life_once_a_minute():
    """Preparing a disk is one step that takes minutes: without a word, somebody takes the VM for stuck and stops it."""
    lines = waiting(250, lambda now: {"phase": "formatting the volume" if now < 200 else "writing the seed"})
    assert lines == [
        "stage 0: formatting the volume",
        "stage 0: formatting the volume, 1 minute so far",
        "stage 0: formatting the volume, 2 minutes so far",
        "stage 0: formatting the volume, 3 minutes so far",
        "stage 0: writing the seed",
        "stage 0: writing the seed, 4 minutes so far",
    ]


def test_a_short_wait_says_no_more_than_its_steps():
    assert waiting(40, lambda now: {"phase": "opening the volume"}) == ["stage 0: opening the volume"]


@pytest.mark.parametrize("answer", [{}, None, {"phase": 5}, {"phase": "a\nb"}])
def test_a_step_without_a_name_still_gives_a_sign(answer):
    assert waiting(130, lambda now: answer) == ["stage 0: still at work, 1 minute so far", "stage 0: still at work, 2 minutes so far"]


def state(mode="first_claim", keys_sent=True, source="seed", size=64):
    return {"pending_claim": {"mode": mode, "keys_sent": keys_sent}, "volume": {"size_gb": size}, "source": {"type": source}}


def test_only_a_first_unlock_is_told_once():
    asked, lines = [], []
    client = ovm.OwnerVmClient("vm", echo=lines.append, first_unlock=lambda: asked.append(1) or {"first_unlock": CLOUD}, beside=at_once)
    for given in (state("unlock"), state("recover"), state(keys_sent=False), {"pending_claim": None}):
        client._say_first_unlock(given)
    assert lines == asked == []
    client._say_first_unlock(state(source="image"))
    client._say_first_unlock(state())
    assert asked == [1] and lines == ["This first unlock prepares the whole new disk: about 7 minutes for 64 GiB. "
                                      "Writing your image comes on top. Leave this command running."]


def beside_the_wait(seconds, answers, beside=at_once):
    """Every line about the charge, with the second it comes in, of a first unlock of ``seconds``."""
    clock, lines, given = [0.0], [], iter(answers)

    def sleep(more):
        clock[0] += more

    client = ovm.OwnerVmClient("vm", echo=lambda text: lines.append((clock[0], text)), sleep=sleep, monotonic=lambda: clock[0],
                               first_unlock=lambda: next(given, None), beside=beside)
    client._say_first_unlock(state())
    client._wait(Guest(clock, seconds, lambda now: {"phase": "formatting"}), None)
    assert clock[0] == seconds
    return [(at, text) for at, text in lines if not text.startswith("stage 0: ")]


@pytest.mark.parametrize("answers", [[None, {"free_until": None}], [{}, {"free_until": None}]])
def test_from_now_on_is_only_said_after_a_free_time(answers):
    """The first answer got lost, or didn't name it: the time was charged before, too."""
    assert [text for _, text in beside_the_wait(130, answers)][1:] == [first_unlock.CHARGED]


def test_a_site_that_never_answers_holds_nothing_up(monkeypatch):
    monkeypatch.setattr(ovm, "FIRST_ANSWER_SECONDS", 0.01)
    asked = []
    said = beside_the_wait(610, [], beside=lambda question: asked.append(1) or Future())
    assert asked == [1]  # one question at a time
    assert said == [(0.0, "This first unlock prepares the whole new disk. It takes minutes, and it grows with the size. Leave this command running.")]


def test_an_answer_that_comes_late_is_heard_during_the_wait(monkeypatch):
    monkeypatch.setattr(ovm, "FIRST_ANSWER_SECONDS", 0.01)
    late = Future()
    monkeypatch.setattr(late, "done", lambda polls=iter([False] * 7): next(polls, True))
    late.set_result({"free_until": "2026-12-27T15:20:00Z"})
    monkeypatch.setattr(late, "result", lambda timeout=None: (_ for _ in ()).throw(ovm.NoAnswerYet()) if timeout else {"free_until": "2026-12-27T15:20:00Z"})
    assert beside_the_wait(50, [], beside=lambda question: late)[1:] == [(35.0, UNTIL)]


def test_the_question_runs_in_a_thread_of_its_own():
    release = threading.Event()
    began = time.monotonic()
    waiting_answer, broken = ovm._beside(release.wait), ovm._beside(lambda: 1 // 0)
    assert time.monotonic() - began < 1 and broken.result(timeout=5) is None and not waiting_answer.done()
    assert all(thread.daemon for thread in threading.enumerate() if "ask" in thread.name)  # nor the program's end
    release.set()
    assert waiting_answer.result(timeout=5) is True


def test_a_charge_that_changes_while_it_waits_is_said_then():
    """The free hours of an account are shared by all its VMs, so the end can move earlier. The site is asked with the line
    each minute, and only a change is said; an answer that gets lost changes nothing."""
    clock, lines = [0.0], []
    later, earlier = {"free_until": "2026-12-27T15:20:00Z"}, {"free_until": "2026-12-27T14:50:00Z"}
    answers = iter([later, later, None, earlier, {"free_until": None}, {"free_until": None}])

    def sleep(more):
        clock[0] += more

    client = ovm.OwnerVmClient("vm", echo=lines.append, sleep=sleep, monotonic=lambda: clock[0], first_unlock=lambda: next(answers), beside=at_once)
    client._say_first_unlock(state())
    client._wait(Guest(clock, 310, lambda now: {"phase": "formatting"}), None)
    assert [line for line in lines if not line.startswith("stage 0: ")] == [
        f"This first unlock prepares the whole new disk. It takes minutes, and it grows with the size. {UNTIL} Leave this command running.",
        UNTIL.replace("15:20", "14:50"),
        "You are charged from now on.",
    ]
    # Asked with the line of the fourth minute, heard at the next look.
    assert lines.index("You are charged from now on.") == lines.index("stage 0: formatting, 4 minutes so far") + 1


def test_a_later_unlock_never_asks_about_the_charge():
    clock, lines = [0.0], []

    def sleep(more):
        clock[0] += more

    client = ovm.OwnerVmClient("vm", echo=lines.append, sleep=sleep, monotonic=lambda: clock[0], first_unlock=lambda: pytest.fail("asked"))
    client._say_first_unlock(state("unlock"))
    client._wait(Guest(clock, 130, lambda now: {"phase": "checking"}), None)
    assert all(line.startswith("stage 0: ") for line in lines)


@pytest.mark.parametrize("answer, found", [
    ({"vm": {"first_unlock": CLOUD}}, {"first_unlock": CLOUD}), ({"free_until": None}, {"free_until": None}), ([], None), (None, None),
])
def test_the_vm_s_own_record_is_asked(monkeypatch, answer, found):
    monkeypatch.setattr(vms_vms.vms_api, "credential", lambda profile: object())
    monkeypatch.setattr(vms_vms.vms_api, "request", lambda *args, **given: args == ("vms", "GET", "/vms/vm") and given == {"once": 5} and answer)
    assert vms_vms.shown_by_site("vms", "vm") == found


def test_a_site_that_does_not_answer_only_costs_the_number(monkeypatch):
    def lost(*args, **given):
        raise vms_vms.requests.ConnectionError("gone")

    monkeypatch.setattr(vms_vms.vms_api, "request", lost)
    monkeypatch.setattr(vms_vms.vms_api, "credential", lambda profile: object())
    assert vms_vms.shown_by_site("vms", "vm") is None
    monkeypatch.setattr(vms_vms.vms_api, "credential", lambda profile: None)  # signed in on the website only
    monkeypatch.setattr(vms_vms.vms_api, "request", lambda *args, **given: pytest.fail("asked without a key"))
    assert vms_vms.shown_by_site("vms", "vm") is None


@pytest.mark.parametrize("once", [None, 5])
def test_a_question_asked_once_has_a_short_limit_and_no_second_try(monkeypatch, once):
    asked, slept = [], []

    class Limited:
        status_code, headers, encoding = 429, {"Retry-After": "60"}, "utf-8"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def close(self):
            pass

        def iter_content(self, *args, **given):
            yield b"{}"

    monkeypatch.setattr(vms_api.requests.Session, "request", lambda self, method, url, **given: asked.append(given["timeout"]) or Limited())
    monkeypatch.setattr(vms_api.rate_limit, "_sleep", slept.append)
    monkeypatch.delenv(vms_api.rate_limit.WAIT_ENV, raising=False)
    with pytest.raises(vms_api.ApiError):
        vms_api.request("vms", "GET", "/vms/vm", credential=vms_api.Credential(key="x" * 8, source="saved", profile="vms"), once=once)
    assert (asked, slept) == (([(5, 5)], []) if once else ([(5, 120)] * 5, [60] * 4))
