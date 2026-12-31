"""How large a VM's disk can be at each location, and why a Start is refused, in the site's own words."""

import copy
import uuid

import pytest

from chutes.entrypoint import vms_vms
from chutes.entrypoint import website_auth as auth
from owner_vm_support import VM_ID
from runtime_statement_support import FakeResponse
from test_owner_vm_cli import make_site, save  # noqa: F401 - a fixture
from test_vms_api_cli import api, document, error, run  # noqa: F401 - a fixture

NO_ROOM = "This location has no room for a disk of this size. It takes up to 90 GB. Order it with a smaller disk or at another location."
NOT_STARTED = "The machine has no room for this VM right now. Its disk is kept. Start it again later."


# --- vms offers --kind vm ------------------------------------------------------------------------------


def test_each_vm_size_says_the_disks_that_its_location_takes(api):
    sizes = api.offers["owner_vm"]["destinations"]["bare_metal"]["sizes"]
    small = {**copy.deepcopy(sizes[0]), "id": "small", "os_volume_gb": {"min": 20, "max": 90, "default": 64}}
    sizes.append(small)
    items = {item["id"]: item for item in document(run("offers", "--kind", "vm", "--profile", "vms", "--json"))["items"]}
    assert items.pop("small")["os_volume_gb"] == {"min": 20, "max": 90, "default": 64}
    [other] = items.values()
    assert other["os_volume_gb"] == {"min": 20, "max": 512, "default": 64}
    lines = run("offers", "--kind", "vm", "--profile", "vms").stdout.splitlines()
    assert [line.rsplit("  ", 1)[1] for line in sorted(lines, key=lambda line: "small" in line)] == [
        "disk 20 to 512 GiB", "disk 20 to 90 GiB"]


@pytest.mark.parametrize("volume", [None, {}, {"min": 20}, {"min": "20", "max": 512}, [20, 512]])
def test_a_site_that_does_not_say_the_disks_shows_none(api, volume):
    api.offers["owner_vm"]["os_volume_gb"] = volume
    outcome = run("offers", "--kind", "vm", "--profile", "vms")
    assert outcome.exit_code == 0 and "disk" not in outcome.stdout


@pytest.mark.parametrize("arguments, ordered", [
    ([], "small"), (["--os-volume", "90"], "small"), (["--os-volume", "200"], "large"),
    # No location takes it: the site says how large it can be. One that is named is the one that is ordered.
    (["--os-volume", "400"], "small"), (["--os-volume", "200", "--size", "a-small"], "small"),
])
def test_a_vm_goes_where_its_disk_has_room(api, monkeypatch, arguments, ordered):
    sizes = api.offers["owner_vm"]["destinations"]["bare_metal"]["sizes"]
    small = {**copy.deepcopy(sizes[0]), "id": "a-small", "os_volume_gb": {"min": 20, "max": 90, "default": 64}}
    large = {**copy.deepcopy(sizes[0]), "id": "b-large", "os_volume_gb": {"min": 20, "max": 300, "default": 64}}
    sizes[:] = [small, large]
    named = dict(zip(arguments[::2], arguments[1::2], strict=True))
    found = vms_vms.choose_size(api.offers, api.pricing, where=None, tee=None, size_id=named.get("--size"), os_name=None,
                                disk_gb=int(named["--os-volume"]) if "--os-volume" in named else None)
    assert found["id"] == {"small": "a-small", "large": "b-large"}[ordered]


# --- vms vm start ----------------------------------------------------------------------------------------


@pytest.fixture
def refused_start(make_site, monkeypatch):  # noqa: F811
    """A VM with its keys here, whose Start the site refuses with ``answer``."""
    site = make_site()
    assert save().exit_code == 0
    handle = site.handle

    def start(answer):
        site.handle = lambda url, body: answer if body.get("op") == "start" else handle(url, body)
        monkeypatch.setattr(auth.requests, "Session", fake(site))
        return run("vm", "start", VM_ID, "--json")

    return start


def fake(site):
    from runtime_statement_support import fake_session

    return fake_session(lambda url, body: site.handle(url, body))


@pytest.mark.parametrize("body", [
    {"detail": NO_ROOM},  # a paired session
    {"error": {"code": "location_disk_no_room", "message": NO_ROOM, "retryable": False, "request_id": "r"}},  # an API key
])
@pytest.mark.parametrize("status, exit_code", [(409, 6), (422, 2)])
def test_a_refused_start_says_the_sites_reason(refused_start, body, status, exit_code):
    outcome = refused_start(FakeResponse(status, body, {"X-Compute-Problem": "location_disk_no_room"}))
    assert outcome.exit_code == exit_code and error(outcome)["code"] == "location_disk_no_room"
    assert error(outcome)["message"].endswith(f"refused (HTTP {status}, location_disk_no_room): {NO_ROOM}")


def test_a_reason_without_a_code_is_shown_too(refused_start):
    outcome = refused_start(FakeResponse(409, {"detail": "This VM is being changed. Try again in a minute."}))
    assert outcome.exit_code == 6
    assert error(outcome)["message"].endswith("(HTTP 409): This VM is being changed. Try again in a minute.")


@pytest.mark.parametrize("body", [{}, {"detail": ""}, {"detail": "a\nb"}, {"detail": "x" * 2000}, {"detail": [{"msg": "x"}]},
                                  {"error": "x"}, {"error": {"message": 5}}])
def test_a_start_without_a_readable_reason_shows_the_code(refused_start, body):
    outcome = refused_start(FakeResponse(409, body, {"X-Compute-Problem": "some_code"}))
    assert outcome.exit_code == 6 and error(outcome)["message"].endswith("refused (HTTP 409, some_code).")


def test_a_code_with_a_sentence_of_this_program_keeps_it(refused_start):
    """It names the commands to go on with, which the site's text can't."""
    answer = FakeResponse(409, {"detail": "Stop the VM on its page."}, {"X-Compute-Problem": "vm_not_stopped"})
    assert error(refused_start(answer))["message"].endswith("the VM is not stopped: stop it first.")


def test_an_ended_session_is_no_reason_of_the_vm(refused_start):
    answer = FakeResponse(401, {"detail": "Sign in on the website."})
    message = error(refused_start(answer))["message"]
    assert message.endswith("Sign in again if the session ended.") and "on the website" not in message


@pytest.mark.parametrize("op", ["stop", "delete", "status"])
def test_only_a_start_shows_the_sites_text(make_site, monkeypatch, op):  # noqa: F811
    site = make_site()
    assert save().exit_code == 0
    site.handle = lambda url, body: FakeResponse(409, {"detail": NO_ROOM}, {"X-Compute-Problem": "some_code"})
    monkeypatch.setattr(auth.requests, "Session", fake(site))
    with pytest.raises(auth.BrokerRefusal) as refused:
        auth.owner_vm_request("vms", op, {"vm_id": VM_ID})
    assert refused.value.detail is None and str(refused.value).endswith("(HTTP 409, some_code).")


# --- a VM that its machine didn't start --------------------------------------------------------------------


@pytest.fixture
def left_out(api):
    vm_id = str(uuid.uuid4())
    api.vms[vm_id] = {
        "vm_id": vm_id, "name": "box", "backend": "bare-metal", "tee_type": "tdx", "state": "stopped",
        "failure_code": "vm_host_disk_full",
        "host_refusal": {"code": "location_disk_no_room", "phase": "start", "refused_at": "2026-12-30T10:00:00Z",
                         "deleted_at": None, "charged": False, "text": NOT_STARTED},
    }
    return vm_id


def test_the_vm_says_why_its_machine_did_not_start_it(api, left_out):
    assert run("vm", "get", left_out, "--profile", "vms").stdout.splitlines()[-1] == NOT_STARTED
    shown = document(run("vm", "get", left_out, "--profile", "vms", "--json"))
    assert shown["host_refusal"]["code"] == "location_disk_no_room" and shown["host_refusal"]["text"] == NOT_STARTED
    del api.vms[left_out]["host_refusal"]
    assert "host_refusal" not in document(run("vm", "get", left_out, "--profile", "vms", "--json"))


def test_a_wait_that_ends_in_vain_says_it_too(left_out):
    outcome = run("vm", "wait", left_out, "--for", "locked", "--timeout", "1s", "--profile", "vms", "--json")
    assert outcome.exit_code == 8 and error(outcome)["message"].endswith(f"it still exists. {NOT_STARTED}")


@pytest.mark.parametrize("refusal", [{}, {"text": None}, {"text": ""}, {"text": 5}])
def test_a_refusal_without_a_text_adds_no_line(api, left_out, refusal):
    api.vms[left_out]["host_refusal"] = refusal
    outcome = run("vm", "get", left_out, "--profile", "vms")
    assert outcome.exit_code == 0 and len(outcome.stdout.splitlines()) == 1
