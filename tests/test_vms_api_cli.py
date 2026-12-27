"""The vms API key and the commands over the public vms API (``/api/v1``): device login, the key
from the environment, the error schema mapped onto the command line's contract, ``vms run``
(review, trust save, launch, wait, verify) and the management commands, against a mock of the API
built from its OpenAPI document (``vms_api_support``)."""

from __future__ import annotations

import copy
import json
import os
import re
import stat
import uuid

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract, vms_api
from chutes.entrypoint import owner_trust, vms_containers, vms_verify
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    JOB_A,
    Site,
    attest_fixture,
)
from vms_api_support import (
    IMAGE_ID, KEY, OTHER_KEY, POLICY, TDX_POLICY, USER, ApiV1, Refusal, Response, with_launch_options,
)


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "trust"))
    monkeypatch.setenv(vms_api.KEY_ENV, KEY)
    monkeypatch.setattr(vms_api, "_owners", {})
    monkeypatch.setattr(vms_api, "_documents", {})
    for module in (vms_containers, vms_api, auth):
        if hasattr(module, "_sleep"):
            monkeypatch.setattr(module, "_sleep", lambda seconds: None)
    monkeypatch.setattr(auth.time, "sleep", lambda seconds: None)
    clock = {"now": 1000.0}

    def monotonic():
        clock["now"] += 1.0
        return clock["now"]

    monkeypatch.setattr(vms_containers, "_monotonic", monotonic)
    return ApiV1().install(monkeypatch)


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)


def run(*arguments, env=None):
    return CliRunner().invoke(cli.app, list(arguments), env=env)


def document(outcome):
    lines = outcome.stdout.splitlines()
    assert len(lines) == 1, outcome.stdout
    return json.loads(lines[0])


def error(outcome):
    assert outcome.stdout == "", outcome.stdout
    return json.loads(outcome.stderr.splitlines()[-1])["error"]


class Saved:
    """``trust save`` and the one verification, faked: the orchestration is under test here (each
    has its own suite)."""

    def __init__(self, monkeypatch, tmp_path, *, policy=None, verify=None):
        self.saves, self.verifications = [], []
        self.policy = policy

        self.approvals = []

        def ensure_saved(profile, review_id, approve=False, ordered_here=False):
            self.saves.append(review_id)
            self.approvals.append(approve)
            return {"review_id": review_id}, False

        def saved_result(trust, existed):
            job_id = str(uuid.uuid5(uuid.UUID(USER), trust["review_id"]))
            path = tmp_path / "trust" / f"{job_id}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
            return {"kind": "trust_file", "id": job_id, "path": str(path), "sha256": "f" * 64,
                    "mode": "gcp-runtime-statement" if self.policy else "bare-metal-receipt-statement",
                    "policy_sha256": self.policy, "base_image": {"image": "chutes-cpu"}, "review_id": trust["review_id"]}

        def verify_job(job, profile=None, trust_file=None, **kwargs):
            self.verifications.append((job, trust_file))
            if verify is not None:
                return verify(job)
            return {"verified": True, "job_id": job, "tee": "tdx", "checks": [{"name": "tdx_quote", "passed": True}]}

        monkeypatch.setattr(owner_trust, "ensure_saved", ensure_saved)
        monkeypatch.setattr(owner_trust, "saved_result", saved_result)
        monkeypatch.setattr(vms_verify, "verify_job", verify_job)


# --- the key ------------------------------------------------------------------------------------


def test_the_key_from_the_environment_goes_to_the_fixed_origin_as_a_bearer(api):
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["kind"] == "whoami" and result["id"] == USER and result["credential"] == "api_key"
    assert result["key"]["scopes"] == ["compute"] and result["client"]["capabilities"]
    (headers,) = api.headers("/api/v1/whoami")
    assert headers["Authorization"] == "Bearer " + KEY
    assert KEY not in outcome.stdout + outcome.stderr


def test_whoami_text_names_the_keys_budget_and_spend(api, monkeypatch):
    original = api.op_whoami

    def with_budget(*args):
        status, body = original(*args)
        body["key"].update(budget_usd=2.0, spent_usd=0.5)
        return status, body

    monkeypatch.setattr(api, "op_whoami", with_budget)
    outcome = run("whoami", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    assert "Budget: $2.00 (spent $0.50)" in outcome.output


def test_whoami_text_without_a_budget_names_none(api):
    outcome = run("whoami", "--profile", "vms")
    assert outcome.exit_code == 0 and "Budget:" not in outcome.output


def test_a_key_in_the_environment_names_the_vms_site_without_a_profile(api):
    outcome = run("whoami", "--json")
    assert outcome.exit_code == 0, outcome.output


def test_a_malformed_key_in_the_environment_is_exit_3(api, monkeypatch):
    monkeypatch.setenv(vms_api.KEY_ENV, "cpk_not-a-vms-key")
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3
    assert error(outcome)["code"] == "key_invalid"
    assert api.requests == []


def test_no_key_is_exit_3_not_signed_in(api, monkeypatch):
    monkeypatch.delenv(vms_api.KEY_ENV)
    outcome = run("ps", "--profile", "vms", "--json")
    assert outcome.exit_code == 3
    failure = error(outcome)
    assert failure["code"] == "not_signed_in" and "CHUTES_VMS_API_KEY" in failure["message"]


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "key_revoked", 3), (401, "key_expired", 3), (403, "key_scope_missing", 4), (402, "chutes_balance_required", 7),
     (409, "idempotency_key_reused", 6), (503, "unavailable", 12)],
)
def test_the_api_error_schema_maps_onto_the_contract(api, status, code, exit_code):
    api.answers.append(("GET", "/api/v1/whoami", Refusal(status, code, f"refused: {code}")))
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == exit_code
    failure = error(outcome)
    assert failure["code"] == code and failure["http_status"] == status and failure["exit_code"] == exit_code
    assert failure["message"] == f"refused: {code}" and failure["request_id"].startswith("v1-")
    assert failure["retryable"] is (status >= 500)
    assert set(failure) == {"code", "message", "retryable", "http_status", "exit_code", "retry_after", "hint",
                            "request_id", "details"}


def test_a_validation_refusal_carries_its_details(api):
    api.answers.append(("POST", "/api/v1/ssh-keys",
                        Refusal(422, "invalid_request", "The request is not valid.",
                                details=[{"loc": ["body", "public_key"], "msg": "too short", "type": "string_too_short"}])))
    outcome = run("ssh-key", "add", "laptop", "--profile", "vms", "--json")
    assert outcome.exit_code == 2
    assert error(outcome)["details"] == {"validation": [{"loc": ["body", "public_key"], "msg": "too short",
                                                         "type": "string_too_short"}]}


def test_a_rate_limited_write_with_an_idempotency_key_is_sent_again(api, monkeypatch):
    monkeypatch.setenv("CHUTES_VMS_RETRY_WAIT", "60")
    from chutes.util import rate_limit

    monkeypatch.setattr(rate_limit, "_sleep", lambda seconds: None)
    api.answers.append(("POST", "/api/v1/ssh-keys", Refusal(429, "rate_limited", "Too many requests.", {"Retry-After": "1"})))
    outcome = run("ssh-key", "add", "laptop", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert api.calls().count(("POST", "/api/v1/ssh-keys")) == 2
    first, second = api.headers("/api/v1/ssh-keys")
    assert first["Idempotency-Key"] == second["Idempotency-Key"]


# --- device login ----------------------------------------------------------------------------------


def test_login_mints_a_key_by_device_login_and_saves_it_0600(api, monkeypatch, no_terminal):
    monkeypatch.delenv(vms_api.KEY_ENV)
    outcome = run("auth", "login", "--profile", "vms", "--scope", "compute", "--scope", "sandbox",
                  "--label", "ci", "--expires-days", "7", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["kind"] == "api_key" and result["id"] == OTHER_KEY[4:20]
    assert result["scopes"] == ["compute", "sandbox"] and result["username"] == "agent-test"
    # The code and page, as one object on standard error for an unattended caller.
    device = json.loads(next(line for line in outcome.stderr.splitlines() if line.startswith("{\"verification_uri\"")))
    assert device == {"verification_uri": "https://vms.chutes.ai/account/api-keys/approve/",
                      "user_code": "WXYZ-2345", "expires_in": 600}
    (start,) = api.bodies("/api/v1/auth/device")
    assert start["scopes"] == ["compute", "sandbox"] and start["lifetime_days"] == 7 and start["label"] == "ci"
    path = vms_api.key_path("vms")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert json.loads(path.read_text())["api_key"] == OTHER_KEY
    assert OTHER_KEY not in outcome.stdout + outcome.stderr
    # Device login takes no credential.
    assert all("Authorization" not in headers for headers in api.headers("/api/v1/auth/device/token"))
    # The saved key is used next.
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and api.headers("/api/v1/whoami")[-1]["Authorization"] == "Bearer " + OTHER_KEY


@pytest.mark.parametrize(("outcome_code", "exit_code", "code"),
                         [("access_denied", 4, "access_denied"), ("expired_token", 8, "login_expired")])
def test_a_denied_or_expired_device_login_names_its_exit(api, monkeypatch, no_terminal, outcome_code, exit_code, code):
    monkeypatch.delenv(vms_api.KEY_ENV)
    original = api.op_device_start

    def start(*args):
        answer = original(*args)
        api.device["outcome"] = outcome_code
        return answer

    api.op_device_start = start
    outcome = run("auth", "login", "--profile", "vms", "--json")
    assert outcome.exit_code == exit_code
    assert error(outcome)["code"] == code
    assert not vms_api.key_path("vms").exists()


def test_logout_revokes_the_saved_key_and_removes_it(api, monkeypatch, no_terminal):
    monkeypatch.delenv(vms_api.KEY_ENV)
    assert run("auth", "login", "--profile", "vms").exit_code == 0
    outcome = run("auth", "logout", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["credentials"] == [{"kind": "api_key", "id": OTHER_KEY[4:20]}]
    assert OTHER_KEY in api.revoked and not vms_api.key_path("vms").exists()
    assert ("DELETE", "/api/v1/keys/current") in api.calls()


def test_auth_status_names_the_environment_key(api):
    outcome = run("auth", "status", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["credential"] == "api_key" and result["source"] == "environment" and result["id"] == KEY[4:20]


def test_the_cli_brokers_go_to_api_v1_with_the_key(api):
    seen = []

    def broker(method, path, body, headers):
        seen.append((path, headers["Authorization"]))
        return Response(200, {"enabled": True, "reason": None, "items": []})

    api.broker = broker
    outcome = run("volume", "list", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert seen == [("/api/v1/cli/volumes/list", "Bearer " + KEY)]


def test_a_brokers_key_refusal_is_the_apis_own(api):
    api.revoked.add(KEY)
    api.broker = lambda *args: pytest.fail("not reached")
    outcome = run("volume", "list", "--profile", "vms", "--json")
    assert outcome.exit_code == 3
    failure = error(outcome)
    assert failure["code"] == "key_revoked" and "revoked" in failure["message"]


# --- account ---------------------------------------------------------------------------------------


def test_offers_lists_bare_metal_and_cloud_cheapest_first(api):
    outcome = run("offers", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    items = document(outcome)["items"]
    assert [item["where"] for item in items][:3] == ["bare-metal"] * 3
    assert items[0]["id"] == "bare-metal-sev-snp" and items[0]["hourly_usd"] < items[-1]["hourly_usd"]
    assert {item["id"] for item in items if item["where"] == "cloud"} == {
        "vms-gcp-snp-4-vms13", "vms-gcp-tdx-4-vms13", "vms-gcp-snp-4-vms13-euw4a"}
    outcome = run("offers", "--profile", "vms", "--where", "cloud", "--tee", "snp", "--region", "us-central1", "--json")
    assert [item["id"] for item in document(outcome)["items"]] == ["vms-gcp-snp-4-vms13"]
    outcome = run("offers", "--profile", "vms", "--kind", "vm", "--json")
    (vm,) = document(outcome)["items"]
    assert vm["workload"] == "vm" and vm["release"] == "s0-2604.1"


def test_billing_reads_the_balance_and_usage(api):
    outcome = run("billing", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["available"] == 19.13
    outcome = run("billing", "usage", "--profile", "vms", "--month", "2026-11", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["month"] == "2026-11"
    assert run("billing", "usage", "--profile", "vms", "--month", "11-2026", "--json").exit_code == 2


def used(name, runtime, cost, *, ended=1798257071.3, **more):
    """One line of ``GET /usage``, as the site sends it."""
    return {
        "id": str(uuid.uuid4()), "runtime": runtime, "name": name, "destination": "bare_metal", "cls": "bare_metal_container",
        "classes": {}, "tee_type": "tdx", "machine_type": None, "running": ended is None, "hours": 1.0, "hourly": 0.04,
        "quantity": None, "unit": None, "cost": cost, "exact_cost": "1/1", "started_at": 1798253471.3, "ended_at": ended,
        "volume_kind": None, "gpu": None, **more,
    }


def test_the_usage_is_a_table_with_what_still_runs_first(api):
    api.usage = [
        used("trainer", "bare-metal", 3.95, cls="bare_metal_gpu", gpu={"count": 1, "model": "NVIDIA H200", "vram_gb": 141}),
        used("old-site", "owner-vm", 31.6, cls="bare_metal_gpu", hours=1.004),
        used("web", "gcp", 0.0718, destination="gcp", tee_type="sev-snp", machine_type="n2d-standard-4", hours=0.3553),
        used("notes", "volume", 0.0018, destination="gcp", tee_type=None, ended=None, volume_kind="vm", running=True),
        used("desk", "owner-vm", 0.5, ended=None, running=False),
        used("shell", "bare-metal", 0.6393, ended=None, hours=15.7504),
        used("api", "endpoint", 0.12, destination="gcp", ended=None, running=False, hourly=0.0, quantity=2**30, unit="byte", hours=0.0),
        used("cpu", "sandbox", 0.4, destination="gcp", ended=None, running=False, hourly=0.0, quantity=5400, unit="second", hours=0.0),
    ]
    outcome = run("billing", "usage", "--profile", "vms")
    assert outcome.exit_code == 0, outcome.output
    first, head, *rows, last = outcome.stdout.splitlines()
    assert first == "2026-12: $37.2829, and $0.1200 an hour now."
    assert head.split() == ["NAME", "WHAT", "FROM", "(UTC)", "TO", "(UTC)", "HOURS", "AMOUNT"]
    cells = [re.split(r" {2,}", row.strip()) for row in rows]
    assert cells == [
        ["notes", "VM volume", "2026-12-26 02:51", "stored", "1.00", "$0.0018"],
        ["desk", "VM, bare metal, Intel TDX", "2026-12-26 02:51", "stopped", "1.00", "$0.5000"],
        ["shell", "Container, bare metal, Intel TDX", "2026-12-26 02:51", "running", "15.75", "$0.6393"],
        ["trainer", "Container, bare metal, 1 × NVIDIA H200", "2026-12-26 02:51", "2026-12-26 03:51", "1.00", "$3.9500"],
        ["old-site", "VM, bare metal, with GPUs", "2026-12-26 02:51", "2026-12-26 03:51", "1.00", "$31.6000"],
        ["web", "Container, Traditional Cloud, n2d-standard-4", "2026-12-26 02:51", "2026-12-26 03:51", "0.36", "$0.0718"],
    ]
    assert len({len(row) for row in (head, *rows)}) == 1  # the columns stand below each other
    assert last == "The month's sum also has $0.5200 for endpoint traffic and sandbox VM time: --all lists them."
    everything = run("billing", "usage", "--profile", "vms", "--all").stdout
    assert "--all" not in everything and re.search(r"^api +Endpoint traffic .* 1\.000 GiB +\$0\.1200$", everything, re.M)
    assert re.search(r"^cpu +Sandbox VM time .* 1\.50 +\$0\.4000$", everything, re.M)
    # For programs nothing changed but the month, which is the site's when none is asked for.
    said = document(run("billing", "usage", "--profile", "vms", "--json"))
    assert said["month"] == "2026-12" and said["month_to_date"] == 37.2829 and len(said["items"]) == 6


def test_a_month_without_usage_says_so(api):
    text = run("billing", "usage", "--profile", "vms", "--month", "2026-11").stdout
    assert text.splitlines() == ["2026-11: $0.0000.", "Nothing was used in this month."]
    api.usage = [used("cpu", "sandbox", 0.4, ended=None, running=False, hourly=0.0, quantity=5400, unit="second")]
    text = run("billing", "usage", "--profile", "vms").stdout
    assert "Nothing was used" not in text and "$0.4000 for endpoint traffic and sandbox VM time: --all" in text


def test_a_name_in_the_usage_cannot_move_the_terminal(api):
    api.usage = [used("bad\x1b[2Jname", "bare-metal", 0.1)]
    assert "\x1b" not in run("billing", "usage", "--profile", "vms").stdout


# --- vms run --------------------------------------------------------------------------------------


def test_run_reviews_saves_trust_launches_waits_and_verifies_on_bare_metal(api, monkeypatch, tmp_path):
    saved = Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    review_id = result["review_id"]
    job_id = str(uuid.uuid5(uuid.UUID(USER), review_id))
    assert result["kind"] == "container" and result["id"] == job_id == result["job_id"]
    assert result["verified"] is True and result["phase"] == "running" and result["where"] == "bare-metal"
    assert result["policy"]["accepted"] is True and result["price"]["hourly_usd"] > 0
    assert result["trust_file"].endswith(f"{job_id}.json") and result["idempotency_key"]
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert body == {"kind": "container", "container_mode": "standalone", "name": "ubuntu-24-04", "scratch_gb": 10,
                    "allow_external_egress": True, "os_template_id": "ubuntu-24-04", "provider": "automatic",
                    "tee_type": "sev-snp", "vcpus": 2, "memory_mib": 2048}
    (launch,) = api.headers("/api/v1/containers/reviews/{review_id}/launch")
    assert launch["Idempotency-Key"] == review_id
    assert saved.saves == [review_id] and saved.verifications == [(job_id, result["trust_file"])]
    # Trust save comes before the launch.
    calls = api.calls()
    assert calls.index(("POST", "/api/v1/containers/reviews")) < calls.index(
        ("POST", "/api/v1/containers/reviews/{review_id}/launch"))


ON, OFF = {"root": True, "egress": True}, {"root": False, "egress": False}


@pytest.mark.parametrize("arguments, pool, cloud, root, egress, words", [
    # As the site says for the place that is chosen, here the cheapest: its own machines.
    ([], ON, {"root": True, "egress": False}, True, True,
     "Root in the container: on (--no-root turns it off). Internet access: on (--no-egress turns it off). Neither can be changed later."),
    (["--where", "cloud"], ON, {"root": True, "egress": False}, True, False,
     "Root in the container: on (--no-root turns it off). Internet access: off (--egress turns it on). Neither can be changed later."),
    # The cheapest is Traditional Cloud's when the site offers no machine of its own.
    ([], None, {"root": True, "egress": False}, True, False, "Internet access: off (--egress turns it on)."),
    # What is named holds, and needs no advice.
    (["--no-root", "--no-egress"], ON, ON, False, False, "Root in the container: off. Internet access: off. Neither"),
    (["--egress"], OFF, OFF, False, True, "Root in the container: off (--root turns it on). Internet access: on. Neither"),
    # A site that says nothing: internet access, and no root.
    ([], "nothing", "nothing", False, True, "Root in the container: off (--root turns it on). Internet access: on (--no-egress turns it off)."),
    (["--where", "cloud"], "nothing", "nothing", False, True, "Internet access: on (--no-egress turns it off)."),
])
def test_root_and_internet_access_are_the_places_own_unless_they_are_named(
    api, monkeypatch, tmp_path, arguments, pool, cloud, root, egress, words
):
    Saved(monkeypatch, tmp_path, policy=POLICY)
    if pool is None:
        api.offers.update(available=False, reason="Closed.")
    elif pool != "nothing":
        api.offers["pool"]["defaults"] = pool
    if cloud != "nothing":
        api.cloud["defaults"] = cloud
    outcome = run("container", "create", "ubuntu-24.04", *arguments, "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert (body.get("container_root", False), body["allow_external_egress"]) == (root, egress)
    result = document(outcome)
    assert (result["container_root"], result["egress"]) == (root, egress)
    # Said before the order, also with --json.
    assert words in outcome.stderr and outcome.stderr.index(words) < outcome.stderr.index("Container ")


@pytest.mark.parametrize("failure, exit_code", [
    ("lost", 12), (cli_contract.CliError("rate_limited", "Too many requests.", exit_code=11, http_status=429, retryable=True, hint=cli_contract._HINTS[11]), 11),
    (cli_contract.CliError("insufficient_balance", "Your balance is too low.", exit_code=7, http_status=402, hint=cli_contract._HINTS[7]), 7),
    (cli_contract.CliError("gamma_stale", "The signature is too old.", exit_code=3, http_status=401, hint=cli_contract._CODE_HINTS["gamma_stale"]), 3),
])
def test_a_check_that_fails_advises_no_second_order(api, monkeypatch, tmp_path, failure, exit_code):
    """The container runs by then: the same command again would order another one."""
    import requests

    failure = requests.ConnectionError("The website could not be reached.") if failure == "lost" else failure
    Saved(monkeypatch, tmp_path)
    clock = iter(range(0, 10**6, 200))
    monkeypatch.setattr(vms_containers, "_sleep", lambda seconds: None)
    monkeypatch.setattr(vms_containers, "_monotonic", lambda: next(clock))
    monkeypatch.setattr(vms_verify, "verify_job", lambda **given: cli_contract.fail(failure))
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms")
    (made,) = api.containers
    assert outcome.exit_code == exit_code and "the command again" not in outcome.stderr
    clock_first = "Check this computer's clock. " if exit_code == 3 else ""
    assert outcome.stderr.splitlines()[-1].startswith(f"{clock_first}It still exists: ") and f"vms wait {made}" in outcome.stderr.splitlines()[-1]


def test_offers_say_what_a_container_starts_with(api):
    def said():
        return {item["where"]: item["defaults"] for item in document(run("offers", "--profile", "vms", "--json"))["items"]}

    nothing = {"root": False, "egress": True}
    assert said() == {"bare-metal": nothing, "cloud": nothing}
    api.offers["pool"]["defaults"], api.cloud["defaults"] = ON, {"root": True, "egress": False}
    assert said() == {"bare-metal": ON, "cloud": {"root": True, "egress": False}}


@pytest.mark.parametrize("arguments, root, egress, words", [
    ([], False, False, "An isolated endpoint has no root in the container and no internet access."),
    # Asked for by name, it is the site's to refuse.
    (["--egress"], False, True, "Internet access: on."),
])
def test_an_isolated_endpoint_starts_with_neither(api, monkeypatch, tmp_path, arguments, root, egress, words):
    Saved(monkeypatch, tmp_path)
    api.offers["pool"]["defaults"] = ON
    endpoint = ["--endpoint-port", "8080", "--route", "/v1", "--endpoint"]
    outcome = run("container", "create", str(uuid.uuid4()), *endpoint, "isolated", "--caller", str(uuid.uuid4()), *arguments, "--profile", "vms", "--json")
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert (body.get("container_root", False), body["allow_external_egress"]) == (root, egress), outcome.output
    assert words in outcome.stderr
    # An owner's endpoint is a container like any other.
    run("container", "create", str(uuid.uuid4()), *endpoint, "owner", "--profile", "vms", "--json")
    assert api.bodies("/api/v1/containers/reviews")[-1]["allow_external_egress"] is True


def test_run_on_bare_metal_names_one_pool(api, monkeypatch, tmp_path):
    """The site reviews a pool job on one named pool (an automatic TEE is refused when it offers more
    than one): the cheapest without --tee, the one --tee names, or a TDX location by --offer."""
    Saved(monkeypatch, tmp_path)
    assert run("container", "create", "ubuntu-24.04", "--profile", "vms", "--tee", "tdx", "--json").exit_code == 0
    assert run("container", "create", "ubuntu-24.04", "--profile", "vms", "--offer", "bare-metal-tdx-sgp",
               "--json").exit_code == 0
    first, second = api.bodies("/api/v1/containers/reviews")
    assert first["tee_type"] == "tdx" and "tdx_family" not in first
    assert second["tee_type"] == "tdx" and second["tdx_family"] == "sgp"


def test_run_with_the_same_idempotency_key_returns_the_same_container(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    first = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--idempotency-key", "agent-run-1", "--json"))
    second = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--idempotency-key", "agent-run-1", "--json"))
    assert first["id"] == second["id"] and first["review_id"] == second["review_id"]
    assert len(api.reviews) == 1
    # Another request with the key is a conflict.
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--idempotency-key", "agent-run-1",
                  "--vcpus", "4", "--json")
    assert outcome.exit_code == 6 and error(outcome)["code"] == "idempotency_key_reused"


def test_run_on_traditional_cloud_accepts_the_cheapest_offers_policy(api, monkeypatch, tmp_path):
    saved = Saved(monkeypatch, tmp_path, policy=POLICY)
    outcome = run("run", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--json")
    # Without the site marker `run` is the Chutes SDK's: container create is the canonical form.
    if outcome.exit_code != 0:
        outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    review_id = result["review_id"]
    assert result["runtime"] == "gcp" and result["id"] == str(uuid.uuid5(uuid.UUID(review_id), "gcp-deploy:" + USER))
    assert result["job_id"] == str(uuid.uuid5(uuid.UUID(USER), review_id))
    assert result["policy"]["policy_sha256"] == POLICY and result["policy"]["offer_id"] == "vms-gcp-snp-4-vms13"
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert body["provider"] == "gcp" and body["offer_id"] == "vms-gcp-snp-4-vms13"
    assert body["accepted_policy_sha256"] == POLICY and (body["vcpus"], body["memory_mib"]) == (4, 16384)
    assert saved.verifications == [(result["job_id"], result["trust_file"])]


def test_run_with_a_volume_signs_its_approval_at_the_save(api, monkeypatch, tmp_path):
    from chutes.entrypoint import volume_broker as broker

    saved = Saved(monkeypatch, tmp_path, policy=POLICY)
    volume = str(uuid.uuid4())
    monkeypatch.setattr(broker, "get", lambda profile, volume_id: _volume_view(custody="chutes_escrow"))
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--egress",
                  "--volume", volume, "--json")
    assert outcome.exit_code == 0, outcome.output
    assert saved.approvals == [True]
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert body["volume"]["volume_id"] == volume
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert saved.approvals == [True, False]


def test_run_pins_a_policy_with_policy_sha256(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path, policy=TDX_POLICY)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--policy-sha256", TDX_POLICY, "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["policy"]["offer_id"] == "vms-gcp-tdx-4-vms13"
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--policy-sha256", "0" * 64, "--json")
    assert outcome.exit_code == 9 and error(outcome)["code"] == "capacity_unavailable"
    assert "No Traditional Cloud offer matches" in error(outcome)["message"]


@pytest.mark.parametrize("offers_too", [False, True])
def test_a_closed_traditional_cloud_says_the_sites_own_reason(api, monkeypatch, tmp_path, offers_too):
    """Its list couldn't be read, or the account has as many machines as it may (then it still lists offers)."""
    Saved(monkeypatch, tmp_path)
    reason = "Google Cloud availability could not be checked. Try again."
    api.cloud.update(enabled=False, reason=reason, blockers=[{"code": "catalog_unreachable", "message": reason}])
    if not offers_too:
        api.cloud.update(offers=[], volume_offers=[])
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--json")
    assert outcome.exit_code == 9 and error(outcome)["code"] == "capacity_unavailable"
    assert error(outcome)["message"] == f"Traditional Cloud: {reason}"
    assert api.bodies("/api/v1/containers/reviews") == []


def test_a_trust_file_with_another_policy_launches_nothing(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path, policy=TDX_POLICY)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--tee", "snp", "--json")
    assert outcome.exit_code == 6
    assert error(outcome)["code"] == "policy_mismatch"
    assert ("POST", "/api/v1/containers/reviews/{review_id}/launch") not in api.calls()


def test_run_imports_a_public_image_first(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    reference = "ghcr.io/acme/app@sha256:" + "ab" * 32
    outcome = run("container", "create", reference, "--profile", "vms", "--command", "python serve.py",
                  "--port", "8080", "--json")
    assert outcome.exit_code == 0, outcome.output
    (imported,) = [body for body in api.bodies("/api/v1/images") if body is not None]
    assert imported == {"reference": reference}
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert body["image_id"] == IMAGE_ID and body["container_command"] == ["python", "serve.py"]
    assert body["container_ports"] == [8080] and body["name"] == "app"


def test_run_no_wait_returns_after_the_launch(api, monkeypatch, tmp_path):
    saved = Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--no-wait", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["verified"] is False and result["phase"] == "starting" and saved.verifications == []


def test_a_wait_that_times_out_is_exit_8_with_the_last_state(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    api.reads_until_running = 10_000
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--timeout", "30", "--json")
    assert outcome.exit_code == 8
    failure = error(outcome)
    assert failure["code"] == "wait_timeout" and failure["details"]["resource"]["phase"] == "starting"
    assert failure["details"]["idempotency_key"] and failure["hint"]


def test_a_container_that_does_not_verify_is_exit_10_and_left_running(api, monkeypatch, tmp_path):
    def refuse(job):
        raise cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed", "the runtime statement does not match")

    Saved(monkeypatch, tmp_path, verify=refuse)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 10
    assert error(outcome)["code"] == "verification_failed"
    assert not any(method == "POST" and path.endswith("{action}") for method, path in api.calls())


def test_a_machine_still_starting_is_verified_again_until_it_answers(api, monkeypatch, tmp_path):
    answers = iter([
        cli_contract.CliError("conflict", "The runtime statement is unavailable (HTTP 409, conflict).",
                              exit_code=cli_contract.EXIT_CONFLICT, http_status=409, retry_after=5),
        cli_contract.CliError("EVIDENCE_PLACEMENT_STARTING", "The machine is still starting.",
                              exit_code=cli_contract.EXIT_CONFLICT, http_status=409, retry_after=5),
    ])

    def starting(job):
        answer = next(answers, None)
        if answer is not None:
            raise cli_contract.CliExit(answer)
        return {"verified": True, "job_id": job, "tee": "tdx", "checks": []}

    saved = Saved(monkeypatch, tmp_path, verify=starting)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert document(outcome)["verified"] is True and len(saved.verifications) == 3


def test_a_conflict_without_retry_after_is_not_retried(api, monkeypatch, tmp_path):
    def refuse(job):
        raise cli_contract.CliExit(cli_contract.CliError(
            "conflict", "refused", exit_code=cli_contract.EXIT_CONFLICT, http_status=409))

    saved = Saved(monkeypatch, tmp_path, verify=refuse)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 6 and len(saved.verifications) == 1


def test_an_os_not_offered_where_chosen_is_exit_9(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "debian-13", "--profile", "vms", "--where", "bare-metal", "--json")
    assert outcome.exit_code == 9 and error(outcome)["code"] == "os_template_not_ready"


# --- manage ---------------------------------------------------------------------------------------


def _launched(api, monkeypatch, tmp_path, *extra):
    Saved(monkeypatch, tmp_path, policy=POLICY if "cloud" in extra else None)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", *extra, "--json")
    assert outcome.exit_code == 0, outcome.output
    return document(outcome)


def test_ps_get_stop_and_rm(api, monkeypatch, tmp_path):
    bm = _launched(api, monkeypatch, tmp_path)
    cloud = _launched(api, monkeypatch, tmp_path, "--where", "cloud")
    listing = document(run("ps", "--profile", "vms", "--json"))
    assert {item["id"] for item in listing["items"]} == {bm["id"], cloud["id"]}
    got = document(run("get", bm["id"], "--profile", "vms", "--json"))
    assert got["phase"] == "running" and got["trust_file"] == bm["trust_file"]
    stopped = document(run("stop", cloud["id"], "--profile", "vms", "--json"))
    assert stopped["phase"] == "stopped"
    (stop,) = api.headers("/api/v1/traditional-cloud/containers/{deployment_id}/stop")
    uuid.UUID(stop["Idempotency-Key"])
    assert {item["id"] for item in document(run("ps", "--profile", "vms", "--json"))["items"]} == {bm["id"]}
    assert len(document(run("ps", "--all", "--profile", "vms", "--json"))["items"]) == 2
    api.definition_busy = 2
    removed = document(run("rm", bm["id"], "--yes", "--profile", "vms", "--json"))
    assert removed["removed"] is True and removed["phase"] == "deleted"
    assert api.calls().count(("DELETE", "/api/v1/container-definitions/{chute_id}")) == 3


def test_rm_without_yes_and_without_a_terminal_sends_nothing(api, monkeypatch, tmp_path, no_terminal):
    bm = _launched(api, monkeypatch, tmp_path)
    before = len(api.requests)
    outcome = run("rm", bm["id"], "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "confirmation_required"
    assert len(api.requests) == before


def test_start_of_a_container_whose_machine_was_deleted_is_a_conflict(api, monkeypatch, tmp_path):
    bm = _launched(api, monkeypatch, tmp_path)
    assert run("stop", bm["id"], "--profile", "vms").exit_code == 0
    outcome = run("start", bm["id"], "--profile", "vms", "--json")
    assert outcome.exit_code == 6 and error(outcome)["code"] == "not_restartable"


def test_wait_for_stopped_and_an_unknown_container(api, monkeypatch, tmp_path):
    bm = _launched(api, monkeypatch, tmp_path)
    assert run("stop", bm["id"], "--profile", "vms").exit_code == 0
    outcome = run("wait", bm["id"], "--for", "stopped", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and document(outcome)["phase"] == "stopped"
    outcome = run("get", str(uuid.uuid4()), "--profile", "vms", "--json")
    assert outcome.exit_code == 5 and error(outcome)["code"] == "not_found"
    assert run("get", "not-a-uuid", "--profile", "vms", "--json").exit_code == 2


# --- SSH keys, images, endpoints --------------------------------------------------------------------


def test_ssh_keys(api, tmp_path):
    public = tmp_path / "id.pub"
    public.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7test laptop\n")
    added = document(run("ssh-key", "add", "laptop", "--file", str(public), "--profile", "vms", "--json"))
    assert added["kind"] == "ssh_key" and added["name"] == "laptop"
    assert document(run("ssh-key", "list", "--profile", "vms", "--json"))["items"][0]["id"] == added["id"]
    outcome = run("ssh-key", "rm", added["id"], "--yes", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and api.ssh_keys == []


def test_image_import_waits_until_ready(api):
    outcome = run("image", "import", "nginx:1.27", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["state"] == "ready" and result["image_id"] == IMAGE_ID
    (headers,) = api.headers("/api/v1/images")[-1:]
    uuid.UUID(headers["Idempotency-Key"])
    assert document(run("image", "imports", "--profile", "vms", "--json"))["items"][0]["reference"] == "nginx:1.27"


def test_endpoint_list_disable_and_rm(api):
    endpoint = str(uuid.uuid4())
    api.endpoints[endpoint] = {"id": endpoint, "name": "api", "mode": "owner", "state": "enabled"}
    assert document(run("endpoint", "list", "--profile", "vms", "--json"))["items"][0]["id"] == endpoint
    assert run("endpoint", "disable", endpoint, "--profile", "vms").exit_code == 0
    assert api.endpoints[endpoint]["state"] == "disabled"
    assert run("endpoint", "rm", endpoint, "--yes", "--profile", "vms").exit_code == 0
    assert api.endpoints == {}


# --- owner VMs --------------------------------------------------------------------------------------


def test_vm_create_saves_trust_backs_up_launches_and_unlocks(api, monkeypatch, tmp_path):
    from owner_vm_support import OWNER, REVIEW, VM_ID, World
    from chutes.entrypoint import owner_vm as ovm
    from chutes.entrypoint import owner_vm_state as st

    world = World(tmp_path / "world", monkeypatch, backup=False)
    try:
        st.delete(VM_ID)
        api.user = OWNER
        record = {
            "schema": ovm.TRUST_RECORD_SCHEMA, "review_id": REVIEW, "vm_id": VM_ID,
            "reviewed_at": 1792250000.0, "expires_at": 1792250600.0, "owner": OWNER, "backend": "bare-metal",
            "tee_type": "tdx", "selector": dict(world.selector), "release": "s0-2604.1", "os_volume_gb": 20,
            "source": {"type": "seed"}, "ssh_public_key": None, "zone": None,
        }
        original = api.op_vm_review

        def review(args, params, body, headers):
            status, answer = original(args, params, body, headers)
            api.vm_reviews[REVIEW] = {**api.vm_reviews.pop(answer["review_id"]), "review_id": REVIEW, "vm_id": VM_ID}
            record["ssh_public_key"] = body["ssh_public_key"]
            return status, api.vm_reviews[REVIEW]

        api.op_vm_review = review

        def broker(method, path, body, headers):
            assert headers["Authorization"] == "Bearer " + KEY
            if path == "/api/v1/trust":
                return Response(200, {"schema": ovm.TRUST_ANSWER_SCHEMA, "review_id": body["review_id"],
                                      "record": copy.deepcopy(record),
                                      "trust_catalog": world.publisher.envelope(world.catalog_entries)})
            assert path == "/api/v1/trust-saved", path
            assert body["claim_key_set_sha256"]
            return Response(200, {"schema": ovm.TRUST_SAVED_SCHEMA, "review_id": body["review_id"]})

        api.broker = broker
        unlocked = []

        def fake_run(self, rescue=False, accept_reinitialise=False):
            unlocked.append(self.vm_id)
            return ovm.Outcome("unlocked", st.load(VM_ID), {"endpoint": {"host": "h"}})

        monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
        backups = tmp_path / "backups"
        backups.mkdir()
        passphrase = tmp_path / "pass.txt"
        passphrase.write_text("a long passphrase for the test\n")
        outcome = run("vm", "create", "--profile", "vms", "--name", "agent-box", "--backup-dir", str(backups),
                      "--passphrase-file", str(passphrase), "--json")
        assert outcome.exit_code == 0, outcome.output
        result = document(outcome)
        assert result["kind"] == "vm" and result["id"] == VM_ID and result["unlocked"] is True
        assert result["outcome"] == "unlocked" and result["state"] == "running"
        assert "\nIts first unlock prepares the whole new disk. It takes minutes, and it grows with the size.\n" in outcome.stderr
        (backup,) = result["backups"]
        assert backup["kind"] == "vm" and os.path.exists(backup["path"])
        assert st.backup_current(st.load(VM_ID)) and unlocked == [VM_ID]
        (body,) = api.bodies("/api/v1/vms/reviews")
        assert body["backend"] == "bare-metal" and body["release"] == "s0-2604.1" and body["source"] == {"type": "seed"}
        assert body["os_volume_gb"] == 20 and body["ssh_public_key"].startswith("ssh-ed25519 ")
        calls = api.calls()
        assert calls.index(("POST", "/api/v1/trust-saved")) < calls.index(("POST", "/api/v1/vms/reviews/{review_id}/launch"))
    finally:
        world.close()


def test_vm_create_without_a_backup_dir_or_passphrase_source_sends_nothing(api, tmp_path, no_terminal):
    outcome = run("vm", "create", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and api.requests == []
    backups = tmp_path / "b"
    backups.mkdir()
    outcome = run("vm", "create", "--profile", "vms", "--backup-dir", str(backups), "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "input_required" and api.requests == []


@pytest.mark.parametrize("gpus, most", [(None, 512), (1, 1024), (8, 4096)])
def test_the_os_disk_may_be_larger_only_with_gpus(api, tmp_path, gpus, most):
    """A trust file takes no larger one, whatever the site offers."""
    for size in api.offer_gpus().offers["owner_vm"]["gpu"]["sizes"]:
        size["disk_gb"]["max"] = 9999
    backups, passphrase = tmp_path / "backups", tmp_path / "pass.txt"
    backups.mkdir()
    passphrase.write_text("a long passphrase for the test\n")

    def create(gib):
        return run("vm", "create", "--profile", "vms", "--backup-dir", str(backups),
                   "--passphrase-file", str(passphrase), "--os-volume", str(gib), "--json",
                   *(["--gpu", f"h200:{gpus}"] if gpus else []))

    if most < 4096:
        outcome = create(most + 1)
        assert outcome.exit_code == 2 and f"up to {most} GiB" in error(outcome)["message"]
        assert api.bodies("/api/v1/vms/reviews") == []
    create(most)
    (body,) = api.bodies("/api/v1/vms/reviews")
    assert body["os_volume_gb"] == most


def test_a_vm_with_gpus_that_ended_says_why(api):
    """``wait`` ends with it, and does not sit out its time."""
    vm_id = str(uuid.uuid4())
    api.vms[vm_id] = {
        "vm_id": vm_id, "name": "box", "backend": "bare-metal", "tee_type": "tdx", "state": "stopped",
        "failure_code": "vm_gpu_no_capacity", "gpu": {"identifier": "h200", "count": 8},
    }
    outcome = run("vm", "wait", vm_id, "--profile", "vms", "--json")
    assert outcome.exit_code == 1 and error(outcome)["code"] == "vm_gpu_no_capacity"
    assert "No GPU of this size came free within an hour" in error(outcome)["message"]
    outcome = run("vm", "wait", vm_id, "--for", "stopped", "--profile", "vms", "--json")
    assert outcome.exit_code == 0 and document(outcome)["gpu"]["count"] == 8
    outcome = run("vm", "get", vm_id, "--profile", "vms")
    assert outcome.exit_code == 0 and "No GPU of this size came free" in outcome.output


def test_vm_list_and_get_read_the_website(api):
    vm_id = str(uuid.uuid4())
    api.vms[vm_id] = {"vm_id": vm_id, "name": "box", "backend": "bare-metal", "tee_type": "tdx", "state": "running"}
    assert document(run("vm", "list", "--profile", "vms", "--json"))["items"][0]["id"] == vm_id
    assert document(run("vm", "get", vm_id, "--profile", "vms", "--json"))["state"] == "running"


# --- TTL, labels and key budgets ------------------------------------------------------------------


def test_ttl_and_labels_are_refused_before_anything_when_the_site_does_not_take_them(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--ttl", "2h", "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "option_unsupported"
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--label", "run=1", "--json")
    assert outcome.exit_code == 2
    assert not any(path.endswith("/reviews") for _, path in api.calls())
    outcome = run("rm", "--label", "run=1", "--yes", "--profile", "vms", "--json")
    assert outcome.exit_code == 2 and not any(method == "POST" for method, _ in api.calls())


def test_ttl_and_labels_go_with_the_launch_where_the_site_takes_them(api, monkeypatch, tmp_path):
    api.document = with_launch_options(api.document)
    Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--ttl", "2h", "--label", "run=123",
                  "--label", "owner=ci", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["ttl_seconds"] == 7200 and result["labels"] == {"run": "123", "owner": "ci"}
    assert result["ttl"]["phase"] == "scheduled"
    (body,) = api.bodies("/api/v1/containers/reviews/{review_id}/launch")
    assert body == {"ttl_seconds": 7200, "labels": {"run": "123", "owner": "ci"}}
    assert run("container", "create", "ubuntu-24.04", "--profile", "vms", "--ttl", "30s", "--json").exit_code == 2
    assert run("container", "create", "ubuntu-24.04", "--profile", "vms", "--label", "Bad=1", "--json").exit_code == 2


def test_rm_label_removes_only_the_matching_containers(api, monkeypatch, tmp_path):
    api.document = with_launch_options(api.document)
    Saved(monkeypatch, tmp_path)
    tagged = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--label", "run=123", "--json"))
    other = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--label", "run=456", "--json"))
    listing = document(run("ps", "--label", "run=123", "--profile", "vms", "--json"))
    assert [item["id"] for item in listing["items"]] == [tagged["id"]]
    assert {"label": ["run=123"]} in api.params
    removed = document(run("rm", "--label", "run=123", "--yes", "--profile", "vms", "--json"))
    assert removed["id"] == tagged["id"] and removed["removed"] is True
    assert api.containers[other["id"]]["state"] == "running"


def test_login_budget_where_the_site_takes_it(api, monkeypatch, no_terminal):
    monkeypatch.delenv(vms_api.KEY_ENV)
    outcome = run("auth", "login", "--profile", "vms", "--budget", "25", "--json")
    assert outcome.exit_code == 2 and error(outcome)["code"] == "option_unsupported"
    api.document = with_launch_options(api.document)
    monkeypatch.setattr(vms_api, "_documents", {})
    outcome = run("auth", "login", "--profile", "vms", "--budget", "25", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert api.bodies("/api/v1/auth/device")[-1]["budget_usd"] == 25.0


def test_a_spent_key_budget_is_exit_4(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    api.answers.append(("POST", "/api/v1/containers/reviews",
                        Refusal(403, "key_budget_exceeded", "This key's budget is spent.")))
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 4
    failure = error(outcome)
    assert failure["code"] == "key_budget_exceeded" and "budget" in failure["hint"]
    # The refusal also comes before anything is spent (the launch's hour is over the budget).
    assert "is spent" not in failure["hint"] and "another key" in failure["hint"]


# --- the live smoke script ------------------------------------------------------------------------


def test_the_live_smoke_is_opt_in_and_reads_a_key_file(tmp_path, monkeypatch):
    import importlib.util
    from pathlib import Path

    path = Path(cli.__file__).resolve().parents[1] / "scripts" / "live_smoke.py"
    spec = importlib.util.spec_from_file_location("live_smoke", path)
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    key_file = tmp_path / "key"
    key_file.write_text("not a key\n")
    with pytest.raises(SystemExit, match="does not hold a vms API key"):
        smoke.read_key(str(key_file))
    key_file.write_text(KEY + "\n")
    assert smoke.read_key(str(key_file)) == KEY
    monkeypatch.delenv("CHUTES_VMS_LIVE_SMOKE", raising=False)
    monkeypatch.setattr("sys.argv", ["live_smoke.py", "--key-file", str(key_file)])
    assert smoke.main() == 2


# --- the one verification ---------------------------------------------------------------------------


def test_verify_job_checks_the_machine_and_statement_and_pushes_nothing(monkeypatch, tmp_path, attest):
    site = Site(monkeypatch, tmp_path, attest)
    site.write_trust()
    result = vms_verify.verify_job(job=JOB_A, profile="vms", trust_file=str(site.trust_path))
    assert result["verified"] is True and result["runtime_statement"] is True and result["job_id"] == JOB_A
    assert result["trust"] == "Your trust file saved at review"
    assert site.operations() == ["connect", "evidence"]
    assert site.key_pushes() == []  # no key leaves this computer


def test_verify_job_refuses_a_statement_for_another_review_with_exit_10(monkeypatch, tmp_path, attest):
    site = Site(monkeypatch, tmp_path, attest)
    site.review_id = "00000000-0000-4000-8000-000000000000"
    site.write_trust()
    with pytest.raises(cli_contract.CliExit) as caught:
        vms_verify.verify_job(job=JOB_A, profile="vms", trust_file=str(site.trust_path))
    assert caught.value.error.exit_code in (cli_contract.EXIT_VERIFICATION, cli_contract.EXIT_ERROR)
    assert site.key_pushes() == []


# --- the mock is the document -------------------------------------------------------------------------


def test_the_mock_refuses_what_the_document_does_not_name(api):
    session = api.session()()
    with pytest.raises(AssertionError, match="not an operation"):
        session.request("GET", "https://vms.chutes.ai/api/v1/containers/reviews/x/status", headers={})
    with pytest.raises(AssertionError, match="fields the API refuses"):
        session.request("POST", "https://vms.chutes.ai/api/v1/ssh-keys",
                        json={"name": "k", "public_key": "ssh-ed25519 AAAA", "extra": 1},
                        headers={"Authorization": "Bearer " + KEY})


def test_every_route_the_client_names_is_in_the_document():
    """The client's own /api/v1 paths, read from its source, are operations of the live document."""
    import re as regex
    from pathlib import Path

    from vms_api_support import OPERATIONS

    sources = "".join(
        (Path(cli.__file__).parent / name).read_text()
        for name in ("vms_api.py", "entrypoint/vms_account.py", "entrypoint/vms_containers.py",
                     "entrypoint/vms_resources.py", "entrypoint/vms_vms.py", "entrypoint/website_auth.py")
    )
    named = set(regex.findall(r'"(?:GET|POST|DELETE)",\s*f?"(/[a-z][^"]*)"', sources))
    assert named
    # The document itself is served at /api/v1/openapi.json (outside its own operations).
    for path in named - {"/openapi.json"}:
        # An action names one of the document's literal paths (disable, enable) or its {action}.
        concrete = "/api/v1" + regex.sub(r"\{[^}]+\}", "x", path.replace("{action}", "disable"))
        assert any(pattern.match(concrete) for _, _, pattern, _, _ in OPERATIONS), path


# --- an owner-held volume: vms run sends its key ------------------------------------------------------

VOLUME = "6dbfaccc-0d2b-4b8f-9c9d-5e0d1c2b3a4f"


def _phrase():
    from chutes.entrypoint import owner_phrase, volume_keys

    _entropy, words = owner_phrase.generate()
    phrase = " ".join(words)
    return phrase, volume_keys.phrase_check(VOLUME, phrase)[1]


def _volume_view(custody="owner", key_check=None):
    from chutes.entrypoint import volume_broker as broker

    view = {"id": VOLUME, "name": "data-1", "location": "gcp", "zone": "us-central1-a", "size_gb": 20,
            "state": "available", "created_at": "2026-12-14T00:00:00Z", "attached": None, "actions": ["delete"],
            "custody": custody, "key_set": key_check is not None, "key_check": key_check}
    return broker.validate_volume(view, "get")


class WaitingVolume:
    """The launched Traditional Cloud container waits for its volume key (``job.volume_key``) until
    ``unlock`` is called: the site lists the wait (``volumes/awaiting``), and the machine starts once
    the key is in."""

    def __init__(self, api, monkeypatch, view):
        from chutes.entrypoint import volume_broker as broker
        from chutes.entrypoint import volume_unlock

        self.api, self.sent = api, []
        api.reads_until_running = 10_000
        monkeypatch.setattr(broker, "get", lambda profile, volume_id: view)
        launch = api.op_container_launch

        def launched(*args):
            answer = launch(*args)
            for item in api.gcp.values():
                item["job"].setdefault("volume_key", {"state": "awaiting", "since": "2026-12-14T09:00:00Z",
                                                      "deadline": None, "ssh": False, "key_set": True})
            return answer

        monkeypatch.setattr(api, "op_container_launch", launched)

        def awaiting(profile):
            return [{"workload_id": item["job"]["id"], "runtime": "job", "name": None, "volume_id": VOLUME,
                     "volume_name": "data-1", "key_set": True, "deadline": None, "ssh": False}
                    for item in api.gcp.values() if item["job"].get("volume_key")], 0

        def unlock(profile, item, *, trust_file=None, phrase=None, **kwargs):
            self.sent.append((item["workload_id"], trust_file, phrase))
            for entry in api.gcp.values():
                entry["job"].pop("volume_key", None)
            api.reads_until_running = 0
            return "delivered"

        monkeypatch.setattr(broker, "awaiting", awaiting)
        monkeypatch.setattr(volume_unlock, "unlock", unlock)


def _run_on_volume(*extra):
    return run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud", "--egress",
               "--volume", VOLUME, *extra, "--json")


def test_run_on_an_owner_held_volume_sends_the_kept_phrase_then_verifies(api, monkeypatch, tmp_path):
    from chutes.entrypoint import volume_keys

    saved = Saved(monkeypatch, tmp_path, policy=POLICY)
    phrase, check = _phrase()
    volume_keys.store("vms", VOLUME, phrase)
    waiting = WaitingVolume(api, monkeypatch, _volume_view(key_check=check))
    outcome = _run_on_volume()
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["verified"] is True and result["phase"] == "running" and result["waiting"] is None
    assert waiting.sent == [(result["job_id"], result["trust_file"], phrase)]
    assert result["volume_key"] == {"volume_id": VOLUME, "sent_by": "vms run", "outcome": "delivered"}
    assert saved.verifications == [(result["job_id"], result["trust_file"])]
    assert "waiting for volume key" in outcome.stderr and phrase not in outcome.output


def test_run_takes_the_phrase_from_a_file_for_this_launch_only(api, monkeypatch, tmp_path):
    from chutes.entrypoint import volume_keys

    Saved(monkeypatch, tmp_path, policy=POLICY)
    phrase, check = _phrase()
    waiting = WaitingVolume(api, monkeypatch, _volume_view(key_check=check))
    source = tmp_path / "phrase.txt"
    source.write_text(phrase + "\n")
    outcome = _run_on_volume("--volume-phrase-file", str(source))
    assert outcome.exit_code == 0, outcome.output
    assert [sent[2] for sent in waiting.sent] == [phrase]
    assert volume_keys.load("vms", VOLUME) is None


@pytest.mark.parametrize(
    "case, exit_code, code",
    [("not-held", 2, "volume_key_not_held"), ("wrong-file", 2, "volume_phrase_mismatch"),
     ("unset", 6, "volume_key_unset"), ("chutes-managed", 2, "usage_error")],
)
def test_a_volume_launch_vms_run_cannot_unlock_sends_nothing(api, monkeypatch, tmp_path, case, exit_code, code):
    Saved(monkeypatch, tmp_path, policy=POLICY)
    phrase, check = _phrase()
    other, _ = _phrase()
    view = {"unset": _volume_view(), "chutes-managed": _volume_view(custody="chutes_escrow")}.get(
        case, _volume_view(key_check=check)
    )
    WaitingVolume(api, monkeypatch, view)
    extra = []
    if case in ("wrong-file", "chutes-managed"):
        source = tmp_path / "phrase.txt"
        source.write_text(other if case == "wrong-file" else phrase)
        extra = ["--volume-phrase-file", str(source)]
    outcome = _run_on_volume(*extra)
    assert outcome.exit_code == exit_code, outcome.output
    assert error(outcome)["code"] == code
    assert not any(path.endswith("/reviews") for _, path in api.calls())


def test_run_no_wait_on_a_volume_without_its_phrase_here_launches_and_names_the_unlock(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path, policy=POLICY)
    _phrase_text, check = _phrase()
    waiting = WaitingVolume(api, monkeypatch, _volume_view(key_check=check))
    outcome = _run_on_volume("--no-wait")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    assert result["volume_key"] == {"volume_id": VOLUME, "sent_by": None} and waiting.sent == []
    assert f"vms container unlock {result['job_id']}" in outcome.stderr


def test_get_ps_and_json_say_a_container_waits_for_its_volume_key(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path, policy=POLICY)
    _phrase_text, check = _phrase()
    WaitingVolume(api, monkeypatch, _volume_view(key_check=check))
    launched = document(_run_on_volume("--no-wait"))
    got = run("get", launched["id"], "--profile", "vms", "--json")
    waits = document(got)["waiting"]
    assert waits["for"] == "volume_key" and waits["text"] == "waiting for volume key"
    assert waits["since"] == "2026-12-14T09:00:00Z" and document(got)["phase"] == "starting"
    text = run("get", launched["id"], "--profile", "vms")
    assert text.stdout.splitlines()[0].endswith("waiting for volume key")
    listing = document(run("ps", "--profile", "vms", "--json"))
    assert listing["items"][0]["waiting"]["for"] == "volume_key"
    assert "waiting for volume key" in run("ps", "--profile", "vms").stdout


def test_the_waiting_view_names_an_approval_and_an_image_key_and_nothing_once_running():
    approval = {"id": "a", "state": "running", "connect": None,
                "job": {"id": "j", "volume_key": {"state": "awaiting_approval",
                                                  "approval_command": "chutes volume approve data-1 --image sha256:x"}}}
    view = vms_containers.view(approval, "gcp")
    assert view["waiting"]["for"] == "volume_approval" and view["waiting"]["command"].startswith("chutes volume approve")
    image = {"id": "b", "state": "pending", "image_key": {"state": "awaiting", "since": 1.0, "deadline": 2.0}}
    assert vms_containers.view(image, "job")["waiting"]["text"] == "waiting for image key"
    running = {"id": "b", "state": "running", "image_key": {"state": "awaiting"}}
    assert vms_containers.view(running, "job")["waiting"] is None
    applied = {"id": "a", "state": "running", "connect": None, "job": {"id": "j", "volume_key": {"state": "applied"}}}
    assert vms_containers.view(applied, "gcp")["waiting"] is None


def test_the_view_names_the_gpus_of_a_container_on_a_gpu_machine():
    raw = {"id": "b", "state": "running", "gpu": {"model": "NVIDIA H200", "count": 8, "other": 1}}
    assert vms_containers.view(raw, "job")["gpu"] == {"model": "NVIDIA H200", "count": 8}
    assert "gpu" not in vms_containers.view({"id": "b", "state": "running", "gpu": None}, "job")


# --- Easy connect from vms run ------------------------------------------------------------------------


def test_run_easy_connect_names_the_saved_key_and_waits_for_chutes_trust_file(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    key = {"id": str(uuid.uuid4()), "name": "laptop", "public_key": "ssh-ed25519 AAAA laptop",
           "fingerprint": "SHA256:test", "algorithm": "ssh-ed25519", "created_at": 1.0}
    api.ssh_keys.append(key)
    for _ in range(2):
        api.answers.append(("POST", "/api/v1/containers/reviews/{review_id}/launch",
                            Refusal(409, "trust_file_not_saved", "Chutes hasn't saved this review's trust file yet.")))
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--easy-connect", "laptop", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = document(outcome)
    (body,) = api.bodies("/api/v1/containers/reviews")
    assert body["easy_connect_ssh_key_id"] == key["id"]
    launches = api.headers("/api/v1/containers/reviews/{review_id}/launch")
    assert len(launches) == 3 and {headers["Idempotency-Key"] for headers in launches} == {result["review_id"]}
    assert result["easy_connect"]["ssh_key_name"] == "laptop"
    assert result["easy_connect"]["host"] == f"{result['job_id']}.ssh.chutes.ai"
    assert "Waiting for Chutes to save the review's trust file" in outcome.stderr
    by_id = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--easy-connect", key["id"], "--json")
    assert by_id.exit_code == 0, by_id.output


def test_run_easy_connect_with_an_unknown_key_reviews_nothing(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--easy-connect", "nope", "--json")
    assert outcome.exit_code == 5 and error(outcome)["code"] == "ssh_key_not_found"
    assert not any(path.endswith("/reviews") for _, path in api.calls())


def test_a_launch_refusal_other_than_the_gateways_save_is_not_sent_again(api, monkeypatch, tmp_path):
    Saved(monkeypatch, tmp_path)
    api.ssh_keys.append({"id": str(uuid.uuid4()), "name": "laptop", "public_key": "ssh-ed25519 AAAA",
                         "fingerprint": "SHA256:test", "algorithm": "ssh-ed25519", "created_at": 1.0})
    api.answers.append(("POST", "/api/v1/containers/reviews/{review_id}/launch",
                        Refusal(409, "trust_file_not_saved", "Not saved yet.")))
    outcome = run("container", "create", "ubuntu-24.04", "--profile", "vms", "--json")
    assert outcome.exit_code == 6 and error(outcome)["code"] == "trust_file_not_saved"
    assert len(api.headers("/api/v1/containers/reviews/{review_id}/launch")) == 1


# --- containers a TTL ended ------------------------------------------------------------------------------


def test_rm_and_ps_all_label_include_containers_that_ended(api, monkeypatch, tmp_path):
    """The site's label filter leaves out ended containers, which stay listed (with their labels)
    until removed: a TTL's end stops the machine and keeps the definition."""
    api.document = with_launch_options(api.document)
    Saved(monkeypatch, tmp_path, policy=POLICY)
    ended = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--where", "cloud",
                         "--label", "run=123", "--json"))
    live = document(run("container", "create", "ubuntu-24.04", "--profile", "vms", "--label", "run=123", "--json"))
    api.gcp[ended["id"]].update(state="retired", desired_state="stopped", end_reason="ttl", connect=None, actions=[])
    filtered = api.op_gcp_containers

    def site_filter(args, params, body, headers):
        status, answer = filtered(args, params, body, headers)
        if params.get("label"):
            answer["items"] = [item for item in answer["items"] if item["state"] not in ("retired", "cancelled", "refused")]
        return status, answer

    monkeypatch.setattr(api, "op_gcp_containers", site_filter)
    assert [item["id"] for item in document(run("ps", "--label", "run=123", "--profile", "vms", "--json"))["items"]] == [live["id"]]
    every = document(run("ps", "--all", "--label", "run=123", "--profile", "vms", "--json"))["items"]
    assert {item["id"]: item["phase"] for item in every} == {live["id"]: "running", ended["id"]: "stopped"}
    removed = document(run("rm", "--label", "run=123", "--yes", "--profile", "vms", "--json"))
    assert {item["id"] for item in removed["items"]} == {live["id"], ended["id"]}
    assert all(item["removed"] for item in removed["items"])
