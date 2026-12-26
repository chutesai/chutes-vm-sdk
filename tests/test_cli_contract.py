"""The command line's agent contract (``chutes.cli_contract``): ``--json`` prints one result
document on standard output (text for people goes to standard error), a failure prints one error
object as the last line of standard error, and the exit code says what kind of failure it was."""

import json
import uuid

import pytest
import requests
import typer
from typer.testing import CliRunner

from chutes import cli, cli_contract
from chutes.entrypoint import owner_trust, website_auth as auth
from chutes.entrypoint.confidential import PlacementMismatch
from chutes.util import rate_limit
from owner_vm_support import TOKEN, pair
from runtime_statement_support import FakeResponse, fake_session

VOLUME_ID = "5f1c2d3e-4b5a-4c6d-8e7f-901234567890"


def _volume(name="data-1"):
    return {
        "id": VOLUME_ID,
        "name": name,
        "location": "gcp",
        "zone": "us-central1-a",
        "size_gb": 20,
        "state": "available",
        "created_at": "2026-10-21T22:00:00Z",
        "attached": None,
        "actions": ["delete"],
    }


class Website:
    """The website's container-volume routes; ``answers`` is a queue of (status, code, headers)
    refusals answered before the normal answer."""

    def __init__(self):
        self.requests = []
        self.answers = []

    def handle(self, url, body, headers):
        prefix = auth.SITES["vms"] + "/api/compute/cli/volumes/"
        assert url.startswith(prefix), url
        assert headers["Authorization"] == "Bearer " + TOKEN
        operation = url[len(prefix):]
        self.requests.append(operation)
        if self.answers:
            status, code, extra = self.answers.pop(0)
            headers = {"X-Compute-Problem": code} if code else {}
            headers.update(extra or {})
            return FakeResponse(status, {"detail": "refused"}, headers)
        if operation == "list":
            return FakeResponse(200, {"enabled": True, "reason": None, "items": [_volume()]})
        if operation == "get":
            return FakeResponse(200, _volume())
        raise AssertionError(operation)


@pytest.fixture
def website(monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    site = Website()

    class Session(fake_session(None)):
        def post(self, url, json=None, headers=None, **kwargs):
            return site.handle(url, json, headers)

    monkeypatch.setattr(auth.requests, "Session", Session)
    return site


def _run(*arguments, env=None):
    return CliRunner().invoke(cli.app, list(arguments), env=env)


def _document(outcome):
    lines = outcome.stdout.splitlines()
    assert len(lines) == 1, outcome.stdout
    return json.loads(lines[0])


def _error(outcome):
    assert outcome.stdout == ""
    return json.loads(outcome.stderr.splitlines()[-1])


# --- success documents ------------------------------------------------------------------------


def test_json_prints_one_result_document_and_text_on_stderr(website):
    outcome = _run("volume", "list", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    document = _document(outcome)
    assert document["schema"] == cli_contract.SCHEMA
    assert document["ok"] is True
    assert document["command"] == "volume list"
    assert document["kind"] == "volume_list" and document["id"] is None
    (item,) = document["items"]
    assert item["kind"] == "volume" and item["id"] == VOLUME_ID and item["name"] == "data-1"
    assert VOLUME_ID in outcome.stderr  # the line for people


@pytest.mark.parametrize(
    "arguments,env",
    [
        (["--json", "volume", "get", VOLUME_ID, "--profile", "vms"], None),
        (["volume", "--json", "get", VOLUME_ID, "--profile", "vms"], None),
        (["volume", "get", VOLUME_ID, "--profile", "vms"], {"CHUTES_VMS_OUTPUT": "json"}),
    ],
)
def test_json_is_taken_anywhere_before_the_command_ends_or_from_the_environment(
    website, arguments, env
):
    outcome = _run(*arguments, env=env)
    assert outcome.exit_code == 0, outcome.output
    document = _document(outcome)
    assert document["command"] == "volume get"
    assert document["kind"] == "volume" and document["id"] == VOLUME_ID


def test_without_json_the_output_is_text(website):
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms")
    assert outcome.exit_code == 0
    assert outcome.stdout.startswith(f"Volume data-1 ({VOLUME_ID})")
    assert "{" not in outcome.stdout


def test_a_command_without_its_own_result_still_prints_a_success_document(monkeypatch, tmp_path):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms"})
    outcome = _run("trust", "--help", "--json")
    assert outcome.exit_code == 0
    document = _document(outcome)
    assert document == {
        "schema": cli_contract.SCHEMA, "ok": True, "command": "trust", "kind": "trust", "id": None,
    }


def test_every_command_takes_json():
    root = typer.main.get_command(cli.app)

    def walk(command, path):
        assert any("--json" in getattr(param, "opts", ()) for param in command.params), path
        for name, sub in getattr(command, "commands", {}).items():
            walk(sub, path + [name])

    walk(root, ["chutes"])


# --- errors and exit codes --------------------------------------------------------------------


def test_a_website_refusal_is_one_error_object_with_its_status_and_code(website):
    website.answers.append((404, "volume_not_found", None))
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_NOT_FOUND == 5
    error = _error(outcome)
    assert error["schema"] == cli_contract.SCHEMA and error["ok"] is False
    assert error["command"] == "volume get"
    assert error["error"]["code"] == "volume_not_found"
    assert error["error"]["http_status"] == 404
    assert error["error"]["exit_code"] == 5
    assert error["error"]["retryable"] is False
    assert set(error["error"]) == {
        "code", "message", "retryable", "http_status", "exit_code", "retry_after", "hint",
        "request_id", "details",
    }


def test_the_same_refusal_without_json_prints_text_with_the_same_exit_code(website):
    website.answers.append((404, "volume_not_found", None))
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms")
    assert outcome.exit_code == 5
    assert outcome.stdout == ""
    assert outcome.stderr.strip() and "{" not in outcome.stderr


def test_not_signed_in_is_exit_3_with_a_hint(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    outcome = _run("volume", "list", "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_AUTH == 3
    error = _error(outcome)["error"]
    assert error["code"] == "not_signed_in"
    assert "vms auth login" in error["message"] and error["hint"]


@pytest.mark.parametrize("message, hint, later, shown", [
    ("It failed.", "Do this.", None, "It failed.\nDo this.\n"),
    ("It failed.", None, None, "It failed.\n"),
    # Said once.
    ("Not signed in: run vms auth login.", cli_contract._HINTS[cli_contract.EXIT_AUTH], None, "Not signed in: run vms auth login.\n"),
    # Not the general advice to run it again.
    ("Unavailable.", cli_contract._HINTS[cli_contract.EXIT_PLATFORM], None, "Unavailable.\n"),
    # As the error stands when the command ends.
    ("It failed.", "Run it again.", "It is there: look at it.", "It failed.\nIt is there: look at it.\n"),
])
def test_a_terminal_shows_the_hint_once_at_the_commands_end(capsys, message, hint, later, shown):
    def command(arguments):
        try:
            cli_contract.fail(cli_contract.CliError("refused", message, hint=hint))
        except cli_contract.CliExit as exc:
            exc.error.hint = later or exc.error.hint
            return exc.exit_code

    assert cli_contract.run(command, [], False) == 1
    assert capsys.readouterr().err == shown


def test_a_failure_that_the_command_got_over_leaves_no_hint(capsys):
    def command(arguments):
        with pytest.raises(cli_contract.CliExit):
            cli_contract.fail(cli_contract.CliError("refused", "It failed.", hint="Do this."))
        return 0

    assert cli_contract.run(command, [], False) == 0
    assert "Do this." not in capsys.readouterr().err


def test_a_conflict_is_exit_6(website):
    website.answers.append((409, "volume_in_use", None))
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == 6
    assert _error(outcome)["error"]["code"] == "volume_in_use"


def test_a_platform_error_is_exit_12_and_retryable(website):
    website.answers.append((503, None, None))
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_PLATFORM == 12
    error = _error(outcome)["error"]
    assert error["retryable"] is True and error["http_status"] == 503


def test_a_rate_limit_is_retried_then_exit_11(website, monkeypatch):
    sleeps = []
    monkeypatch.setenv(rate_limit.WAIT_ENV, "60")
    monkeypatch.setattr(rate_limit, "_sleep", sleeps.append)
    website.answers.extend([(429, "account_rate_limited", {"Retry-After": "2"})] * 5)
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_RATE_LIMITED == 11
    assert website.requests == ["get"] * rate_limit.MAX_ATTEMPTS
    assert sleeps == [2.0] * (rate_limit.MAX_ATTEMPTS - 1)
    error = _error(outcome)["error"]
    assert error["code"] == "account_rate_limited"
    assert error["retryable"] is True and error["retry_after"] == 2


def test_a_rate_limited_read_succeeds_on_a_later_try(website, monkeypatch):
    sleeps = []
    monkeypatch.setenv(rate_limit.WAIT_ENV, "60")
    monkeypatch.setattr(rate_limit, "_sleep", sleeps.append)
    website.answers.append((429, None, {"Retry-After": "3"}))
    outcome = _run("volume", "get", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert website.requests == ["get", "get"] and sleeps == [3.0]
    assert "rate limited (HTTP 429); trying again in 3 s" in outcome.stderr


def test_a_usage_error_is_exit_2_and_an_error_object(website):
    outcome = _run("volume", "list", "--no-such-flag", "--json")
    assert outcome.exit_code == cli_contract.EXIT_USAGE == 2
    error = _error(outcome)["error"]
    assert error["code"] == "usage_error" and "--no-such-flag" in error["message"]


def test_an_unknown_profile_is_a_usage_error(website):
    outcome = _run("volume", "list", "--profile", "other", "--json")
    assert outcome.exit_code == 2
    assert _error(outcome)["error"]["code"] == "usage_error"


@pytest.mark.parametrize(
    "status,expected",
    [
        (400, 2), (401, 3), (402, 7), (403, 4), (404, 5), (409, 6), (410, 5), (422, 2),
        (429, 11), (500, 12), (502, 12), (503, 12), (504, 12), (418, 1),
    ],
)
def test_http_statuses_map_to_exit_codes(status, expected):
    refusal = auth.BrokerRefusal("volumes/get", status, None)
    error = cli_contract.classify(refusal)
    assert error.exit_code == expected
    assert error.http_status == status
    assert error.retryable is (expected in (11, 12))


@pytest.mark.parametrize(
    "exc,code,expected",
    [
        (auth.SessionMissing("The CLI session ended."), "not_signed_in", 3),
        (owner_trust.TrustFileRefusal("trust_file_required", "x"), "trust_file_required", 2),
        (auth.ProfileError("Unknown profile."), "usage_error", 2),
        (PlacementMismatch("another placement"), "verification_failed", 10),
        (requests.ConnectionError("down"), "network_error", 12),
        (FileNotFoundError(2, "No such file"), "file_not_found", 2),
        (ValueError("refused"), "refused", 1),
        (typer.BadParameter("bad"), "usage_error", 2),
        (auth.RuntimeEvidenceUnavailable("HTTP 429", None, 429, 30), "http_429", 11),
        (auth.RuntimeEvidenceUnavailable("the website did not answer", "site_unreachable"),
         "site_unreachable", 12),
        (auth.BrokerRefusal("owner-vm", 429, "owner_vm_rate_limited", 7), "owner_vm_rate_limited", 11),
    ],
)
def test_refusals_map_to_codes_and_exit_codes(exc, code, expected):
    error = cli_contract.classify(exc)
    assert (error.code, error.exit_code) == (code, expected)


@pytest.mark.parametrize("code", ["operator_cloud_owner_vm_not_stopped", "vm_not_stopped"])
def test_a_vm_delete_refused_while_running_says_to_stop_it_first(code):
    error = cli_contract.classify(auth.BrokerRefusal("owner-vm", 409, code))
    assert (error.code, error.exit_code) == (code, 6)
    assert "vms vm stop" in error.hint
    assert "stop it first" in error.message


def test_an_unlock_over_ssh_reviews_trust_save_says_chutes_saves_it():
    error = cli_contract.classify(auth.TrustBrokerRefusal("trust", 409, "trust_saved_by_chutes"))
    assert error.code == "trust_saved_by_chutes" and error.exit_code == 6
    assert "unlocks over SSH" in error.message


def test_a_volume_without_egress_names_the_flag():
    error = cli_contract.classify(auth.BrokerRefusal("containers", 422, "volume_egress_required"))
    assert "--egress" in error.hint


def test_a_retry_after_is_kept_in_the_error():
    error = cli_contract.classify(auth.RuntimeEvidenceUnavailable("HTTP 429", None, 429, 30))
    assert error.retry_after == 30 and error.retryable is True


def test_every_exit_code_is_documented():
    assert sorted(cli_contract.EXIT_CODES) == list(range(13))


def test_a_refusal_printed_with_markup_is_the_error_message():
    console = cli_contract.recording_console(stderr=True)
    session = cli_contract._Session(json=True)
    token = cli_contract._session.set(session)
    try:
        console.print("[red]the attested key differs; refusing to connect[/red]")
        exit_ = cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed")
    finally:
        cli_contract._session.reset(token)
    assert exit_.exit_code == 10
    assert exit_.error.message == "the attested key differs; refusing to connect"
    assert session.error is exit_.error


def test_an_internal_error_with_json_is_an_error_object(monkeypatch, website):
    def broken(*args, **kwargs):
        raise KeyError("boom")

    monkeypatch.setattr("chutes.entrypoint.volume_broker.list_volumes", broken)
    outcome = _run("volume", "list", "--profile", "vms", "--json")
    assert outcome.exit_code == 1
    assert _error(outcome)["error"]["code"] == "internal_error"


def test_a_uuid_helper_document_is_json_serializable():
    session = cli_contract._Session(json=True, command="x")
    session.result = {"kind": "x", "id": str(uuid.uuid4()), "tuple": (1, 2), "raw": b"ok"}
    import io

    out = io.StringIO()
    cli_contract._write(out, session.result)
    value = json.loads(out.getvalue())
    assert value["tuple"] == [1, 2] and value["raw"] == "ok"


def test_ssh_with_json_needs_a_command_and_stops_before_any_request(monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(auth.requests, "Session", lambda: pytest.fail("no request"))
    outcome = _run("ssh", "--job", str(uuid.uuid4()), "--profile", "vms", "--json")
    assert outcome.exit_code == 2
    error = _error(outcome)["error"]
    assert error["code"] == "usage_error" and "--command" in error["message"]


def test_a_result_never_overwrites_the_envelope(monkeypatch):
    import io
    import sys

    monkeypatch.setattr(sys, "stdout", sys.stdout)  # _finish restores the saved stream into it
    session = cli_contract._Session(json=True, command="trust show")
    session.result = {"kind": "trust_file", "id": "j", "schema": "other", "ok": False}
    session.stdout = io.StringIO()
    token = cli_contract._session.set(session)
    try:
        cli_contract._finish(session, 0)
    finally:
        cli_contract._session.reset(token)
    document = json.loads(session.stdout.getvalue())
    assert document["schema"] == cli_contract.SCHEMA and document["ok"] is True


def test_the_serial_number_warning_of_a_gcp_snp_check_is_not_shown():
    """cryptography's warning at each load of the GCP SEV-SNP certificate table's certificate whose
    serial number is not positive (both of its wordings); every other warning still shows."""
    import warnings

    from cryptography.utils import CryptographyDeprecationWarning

    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        cli.quiet_known_warnings()
        for text in (
            "Parsed a serial number which wasn't positive (i.e., it was negative or zero), which is "
            "disallowed by RFC 5280. Loading this certificate will cause an exception in a future "
            "release of cryptography.",
            "Parsed a negative serial number, which is disallowed by RFC 5280. Loading this certificate "
            "will cause an exception in the next release of cryptography.",
        ):
            warnings.warn(text, CryptographyDeprecationWarning)
        warnings.warn("another deprecation", CryptographyDeprecationWarning)
    assert [str(item.message) for item in seen] == ["another deprecation"]


def test_a_reader_that_closes_the_pipe_early_gets_no_traceback():
    """``vms ps --json | head -c 100``: the document is longer than the pipe holds."""
    import os
    import subprocess
    import sys

    script = "from chutes import cli_contract as c; import sys; c._write(sys.stdout, {'items': ['x' * 100] * 20000})"
    process = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ))
    assert process.stdout.read(10) == b'{"items":['
    process.stdout.close()
    assert process.wait(timeout=60) == 0 and process.stderr.read() == b""
