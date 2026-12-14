"""No prompt blocks a command given its input: a confirmation takes ``--yes`` or
``CHUTES_VMS_YES=1``, a passphrase or phrase a file or file descriptor, a new phrase
``--phrase-out``. Without a terminal and without that input the command stops at once with exit 2
and names the flag, before anything is sent or changed."""

import json
import os
import stat
import uuid

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract
from chutes.entrypoint import website_auth as auth
from owner_vm_support import pair
from runtime_statement_support import FakeResponse, fake_session

VOLUME_ID = "5f1c2d3e-4b5a-4c6d-8e7f-901234567890"
ENDPOINT_ID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
KEY_ID = "ab" * 16
PHRASE_WORDS = ["abandon"] * 23 + ["art"]


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)


@pytest.fixture
def website(monkeypatch, tmp_path):
    """Every website CLI request is recorded and answered by ``answer(operation, body)``."""
    pair(monkeypatch, tmp_path)
    site = {"requests": [], "answer": None}

    class Session(fake_session(None)):
        def post(self, url, json=None, headers=None, **kwargs):
            operation = url.split("/api/compute/cli/", 1)[1]
            site["requests"].append(operation)
            return site["answer"](operation, json)

        def request(self, method, url, json=None, headers=None, **kwargs):
            return self.post(url, json=json, headers=headers)

    monkeypatch.setattr(auth.requests, "Session", Session)
    return site


def _run(*arguments, env=None, input=None):
    return CliRunner().invoke(cli.app, list(arguments), env=env, input=input)


def _error(outcome):
    return json.loads(outcome.stderr.splitlines()[-1])["error"]


def _volume(state="deleting"):
    return {
        "id": VOLUME_ID, "name": "data-1", "location": "gcp", "zone": "us-central1-a",
        "size_gb": 20, "state": state, "created_at": "2026-10-21T22:00:00Z", "attached": None,
        "actions": [],
    }


# --- confirmations ----------------------------------------------------------------------------


def test_a_destructive_command_without_a_terminal_needs_yes_and_sends_nothing(website, no_terminal):
    outcome = _run("volume", "delete", VOLUME_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_USAGE
    error = _error(outcome)
    assert error["code"] == "confirmation_required" and "--yes" in error["message"]
    assert website["requests"] == []


@pytest.mark.parametrize("how", ["flag", "environment"])
def test_yes_or_its_environment_variable_skips_the_confirmation(website, no_terminal, how):
    website["answer"] = lambda operation, body: FakeResponse(200, _volume())
    arguments = ["volume", "delete", VOLUME_ID, "--profile", "vms", "--json"]
    env = None
    if how == "flag":
        arguments.append("--yes")
    else:
        env = {cli_contract.YES_ENV: "1"}
    outcome = _run(*arguments, env=env)
    assert outcome.exit_code == 0, outcome.output
    assert website["requests"] == ["volumes/delete"]
    assert json.loads(outcome.stdout)["kind"] == "volume"


def test_volume_delete_takes_the_volumes_name(website, no_terminal):
    def answer(operation, body):
        if operation == "volumes/list":
            return FakeResponse(200, {"enabled": True, "reason": None,
                                      "items": [_volume("available"), {**_volume("available"), "id": str(uuid.uuid4()), "name": "data-2"}]})
        assert operation == "volumes/delete" and body == {"volume_id": VOLUME_ID}
        return FakeResponse(200, _volume())

    website["answer"] = answer
    outcome = _run("volume", "delete", "data-1", "--yes", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert website["requests"] == ["volumes/list", "volumes/delete"]
    missing = _run("volume", "delete", "data-9", "--yes", "--profile", "vms", "--json")
    assert missing.exit_code == cli_contract.EXIT_NOT_FOUND and _error(missing)["code"] == "volume_not_found"


def test_a_terminal_still_asks(website):
    website["answer"] = lambda operation, body: FakeResponse(200, _volume("available"))
    outcome = _run("volume", "delete", VOLUME_ID, "--profile", "vms", input="other\n")
    assert outcome.exit_code == 1
    assert "Type the volume's name" in outcome.output
    assert website["requests"] == ["volumes/get"]


def test_revoking_an_endpoint_key_needs_yes_without_a_terminal(website, no_terminal):
    outcome = _run("endpoint", "keys", "revoke", ENDPOINT_ID, KEY_ID, "--profile", "vms", "--json")
    assert outcome.exit_code == 2
    assert _error(outcome)["code"] == "confirmation_required"
    assert website["requests"] == []


def test_revoking_an_endpoint_key_with_yes(website, no_terminal):
    website["answer"] = lambda operation, body: FakeResponse(200, {"revoked": True})
    outcome = _run(
        "endpoint", "keys", "revoke", ENDPOINT_ID, KEY_ID, "--profile", "vms", "--yes", "--json"
    )
    assert outcome.exit_code == 0, outcome.output
    assert website["requests"] == ["endpoints/keys-revoke"]
    document = json.loads(outcome.stdout)
    assert document["kind"] == "endpoint_key" and document["id"] == KEY_ID and document["revoked"]


@pytest.mark.parametrize(
    "arguments",
    [
        ["vm", "delete", str(uuid.uuid4())],
        ["vm", "revoke", str(uuid.uuid4())],
        ["vm", "image", "delete", str(uuid.uuid4()), "--profile", "vms"],
        ["vm", "volume", "delete", str(uuid.uuid4()), "--profile", "vms"],
        ["image", "delete", str(uuid.uuid4()), "--profile", "vms"],
        ["endpoint", "vm", "delete", ENDPOINT_ID, "--profile", "vms"],
        ["endpoint", "vm", "image", "delete", str(uuid.uuid4()), "--profile", "vms"],
    ],
)
def test_every_delete_needs_yes_without_a_terminal(website, no_terminal, arguments, monkeypatch):
    from chutes.entrypoint import vm

    monkeypatch.setattr(vm, "request", lambda *a, **k: pytest.fail("no request before --yes"))
    outcome = _run(*arguments, "--json")
    assert outcome.exit_code == 2, outcome.output
    assert _error(outcome)["code"] == "confirmation_required"
    assert website["requests"] == []


# --- secrets from files and descriptors -------------------------------------------------------


def test_a_secret_comes_from_a_file_without_its_trailing_newline(tmp_path, no_terminal):
    path = tmp_path / "pass"
    path.write_text("correct horse battery staple\n")
    assert cli_contract.secret("Backup passphrase", file=str(path)) == "correct horse battery staple"


def test_a_secret_comes_from_a_file_descriptor(no_terminal):
    read, write = os.pipe()
    os.write(write, b"from-a-pipe\r\n")
    os.close(write)
    try:
        assert cli_contract.secret("Backup passphrase", fd=read) == "from-a-pipe"
    finally:
        os.close(read)


def test_a_secret_comes_from_standard_input(no_terminal, monkeypatch):
    import io
    import sys

    class Stdin(io.TextIOWrapper):
        pass

    monkeypatch.setattr(sys, "stdin", Stdin(io.BytesIO(b"via-stdin\n")))
    assert cli_contract.secret("Backup passphrase", file="-") == "via-stdin"


def test_a_missing_secret_without_a_terminal_stops_with_input_required(no_terminal):
    with pytest.raises(cli_contract.CliExit) as raised:
        cli_contract.secret("Backup passphrase")
    assert raised.value.exit_code == 2
    assert raised.value.error.code == "input_required"
    assert "--passphrase-file" in raised.value.error.message


@pytest.mark.parametrize("content", [b"", b"\n", b"\xff\xfe"])
def test_an_empty_or_unreadable_secret_file_is_refused(tmp_path, no_terminal, content):
    path = tmp_path / "pass"
    path.write_bytes(content)
    with pytest.raises(cli_contract.CliExit) as raised:
        cli_contract.secret("Backup passphrase", file=str(path))
    assert raised.value.exit_code == 2 and raised.value.error.code == "input_invalid"


def test_a_secret_takes_a_file_or_a_descriptor_not_both(tmp_path, no_terminal):
    with pytest.raises(cli_contract.CliExit) as raised:
        cli_contract.secret("Backup passphrase", file=str(tmp_path / "x"), fd=3)
    assert raised.value.exit_code == 2


def test_vm_key_backup_reads_its_passphrase_from_a_file(monkeypatch, tmp_path, no_terminal):
    from chutes.entrypoint import owner_vm, vm

    vm_id = str(uuid.uuid4())
    state = {"vm_id": vm_id, "profile": "vms", "volume": {"state": "fresh"}, "backup": {}}
    seen = {}

    def key_backup(identifier, out, passphrase):
        seen.update(vm_id=identifier, out=out, passphrase=passphrase)
        return {**state, "backup": {"verified_at": 1}}

    monkeypatch.setattr(vm, "_owner_state", lambda vm_id, profile=None: state)
    monkeypatch.setattr(owner_vm, "key_backup", key_backup)
    passphrase = tmp_path / "pass"
    passphrase.write_text("s3cret-passphrase\n")
    out = tmp_path / "backup.bin"
    outcome = _run(
        "vm", "key-backup", vm_id, "--out", str(out), "--passphrase-file", str(passphrase), "--json"
    )
    assert outcome.exit_code == 0, outcome.output
    assert seen == {"vm_id": vm_id, "out": out, "passphrase": "s3cret-passphrase"}
    document = json.loads(outcome.stdout)
    assert document["kind"] == "vm_key_backup" and document["id"] == vm_id


def test_vm_key_backup_without_a_terminal_or_a_file_stops(monkeypatch, tmp_path, no_terminal):
    from chutes.entrypoint import owner_vm, vm

    state = {"vm_id": str(uuid.uuid4()), "profile": "vms", "volume": {"state": "fresh"}}
    monkeypatch.setattr(vm, "_owner_state", lambda vm_id, profile=None: state)
    monkeypatch.setattr(owner_vm, "key_backup", lambda *a: pytest.fail("no backup without a passphrase"))
    outcome = _run("vm", "key-backup", state["vm_id"], "--out", str(tmp_path / "b"), "--json")
    assert outcome.exit_code == 2
    assert _error(outcome)["code"] == "input_required"


def test_volume_key_add_reads_its_phrase_from_a_file(monkeypatch, tmp_path, no_terminal):
    from chutes.entrypoint import volume_keys

    pair(monkeypatch, tmp_path)
    seen = {}

    def add(profile, volume, phrase):
        seen.update(profile=profile, volume=volume, phrase=phrase)
        return {"id": VOLUME_ID, "name": "data-1"}, tmp_path / "phrase"

    monkeypatch.setattr(volume_keys, "add", add)
    phrase = tmp_path / "phrase.txt"
    phrase.write_text(" ".join(PHRASE_WORDS) + "\n")
    outcome = _run(
        "volume", "key", "add", "data-1", "--profile", "vms", "--phrase-file", str(phrase), "--json"
    )
    assert outcome.exit_code == 0, outcome.output
    assert seen["phrase"] == " ".join(PHRASE_WORDS)
    assert json.loads(outcome.stdout)["kind"] == "volume_key"


# --- a new phrase -----------------------------------------------------------------------------


def _fake_init(store):
    def init(profile, volume, *, show, confirm):
        show(PHRASE_WORDS)
        confirm(PHRASE_WORDS)
        store.append(volume)
        return {"id": VOLUME_ID, "name": volume}, " ".join(PHRASE_WORDS), "/tmp/held"

    return init


def test_a_new_phrase_goes_to_phrase_out_and_nothing_is_asked(monkeypatch, tmp_path, no_terminal):
    from chutes.entrypoint import volume_keys

    pair(monkeypatch, tmp_path)
    stored = []
    monkeypatch.setattr(volume_keys, "init", _fake_init(stored))
    out = tmp_path / "phrase.txt"
    outcome = _run("volume", "key", "init", "data-1", "--profile", "vms", "--phrase-out", str(out))
    assert outcome.exit_code == 0, outcome.output
    assert stored == ["data-1"]
    assert out.read_text() == " ".join(PHRASE_WORDS) + "\n"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "Type word" not in outcome.output
    assert PHRASE_WORDS[0] + "  " not in outcome.output  # the phrase is not printed


def test_a_new_phrase_without_a_terminal_or_phrase_out_stops_before_it_is_kept(
    monkeypatch, tmp_path, no_terminal
):
    from chutes.entrypoint import volume_keys

    pair(monkeypatch, tmp_path)
    stored = []
    monkeypatch.setattr(volume_keys, "init", _fake_init(stored))
    outcome = _run("volume", "key", "init", "data-1", "--profile", "vms", "--json")
    assert outcome.exit_code == 2
    assert _error(outcome)["code"] == "input_required"
    assert stored == []


def test_phrase_out_refuses_an_existing_file(monkeypatch, tmp_path, no_terminal):
    from chutes.entrypoint import volume_keys

    pair(monkeypatch, tmp_path)
    stored = []
    monkeypatch.setattr(volume_keys, "init", _fake_init(stored))
    out = tmp_path / "phrase.txt"
    out.write_text("keep me\n")
    outcome = _run("volume", "key", "init", "data-1", "--profile", "vms", "--phrase-out", str(out))
    assert outcome.exit_code != 0
    assert out.read_text() == "keep me\n" and stored == []
