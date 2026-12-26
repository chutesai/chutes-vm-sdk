"""``vms mcp``: the vms tools over the Model Context Protocol. Each tool answers what its command
prints with ``--json`` (checked against the command itself, on the same mock of ``/api/v1``),
stops and deletes need ``confirm``, the annotations mark what each tool does, no answer carries a
secret, and the server speaks MCP on standard input and output, also with
``CHUTES_VMS_OUTPUT=json`` set. The exec, logs and cp tools run over the same tunnel fakes as
tests/test_vms_access.py: their time and output are bounded and their paths checked."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from pathlib import Path

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract, vms_api
from chutes.entrypoint import owner_trust, vms_access, vms_containers, vms_mcp, vms_session, vms_tunnel, vms_verify
from chutes.entrypoint import website_auth as auth
from mcp import Client
from vms_api_support import GAMMA_HOTKEY, KEY, USER, ApiV1, Refusal, gamma_keyfile, with_launch_options

REPO_ROOT = Path(__file__).resolve().parents[1]
READ_TOOLS = {
    "whoami", "offers", "billing", "container_list", "container_get", "container_wait", "container_verify",
    "vm_list", "vm_get", "vm_wait", "volume_list", "volume_get", "image_list", "endpoint_list", "endpoint_get",
    "endpoint_usage", "docs", "container_logs",
}
# Destructive without confirm: an agent runs commands in, and copies to, its own containers freely.
ACCESS_TOOLS = {"container_exec", "container_cp"}
DESTRUCTIVE_TOOLS = {
    "container_stop", "container_delete", "vm_stop", "vm_delete", "volume_delete", "image_delete", "endpoint_delete",
}
OTHER_TOOLS = {
    "container_create", "container_start", "container_ttl", "vm_create", "vm_start", "vm_unlock", "vm_ttl", "volume_create",
    "image_import", "endpoint_call",
}
# What orders GPUs or moves their end answers with the price first.
PRICE_TOOLS = {"container_create", "container_ttl", "vm_create", "vm_start", "vm_ttl"}
ALL_TOOLS = READ_TOOLS | ACCESS_TOOLS | DESTRUCTIVE_TOOLS | OTHER_TOOLS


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
    clock = {"now": 1000.0}

    def monotonic():
        clock["now"] += 1.0
        return clock["now"]

    monkeypatch.setattr(vms_containers, "_monotonic", monotonic)
    # An agent's server has no terminal: nothing may wait for a prompt.
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    return ApiV1().install(monkeypatch)


@pytest.fixture
def saved(monkeypatch, tmp_path):
    """``trust save`` and the verification, faked (each has its own suite): ``vms run``'s steps in
    order are under test here."""
    verifications = []

    def ensure_saved(profile, review_id, approve=False, ordered_here=False):
        return {"review_id": review_id}, False

    def saved_result(trust, existed):
        job_id = str(uuid.uuid5(uuid.UUID(USER), trust["review_id"]))
        path = tmp_path / "trust" / f"{job_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
        return {"kind": "trust_file", "id": job_id, "path": str(path), "sha256": "f" * 64,
                "mode": "bare-metal-receipt-statement", "policy_sha256": None,
                "base_image": {"image": "chutes-cpu"}, "review_id": trust["review_id"]}

    def verify_job(job, profile=None, trust_file=None, **kwargs):
        verifications.append(job)
        return {"verified": True, "job_id": job, "tee": "tdx", "checks": [{"name": "tdx_quote", "passed": True}]}

    monkeypatch.setattr(owner_trust, "ensure_saved", ensure_saved)
    monkeypatch.setattr(owner_trust, "saved_result", saved_result)
    monkeypatch.setattr(vms_verify, "verify_job", verify_job)
    return verifications


def tools(profile="vms"):
    async def main():
        async with Client(vms_mcp.build_server(profile)) as client:
            return (await client.list_tools()).tools

    return asyncio.run(main())


def call(name, arguments=None, profile="vms"):
    """``(is_error, document)`` of one tool call."""

    async def main():
        async with Client(vms_mcp.build_server(profile)) as client:
            return await client.call_tool(name, arguments or {})

    result = asyncio.run(main())
    (content,) = result.content
    return result.is_error, json.loads(content.text)


def cli_document(*arguments):
    outcome = CliRunner().invoke(cli.app, [*arguments, "--profile", "vms", "--json"])
    if outcome.exit_code == 0:
        return outcome.exit_code, json.loads(outcome.stdout.splitlines()[-1])
    return outcome.exit_code, json.loads(outcome.stderr.splitlines()[-1])


def cli_exec_document(*arguments):
    """``vms exec --profile vms --json ARGUMENTS``: its document, on standard output also when the
    remote command failed (the result with ``"ok": false``)."""
    outcome = CliRunner().invoke(cli.app, ["exec", "--profile", "vms", "--json", *arguments])
    lines = outcome.stdout.splitlines() or outcome.stderr.splitlines()
    return outcome.exit_code, json.loads(lines[-1])


def test_the_tools_their_annotations_and_confirm():
    listed = {tool.name: tool for tool in tools()}
    assert set(listed) == ALL_TOOLS
    for name, tool in listed.items():
        hints = tool.annotations
        assert tool.description, name
        assert hints.read_only_hint is (name in READ_TOOLS), name
        assert hints.destructive_hint is (name in DESTRUCTIVE_TOOLS | ACCESS_TOOLS), name
        assert hints.open_world_hint is (name != "docs"), name
        properties = tool.input_schema["properties"]
        assert ("confirm" in properties) is (name in DESTRUCTIVE_TOOLS | PRICE_TOOLS), name
        if "confirm" in properties:
            assert properties["confirm"]["default"] is False
    # A command may change anything in the container; a copy again gives the same result.
    assert listed["container_exec"].annotations.idempotent_hint is False
    assert listed["container_cp"].annotations.idempotent_hint is True
    assert listed["container_logs"].annotations.idempotent_hint is True
    run = listed["container_exec"].input_schema
    assert set(run["required"]) == {"id", "argv"} and {"cwd", "env", "timeout", "max_output_bytes"} <= set(run["properties"])
    assert run["properties"]["timeout"]["default"] == "5m"
    assert run["properties"]["max_output_bytes"]["maximum"] == vms_mcp.MAX_OUTPUT_BYTES
    logs = listed["container_logs"].input_schema["properties"]
    assert "follow" not in logs and logs["tail"]["maximum"] == 10000
    assert logs["max_bytes"]["maximum"] == vms_mcp.MAX_OUTPUT_BYTES
    copy = listed["container_cp"].input_schema
    assert set(copy["required"]) == {"id", "direction", "local_path", "container_path"}
    assert copy["properties"]["overwrite"]["default"] is False
    # No secret goes in as a value: passphrases and endpoint keys are files.
    create = listed["vm_create"].input_schema
    assert {"backup_dir", "passphrase_file"} <= set(create["required"])
    assert "key_file" in listed["endpoint_call"].input_schema["properties"]
    secrets = {"passphrase", "api_key", "endpoint_key", "token", "secret", "password", "phrase"}
    assert not any(name in secrets for tool in listed.values() for name in tool.input_schema["properties"])


def test_a_tool_answers_what_its_command_prints_with_json(api, saved):
    api.document = with_launch_options(api.document)
    created = call("container_create", {"image": "ubuntu-24.04", "labels": {"run": "t1"}, "ttl": "2h"})
    assert created[0] is False
    document = created[1]
    assert document["schema"] == cli_contract.SCHEMA and document["ok"] is True and document["command"] == "run"
    assert document["kind"] == "container" and document["verified"] is True and document["phase"] == "running"
    assert document["labels"] == {"run": "t1"} and document["ttl_seconds"] == 7200
    assert saved == [document["job_id"]]
    for tool, arguments, command in (
        ("whoami", {}, ("whoami",)),
        ("offers", {"kind": "container", "where": "bare-metal"}, ("offers", "--kind", "container", "--where", "bare-metal")),
        ("billing", {}, ("billing",)),
        ("container_list", {"all": True}, ("ps", "--all")),
        ("container_get", {"id": document["id"]}, ("get", document["id"])),
        ("container_list", {"labels": ["run=t1"]}, ("ps", "--label", "run=t1")),
    ):
        is_error, answer = call(tool, arguments)
        code, expected = cli_document(*command)
        assert (is_error, answer) == (code != 0, expected), tool


def test_stop_and_delete_send_nothing_without_confirm(api, saved):
    _, created = call("container_create", {"image": "ubuntu-24.04"})
    for tool, arguments in (
        ("container_stop", {"id": created["id"]}),
        ("container_delete", {"ids": [created["id"]]}),
        ("vm_stop", {"id": str(uuid.uuid4())}),
        ("vm_delete", {"id": str(uuid.uuid4())}),
        ("volume_delete", {"id": str(uuid.uuid4())}),
        ("image_delete", {"id": str(uuid.uuid4())}),
        ("endpoint_delete", {"id": str(uuid.uuid4())}),
    ):
        before = len(api.requests)
        is_error, answer = call(tool, arguments)
        assert is_error is True, tool
        assert answer["ok"] is False and answer["error"]["code"] == "confirmation_required", tool
        assert answer["error"]["exit_code"] == cli_contract.EXIT_USAGE
        assert len(api.requests) == before, tool
    is_error, removed = call("container_delete", {"ids": [created["id"]], "confirm": True})
    assert is_error is False and removed["command"] == "rm" and removed["removed"] is True
    assert ("DELETE", "/api/v1/container-definitions/{chute_id}") in api.calls()


def test_refusals_carry_the_sites_code_and_the_exit_code(api, monkeypatch):
    for status, code, exit_code in ((403, "key_scope_missing", 4), (403, "key_budget_exceeded", 4),
                                    (402, "chutes_balance_required", 7), (401, "key_revoked", 3)):
        api.answers.append(("GET", "/api/v1/whoami", Refusal(status, code, f"refused: {code}")))
        is_error, answer = call("whoami")
        assert is_error is True and answer["ok"] is False
        assert answer["error"]["code"] == code and answer["error"]["exit_code"] == exit_code
    monkeypatch.delenv(vms_api.KEY_ENV)
    is_error, answer = call("container_list")
    assert is_error is True and answer["error"]["code"] == "not_signed_in" and answer["error"]["exit_code"] == 3


def test_a_bad_argument_is_refused_before_anything_is_sent(api):
    before = len(api.requests)
    is_error, answer = call("container_wait", {"id": "not-a-uuid"})
    assert is_error is True and answer["error"]["exit_code"] == cli_contract.EXIT_USAGE
    assert len(api.requests) == before


def test_no_answer_carries_a_secret(api, monkeypatch):
    secret_key = "cek_" + "0" * 32 + "_" + "A" * 43
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
    document = {"key": secret_key, "api_key": "anything", "nested": [{"note": f"use {KEY} now"}, pem],
                "passphrase": "words", "key_id": "0123456789abcdef", "trust_file": "/home/x/.chutes/trust/a.json"}
    clean = vms_mcp.redact(document)
    assert clean["key"] == clean["api_key"] == clean["passphrase"] == "[redacted]"
    assert clean["nested"] == [{"note": "use [redacted] now"}, "[redacted]"]
    assert clean["key_id"] == "0123456789abcdef" and clean["trust_file"] == document["trust_file"]
    # A tool's answer passes the same filter: the key never comes back, even in a refusal's text.
    api.answers.append(("GET", "/api/v1/whoami", Refusal(400, "invalid_request", f"bad key {KEY}")))
    _, answer = call("whoami")
    assert KEY not in json.dumps(answer) and "[redacted]" in answer["error"]["message"]


def test_the_docs_tool_reads_the_docs_offline(api):
    is_error, listing = call("docs")
    assert is_error is False and {"agents", "mcp", "skill"} <= {item["id"] for item in listing["items"]}
    is_error, page = call("docs", {"topic": "mcp"})
    assert is_error is False and page["markdown"] == (REPO_ROOT / "docs" / "mcp.md").read_text()
    assert api.requests == []


def _stdio_session(tmp_path, *arguments, extra_env=None):
    """List the tools and call two of them through ``vms mcp`` run as its own process."""
    from mcp import StdioServerParameters

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path / "home"),
        "CHUTES_PROFILE_DIR": str(tmp_path / "profiles"), "CHUTES_TRUST_DIR": str(tmp_path / "trust"),
        "PYTHONPATH": str(REPO_ROOT), "NO_COLOR": "1", **(extra_env or {}),
    }
    parameters = StdioServerParameters(command=sys.executable, args=["-m", "chutes.cli", "mcp", *arguments], env=env)

    async def main():
        async with Client(parameters) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            docs = await client.call_tool("docs", {"topic": "skill"})
            whoami = await client.call_tool("whoami", {})
            return names, client.server_info, docs, whoami

    return asyncio.run(main())


@pytest.mark.parametrize("output", [None, "json"])
def test_vms_mcp_speaks_mcp_on_standard_input_and_output(tmp_path, output):
    extra = {cli_contract.JSON_ENV: output} if output else {}
    names, info, docs, whoami = _stdio_session(tmp_path, "--profile", "vms", extra_env=extra)
    assert names == ALL_TOOLS
    assert info.name == "vms"
    page = json.loads(docs.content[0].text)
    assert docs.is_error is False and page["markdown"].startswith("---\nname: vms\n")
    # No key in that environment: the site is never asked, and the answer says what to do.
    refusal = json.loads(whoami.content[0].text)
    assert whoami.is_error is True and refusal["error"]["code"] == "not_signed_in" and refusal["error"]["exit_code"] == 3


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["vms", "mcp"], {"profile": None}),
        (["/home/me/.local/bin/vms", "mcp", "--profile", "vms"], {"profile": "vms"}),
        (["chutes", "mcp", "--profile=vms"], {"profile": "vms"}),
        (["/src/chutes/cli.py", "mcp"], {"profile": None}),
        (["vms", "mcp", "--help"], None),
        (["vms", "mcp", "--json"], None),
        (["vms", "ps"], None),
        (["vms"], None),
        (["pytest", "mcp"], None),
    ],
)
def test_a_plain_vms_mcp_starts_without_the_rest_of_the_command_line(argv, expected):
    assert vms_mcp.fast_start(argv) == expected


def test_the_server_starts_without_importing_the_commands():
    """A coding agent asks for the tools about a second after it starts the server: building it
    imports none of the command modules (each tool imports its own on first use)."""
    import subprocess

    code = (
        "import sys; from chutes.entrypoint import vms_mcp; vms_mcp.build_server(); "
        "print(sorted(m for m in sys.modules if m.startswith('chutes.entrypoint.') or m in ('fastapi', 'aiohttp')))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True, text=True, timeout=120, check=True,
    )
    assert completed.stdout.strip() == "['chutes.entrypoint.vms_mcp']"


def test_vms_mcp_help_is_the_command_lines():
    outcome = CliRunner().invoke(cli.app, ["mcp", "--help"])
    assert outcome.exit_code == 0 and "Usage:" in outcome.output and "--profile" in outcome.output


# --- exec, logs and cp ------------------------------------------------------------------------------


class Process:
    """ssh, faked: its output (pipes), its status and what it was sent. With ``hang`` it runs until
    killed, and something else holds the write ends of its pipes, killed or not, as the session's
    ssh master does while the remote command runs on."""

    def __init__(self, stdout=b"", stderr=b"", code=0, hang=False):
        self.held, pipes = [], []
        for data in (stdout, stderr):
            read, write = os.pipe()
            os.write(write, data)
            if hang:
                self.held.append(write)
            else:
                os.close(write)
            pipes.append(os.fdopen(read, "rb"))
        self.stdout, self.stderr = pipes
        self.returncode, self.hang, self.killed = code, hang, False
        self.sent = io.BytesIO()
        self.stdin = self
        self.started = time.monotonic()

    def write(self, data):
        return self.sent.write(data)

    def flush(self):
        pass

    def close(self):
        pass

    def wait(self, timeout=None):
        if self.hang and not self.killed and timeout is not None:
            raise subprocess.TimeoutExpired("ssh", timeout)
        return self.returncode

    def kill(self):
        self.killed, self.returncode = True, -9

    def let_go(self) -> bool:
        """Whether nothing reads either held pipe any more (a write finds no reader); ends them."""
        unread = []
        for write in self.held:
            try:
                os.write(write, b"more")
            except BrokenPipeError:
                unread.append(write)
        let_go = bool(self.held) and unread == self.held
        self.end()
        return let_go

    def end(self):
        for write in self.held:
            os.close(write)
        self.held = []


class Tunnel:
    """The verification and ssh of ``vms exec``, ``cp`` and ``logs``, faked as tests/test_vms_access.py
    fakes them (each has its own suite there); records what ran."""

    def __init__(self, monkeypatch):
        self.established, self.ran, self.processes = [], [], []
        self.stdout, self.stderr, self.code, self.hang = b"", b"", 0, False
        # Every call verifies (no cached session), so the CLI's answers and the tools' compare.
        monkeypatch.setenv(vms_session.TTL_ENV, "0")
        monkeypatch.setattr(vms_access, "_bound_to_trust_file", lambda *args: None)
        monkeypatch.setattr(vms_access, "_identity_public", lambda profile, identity: "ssh-ed25519 AAAAprofile")
        monkeypatch.setattr(vms_tunnel, "ssh_path", lambda: "/usr/bin/ssh")
        monkeypatch.setattr(vms_tunnel, "start_master", lambda session, paths, persist: None)
        monkeypatch.setattr(vms_tunnel, "master_alive", lambda session, paths: True)
        monkeypatch.setattr(vms_tunnel, "stop_master", lambda session, paths: None)
        monkeypatch.setattr(vms_access, "establish", self.establish)
        monkeypatch.setattr(vms_tunnel, "popen", self.popen)

    def establish(self, job, **kwargs):
        self.established.append(job)
        return {
            "job_id": job, "server_id": "chute-1", "instance_id": "inst-1", "token_exp": None,
            "wg": {"private_key": "a" * 43 + "=", "server_pubkey": "c" * 43 + "=", "endpoint_host": "203.0.113.10",
                   "endpoint_port": 51820, "overlay_client_ip": "10.66.0.2", "overlay_server_ip": "10.66.0.1",
                   "overlay_cidr": "10.66.0.0/24"},
            "ssh": {"port": 2202, "user": "chutes", "identity": "/keys/id",
                    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]},
            "verification": {"verified": True, "tee": "tdx", "trust": "Your trust file saved at review",
                             "runtime_statement": True, "attested_tls_spki_sha256": "b" * 64},
        }

    def popen(self, argv, **kwargs):
        self.ran.append((argv, kwargs))
        process = Process(self.stdout, self.stderr, self.code, self.hang)
        self.processes.append(process)
        return process

    def remote(self, index=-1):
        return shlex.split(self.ran[index][0][-1])


@pytest.fixture
def tunnel(api, saved, monkeypatch):
    faked = Tunnel(monkeypatch)
    yield faked
    for process in faked.processes:
        process.end()


def _running(api):
    """A container made through the tools, running and verified, with its trust file here."""
    api.document = with_launch_options(api.document)
    is_error, created = call("container_create", {"image": "ubuntu-24.04"})
    assert is_error is False and created["phase"] == "running"
    return created["id"]


def _steady(document):
    """A document without what differs between two runs: the time a run took and when it verified."""
    return {key: value for key, value in document.items() if key not in ("duration_ms", "verified_at")}


def test_exec_answers_what_vms_exec_json_prints(api, tunnel):
    container = _running(api)
    tunnel.stdout, tunnel.stderr, tunnel.code = b"hello\n", b"note\n", 3
    arguments = {"id": container, "argv": ["sh", "-c", "echo hello; exit 3"], "cwd": "/srv/app",
                 "env": {"GREETING": "hi there", "EQ": "a=b"}, "timeout": "90s"}
    is_error, answer = call("container_exec", arguments)
    code, expected = cli_exec_document(
        "-w", "/srv/app", "-e", "GREETING=hi there", "-e", "EQ=a=b", "--timeout", "90", container,
        "--", "sh", "-c", "echo hello; exit 3",
    )
    assert code == 3 and (is_error, _steady(answer)) == (True, _steady(expected))
    assert answer["ok"] is False and answer["command"] == "exec" and answer["exit_code"] == 3
    assert answer["stdout"] == "hello\n" and answer["stderr"] == "note\n" and answer["timed_out"] is False
    assert answer["verified"] is True and answer["via"] == "client" and answer["session"] == "new"
    # The same remote command both ways: the arguments through sh, in the directory, with the variables.
    assert tunnel.remote(0) == tunnel.remote(1) == [
        "sh", "-c", vms_access.EXEC_SCRIPT, "vms", "/srv/app", "GREETING=hi there", "EQ=a=b", "--",
        "sh", "-c", "echo hello; exit 3",
    ]
    assert tunnel.ran[0][1]["stdin"] is subprocess.DEVNULL and tunnel.ran[0][1]["stdout"] is subprocess.PIPE
    tunnel.code = 0
    is_error, answer = call("container_exec", {"id": container, "argv": ["uname", "-a"]})
    assert is_error is False and answer["ok"] is True and answer["exit_code"] == 0
    assert tunnel.remote() == ["uname", "-a"]


def test_exec_stops_waiting_at_its_timeout(api, tunnel):
    container = _running(api)
    tunnel.stdout, tunnel.stderr, tunnel.hang = b"partial output", b"partial error", True
    before = set(threading.enumerate())
    is_error, answer = call("container_exec", {"id": container, "argv": ["sleep", "100"], "timeout": "2"})
    process = tunnel.processes[-1]
    answered = time.monotonic() - process.started
    assert is_error is True and answer["ok"] is False
    assert answer["exit_code"] == vms_access.EXIT_TIMED_OUT and answer["timed_out"] is True
    assert answer["stdout"] == "partial output" and answer["stderr"] == "partial error" and process.killed
    # The session's ssh master keeps the pipes open while the remote command runs on: the answer
    # does not wait for them, and no thread is left reading them.
    assert 2 <= answered < 3
    assert [thread for thread in threading.enumerate() if thread not in before] == []
    assert process.let_go()


@pytest.mark.parametrize(
    "arguments",
    [{"timeout": "2h"}, {"timeout": "soon"}, {"env": {"1NAME": "x"}}, {"env": {"A-B": "x"}}, {"argv": []}],
    ids=["over an hour", "not a duration", "a name starting with a digit", "a name with -", "no command"],
)
def test_exec_refuses_a_bad_argument_before_anything_runs(api, tunnel, arguments):
    container = _running(api)
    is_error, answer = call("container_exec", {"id": container, "argv": ["true"], **arguments})
    assert is_error is True and answer["error"]["exit_code"] == vms_access.EXIT_NOT_STARTED
    assert answer["error"]["details"]["exit_code"] == cli_contract.EXIT_USAGE
    assert tunnel.ran == [] and tunnel.established == []


def test_exec_output_is_cut_to_its_bound_and_carries_no_secret(api, tunnel):
    container = _running(api)
    tunnel.stdout = ("é" * 1000 + f" {KEY}").encode()
    tunnel.stderr = b"e" * 5000
    is_error, answer = call("container_exec", {"id": container, "argv": ["cat", "f"], "max_output_bytes": 1024})
    assert is_error is False
    assert len(answer["stderr"].encode()) == 1024 and answer["stderr_truncated"] is True
    # The start is kept, never half a character.
    assert answer["stdout"] == "é" * 512 and answer["stdout_truncated"] is True
    tunnel.stdout = f"key {KEY}".encode()
    _, answer = call("container_exec", {"id": container, "argv": ["cat", "f"]})
    assert answer["stdout"] == "key [redacted]" and answer["stdout_truncated"] is False


def test_logs_answer_what_vms_logs_json_prints(api, tunnel):
    container = _running(api)
    tunnel.stdout = b"line one\nline two\n"
    is_error, answer = call("container_logs", {"id": container, "tail": 50})
    code, expected = cli_document("logs", container, "--tail", "50")
    assert code == 0 and (is_error, _steady(answer)) == (False, _steady(expected))
    assert answer["kind"] == "container_logs" and answer["text"] == "line one\nline two\n"
    # Read once, its last 50 lines: never --follow.
    assert tunnel.remote(0)[3:] == tunnel.remote(1)[3:] == ["vms", vms_access.LOG_DIRECTORY, "50", "0"]
    tunnel.stdout = b"a" * 3000 + b"THE END"
    _, answer = call("container_logs", {"id": container, "max_bytes": 1024})
    assert answer["text"].endswith("THE END") and len(answer["text"]) == 1024 and answer["truncated"] is True
    assert tunnel.remote()[5] == "200"


def test_cp_answers_what_vms_cp_json_prints(api, tunnel, tmp_path):
    container = _running(api)
    source = tmp_path / "work" / "project"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "a.txt").write_text("hello")
    is_error, answer = call("container_cp", {"id": container, "direction": "upload", "local_path": str(source),
                                             "container_path": "/srv/app"})
    code, expected = cli_document("cp", str(source), f"{container}:/srv/app")
    assert code == 0 and (is_error, _steady(answer)) == (False, _steady(expected))
    assert answer["direction"] == "upload" and answer["bytes"] > 0
    assert tunnel.remote(0) == tunnel.remote(1) == ["sh", "-c", vms_access.UPLOAD_SCRIPT, "vms", "/srv/app", "project"]
    with tarfile.open(fileobj=io.BytesIO(tunnel.processes[0].sent.getvalue())) as archive:
        assert {member.name for member in archive.getmembers()} == {"project", "project/sub", "project/sub/a.txt"}

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo("./r.txt")
        info.size = 6
        archive.addfile(info, io.BytesIO(b"result"))
    tunnel.stdout = raw.getvalue()
    target = tmp_path / "work" / "r.txt"
    is_error, answer = call("container_cp", {"id": container, "direction": "download", "local_path": str(target),
                                             "container_path": "/work/r.txt"})
    assert is_error is False and target.read_text() == "result"
    target.unlink()
    code, expected = cli_document("cp", f"{container}:/work/r.txt", str(target))
    assert code == 0 and _steady(answer) == _steady(expected) and answer["direction"] == "download"


def test_cp_replaces_a_local_file_only_with_overwrite(api, tunnel, tmp_path):
    container = _running(api)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo("./r.txt")
        info.size = 3
        archive.addfile(info, io.BytesIO(b"new"))
    tunnel.stdout = raw.getvalue()
    folder = tmp_path / "work"
    folder.mkdir()
    (folder / "r.txt").write_text("old")
    for local in (folder / "r.txt", folder):
        is_error, answer = call("container_cp", {"id": container, "direction": "download", "local_path": str(local),
                                                 "container_path": "/work/r.txt"})
        assert is_error is True and answer["error"]["code"] == "destination_exists"
        assert answer["error"]["exit_code"] == cli_contract.EXIT_CONFLICT
    assert tunnel.ran == [] and (folder / "r.txt").read_text() == "old"
    is_error, answer = call("container_cp", {"id": container, "direction": "download", "local_path": str(folder),
                                             "container_path": "/work/r.txt", "overwrite": True})
    assert is_error is False and (folder / "r.txt").read_text() == "new"


def test_cp_refuses_paths_that_would_land_elsewhere(api, tunnel, tmp_path, monkeypatch):
    container = _running(api)
    home = tmp_path / "home"
    (home / ".chutes" / "profiles").mkdir(parents=True)
    (home / ".chutes" / "profiles" / "vms.api-key.json").write_text("{}")
    (home / "project").mkdir()
    (home / "link").symlink_to(home / "project")
    monkeypatch.setenv("HOME", str(home))
    profiles = tmp_path / "profiles"
    profiles.mkdir(exist_ok=True)

    def refused(direction, local_path, container_path="/srv/x", container_id=container):
        is_error, answer = call("container_cp", {"id": container_id, "direction": direction, "local_path": local_path,
                                                 "container_path": container_path})
        assert is_error is True and answer["ok"] is False, (direction, local_path, container_path)
        return answer["error"]

    for direction, local_path, container_path in (
        ("upload", "project", "/srv/x"),
        ("upload", str(home / "project" / ".." / ".chutes"), "/srv/x"),
        ("download", str(home / "project"), "/srv/../etc/passwd"),
        ("upload", str(home / "project"), "srv/x"),
        ("upload", str(home / "project") + "\n", "/srv/x"),
    ):
        error = refused(direction, local_path, container_path)
        assert error["code"] == "usage_error" and error["exit_code"] == cli_contract.EXIT_USAGE
    assert refused("upload", str(home / "project"), container_id="not-a-uuid")["exit_code"] == cli_contract.EXIT_USAGE
    for direction, local_path, container_path in (
        ("upload", "~/.chutes/profiles/vms.api-key.json", "/srv/x"),
        ("upload", str(home), "/srv/x"),
        ("upload", str(home / "link"), "/srv/x"),
        ("download", str(home), "/data/.ssh"),
        ("download", str(home / ".chutes" / "profiles"), "/data/vms.api-key.json"),
        ("download", str(profiles), "/data/x"),
        ("upload", str(tmp_path / "trust"), "/srv/x"),
    ):
        error = refused(direction, local_path, container_path)
        assert error["code"] == "path_refused" and error["exit_code"] == cli_contract.EXIT_USAGE, local_path
    assert tunnel.ran == [] and tunnel.established == []


def test_the_tools_sign_with_a_hotkey_the_same_way(api, monkeypatch, tmp_path):
    """A hotkey named for the server (``CHUTES_VMS_GAMMA_*``) signs each tool's requests, as the
    commands do: no ``Authorization``, each request's own nonce."""
    from chutes import vms_gamma

    gamma_keyfile(tmp_path / "wallets")
    monkeypatch.delenv(vms_api.KEY_ENV)
    monkeypatch.setenv(vms_gamma.WALLET_ENV, "ci-wallet")
    monkeypatch.setenv(vms_gamma.HOTKEY_ENV, "ci-hotkey")
    monkeypatch.setenv(vms_gamma.WALLET_PATH_ENV, str(tmp_path / "wallets"))
    monkeypatch.setattr(vms_gamma, "_signers", {})
    monkeypatch.setattr(vms_gamma, "_receivers", {})
    api.gamma = {GAMMA_HOTKEY: False}
    is_error, answer = call("whoami")
    assert not is_error and answer["credential"] == "gamma"
    assert answer["gamma"] == {"hotkey": GAMMA_HOTKEY}
    is_error, answer = call("offers")
    assert not is_error
    signed = [headers for _, template, _, headers in api.requests if template != "/api/v1/gamma"]
    assert signed and all("Authorization" not in headers and headers["X-Bittensor-Hotkey"] == GAMMA_HOTKEY
                          for headers in signed)
    assert len({nonce for *_, nonce in api.signed}) == len(api.signed) == len(signed)
