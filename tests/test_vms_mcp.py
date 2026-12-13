"""``vms mcp``: the vms tools over the Model Context Protocol. Each tool answers what its command
prints with ``--json`` (checked against the command itself, on the same mock of ``/api/v1``),
stops and deletes need ``confirm``, the annotations mark what each tool does, no answer carries a
secret, and the server speaks MCP on standard input and output, also with
``CHUTES_VMS_OUTPUT=json`` set."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract, vms_api
from chutes.entrypoint import owner_trust, vms_containers, vms_mcp, vms_verify
from chutes.entrypoint import website_auth as auth
from mcp import Client
from vms_api_support import KEY, USER, ApiV1, Refusal, with_launch_options

REPO_ROOT = Path(__file__).resolve().parents[1]
READ_TOOLS = {
    "whoami", "offers", "billing", "container_list", "container_get", "container_wait", "container_verify",
    "vm_list", "vm_get", "vm_wait", "volume_list", "volume_get", "image_list", "endpoint_list", "endpoint_get",
    "endpoint_usage", "docs",
}
DESTRUCTIVE_TOOLS = {
    "container_stop", "container_delete", "vm_stop", "vm_delete", "volume_delete", "image_delete", "endpoint_delete",
}
OTHER_TOOLS = {"container_create", "container_start", "vm_create", "volume_create", "image_import", "endpoint_call"}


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

    def ensure_saved(profile, review_id, approve=False):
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


def test_the_tools_their_annotations_and_confirm():
    listed = {tool.name: tool for tool in tools()}
    assert set(listed) == READ_TOOLS | DESTRUCTIVE_TOOLS | OTHER_TOOLS
    for name, tool in listed.items():
        hints = tool.annotations
        assert tool.description, name
        assert hints.read_only_hint is (name in READ_TOOLS), name
        assert hints.destructive_hint is (name in DESTRUCTIVE_TOOLS), name
        assert hints.open_world_hint is (name != "docs"), name
        properties = tool.input_schema["properties"]
        assert ("confirm" in properties) is (name in DESTRUCTIVE_TOOLS), name
        if "confirm" in properties:
            assert properties["confirm"]["default"] is False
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
    assert names == READ_TOOLS | DESTRUCTIVE_TOOLS | OTHER_TOOLS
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
