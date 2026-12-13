"""``vms docs``: the docs as Markdown from the package, offline. The index names every file with its
SHA-256, the client's own topics are this repository's docs byte for byte, and the command lists,
prints and refuses as the contract says."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from typer.testing import CliRunner

from chutes import cli
from chutes.entrypoint import vms_docs

REPO_ROOT = Path(__file__).resolve().parents[1]
CLIENT_SOURCES = {
    "agents": "docs/agents.md", "mcp": "docs/mcp.md", "skill": "chutes/entrypoint/vms_docs/SKILL.md",
    "vm-commands": "docs/vm.md", "endpoint-commands": "docs/endpoints.md",
}
SITE_TOPICS = {
    "start", "containers", "endpoints", "vms", "volumes", "cli", "verified", "limits", "sandboxes",
    "sandbox-harbor", "sandbox-verifiers", "sandbox-grading", "sandbox-evidence",
}


def run(*arguments):
    return CliRunner().invoke(cli.app, ["docs", *arguments])


def test_the_index_names_every_file_with_its_sha256():
    index = vms_docs.index()
    entries = index["topics"]
    ids = [entry["id"] for entry in entries]
    assert len(ids) == len(set(ids)) and set(ids) == set(CLIENT_SOURCES) | SITE_TOPICS
    assert {entry["file"] for entry in entries} == {path.name for path in vms_docs.DOCS_DIR.glob("*.md")}
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", index["site"]["date"]) and index["site"]["origin"] == "https://vms.chutes.ai"
    for entry in entries:
        data = (vms_docs.DOCS_DIR / entry["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["id"]
        assert entry["title"] and not entry["title"].endswith("."), entry["id"]
        if entry["id"] in SITE_TOPICS:
            assert entry["source"].startswith("https://vms.chutes.ai/") and entry["source"].endswith(".md")


def test_the_clients_topics_are_this_repositorys_docs():
    for topic, source in CLIENT_SOURCES.items():
        entry = vms_docs.find(topic)
        assert vms_docs.markdown(entry) == (REPO_ROOT / source).read_text(), topic


def test_the_package_ships_the_docs():
    text = (REPO_ROOT / "setup.py").read_text()
    assert '"vms_docs/*.md"' in text and '"vms_docs/index.json"' in text


def test_list_names_the_topics():
    outcome = run("--list")
    assert outcome.exit_code == 0
    assert outcome.stdout.splitlines()[0].split()[0] == "agents"
    outcome = run("--json")
    document = json.loads(outcome.stdout)
    assert document["kind"] == "doc_list" and [item["id"] for item in document["items"]] == [
        entry["id"] for entry in vms_docs.topics()
    ]
    assert set(document["items"][0]) == {"kind", "id", "title", "source"}


def test_a_topic_prints_its_markdown():
    outcome = run("agents")
    assert outcome.exit_code == 0 and outcome.stdout == (REPO_ROOT / "docs" / "agents.md").read_text()
    document = json.loads(run("cli", "--json").stdout)
    assert document["kind"] == "doc" and document["id"] == "cli"
    assert document["markdown"].startswith("# ") and "vms mcp" in document["markdown"]


def test_full_prints_every_topic():
    outcome = run("--full")
    assert outcome.exit_code == 0
    for entry in vms_docs.topics():
        assert f"<!-- vms docs {entry['id']}: {entry['source']} -->" in outcome.stdout
    document = json.loads(run("--full", "--json").stdout)
    assert len(document["items"]) == len(vms_docs.topics()) and all(item["markdown"] for item in document["items"])


def test_an_unknown_topic_is_exit_5_and_a_topic_with_list_is_exit_2():
    outcome = run("nothing-here", "--json")
    assert outcome.exit_code == 5
    error = json.loads(outcome.stderr.splitlines()[-1])["error"]
    assert error["code"] == "doc_not_found" and "agents" in error["message"]
    outcome = run("agents", "--list", "--json")
    assert outcome.exit_code == 2


def test_a_file_that_differs_from_its_index_is_refused(monkeypatch, tmp_path):
    for path in vms_docs.DOCS_DIR.iterdir():
        (tmp_path / path.name).write_bytes(path.read_bytes())
    (tmp_path / "agents.md").write_text("changed")
    monkeypatch.setattr(vms_docs, "DOCS_DIR", tmp_path)
    outcome = run("agents", "--json")
    assert outcome.exit_code == 1 and "differs from its index" in outcome.stderr
