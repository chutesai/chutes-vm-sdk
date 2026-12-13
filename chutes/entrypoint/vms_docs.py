"""``vms docs``: the documentation as Markdown, from this client, without a browser or network.

The pages are package data in ``chutes/entrypoint/vms_docs/``: the vms.chutes.ai docs pages (each
page's Markdown twin, as the site serves it at the version this client was released with), this
repository's agent docs (``docs/agents.md``, ``docs/mcp.md``, ``docs/vm.md``, ``docs/endpoints.md``)
and the skill ``vms skill install`` writes (``SKILL.md``). ``index.json`` names every topic, its
file, title, source and SHA-256; ``scripts/vms_docs.py`` writes them."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Optional

import typer

from chutes import cli_contract

DOCS_DIR = Path(__file__).resolve().parent / "vms_docs"
INDEX_SCHEMA = "chutes.vms-docs.v1"
TOPIC = re.compile(r"[a-z][a-z0-9-]{0,40}")


def index() -> dict:
    """The docs index (``vms_docs/index.json``), checked: every topic's file is in the package
    with the SHA-256 the index names."""
    try:
        document = json.loads((DOCS_DIR / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"This client's docs index is unreadable: {exc}") from None
    if not isinstance(document, dict):
        raise ValueError("This client's docs index is not a chutes.vms-docs.v1 index.")
    topics = document.get("topics")
    if document.get("schema") != INDEX_SCHEMA or not isinstance(topics, list) or not topics:
        raise ValueError("This client's docs index is not a chutes.vms-docs.v1 index.")
    for entry in topics:
        if (
            not isinstance(entry, dict)
            or not TOPIC.fullmatch(str(entry.get("id")))
            or not re.fullmatch(r"[A-Za-z0-9._-]+\.md", str(entry.get("file")))
        ):
            raise ValueError("This client's docs index names a topic it cannot read.")
    return document


def topics() -> list:
    """Every topic, in the index's order: ``{"id", "title", "source", "file", "sha256"}``."""
    return list(index()["topics"])


def find(topic: str) -> dict:
    """The topic ``topic`` names, or a refusal (``doc_not_found``, exit 5) naming the topics."""
    for entry in topics():
        if entry["id"] == topic:
            return entry
    names = ", ".join(entry["id"] for entry in topics())
    raise cli_contract.CliError(
        "doc_not_found",
        f"No docs topic {cli_contract._inert(topic)!r}. Topics: {names}.",
        exit_code=cli_contract.EXIT_NOT_FOUND,
        hint="vms docs --list names every topic.",
    )


def markdown(entry: dict) -> str:
    """The topic's Markdown, checked against its SHA-256 in the index."""
    raw = (DOCS_DIR / entry["file"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != entry.get("sha256"):
        raise ValueError(f"This client's docs file {entry['file']} differs from its index.")
    return raw.decode("utf-8")


def _summary(entry: dict) -> dict:
    return {"kind": "doc", "id": entry["id"], "title": entry["title"], "source": entry["source"]}


def docs(
    topic: Optional[str] = typer.Argument(
        None, metavar="[TOPIC]", help="The topic to print (vms docs --list names them)."
    ),
    list_: bool = typer.Option(False, "--list", help="List the topics."),
    full: bool = typer.Option(False, "--full", help="Print every topic, in order."),
):
    """Print the documentation as Markdown, from this client (no network): the vms.chutes.ai docs
    pages, the contract for scripts and agents, the MCP server and the skill. With --json the
    Markdown is in the result's markdown field."""
    try:
        if topic is not None and (list_ or full):
            raise cli_contract.InputError("Give a TOPIC, --list or --full, not more than one.")
        # With --json the document carries the Markdown; nothing else is printed.
        show = not cli_contract.json_mode()
        if topic is None and not full:
            entries = topics()
            width = max(len(entry["id"]) for entry in entries)
            for entry in entries if show else ():
                typer.echo(f"{entry['id']:<{width}}  {entry['title']}")
            cli_contract.items("doc_list", [_summary(entry) for entry in entries])
            return
        if full:
            pages = [(entry, markdown(entry)) for entry in topics()]
            for number, (entry, text) in enumerate(pages if show else ()):
                if number:
                    typer.echo("")
                typer.echo(f"<!-- vms docs {entry['id']}: {entry['source']} -->")
                typer.echo(text, nl=not text.endswith("\n"))
            cli_contract.items(
                "doc_list", [{**_summary(entry), "markdown": text} for entry, text in pages]
            )
            return
        entry = find(topic)
        text = markdown(entry)
    except (ValueError, OSError, cli_contract.CliError) as exc:
        cli_contract.fail(exc)
    if show:
        typer.echo(text, nl=not text.endswith("\n"))
    cli_contract.result("doc", entry["id"], title=entry["title"], source=entry["source"], markdown=text)
