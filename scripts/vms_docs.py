#!/usr/bin/env python3
"""Write the docs ``vms docs`` prints: chutes/entrypoint/vms_docs/<topic>.md and index.json.

    python3 scripts/vms_docs.py --site DIR --date YYYY-MM-DD

DIR holds the vms.chutes.ai docs pages' Markdown twins as the site builds them (chutesai/
chutes-website ``pnpm build:vms``: ``vms/dist/docs.md``, ``vms/dist/docs/containers.md``, ...),
the pages the site serves with this client's release; ``--date`` is the day they were taken. The
client's own topics are copied from this repository (docs/agents.md, docs/mcp.md, docs/vm.md,
docs/endpoints.md) and the skill is chutes/entrypoint/vms_docs/SKILL.md itself. index.json names each topic's file, title, source and
SHA-256; tests/test_vms_docs.py checks that the copies equal their sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "chutes" / "entrypoint" / "vms_docs"
SITE = "https://vms.chutes.ai"
REPOSITORY = "https://github.com/chutesai/chutes-vm-sdk/blob/main/"

# (topic, source): the client's own pages, from this repository.
CLIENT_TOPICS = (
    ("agents", "docs/agents.md"),
    ("mcp", "docs/mcp.md"),
    ("skill", "chutes/entrypoint/vms_docs/SKILL.md"),
)
# (topic, path): the site's docs pages, by their Markdown twin's path.
SITE_TOPICS = (
    ("start", "/docs.md"),
    ("containers", "/docs/containers.md"),
    ("endpoints", "/docs/endpoints.md"),
    ("vms", "/docs/vms.md"),
    ("volumes", "/docs/volumes.md"),
    ("cli", "/docs/cli.md"),
    ("verified", "/docs/verified.md"),
    ("limits", "/docs/limits.md"),
    ("sandboxes", "/sandboxes/docs.md"),
    ("sandbox-harbor", "/sandboxes/docs/harbor.md"),
    ("sandbox-verifiers", "/sandboxes/docs/verifiers.md"),
    ("sandbox-grading", "/sandboxes/docs/grading.md"),
    ("sandbox-evidence", "/sandboxes/docs/evidence.md"),
)
# The client's command references, after the site's pages.
REFERENCE_TOPICS = (
    ("vm-commands", "docs/vm.md"),
    ("endpoint-commands", "docs/endpoints.md"),
)


def title(text: str) -> str:
    """The page's first heading, without its trailing full stop."""
    body = re.sub(r"\A---\n.*?\n---\n", "", text, flags=re.DOTALL)
    for line in body.splitlines():
        if line.startswith("# "):
            return line[2:].strip().rstrip(".")
    raise SystemExit("a page has no first-level heading")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--site", required=True, type=Path, help="The site's built Markdown twins.")
    parser.add_argument("--date", required=True, help="The day the site's pages were taken (YYYY-MM-DD).")
    arguments = parser.parse_args(argv)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", arguments.date):
        raise SystemExit("--date is YYYY-MM-DD")
    entries, written = [], set()

    def add(topic: str, data: bytes, source: str) -> None:
        name = "SKILL.md" if topic == "skill" else f"{topic}.md"
        text = data.decode("utf-8")
        if name != "SKILL.md":
            (OUT / name).write_bytes(data)
        written.add(name)
        entries.append({
            "id": topic, "title": title(text), "file": name, "source": source,
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    for topic, path in CLIENT_TOPICS:
        add(topic, (ROOT / path).read_bytes(), REPOSITORY + path)
    for topic, path in SITE_TOPICS:
        add(topic, (arguments.site / path.lstrip("/")).read_bytes(), SITE + path)
    for topic, path in REFERENCE_TOPICS:
        add(topic, (ROOT / path).read_bytes(), REPOSITORY + path)
    for stale in OUT.glob("*.md"):
        if stale.name not in written:
            stale.unlink()
    index = {
        "schema": "chutes.vms-docs.v1",
        "site": {"origin": SITE, "date": arguments.date},
        "topics": entries,
    }
    (OUT / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"{len(entries)} topics in {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
