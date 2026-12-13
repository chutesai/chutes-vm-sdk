"""``vms skill install`` and ``uninstall``: the vms SKILL.md in Claude Code's and Codex's skills
directories (your home's, or a project's), a dry run that writes nothing, a skill this client did
not write left alone, and an uninstall that removes only what it wrote."""

from __future__ import annotations

import json
import re

import pytest
from typer.testing import CliRunner

from chutes import cli
from chutes.entrypoint import vms_docs, vms_skill


@pytest.fixture
def home(monkeypatch, tmp_path):
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setenv("HOME", str(path))
    return path


def run(*arguments):
    outcome = CliRunner().invoke(cli.app, ["skill", *arguments, "--json"])
    if outcome.exit_code == 0:
        return outcome.exit_code, json.loads(outcome.stdout.splitlines()[-1])
    return outcome.exit_code, json.loads(outcome.stderr.splitlines()[-1])["error"]


SKILL = vms_skill.SKILL_SOURCE.read_bytes()


def test_the_skill_is_an_agent_skill_named_vms():
    front = re.match(rb"---\nname: ([^\n]+)\ndescription: ([^\n]+)\n---\n", SKILL)
    assert front is not None
    # The Agent Skills rules Claude Code and Codex read: the name is the directory's, the
    # description 1 to 1024 characters.
    assert front.group(1) == b"vms" == vms_skill.SKILL_NAME.encode()
    assert 0 < len(front.group(2)) <= 1024
    assert len(SKILL.decode().splitlines()) < 500
    # The same file is the docs topic "skill".
    assert vms_docs.markdown(vms_docs.find("skill")).encode() == SKILL


def test_install_writes_the_skill_for_claude_code_and_codex(home):
    code, result = run("install")
    assert code == 0 and result["kind"] == "skill_install" and result["dry_run"] is False
    paths = {item["target"]: item["path"] for item in result["items"]}
    assert paths == {"claude": str(home / ".claude/skills/vms"), "codex": str(home / ".agents/skills/vms")}
    for path in paths.values():
        directory = home / path
        assert (directory / "SKILL.md").read_bytes() == SKILL
        assert (directory / "SKILL.md").stat().st_mode & 0o777 == 0o644
        record = json.loads((directory / ".vms-skill.json").read_text())
        assert record["schema"] == "chutes.vms-skill.v1" and set(record["files"]) == {"SKILL.md"}
    assert all(item["files"] == [{"name": "SKILL.md", "action": "create"}] for item in result["items"])
    code, again = run("install")
    assert code == 0 and all(item["files"] == [{"name": "SKILL.md", "action": "unchanged"}] for item in again["items"])


def test_an_older_skill_this_client_wrote_is_replaced(home):
    assert run("install", "--target", "codex")[0] == 0
    directory = home / ".agents/skills/vms"
    older = b"---\nname: vms\ndescription: an older one\n---\nold\n"
    (directory / "SKILL.md").write_bytes(older)
    record = json.loads((directory / ".vms-skill.json").read_text())
    record["files"]["SKILL.md"] = vms_skill._sha256(older)
    (directory / ".vms-skill.json").write_text(json.dumps(record))
    code, result = run("install", "--target", "codex")
    assert code == 0 and result["items"][0]["files"] == [{"name": "SKILL.md", "action": "replace"}]
    assert (directory / "SKILL.md").read_bytes() == SKILL


def test_a_dry_run_writes_nothing(home):
    code, result = run("install", "--dry-run")
    assert code == 0 and result["dry_run"] is True
    assert all(item["files"] == [{"name": "SKILL.md", "action": "create"}] for item in result["items"])
    assert not (home / ".claude").exists() and not (home / ".agents").exists()


def test_a_vms_skill_this_client_did_not_write_is_left_alone(home):
    directory = home / ".claude/skills/vms"
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text("---\nname: vms\ndescription: someone else's\n---\n")
    code, error = run("install", "--target", "claude")
    assert code == 6 and error["code"] == "skill_exists"
    assert "someone else's" in (directory / "SKILL.md").read_text()
    # Nothing was written for the other target either.
    code, _ = run("install")
    assert code == 6 and not (home / ".agents").exists()
    code, result = run("install", "--target", "claude", "--force")
    assert code == 0 and result["items"][0]["files"] == [{"name": "SKILL.md", "action": "replace"}]
    assert (directory / "SKILL.md").read_bytes() == SKILL


def test_a_symbolic_link_is_refused(home, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home / ".claude/skills").mkdir(parents=True)
    (home / ".claude/skills/vms").symlink_to(elsewhere)
    code, error = run("install", "--target", "claude")
    assert code == 6 and error["code"] == "skill_path_refused"
    assert list(elsewhere.iterdir()) == []


def test_project_installs_into_the_repository(home, tmp_path):
    project = tmp_path / "repo"
    project.mkdir()
    code, result = run("install", "--project", str(project), "--target", "all")
    assert code == 0
    assert (project / ".claude/skills/vms/SKILL.md").read_bytes() == SKILL
    assert (project / ".agents/skills/vms/SKILL.md").read_bytes() == SKILL
    assert not (home / ".claude").exists()


def test_uninstall_removes_only_what_it_wrote_while_unchanged(home):
    assert run("install")[0] == 0
    codex = home / ".agents/skills/vms"
    claude = home / ".claude/skills/vms"
    (claude / "notes.md").write_text("mine")
    (codex / "SKILL.md").write_text("changed by hand")
    code, result = run("uninstall")
    assert code == 0 and result["kind"] == "skill_uninstall"
    actions = {item["target"]: item["files"] for item in result["items"]}
    assert actions == {"claude": [{"name": "SKILL.md", "action": "remove"}],
                       "codex": [{"name": "SKILL.md", "action": "kept"}]}
    # Another file in the directory stays, and so does the directory.
    assert (claude / "notes.md").read_text() == "mine" and not (claude / "SKILL.md").exists()
    assert not (claude / ".vms-skill.json").exists()
    # The changed file stays, with this client's record, until --force.
    assert (codex / "SKILL.md").read_text() == "changed by hand" and (codex / ".vms-skill.json").exists()
    code, result = run("uninstall", "--target", "codex", "--force")
    assert code == 0 and result["items"][0]["files"] == [{"name": "SKILL.md", "action": "remove"}]
    assert not codex.exists()


def test_uninstall_without_a_skill_and_a_dry_run(home):
    code, result = run("uninstall")
    assert code == 0 and all(item["files"] == [] for item in result["items"])
    assert run("install", "--target", "claude")[0] == 0
    code, result = run("uninstall", "--dry-run")
    assert code == 0 and result["items"][0]["files"] == [{"name": "SKILL.md", "action": "remove"}]
    assert (home / ".claude/skills/vms/SKILL.md").exists()


def test_an_unknown_target_is_a_usage_error(home):
    code, error = run("install", "--target", "cursor")
    assert code == 2 and error["code"] == "usage_error"
