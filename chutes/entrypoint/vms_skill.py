"""``vms skill``: the vms skill for coding agents, a ``SKILL.md`` that teaches an agent this client's
contract (``--json``, exit codes, idempotency keys, clean-up, verification) and its recipes.

``vms skill install`` writes it where each agent reads personal skills (tested with Claude Code
2.1.341 and Codex 0.177.0):

=======  =====================================  ===========================================
target   default (your home)                    ``--project DIR``
=======  =====================================  ===========================================
claude   ``~/.claude/skills/vms/SKILL.md``      ``DIR/.claude/skills/vms/SKILL.md``
codex    ``~/.agents/skills/vms/SKILL.md``      ``DIR/.agents/skills/vms/SKILL.md``
=======  =====================================  ===========================================

Beside it goes ``.vms-skill.json``, the SHA-256 of each file this client wrote, so ``vms skill
uninstall`` removes only those files, and only while they are unchanged (``--force`` removes them
anyway). A ``vms`` skill directory this client did not write is left alone unless ``--force``. The
skill is the same file vms.chutes.ai serves at ``/SKILL.md`` and ``vms docs skill`` prints."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Optional

import typer

from chutes import cli_contract

SKILL_NAME = "vms"
SKILL_SOURCE = Path(__file__).resolve().parent / "vms_docs" / "SKILL.md"
MANIFEST = ".vms-skill.json"
MANIFEST_SCHEMA = "chutes.vms-skill.v1"
TARGETS = ("claude", "codex")
# Each target's skills directory: under your home, and inside a project.
HOME_DIRS = {"claude": (".claude", "skills"), "codex": (".agents", "skills")}
PROJECT_DIRS = {"claude": (".claude", "skills"), "codex": (".agents", "skills")}

skill_app = typer.Typer(
    no_args_is_help=True,
    help="The vms skill for coding agents (Claude Code, Codex): install or remove its SKILL.md.",
)


def files() -> dict:
    """The skill's files, ``{name: bytes}``."""
    return {"SKILL.md": SKILL_SOURCE.read_bytes()}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def skill_dir(target: str, project: Optional[Path] = None) -> Path:
    """Where ``target`` reads the ``vms`` skill: your home's skills directory, or the project's."""
    if project is not None:
        return Path(project).expanduser().resolve().joinpath(*PROJECT_DIRS[target], SKILL_NAME)
    return Path.home().joinpath(*HOME_DIRS[target], SKILL_NAME)


def _targets(target: str) -> tuple:
    if target == "all":
        return TARGETS
    if target not in TARGETS:
        raise cli_contract.InputError("--target takes claude, codex or all.")
    return (target,)


def _refuse(code: str, message: str) -> cli_contract.CliError:
    return cli_contract.CliError(code, message, exit_code=cli_contract.EXIT_CONFLICT)


def _manifest(directory: Path) -> Optional[dict]:
    """This client's record in ``directory`` (None when there is none, or it is not one)."""
    path = directory / MANIFEST
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return None
    if (
        not isinstance(document, dict)
        or document.get("schema") != MANIFEST_SCHEMA
        or not isinstance(document.get("files"), dict)
        or not all(
            isinstance(name, str) and "/" not in name and not name.startswith(".")
            and isinstance(digest, str)
            for name, digest in document["files"].items()
        )
    ):
        return None
    return document


def _check_directory(directory: Path) -> None:
    """``directory`` (and the parents this client would make) is a real directory or absent."""
    for path in (directory, *directory.parents):
        if path.is_symlink() and path == directory:
            raise _refuse("skill_path_refused", f"{directory} is a symbolic link: nothing was written.")
        if path.exists():
            if not path.is_dir():
                raise _refuse("skill_path_refused", f"{path} is not a directory: nothing was written.")
            break


def _write(path: Path, data: bytes) -> None:
    """``data`` into ``path`` (mode 0644), replacing it atomically."""
    descriptor, temporary = tempfile.mkstemp(prefix=".vms-skill-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _client_version() -> str:
    from chutes.entrypoint.vms_account import client_version

    return client_version()


def plan_install(directory: Path, force: bool) -> list:
    """What installing into ``directory`` does: ``[(name, action, bytes)]``, action ``create``,
    ``replace`` or ``unchanged``. A ``vms`` skill this client did not write (a SKILL.md without
    this client's record, or one changed since) is refused unless ``force``."""
    _check_directory(directory)
    record = _manifest(directory)
    plan = []
    for name, data in files().items():
        path = directory / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise _refuse("skill_path_refused", f"{path} is not a regular file: nothing was written.")
        if not path.exists():
            plan.append((name, "create", data))
            continue
        current = path.read_bytes()
        if current == data:
            plan.append((name, "unchanged", data))
            continue
        ours = record is not None and record["files"].get(name) == _sha256(current)
        if not ours and not force:
            raise _refuse(
                "skill_exists",
                f"{path} was not written by this client (or was changed since): nothing was written. "
                "Add --force to replace it.",
            )
        plan.append((name, "replace", data))
    return plan


def plan_uninstall(directory: Path, force: bool) -> list:
    """What uninstalling from ``directory`` does: ``[(name, action)]``, action ``remove`` or
    ``kept`` (changed since this client wrote it; ``force`` removes it too)."""
    record = _manifest(directory)
    if record is None:
        if force and (directory / "SKILL.md").is_file() and not (directory / "SKILL.md").is_symlink():
            return [("SKILL.md", "remove")]
        return []
    plan = []
    for name, digest in sorted(record["files"].items()):
        path = directory / name
        if not path.is_file() or path.is_symlink():
            continue
        same = _sha256(path.read_bytes()) == digest
        plan.append((name, "remove" if same or force else "kept"))
    return plan


def _view(target: str, directory: Path, actions: list, dry_run: bool) -> dict:
    return {
        "kind": "skill",
        "id": f"{target}:{directory}",
        "target": target,
        "path": str(directory),
        "dry_run": dry_run,
        "files": [{"name": name, "action": action} for name, action in actions],
    }


TARGET_HELP = "claude, codex or all (default: all)."
PROJECT_HELP = (
    "A project directory: install into its .claude/skills/vms and .agents/skills/vms instead of "
    "your home's."
)


@skill_app.command("install")
def install(
    target: str = typer.Option("all", "--target", help=TARGET_HELP),
    project: Optional[Path] = typer.Option(None, "--project", help=PROJECT_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print what would be written; write nothing."),
    force: bool = typer.Option(False, "--force", help="Replace a vms skill this client did not write."),
):
    """Install the vms skill (SKILL.md) for Claude Code and Codex: ~/.claude/skills/vms and
    ~/.agents/skills/vms, or a project's with --project. Running it again updates it."""
    try:
        chosen = _targets(target)
        plans = [(name, skill_dir(name, project)) for name in chosen]
        plans = [(name, directory, plan_install(directory, force)) for name, directory in plans]
        views = []
        for name, directory, plan in plans:
            if not dry_run and any(action != "unchanged" for _, action, _ in plan):
                directory.mkdir(parents=True, exist_ok=True)
                for file_name, action, data in plan:
                    if action != "unchanged":
                        _write(directory / file_name, data)
            if not dry_run:
                record = {
                    "schema": MANIFEST_SCHEMA,
                    "client": _client_version(),
                    "files": {file_name: _sha256(data) for file_name, _, data in plan},
                }
                directory.mkdir(parents=True, exist_ok=True)
                _write(directory / MANIFEST, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode())
            actions = [(file_name, action) for file_name, action, _ in plan]
            views.append(_view(name, directory, actions, dry_run))
            for file_name, action in actions:
                verb = {"create": "Create", "replace": "Replace", "unchanged": "Unchanged"}[action]
                typer.echo(f"{'Would: ' if dry_run else ''}{verb} {directory / file_name}")
    except (ValueError, OSError, cli_contract.CliError) as exc:
        cli_contract.fail(exc)
    if not dry_run:
        typer.echo("Claude Code and Codex read it in their next session (Claude Code also in the current one).")
    cli_contract.items("skill_install", views, dry_run=dry_run)


@skill_app.command("uninstall")
def uninstall(
    target: str = typer.Option("all", "--target", help=TARGET_HELP),
    project: Optional[Path] = typer.Option(None, "--project", help=PROJECT_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print what would be removed; remove nothing."),
    force: bool = typer.Option(False, "--force", help="Also remove a SKILL.md changed since it was installed."),
):
    """Remove the vms skill this client installed: only the files it wrote and only while they are
    unchanged (--force removes changed ones too). Other files in the directory stay."""
    try:
        chosen = _targets(target)
        views = []
        for name in chosen:
            directory = skill_dir(name, project)
            plan = plan_uninstall(directory, force) if directory.is_dir() and not directory.is_symlink() else []
            if not dry_run:
                for file_name, action in plan:
                    if action == "remove":
                        (directory / file_name).unlink()
                # A kept (changed) file keeps the record, so --force can still remove it later.
                if not any(action == "kept" for _, action in plan) and (directory / MANIFEST).is_file():
                    (directory / MANIFEST).unlink()
                if directory.is_dir() and not directory.is_symlink() and not any(directory.iterdir()):
                    directory.rmdir()
            views.append(_view(name, directory, plan, dry_run))
            if not plan:
                typer.echo(f"No vms skill installed by this client in {directory}")
            for file_name, action in plan:
                if action == "remove":
                    typer.echo(f"{'Would remove' if dry_run else 'Removed'} {directory / file_name}")
                else:
                    typer.echo(f"Kept {directory / file_name}: changed since it was installed (--force removes it)")
    except (ValueError, OSError, cli_contract.CliError) as exc:
        cli_contract.fail(exc)
    cli_contract.items("skill_uninstall", views, dry_run=dry_run)


__all__ = ["skill_app", "install", "uninstall", "skill_dir", "files"]
