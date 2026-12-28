"""The program client's command list: an installation whose site marker
makes vms its default profile lists only the site's commands and no ``--profile`` option; every
hidden command and option still works. Without the marker everything is listed."""

import json

import pytest
import typer
from typer.testing import CliRunner

from chutes import cli
from chutes.entrypoint import website_auth as auth

SITE_COMMANDS = {
    "mcp", "skill", "docs",
    "auth", "trust", "endpoint", "ssh", "connect", "vm", "volume", "image", "container", "doctor",
    "whoami", "offers", "billing", "run", "ps", "get", "wait", "stop", "start", "rm", "verify",
    "ssh-key", "exec", "cp", "logs",
}


def _root():
    return typer.main.get_command(cli.app)


def _profile_options(command, seen=None):
    """Every ``profile`` option under ``command``, as ``(path, hidden)``."""
    found = []
    for param in getattr(command, "params", ()):
        if param.name == "profile":
            found.append((command.name, param.hidden))
    for sub in getattr(command, "commands", {}).values():
        found += _profile_options(sub)
    return found


@pytest.fixture
def vms_bundle(monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms"})


def test_a_vms_program_client_lists_only_the_site_s_commands(vms_bundle):
    root = _root()
    listed = {name for name, command in root.commands.items() if not command.hidden}
    assert listed == SITE_COMMANDS
    assert {"register", "login", "deploy", "build", "jobs", "custody", "chutefs-volumes", "mounts",
            "chutes", "images", "keys", "secrets", "export"} <= set(root.commands)
    shown = CliRunner().invoke(cli.app, ["--help"])
    assert shown.exit_code == 0
    for name in ("register", "refinger", "transfer-balance", "chutefs-volumes", "custody"):
        assert f" {name} " not in shown.output
    for name in SITE_COMMANDS:
        assert f" {name} " in shown.output


def test_a_vms_program_client_hides_profile_but_takes_it(vms_bundle):
    options = _profile_options(_root())
    assert options and all(hidden for _path, hidden in options)
    shown = CliRunner().invoke(cli.app, ["trust", "save", "--help"])
    assert shown.exit_code == 0 and "--profile" not in shown.output
    # Still accepted: an unknown site is refused as before, not as an unknown option.
    refused = CliRunner().invoke(cli.app, ["trust", "save", "--review", "x", "--profile", "other"])
    assert "No such option" not in refused.output


def test_hidden_commands_still_run(vms_bundle):
    outcome = CliRunner().invoke(cli.app, ["register", "--help"])
    assert outcome.exit_code == 0 and "Usage" in outcome.output


def test_without_a_site_marker_everything_is_listed(monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set())
    root = _root()
    assert not any(command.hidden for command in root.commands.values())
    assert not any(hidden for _path, hidden in _profile_options(root))


def test_an_unreadable_marker_hides_nothing(monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms", "other"})
    root = _root()
    assert {name for name, command in root.commands.items() if not command.hidden} >= SITE_COMMANDS
    assert "register" in {name for name, command in root.commands.items() if not command.hidden}


def test_the_site_s_help_texts():
    root = typer.main.get_command(cli.app)
    assert root.commands["connect"].help == "Check a container's machine and open a WireGuard tunnel to it."
    assert root.commands["trust"].help == "Save and show the trust file of a container, VM or endpoint review."
    assert root.commands["vm"].help == (
        "Owner VMs: unlock, key backups, Stop, Start, images and data volumes."
    )


def test_the_version_is_doctor_s(vms_bundle):
    from chutes.entrypoint import doctor

    shown = CliRunner().invoke(cli.app, ["--version"])
    assert shown.exit_code == 0 and shown.output.strip() == doctor.check_client()["detail"] == f"chutes {doctor.client_version()}"
    answer = json.loads(CliRunner().invoke(cli.app, ["--version", "--json"]).stdout)
    assert answer["ok"] is True and answer["name"] == "chutes" and answer["version"] == doctor.client_version()
    # Without anything the help is shown, as before.
    assert "Usage" in CliRunner().invoke(cli.app, []).output


def test_a_site_s_run_is_container_create(vms_bundle):
    root = _root()
    assert root.commands["run"].callback is root.commands["container"].commands["create"].callback
    assert root.commands["run"].name == "run" and not root.commands["run"].hidden
    shown = CliRunner().invoke(cli.app, ["run", "--help"])
    assert shown.exit_code == 0 and "IMAGE|OS" in shown.output and "--policy-sha256" in shown.output


def test_without_a_site_marker_run_is_the_sdk_s(monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set())
    root = _root()
    assert root.commands["run"].callback is not root.commands["container"].commands["create"].callback
