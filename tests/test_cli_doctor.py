"""``chutes doctor``: local checks (Python, platform, verifier, tunnel tools, the site, the CLI
session on this computer) and one anonymous request to the site's health route; text and --json;
exit 1 only when a check fails."""

import json
import time

import pytest
import requests
from typer.testing import CliRunner

from chutes import cli
from chutes.entrypoint import doctor, website_auth as auth
from owner_vm_support import pair


class Health:
    def __init__(self, status=200, body=None, error=None):
        self.status, self.body, self.error = status, body, error
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        outcome = self

        class Response:
            status_code = outcome.status

            def json(self):
                return outcome.body if outcome.body is not None else {"status": "ok"}

        return Response()


@pytest.fixture
def healthy(monkeypatch):
    """Every check passes except what a test changes: the verifier, the tools and the site."""
    from chutes.entrypoint import confidential

    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms"})
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: confidential.CHUTES_ATTEST_VERSION)
    monkeypatch.setattr(doctor, "check_python", lambda: doctor._check("python", "ok", "CPython 3.12.3"))
    monkeypatch.setattr(doctor, "check_platform", lambda: doctor._check("platform", "ok", "linux x86_64"))
    monkeypatch.setattr(doctor.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(doctor, "check_tunnel", lambda: doctor._check("tunnel", "ok", "vms-tunnel 1"))
    health = Health()
    real = doctor.check_site
    monkeypatch.setattr(doctor, "check_site", lambda profile: real(profile, get=health))
    return health


def _run(*arguments):
    return CliRunner().invoke(cli.app, ["doctor", *arguments])


def _checks(outcome):
    return {check["name"]: check for check in json.loads(outcome.stdout)["checks"]}


def test_a_ready_computer_passes(healthy, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    outcome = _run("--json")
    assert outcome.exit_code == 0, outcome.output
    document = json.loads(outcome.stdout)
    assert document["kind"] == "doctor" and document["passed"] is True and document["ok"] is True
    checks = _checks(outcome)
    assert [name for name, check in checks.items() if check["status"] != "ok"] == []
    assert {"client", "python", "platform", "verifier", "tunnel", "ssh", "tunnel-tools", "site",
            "session", "reachable"} <= set(checks)
    assert "signed in as owner" in checks["session"]["detail"]
    assert healthy.urls == ["https://vms.chutes.ai/api/health"]


def test_text_output_names_each_check(healthy, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    outcome = _run()
    assert outcome.exit_code == 0
    assert "ok    session" in outcome.stdout
    assert "ok    reachable" in outcome.stdout


def test_no_session_fails_with_the_sign_in_command(healthy, monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    outcome = _run("--json")
    assert outcome.exit_code == 1
    document = json.loads(outcome.stdout)
    assert document["passed"] is False and document["ok"] is False and document["exit_code"] == 1
    session = _checks(outcome)["session"]
    assert session["status"] == "fail" and session["fix"] == "Run vms auth login."
    assert not (tmp_path / "profiles").exists()  # doctor creates nothing


def test_an_ended_session_fails(healthy, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    value = auth._load("vms")
    auth._save("vms", {**value, "expires_at": time.time() - 1})
    outcome = _run("--json")
    assert outcome.exit_code == 1
    assert _checks(outcome)["session"]["status"] == "fail"


@pytest.mark.parametrize(
    "change",
    [{"status": 503}, {"body": {"status": "down"}}, {"error": requests.ConnectionError("down")}],
)
def test_an_unreachable_site_fails(healthy, monkeypatch, tmp_path, change):
    pair(monkeypatch, tmp_path)
    for name, value in change.items():
        setattr(healthy, name, value)
    outcome = _run("--json")
    assert outcome.exit_code == 1
    assert _checks(outcome)["reachable"]["status"] == "fail"


def test_missing_tunnel_tools_warn_but_do_not_fail(healthy, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(doctor.shutil, "which", lambda tool: None if tool in ("wg-quick", "wireguard-go") else f"/usr/bin/{tool}")
    outcome = _run("--json")
    assert outcome.exit_code == 0
    tools = _checks(outcome)["tunnel-tools"]
    assert tools["status"] == "warn" and "wg-quick" in tools["detail"] and "wireguard-go" in tools["detail"]


def test_a_missing_verifier_fails(healthy, monkeypatch, tmp_path):
    from chutes.entrypoint import confidential

    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(confidential, "_installed_verifier_version", lambda: None)
    outcome = _run("--json")
    assert outcome.exit_code == 1
    verifier = _checks(outcome)["verifier"]
    assert verifier["status"] == "fail" and confidential.CHUTES_ATTEST_INSTALL in verifier["fix"]


def test_without_a_default_site_doctor_warns_and_skips_the_network(monkeypatch, tmp_path):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set())
    monkeypatch.setattr(doctor, "check_verifier", lambda: doctor._check("verifier", "ok", "x"))
    monkeypatch.setattr(requests, "Session", lambda: pytest.fail("no request without a site"))
    checks = {check["name"]: check for check in doctor.run_checks(None)}
    assert checks["site"]["status"] == "warn" and checks["reachable"]["status"] == "warn"


@pytest.mark.parametrize(
    ("system", "machine", "libc", "status"),
    [
        ("linux", "x86_64", ("glibc", "2.39"), "ok"),
        ("linux", "aarch64", ("glibc", "2.34"), "ok"),
        ("darwin", "arm64", ("", ""), "ok"),
        ("linux", "x86_64", ("glibc", "2.31"), "warn"),
        ("linux", "aarch64", ("", ""), "warn"),
        ("darwin", "x86_64", ("", ""), "warn"),
        ("win32", "amd64", ("", ""), "warn"),
    ],
)
def test_the_platform_check_accepts_the_bundles_platforms(system, machine, libc, status):
    check = doctor.check_platform(system, machine, libc)
    assert check["status"] == status, check
    if status == "warn":
        assert "glibc 2.34" in check["fix"]


def test_python_and_platform_checks():
    assert doctor.check_python()["name"] == "python"
    assert doctor.check_platform()["status"] in ("ok", "warn")
