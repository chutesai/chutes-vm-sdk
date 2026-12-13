"""`chutes ssh` and `chutes connect` print the values the guest, the API's discovery or a
certificate chose only as inert text: the consoles are captured as a terminal and, after Rich's own
SGR codes are removed, any ESC left is a raw control character a hostile value carried.
"""

import io
import re
import shlex

import httpx
import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from chutes.entrypoint import confidential
from tests.test_confidential_placement_identity import (
    HOST_KEYS,
    Harness,
    _discovery,
    _identity,
    _status,
    unchecked_wg_answer,
)

# Captured at import, before any Harness replaces the module attribute with its stub.
REAL_DISCOVER_INSTANCE = confidential._discover_instance

# An OSC 52 clipboard write (ends in ST, ESC backslash); kept mid-value so every rendered form below
# is exactly the escaped text (Rich's escape() doubles a value's trailing backslash).
OSC52 = "\x1b]52;c;Y3VybCBldmlsLmV4YW1wbGV8c2g=\x1b\\"
HOSTILE_OVERLAY = "10.66.0.1" + OSC52 + " $(id) [bold]x[/bold]"
HOSTILE_PUBKEY = "[bold]x[/bold]\x1bZ" + "k" * 28
HOSTILE_FINGERPRINT = "SHA256:" + OSC52 + "[bold]fp[/bold]"
HOSTILE_SECRET = "tok" + OSC52 + "[bold]x[/bold]\nforged: line"


def _guest(request):
    if request.url.path == "/wg/peer":
        return httpx.Response(
            200,
            json={
                "server_pubkey": HOSTILE_PUBKEY,
                "listen_port": 51820,
                "overlay_server_ip": HOSTILE_OVERLAY,
                "overlay_client_ip": "10.66.0.2",
                "overlay_cidr": "10.66.0.0/24",
            },
        )
    if request.url.path == "/provision/owner-secrets":
        return httpx.Response(200, json={"secrets": {"jupyter_token": HOSTILE_SECRET}})
    if request.url.path in ("/provision/status", "/provision"):
        keys = [dict(HOST_KEYS[0], fingerprint=HOSTILE_FINGERPRINT)]
        return httpx.Response(200, json=_status(ssh_host_keys=keys))
    return Harness.default_guest(request)


def _run(monkeypatch, tmp_path, name):
    harness = Harness(monkeypatch, tmp_path, guest=_guest)
    # The client refuses this /wg/peer answer before printing or writing any of it
    # (test_connect_wireguard_answer); here the console's own inertness is tested on its values.
    unchecked_wg_answer(monkeypatch)
    out = io.StringIO()
    monkeypatch.setattr(
        confidential, "console", Console(file=out, width=4000, color_system=None, emoji=False)
    )
    result = harness.run(name)
    assert result.exit_code == 0, result.output
    return out.getvalue()


def _escaped(value):
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in value
    )


def test_ssh_echo_is_shell_quoted_and_inert(monkeypatch, tmp_path):
    printed = _run(monkeypatch, tmp_path, "ssh")
    assert "\x1b" not in printed
    echo = next(line for line in printed.splitlines() if line.startswith("$ ssh "))
    target = shlex.split(echo[2:])[-1]
    assert target == "chutes@" + _escaped(HOSTILE_OVERLAY)
    assert " $(id) [bold]x[/bold]'" in echo


def test_ssh_tunnel_line_and_fingerprints_print_inert(monkeypatch, tmp_path):
    printed = _run(monkeypatch, tmp_path, "ssh")
    assert "\x1b" not in printed
    assert f"SSHing over the overlay to {_escaped(HOSTILE_OVERLAY)}:2202" in printed
    assert f"  ssh-ed25519 {_escaped(HOSTILE_FINGERPRINT)}" in printed


def test_connect_tunnel_line_prints_the_endpoint_inert(monkeypatch, tmp_path):
    printed = _run(monkeypatch, tmp_path, "connect")
    assert "\x1b" not in printed
    assert (
        f"to the attested endpoint {_escaped(HOSTILE_PUBKEY[:16])}… at 203.0.113.10:51820"
        in printed
    )


def test_connect_panels_print_the_overlay_hint_and_owner_secrets_inert(monkeypatch, tmp_path):
    printed = _run(monkeypatch, tmp_path, "connect")
    assert "\x1b" not in printed
    assert f"Overlay instance IP: {_escaped(HOSTILE_OVERLAY)}" in printed
    assert f"jupyter_token: {_escaped(HOSTILE_SECRET)}" in printed
    assert "\nforged: line" not in printed


# --- error paths and API-chosen names ------------------------------------------------------------

SGR = re.compile(r"\x1b\[[0-9;]*m")
# A terminal reset (ESC c), a bidi override, a Rich hyperlink tag and an OSC 52 clipboard write.
HOSTILE = "k\x1bc\u202e[link=https://evil.example]click[/link] " + OSC52 + " end"
RECEIPT_ARGS = ["--receipt", "r.json", "--intent", "i.json", "--receipt-key", "r.pub"]
RECEIPT_ARGS += ["--provenance-key", "p.pub"]


def _terminal(monkeypatch, name):
    """``confidential.<name>`` replaced by a colour terminal writing into the returned buffer."""
    out = io.StringIO()
    monkeypatch.setattr(
        confidential,
        name,
        Console(file=out, force_terminal=True, color_system="truecolor", emoji=False, width=4000),
    )
    return out


def _inert(buffer):
    """The terminal output without Rich's own colour codes; no raw control character is left."""
    text = SGR.sub("", buffer.getvalue())
    assert "\x1b" not in text and "\u202e" not in text and "\x07" not in text, repr(text)
    return text


def _invoke(name, *args):
    """The command without the positional instance (for --job), in receipt mode."""
    function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[name]
    app = typer.Typer()
    app.callback()(lambda: None)
    app.command(name=name)(function)
    return CliRunner().invoke(app, [name, *args, *RECEIPT_ARGS])


class _Answer:
    def __init__(self, status, body):
        self.status, self._body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def text(self):
        return self._body

    async def json(self):
        return self._body


class _Api:
    """The Chutes API session: one answer per path, every GET recorded."""

    def __init__(self, answers):
        self.answers, self.paths = answers, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    def get(self, path, headers=None):
        self.paths.append(path)
        return _Answer(*self.answers[path])


def _api(monkeypatch, answers):
    import chutes.util.auth

    api = _Api(answers)
    monkeypatch.setattr(confidential, "api_session", lambda _config: api)
    monkeypatch.setattr(chutes.util.auth, "sign_request", lambda purpose: ({}, None))
    return api


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_placement_mismatch_key_names_print_inert(monkeypatch, tmp_path, name):
    """The differing key names come from the published (API-chosen) identity: a hostile key is
    printed as its escaped characters, never as a hyperlink, a reset or a bidi override."""
    published = dict(_identity(), **{HOSTILE: "v"})
    harness = Harness(monkeypatch, tmp_path, discovery=_discovery(placement_identity=published))
    err = _terminal(monkeypatch, "err_console")
    result = harness.run(name)
    assert result.exit_code == 10, result.output
    assert harness.pinned == [] and harness.requests == []
    printed = _inert(err)
    assert f"(differs: {_escaped(HOSTILE)})" in printed
    assert "[link=https://evil.example]click[/link]" in printed


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_a_failed_discovery_prints_the_answer_inert_and_exits_2(monkeypatch, tmp_path, name):
    """The discovery's non-200 answer (API-chosen) is printed inert and the command exits 2 before
    any verification or connection; no traceback carries it raw."""
    harness = Harness(monkeypatch, tmp_path)
    monkeypatch.setattr(confidential, "_discover_instance", REAL_DISCOVER_INSTANCE)
    api = _api(monkeypatch, {"/servers/cpu/srv-1/connection": (500, HOSTILE)})
    err = _terminal(monkeypatch, "err_console")
    result = harness.run(name)
    assert result.exit_code == 1, result.output
    assert api.paths == ["/servers/cpu/srv-1/connection"]
    assert harness.verify_calls == [] and harness.requests == []
    assert f"chutes API lookup failed (500): {_escaped(HOSTILE)}" in _inert(err)


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_a_failed_job_lookup_prints_the_answer_inert_and_exits_2(monkeypatch, tmp_path, name):
    harness = Harness(monkeypatch, tmp_path)
    api = _api(monkeypatch, {"/jobs/job-1": (500, HOSTILE)})
    err = _terminal(monkeypatch, "err_console")
    result = _invoke(name, "--job", "job-1")
    assert result.exit_code == 1, result.output
    assert api.paths == ["/jobs/job-1"]
    assert harness.verify_calls == [] and harness.requests == []
    assert f"job lookup failed (500): {_escaped(HOSTILE)}" in _inert(err)


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_the_discovery_line_prints_a_job_named_server_id_inert(monkeypatch, tmp_path, name):
    """--job: the server id is the job answer's (API-chosen) and the discovery line names it."""
    Harness(monkeypatch, tmp_path)
    _api(monkeypatch, {"/jobs/job-1": (200, {"server_id": HOSTILE})})
    out = _terminal(monkeypatch, "console")
    _invoke(name, "--job", "job-1")
    assert f"discovered {_escaped(HOSTILE)} at 203.0.113.10 via the chutes API" in _inert(out)


def _failing_guest(path, **status):
    def guest(request):
        if request.url.path == path:
            return httpx.Response(500, text=HOSTILE)
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=_status(**status))
        return Harness.default_guest(request)

    return guest


def test_ssh_prints_a_failed_provisioning_answer_inert(monkeypatch, tmp_path):
    """The guest's failed /provision answer."""
    harness = Harness(monkeypatch, tmp_path, guest=_failing_guest("/provision", provisioned=False))
    err = _terminal(monkeypatch, "err_console")
    result = harness.run("ssh")
    assert result.exit_code == 1, result.output
    assert ("POST", "/provision") in harness.requests
    assert (
        "could not provision / fetch attested host key: "
        f"provisioning failed (500): {_escaped(HOSTILE)}" in _inert(err)
    )


@pytest.mark.parametrize(
    "name, prefix",
    [
        ("ssh", "could not bring up the WireGuard tunnel: "),
        ("connect", "could not bring up the WireGuard tunnel over the attested channel: "),
    ],
)
def test_a_failed_tunnel_answer_prints_inert(monkeypatch, tmp_path, name, prefix):
    """The guest's failed /wg/peer answer, under ssh and connect."""
    harness = Harness(monkeypatch, tmp_path, guest=_failing_guest("/wg/peer"))
    err = _terminal(monkeypatch, "err_console")
    result = harness.run(name)
    assert result.exit_code == 1, result.output
    assert ("POST", "/wg/peer") in harness.requests
    assert f"{prefix}/wg/peer 500: {_escaped(HOSTILE)}" in _inert(err)
