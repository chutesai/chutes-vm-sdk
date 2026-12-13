"""The verification transcript prints text chosen by the API, the validator, an attested document
or a certificate only as inert text: ``_console_text`` escapes Rich markup and shows control and
format characters as backslash escapes.
"""

import io
import tempfile
from types import SimpleNamespace

import pytest
import typer
from rich.console import Console

from chutes.entrypoint import confidential, receipt_verification

LINK = "[link=https://evil.example/p]https://chutes.ai/verify[/link]"
OSC52 = "\x1b]52;c;Y3VybCBldmlsLmV4YW1wbGV8c2g=\x1b\\"
HOSTILE_TEXT = {
    "link_markup": "x" + LINK,
    "stray_closing_tag": "x[/]",
    "style_markup": "x[conceal]hidden",
    "osc52_clipboard": "x" + OSC52,
    "bidi_override": "x\u202egnp.exe",
}


def _capture(monkeypatch):
    # emoji codes off, as in the SDK's own consoles.
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(
        confidential, "console", Console(file=out, width=4000, color_system=None, emoji=False)
    )
    monkeypatch.setattr(
        confidential, "err_console", Console(file=err, width=4000, color_system=None, emoji=False)
    )
    return out, err


@pytest.mark.parametrize("case", sorted(HOSTILE_TEXT))
def test_console_text_is_inert(case):
    """Rendered through Rich (inside a style tag, as the SDK prints it), the text reads exactly as
    its escaped form: no tag interpreted, no raw control or format character, nothing raised."""
    value = HOSTILE_TEXT[case]
    expected = "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii") for char in value
    )
    buffer = io.StringIO()
    Console(file=buffer, width=500, color_system=None).print(
        "[red]" + confidential._console_text(value) + "[/red]"
    )
    assert buffer.getvalue().rstrip("\n") == expected
    assert confidential._console_text("a\nb") == "a\\nb"
    assert confidential._console_text("a\nb", keep_newlines=True) == "a\nb"


def test_manifest_path_transcript_prints_served_text_inert(monkeypatch, tmp_path):
    """Through `_verify_or_exit` (manifest path, verifier stubbed): the discovered host, a check
    detail, the placement identity and the GCE identity carry markup and control characters; the
    run still verifies and every one of them is printed literally."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"schema": "signed"}')
    out, err = _capture(monkeypatch)

    class Manifest:
        @classmethod
        def load(cls, path):
            return cls()

    async def verify_instance(**kwargs):
        return SimpleNamespace(
            passed=True,
            checks=[SimpleNamespace(name="quote", passed=True, detail="served " + LINK + " [/] " + OSC52)],
            tee_type="tdx",
            pinned_cert_pem="certificate",
            placement_identity={"config_id": "x" + LINK + "[/]", "instance_id": "i" + OSC52},
            gcp_instance_identity={"project_id": "p[/]" + OSC52, "zone": "z", "instance_id": "1"},
            quote=None,
        )

    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (verify_instance, Manifest, None, lambda *args: None, None),
    )
    host = "td" + LINK + "[/]"
    result = confidential._verify_or_exit(
        host, 8443, str(manifest), None, False, 1, "/trusted/manifest.sig", "/trusted/cosign.pub"
    )
    assert result.passed is True
    printed = out.getvalue() + err.getvalue()
    assert f"Verifying td{LINK}[/] directly" in printed
    assert f"Attestation verification for td{LINK}[/]:8443" in printed
    assert "served " + LINK + " [/] \\x1b]52;c;" in printed
    assert "'config_id': 'x" + LINK + "[/]'" in printed
    assert "instance p[/]\\x1b]52;c;" in printed
    assert "VERIFIED" in printed
    assert "\x1b" not in printed


def test_receipt_mode_error_is_printed_inert(monkeypatch):
    _, err = _capture(monkeypatch)

    def failing(*args, **kwargs):
        raise ValueError("served " + LINK + "\n" + OSC52 + " [/]")

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", failing)
    with pytest.raises(typer.Exit) as error:
        confidential._verify_or_exit(
            "host", 8443, None, None, False, 30, receipt_path="r", intent_path="i",
            receipt_key="k", provenance_key="p", l0_publisher_keys="l0",
        )
    assert error.value.exit_code == 1
    line = next(line for line in err.getvalue().splitlines() if "could not complete" in line)
    assert LINK in line and "\\n" in line and "\\x1b]52;c;" in line and "[/]" in line
    assert "\x1b" not in err.getvalue()


# Rich replaces `:name:` emoji codes even with markup off; the transcript title's port and the
# discovery line's host come from the API's answer.
EMOJI_CODES = "cfg:cross_mark:x:smile:"


def test_sdk_consoles_never_replace_emoji_codes():
    for target in (confidential.console, confidential.err_console):
        with target.capture() as captured:
            target.print("placement: " + EMOJI_CODES, markup=False)
            target.print("[red]" + confidential._console_text(EMOJI_CODES) + "[/red]")
        assert captured.get() == f"placement: {EMOJI_CODES}\n{EMOJI_CODES}\n"


def test_transcript_title_port_and_discovery_host_are_inert(monkeypatch):
    """A port or host carrying markup is printed as its characters: no hyperlink, no style."""
    out, _ = _capture(monkeypatch)
    port = "8443 " + LINK
    # A wide row, so the table (and its title) is not wrapped.
    row = SimpleNamespace(name="quote", passed=True, detail="d" * 200)
    result = SimpleNamespace(passed=True, checks=[row], quote=None)
    confidential._render_verification(result, "td.example", port)
    assert f"Attestation verification for td.example:8443 {LINK}" in out.getvalue()
    host = "td" + LINK
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {"host": host, "provision_token": "tok", "ssh_port": 2202},
    )
    target = confidential._resolve_target(
        "server-1", None, 8443, 8444, 2202, None, "/trusted/user/manifest.json"
    )
    assert target["host"] == host
    assert f"discovered server-1 at {host} via the chutes API" in out.getvalue()
    assert "\x1b" not in out.getvalue()


HOSTILE_PORT_VALUES = {
    "markup": "8443 " + LINK,
    "string": "8443",
    "bool": True,
    "zero": 0,
    "too_large": 65536,
}


@pytest.mark.parametrize("name", ["attest_port", "provision_port", "wg_port", "serving_port"])
@pytest.mark.parametrize("case", sorted(HOSTILE_PORT_VALUES))
def test_discovery_ports_are_accepted_only_as_valid_ports(monkeypatch, name, case):
    """Every discovery port is an int 1..65535 (optional ones may be null): anything else exits 2
    before any connection, without printing the value."""
    out, err = _capture(monkeypatch)
    value = HOSTILE_PORT_VALUES[case]
    monkeypatch.setattr(
        confidential,
        "_discover_instance",
        lambda instance: {"host": "203.0.113.10", "provision_token": "tok", name: value},
    )
    with pytest.raises(typer.Exit) as exited:
        confidential._resolve_target(
            "server-1", None, 8443, 8444, 2202, None, "/trusted/user/manifest.json"
        )
    assert exited.value.exit_code == 1
    assert f"discovery named an invalid {name}" in err.getvalue()
    assert "evil.example" not in out.getvalue() + err.getvalue()
    assert "discovered server-1" not in out.getvalue()
    if name in ("wg_port", "serving_port"):
        monkeypatch.setattr(
            confidential,
            "_discover_instance",
            lambda instance: {"host": "203.0.113.10", "provision_token": "tok", name: None},
        )
        target = confidential._resolve_target(
            "server-1", None, 8443, 8444, 2202, None, "/trusted/user/manifest.json"
        )
        assert target[name] is None
