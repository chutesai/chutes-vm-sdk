"""``chutes doctor``: check this computer for the client, without changing anything.

Each check is ``ok``, ``warn`` or ``fail``, with what to do about it. Only the site check uses the
network: an anonymous ``GET /api/health`` on the site's fixed origin. The CLI session is checked on
this computer only (present, readable, not expired); nothing is sent with it."""

from __future__ import annotations

import importlib.metadata
import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Optional

import typer

from chutes import cli_contract

PYTHON = (3, 12)
# The platforms the client's self-contained bundles are built for: (system, machine) -> bundle.
PLATFORMS = {
    ("linux", "x86_64"): "linux-x86_64",
    ("linux", "amd64"): "linux-x86_64",
    ("linux", "aarch64"): "linux-aarch64",
    ("linux", "arm64"): "linux-aarch64",
    ("darwin", "arm64"): "macos-arm64",
}
MIN_GLIBC = (2, 34)
SUPPORTED = "The client runs on Linux x86-64 and arm64 (glibc 2.34 or later) and on macOS arm64."
# A tunnel interface (--wg-quick on chutes connect, chutes vm connect and chutes ssh, or a client
# without vms-tunnel): wg-quick with the userspace wireguard-go and ip; sudo unless --no-sudo.
# Everything else needs only ssh and the client's own vms-tunnel (check_tunnel).
TUNNEL_TOOLS = ("wg", "wg-quick", "wireguard-go", "ip")
TUNNEL_FIX = (
    "Only a tunnel interface (--wg-quick, as root) needs them (Debian and Ubuntu: apt-get "
    "install wireguard-tools wireguard-go iproute2)."
)
SSH_FIX = "exec, cp, logs, ssh and connect run OpenSSH's ssh (Debian and Ubuntu: apt-get install openssh-client)."
HEALTH_PATH = "/api/health"
HEALTH_TIMEOUT = (5, 10)


def _check(name: str, status: str, detail: str, fix: Optional[str] = None) -> dict:
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def check_python() -> dict:
    version = sys.version_info
    text = f"{platform.python_implementation()} {version.major}.{version.minor}.{version.micro}"
    if (version.major, version.minor) == PYTHON and platform.python_implementation() == "CPython":
        return _check("python", "ok", text)
    return _check(
        "python", "warn", text,
        "The client is built and tested for CPython 3.12; install it in a CPython 3.12 environment.",
    )


def check_platform(system=None, machine=None, libc=None) -> dict:
    """The platform against the bundles' (``PLATFORMS``); on Linux, glibc 2.34 or later."""
    machine = (machine if machine is not None else platform.machine()).lower()
    system = system if system is not None else sys.platform
    family = "darwin" if system == "darwin" else "linux" if system.startswith("linux") else system
    text = f"{system} {machine}"
    bundle = PLATFORMS.get((family, machine))
    if bundle is None:
        return _check("platform", "warn", text, SUPPORTED)
    if family != "linux":
        return _check("platform", "ok", f"{text} ({bundle})")
    library, version = libc if libc is not None else platform.libc_ver()
    parts = str(version).split(".")
    try:
        found = (int(parts[0]), int(parts[1]))
    except (IndexError, ValueError):
        found = None
    if library != "glibc" or found is None or found < MIN_GLIBC:
        named = f"{library} {version}".strip() or "an unknown C library"
        return _check("platform", "warn", f"{text}, {named}", "On Linux the client needs glibc 2.34 or later.")
    return _check("platform", "ok", f"{text} ({bundle}, glibc {version})")


def client_version() -> str:
    try:
        return importlib.metadata.version("chutes")
    except importlib.metadata.PackageNotFoundError:
        from chutes import _version

        return f"{_version.version} (a source tree, not an installed package)"


def check_client() -> dict:
    return _check("client", "ok", f"chutes {client_version()}")


def check_verifier() -> dict:
    from chutes.entrypoint import confidential

    installed = confidential._installed_verifier_version()
    if installed is None:
        return _check(
            "verifier", "fail", "chutes-attest is not installed",
            f"Connect and ssh verify machines with it: {confidential.CHUTES_ATTEST_INSTALL}",
        )
    if not confidential._verifier_version_ok(installed):
        return _check(
            "verifier", "fail", f"chutes-attest {installed} is below the supported floor",
            f"Install chutes-attest {confidential.CHUTES_ATTEST_VERSION}: "
            f"{confidential.CHUTES_ATTEST_INSTALL}",
        )
    if installed != confidential.CHUTES_ATTEST_VERSION:
        return _check(
            "verifier", "warn", f"chutes-attest {installed}",
            f"This client pins chutes-attest {confidential.CHUTES_ATTEST_VERSION}: "
            f"{confidential.CHUTES_ATTEST_INSTALL}",
        )
    return _check("verifier", "ok", f"chutes-attest {installed}")


def check_tunnel(run=None) -> dict:
    """The client's tunnel in user space (``vms-tunnel``): found, and it runs here."""
    import subprocess

    from chutes.entrypoint import vms_tunnel

    try:
        path = vms_tunnel.helper_path()
    except cli_contract.CliError as exc:
        return _check("tunnel", "warn", exc.message, exc.hint)
    run = run or subprocess.run
    try:
        answer = run([path, "version"], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return _check("tunnel", "warn", f"{path} does not run: {type(exc).__name__}", vms_tunnel.INSTALL_HINT)
    text = (answer.stdout or "").strip().splitlines()
    if answer.returncode != 0 or not text or not text[0].startswith("vms-tunnel "):
        return _check("tunnel", "warn", f"{path} does not run (exit {answer.returncode})", vms_tunnel.INSTALL_HINT)
    return _check("tunnel", "ok", cli_contract._inert(text[0]))


def check_tunnel_tools(which=None) -> list:
    which = which or shutil.which
    missing = [tool for tool in TUNNEL_TOOLS if which(tool) is None]
    checks = [
        _check("ssh", "ok", which("ssh")) if which("ssh") else _check("ssh", "warn", "ssh is not installed", SSH_FIX),
        _check("tunnel-tools", "warn", "missing: " + ", ".join(missing), TUNNEL_FIX)
        if missing
        else _check("tunnel-tools", "ok", ", ".join(TUNNEL_TOOLS)),
    ]
    if which("sudo") is None and os.geteuid() != 0:
        checks.append(_check(
            "sudo", "warn", "sudo is not installed",
            "--wg-quick runs wg-quick through sudo (or pass --no-sudo as root).",
        ))
    return checks


def check_profile(profile: Optional[str]) -> tuple:
    """``(site profile or None, check)``: the site this client uses (``--profile``, else the
    installation's default)."""
    from chutes.entrypoint import website_auth

    try:
        name = website_auth.resolve_profile(profile)
    except ValueError as exc:
        return None, _check("site", "fail", cli_contract._inert(exc), "Install the client again from its bundle.")
    if name is None:
        return None, _check(
            "site", "warn", "this client has no default website",
            "Name the site with --profile vms, or install the program client the site serves.",
        )
    origin = website_auth.SITES[name]
    how = "the installation's default" if profile is None else "--profile"
    return name, _check("site", "ok", f"{name} ({origin}), {how}")


def check_session(profile: Optional[str], now=None) -> dict:
    """The CLI session file of ``profile`` on this computer: present, readable and not expired.
    Nothing is sent."""
    from chutes.entrypoint import website_auth

    if profile is None:
        return _check("session", "warn", "no site to check a session for", "Name the site with --profile vms.")
    from chutes import vms_api

    fix = f"Run vms auth login{website_auth.profile_flag(profile)}."
    directory = Path(os.getenv("CHUTES_PROFILE_DIR", str(Path.home() / ".chutes" / "profiles")))
    now = time.time() if now is None else now
    try:
        key = vms_api.env_key(profile)
        if key is not None:
            return _check(
                "session", "ok",
                f"vms API key {vms_api.KEY.fullmatch(key).group(1)} from {vms_api.KEY_ENV} "
                "(vms whoami checks it with the site)",
            )
        from chutes import vms_gamma

        # Read only what exists: doctor creates nothing (the saved config is read only if present).
        gamma = vms_gamma.env_config(profile)
        if gamma is None and (directory / f"{profile}.gamma.json").exists():
            gamma = vms_gamma.read_config(profile)
        if gamma is not None:
            signer = vms_gamma.load_signer(gamma.wallet, gamma.hotkey, gamma.wallet_path)
            where = (
                f"{vms_gamma.WALLET_ENV} and {vms_gamma.HOTKEY_ENV}" if gamma.source == "environment"
                else "the hotkey vms auth gamma saved"
            )
            return _check(
                "session", "ok",
                f"hotkey {signer.ss58} (wallet {cli_contract._inert(signer.wallet)}, hotkey "
                f"{cli_contract._inert(signer.hotkey)}) from {where} signs requests "
                "(vms whoami checks it with the site)",
            )
        if (directory / f"{profile}.api-key.json").exists():
            saved = vms_api.read_key_file(profile)
            if saved is None:
                return _check("session", "fail", "the saved vms API key has expired", fix)
            remaining = max(0.0, (saved.expires_at or now) - now)
            when = (
                f"about {int(remaining // 86400)} days" if remaining >= 86400
                else f"about {int(remaining // 3600)} h"
            )
            user = cli_contract._inert(saved.username or "?")
            return _check(
                "session", "ok",
                f"vms API key {saved.key_id} of {user} saved on this computer; it expires in {when}",
            )
    except (ValueError, OSError, cli_contract.CliError) as exc:
        return _check("session", "fail", cli_contract._inert(exc), fix)
    if not (directory / f"{profile}.json").exists():
        return _check(
            "session", "fail",
            f"not signed in (no vms API key in {vms_api.KEY_ENV} and no saved key or CLI session on "
            "this computer)",
            fix,
        )
    try:
        value = website_auth._load_pairing(profile)
    except (ValueError, OSError) as exc:
        return _check("session", "fail", cli_contract._inert(exc), fix)
    hours = max(0, int((value["expires_at"] - now) // 3600))
    user = cli_contract._inert(value.get("username") or "?")
    return _check("session", "ok", f"signed in as {user}; the session ends in about {hours} h")


def check_site(profile: Optional[str], get=None) -> dict:
    """An anonymous ``GET /api/health`` on the site's fixed origin."""
    import requests

    from chutes.entrypoint import website_auth

    if profile is None:
        return _check("reachable", "warn", "no site to reach", "Name the site with --profile vms.")
    url = website_auth.SITES[profile] + HEALTH_PATH
    try:
        if get is None:
            with requests.Session() as session:
                session.trust_env = False
                response = session.get(url, timeout=HEALTH_TIMEOUT, allow_redirects=False)
        else:
            response = get(url)
        status = response.status_code
        body = response.json() if status == 200 else None
    except (requests.RequestException, ValueError) as exc:
        return _check(
            "reachable", "fail", f"{url}: no answer ({type(exc).__name__})",
            "Check this computer's network and HTTPS access to the site.",
        )
    if status != 200 or not isinstance(body, dict) or body.get("status") != "ok":
        return _check("reachable", "fail", f"{url} answered HTTP {status}", "Try again later.")
    return _check("reachable", "ok", f"{url} answered ok")


def run_checks(profile: Optional[str]) -> list:
    checks = [check_client(), check_python(), check_platform(), check_verifier(), check_tunnel()]
    checks += check_tunnel_tools()
    name, site = check_profile(profile)
    checks += [site, check_session(name), check_site(name)]
    return checks


def doctor(
    profile: Optional[str] = typer.Option(
        None, help="The website: vms. Default: the site this client was installed for."
    ),
):
    """Check this computer for the client: Python, platform, the verifier, the tunnel in user space
    (vms-tunnel), ssh, the tunnel interface tools, the site, the CLI session (on this computer
    only) and whether the site answers. Exit 1 if any check fails."""
    checks = run_checks(profile)
    width = max(len(check["name"]) for check in checks)
    for check in checks:
        typer.echo(f"{check['status']:<4}  {check['name']:<{width}}  {check['detail']}")
        if check["status"] != "ok" and check["fix"]:
            typer.echo(f"{'':<4}  {'':<{width}}  {check['fix']}")
    failed = [check["name"] for check in checks if check["status"] == "fail"]
    cli_contract.result("doctor", None, passed=not failed, checks=checks)
    if failed:
        raise typer.Exit(cli_contract.EXIT_ERROR)
