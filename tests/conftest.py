import pytest

import chutes.config
from chutes.entrypoint import _shared


@pytest.fixture(autouse=True)
def _clear_td_native_predicate_cache():
    """is_td_native_env freezes at first call for process lifetime (lru_cache); no test may
    inherit another test's frozen value, and none may leak its own."""
    _shared.is_td_native_env.cache_clear()
    yield
    _shared.is_td_native_env.cache_clear()


@pytest.fixture(autouse=True)
def _isolate_developer_chutes_config(monkeypatch, tmp_path):
    """Never let a developer's ~/.chutes/config.ini (or CHUTES_API_CA) leak into the tests:
    chutes.config caches the parsed config at import, so every test points the SDK at an absent
    config.
    """
    monkeypatch.setattr(
        chutes.config, "CONFIG_PATH", str(tmp_path / "absent-config.ini")
    )
    monkeypatch.setattr(chutes.config, "_config", None)
    monkeypatch.delenv("CHUTES_API_CA", raising=False)
    chutes.config.get_generic_config.cache_clear()
    yield
    chutes.config.get_generic_config.cache_clear()


@pytest.fixture(autouse=True)
def _vms_cli_contract_defaults(monkeypatch):
    """The agent contract's environment never leaks into a test: no JSON or --yes from the
    environment, and no retries of a rate-limited answer (a test of them sets its own budget).
    CliRunner input stands for a person at a terminal, so the contract's prompts are asked; a test
    of the no-terminal rules patches ``cli_contract.interactive`` back. (Autouse fixtures are set
    up in name order: this one comes after ``_clear_td_native_predicate_cache``, so the shared
    ``monkeypatch`` is undone before that fixture's teardown.)"""
    from chutes import cli_contract
    from chutes.util import rate_limit

    for name in (cli_contract.JSON_ENV, cli_contract.YES_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(rate_limit.WAIT_ENV, "0")
    monkeypatch.setattr(cli_contract, "interactive", lambda: True)


@pytest.fixture(autouse=True)
def _isolate_tunnel_directory(monkeypatch, tmp_path):
    """No test writes the developer's tunnel directory (~/.config/chutes/wg): its files go under
    the test's own directory (a test of the directory sets its own)."""
    from chutes.entrypoint import confidential

    directory = tmp_path / "wg-dir"

    def conf_dir():
        directory.mkdir(mode=0o700, exist_ok=True)
        return directory

    monkeypatch.setattr(confidential, "_wg_conf_dir", conf_dir)


@pytest.fixture(autouse=True)
def _vms_tunnel_stand_in(monkeypatch, tmp_path, tmp_path_factory):
    """A stand-in for the client's vms-tunnel program (CHUTES_VMS_TUNNEL), so a command that
    checks for it before connecting finds one, and a session directory of the test's own
    (CHUTES_SESSION_DIR). A test of the tunnel itself sets its own."""
    helper = tmp_path_factory.getbasetemp() / "vms-tunnel-stand-in"
    if not helper.exists():
        helper.write_text("#!/bin/sh\necho 'vms-tunnel 1 (stand-in)'\n")
        helper.chmod(0o755)
    monkeypatch.setenv("CHUTES_VMS_TUNNEL", str(helper))
    monkeypatch.setenv("CHUTES_SESSION_DIR", str(tmp_path / "vms-sessions"))


@pytest.fixture(autouse=True)
def _gpu_verifier(monkeypatch):
    """The GPU tests stand in for NVIDIA's verdict, so any installed chutes-attest serves them; the
    tests of the version rule set it back."""
    from chutes.entrypoint import confidential

    monkeypatch.setattr(confidential, "gpu_verifier_problem", lambda: None)
