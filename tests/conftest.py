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
