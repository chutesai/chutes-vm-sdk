"""``chutes register`` saves config.ini, which holds the hotkey seed, for its owner only
whatever the umask."""

import json
import os
import stat
from types import SimpleNamespace

import pytest

from chutes.entrypoint import register as register_module

pytestmark = pytest.mark.skipif(os.name != "posix", reason="asserts POSIX file modes")

SEED = "11" * 32


class _Response:
    status = 200

    async def json(self):
        return {
            "user_id": "user-1",
            "username": "alice",
            "payment_address": "5Payment",
            "fingerprint": "test-fingerprint",
        }

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


class _Session:
    def post(self, *_args, **_kwargs):
        return _Response()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def permissive_umask():
    previous = os.umask(0)
    yield
    os.umask(previous)


@pytest.fixture
def run_register(monkeypatch, tmp_path, permissive_umask):
    """Run ``register`` to its saved config.ini against a validator that accepts; returns the
    config path it saves to (its directory does not exist yet)."""
    wallets = tmp_path / "wallets"
    (wallets / "w" / "hotkeys").mkdir(parents=True)
    (wallets / "w" / "hotkeys" / "h").write_text(
        json.dumps({"ss58Address": "5Hotkey", "secretSeed": "0x" + SEED})
    )
    (wallets / "w" / "coldkeypub.txt").write_text(json.dumps({"ss58Address": "5Coldkey"}))
    config = tmp_path / "home" / ".chutes" / "config.ini"
    config.parent.parent.mkdir()

    async def ping(_config):
        return True

    # register() sets this variable itself; set here, monkeypatch restores it afterwards.
    monkeypatch.setenv("CHUTES_ALLOW_MISSING", "true")
    monkeypatch.setattr(register_module, "_ping_api", ping)
    monkeypatch.setattr(
        register_module,
        "get_generic_config",
        lambda: SimpleNamespace(api_base_url="https://validator.invalid", api_ca=None),
    )
    monkeypatch.setattr(register_module, "api_session", lambda *_a, **_k: _Session())
    monkeypatch.setattr(
        register_module,
        "Keypair",
        SimpleNamespace(create_from_seed=lambda _seed: SimpleNamespace(sign=lambda _m: b"\x01")),
    )
    monkeypatch.setattr(register_module, "CONFIG_PATH", str(config))
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")

    def run():
        register_module.register(
            config_path=None,
            username="alice",
            wallets_path=str(wallets),
            wallet="w",
            hotkey="h",
        )
        return config

    return config, run


def test_register_creates_the_config_and_its_directory_for_the_owner_only(run_register):
    config, run = run_register
    run()
    assert f"hotkey_seed = {SEED}\n" in config.read_text()
    assert _mode(config) == 0o600
    assert _mode(config.parent) == 0o700


def test_register_narrows_a_config_that_already_existed_with_a_wider_mode(run_register):
    config, run = run_register
    config.parent.mkdir()
    os.chmod(config.parent, 0o755)
    config.write_text("[auth]\nhotkey_seed = previous\n")
    os.chmod(config, 0o644)
    run()
    text = config.read_text()
    assert f"hotkey_seed = {SEED}\n" in text and "previous" not in text
    assert _mode(config) == 0o600
    # Only a directory created by the save is 0700: one that existed is left as it was.
    assert _mode(config.parent) == 0o755


def test_the_seed_is_never_in_a_file_wider_than_its_owner(run_register, monkeypatch):
    """The existing file is narrowed before the seed is written to it, not after."""
    config, run = run_register
    config.parent.mkdir()
    config.write_text("")
    os.chmod(config, 0o666)
    modes_at_write = []
    real_fdopen = os.fdopen

    def recording_fdopen(descriptor, *args, **kwargs):
        stream = real_fdopen(descriptor, *args, **kwargs)
        real_write = stream.write

        class _Recording:
            def write(self, text):
                modes_at_write.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
                return real_write(text)

            def __getattr__(self, name):
                return getattr(stream, name)

            def __enter__(self):
                stream.__enter__()
                return self

            def __exit__(self, *exc):
                return stream.__exit__(*exc)

        return _Recording()

    monkeypatch.setattr(register_module.os, "fdopen", recording_fdopen)
    run()
    assert modes_at_write == [0o600]
    assert f"hotkey_seed = {SEED}\n" in config.read_text()


def test_the_save_does_not_need_fchmod(tmp_path, permissive_umask, monkeypatch):
    """A platform without POSIX modes has no ``os.fchmod``: the config is saved all the same."""
    monkeypatch.delattr(os, "fchmod")
    config = tmp_path / ".chutes" / "config.ini"
    register_module._save_config(str(config), "[auth]\n")
    assert config.read_text() == "[auth]\n"
    assert _mode(config) == 0o600


def test_a_file_system_that_refuses_modes_does_not_stop_the_save(
    tmp_path, permissive_umask, monkeypatch
):
    def refuse(_descriptor, _mode):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refuse)
    config = tmp_path / ".chutes" / "config.ini"
    register_module._save_config(str(config), "[auth]\n")
    assert config.read_text() == "[auth]\n"
