import builtins
import os

import pytest

from chutes.entrypoint import ssh as ssh_module
from chutes.entrypoint.confidential import _host_keys_for_token


@pytest.mark.asyncio
async def test_job_run_key_does_not_write_managed_readonly_authorized_keys(tmp_path, monkeypatch):
    keyfile = tmp_path / "authorized_keys"
    keyfile.write_text("ssh-ed25519 initial\n")
    for kind in ("rsa", "ecdsa", "ed25519"):
        (tmp_path / f"ssh_host_{kind}_key").touch()
    original_open = builtins.open

    def checked_open(path, mode="r", *args, **kwargs):
        if os.fspath(path) == str(keyfile) and any(flag in mode for flag in ("w", "a", "+")):
            raise AssertionError("managed key inode was opened for writing")
        return original_open(path, mode, *args, **kwargs)

    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    monkeypatch.setenv("CHUTES_SSH_AUTHORIZED_KEYS_MANAGED", "1")
    monkeypatch.setattr(ssh_module, "_key_dir", lambda: str(tmp_path))
    monkeypatch.setattr(ssh_module, "_state_dir", lambda: str(state_dir))
    monkeypatch.setattr(builtins, "open", checked_open)
    process = object()
    monkeypatch.setattr(ssh_module.subprocess, "Popen", lambda *_args, **_kwargs: process)
    assert await ssh_module.setup_ssh_access("ssh-ed25519 initial") is process
    assert keyfile.read_text() == "ssh-ed25519 initial\n"


def test_host_keys_cannot_be_pinned_from_another_placement(monkeypatch):
    import jwt

    monkeypatch.setattr(jwt, "decode", lambda *_args, **_kwargs: {
        "scope": "workload_owner", "config_id": "a", "placement_generation": 1,
        "enrollment_generation": 2,
    })
    with pytest.raises(RuntimeError, match="placement changed"):
        _host_keys_for_token({"placed_config_id": "b", "ssh_host_keys": []}, "token")
    with pytest.raises(RuntimeError, match="generation changed"):
        _host_keys_for_token({"placed_config_id": "a", "placement_generation": 2}, "token")
