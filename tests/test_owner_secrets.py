"""chutes.entrypoint.owner_secrets: the workload-side half of the owner-secrets channel."""

import os
import stat

import pytest

from chutes.entrypoint import owner_secrets


@pytest.fixture
def bridge(tmp_path, monkeypatch):
    path = tmp_path / "chutes-jobssh"
    path.mkdir()
    monkeypatch.setattr(owner_secrets, "_BRIDGE_DIR", str(path))
    return path


def test_writes_only_under_an_existing_bridge_dir(bridge):
    assert owner_secrets.publish_owner_secret("jupyter_token", "tok-123") is True
    target = bridge / "owner-secrets" / "jupyter_token"
    assert target.read_text() == "tok-123"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    # No temp file left behind; a second publish replaces the value atomically.
    assert sorted(p.name for p in target.parent.iterdir()) == ["jupyter_token"]
    assert owner_secrets.publish_owner_secret("jupyter_token", "tok-456") is True
    assert target.read_text() == "tok-456"
    assert sorted(p.name for p in target.parent.iterdir()) == ["jupyter_token"]


def test_no_bridge_dir_means_no_write(tmp_path, monkeypatch):
    absent = tmp_path / "absent"
    monkeypatch.setattr(owner_secrets, "_BRIDGE_DIR", str(absent))
    assert owner_secrets.publish_owner_secret("jupyter_token", "tok") is False
    assert not absent.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "name", ["", ".", "..", "a/b", ".hidden", "a\x00b", "a\\b", None, 7]
)
def test_invalid_names_are_rejected(bridge, name):
    assert owner_secrets.publish_owner_secret(name, "value") is False
    assert not (bridge / "owner-secrets").exists()


def test_oversize_and_non_string_values_are_rejected(bridge):
    assert owner_secrets.publish_owner_secret("big", "x" * 4097) is False
    assert owner_secrets.publish_owner_secret("bytes", b"nope") is False
    assert not (bridge / "owner-secrets" / "big").exists()


def test_write_is_atomic_and_leaves_no_partial_file_on_failure(bridge, monkeypatch):
    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(owner_secrets.os, "replace", boom)
    with pytest.raises(OSError):
        owner_secrets.publish_owner_secret("jupyter_token", "tok")
    secrets_dir = bridge / "owner-secrets"
    assert not (secrets_dir / "jupyter_token").exists()
    assert list(secrets_dir.iterdir()) == []  # the temp file was removed
    assert os.path.isdir(secrets_dir)
