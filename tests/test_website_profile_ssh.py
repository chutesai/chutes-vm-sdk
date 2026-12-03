import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.entrypoint import website_auth as auth


def test_profile_identity_is_protected_reused_and_separate_from_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    credential = auth._profile_path("vms")
    credential.write_bytes(b"credential fixture")
    public, private = auth.profile_ssh_identity("vms")
    path = Path(private)
    before = path.read_bytes()
    assert path != credential
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    key = serialization.load_ssh_private_key(before, password=None)
    assert isinstance(key, ed25519.Ed25519PrivateKey)
    assert (
        public
        == key.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    assert auth.profile_ssh_identity("vms") == (public, private)
    assert path.read_bytes() == before and credential.read_bytes() == b"credential fixture"
    assert not list(path.parent.glob(".owner-ssh-*"))


@pytest.mark.parametrize("kind", ["symlink", "mode", "fifo", "invalid", "oversize"])
def test_profile_identity_rejects_unsafe_existing_file_without_replacing_it(
    monkeypatch, tmp_path, kind
):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    path = auth._profile_path("vms").with_suffix(".ssh-ed25519")
    target = tmp_path / "untouched"
    target.write_bytes(b"target")
    if kind == "symlink":
        path.symlink_to(target)
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    else:
        path.write_bytes(b"invalid" if kind != "oversize" else b"x" * 16385)
        path.chmod(0o644 if kind == "mode" else 0o600)
    with pytest.raises((ValueError, OSError)):
        auth.profile_ssh_identity("vms")
    assert target.read_bytes() == b"target"
    assert path.lstat()


def test_concurrent_profile_identity_wins_without_overwrite(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )

    def other_process_published(source, target):
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        raise FileExistsError()

    monkeypatch.setattr(auth.os, "link", other_process_published)
    public, private = auth.profile_ssh_identity("vms")
    assert Path(private).read_bytes() == raw
    assert (
        public
        == key.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    assert not list(Path(private).parent.glob(".owner-ssh-*"))
