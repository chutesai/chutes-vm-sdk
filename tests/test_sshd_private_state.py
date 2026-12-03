"""The job sshd's files never live directly in a shared /tmp (another container user could plant
links there): they live in a private 0700 directory owned by the running user, and the config is
renamed into place, so an existing name, even a symlink, is never followed.
"""

import os
import stat

import pytest

from chutes.entrypoint import ssh as ssh_module
from test_job_sshd_environment import KEY_TYPES, _record_spawns

UID = os.getuid()


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture
def run_dir(tmp_path, monkeypatch):
    """A stand-in for /run (``STATE_DIR``'s parent) and for a user's /tmp."""
    run = tmp_path / "run"
    run.mkdir()
    user_tmp = tmp_path / "tmp"
    user_tmp.mkdir()
    user_tmp.chmod(0o1777)
    monkeypatch.setattr(ssh_module, "STATE_DIR", str(run / "chutes-ssh"))
    monkeypatch.setattr(ssh_module, "_USER_TMP", str(user_tmp))
    return run, user_tmp


def test_the_state_directory_is_created_private(run_dir):
    run, _ = run_dir
    path = ssh_module._state_dir()
    assert path == str(run / "chutes-ssh")
    info = os.lstat(path)
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == UID and _mode(path) == 0o700
    # An existing private directory is reused.
    assert ssh_module._state_dir() == path


@pytest.mark.parametrize("root", [True, False])
@pytest.mark.parametrize("planted", ["symlink", "open-mode", "file"])
def test_a_planted_or_loose_state_path_is_never_used(run_dir, monkeypatch, tmp_path, root, planted):
    run, user_tmp = run_dir
    monkeypatch.setattr(ssh_module, "_is_root", lambda: root)
    target = run / "chutes-ssh"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if planted == "symlink":
        target.symlink_to(elsewhere)
    elif planted == "open-mode":
        target.mkdir()
        target.chmod(0o777)
    else:
        target.write_text("not a directory")
    path = ssh_module._state_dir()
    assert path != str(target)
    # Root gets a fresh /run/chutes-ssh-* directory; another user a fresh one in its /tmp.
    assert os.path.dirname(path) == str(run if root else user_tmp)
    assert os.path.basename(path).startswith("chutes-ssh-")
    info = os.lstat(path)
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == UID and _mode(path) == 0o700
    assert list(elsewhere.iterdir()) == []


def test_a_user_that_cannot_create_it_gets_a_fresh_private_directory(run_dir):
    run, user_tmp = run_dir
    run.chmod(0o500)  # /run is not writable to a non-root user
    try:
        path = ssh_module._state_dir()
    finally:
        run.chmod(0o700)
    assert os.path.dirname(path) == str(user_tmp) and _mode(path) == 0o700
    assert ssh_module._state_dir() != path  # never a fixed, guessable name


def test_the_config_replaces_a_planted_symlink_without_following_it(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("root's file\n")
    (state / "sshd_config").symlink_to(victim)
    path = ssh_module._write_private(str(state), "sshd_config", "Port 2202\n")
    assert path == str(state / "sshd_config")
    assert victim.read_text() == "root's file\n"
    assert not os.path.islink(path) and open(path).read() == "Port 2202\n"
    assert _mode(path) == 0o600
    assert sorted(entry.name for entry in state.iterdir()) == ["sshd_config"]


@pytest.mark.asyncio
@pytest.mark.parametrize("bridge", [True, False])
async def test_every_sshd_file_is_in_the_private_directory(tmp_path, monkeypatch, run_dir, bridge):
    run, user_tmp = run_dir
    bridge_dir = tmp_path / "chutes-jobssh"
    if bridge:
        bridge_dir.mkdir()
    monkeypatch.setattr(ssh_module, "_JOBSSH_DIR", str(bridge_dir))
    monkeypatch.delenv("CHUTES_SSH_AUTHORIZED_KEYS_MANAGED", raising=False)
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    state = run / "chutes-ssh"
    config = state / "sshd_config"
    key_dir = bridge_dir if bridge else state
    assert calls[-1]["argv"] == ["/usr/sbin/sshd", "-D", "-f", str(config)]
    text = config.read_text()
    assert f"PidFile {state}/sshd.pid" in text
    assert f"AuthorizedKeysFile {key_dir}/authorized_keys" in text
    for kind in KEY_TYPES:
        assert f"HostKey {key_dir}/ssh_host_{kind}_key" in text
    assert [call["argv"][call["argv"].index("-f") + 1] for call in calls[:3]] == [
        str(key_dir / f"ssh_host_{kind}_key") for kind in KEY_TYPES
    ]
    assert (key_dir / "authorized_keys").exists()
    # Nothing at a fixed name in /tmp (/tmp/sshd.pid, /tmp/ssh_host_* or /tmp/authorized_keys),
    # and nothing in the user /tmp stand-in.
    for fixed in (" /tmp/sshd", " /tmp/ssh_host_", " /tmp/authorized_keys"):
        assert fixed not in text
    assert list(user_tmp.iterdir()) == []
    assert _mode(state) == 0o700 and _mode(config) == 0o600


def test_the_pid_file_follows_the_state_directory_and_defaults_to_the_key_dir():
    config = ssh_module._sshd_config("/keys", 0, None, "/chutes/libexec/sftp-server", "/run/chutes-ssh")
    assert "PidFile /run/chutes-ssh/sshd.pid\n" in config
    # A caller that names no state directory keeps the pid file with its keys.
    assert "PidFile /work/sshd.pid\n" in ssh_module._sshd_config("/work", 1000)
