"""Under the runtime bundle the job sshd uses the bundle's static OpenSSH (/chutes/sbin/sshd,
/chutes/libexec/sftp-server, /chutes/bin/ssh-keygen), whatever the base image has; everything else
setup_ssh_access does is the same as with a chute image's own OpenSSH.
"""

import os

import pytest

from chutes.entrypoint import ssh as ssh_module
from test_job_sshd_environment import (
    IMAGE_PATH,
    KEY_TYPES,
    _check_allow_listed,
    _job_container,
    _pinned_sshd_config,
    _record_spawns,
)

BUNDLE_MODULE = "/chutes/python/lib/python3.13/site-packages/chutes/entrypoint/ssh.py"


@pytest.mark.parametrize(
    ("module_path", "bundle"),
    [
        (BUNDLE_MODULE, True),
        ("/chutes/python/lib/python3.13/site-packages/chutes/entrypoint/ssh.pyc", True),
        ("/usr/local/lib/python3.12/site-packages/chutes/entrypoint/ssh.py", False),
        ("/app/.venv/lib/python3.12/site-packages/chutes/entrypoint/ssh.py", False),
        ("/chutes/python3/lib/chutes/entrypoint/ssh.py", False),
        ("/chutes/pythonx/chutes/entrypoint/ssh.py", False),
        ("/chutes/lib/chutes/entrypoint/ssh.py", False),
        ("/opt/chutes/python/chutes/entrypoint/ssh.py", False),
    ],
)
def test_the_bundle_is_the_sdk_loaded_from_the_bundle_s_python(module_path, bundle):
    assert ssh_module._bundle_runtime(module_path) is bundle


def test_this_checkout_is_not_the_bundle():
    assert ssh_module._bundle_runtime() is False
    assert ssh_module._openssh() == ssh_module.IMAGE_OPENSSH == {
        "sshd": "/usr/sbin/sshd",
        "sftp_server": "/usr/lib/openssh/sftp-server",
        "ssh_keygen": "ssh-keygen",
    }


def test_the_bundle_programs_are_the_bundle_build_paths():
    # runtime-bundle/build.py: sshd in sbin, sftp-server in libexec,
    # ssh-keygen in bin; the privsep path /chutes/var/empty ships in the bundle.
    assert ssh_module.BUNDLE_OPENSSH == {
        "sshd": "/chutes/sbin/sshd",
        "sftp_server": "/chutes/libexec/sftp-server",
        "ssh_keygen": "/chutes/bin/ssh-keygen",
    }


def _under_the_bundle(monkeypatch):
    monkeypatch.setattr(ssh_module, "_bundle_runtime", lambda module_path=None: True)


def _bundle_config(key_dir, image_path):
    return _pinned_sshd_config(key_dir, image_path).replace(
        "Subsystem sftp /usr/lib/openssh/sftp-server", "Subsystem sftp /chutes/libexec/sftp-server"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("image_path", [IMAGE_PATH, None], ids=["safe-path", "unsafe-path"])
async def test_under_the_bundle_sshd_sftp_and_ssh_keygen_are_the_bundle_s(
    tmp_path, monkeypatch, image_path
):
    _under_the_bundle(monkeypatch)
    key_dir, config_file = _job_container(
        monkeypatch, tmp_path, path=image_path or "relative-bin:/usr/bin"
    )
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    keygen, sshd = calls[:3], calls[3]
    assert [call["argv"] for call in keygen] == [
        ["/chutes/bin/ssh-keygen", "-t", kind, "-f", str(key_dir / f"ssh_host_{kind}_key"), "-N", ""]
        for kind in KEY_TYPES
    ]
    assert sshd["argv"] == ["/chutes/sbin/sshd", "-D", "-f", str(config_file)]
    # The config differs from the image path's only in the sftp subsystem.
    text = config_file.read_text()
    assert text == _bundle_config(key_dir, image_path)
    assert "/usr/lib/openssh/sftp-server" not in text and "/usr/sbin/sshd" not in text
    # The spawn environment allow-lists are the image path's.
    spawn_path = image_path or ssh_module._DEFAULT_PATH
    for call in calls:
        _check_allow_listed(call, {"PATH": spawn_path})


@pytest.mark.asyncio
async def test_under_the_bundle_root_keeps_permit_root_login_prohibit_password(
    tmp_path, monkeypatch
):
    """Container root (UID 0 in the container's user namespace) runs the bundle's sshd as root;
    the config adds only the root line it adds outside the bundle."""
    _under_the_bundle(monkeypatch)
    key_dir, config_file = _job_container(monkeypatch, tmp_path)
    monkeypatch.setattr(ssh_module.os, "getuid", lambda: 0)
    _, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    text = config_file.read_text()
    assert text.endswith("\nPermitRootLogin prohibit-password")
    assert "Subsystem sftp /chutes/libexec/sftp-server" in text
    assert text.count("PermitRootLogin") == 1


@pytest.mark.parametrize("uid", [1000, 0])
def test_the_config_names_the_sftp_server_it_is_given(uid):
    config = ssh_module._sshd_config("/run/chutes-jobssh", uid, None, "/chutes/libexec/sftp-server")
    assert "Subsystem sftp /chutes/libexec/sftp-server\n" in config
    assert config.endswith("PermitRootLogin prohibit-password") is (uid == 0)
    # Without one it is the running SDK's: the image's here.
    assert "Subsystem sftp /usr/lib/openssh/sftp-server\n" in ssh_module._sshd_config(
        "/run/chutes-jobssh", uid
    )


@pytest.mark.asyncio
async def test_a_missing_bundle_sshd_starts_nothing_and_never_falls_back_to_the_image_s(
    tmp_path, monkeypatch
):
    """Under the bundle there is no fallback to /usr/sbin/sshd: a missing program is a failed
    start (None), as any spawn failure is."""
    _under_the_bundle(monkeypatch)
    _job_container(monkeypatch, tmp_path)
    started = []

    def run(argv, **kwargs):
        open(argv[argv.index("-f") + 1], "w").close()

    def popen(argv, **kwargs):
        started.append(argv[0])
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(ssh_module.subprocess, "run", run)
    monkeypatch.setattr(ssh_module.subprocess, "Popen", popen)

    assert await ssh_module.setup_ssh_access() is None
    assert started == ["/chutes/sbin/sshd"]


def test_the_sftp_path_replacement_is_a_no_op_under_the_bundle(monkeypatch):
    """The bundle's image-template checks write the SDK's own config inside the bundle and point
    its sftp line at the bundle by string replacement; under the bundle the SDK already names it."""
    _under_the_bundle(monkeypatch)
    config = ssh_module._sshd_config("/work", os.getuid(), "/chutes/bin:/usr/bin:/bin")
    assert "Subsystem sftp /chutes/libexec/sftp-server\n" in config
    assert config.replace(
        "/usr/lib/openssh/sftp-server", "/chutes/libexec/sftp-server"
    ) == config
