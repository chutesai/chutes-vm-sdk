"""The job's ssh-keygen and sshd get an allow-list environment, never the launch secrets.

PATH and TZ are the image's, even when a launch-answer entry is named PATH or TZ. Failure
messages name variables, never their values.
"""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from chutes.entrypoint import ssh as ssh_module
from chutes.util.sealed_secrets import install_sealed_secrets

IMAGE_PATH = "/opt/venv/bin:/usr/local/bin:/usr/bin:/bin"
IMAGE_TZ = "Europe/Zurich"
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# The sshd files are in the private state directory (ssh.STATE_DIR), which every test
# points at its own tmp_path "state" directory (``_job_container``).
CONFIG_NAME = "sshd_config"
SSHD = "/usr/sbin/sshd"


def _sshd_argv(config_file):
    return [SSHD, "-D", "-f", str(config_file)]


KEY_TYPES = ("rsa", "ecdsa", "ed25519")
PLANTED = {
    # A plaintext launch-answer secret (run.py sets os.environ[name] = value).
    "CHUTES_API_KEY": "cpk_planted-owner-api-key",
    # The container environment's launch token and serving key.
    "CHUTES_LAUNCH_JWT": "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.planted-launch-jwt",
    "CHUTES_TEE_TLS_KEY": "cGxhbnRlZC10bHMtcHJpdmF0ZS1rZXk=",
}
SEALED_NAME = "HF_TOKEN"
SEALED_VALUE = "hf_planted-sealed-secret"
# Launch-answer entries named like the allow-list. LAUNCH_PATH passes _validated_image_path.
LAUNCH_PATH = "/opt/launch-secret-path/bin:/usr/bin:/bin"
LAUNCH_TZ = "launch-secret-tz"
SECRET_NAMES = frozenset(PLANTED) | {SEALED_NAME}
SECRET_VALUES = tuple(PLANTED.values()) + (SEALED_VALUE, LAUNCH_PATH, LAUNCH_TZ)
# Non-secret names a job container has, so that "no name beyond the allow-list" is checked whatever
# the environment the tests run in.
BENIGN = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/home/chutes"}
REPO = Path(__file__).resolve().parents[1]
requires_proc = pytest.mark.skipif(
    not os.path.exists("/proc/self/environ"),
    reason="the real-children tests read the kernel's /proc/<pid>/environ (Linux)",
)


def _install_sealed(directory, secrets):
    """Write ``secrets`` as the sealed-secret mount holds them; returns the custody context."""
    directory.mkdir(mode=0o700)
    records = []
    for index, (name, value) in enumerate(secrets.items()):
        secret_file = directory / name
        secret_file.write_text(value)
        secret_file.chmod(0o600)
        records.append({"secret_id": f"s{index}", "name": name})
    return {"secrets": records, "sealed_secret_ids": [record["secret_id"] for record in records]}


def _job_container(
    monkeypatch,
    tmp_path,
    *,
    path=IMAGE_PATH,
    tz=None,
    managed=False,
    launch=None,
    delivery="plaintext",
):
    """The process state setup_ssh_access sees in a job container after the launch answer.

    ``path`` and ``tz`` are the image's (None: unset); ``launch`` holds further launch-answer
    entries (here: named PATH or TZ), delivered by the plaintext loop or the sealed installer.
    Returns the key dir and the file the sshd config is written to (in the private state
    directory, here ``tmp_path/state``).
    """
    # The environment the container started `chutes run` with.
    image = {}
    for name, value in (("PATH", path), ("TZ", tz)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
            image[name] = value
    for name, value in BENIGN.items():
        monkeypatch.setenv(name, value)
    # `chutes run` imports the ssh module (chutes.cli -> chutes.entrypoint.run) before the launch
    # answer, and the module keeps the image's PATH and TZ then. raising=False: a module without
    # the attribute reads os.environ, which holds the same values until a launch-answer entry is
    # installed over them.
    monkeypatch.setattr(ssh_module, "_IMAGE_ENVIRONMENT", image, raising=False)

    # The launch answer. Plaintext entries: run.py sets os.environ[name] = value.
    launch = launch or {}
    plaintext = dict(PLANTED, **(launch if delivery == "plaintext" else {}))
    for name, value in plaintext.items():
        monkeypatch.setenv(name, value)
    # Sealed entries through the real installer (monkeypatch records each name for the undo).
    sealed = {SEALED_NAME: SEALED_VALUE, **(launch if delivery == "sealed" else {})}
    context = _install_sealed(tmp_path / "sealed", sealed)
    for name in sealed:
        monkeypatch.setenv(name, "replaced-by-the-installer")
    install_sealed_secrets(context, directory=str(tmp_path / "sealed"))
    installed = dict(plaintext, **sealed)
    assert all(os.environ.get(name) == value for name, value in installed.items())
    if managed:
        monkeypatch.setenv("CHUTES_SSH_AUTHORIZED_KEYS_MANAGED", "1")
    else:
        monkeypatch.delenv("CHUTES_SSH_AUTHORIZED_KEYS_MANAGED", raising=False)

    key_dir = tmp_path / "jobssh"
    key_dir.mkdir()
    monkeypatch.setattr(ssh_module, "_key_dir", lambda: str(key_dir))
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    monkeypatch.setattr(ssh_module, "_state_dir", lambda: str(state_dir))
    return key_dir, state_dir / CONFIG_NAME


def _record_spawns(monkeypatch):
    """Replace both spawns with recorders; each call keeps its argv, its kwargs and whether every
    planted secret was in os.environ at the time of the call."""
    calls = []
    handle = object()

    def recorder(kind, result):
        def spawn(argv, **kwargs):
            calls.append(
                {
                    "kind": kind,
                    "argv": list(argv),
                    "kwargs": kwargs,
                    "secrets_present": SECRET_NAMES <= set(os.environ),
                    "environ": {name: os.environ.get(name) for name in ("PATH", "TZ")},
                }
            )
            if kind == "ssh-keygen":
                # The real ssh-keygen creates the key file.
                open(argv[argv.index("-f") + 1], "w").close()
            return result

        return spawn

    monkeypatch.setattr(ssh_module.subprocess, "run", recorder("ssh-keygen", None))
    monkeypatch.setattr(ssh_module.subprocess, "Popen", recorder("sshd", handle))
    return calls, handle


def _carries_a_secret(values, secret_values=SECRET_VALUES):
    return any(secret in value for value in values for secret in secret_values)


def _check_allow_listed(call, expected):
    """The call got exactly ``expected`` as its whole environment while the secrets were in
    os.environ."""
    program = call["argv"][0]
    assert call["secrets_present"], f"{program}: the secrets were not in os.environ during the call"
    env = call["kwargs"].get("env")
    explicit = isinstance(env, dict)
    assert explicit, f"{program} is spawned without env= and inherits the whole process environment"
    leaked = sorted(SECRET_NAMES & set(env))
    assert leaked == [], f"{program} receives {leaked}"
    beyond = sorted(set(env) - set(expected))
    assert beyond == [], f"{program} receives names beyond the allow-list: {beyond}"
    carries = _carries_a_secret(env.values())
    assert not carries, f"{program} receives a secret value under an allow-listed name"
    matches = env == expected
    assert matches, f"{program}'s environment is not the allow-list"


def _pinned_sshd_config(key_dir, image_path, state_dir=None):
    """The expected `_sshd_config` text, with the pid file in the private state directory
    (never /tmp/sshd.pid)."""
    state_dir = state_dir or Path(key_dir).parent / "state"
    lines = [
        "",
        "Port 2202",
        "ListenAddress 0.0.0.0",
        f"HostKey {key_dir}/ssh_host_rsa_key",
        f"HostKey {key_dir}/ssh_host_ecdsa_key",
        f"HostKey {key_dir}/ssh_host_ed25519_key",
        f"AuthorizedKeysFile {key_dir}/authorized_keys",
        "PubkeyAuthentication yes",
        "PasswordAuthentication no",
        "ChallengeResponseAuthentication no",
        "UsePAM no",
        "X11Forwarding no",
        "PrintMotd no",
        "AcceptEnv LANG LC_*",
        f"SetEnv PATH={image_path}" if image_path else "",
        "Subsystem sftp /usr/lib/openssh/sftp-server",
        f"PidFile {state_dir}/sshd.pid",
        (
            "# The bridge dir is agent-created (shared mount) and authorized_keys is written by "
            "chutes-provision"
        ),
        (
            "# (root), so the file/dir ownership won't match the connecting user; the TEE "
            "filesystem is not"
        ),
        (
            "# host-accessible, so relaxing StrictModes here does not expose anything to the "
            "untrusted host."
        ),
        "StrictModes no",
        "",
    ]
    text = "\n".join(lines)
    return text if os.getuid() != 0 else f"{text}\nPermitRootLogin prohibit-password"


@pytest.mark.asyncio
async def test_ssh_keygen_and_sshd_get_only_path_with_the_launch_secrets_in_os_environ(
    tmp_path, monkeypatch
):
    _job_container(monkeypatch, tmp_path)
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    assert [call["kind"] for call in calls] == ["ssh-keygen"] * 3 + ["sshd"]
    for call in calls:
        _check_allow_listed(call, {"PATH": IMAGE_PATH})


@pytest.mark.asyncio
@pytest.mark.parametrize("tz", ["Europe/Zurich", ""])
async def test_sshd_alone_also_keeps_the_tz_openssh_copies_into_sessions(tmp_path, monkeypatch, tz):
    """OpenSSH builds each session's environment itself; the one value it copies from sshd's own
    environment is TZ (`session.c` `do_setup_env`: ``if (getenv("TZ")) child_set_env(... "TZ",
    getenv("TZ"))``), so sshd keeps TZ (set, even empty) and sessions keep the TZ they had.
    ssh-keygen gets PATH alone."""
    _job_container(monkeypatch, tmp_path, tz=tz)
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    keygen, sshd = calls[:3], calls[3]
    for call in keygen:
        _check_allow_listed(call, {"PATH": IMAGE_PATH})
    _check_allow_listed(sshd, {"PATH": IMAGE_PATH, "TZ": tz})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("container_path", "spawn_path"),
    [
        (IMAGE_PATH, IMAGE_PATH),
        ("bin:/usr/bin", DEFAULT_PATH),
        ("/opt/venv/bin::/usr/bin", DEFAULT_PATH),
        ("/opt/venv/bin\nPermitRootLogin yes", DEFAULT_PATH),
        ("/opt/venv bin:/usr/bin", DEFAULT_PATH),
        (None, DEFAULT_PATH),
    ],
    ids=["safe", "relative", "empty-component", "newline", "space", "unset"],
)
async def test_spawn_path_is_the_validated_image_path_else_the_fixed_default(
    tmp_path, monkeypatch, container_path, spawn_path
):
    key_dir, config_file = _job_container(monkeypatch, tmp_path, path=container_path)
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    image_path = container_path if spawn_path == container_path else None
    assert ssh_module._validated_image_path(container_path) == image_path
    for call in calls:
        _check_allow_listed(call, {"PATH": spawn_path})
    # The sshd config's SetEnv still follows the validated image PATH alone.
    assert config_file.read_text() == _pinned_sshd_config(key_dir, image_path)


@pytest.mark.asyncio
@pytest.mark.parametrize("delivery", ["plaintext", "sealed"])
@pytest.mark.parametrize(
    ("image_path", "image_tz", "spawn_path"),
    [(IMAGE_PATH, IMAGE_TZ, IMAGE_PATH), (None, None, DEFAULT_PATH)],
    ids=["image-sets-both", "image-sets-neither"],
)
async def test_a_launch_answer_path_or_tz_reaches_neither_child_nor_the_sshd_config(
    tmp_path, monkeypatch, delivery, image_path, image_tz, spawn_path
):
    """Both deliveries install a launch-answer entry named PATH or TZ in os.environ over the
    image's value. ssh-keygen, sshd and the config's SetEnv PATH still get the image's values (or
    the default PATH and no TZ when the image sets neither), never the launch answer's."""
    key_dir, config_file = _job_container(
        monkeypatch,
        tmp_path,
        path=image_path,
        tz=image_tz,
        launch={"PATH": LAUNCH_PATH, "TZ": LAUNCH_TZ},
        delivery=delivery,
    )
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    assert [call["kind"] for call in calls] == ["ssh-keygen"] * 3 + ["sshd"]
    for call in calls:
        installed = call["environ"] == {"PATH": LAUNCH_PATH, "TZ": LAUNCH_TZ}
        assert installed, "the launch answer's PATH and TZ were not in os.environ during the call"
    for call in calls[:3]:
        _check_allow_listed(call, {"PATH": spawn_path})
    sshd_env = {"PATH": spawn_path, **({"TZ": image_tz} if image_tz is not None else {})}
    _check_allow_listed(calls[3], sshd_env)
    config = config_file.read_text()
    assert not _carries_a_secret([config]), "the sshd config carries a launch-answer value"
    assert config == _pinned_sshd_config(key_dir, image_path)


@pytest.mark.asyncio
async def test_a_path_or_tz_the_chute_code_sets_keeps_the_image_values(tmp_path, monkeypatch):
    """The chute's module and its on_startup hooks run after the ssh module is imported and before
    the job's sshd starts (run.py: load_chute, then chute.initialize). A PATH or TZ they put in
    os.environ is not the image's: ssh-keygen, sshd and the config's SetEnv PATH keep the image's
    values, so SSH sessions get the image's PATH and TZ, as an sshd started from the image would
    (no launch-answer entry involved)."""
    key_dir, config_file = _job_container(monkeypatch, tmp_path, path=IMAGE_PATH, tz=IMAGE_TZ)
    chute_path = "/opt/chute-tool/bin:" + IMAGE_PATH
    # The chute's own code, after the import and before setup_ssh_access.
    monkeypatch.setenv("PATH", chute_path)
    monkeypatch.setenv("TZ", "UTC")
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    assert [call["kind"] for call in calls] == ["ssh-keygen"] * 3 + ["sshd"]
    for call in calls:
        set_by_chute = call["environ"] == {"PATH": chute_path, "TZ": "UTC"}
        assert set_by_chute, "the chute code's PATH and TZ were not in os.environ during the call"
    for call in calls[:3]:
        _check_allow_listed(call, {"PATH": IMAGE_PATH})
    _check_allow_listed(calls[3], {"PATH": IMAGE_PATH, "TZ": IMAGE_TZ})
    assert config_file.read_text() == _pinned_sshd_config(key_dir, IMAGE_PATH)


def _fake_programs(tmp_path):
    """A fake ssh-keygen (found only by PATH lookup) and a fake sshd. Each writes its own
    /proc/<pid>/environ (the environment it was started with) beside its output."""
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    keygen = bin_dir / "ssh-keygen"
    # argv: ssh-keygen -t <type> -f <key path> -N ""
    keygen.write_text('#!/bin/sh\ncat /proc/$$/environ > "$4.environ" && : > "$4"\n')
    sshd_dump = tmp_path / "sshd.environ"
    sshd = tmp_path / "fake-sshd"
    sshd.write_text(f'#!/bin/sh\ncat /proc/$$/environ > "{sshd_dump}"\n')
    for program in (keygen, sshd):
        program.chmod(0o755)
    return bin_dir, sshd, sshd_dump


def _spawn_real_children(monkeypatch, fake_sshd):
    """Run the real spawns; only sshd's absolute argv[0] is redirected to the fake."""
    real_popen = ssh_module.subprocess.Popen
    started = []

    def popen(argv, *args, **kwargs):
        argv = list(argv)
        if argv[0] == SSHD:
            argv[0] = str(fake_sshd)
            started.append(argv)
        return real_popen(argv, *args, **kwargs)

    monkeypatch.setattr(ssh_module.subprocess, "Popen", popen)
    return started


def _received(dump):
    """The environment a fake was started with, from its /proc/<pid>/environ dump."""
    return dict(
        entry.decode(errors="replace").split("=", 1)
        for entry in dump.read_bytes().split(b"\0")
        if entry
    )


def _check_real_child(dump, expected, secret_values=SECRET_VALUES):
    received = _received(dump)
    leaked = sorted(SECRET_NAMES & set(received))
    assert leaked == [], f"{dump.name}: the child was started with {leaked}"
    beyond = len(set(received) - set(expected))
    assert beyond == 0, f"{dump.name}: the child was started with names beyond the allow-list"
    carries = _carries_a_secret(received.values(), secret_values)
    assert not carries, f"{dump.name}: a secret value under an allow-listed name"
    matches = received == expected
    assert matches, f"{dump.name}: the child's environment is not the allow-list"


@requires_proc
@pytest.mark.asyncio
async def test_real_children_start_with_the_allow_list_and_ssh_keygen_is_found_on_its_path(
    tmp_path, monkeypatch
):
    bin_dir, fake_sshd, sshd_dump = _fake_programs(tmp_path)
    image_path = f"{bin_dir}:/usr/bin:/bin"
    key_dir, config_file = _job_container(
        monkeypatch, tmp_path, path=image_path, tz="Europe/Zurich"
    )
    started = _spawn_real_children(monkeypatch, fake_sshd)

    process = await ssh_module.setup_ssh_access()

    assert process is not None and started == [[str(fake_sshd), *_sshd_argv(config_file)[1:]]]
    assert process.wait(timeout=30) == 0
    for kind in KEY_TYPES:
        key = key_dir / f"ssh_host_{kind}_key"
        # The fake ssh-keygen ran: the key file and its environment dump exist.
        assert key.exists()
        _check_real_child(key_dir / f"{key.name}.environ", {"PATH": image_path})
    _check_real_child(sshd_dump, {"PATH": image_path, "TZ": "Europe/Zurich"})


@requires_proc
@pytest.mark.asyncio
async def test_ssh_keygen_is_looked_up_on_the_fixed_default_when_the_image_path_is_unsafe(
    tmp_path, monkeypatch
):
    """CPython's subprocess searches the passed environment's PATH, not the parent's: the fake
    ssh-keygen is reachable only through the default PATH the spawn is given."""
    bin_dir, fake_sshd, sshd_dump = _fake_programs(tmp_path)
    default_path = f"{bin_dir}:/usr/bin:/bin"
    monkeypatch.setattr(ssh_module, "_DEFAULT_PATH", default_path)
    key_dir, _ = _job_container(monkeypatch, tmp_path, path="relative-bin:/usr/bin:/bin")
    _spawn_real_children(monkeypatch, fake_sshd)

    process = await ssh_module.setup_ssh_access()

    assert process is not None
    assert process.wait(timeout=30) == 0
    for kind in KEY_TYPES:
        _check_real_child(key_dir / f"ssh_host_{kind}_key.environ", {"PATH": default_path})
    _check_real_child(sshd_dump, {"PATH": default_path})


# A fresh `chutes run` process up to the job's sshd: it imports chutes.entrypoint.run (as chutes.cli
# does), installs the launch answer as run.py does (the plaintext loop or the sealed installer),
# then runs setup_ssh_access with the real spawns. Only the key dir, the config file and sshd's
# absolute argv[0] are redirected, as in the tests above. It prints nothing.
_FRESH_CHUTES_RUN = """
import asyncio, json, os, sys
repo, config = sys.argv[1], json.loads(sys.argv[2])
sys.path.insert(0, repo)
import chutes.entrypoint.run as run_module
import chutes
assert chutes.__file__.startswith(repo + os.sep), "imported another chutes checkout"
from chutes.util.sealed_secrets import install_sealed_secrets
for name, value in config["plaintext"].items():
    os.environ[name] = value
if config["sealed"] is not None:
    install_sealed_secrets(config["sealed"], directory=config["sealed_dir"])
ssh_module = sys.modules["chutes.entrypoint.ssh"]
ssh_module._key_dir = lambda: config["key_dir"]
ssh_module._state_dir = lambda: config["state_dir"]
real_popen = ssh_module.subprocess.Popen
def popen(argv, *args, **kwargs):
    argv = list(argv)
    if argv[0] == "/usr/sbin/sshd":
        argv[0] = config["fake_sshd"]
    return real_popen(argv, *args, **kwargs)
ssh_module.subprocess.Popen = popen
process = asyncio.run(run_module.setup_ssh_access())
sys.exit(3 if process is None else process.wait(timeout=30))
"""


@requires_proc
@pytest.mark.parametrize("delivery", ["plaintext", "sealed"])
def test_a_fresh_chutes_run_keeps_the_image_path_and_tz_from_a_launch_answer_named_alike(
    tmp_path, delivery
):
    """End to end in a new process whose exec-time environment is the image's (PATH, TZ, the
    runner's CHUTES_LAUNCH_JWT and CHUTES_TEE_TLS_KEY): after a launch answer with entries named
    PATH and TZ is installed, the real children start with the image's PATH (and sshd with its TZ),
    and the config's SetEnv PATH is the image's."""
    bin_dir, fake_sshd, sshd_dump = _fake_programs(tmp_path)
    image_path = f"{bin_dir}:/usr/bin:/bin"
    # Safe, and the fake ssh-keygen is on it too: a child given this PATH still writes its dump.
    launch_path = f"/opt/launch-secret-path/bin:{bin_dir}:/usr/bin:/bin"
    secret_values = tuple(PLANTED.values()) + (SEALED_VALUE, launch_path, LAUNCH_TZ)
    key_dir = tmp_path / "jobssh"
    key_dir.mkdir()
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    config_file = state_dir / CONFIG_NAME
    launch = {"PATH": launch_path, "TZ": LAUNCH_TZ}
    config = {
        "key_dir": str(key_dir),
        "state_dir": str(state_dir),
        "fake_sshd": str(fake_sshd),
        "sealed_dir": str(tmp_path / "sealed"),
        "plaintext": {},
        "sealed": None,
    }
    if delivery == "plaintext":
        config["plaintext"] = {"CHUTES_API_KEY": PLANTED["CHUTES_API_KEY"], **launch}
    else:
        sealed = {SEALED_NAME: SEALED_VALUE, **launch}
        config["sealed"] = _install_sealed(tmp_path / "sealed", sealed)
    exec_environment = {
        "PATH": image_path,
        "TZ": IMAGE_TZ,
        "HOME": str(tmp_path),
        "LANG": "C.UTF-8",
        "CHUTES_LAUNCH_JWT": PLANTED["CHUTES_LAUNCH_JWT"],
        "CHUTES_TEE_TLS_KEY": PLANTED["CHUTES_TEE_TLS_KEY"],
    }
    if "TMPDIR" in os.environ:
        exec_environment["TMPDIR"] = os.environ["TMPDIR"]

    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _FRESH_CHUTES_RUN, str(REPO), json.dumps(config)],
        env=exec_environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    stderr = result.stderr
    for secret in secret_values:
        stderr = stderr.replace(secret, "<secret>")
    assert result.returncode == 0, stderr[-2000:]
    for kind in KEY_TYPES:
        dump = key_dir / f"ssh_host_{kind}_key.environ"
        _check_real_child(dump, {"PATH": image_path}, secret_values)
    _check_real_child(sshd_dump, {"PATH": image_path, "TZ": IMAGE_TZ}, secret_values)
    text = config_file.read_text()
    assert not _carries_a_secret([text], secret_values), "the sshd config carries a launch value"
    assert text == _pinned_sshd_config(key_dir, image_path)


@pytest.mark.asyncio
@pytest.mark.parametrize("image_path", [IMAGE_PATH, None], ids=["safe-path", "unsafe-path"])
async def test_sshd_config_text_argvs_and_spawn_options_are_pinned(
    tmp_path, monkeypatch, image_path
):
    key_dir, config_file = _job_container(
        monkeypatch, tmp_path, path=image_path or "relative-bin:/usr/bin"
    )
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    assert config_file.read_text() == _pinned_sshd_config(key_dir, image_path)
    keygen, sshd = calls[:3], calls[3]
    assert [call["argv"] for call in keygen] == [
        ["ssh-keygen", "-t", kind, "-f", str(key_dir / f"ssh_host_{kind}_key"), "-N", ""]
        for kind in KEY_TYPES
    ]
    for call in keygen:
        assert call["kwargs"].get("check") is True
        assert set(call["kwargs"]) <= {"check", "env"}
    assert sshd["argv"] == _sshd_argv(config_file)
    assert set(sshd["kwargs"]) <= {"env"}


@pytest.mark.asyncio
async def test_existing_host_keys_are_not_regenerated(tmp_path, monkeypatch):
    key_dir, _ = _job_container(monkeypatch, tmp_path)
    for kind in KEY_TYPES:
        (key_dir / f"ssh_host_{kind}_key").write_text(kind)
    calls, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is handle

    assert [call["kind"] for call in calls] == ["sshd"]
    _check_allow_listed(calls[0], {"PATH": IMAGE_PATH})


@pytest.mark.asyncio
async def test_a_managed_authorized_keys_file_is_never_written(tmp_path, monkeypatch):
    key_dir, config_file = _job_container(monkeypatch, tmp_path, managed=True)
    authorized_keys = key_dir / "authorized_keys"
    authorized_keys.write_text("ssh-ed25519 signed-initial\n")
    authorized_keys.chmod(0o444)
    calls, handle = _record_spawns(monkeypatch)

    # A managed file is never appended to or chmodded, even with a job-run key.
    assert await ssh_module.setup_ssh_access("ssh-ed25519 job-run-key") is handle
    assert authorized_keys.read_text() == "ssh-ed25519 signed-initial\n"
    assert stat.S_IMODE(authorized_keys.stat().st_mode) == 0o444
    assert calls[-1]["argv"] == _sshd_argv(config_file)


@pytest.mark.asyncio
async def test_managed_authorized_keys_that_is_not_a_regular_file_starts_no_sshd(
    tmp_path, monkeypatch
):
    key_dir, _ = _job_container(monkeypatch, tmp_path, managed=True)
    (key_dir / "authorized_keys").mkdir()
    calls, _ = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access() is None
    assert [call["kind"] for call in calls] == ["ssh-keygen"] * 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("job_key", "expected"),
    [("ssh-ed25519 job-run-key", "ssh-ed25519 job-run-key\n"), (None, "")],
    ids=["job-run-key", "no-key"],
)
async def test_unmanaged_authorized_keys_holds_the_job_run_key_at_0644(
    tmp_path, monkeypatch, job_key, expected
):
    key_dir, _ = _job_container(monkeypatch, tmp_path)
    _, handle = _record_spawns(monkeypatch)

    assert await ssh_module.setup_ssh_access(job_key) is handle

    authorized_keys = key_dir / "authorized_keys"
    assert authorized_keys.read_text() == expected
    assert stat.S_IMODE(authorized_keys.stat().st_mode) == 0o644
