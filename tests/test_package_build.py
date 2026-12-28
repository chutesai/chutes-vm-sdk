"""The package's version label, its package data and the wheel scripts/build_wheel.py builds."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

from packaging.version import Version

from chutes import _version

REPO_ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.7.1+vms.20"
PACKAGE_DATA = (
    "vms-publisher.pem",
    "vms-receipt-anchors.json",
    "vms-validator-ca.pem",
    "runtime_bundle_pins.json",
    "bip39_english.txt",
    "vms_docs/index.json",
    "vms_docs/SKILL.md",
    "vms_docs/agents.md",
)


def _build_wheel_module():
    spec = importlib.util.spec_from_file_location(
        "build_wheel", REPO_ROOT / "scripts" / "build_wheel.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _build(tmp_path, name, runtime=False):
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    receipt = _build_wheel_module().build(REPO_ROOT, tmp_path / name, 1792540800, runtime)
    return tmp_path / name / receipt["wheel"], receipt


def test_the_distribution_version_is_the_base_version_with_the_release_label():
    completed = subprocess.run(
        [sys.executable, "setup.py", "--version"],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    version = completed.stdout.strip().splitlines()[-1]
    assert version == VERSION
    parsed = Version(version)
    assert parsed.public == _version.version
    assert parsed.local == "vms.20"


def test_the_wheel_installs_the_command_as_chutes_and_as_vms(tmp_path):
    wheel, _receipt = _build(tmp_path, "client")
    with zipfile.ZipFile(wheel) as archive:
        (name,) = [item for item in archive.namelist() if item.endswith(".dist-info/entry_points.txt")]
        entry_points = archive.read(name).decode()
    assert "chutes = chutes.cli:app" in entry_points
    assert "vms = chutes.cli:app" in entry_points


def test_the_package_data_files_exist():
    for name in PACKAGE_DATA:
        assert (REPO_ROOT / "chutes" / "entrypoint" / name).is_file()


def test_the_wheel_carries_the_package_data_byte_for_byte(tmp_path):
    wheel, receipt = _build(tmp_path, "client")
    assert wheel.name == f"chutes-{VERSION}-py3-none-any.whl"
    assert receipt["variant"] == "client"
    with zipfile.ZipFile(wheel) as archive:
        for name in PACKAGE_DATA:
            source = REPO_ROOT / "chutes" / "entrypoint" / name
            assert archive.read(f"chutes/entrypoint/{name}") == source.read_bytes()
        metadata = archive.read(f"chutes-{VERSION}.dist-info/METADATA").decode()
        names = archive.namelist()
    assert "License-Expression: LicenseRef-PolyForm-Shield-1.0.0" in metadata
    # vms mcp's MCP Python SDK, pinned, as the "mcp" extra (the guest runtime does not install it).
    assert 'Requires-Dist: mcp==2.3.0; extra == "mcp"' in metadata
    assert f"chutes-{VERSION}.dist-info/licenses/LICENSE" in names
    assert f"chutes-{VERSION}.dist-info/licenses/NOTICE" in names


def test_the_wheel_build_is_reproducible(tmp_path):
    """Also between builders whose umask differs: a wheel records its files' modes."""
    before = os.umask(0o002)
    try:
        first, _ = _build(tmp_path, "a")
        os.umask(0o077)
        second, _ = _build(tmp_path, "b")
    finally:
        os.umask(before)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        modes = {oct(item.external_attr >> 16 & 0o777) for item in archive.infolist() if not item.filename.endswith("/RECORD")}
    assert modes == {"0o644"}  # RECORD has a mode of its own, the same everywhere


def test_the_runtime_wheel_differs_only_in_an_empty_pin_table(tmp_path):
    client, _ = _build(tmp_path, "client")
    runtime, receipt = _build(tmp_path, "runtime", runtime=True)
    assert receipt["variant"] == "runtime"
    pins = "chutes/entrypoint/runtime_bundle_pins.json"
    with zipfile.ZipFile(client) as a, zipfile.ZipFile(runtime) as b:
        assert a.namelist() == b.namelist()
        changed = {
            name
            for name in a.namelist()
            if not name.endswith("/RECORD") and a.read(name) != b.read(name)
        }
        table = json.loads(b.read(pins))
    assert changed == {pins}
    assert table == {"schema": "chutes.runtime-bundle-pins.v1", "profiles": {}, "withdrawn": {}}


def test_the_runtime_bundle_lock_pins_the_runtime_wheel_of_this_tree(tmp_path):
    lock = json.loads((REPO_ROOT / "runtime-bundle" / "lock.json").read_text())
    runtime, receipt = _build(tmp_path, "runtime", runtime=True)
    assert lock["sdk_wheel"] == {"filename": runtime.name, "sha256": receipt["wheel_sha256"]}


def test_a_git_checkout_stages_only_tracked_package_files(tmp_path):
    module = _build_wheel_module()
    (tmp_path / "chutes").mkdir()
    (tmp_path / "chutes" / "tracked.py").write_text("")
    (tmp_path / "chutes" / "untracked.py").write_text("")
    every = [tmp_path / "chutes" / "tracked.py", tmp_path / "chutes" / "untracked.py"]
    assert module.package_files(tmp_path) == every
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for arguments in (["init", "--quiet", "."], ["add", "chutes/tracked.py"]):
        subprocess.run(["git", *arguments], cwd=tmp_path, env=environment, check=True)
    assert module.package_files(tmp_path) == [tmp_path / "chutes" / "tracked.py"]
