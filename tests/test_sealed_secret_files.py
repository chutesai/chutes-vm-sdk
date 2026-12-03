import hashlib
import importlib.util
import os
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location("sealed_secret_files", Path(__file__).parents[1] / "chutes/util/sealed_secrets.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def context(*names):
    return {"sealed_secret_ids": list(names), "secrets": [{"secret_id": name, "name": name} for name in names]}


def test_exact_files_no_partial_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("CUSTODY_TEST_ONE", raising=False)
    path = tmp_path / "CUSTODY_TEST_ONE"
    path.write_text("sensitive-fixture")
    path.chmod(0o600)
    with pytest.raises(FileNotFoundError):
        module.install_sealed_secrets(context("CUSTODY_TEST_ONE", "CUSTODY_TEST_MISSING"), directory=tmp_path)
    assert "CUSTODY_TEST_ONE" not in os.environ
    module.install_sealed_secrets(context("CUSTODY_TEST_ONE"), directory=tmp_path)
    assert os.environ["CUSTODY_TEST_ONE"] == "sensitive-fixture"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "worldreadable", "oversize", "traversal"])
def test_malicious_secret_files_refused(tmp_path, kind):
    name = "FIXTURE_KEY"
    path = tmp_path / name
    if kind == "symlink":
        path.symlink_to("/etc/passwd")
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "traversal":
        name = "../passwd"
    else:
        path.write_bytes(b"x" * (65537 if kind == "oversize" else 1))
        path.chmod(0o644 if kind == "worldreadable" else 0o600)
        if kind == "hardlink":
            os.link(path, tmp_path / "alias")
    with pytest.raises((OSError, RuntimeError)):
        module.install_sealed_secrets(context(name), directory=tmp_path)


def test_api_substituted_code_refused_before_secret_use():
    approved = "print('owner code')"
    launch = {"code_sha256": hashlib.sha256(approved.encode()).hexdigest(), "custody_context": {"policy_id": "approved"}}
    module.verify_private_source(approved, launch)
    with pytest.raises(RuntimeError):
        module.verify_private_source("print('different code')", launch)
    with pytest.raises(RuntimeError):
        module.verify_private_source(approved, {"mount_declarations": [{"name": "private"}]})
