import hashlib
import json
from pathlib import Path
import pytest
from chutes.util import mount_readiness as gate
from chutes.util.private_mounts import source_mount_manifest

DECL = {"name": "private", "volume_id": "11111111-1111-4111-8111-111111111111", "custody_policy_id": "a" * 64, "path": "/mnt/private", "mode": "rw", "required": True}


def source(extra=""):
    return "CHUTES_PRIVATE_MOUNTS = " + repr({"chute": [DECL], "jobs": {}}) + "\n" + extra


def token(code):
    return {"sub": "config", "mount_declarations": [DECL], "code_sha256": hashlib.sha256(code.encode()).hexdigest()}


def test_static_manifest_never_imports_or_runs_customer_module(tmp_path):
    marker = tmp_path / "customer-executed"
    code = source(f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n")
    assert source_mount_manifest(code) == [DECL]
    with pytest.raises(RuntimeError, match="missing"):
        gate.require_private_mounts(token(code), {"code": code, "instance_id": "instance"})
    assert not marker.exists()


def test_dynamic_or_duplicate_manifest_cannot_execute():
    for code in ["CHUTES_PRIVATE_MOUNTS = __import__('os').environ", source() + "CHUTES_PRIVATE_MOUNTS = {}", source().replace("'a", "'b", 1)]:
        with pytest.raises((ValueError, RuntimeError)):
            gate.require_private_mounts(token(code), {"code": code, "instance_id": "instance"})


def test_changed_source_is_rejected_before_readiness_io(monkeypatch):
    code = source()
    monkeypatch.setattr(gate, "_read_regular", lambda *_: pytest.fail("readiness read before source verified"))
    with pytest.raises(RuntimeError, match="digest"):
        gate.require_private_mounts(token(code), {"code": code + "# changed", "instance_id": "instance"})


def test_readiness_reader_rejects_symlink_fifo_hardlink_and_oversize(tmp_path):
    real = tmp_path / "real"; real.write_text('{}')
    symbolic = tmp_path / "symbolic"; symbolic.symlink_to(real)
    import os
    fifo = tmp_path / "fifo"; os.mkfifo(fifo)
    hard = tmp_path / "hard"; os.link(real, hard)
    large = tmp_path / "large"; large.write_bytes(b'x' * 16385)
    for path in (symbolic, fifo, hard, large):
        with pytest.raises((OSError, RuntimeError)):
            gate._read_regular(path)


def test_runtime_gate_precedes_user_import_and_secret_install():
    # Enforce placement of the fail-closed gate in the real runtime, not a copied harness.
    runtime = (Path(__file__).parents[1] / 'chutes/entrypoint/run.py').read_text()
    gate_offset = runtime.index('await asyncio.to_thread(require_private_mounts, token_data, response)')
    assert gate_offset < runtime.index('with open(chute_abspath, "w")', gate_offset)
    assert gate_offset < runtime.index('load_chute(', gate_offset)
    assert gate_offset < runtime.index('custody = token_data.get("custody_context")', gate_offset)
