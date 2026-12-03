"""The SDK carries no untagged custody-release construction.

Custody proofs use ``release_nonce_binding_v2`` (the tagged custody-release slot) only; no module
under ``chutes/util`` defines or calls the untagged ``release_nonce_binding``.
"""

import re
from pathlib import Path

import chutes.util.custody_crypto as crypto


def test_v1_release_nonce_binding_is_absent():
    assert not hasattr(crypto, "release_nonce_binding")
    assert callable(crypto.release_nonce_binding_v2)
    root = Path(__file__).resolve().parents[1] / "chutes" / "util"
    pattern = re.compile(r"\brelease_nonce_binding\b")
    assert [path.name for path in sorted(root.rglob("*.py")) if pattern.search(path.read_text())] == []
