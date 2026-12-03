"""Receipt-log inputs (transparency mode ``chain``) for the bare-metal receipt tests (no
network): :class:`ReceiptLog` (the validator's receipt log and its signed checkpoints),
:func:`chain_receipt`, and the vms site's real receipt ``b0bb254c`` with its log rows and catalog
manifests (``fixtures/vms-bm-tdx-f2c56a05``, pinned by ``SHA256SUMS``).
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from bare_metal_support import CREATED_AT, b64, canonical_payload, sha256, spki

REAL = Path(__file__).with_name("fixtures") / "vms-bm-tdx-f2c56a05"
REAL_RELEASE_ID = "f2c56a05-1d56-4cb7-8a0f-97ff37d04614"
REAL_RECEIPT_ID = "b0bb254c67af05b5e3ec650a9ef7a3ff2d5dc82336fda531c2305f5f37821115"
REAL_BOOTSTRAP_ID = "7644e1e346789a1fbd9dd90279ee3cfe4aa9244d9723b0ae511fe89aecfcf626"


class ReceiptLog:
    """A receipt log signed by ``receipt_key`` (module docstring)."""

    def __init__(self, receipt_key):
        self.key = receipt_key
        self.key_id = spki(receipt_key.public_key())
        self.rows = []

    def append(self, receipt_id) -> dict:
        previous = self.rows[-1]["entry_sha256"] if self.rows else None
        index = len(self.rows) + 1
        digest = sha256((previous or "") + receipt_id)
        checkpoint = canonical_payload({"log_index": index, "entry_sha256": digest})
        row = {
            "log_index": index,
            "receipt_id": receipt_id,
            "entry_sha256": digest,
            "previous_entry_sha256": previous,
            "checkpoint_signature": b64(self.key.sign(checkpoint.encode("ascii"))),
            "key_id": self.key_id,
        }
        self.rows.append(row)
        return copy.deepcopy(row)

    def earlier(self, count) -> None:
        """``count`` earlier receipts of other releases (their ids only)."""
        for number in range(count):
            self.append(sha256(f"an earlier receipt {len(self.rows)} {number}"))

    def through(self, index) -> list:
        """The served rows from log index 1 through ``index``."""
        return copy.deepcopy(self.rows[:index])


def chain_receipt(receipt_kit, log, document=None) -> dict:
    """``receipt_kit``'s receipt of ``document`` (default: the kit's own document) appended to
    ``log``: transparency mode ``chain`` with its own inclusion entry, envelope v2."""
    document = copy.deepcopy(document) if document is not None else receipt_kit.document()
    receipt_id = sha256(canonical_payload(document))
    row = log.append(receipt_id)
    transparency = {
        "mode": "chain",
        "entries": [
            {
                "subject_sha256": receipt_id,
                "log_id": row["key_id"],
                "log_index": row["log_index"],
                "entry_sha256": row["entry_sha256"],
                "previous_entry_sha256": row["previous_entry_sha256"],
                "checkpoint_signature": row["checkpoint_signature"],
            }
        ],
    }
    message = (receipt_id + CREATED_AT + "\n" + sha256(canonical_payload(transparency))).encode(
        "ascii"
    )
    return {
        "receipt_id": receipt_id,
        "document": document,
        "created_at": CREATED_AT,
        "receipt_signature": {
            "key_id": receipt_kit.receipt_key_id,
            "algorithm": "ed25519",
            "version": 2,
            "signature": b64(receipt_kit.receipt_key.sign(message)),
        },
        "transparency": transparency,
    }


def own_checkpoint(receipt) -> dict:
    """The receipt's own inclusion checkpoint in chutes-attest's shape (built here, not by the
    client's function under test)."""
    entry = receipt["transparency"]["entries"][0]
    return {
        "log_index": entry["log_index"],
        "entry_sha256": entry["entry_sha256"],
        "checkpoint_signature": entry["checkpoint_signature"],
        "key_id": entry["log_id"],
    }


def real_bytes(name) -> bytes:
    """A real fixture file, checked against its ``SHA256SUMS`` line."""
    sums = dict(
        reversed(line.split("  ", 1)) for line in (REAL / "SHA256SUMS").read_text().splitlines()
    )
    raw = (REAL / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == sums[name], name
    return raw


def real_receipt() -> dict:
    return json.loads(real_bytes("receipt.json"))


def real_log() -> list:
    return json.loads(real_bytes("transparency-log.json"))


def real_entries() -> list:
    """The real bare-metal TDX entries: ``(label, selector, manifest bytes)``."""
    return [
        (item["label"], item["selector"], real_bytes(f"manifest.{item['label']}.json"))
        for item in json.loads(real_bytes("entries.json"))
    ]
