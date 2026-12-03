"""Resumable customer-authorized migration between independent custody authorities."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import stat
import time
import uuid

import typer
from chutes.util.custody_contracts import (
    PolicyChain,
    CustodyTransferPrepareV1,
    CustodyTransferReceiptV1,
    CustodyTransferExportV1,
    CustodyTransferImportV1,
    CustodyTransferCompleteV1,
)
from chutes.util.custody_crypto import (
    canonical_sha256,
    document_value,
    key_id,
    load_public_key,
    unsigned_document,
    verify_policy_chain,
)
from chutes.util.custody_client import CustodyAuthorityClient

transfer_app = typer.Typer(no_args_is_help=True)


def _read_checkpoint(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > 8 * 1024 * 1024
        ):
            raise ValueError("unsafe or oversized custody transfer checkpoint")
        return json.loads(stream.read(8 * 1024 * 1024 + 1))


def _save_checkpoint(path, value):
    path = Path(path)
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("custody transfer checkpoint exceeds limit")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


async def run_transfer(
    source_chain,
    successor_chain,
    keys,
    checkpoint,
    *,
    client_factory=CustodyAuthorityClient,
):
    """Persist public receipts and exact in-flight requests so lost responses can be replayed."""
    from chutes.entrypoint.custody import signed_request

    source_chain = PolicyChain.model_validate(source_chain)
    successor_chain = PolicyChain.model_validate(successor_chain)
    policy_id = unsigned_document(source_chain.policies[0])["policy_id"]
    source_policy = verify_policy_chain(source_chain, policy_id)
    successor_policy = verify_policy_chain(successor_chain, policy_id)
    if (
        successor_policy.policy_generation != source_policy.policy_generation + 1
        or document_value(successor_chain.policies[:-1])
        != document_value(source_chain.policies)
        or not set(successor_policy.authority.key_ids)
        <= set(source_policy.transfer.allowed_authority_key_ids)
        or successor_policy.authority == source_policy.authority
    ):
        raise ValueError(
            "successor chain must extend this exact approved transfer policy"
        )
    source = client_factory(source_policy.authority, policy_id)
    target = client_factory(successor_policy.authority, policy_id)
    if await source.load_policy() != source_policy:
        raise ValueError(
            "source policy changed; approve its current generation before transfer"
        )
    identity = {
        "policy_id": policy_id,
        "source_policy_sha256": canonical_sha256(source_chain),
        "successor_policy_sha256": canonical_sha256(successor_chain),
    }
    saved = _read_checkpoint(checkpoint)
    if saved is None:
        saved = {**identity, "run_id": str(uuid.uuid4()), "after_ordinal": 0}
        _save_checkpoint(checkpoint, saved)
    elif any(saved.get(k) != v for k, v in identity.items()):
        raise ValueError("checkpoint belongs to a different custody transfer")
    run = saved["run_id"]
    # Receiving policy enrollment is itself replayable before destination activation.
    recipient_request = {
        "operation": "transfer_recipient",
        "request_id": run + ":recipient",
        "policy_chain": document_value(successor_chain),
    }
    if "recipient" not in saved:
        saved["recipient"] = await target.request(
            "POST", "/transfer/recipient", signed_request(recipient_request, keys)
        )
        _save_checkpoint(checkpoint, saved)
    if await target.load_policy() != successor_policy:
        raise ValueError("destination did not enroll the approved successor chain")
    recipient = target.verify_signed(saved["recipient"])
    if (
        recipient.get("policy_id") != policy_id
        or recipient.get("authority_key_id") not in successor_policy.authority.key_ids
        or key_id(load_public_key(recipient["recipient_kek_pub"]))
        != recipient.get("recipient_kek_key_id")
    ):
        raise ValueError("destination transfer recipient identity differs")
    if "prepare_request" not in saved:
        nonce = secrets.token_hex(32)
        snapshot_response = source.verify_signed(
            await source.request(
                "POST",
                "/transfer/snapshot",
                signed_request(
                    {
                        "operation": "transfer_snapshot",
                        "policy_id": policy_id,
                        "nonce": nonce,
                    },
                    keys,
                ),
            )
        )
        if (
            snapshot_response.get("request_nonce") != nonce
            or abs(int(time.time()) - snapshot_response.get("issued_at", 0)) > 60
        ):
            raise ValueError("source transfer snapshot is not fresh")
        snapshot = snapshot_response["snapshot"]
        if (
            snapshot.get("policy_id") != policy_id
            or snapshot.get("policy_generation") != source_policy.policy_generation
        ):
            raise ValueError("source transfer snapshot policy differs")
        saved["prepare_request"] = document_value(
            CustodyTransferPrepareV1(
                request_id=run + ":prepare",
                policy_id=policy_id,
                custody_epoch=snapshot["custody_epoch"],
                new_authority=successor_policy.authority,
                new_custody_epoch=snapshot["custody_epoch"] + 1,
                state_snapshot_sha256=canonical_sha256(snapshot),
                recipient_kek_pub=recipient["recipient_kek_pub"],
                recipient_kek_key_id=recipient["recipient_kek_key_id"],
            )
        )
        _save_checkpoint(checkpoint, saved)
    prepare = CustodyTransferPrepareV1.model_validate(saved["prepare_request"])
    if (
        prepare.policy_id != policy_id
        or prepare.new_authority != successor_policy.authority
        or prepare.recipient_kek_pub != recipient["recipient_kek_pub"]
        or prepare.recipient_kek_key_id != recipient["recipient_kek_key_id"]
    ):
        raise ValueError("checkpoint recipient was changed")
    if "prepared" not in saved:
        # On success the old authority is permanently fenced, including when this response is lost.
        saved["prepared"] = await source.request(
            "POST", "/transfer/prepare", signed_request(prepare, keys)
        )
        _save_checkpoint(checkpoint, saved)
    prepared = saved["prepared"]
    receipt = CustodyTransferReceiptV1.model_validate(
        source.verify_signed(prepared["receipt"])
    )
    bundle = prepared["bundle"]
    if (
        receipt.policy_id != policy_id
        or receipt.from_custody_epoch != prepare.custody_epoch
        or receipt.to_custody_epoch != prepare.new_custody_epoch
        or receipt.successor != successor_policy.authority
        or receipt.authority_key_id not in source_policy.authority.key_ids
        or receipt.bundle_sha256 != canonical_sha256(bundle)
        or receipt.state_snapshot_sha256 != prepare.state_snapshot_sha256
        or canonical_sha256(bundle.get("snapshot")) != receipt.state_snapshot_sha256
        or bundle.get("transfer_format") != "paged-v1"
    ):
        raise ValueError("source transfer receipt or manifest differs")
    complete = CustodyTransferCompleteV1(
        request_id=run + ":complete",
        policy_id=policy_id,
        receipt=prepared["receipt"],
        bundle=bundle,
        policy_chain=successor_chain,
        authority_public_key=source.authority_keys[receipt.authority_key_id],
    )
    while saved["after_ordinal"] < bundle["manifest_count"] or (
        bundle["manifest_count"] == 0 and not saved.get("empty_imported")
    ):
        if "pending_page" not in saved:
            nonce = secrets.token_hex(32)
            query = CustodyTransferExportV1(
                request_id=run + ":export:" + str(saved["after_ordinal"]),
                policy_id=policy_id,
                to_custody_epoch=receipt.to_custody_epoch,
                after_ordinal=saved["after_ordinal"],
                nonce=nonce,
            )
            page = await source.request(
                "POST", "/transfer/export", signed_request(query, keys)
            )
            view = source.verify_signed(page)
            if view.get("request_nonce") != nonce:
                raise ValueError("source transfer page nonce differs")
            saved["pending_page"] = page
            _save_checkpoint(checkpoint, saved)
        page = saved["pending_page"]
        view = source.verify_signed(page)
        if (
            view.get("policy_id") != policy_id
            or view.get("to_custody_epoch") != receipt.to_custody_epoch
            or view.get("receipt_sha256") != prepared["receipt"]["document_sha256"]
            or view.get("after_ordinal") != saved["after_ordinal"]
            or view.get("manifest_count") != bundle["manifest_count"]
            or view.get("manifest_head_sha256") != bundle["manifest_head_sha256"]
        ):
            raise ValueError("source transfer page binding differs")
        item = CustodyTransferImportV1(
            **{
                **document_value(complete),
                "request_id": run + ":import:" + str(saved["after_ordinal"]),
                "page": page,
            }
        )
        accepted = target.verify_signed(
            await target.request("POST", "/transfer/import", signed_request(item, keys))
        )
        if (
            accepted.get("policy_id") != policy_id
            or accepted.get("to_custody_epoch") != receipt.to_custody_epoch
            or accepted.get("accepted_ordinal") != view["next_after_ordinal"]
            or accepted.get("accepted_sha256") != view["last_sha256"]
            or accepted.get("complete") != view["complete"]
            or accepted.get("state") != "receiving"
        ):
            raise ValueError("destination import acknowledgement differs")
        saved["after_ordinal"] = accepted["accepted_ordinal"]
        saved["empty_imported"] = True
        del saved["pending_page"]
        _save_checkpoint(checkpoint, saved)
    if "completion" not in saved:
        saved["completion"] = await target.request(
            "POST", "/transfer/complete", signed_request(complete, keys)
        )
        _save_checkpoint(checkpoint, saved)
    result = target.verify_signed(saved["completion"])
    if (
        result.get("policy_id") != policy_id
        or result.get("custody_epoch") != receipt.to_custody_epoch
        or result.get("receipt_sha256") != prepared["receipt"]["document_sha256"]
    ):
        raise ValueError("destination completion acknowledgement differs")
    return {
        "policy_id": policy_id,
        "custody_epoch": receipt.to_custody_epoch,
        "state": "complete",
        "checkpoint": str(checkpoint),
    }


@transfer_app.command("run")
def transfer(
    source_chain: Path,
    successor_chain: Path,
    checkpoint: Path,
    key: list[Path] = typer.Option(...),
):
    """Enroll, fence, copy and activate; repeat this command to resume an interrupted copy."""
    from chutes.entrypoint.vm import read_document, _print

    lock = os.open(
        str(checkpoint) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _print(
            asyncio.run(
                run_transfer(
                    read_document(source_chain),
                    read_document(successor_chain),
                    key,
                    checkpoint,
                )
            )
        )
    finally:
        os.close(lock)
