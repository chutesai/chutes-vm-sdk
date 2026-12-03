"""Customer-held signing keys and independent custody authority operations."""
from __future__ import annotations
import asyncio
import hashlib
import os
from pathlib import Path
import secrets
import uuid
from typing import Optional

import typer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.config import get_config
from chutes.entrypoint.vm import read_document, request, _print, _id
from chutes.util.custody_contracts import CustodyPolicyV1, PolicyChain, SignedRequest
from chutes.util.custody_crypto import (canonical_bytes, derive_policy_id, document_value, key_id,
    load_public_key, public_pem, seal_envelope, sign_document, unsigned_document, verify_policy_chain)
from chutes.util.custody_client import CustodyAuthorityClient

custody_app = typer.Typer(no_args_is_help=True)
keys_app = typer.Typer(no_args_is_help=True)
policy_app = typer.Typer(no_args_is_help=True)
volumes_app = typer.Typer(no_args_is_help=True)
custody_app.add_typer(keys_app, name="keys")
custody_app.add_typer(policy_app, name="policy")
custody_app.add_typer(volumes_app, name="volumes")


def write_private(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def load_keys(paths):
    result = []
    for path in paths:
        with path.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError("signing key file exceeds limit")
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("custody owner signing keys must be Ed25519")
        result.append(key)
    if not result:
        raise ValueError("at least one customer signing key is required")
    return result


def signed_request(document, paths):
    keys = load_keys(paths)
    return SignedRequest(signed=sign_document(document, keys), public_keys={key_id(k): public_pem(k) for k in keys})


def policy_client(path):
    chain = PolicyChain.model_validate(read_document(path))
    policy_id = unsigned_document(chain.policies[0])["policy_id"]
    policy = verify_policy_chain(chain, policy_id)
    return policy, chain, CustodyAuthorityClient(policy.authority, policy.policy_id)


@keys_app.command("init")
def key_init(output: Path):
    """Generate an owner signing key locally; refuses to overwrite any file."""
    key = ed25519.Ed25519PrivateKey.generate()
    write_private(output, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public = Path(str(output) + ".pub")
    write_private(public, public_pem(key).encode())
    _print({"key_id": key_id(key), "public_key": str(public)})


@keys_app.command("register")
def register_keys(key: list[Path] = typer.Option(...), threshold: int = 1):
    keys = load_keys(key)
    document = {"operation": "register_keys", "user_id": get_config().auth.user_id,
                "registration_id": str(uuid.uuid4()), "key_ids": sorted(key_id(k) for k in keys), "threshold": threshold}
    _print(request("POST", "/custody/keys", document_value(signed_request(document, key))))


@keys_app.command("rotate")
def rotate_keys(new_key: list[Path] = typer.Option(...), old_key: list[Path] = typer.Option(...), threshold: int = 1):
    new = load_keys(new_key)
    document = {"operation": "register_keys", "user_id": get_config().auth.user_id,
                "registration_id": str(uuid.uuid4()), "key_ids": sorted(key_id(k) for k in new), "threshold": threshold}
    _print(request("POST", "/custody/keys", document_value(signed_request(document, old_key + new_key))))


@policy_app.command("new")
def new_policy(template: Path, output: Path, key: list[Path] = typer.Option(...)):
    """Validate explicit authority, recipients, recovery and selector pins from a template."""
    document = read_document(template)
    keys = load_keys(key)
    owner = get_config().auth.user_id
    document.update(owner_id=owner, policy_generation=1,
                    policy_id=derive_policy_id([key_id(k) for k in keys], owner))
    document.setdefault("signers", {"key_ids": sorted(key_id(k) for k in keys), "threshold": len(keys)})
    # No fabricated hardware pins, recovery roots, expiry or authority identity.
    policy = CustodyPolicyV1.model_validate(document)
    write_private(output, canonical_bytes(policy))
    _print({"policy_id": policy.policy_id, "document": str(output)})


@policy_app.command("sign")
def sign_policy(document: Path, output: Path, key: list[Path] = typer.Option(...), previous_chain: Optional[Path] = None):
    policy = CustodyPolicyV1.model_validate(read_document(document))
    keys = load_keys(key)
    previous = read_document(previous_chain) if previous_chain else {"policies": [], "public_keys": {}}
    chain = PolicyChain(policies=previous["policies"] + [document_value(sign_document(policy, keys))],
        public_keys={**previous["public_keys"], **{key_id(k): public_pem(k) for k in keys}})
    verify_policy_chain(chain, policy.policy_id)
    write_private(output, canonical_bytes(chain))


@policy_app.command("submit")
def submit_policy(chain_file: Path):
    policy, chain, client = policy_client(chain_file)
    async def submit():
        await client.request("POST", "/policies", SignedRequest(signed=chain.policies[-1], public_keys=chain.public_keys))
        approved = await client.load_policy()
        if approved != policy:
            raise ValueError("authority returned a different policy")
    asyncio.run(submit())
    _print(request("POST", "/custody/policies", document_value(chain)))


@policy_app.command("show")
def show_policy(chain_file: Path):
    policy, _, _ = policy_client(chain_file)
    _print(document_value(policy))


@policy_app.command("retire")
def retire_policy(policy_id: str, document: Path):
    body = SignedRequest.model_validate(read_document(document))
    _print(request("POST", f"/custody/policies/{policy_id}/retire", document_value(body)))


async def state_for(client, policy, keys, subjects=None):
    nonce = secrets.token_hex(32)
    body = None
    if subjects is not None:
        body = document_value(signed_request({"operation": "state_read", "policy_id": policy.policy_id,
                                             "nonce": nonce, "subjects": subjects}, keys))
    return await client.state(nonce, body)


@custody_app.command("state")
def state(chain_file: Path, key: list[Path] = typer.Option(...), subject: list[str] = typer.Option([]), output: Optional[Path] = None):
    policy, _, client = policy_client(chain_file)
    _, signed = asyncio.run(state_for(client, policy, key, subject))
    if output:
        write_private(output, canonical_bytes(signed))
    else:
        _print(signed)


async def deposit_value(policy, client, keys, *, subject_kind, subject_id, value=None):
    """Retain the signed encrypted request before delivery; retries never mint keys."""
    from chutes.util.custody_contracts import CustodyEnvelopeV1
    from chutes.util.custody_crypto import verify_document
    from chutes.util.custody_deposit import deposit_record, DepositStateError

    if value is not None and (not isinstance(value, bytes) or len(value) != 32):
        raise DepositStateError("Initial subject key must contain 32 bytes")
    signing_keys = load_keys(keys)
    public_keys = {key_id(key): public_pem(key) for key in signing_keys}
    intent = {
        "policy_sha256": hashlib.sha256(canonical_bytes(policy)).hexdigest(),
        "api_base_url": get_config().generic.api_base_url,
        "owner_id": get_config().auth.user_id,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "signers": sorted(public_keys),
        "input_sha256": (
            hashlib.sha256(value).hexdigest() if value is not None else None
        ),
    }
    if intent["owner_id"] != policy.owner_id:
        raise DepositStateError("Deposit owner differs from policy")
    with deposit_record(policy.policy_id, subject_kind, subject_id) as record:
        saved = record.read()
        fresh = saved is None
        if saved is None:
            state, _ = await client.state(secrets.token_hex(32))
            envelope = seal_envelope(
                secrets.token_bytes(32) if value is None else value,
                load_public_key(state.kek_pub),
                policy_id=policy.policy_id,
                policy_generation=policy.policy_generation,
                subject_kind=subject_kind,
                subject_id=subject_id,
                key_epoch=1,
            )
            body = signed_request(
                {
                    "operation": "deposit",
                    "policy_id": policy.policy_id,
                    "custody_epoch": state.custody_epoch,
                    "envelope": document_value(envelope),
                },
                keys,
            )
            saved = document_value(
                sign_document(
                    {"version": 1, "intent": intent, "request": document_value(body)},
                    signing_keys,
                )
            )
        try:
            retained = verify_document(saved, public_keys, policy.signers)
            if (
                set(retained) != {"version", "intent", "request"}
                or type(retained["version"]) is not int
                or retained["version"] != 1
                or retained["intent"] != intent
            ):
                raise ValueError("Conflicting deposit intent")
            body = SignedRequest.model_validate(retained["request"])
            document = verify_document(body.signed, public_keys, policy.signers)
            envelope = CustodyEnvelopeV1.model_validate(document["envelope"])
            if (
                set(document) != {"operation", "policy_id", "custody_epoch", "envelope"}
                or document["operation"] != "deposit"
                or document["policy_id"] != policy.policy_id
                or type(document["custody_epoch"]) is not int
                or document["custody_epoch"] < 1
                or body.public_keys != public_keys
                or body.recipient_evidence is not None
                or (
                    envelope.envelope_kind,
                    envelope.policy_id,
                    envelope.policy_generation,
                    envelope.subject_kind,
                    envelope.subject_id,
                    envelope.key_epoch,
                )
                != (
                    "custody",
                    policy.policy_id,
                    policy.policy_generation,
                    subject_kind,
                    subject_id,
                    1,
                )
            ):
                raise ValueError("Conflicting deposit request")
        except (ValueError, TypeError, KeyError) as exc:
            raise DepositStateError(
                "Deposit resume state differs from this request"
            ) from exc
        if fresh:
            record.save(saved)
        await client.request("POST", "/envelopes", body)
        return envelope, body


def deposit_failure():
    # Never surface request bodies, private record contents or rich traceback locals.
    typer.echo(
        "Key deposit did not complete. Keep its private custody-deposits resume "
        "record and retry the same command; changed or unsafe state is refused.",
        err=True,
    )
    raise typer.Exit(2) from None


def mirror_deposit(body):
    from chutes.entrypoint.vm import _request_async

    # The general CLI request wrapper prints server error bodies. These deposit
    # commands instead emit only their bounded retry message on any failure.
    return asyncio.run(_request_async("POST", "/custody/envelopes", document_value(body)))


@volumes_app.command("create")
def create_volume(name: str, chain_file: Path, replication_factor: int = 3):
    policy, _, _ = policy_client(chain_file)
    _print(request("POST", "/storage/volumes", {"name": name,
        "replication_factor": replication_factor, "custody_policy_id": policy.policy_id}))


@volumes_app.command("keygen-deposit")
def volume_keygen_deposit(
    volume_id: str, chain_file: Path, key: list[Path] = typer.Option(...)
):
    try:
        policy, _, client = policy_client(chain_file)
        _, body = asyncio.run(
            deposit_value(
                policy,
                client,
                key,
                subject_kind="volume_key",
                subject_id=_id(volume_id),
            )
        )
        result = mirror_deposit(body)
    except Exception:
        deposit_failure()
    _print(result)


@volumes_app.command("keygen")
def volume_keygen(output: Path):
    """Generate a volume key locally without sending plaintext to any service."""
    write_private(output, secrets.token_bytes(32))


@volumes_app.command("deposit")
def volume_deposit(
    volume_id: str,
    chain_file: Path,
    content_key: Path,
    key: list[Path] = typer.Option(...),
):
    try:
        with content_key.open("rb") as stream:
            raw = stream.read(33)
        if len(raw) != 32:
            raise ValueError("content key must be exactly 32 bytes")
        policy, _, client = policy_client(chain_file)
        _, body = asyncio.run(
            deposit_value(
                policy,
                client,
                key,
                subject_kind="volume_key",
                subject_id=_id(volume_id),
                value=raw,
            )
        )
        result = mirror_deposit(body)
    except Exception:
        deposit_failure()
    _print(result)


@volumes_app.command("activate")
def activate_volume(
    volume_id: str, chain_file: Path, key: list[Path] = typer.Option(...)
):
    policy, _, _ = policy_client(chain_file)
    body = signed_request({"operation": "state_read", "policy_id": policy.policy_id,
                           "nonce": secrets.token_hex(32), "subjects": [_id(volume_id)]}, key)
    _print(request("POST", f"/custody/volumes/{volume_id}/activate", document_value(body)))


@volumes_app.command("bind-default")
def bind_default_volume(volume_id: str, chute_id: str, chain_file: Path,
                        key: list[Path] = typer.Option(...)):
    """Approve an existing custody volume as this chute's default volume."""
    policy, _, _ = policy_client(chain_file)
    body = signed_request({"operation": "bind_default_volume", "request_id": str(uuid.uuid4()),
                           "policy_id": policy.policy_id, "volume_id": _id(volume_id),
                           "chute_id": _id(chute_id)}, key)
    _print(request("POST", "/custody/default-volumes/bind", document_value(body)))


OPERATIONS = {"rotate": "/epochs/rotate", "revoke": "/revocations", "writer-acquire": "/writers/acquire",
              "writer-renew": "/writers/renew",
              "commit": "/commits", "transfer-recipient": "/transfer/recipient", "transfer-prepare": "/transfer/prepare",
              "transfer-complete": "/transfer/complete", "recovery-export": "/recovery/broker-bundle"}


@custody_app.command("submit-operation")
def submit_operation(operation: str, chain_file: Path, document: Path, output: Path,
                     key: list[Path] = typer.Option(...)):
    """Sign and submit a typed owner operation; authority enforces epochs and replay fencing."""
    if operation not in OPERATIONS:
        raise typer.BadParameter("unknown custody operation")
    policy, _, client = policy_client(chain_file)
    value = read_document(document)
    if value.get("policy_id") != policy.policy_id:
        raise typer.BadParameter("operation names another policy")
    async def submit():
        await client.load_policy()
        result = await client.request("POST", OPERATIONS[operation], signed_request(value, key))
        client.verify_signed(result)
        return result
    result = asyncio.run(submit())
    write_private(output, canonical_bytes(result))


def _operation_command(operation):
    def command(chain_file: Path, document: Path, output: Path, key: list[Path] = typer.Option(...)):
        submit_operation(operation, chain_file, document, output, key)
    return command


for _operation in OPERATIONS:
    custody_app.command(_operation)(_operation_command(_operation))


from chutes.entrypoint.custody_transfer import transfer_app  # noqa: E402
custody_app.add_typer(transfer_app, name="transfer")
