"""Initial key delivery survives uncertain transport without minting another key."""

import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
import pytest
from typer.testing import CliRunner

from chutes import config
from chutes.entrypoint import custody, private_storage, vm
from chutes.util.custody_contracts import CustodyPolicyV1
from chutes.util.custody_crypto import (
    canonical_bytes,
    document_value,
    key_id,
    open_envelope,
    public_pem,
    unsigned_document,
    verify_document,
)

VOLUME = "11111111-1111-4111-8111-111111111111"
FILESYSTEM = "22222222-2222-4222-8222-222222222222"
OWNER = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def setup(monkeypatch, tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "owner.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    policy = CustodyPolicyV1(
        policy_id="a" * 64,
        owner_id=OWNER,
        policy_generation=1,
        custody_mode="customer",
        authority={
            "endpoint": "https://authority.test",
            "ca_sha256": "b" * 64,
            "ca_pem": "test CA",
            "key_ids": ["c" * 64],
        },
        signers={"key_ids": [key_id(key)], "threshold": 1},
        recovery={"key_ids": ["d" * 64], "threshold": 1},
        issued_at=1,
        not_after=4000000000,
    )
    kek = x25519.X25519PrivateKey.generate()
    client = SimpleNamespace(
        state=AsyncMock(
            return_value=(
                SimpleNamespace(
                    kek_pub=public_pem(kek),
                    custody_epoch=1,
                ),
                None,
            )
        ),
        request=AsyncMock(return_value={"ok": True}),
    )
    monkeypatch.setattr(custody, "policy_client", lambda _: (policy, None, client))
    monkeypatch.setattr(
        custody,
        "get_config",
        lambda: SimpleNamespace(
            auth=SimpleNamespace(user_id=OWNER),
            generic=SimpleNamespace(api_base_url="https://api.test"),
        ),
    )
    monkeypatch.setattr(config, "CONFIG_PATH", str(tmp_path / "config.ini"))
    monkeypatch.setattr(vm, "_request_async", AsyncMock(return_value={"ok": True}))
    return SimpleNamespace(
        root=tmp_path,
        key=key,
        path=path,
        policy=policy,
        client=client,
        kek=kek,
        chain=tmp_path / "chain.json",
    )


def invoke(setup, kind="volume", content=None):
    if kind == "metadata":
        app, args = private_storage.volumes_app, ["metadata-key-deposit", FILESYSTEM]
    elif content is not None:
        app, args = custody.volumes_app, ["deposit", VOLUME]
    else:
        app, args = custody.volumes_app, ["keygen-deposit", VOLUME]
    args += [str(setup.chain)]
    if content is not None:
        args += [str(content)]
    return CliRunner().invoke(app, args + ["--key", str(setup.path)])


def record_path(setup):
    return next((setup.root / "custody-deposits").glob("*.json"))


@pytest.mark.parametrize("supplied", [False, True])
def test_authority_accepted_api_mirror_failed_replays_exact_request(
    setup, monkeypatch, supplied
):
    accepted, mirrors = [], []
    content = setup.root / "content.key" if supplied else None
    if content is not None:
        content.write_bytes(os.urandom(32))

    async def authority(method, path, body):
        assert (method, path) == ("POST", "/envelopes")
        document = verify_document(body.signed, body.public_keys, setup.policy.signers)
        assert document["custody_epoch"] == 1
        value = document_value(body)
        if accepted and value != accepted[0]:
            raise ValueError("subject already has a different envelope")
        accepted.append(value)
        return {"envelope_id": document["envelope"]["envelope_id"]}

    async def mirror(method, path, body):
        assert (method, path) == ("POST", "/custody/envelopes")
        document = verify_document(
            body["signed"], body["public_keys"], setup.policy.signers
        )
        mirrors.append(body)
        if len(mirrors) == 1:
            raise RuntimeError("transport failed after authority committed")
        return {"envelope_id": document["envelope"]["envelope_id"]}

    setup.client.request.side_effect = authority
    monkeypatch.setattr(vm, "_request_async", mirror)
    first = invoke(setup, content=content)
    assert first.exit_code != 0
    second = invoke(setup, content=content)
    assert second.exit_code == 0, second.output
    assert accepted[0] == accepted[1] == mirrors[0] == mirrors[1]
    assert (
        json.loads(second.output)["envelope_id"]
        == unsigned_document(setup.client.request.call_args.args[2].signed)["envelope"][
            "envelope_id"
        ]
    )
    assert setup.client.state.await_count == 1
    third = invoke(setup, content=content)
    assert third.exit_code == 0
    assert len(accepted) == 3 and accepted[2] == accepted[0]


@pytest.mark.parametrize("kind", ["volume", "metadata"])
def test_authority_uncertain_retry_keeps_key_and_private_ciphertext_only(
    setup, monkeypatch, kind
):
    from chutes.util.custody_contracts import CustodyEnvelopeV1

    bodies = []

    async def authority(method, path, body):
        # Durability must precede the first potentially accepted request.
        assert record_path(setup).is_file()
        bodies.append(document_value(body))
        if len(bodies) == 1:
            raise TimeoutError("unknown authority result")
        assert bodies[-1] == bodies[0]
        return {"ok": True}

    setup.client.request.side_effect = authority
    monkeypatch.setattr(custody, "request", lambda *a: {"ok": True})
    assert invoke(setup, kind).exit_code == 2
    assert invoke(setup, kind).exit_code == 0
    assert setup.client.state.await_count == 1
    envelope = CustodyEnvelopeV1.model_validate(
        unsigned_document(
            setup.client.request.call_args.args[2].signed,
        )["envelope"]
    )
    plaintext = open_envelope(envelope, setup.kek)
    assert len(plaintext) == 32
    raw = record_path(setup).read_bytes()
    assert plaintext not in raw and setup.path.read_bytes() not in raw
    assert record_path(setup).stat().st_mode & 0o777 == 0o600
    assert record_path(setup).parent.stat().st_mode & 0o777 == 0o700
    assert record_path(setup).stat().st_nlink == 1


def test_changed_supplied_key_or_generated_intent_rejected_before_network(
    setup, monkeypatch
):
    monkeypatch.setattr(custody, "request", lambda *a: {"ok": True})
    content = setup.root / "content.key"
    content.write_bytes(b"a" * 32)
    assert invoke(setup, content=content).exit_code == 0
    original = record_path(setup).read_bytes()
    content.write_bytes(b"b" * 32)
    assert invoke(setup, content=content).exit_code == 2
    assert invoke(setup).exit_code == 2
    assert setup.client.request.await_count == setup.client.state.await_count == 1
    assert record_path(setup).read_bytes() == original


@pytest.mark.parametrize("change", ["policy", "api", "owner", "signer"])
def test_changed_policy_or_identity_rejected_before_network(setup, monkeypatch, change):
    monkeypatch.setattr(custody, "request", lambda *a: {"ok": True})
    assert invoke(setup).exit_code == 0
    if change == "policy":
        monkeypatch.setattr(
            custody,
            "policy_client",
            lambda _: (
                setup.policy.model_copy(update={"policy_generation": 2}),
                None,
                setup.client,
            ),
        )
    elif change == "signer":
        setup.path.write_bytes(
            ed25519.Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    else:
        monkeypatch.setattr(
            custody,
            "get_config",
            lambda: SimpleNamespace(
                auth=SimpleNamespace(
                    user_id=OWNER if change == "api" else "other-owner"
                ),
                generic=SimpleNamespace(api_base_url="https://other-api.test"),
            ),
        )
    assert invoke(setup).exit_code == 2
    assert setup.client.request.await_count == 1


def test_insufficient_signing_threshold_never_creates_a_resume_record(
    setup, monkeypatch
):
    monkeypatch.setattr(
        custody,
        "policy_client",
        lambda _: (
            setup.policy.model_copy(update={"signers": setup.policy.recovery}),
            None,
            setup.client,
        ),
    )
    assert invoke(setup).exit_code == 2
    assert not list((setup.root / "custody-deposits").glob("*.json"))
    setup.client.request.assert_not_awaited()


@pytest.mark.parametrize(
    "damage",
    [
        "malformed",
        "oversized",
        "mode",
        "symlink",
        "hardlink",
        "fifo",
        "tampered",
    ],
)
def test_unsafe_resume_record_fails_closed_without_network_or_disclosure(
    setup, monkeypatch, damage
):
    monkeypatch.setattr(custody, "request", lambda *a: {"ok": True})
    assert invoke(setup).exit_code == 0
    path = record_path(setup)
    if damage == "malformed":
        path.write_bytes(b"PRIVATE_CONTENT_NOT_FOR_LOGS")
    elif damage == "oversized":
        path.write_bytes(b"x" * (256 * 1024 + 1))
    elif damage == "mode":
        path.chmod(0o644)
    elif damage == "tampered":
        value = json.loads(path.read_bytes())
        value["document_sha256"] = "f" * 64
        path.write_bytes(canonical_bytes(value))
    else:
        retained = setup.root / "retained.json"
        path.rename(retained)
        if damage == "symlink":
            path.symlink_to(retained)
        elif damage == "hardlink":
            os.link(retained, path)
        else:
            os.mkfifo(path, 0o600)
    result = invoke(setup)
    assert result.exit_code == 2
    assert "PRIVATE_CONTENT_NOT_FOR_LOGS" not in result.output
    assert "Traceback" not in result.output
    assert setup.client.request.await_count == setup.client.state.await_count == 1


@pytest.mark.parametrize("damage", ["mode", "symlink", "lock_symlink", "locked"])
def test_private_directory_and_concurrent_deposit_guards(setup, monkeypatch, damage):
    from chutes.util.custody_deposit import deposit_record

    monkeypatch.setattr(custody, "request", lambda *a: {"ok": True})
    directory = setup.root / "custody-deposits"
    if damage == "mode":
        directory.mkdir(mode=0o755)
    elif damage == "symlink":
        target = setup.root / "elsewhere"
        target.mkdir(mode=0o700)
        directory.symlink_to(target)
    elif damage == "lock_symlink":
        with deposit_record(setup.policy.policy_id, "volume_key", VOLUME):
            pass
        lock = next(directory.glob("*.lock"))
        lock.unlink()
        lock.symlink_to(setup.path)
    else:
        with deposit_record(setup.policy.policy_id, "volume_key", VOLUME):
            assert invoke(setup).exit_code == 2
        setup.client.request.assert_not_awaited()
        return
    assert invoke(setup).exit_code == 2
    setup.client.state.assert_not_awaited()
    setup.client.request.assert_not_awaited()


def test_failed_local_persistence_never_submits_to_authority(setup, monkeypatch):
    from chutes.util.custody_deposit import DepositRecord

    monkeypatch.setattr(
        DepositRecord, "save", lambda *_: (_ for _ in ()).throw(OSError())
    )
    assert invoke(setup).exit_code == 2
    setup.client.request.assert_not_awaited()


@pytest.mark.parametrize("destination", ["authority", "api"])
def test_network_errors_are_bounded_and_do_not_print_payload(
    setup, monkeypatch, destination
):
    if destination == "authority":
        setup.client.request.side_effect = RuntimeError("PRIVATE_REQUEST_AND_KEY_DATA")
    else:
        monkeypatch.setattr(
            vm,
            "_request_async",
            AsyncMock(
                side_effect=RuntimeError("PRIVATE_REQUEST_AND_KEY_DATA"),
            ),
        )
    result = invoke(setup)
    assert result.exit_code == 2
    assert "PRIVATE_REQUEST_AND_KEY_DATA" not in result.output
    assert "Traceback" not in result.output
