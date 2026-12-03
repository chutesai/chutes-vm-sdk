"""The workstation mount reads custody state with an owner-signed request, requires the
authority's admitted writer to be the pinned metadata server (``metadata_td``), and hands
chutes-mount exactly the encoded owner-intent header value. The authority transport is a fake."""

import asyncio
import inspect
import os
import secrets
import stat
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.util import customer_mount as customer
from chutes.util.custody_client import CustodyAuthorityClient
from chutes.util.custody_contracts import (
    CustodySignedDocumentV1,
    KeyThreshold,
    SignedRequest,
)
from chutes.util.custody_crypto import (
    decode_mount_authorization,
    encode_mount_authorization,
    key_id,
    public_pem,
    sign_document,
    unsigned_document,
    verify_document,
)
from tests.test_private_storage_client import FS, POLICY, VOL, session_fixture

AUTHORITY = ed25519.Ed25519PrivateKey.generate()


def fake_authority(owner, *, writer_identity):
    """A CustodyAuthorityClient whose transport answers POST /state like the authority: only
    an owner-signed state_read returns subjects, with the current writer's identity."""
    client = object.__new__(CustodyAuthorityClient)
    client.policy_id = POLICY
    client.policy = type("Policy", (), {"policy_generation": 1})()
    client.authority_keys = {key_id(AUTHORITY): public_pem(AUTHORITY)}
    client.high_water = None
    client.locator = None
    calls = []

    async def request(method, path, body=None, *, params=None):
        calls.append((method, path, body, params))
        subjects = []
        if body is not None:
            signed = SignedRequest.model_validate(
                body.model_dump(mode="json") if hasattr(body, "model_dump") else body
            )
            value = verify_document(
                signed.signed,
                signed.public_keys,
                KeyThreshold(key_ids=[key_id(owner)], threshold=1),
            )
            assert value == {
                "operation": "state_read",
                "policy_id": POLICY,
                "nonce": params["nonce"],
                "subjects": [VOL, FS],
            }
            subjects = [
                {
                    "subject_kind": "volume_key",
                    "subject_id": VOL,
                    "current_key_epoch": 2,
                    "writer_generation": 0,
                    "state_head": 0,
                    "state_head_sha256": "0" * 64,
                    "epochs": {"1": "retiring", "2": "active"},
                },
                {
                    "subject_kind": "metadata_wal_key",
                    "subject_id": FS,
                    "current_key_epoch": 1,
                    "writer_generation": 2,
                    "state_head": 5,
                    "state_head_sha256": "1" * 64,
                    "epochs": {"1": "active"},
                    "writer_kind": "metadata_td",
                    "writer_identity_sha256": writer_identity,
                },
            ]
        state = {
            "policy_id": POLICY,
            "policy_generation": 1,
            "document_sha256": "2" * 64,
            "custody_epoch": 1,
            "kek_key_id": "3" * 64,
            "kek_pub": "kek",
            "subjects": subjects,
            "authority_key_id": key_id(AUTHORITY),
            "committed_at": int(time.time()),
            "request_nonce": params["nonce"],
            "state": "active",
            "successor": None,
        }
        return sign_document(state, AUTHORITY).model_dump(mode="json")

    client.request = request
    return client, calls


def test_owner_state_request_is_signed_by_the_owner_keys():
    owner = ed25519.Ed25519PrivateKey.generate()
    nonce = secrets.token_hex(32)
    request = customer.owner_state_request(POLICY, nonce, (VOL, FS), [owner])
    assert request.public_keys == {key_id(owner): public_pem(owner)}
    value = verify_document(
        request.signed,
        request.public_keys,
        KeyThreshold(key_ids=[key_id(owner)], threshold=1),
    )
    assert value == {
        "operation": "state_read",
        "policy_id": POLICY,
        "nonce": nonce,
        "subjects": [VOL, FS],
    }


def test_signed_state_read_names_the_admitted_writer_and_validates():
    owner = ed25519.Ed25519PrivateKey.generate()
    intent, session, cert, _state = session_fixture()
    authority, calls = fake_authority(owner, writer_identity=customer.spki(cert))
    state, _ = asyncio.run(customer.owner_state(authority, POLICY, (VOL, FS), [owner]))
    [(method, path, _body, _params)] = calls
    assert (method, path) == ("POST", "/state")
    metadata = next(s for s in state.subjects if s.subject_id == FS)
    assert metadata.writer_kind == "metadata_td"
    assert customer.validate_session(session, intent, cert, state, {"1": "", "2": ""})


def test_writer_mismatch_on_the_signed_read_is_refused():
    owner = ed25519.Ed25519PrivateKey.generate()
    intent, session, cert, _state = session_fixture()
    authority, _calls = fake_authority(owner, writer_identity="f" * 64)
    state, _ = asyncio.run(customer.owner_state(authority, POLICY, (VOL, FS), [owner]))
    with pytest.raises(ValueError, match="admitted writer"):
        customer.validate_session(session, intent, cert, state, {"1": "", "2": ""})


def test_authorization_file_holds_exactly_the_encoded_owner_intent(tmp_path):
    owner = ed25519.Ed25519PrivateKey.generate()
    approval = sign_document({"request_id": "intent", "not_after": 1}, [owner])
    path = tmp_path / "mount-authorization"
    customer.write_authorization(path, approval)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    raw = path.read_bytes()
    assert raw == encode_mount_authorization("owner_intent", approval).encode("ascii")
    assert b"\n" not in raw
    kind, document = decode_mount_authorization(raw.decode())
    assert kind == "owner_intent" and document == approval
    assert unsigned_document(CustodySignedDocumentV1.model_validate(document)) == {
        "request_id": "intent",
        "not_after": 1,
    }
    with pytest.raises(FileExistsError):
        customer.write_authorization(path, approval)


def test_run_mount_uses_only_signed_reads_and_passes_the_authorization_file():
    source = inspect.getsource(customer.run_mount)
    assert "authority.state(" not in source
    assert source.count("await owner_state(") == 3
    assert '"mount_authorization_file": str(authorization_path)' in source
    assert source.index("write_authorization(authorization_path, approval)") < source.index(
        "create_subprocess_exec("
    )
    # Created beside the session descriptor and removed with it at teardown.
    assert source.count('"mount-authorization"') == 2
