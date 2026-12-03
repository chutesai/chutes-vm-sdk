"""ChuteFS custody reads carry a requester block (the agent's ``object_get`` capability), every
storage pin is exactly one certificate whose SPKI is the validator's pin, and without a capability
file a custody read fails before any request.
"""

import asyncio
import base64
import hashlib
import json
import os
import ssl
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

os.environ.setdefault("CHUTES_API_URL", "https://validator.test")

from chutes.util import chutefs as chutefs_module  # noqa: E402
from chutes.util import control_relay  # noqa: E402
from chutes.util.chutefs import ChuteFSClient, ChuteFSError  # noqa: E402
from chutes.util.custody_contracts import (  # noqa: E402
    CustodySignedDocumentV1,
    KeyThreshold,
)
from chutes.util.custody_crypto import (  # noqa: E402
    key_id,
    sign_document,
    unsigned_document,
    verify_document,
)

POLICY = "a" * 64
PLAINTEXT = b"custody plaintext"
READERS = ["bytes", "file"]


def identity(name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return SimpleNamespace(
        key=key,
        pem=certificate.public_bytes(serialization.Encoding.PEM).decode(),
        key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        spki=key_id(key),
    )


def capability(leaf_spki):
    now = int(time.time())
    return sign_document(
        {
            "schema": "chutes.custody-requester-capability",
            "version": 1,
            "capability_id": str(uuid.uuid4()),
            "policy_id": POLICY,
            "policy_generation": 1,
            "custody_epoch": 1,
            "recipient_kind": "workload_agent",
            "requester_spki_sha256": leaf_spki,
            "operations": ["object_get"],
            "read_subjects": ["volume-1"],
            "mounts": [],
            "claims_sha256": "c" * 64,
            "commitment_sha256": "d" * 64,
            "issued_at": now,
            "expires_at": now + 3600,
        },
        ed25519.Ed25519PrivateKey.generate(),
    ).model_dump(mode="json")


class Recorder:
    """Stands in for ``control_relay.peer_session``: records sessions and requests."""

    def __init__(self):
        self.sessions = []
        self.posts = []

    def peer_session(self, peer, *, ssl_context):
        self.sessions.append((peer["server_id"], ssl_context))
        recorder = self

        class Response:
            status = 200

            def __init__(self):
                self.content = SimpleNamespace(iter_chunked=self.chunks)

            @staticmethod
            async def chunks(_size):
                yield PLAINTEXT

            @staticmethod
            async def json():
                return {"object_id": "object-1"}

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return None

        class Session:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return None

            def post(self, url, **kwargs):
                recorder.posts.append((url, kwargs))
                return Response()

        return Session()


@pytest.fixture
def world(monkeypatch, tmp_path):
    storage, leaf = identity("storage-c"), identity("chute-leaf")
    recorder = Recorder()
    monkeypatch.setattr(control_relay, "peer_session", recorder.peer_session)
    monkeypatch.setattr(chutefs_module, "CUSTODY_CAPABILITY_DIR", tmp_path / "custody")
    monkeypatch.delenv("CHUTES_CONTROL_SOCKET", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    client = ChuteFSClient(api_base_url="https://validator.test")
    return SimpleNamespace(
        storage=storage,
        leaf=leaf,
        recorder=recorder,
        client=client,
        tmp_path=tmp_path,
        peer={
            "server_id": "storage-a",
            "host": "10.0.0.2",
            "port": 8002,
            "attested_cert": storage.pem,
            "cert_pubkey_hash": storage.spki,
        },
    )


def install_capability(world):
    document = capability(world.leaf.spki)
    directory = world.tmp_path / "custody"
    directory.mkdir(exist_ok=True)
    (directory / f"requester-capability.{POLICY}.json").write_text(json.dumps(document))
    return document


def located(**changes):
    value = {
        "object_id": "object-1",
        "generation": "generation-1",
        "salt": "salt",
        "key_epoch": 1,
        "policy_id": POLICY,
    }
    value.update(changes)
    return {key: item for key, item in value.items() if item is not None}


def read(world, reader, peer=None, where=None):
    peer = peer or world.peer
    where = where or located()
    if reader == "bytes":
        return asyncio.run(
            world.client._read_peer_object(
                peer,
                "volume-1",
                where,
                "grant-token",
                "key",
                len(PLAINTEXT),
                hashlib.sha256(PLAINTEXT).hexdigest(),
            )
        )
    return asyncio.run(
        world.client._read_peer_object_to_file(
            peer,
            "volume-1",
            where,
            "grant-token",
            "key",
            len(PLAINTEXT),
            hashlib.sha256(PLAINTEXT).hexdigest(),
            str(world.tmp_path / "object.part"),
        )
    )


def sent_body(world):
    [(url, kwargs)] = world.recorder.posts
    assert url == "https://10.0.0.2:8002/storage/object/get"
    return kwargs["json"]


@pytest.mark.parametrize("reader", READERS)
def test_relay_mode_sends_only_the_capability(world, monkeypatch, reader):
    document = install_capability(world)
    monkeypatch.setenv("CHUTES_CONTROL_SOCKET", "/run/chutes-control/control.sock")
    read(world, reader)
    body = sent_body(world)
    assert body["requester"] == {"capability": document}
    assert {key: value for key, value in body.items() if key != "requester"} == {
        "volume_id": "volume-1",
        "object_id": "object-1",
        "generation": "generation-1",
        "grant": "grant-token",
        "salt": "salt",
        "key_epoch": 1,
        "policy_id": POLICY,
    }


@pytest.mark.parametrize("reader", READERS)
def test_direct_mode_signs_the_spki_of_the_pinned_certificate(world, monkeypatch, reader):
    document = install_capability(world)
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", base64.b64encode(world.leaf.pem.encode()).decode())
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", base64.b64encode(world.leaf.key_pem).decode())
    peer = {**world.peer, "attested_cert": "\n" + world.storage.pem.replace("\n", "\r\n")}
    read(world, reader, peer=peer)
    block = sent_body(world)["requester"]
    assert set(block) == {"capability", "certificate", "request"}
    assert block["capability"] == document and block["certificate"] == world.leaf.pem
    request = verify_document(
        CustodySignedDocumentV1.model_validate(block["request"]),
        {world.leaf.spki: world.leaf.key.public_key()},
        KeyThreshold(key_ids=[world.leaf.spki], threshold=1),
        ed25519_only=False,
    )
    # The session's context pins exactly the storage certificate (a server holding it completes
    # a handshake, any other is refused), and the signed SPKI is that certificate's.
    [(_server, context)] = world.recorder.sessions
    handshake(world.storage, context)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(identity("other"), context)
    pinned_spki = hashlib.sha256(
        x509.load_pem_x509_certificate(world.storage.pem.encode())
        .public_key()
        .public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()
    assert pinned_spki == world.storage.spki == world.peer["cert_pubkey_hash"]
    assert request == {
        "schema": "chutes.chutefs-requester-request",
        "version": 1,
        "server_id": "storage-a",
        "storage_cert_pubkey_hash": pinned_spki,
        "volume_id": "volume-1",
        "object_id": "object-1",
        "generation": "generation-1",
        "grant_sha256": hashlib.sha256(b"grant-token").hexdigest(),
        "capability_id": unsigned_document(CustodySignedDocumentV1.model_validate(document))[
            "capability_id"
        ],
        "ts": request["ts"],
    }
    assert abs(request["ts"] - time.time()) < 5


@pytest.mark.parametrize("reader", READERS)
def test_owner_mode_without_a_capability_file_is_refused(world, reader):
    assert world.client._auth_mode == "owner"
    with pytest.raises(ChuteFSError, match="require a requester capability"):
        read(world, reader)
    assert world.recorder.sessions == [] and world.recorder.posts == []


@pytest.mark.parametrize("reader", READERS)
def test_direct_mode_without_the_leaf_is_refused(world, reader):
    install_capability(world)
    with pytest.raises(ChuteFSError, match="attestation-bound workload certificate"):
        read(world, reader)
    assert world.recorder.posts == []


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize(
    "where", [located(policy_id=None), located(key_epoch=None, policy_id=None)]
)
def test_non_custody_reads_carry_no_requester(world, reader, where):
    read(world, reader, where=where)
    assert "requester" not in sent_body(world)


@pytest.mark.parametrize("operation", ["bytes", "file", "push"])
@pytest.mark.parametrize("shape", ["two-certificates", "key-block", "trailing-text", "other-spki"])
def test_multi_certificate_peer_pem_is_refused_before_any_request(
    world, monkeypatch, operation, shape
):
    """PEM(C) plus anything else (the entry's hash = SPKI(C)), or one
    certificate whose SPKI differs from the entry's hash, raises before any request."""
    install_capability(world)
    monkeypatch.setenv("CHUTES_CONTROL_SOCKET", "/run/chutes-control/control.sock")
    attacker = identity("attacker-a")
    attested = {
        "two-certificates": world.storage.pem + attacker.pem,
        "key-block": world.storage.pem + attacker.key_pem.decode(),
        "trailing-text": world.storage.pem + "trailing\n",
        "other-spki": attacker.pem,
    }[shape]
    peer = {**world.peer, "attested_cert": attested}
    with pytest.raises(ChuteFSError):
        if operation == "push":
            asyncio.run(
                world.client._push_to_primary(
                    "volume-1",
                    "object-1",
                    "generation-1",
                    "key",
                    lambda: b"body",
                    "grant-token",
                    peer,
                )
            )
        else:
            read(world, operation, peer=peer)
    assert world.recorder.sessions == [] and world.recorder.posts == []


def handshake(server, context):
    """One TLS handshake against a loopback server presenting ``server``'s certificate."""

    async def run():
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
            cert.write_text(server.pem)
            key.write_bytes(server.key_pem)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert, key)

        async def handle(reader, writer):
            try:
                await reader.read(1)
            except (ConnectionError, OSError):
                pass
            writer.close()

        listener = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
        port = listener.sockets[0].getsockname()[1]
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    "127.0.0.1", port, ssl=context, server_hostname="storage"
                ),
                10,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(run())


def test_server_pin_ctx_refuses_the_attacker_on_loopback():
    """``_server_pin_ctx`` pins only the single parsed certificate C: a server presenting A is
    refused, one presenting C completes; a context loaded with the raw C + A text completes with
    A (the discriminating vector)."""
    genuine, attacker = identity("storage-c"), identity("attacker-a")
    peer = {"attested_cert": genuine.pem, "cert_pubkey_hash": genuine.spki}
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(attacker, chutefs_module._server_pin_ctx(peer))
    handshake(genuine, chutefs_module._server_pin_ctx(peer))
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname = False
    raw.verify_mode = ssl.CERT_REQUIRED
    raw.load_verify_locations(cadata=genuine.pem + attacker.pem)
    handshake(attacker, raw)
    # The bundle itself never reaches a context.
    with pytest.raises(ChuteFSError):
        chutefs_module._server_pin_ctx(
            {"attested_cert": genuine.pem + attacker.pem, "cert_pubkey_hash": genuine.spki}
        )
