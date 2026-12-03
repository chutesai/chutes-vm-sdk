"""Private ChuteFS volumes in the client: the API requests and the workstation's trust checks; no
filesystem helper is executed."""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
import pytest
from typer.testing import CliRunner

from chutes.util.chutefs import ChuteFSClient, ChuteFSError
from chutes.util import customer_mount as customer
from chutes.entrypoint import private_storage as cli

VOL = "22222222-2222-4222-8222-222222222222"
FS = "11111111-1111-4111-8111-111111111111"
SID = "33333333-3333-4333-8333-333333333333"
POLICY = "a" * 64


def client(response):
    value = ChuteFSClient(api_base_url="https://validator.test")
    value._validator = AsyncMock(return_value=response)
    return value


def test_metadata_reserve_cli_signs_exact_filesystem_state_scope(monkeypatch, tmp_path):
    from chutes.entrypoint import custody
    from chutes.util.custody_contracts import SignedRequest
    from chutes.util.custody_crypto import key_id, verify_document

    owner = ed25519.Ed25519PrivateKey.generate()
    key_path = tmp_path / "owner.pem"
    key_path.write_bytes(
        owner.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    monkeypatch.setattr(
        custody,
        "policy_client",
        lambda _: (SimpleNamespace(policy_id=POLICY), None, None),
    )
    calls = []

    def request(method, path, body=None):
        calls.append((method, path, body))
        return {"filesystem_id": FS} if method == "GET" else {"state": "reserved"}

    monkeypatch.setattr(cli, "request", request)
    result = CliRunner().invoke(
        cli.volumes_app,
        [
            "metadata-reserve",
            VOL,
            "host",
            "profile",
            str(tmp_path / "chain.json"),
            "--key",
            str(key_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert calls[0] == ("GET", f"/storage/volumes/{VOL}/filesystem", None)
    method, path, body = calls[1]
    assert (method, path) == ("POST", f"/storage/volumes/{VOL}/filesystem/reserve")
    assert body["host_id"] == "host" and body["profile_id"] == "profile"
    proof = SignedRequest.model_validate(body["state_request"])
    assert set(proof.public_keys) == {key_id(owner)}
    value = verify_document(proof.signed, proof.public_keys)
    assert value == {
        "operation": "state_read",
        "policy_id": POLICY,
        "subjects": [FS],
        "nonce": value["nonce"],
    }
    assert len(bytes.fromhex(value["nonce"])) == 32


def test_private_creation_uses_actual_quota_free_api_fields():
    value = client({"volume_id": VOL})
    asyncio.run(
        value.create_volume(
            "private", mode="private", custody_policy_id=POLICY, replication_factor=2
        )
    )
    value._validator.assert_awaited_once_with(
        "POST",
        "/storage/volumes",
        json={
            "name": "private",
            "replication_factor": 2,
            "mode": "private",
            "custody_policy_id": POLICY,
        },
    )
    for options in (
        {"mode": "private"},
        {"mode": "unknown"},
        {"custody_policy_id": "bad"},
    ):
        with pytest.raises(ChuteFSError):
            asyncio.run(value.create_volume("private", **options))


@pytest.mark.parametrize("operation", ["put", "put_file", "get", "get_to_file"])
@pytest.mark.parametrize("mode", ["private", None])
def test_object_bytes_reject_private_or_unknown_mode_before_object_io(
    tmp_path, operation, mode
):
    value = client({"volume_id": VOL, "mode": mode})
    source = tmp_path / "source"
    source.write_bytes(b"local data")
    destination = tmp_path / "destination"
    args = {
        "put": (VOL, "key", b"data"),
        "put_file": (VOL, "key", str(source)),
        "get": (VOL, "key"),
        "get_to_file": (VOL, "key", str(destination)),
    }[operation]
    with pytest.raises(ChuteFSError, match="authenticated filesystem mount"):
        asyncio.run(getattr(value, operation)(*args))
    value._validator.assert_awaited_once_with("GET", f"/storage/volumes/{VOL}")
    assert not destination.exists()


def test_volume_metadata_and_private_management_routes():
    from chutes.util.custody_contracts import SignedRequest
    from chutes.util.custody_crypto import (
        document_value,
        key_id,
        public_pem,
        sign_document,
    )

    owner = ed25519.Ed25519PrivateKey.generate()
    state_request = document_value(
        SignedRequest(
            signed=sign_document(
                {
                    "operation": "state_read",
                    "policy_id": POLICY,
                    "nonce": "a" * 64,
                    "subjects": [FS],
                },
                owner,
            ),
            public_keys={key_id(owner): public_pem(owner)},
        )
    )
    value = client({"volume_id": VOL})
    assert asyncio.run(value.get_volume(VOL))["volume_id"] == VOL
    value._validator.return_value = {"mounts": [{"mount_session_id": SID}]}
    assert asyncio.run(value.list_mounts(VOL)) == [{"mount_session_id": SID}]
    for method, args, verb, suffix, body in [
        ("filesystem_status", (), "GET", "/filesystem", None),
        ("get_mount_policy", (), "GET", "/filesystem/policy", None),
        ("fence_filesystem", (), "POST", "/filesystem/fence", {}),
        ("retire_filesystem", (), "POST", "/filesystem/retire", {}),
        (
            "reserve_metadata",
            ("host", "profile", state_request),
            "POST",
            "/filesystem/reserve",
            {
                "host_id": "host",
                "profile_id": "profile",
                "state_request": state_request,
            },
        ),
    ]:
        asyncio.run(getattr(value, method)(VOL, *args))
        expected = {} if body is None else {"json": body}
        value._validator.assert_awaited_with(
            verb, f"/storage/volumes/{VOL}{suffix}", **expected
        )
    for method, verb, suffix in [
        ("provision_filesystem", "POST", "/filesystem/provision"),
        ("set_mount_policy", "PUT", "/filesystem/policy"),
    ]:
        asyncio.run(getattr(value, method)(VOL, {"allow_customer_client": True}))
        call = value._validator.await_args
        assert call.args == (verb, f"/storage/volumes/{VOL}{suffix}")
        assert set(call.kwargs["json"]) == {"policy"}
        assert call.kwargs["json"]["policy"]["allow_customer_client"] is True


def test_owner_cli_volume_routes_and_policy_file(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "request", lambda *args: calls.append(args) or {})
    runner = CliRunner()
    policy = tmp_path / "policy.json"
    policy.write_text('{"allow_customer_client":true}')
    for args, expected in [
        (["get", VOL], ("GET", f"/storage/volumes/{VOL}")),
        (["delete", VOL], ("DELETE", f"/storage/volumes/{VOL}")),
        (["policy", VOL], ("GET", f"/storage/volumes/{VOL}/filesystem/policy")),
    ]:
        result = runner.invoke(cli.volumes_app, args)
        assert result.exit_code == 0, result.output
        assert calls[-1] == expected
    result = runner.invoke(cli.volumes_app, ["policy-set", VOL, str(policy)])
    assert result.exit_code == 0, result.output
    assert calls[-1][:2] == ("PUT", f"/storage/volumes/{VOL}/filesystem/policy")
    assert set(calls[-1][2]) == {"policy"}


def certificate():
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "independent metadata")])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, algorithm=None)
        .public_bytes(serialization.Encoding.PEM)
    )


def session_fixture():
    cert = certificate()
    now = datetime.now(timezone.utc)
    intent = {
        "request_id": SID,
        "policy_generation": 1,
        "filesystem_id": FS,
        "volume_id": VOL,
        "custody_policy_id": POLICY,
        "name": "customer",
        "path": "/home/customer/files",
        "mode": "rw",
    }
    session = {
        **{
            k: v
            for k, v in intent.items()
            if k not in ("request_id", "policy_generation")
        },
        "mount_session_id": SID,
        "writer_generation": 2,
        "content_key_epoch": 2,
        "metadata_endpoint": "https://metadata.test:9443",
        "metadata_cert_pubkey_hash": customer.spki(cert),
        "metadata_cert_pem": cert.decode(),
        "session_token": "cfsm_" + "x" * 43,
        "refresh_token": "cfsm_" + "y" * 43,
        "access_expires_at": (now + timedelta(seconds=60)).isoformat(),
        "refresh_expires_at": (now + timedelta(hours=1)).isoformat(),
        "key_release": {"kind": "customer_local", "read_key_epochs": [1, 2]},
    }
    state = SimpleNamespace(
        state="active",
        policy_id=POLICY,
        policy_generation=1,
        subjects=[
            SimpleNamespace(
                subject_kind="volume_key",
                subject_id=VOL,
                current_key_epoch=2,
                epochs={"1": "retiring", "2": "active"},
            ),
            # As an owner-signed state read returns it: the admitted writer.
            SimpleNamespace(
                subject_kind="metadata_wal_key",
                subject_id=FS,
                writer_generation=2,
                writer_kind="metadata_td",
                writer_identity_sha256=customer.spki(cert),
            ),
        ],
    )
    return intent, session, cert, state


def test_workstation_rejects_api_pin_replacement_epoch_or_writer_changes():
    intent, session, cert, state = session_fixture()
    assert (
        customer.validate_session(
            session, intent, cert, state, {"1": "", "2": ""}
        ).volume_id
        == VOL
    )
    for changed in (
        {"metadata_cert_pem": certificate().decode()},
        {"filesystem_id": VOL},
        {"writer_generation": 3},
        {"content_key_epoch": 1},
        {"key_release": {"kind": "customer_local", "read_key_epochs": [2]}},
        {"key_release": {"kind": "authority", "read_key_epochs": [1, 2]}},
    ):
        with pytest.raises(ValueError):
            customer.validate_session(
                {**session, **changed}, intent, cert, state, {"1": "", "2": ""}
            )
    state.subjects[0].epochs["1"] = "retired"
    with pytest.raises(ValueError, match="read epochs"):
        customer.validate_session(session, intent, cert, state, {"1": "", "2": ""})


@pytest.mark.parametrize(
    "writer",
    [
        {"writer_kind": "owner"},
        {"writer_kind": None},
        {"writer_identity_sha256": "f" * 64},
        {"writer_identity_sha256": None},
    ],
)
def test_workstation_rejects_a_writer_the_authority_did_not_admit(writer):
    intent, session, cert, state = session_fixture()
    for key, value in writer.items():
        setattr(state.subjects[1], key, value)
    with pytest.raises(ValueError, match="admitted writer"):
        customer.validate_session(session, intent, cert, state, {"1": "", "2": ""})


def test_local_keyring_and_private_files_are_bounded_and_identity_bound(tmp_path):
    value = {
        "schema": "chutes.customer-keyring.v1",
        "filesystem_id": FS,
        "volume_id": VOL,
        "custody_policy_id": POLICY,
        "content_keys_b64": {"1": base64.b64encode(b"k" * 32).decode()},
    }
    assert (
        customer.validate_keyring(json.dumps(value), FS, VOL, POLICY)
        == value["content_keys_b64"]
    )
    for change in (
        {"volume_id": FS},
        {"content_keys_b64": {"01": ""}},
        {"content_keys_b64": {"1": base64.b64encode(b"k" * 31).decode()}},
    ):
        with pytest.raises(ValueError):
            customer.validate_keyring(json.dumps({**value, **change}), FS, VOL, POLICY)
    path = tmp_path / "keys"
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    assert customer.read_owned(path, 16384, private=True)
    path.chmod(0o644)
    with pytest.raises(ValueError, match="0600"):
        customer.read_owned(path, 16384, private=True)
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(OSError):
        customer.read_owned(link, 16384, private=True)
    os.link(path, tmp_path / "hardlink")
    with pytest.raises(ValueError, match="one link"):
        customer.read_owned(path, 16384, private=True)


def test_unmount_uses_fixed_owned_socket_and_proves_absence(monkeypatch):
    import tempfile

    # The socket path is <parent>/cfs-XXXXXXXX/<36-byte session id>/control.sock, 63 bytes past
    # its parent, and AF_UNIX allows 107: the test's temp directory is the parent when it fits,
    # else /tmp.
    parent = tempfile.gettempdir()
    if len(parent) + 63 > 107:
        parent = "/tmp"

    async def scenario():
        temporary = tempfile.TemporaryDirectory(prefix="cfs-", dir=parent)
        directory = Path(temporary.name) / SID
        directory.mkdir(mode=0o700)
        customer.write_private(
            directory / "state.json",
            {"mount_session_id": SID, "mountpoint": "/home/customer/files"},
        )
        messages = []

        async def handler(reader, writer):
            messages.append(json.loads(await reader.readline()))
            writer.write(b'{"stopped":true}\n')
            await writer.drain()
            writer.close()

        server = await asyncio.start_unix_server(
            handler, path=str(directory / "control.sock")
        )
        monkeypatch.setattr(customer.os.path, "ismount", lambda _: False)
        try:
            await customer.unmount(directory)
        finally:
            server.close()
            await server.wait_closed()
            temporary.cleanup()
        assert messages == [{"operation": "stop", "mount_session_id": SID}]

    asyncio.run(scenario())


def test_helper_exec_descriptor_cannot_be_replaced_after_hashing(tmp_path):
    import hashlib

    original = b"original helper"
    path = tmp_path / "helper"
    path.write_bytes(original)
    path.chmod(0o700)
    fd = customer.open_helper(path, hashlib.sha256(original).hexdigest())
    try:
        path.rename(tmp_path / "old")
        path.write_bytes(b"replacement")
        path.chmod(0o700)
        assert os.read(fd, 1024) == original
    finally:
        os.close(fd)
    with pytest.raises(ValueError, match="approved digest"):
        customer.open_helper(path, hashlib.sha256(original).hexdigest())


def test_customer_mapping_passes_explicit_canonical_owner(monkeypatch):
    for name, value in (
        ("getuid", 501),
        ("geteuid", 501),
        ("getgid", 502),
        ("getegid", 502),
    ):
        monkeypatch.setattr(customer.os, name, lambda value=value: value)
    assert customer.filesystem_owner_arguments(1000, 1001) == (
        "--filesystem-uid",
        "1000",
        "--filesystem-gid",
        "1001",
    )


def test_customer_cli_passes_both_canonical_ids(monkeypatch, tmp_path):
    run = AsyncMock()
    monkeypatch.setattr(customer, "run_mount", run)
    args = [
        "mount",
        VOL,
        str(tmp_path / "mount"),
        "--filesystem-id",
        FS,
        "--custody-policy-id",
        "a" * 64,
        "--control-url",
        "https://control.example.test",
        "--helper-sha256",
        "b" * 64,
        "--filesystem-uid",
        "1234",
        "--filesystem-gid",
        "5678",
    ]
    for name in (
        "chain",
        "keyring",
        "metadata-cert",
        "client-cert",
        "client-key",
        "control-ca",
        "helper",
        "state-root",
        "signing-key",
    ):
        args.extend(["--" + name, str(tmp_path / name)])
    result = CliRunner().invoke(cli.mounts_app, args)
    assert result.exit_code == 0, result.output
    assert run.await_args.kwargs["filesystem_uid"] == 1234
    assert run.await_args.kwargs["filesystem_gid"] == 5678


@pytest.mark.parametrize(
    "uid,gid",
    [(0, 1000), (1000, 0), (-1, 1000), (1000, 2**32 - 1), (2**32, 1000), (True, 1000)],
)
def test_customer_mapping_rejects_invalid_owners(uid, gid):
    with pytest.raises(ValueError, match="Filesystem owner IDs"):
        customer.filesystem_owner_arguments(uid, gid)


@pytest.mark.parametrize(
    "ids", [(0, 0, 0, 0), (1000, 501, 502, 502), (501, 501, 1000, 502)]
)
def test_customer_mapping_rejects_privileged_execution(monkeypatch, ids):
    for name, value in zip(("getuid", "geteuid", "getgid", "getegid"), ids):
        monkeypatch.setattr(customer.os, name, lambda value=value: value)
    with pytest.raises(ValueError, match="unprivileged user"):
        customer.filesystem_owner_arguments(1000, 1000)
