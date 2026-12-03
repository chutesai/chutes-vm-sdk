"""Customer-only workstation mounts with independent pins and local key custody.

This supervisor is not an attested recipient. The owner explicitly supplies keys
and approves this TLS identity; neither the API nor the helper retrieves them.
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import signal
import ssl
import stat
import time
from uuid import UUID, uuid4
from urllib.parse import urlsplit

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.util.auth import sign_request
from chutes.util.custody_client import CustodyAuthorityClient
from chutes.util.custody_contracts import PolicyChain
from chutes.util.custody_crypto import (
    document_value,
    sign_document,
    verify_document,
    verify_policy_chain,
)
from chutes.util.private_mounts import (
    MountDeclarationV1,
    MountSessionV1,
    read_key_epochs,
)


def read_owned(path, maximum, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > maximum
        ):
            raise ValueError("Expected a bounded regular file with one link")
        if private and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError(
                "Secret files must be owned by this user and mode 0600 or stricter"
            )
        raw = os.read(fd, maximum + 1)
        if len(raw) > maximum:
            raise ValueError("File exceeds its bound")
        return raw
    finally:
        os.close(fd)


def spki(certificate):
    cert = x509.load_pem_x509_certificate(certificate)
    return hashlib.sha256(
        cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


def open_helper(path, expected_sha256):
    """Hold the verified executable inode through exec; never reopen its pathname."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022
            or not info.st_mode & 0o111
            or info.st_size > 128 * 1024 * 1024
        ):
            raise ValueError(
                "Mount helper must be an owned executable with no shared write access"
            )
        digest = hashlib.sha256()
        while chunk := os.read(fd, 65536):
            digest.update(chunk)
        if digest.hexdigest() != expected_sha256:
            raise ValueError("Mount helper differs from the explicitly approved digest")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def validate_keyring(raw, filesystem_id, volume_id, policy_id):
    value = json.loads(raw)
    if set(value) != {
        "schema",
        "filesystem_id",
        "volume_id",
        "custody_policy_id",
        "content_keys_b64",
    } or (
        value["schema"],
        value["filesystem_id"],
        value["volume_id"],
        value["custody_policy_id"],
    ) != (
        "chutes.customer-keyring.v1",
        filesystem_id,
        volume_id,
        policy_id,
    ):
        raise ValueError(
            "Local content-keyring belongs to another filesystem or policy"
        )
    keys = value["content_keys_b64"]
    if not isinstance(keys, dict) or not 1 <= len(keys) <= 64:
        raise ValueError("A local keyring must contain 1..64 content-key epochs")
    for epoch, encoded in keys.items():
        if (
            not isinstance(epoch, str)
            or not epoch.isascii()
            or not epoch.isdigit()
            or str(int(epoch)) != epoch
            or not 1 <= int(epoch) <= 2**32 - 1
            or not isinstance(encoded, str)
            or len(base64.b64decode(encoded, validate=True)) != 32
        ):
            raise ValueError("Invalid local content-key epoch")
    return keys


def validate_session(value, intent, metadata_cert, authority_state, keys):
    if (
        authority_state.state != "active"
        or authority_state.policy_id != intent["custody_policy_id"]
        or authority_state.policy_generation != intent["policy_generation"]
    ):
        raise ValueError("Independent customer policy is fenced or changed")
    session = MountSessionV1.model_validate(value)
    for field in (
        "volume_id",
        "filesystem_id",
        "custody_policy_id",
        "name",
        "path",
        "mode",
    ):
        if getattr(session, field) != intent[field]:
            raise ValueError("Issued mount differs from the owner-approved intent")
    if (
        session.mount_session_id != intent["request_id"]
        or session.metadata_cert_pubkey_hash != spki(metadata_cert)
        or spki(session.metadata_cert_pem.encode()) != spki(metadata_cert)
    ):
        raise ValueError(
            "Issued metadata identity differs from the independent owner pin"
        )
    volume = next(
        (
            s
            for s in authority_state.subjects
            if (s.subject_kind, s.subject_id) == ("volume_key", session.volume_id)
        ),
        None,
    )
    metadata = next(
        (
            s
            for s in authority_state.subjects
            if (s.subject_kind, s.subject_id)
            == ("metadata_wal_key", session.filesystem_id)
        ),
        None,
    )
    if (
        volume is None
        or metadata is None
        or session.content_key_epoch != volume.current_key_epoch
        or session.writer_generation != metadata.writer_generation
    ):
        raise ValueError(
            "Issued epoch or writer differs from the fresh independent authority"
        )
    # Defence in depth behind the owner-file pin: the authority's admitted writer of the
    # filesystem, from its current Writer row on the owner-signed read, is this metadata TD.
    if (
        getattr(metadata, "writer_kind", None) != "metadata_td"
        or getattr(metadata, "writer_identity_sha256", None)
        != session.metadata_cert_pubkey_hash
    ):
        raise ValueError(
            "metadata identity differs from the custody authority's admitted writer"
        )
    epochs = sorted(
        int(epoch)
        for epoch, state in volume.epochs.items()
        if state in ("active", "retiring")
    )
    if read_key_epochs(session) != epochs or any(
        str(epoch) not in keys for epoch in epochs
    ):
        raise ValueError(
            "Local keys do not cover exactly the independently current read epochs"
        )
    if session.key_release.get("kind") != "customer_local":
        raise ValueError("Workstation sessions cannot request attested key release")
    return session


def owner_state_request(policy_id, nonce, subjects, signing):
    """An owner-signed ``state_read`` (subjects and their writers appear only on signed
    reads); the authority checks the keys against the policy's signers."""
    from chutes.util.custody_contracts import SignedRequest
    from chutes.util.custody_crypto import key_id, public_pem

    return SignedRequest(
        signed=sign_document(
            {
                "operation": "state_read",
                "policy_id": policy_id,
                "nonce": nonce,
                "subjects": list(subjects),
            },
            signing,
        ),
        public_keys={key_id(key): public_pem(key) for key in signing},
    )


async def owner_state(authority, policy_id, subjects, signing):
    nonce = secrets.token_hex(32)
    return await authority.state(
        nonce, owner_state_request(policy_id, nonce, subjects, signing)
    )


def write_authorization(path, approval):
    """Write exactly the encoded owner-intent header value, mode 0600, for chutes-mount."""
    from chutes.util.custody_crypto import encode_mount_authorization

    value = encode_mount_authorization("owner_intent", approval).encode("ascii")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(value)
        output.flush()
        os.fsync(output.fileno())


def filesystem_owner_arguments(filesystem_uid, filesystem_gid):
    """Bind canonical POSIX ownership to this unprivileged workstation mount."""
    if any(
        type(value) is not int or not 1 <= value < 2**32 - 1
        for value in (filesystem_uid, filesystem_gid)
    ):
        raise ValueError("Filesystem owner IDs must be between 1 and 4294967294")
    if os.geteuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise ValueError(
            "Customer mounts require an unprivileged user without set-ID execution"
        )
    return (
        "--filesystem-uid",
        str(filesystem_uid),
        "--filesystem-gid",
        str(filesystem_gid),
    )


def owned_directory(path):
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("Mount state directory must be private and owned by this user")


def write_private(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output, sort_keys=True, separators=(",", ":"))
        output.flush()
        os.fsync(output.fileno())


async def owner_request(control_url, tls, path, payload):
    parsed = urlsplit(control_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Managed control URL must be a fixed HTTPS origin")
    headers, body = sign_request(
        payload=payload,
        method="POST",
        path=path,
        api_key=os.environ.get("CHUTES_API_KEY"),
    )
    if len(body) > 65536:
        raise ValueError("Customer mount request exceeds 64 KiB")
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as client:
        async with client.post(
            control_url.rstrip("/") + path,
            data=body,
            headers=headers,
            ssl=tls,
            allow_redirects=False,
        ) as response:
            raw = bytearray()
            async for part in response.content.iter_chunked(16384):
                raw.extend(part)
                if len(raw) > 1024 * 1024:
                    raise ValueError("Customer mount response exceeds 1 MiB")
            if response.status != 200:
                raise RuntimeError(
                    f"Customer mount admission failed: HTTP {response.status}"
                )
            return json.loads(raw)


async def run_mount(
    *,
    volume_id,
    filesystem_id,
    custody_policy_id,
    mountpoint,
    name,
    mode,
    chain_path,
    signing_keys,
    keyring_path,
    metadata_cert_path,
    client_cert_path,
    client_key_path,
    control_url,
    control_ca_path,
    helper,
    helper_sha256,
    state_root,
    filesystem_uid=1000,
    filesystem_gid=1000,
):
    from chutes.config import get_config

    owner_arguments = filesystem_owner_arguments(filesystem_uid, filesystem_gid)

    for identity in (volume_id, filesystem_id):
        if str(UUID(identity)) != identity:
            raise ValueError(
                "Filesystem and volume identifiers must be canonical UUIDs"
            )
    declaration = MountDeclarationV1(
        name=name,
        volume_id=volume_id,
        custody_policy_id=custody_policy_id,
        path=str(mountpoint),
        mode=mode,
    )
    chain = PolicyChain.model_validate_json(read_owned(chain_path, 3 * 1024 * 1024))
    policy = verify_policy_chain(chain, custody_policy_id)
    if (
        policy.custody_mode != "customer"
        or policy.owner_id != get_config().auth.user_id
    ):
        raise ValueError("Workstation mounts require the customer's own custody policy")
    authority = CustodyAuthorityClient(policy.authority, policy.policy_id)
    fresh_policy = await authority.load_policy()
    if fresh_policy != policy:
        raise ValueError("Local custody chain is not the current independent policy")
    keys = validate_keyring(
        read_owned(keyring_path, 16384, private=True),
        filesystem_id,
        volume_id,
        custody_policy_id,
    )
    cert = read_owned(client_cert_path, 16384)
    private = read_owned(client_key_path, 16384, private=True)
    key = serialization.load_pem_private_key(private, password=None)
    if key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != x509.load_pem_x509_certificate(cert).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError("Workstation TLS certificate does not match its private key")
    metadata_cert = read_owned(metadata_cert_path, 16384)
    ca = read_owned(control_ca_path, 65536)
    tls = ssl.create_default_context(cadata=ca.decode())
    tls.load_cert_chain(client_cert_path, client_key_path)
    signing = [
        serialization.load_pem_private_key(
            read_owned(path, 16384, private=True), password=None
        )
        for path in signing_keys
    ]
    if not signing or any(
        not isinstance(value, ed25519.Ed25519PrivateKey) for value in signing
    ):
        raise ValueError("Owner signing keys must be Ed25519")
    now = int(time.time())
    intent = {
        **declaration.model_dump(mode="json"),
        "schema_version": "chutes.customer-mount-intent.v1",
        "request_id": str(uuid4()),
        "user_id": policy.owner_id,
        "filesystem_id": filesystem_id,
        "policy_generation": policy.policy_generation,
        "client_cert_pubkey_hash": spki(cert),
        "issued_at": now,
        "not_after": now + 86400,
    }
    approval = sign_document(intent, signing)
    verify_document(approval, chain.public_keys, policy.signers)
    subjects = (volume_id, filesystem_id)
    state, _ = await owner_state(authority, policy.policy_id, subjects, signing)
    try:
        issued = await owner_request(
            control_url,
            tls,
            f"/storage/volumes/{volume_id}/mounts/customer",
            {"owner_approval": document_value(approval)},
        )
        state, _ = await owner_state(authority, policy.policy_id, subjects, signing)
        session = validate_session(issued, intent, metadata_cert, state, keys)
        descriptor = session.key_release["custody"]
        if (
            descriptor.get("policy_id") != policy.policy_id
            or descriptor.get("policy_generation") != policy.policy_generation
            or descriptor.get("authority") != policy.authority.model_dump(mode="json")
        ):
            raise ValueError(
                "API custody descriptor differs from the independently approved authority"
            )
        if (
            not mountpoint.is_absolute()
            or mountpoint.is_symlink()
            or not mountpoint.is_dir()
            or mountpoint.stat().st_uid != os.geteuid()
            or any(mountpoint.iterdir())
            or os.path.ismount(mountpoint)
        ):
            raise ValueError(
                "Mountpoint must be an empty unmounted directory owned by this user"
            )
        state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        owned_directory(state_root)
        directory = state_root / session.mount_session_id
        if len(os.fsencode(directory / "control.sock")) >= 108:
            raise ValueError("Mount state root is too long for a Unix control socket")
        directory.mkdir(mode=0o700)
        descriptor_path = directory / "session.json"
        ready = directory / "ready.json"
        write_private(descriptor_path, session.model_dump(mode="json"))
        authorization_path = directory / "mount-authorization"
        write_authorization(authorization_path, approval)
        write_private(
            directory / "state.json",
            {
                "mount_session_id": session.mount_session_id,
                "mountpoint": str(mountpoint),
                "filesystem_id": filesystem_id,
            },
        )
        stop = asyncio.Event()
        process = None
        helper_fd = None
        stopped = asyncio.Event()
        connections = set()

        async def stop_request(reader, writer):
            current = asyncio.current_task()
            connections.add(current)
            try:
                line = await asyncio.wait_for(reader.readline(), 3)
                if json.loads(line) != {
                    "operation": "stop",
                    "mount_session_id": session.mount_session_id,
                }:
                    return
                stop.set()
                await asyncio.wait_for(stopped.wait(), 100)
                writer.write(b'{"stopped":true}\n')
                await writer.drain()
            except (ValueError, asyncio.TimeoutError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()
                connections.discard(current)

        server = await asyncio.start_unix_server(
            stop_request, path=str(directory / "control.sock"), limit=1024
        )
        os.chmod(directory / "control.sock", 0o600)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        try:
            helper_fd = open_helper(helper, helper_sha256)
            process = await asyncio.create_subprocess_exec(
                f"/proc/self/fd/{helper_fd}",
                "mount",
                "--customer-client",
                *owner_arguments,
                "--session",
                str(descriptor_path),
                "--mountpoint",
                str(mountpoint),
                "--ready-file",
                str(ready),
                "--cache-dir",
                "memory",
                "--cache-size",
                "0",
                "--no-bgjob",
                "--key-stdin",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                pass_fds=(helper_fd,),
            )
            os.close(helper_fd)
            helper_fd = None
            selected_keys = {
                str(epoch): keys[str(epoch)] for epoch in read_key_epochs(session)
            }
            secret = {
                "content_key_b64": selected_keys[str(session.content_key_epoch)],
                "content_keys_b64": selected_keys,
                "delegated_tls_cert_pem": cert.decode(),
                "delegated_tls_key_pem": private.decode(),
                "control_url": control_url,
                "control_ca_pem": ca.decode(),
                "mount_authorization_file": str(authorization_path),
            }
            process.stdin.write(json.dumps(secret).encode())
            await process.stdin.drain()
            process.stdin.close()
            secret.clear()
            selected_keys.clear()
            keys.clear()
            private = b""
            async with asyncio.timeout(60):
                while not ready.exists():
                    if process.returncode is not None or stop.is_set():
                        raise RuntimeError(
                            "Customer mount helper ended before readiness"
                        )
                    await asyncio.sleep(0.1)
            result = json.loads(read_owned(ready, 16384, private=True))
            if result != {
                "mount_session_id": session.mount_session_id,
                "filesystem_id": filesystem_id,
                "writer_generation": session.writer_generation,
                "mounted": True,
            } or not os.path.ismount(mountpoint):
                raise RuntimeError(
                    "Customer mount readiness has no matching live mount"
                )
            print(
                json.dumps(
                    {
                        "mount_session_id": session.mount_session_id,
                        "mountpoint": str(mountpoint),
                        "state_directory": str(directory),
                    }
                ),
                flush=True,
            )
            while not stop.is_set():
                if process.returncode is not None or not os.path.ismount(mountpoint):
                    raise RuntimeError("Customer mount ended unexpectedly")
                state, _ = await owner_state(
                    authority, policy.policy_id, subjects, signing
                )
                # Recheck independent policy, key status and writer even if the API
                # continues issuing credentials. The helper also fences failed refresh.
                validate_session(
                    issued,
                    intent,
                    metadata_cert,
                    state,
                    {str(epoch): None for epoch in read_key_epochs(session)},
                )
                try:
                    await asyncio.wait_for(stop.wait(), 20)
                except asyncio.TimeoutError:
                    pass
        finally:
            if helper_fd is not None:
                os.close(helper_fd)
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(sig)
            cleanup_error = None
            try:
                if process is not None and process.returncode is None:
                    process.terminate()
                    try:
                        await asyncio.wait_for(process.wait(), 30)
                    except asyncio.TimeoutError:
                        process.kill()
                        await asyncio.wait_for(process.wait(), 10)
                if os.path.ismount(mountpoint):
                    unmount_process = await asyncio.create_subprocess_exec(
                        "fusermount3",
                        "-u",
                        "--",
                        str(mountpoint),
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    try:
                        await asyncio.wait_for(unmount_process.wait(), 30)
                    except BaseException:
                        if unmount_process.returncode is None:
                            unmount_process.kill()
                            await asyncio.wait_for(unmount_process.wait(), 10)
                        raise
                if os.path.ismount(mountpoint):
                    raise RuntimeError(
                        "Customer mount absence could not be proven; keep its state directory"
                    )
            except BaseException as exc:
                cleanup_error = exc
            finally:
                server.close()
                await server.wait_closed()
                if cleanup_error is None:
                    stopped.set()
                else:
                    for connection in connections:
                        connection.cancel()
                if connections:
                    await asyncio.wait_for(
                        asyncio.gather(*connections, return_exceptions=True), 5
                    )
            if cleanup_error is not None:
                raise cleanup_error
            # Never send the stale initial token after helper-driven refresh.
            for name in (
                "session.json",
                "ready.json",
                "control.sock",
                "state.json",
                "mount-authorization",
            ):
                (directory / name).unlink(missing_ok=True)
            directory.rmdir()

    finally:
        try:
            await owner_request(
                control_url,
                tls,
                f"/storage/volumes/{volume_id}/mounts/customer/{intent['request_id']}/revoke",
                {},
            )
        except (ValueError, RuntimeError, aiohttp.ClientError, asyncio.TimeoutError):
            # Covers failed/ambiguous issuance as well as local helper teardown.
            # Offline revocation cannot extend the last access token's deadline.
            pass


async def unmount(directory):
    owned_directory(directory)
    state = json.loads(read_owned(directory / "state.json", 16384, private=True))
    if str(UUID(state["mount_session_id"])) != directory.name:
        raise ValueError("Mount state directory identity differs")
    reader, writer = await asyncio.open_unix_connection(
        str(directory / "control.sock"), limit=1024
    )
    try:
        writer.write(
            json.dumps(
                {"operation": "stop", "mount_session_id": state["mount_session_id"]}
            ).encode()
            + b"\n"
        )
        await writer.drain()
        result = json.loads(await asyncio.wait_for(reader.readline(), 105))
        if result != {"stopped": True} or os.path.ismount(state["mountpoint"]):
            raise RuntimeError("Customer mount absence is unproven")
    finally:
        writer.close()
        await writer.wait_closed()
