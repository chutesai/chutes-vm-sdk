"""Resume bounded VM artifact parts without persisting presigned capabilities."""

import asyncio
import fcntl
import hashlib
import json
import os
import ssl
import stat
from pathlib import Path
import tempfile
from urllib.parse import urlsplit
import uuid

import aiohttp
import typer

FILES = {
    "root": "root.qcow2",
    "kernel": "kernel",
    "initrd": "initrd",
    "cmdline": "cmdline",
}
PART_BYTES = 64 * 1024**2
MAX_CHECKPOINT = 2 * 1024**2


class PartTransferInterrupted(RuntimeError):
    """A part transfer failed after its retries (the connection, not the store's answer)."""


def store_ssl_context() -> ssl.SSLContext:
    """aiohttp's default verified context (OpenSSL's default trust, never widened here). The owner
    image store is Google Cloud Storage under public CAs; for ``chutes vm upload`` to a store under
    its own CA, set ``SSL_CERT_FILE`` to a CA bundle that includes it."""
    context = ssl.create_default_context()
    context.set_alpn_protocols(("http/1.1",))
    return context


def store_session() -> aiohttp.ClientSession:
    """The HTTP session of presigned object-store requests (``chutes vm upload`` and
    ``chutes vm image import``). Call it inside the event loop."""
    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=900),
        trust_env=False,
        auto_decompress=False,
        connector=aiohttp.TCPConnector(ssl=store_ssl_context()),
    )


def _tls_refusal(target, exc) -> RuntimeError:
    parsed = urlsplit(target)
    where = f"{parsed.hostname}:{parsed.port or 443}"
    if not isinstance(exc, aiohttp.ClientConnectorCertificateError):
        return RuntimeError(f"the TLS handshake with the object store failed ({where})")
    reason = getattr(exc.certificate_error, "verify_message", None)
    if isinstance(reason, str) and 0 < len(reason) <= 200 and reason.isprintable():
        where += f": {reason}"
    return RuntimeError(
        f"the object store's TLS certificate is not trusted ({where}); only public "
        "certificate authorities are trusted"
    )


def read_checkpoint(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > MAX_CHECKPOINT
        ):
            raise ValueError("upload resume file is not a bounded private regular file")
        data = stream.read(MAX_CHECKPOINT + 1)
        if len(data) > MAX_CHECKPOINT:
            raise ValueError("upload resume file exceeds 2 MiB")
        return json.loads(data)


def checkpoint(path, value):
    """Only artifact identities, hashes and ETags are persisted, never upload URLs."""
    descriptor, temporary = tempfile.mkstemp(prefix=".vm-upload-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(value, stream, separators=(",", ":"), sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def local_manifest(directory):
    result = {}
    for name, filename in FILES.items():
        digest = hashlib.sha256()
        total = 0
        maximum = (
            64 * 1024**3 if name == "root" else (8192 if name == "cmdline" else 1024**3)
        )
        descriptor = os.open(directory / filename, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
                raise ValueError(
                    f"VM {name} artifact exceeds its size bound or is not a regular file"
                )
            while block := stream.read(1024**2):
                total += len(block)
                if total > maximum:
                    raise ValueError(f"VM {name} artifact grew beyond its size bound")
                digest.update(block)
        if not 0 < total <= maximum:
            raise ValueError(f"VM {name} artifact exceeds its size bound")
        result[name] = {"size_bytes": total, "sha256": digest.hexdigest()}
    return result


async def body_part(path, offset, count):
    with path.open("rb") as stream:
        stream.seek(offset)
        while count:
            part = await asyncio.to_thread(stream.read, min(count, 1024**2))
            if not part:
                raise ValueError("VM artifact changed during upload")
            count -= len(part)
            yield part


async def upload_part(http, target, path, offset, count):
    parsed = urlsplit(target)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ValueError("invalid signed artifact upload target")
    for attempt in range(3):
        try:
            async with http.put(
                target,
                data=body_part(path, offset, count),
                headers={"Content-Length": str(count)},
                allow_redirects=False,
            ) as response:
                if response.status in {429, 500, 502, 503, 504} and attempt < 2:
                    await asyncio.sleep(2**attempt)
                    continue
                if not 200 <= response.status < 300:
                    raise RuntimeError(
                        f"VM artifact part upload returned HTTP {response.status}"
                    )
                etag = response.headers.get("ETag", "")
                if not 1 <= len(etag) <= 256 or any(ord(c) < 32 for c in etag):
                    raise RuntimeError(
                        "VM artifact part upload omitted its bounded ETag"
                    )
                return etag
        except aiohttp.ClientSSLError as exc:
            # A certificate or handshake failure does not change on a retry.
            raise _tls_refusal(target, exc) from None
        except (aiohttp.ClientError, TimeoutError):
            if attempt == 2:
                raise PartTransferInterrupted(
                    "VM artifact part transfer interrupted"
                ) from None
            await asyncio.sleep(2**attempt)


async def run_upload(artifact_id, directory, state_path):
    descriptor = os.open(
        str(state_path) + ".lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
    )
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("upload lock is not a private regular file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(
                "another process is using this upload resume file"
            ) from None
        return await _run_upload(artifact_id, directory, state_path)
    finally:
        os.close(descriptor)


async def _run_upload(artifact_id, directory, state_path):
    from chutes.entrypoint.vm import _request_async

    local = await asyncio.to_thread(local_manifest, directory)
    artifact = await _request_async("GET", f"/vm/artifacts/{artifact_id}")
    if artifact["artifact_id"] != artifact_id or any(
        artifact["provenance"][name + "_sha256"] != value["sha256"]
        for name, value in local.items()
    ):
        raise ValueError(
            "local VM files differ from customer-signed artifact provenance"
        )
    if state_path.exists():
        state = read_checkpoint(state_path)
        if state.get("artifact_id") != artifact_id or state.get("files") != local:
            raise ValueError(
                "upload resume file belongs to another artifact or changed local bytes"
            )
        if str(uuid.UUID(state["request_id"])) != state["request_id"]:
            raise ValueError("invalid upload resume operation identity")
    else:
        state = {
            "artifact_id": artifact_id,
            "request_id": str(uuid.uuid4()),
            "files": local,
            "parts": {name: [] for name in FILES},
        }
        checkpoint(state_path, state)
    route = f"/vm/artifacts/{artifact_id}/multipart-uploads"
    session = await _request_async(
        "POST",
        route,
        {
            "request_id": state["request_id"],
            "sizes": {name: value["size_bytes"] for name, value in local.items()},
        },
    )
    if (
        session["session_id"] != state["request_id"]
        or session["part_size"] != PART_BYTES
    ):
        raise RuntimeError("VM upload session identity or part size differs")
    if session["state"] == "completed":
        return session
    if session["state"] == "completing":
        return await _request_async(
            "POST",
            route + f"/{state['request_id']}/complete",
            {"parts": state["parts"]},
        )
    if session["state"] != "uploading":
        raise RuntimeError("VM upload session is not ready")
    async with store_session() as http:
        for name, filename in FILES.items():
            count = (local[name]["size_bytes"] + PART_BYTES - 1) // PART_BYTES
            done = state["parts"][name]
            if len(done) > count or any(
                part["part_number"] != index for index, part in enumerate(done, 1)
            ):
                raise ValueError("invalid local upload part history")
            for number in range(len(done) + 1, count + 1):
                # Request each URL immediately before use, so a large upload does
                # not depend on every URL surviving the initial 15-minute window.
                page = await _request_async(
                    "POST",
                    route + f"/{state['request_id']}/parts",
                    {"file": name, "first": number, "count": 1},
                )
                target = page["parts"]
                if (
                    page["session_id"] != state["request_id"]
                    or page["file"] != name
                    or len(target) != 1
                    or target[0]["part_number"] != number
                ):
                    raise RuntimeError("VM upload part authority differs")
                offset = (number - 1) * PART_BYTES
                size = min(PART_BYTES, local[name]["size_bytes"] - offset)
                etag = await upload_part(
                    http, target[0]["url"], directory / filename, offset, size
                )
                done.append({"part_number": number, "etag": etag})
                checkpoint(state_path, state)
    if await asyncio.to_thread(local_manifest, directory) != local:
        raise ValueError("VM artifact changed while uploading; completion refused")
    return await _request_async(
        "POST", route + f"/{state['request_id']}/complete", {"parts": state["parts"]}
    )


def upload(
    artifact_id: str, artifact_dir: Path, resume_state: Path = typer.Option(...)
):
    """Upload a registered artifact's four files (root.qcow2, kernel, initrd, cmdline) in resumable
    64 MiB parts. When the artifact store's certificate is issued by its own CA, set SSL_CERT_FILE to
    a CA bundle that includes that CA."""
    from chutes.entrypoint.vm import _id, _print

    try:
        _print(asyncio.run(run_upload(_id(artifact_id), artifact_dir, resume_state)))
    except PartTransferInterrupted as exc:
        typer.echo(f"{exc}; resume using the same --resume-state file", err=True)
        raise typer.Exit(2) from None
    except (ValueError, OSError, RuntimeError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
