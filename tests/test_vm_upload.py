"""Exercise streamed artifact uploads and durable resume without network calls."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import types

import pytest
import pytest_asyncio


@pytest.fixture
def upload():
    path = Path(__file__).parents[1] / "chutes/entrypoint/vm_upload.py"
    spec = importlib.util.spec_from_file_location("vm_upload_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def files(upload, tmp_path):
    for name, filename in upload.FILES.items():
        (tmp_path / filename).write_bytes((name + "-artifact").encode())
    return upload.local_manifest(tmp_path)


def test_artifact_manifest_bounds_and_private_checkpoint(upload, tmp_path):
    manifest = files(upload, tmp_path)
    assert manifest["root"]["sha256"] == hashlib.sha256(b"root-artifact").hexdigest()
    state = tmp_path / "state.json"
    upload.checkpoint(state, {"files": manifest, "request_id": "public-operation-id"})
    assert state.stat().st_mode & 0o777 == 0o600
    assert "url" not in state.read_text()
    (tmp_path / "cmdline").write_bytes(b"x" * 8193)
    with pytest.raises(ValueError, match="size bound"):
        upload.local_manifest(tmp_path)


@pytest.mark.asyncio
async def test_part_reader_stops_at_exact_boundary_and_rejects_short_file(
    upload, tmp_path
):
    path = tmp_path / "part"
    path.write_bytes(b"prefix" + b"x" * (1024**2 + 7) + b"suffix")
    blocks = [block async for block in upload.body_part(path, 6, 1024**2 + 7)]
    assert [len(block) for block in blocks] == [1024**2, 7]
    assert b"".join(blocks) == b"x" * (1024**2 + 7)
    with pytest.raises(ValueError, match="changed"):
        _ = [block async for block in upload.body_part(path, path.stat().st_size, 1)]


@pytest.mark.asyncio
async def test_resume_reuses_operation_and_never_reuploads_completed_parts(
    upload, tmp_path, monkeypatch
):
    manifest = files(upload, tmp_path)
    artifact_id = "11111111-1111-4111-8111-111111111111"
    request_id = "22222222-2222-4222-8222-222222222222"
    state_path = tmp_path / "resume.json"
    state = {
        "artifact_id": artifact_id,
        "request_id": request_id,
        "files": manifest,
        "parts": {name: [{"part_number": 1, "etag": '"stable"'}] for name in manifest},
    }
    upload.checkpoint(state_path, state)
    calls = []

    async def api(method, route, body=None):
        calls.append((method, route, body))
        if method == "GET":
            return {
                "artifact_id": artifact_id,
                "provenance": {
                    name + "_sha256": item["sha256"] for name, item in manifest.items()
                },
            }
        if route.endswith("/complete"):
            assert body == {"parts": state["parts"]}
            return {"session_id": request_id, "state": "completed"}
        assert body["request_id"] == request_id
        return {
            "session_id": request_id,
            "state": "completing",
            "part_size": upload.PART_BYTES,
        }

    module = types.ModuleType("chutes.entrypoint.vm")
    module._request_async = api
    module.read_document = lambda path: json.loads(path.read_text())
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.vm", module)
    result = await upload.run_upload(artifact_id, tmp_path, state_path)
    assert result["state"] == "completed"
    assert len(calls) == 3
    assert json.loads(state_path.read_text())["request_id"] == request_id
    (tmp_path / "root.qcow2").write_bytes(b"changed-artifact")
    with pytest.raises(ValueError, match="provenance"):
        await upload.run_upload(artifact_id, tmp_path, state_path)


@pytest.mark.asyncio
async def test_part_upload_requires_normal_https_and_bounded_etag(upload, tmp_path):
    with pytest.raises(ValueError, match="target"):
        await upload.upload_part(
            None, "http://untrusted.invalid/object", tmp_path, 0, 1
        )


@pytest.mark.asyncio
async def test_resume_lock_refuses_parallel_writers_and_releases_after_failure(
    upload, tmp_path, monkeypatch
):
    import asyncio

    entered = asyncio.Event()
    release = asyncio.Event()

    async def active(*args):
        entered.set()
        await release.wait()
        raise ValueError("interrupted")

    monkeypatch.setattr(upload, "_run_upload", active)
    state = tmp_path / "state.json"
    first = asyncio.create_task(upload.run_upload("artifact", tmp_path, state))
    await entered.wait()
    with pytest.raises(RuntimeError, match="another process"):
        await upload.run_upload("artifact", tmp_path, state)
    release.set()
    with pytest.raises(ValueError, match="interrupted"):
        await first
    with pytest.raises(ValueError, match="interrupted"):
        await upload.run_upload("artifact", tmp_path, state)


def test_resume_checkpoint_rejects_symlinks_fifos_and_shared_inode(upload, tmp_path):
    import os

    state = tmp_path / "state.json"
    state.write_text("{}")
    link = tmp_path / "link"
    link.symlink_to(state)
    with pytest.raises(OSError):
        upload.read_checkpoint(link)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        upload.read_checkpoint(fifo)
    shared = tmp_path / "shared"
    os.link(state, shared)
    with pytest.raises(ValueError, match="regular file"):
        upload.read_checkpoint(shared)


# --- the object store's trust: public certificate authorities only ----------------------------------


def _ca(tmp_path, name):
    """A self-signed CA and a 127.0.0.1 leaf it issued (PEM files)."""
    import datetime as dt
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                          content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    paths = {"ca": tmp_path / f"{name}-ca.pem", "cert": tmp_path / f"{name}-leaf.pem",
             "key": tmp_path / f"{name}-leaf.key"}
    paths["ca"].write_bytes(ca.public_bytes(pem))
    paths["cert"].write_bytes(leaf.public_bytes(pem))
    paths["key"].write_bytes(leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    return paths


def _subjects(context):
    return {dict(item[0] for item in cert["subject"]).get("commonName") for cert in context.get_ca_certs()}


def test_the_store_context_is_public_trust_only_and_names_no_store_ca(upload, tmp_path, monkeypatch):
    import ssl

    # CHUTES_VM_STORE_CA is ignored: setting it (even to an unreadable path) changes nothing.
    store = _ca(tmp_path, "Test Validator")
    for value in (str(store["ca"]), str(tmp_path / "absent.pem")):
        monkeypatch.setenv("CHUTES_VM_STORE_CA", value)
        context = upload.store_ssl_context()
        default = ssl.create_default_context()
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        assert context.cert_store_stats() == default.cert_store_stats()
        assert "Test Validator CA" not in _subjects(context)
    assert not hasattr(upload, "STORE_CA_ENV")


@pytest_asyncio.fixture
async def store_server(tmp_path):
    """A local HTTPS object store (127.0.0.1, a leaf from its own CA) answering part PUTs."""
    import ssl

    from aiohttp import web

    paths = _ca(tmp_path, "Test Validator")
    received = []

    async def put(request):
        received.append(await request.read())
        return web.Response(status=200, headers={"ETag": '"part-etag"'})

    app = web.Application()
    app.router.add_put("/vm-artifacts/{tail:.*}", put)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(paths["cert"], paths["key"])
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        yield {"url": f"https://127.0.0.1:{port}/vm-artifacts/chutes-owner-vm/v1/images/u/i/"
                      "image.ciphertext?partNumber=1&X-Amz-Signature=secret",
               "port": port, "ca": paths["ca"], "received": received}
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_an_untrusted_store_fails_at_once(upload, tmp_path, monkeypatch, store_server):
    monkeypatch.setenv("CHUTES_VM_STORE_CA", str(store_server["ca"]))  # ignored: never trusted
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(upload.asyncio, "sleep", sleep)
    part = tmp_path / "part"
    part.write_bytes(b"x" * 1000)
    async with upload.store_session() as http:
        with pytest.raises(RuntimeError) as caught:
            await upload.upload_part(http, store_server["url"], part, 0, 1000)
    text = str(caught.value)
    assert not isinstance(caught.value, upload.PartTransferInterrupted)
    assert text.startswith(f"the object store's TLS certificate is not trusted (127.0.0.1:{store_server['port']}")
    assert text.endswith("only public certificate authorities are trusted")
    assert "CHUTES_VM_STORE_CA" not in text and "resume" not in text and "secret" not in text
    assert sleeps == [] and store_server["received"] == []  # one attempt, no retry


@pytest.mark.asyncio
async def test_a_store_under_public_trust_is_trusted(upload, tmp_path, monkeypatch, store_server):
    # SSL_CERT_FILE stands in for the system's public bundle (what create_default_context loads);
    # it is also the operator's documented way to trust a validator artifact store's own CA.
    monkeypatch.setenv("SSL_CERT_FILE", str(store_server["ca"]))
    part = tmp_path / "part"
    part.write_bytes(b"0123456789" * 100)
    async with upload.store_session() as http:
        etag = await upload.upload_part(http, store_server["url"], part, 10, 500)
    assert etag == '"part-etag"' and store_server["received"] == [part.read_bytes()[10:510]]


@pytest.mark.asyncio
async def test_an_interrupted_transfer_is_retried_then_named_without_a_resume_hint(upload, tmp_path, monkeypatch):
    import aiohttp

    async def sleep(seconds):
        return None

    class Dead:
        calls = 0

        def put(self, *args, **kwargs):
            Dead.calls += 1
            raise aiohttp.ClientConnectionError("reset")

    monkeypatch.setattr(upload.asyncio, "sleep", sleep)
    with pytest.raises(upload.PartTransferInterrupted) as caught:
        await upload.upload_part(Dead(), "https://objects.example/part?x=1", tmp_path, 0, 1)
    assert str(caught.value) == "VM artifact part transfer interrupted" and Dead.calls == 3


def test_only_chutes_vm_upload_offers_its_resume_state(upload, tmp_path, monkeypatch, capsys):
    import typer

    async def interrupted(*args):
        raise upload.PartTransferInterrupted("VM artifact part transfer interrupted")

    monkeypatch.setattr(upload, "run_upload", interrupted)
    with pytest.raises(typer.Exit):
        upload.upload("11111111-1111-4111-8111-111111111111", tmp_path, resume_state=tmp_path / "s.json")
    assert capsys.readouterr().err.strip() == (
        "VM artifact part transfer interrupted; resume using the same --resume-state file"
    )
