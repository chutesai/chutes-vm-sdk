import asyncio
import hashlib
import ipaddress
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from chutes.entrypoint import _shared
from chutes.util import chutefs, hf

COMMIT = "a" * 40
REQUESTED_REVISION = "main"
REPO_ID = "org/model"
CONTENT = b'{"model_type":"cold-start"}'
CAPABILITY = "one-use-capability"


@pytest.mark.parametrize(
    ("env_type", "gpu_devices", "attested_identity"),
    [
        # Non-TEE ignores even a full set of miner-planted identity env vars.
        ("graval", None, True),
        ("graval", "GPU-1", True),
        # A miner-managed GPU TEE receives neither cert nor key (no attested
        # identity); a TEE env that DOES hold the identity is TD-native and takes the
        # measured-CA path instead (test_td_native_trust.py covers it).
        ("tee", "GPU-1", False),
    ],
)
def test_non_cpu_manifest_origin_ignores_miner_selected_api(
    monkeypatch,
    env_type,
    gpu_devices,
    attested_identity,
):
    monkeypatch.setattr(hf, "PROXY_URL", "https://fixed-origin.test/misc/hf_repo_info")
    monkeypatch.setenv("CHUTES_API_URL", "https://miner-controlled.invalid")
    monkeypatch.setenv("CHUTES_API_CA_B64", "miner-controlled-ca")
    if attested_identity:
        monkeypatch.setenv("CHUTES_TEE_TLS_CERT", "miner-controlled-cert")
        monkeypatch.setenv("CHUTES_TEE_TLS_KEY", "miner-controlled-key")
    else:
        monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
        monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    if gpu_devices is None:
        monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    else:
        monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", gpu_devices)
    monkeypatch.setattr(
        _shared,
        "get_launch_token_data",
        lambda: {"env_type": env_type},
    )
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()
    _shared.is_td_native_env.cache_clear()

    target, connector = hf._manifest_target()

    assert target == "https://fixed-origin.test/misc/hf_repo_info"
    assert connector is None
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()
    _shared.is_td_native_env.cache_clear()


def test_cpu_manifest_origin_rejects_plaintext_validator(monkeypatch):
    monkeypatch.setenv("CHUTES_API_URL", "http://validator.test")
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    monkeypatch.setattr(
        _shared,
        "get_launch_token_data",
        lambda: {"env_type": "tee"},
    )
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()

    with pytest.raises(hf.CacheVerificationError, match="HTTPS validator mTLS"):
        hf._manifest_target()

    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()


def _storage_certificate(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "storage.crt"
    key_path = tmp_path / "storage.key"
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    cert_path.write_text(cert_pem)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, cert_pem


async def _start_app(app, ssl_context=None):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


@pytest.mark.asyncio
@pytest.mark.parametrize("env_type", ["graval", "tee"])
async def test_gpu_cold_start_discovers_authorizes_ensures_and_fetches(
    tmp_path, monkeypatch, env_type
):
    cert_path, key_path, cert_pem = _storage_certificate(tmp_path)
    storage_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    storage_tls.load_cert_chain(cert_path, key_path)
    calls = {
        "manifest": 0,
        "miner_manifest": 0,
        "access": 0,
        "ensure": 0,
        "file": 0,
    }
    event_loop_thread = threading.get_ident()
    write_threads = []
    fsync_threads = []
    original_write = chutefs._write_descriptor_all
    original_fsync = chutefs._fsync_descriptor

    def record_write(*args, **kwargs):
        write_threads.append(threading.get_ident())
        return original_write(*args, **kwargs)

    def record_fsync(*args, **kwargs):
        fsync_threads.append(threading.get_ident())
        return original_fsync(*args, **kwargs)

    monkeypatch.setattr(chutefs, "_write_descriptor_all", record_write)
    monkeypatch.setattr(chutefs, "_fsync_descriptor", record_fsync)
    consumed = False

    async def ensure(request):
        nonlocal consumed
        calls["ensure"] += 1
        body = await request.json()
        assert request.headers.get("Authorization") is None
        assert body == {
            "repo_id": REPO_ID,
            "revision": COMMIT,
            "requested_revision": REQUESTED_REVISION,
            "request_id": body["request_id"],
            "capability": CAPABILITY,
        }
        assert not consumed
        consumed = True
        return web.json_response(
            {"present": True, "repo_id": REPO_ID, "revision": COMMIT}
        )

    async def model_file(request):
        calls["file"] += 1
        assert request.query == {
            "repo_id": REPO_ID,
            "revision": COMMIT,
            "path": "config.json",
        }
        return web.Response(body=CONTENT)

    storage_app = web.Application()
    storage_app.router.add_post("/storage/model/ensure", ensure)
    storage_app.router.add_get("/storage/model/file", model_file)
    storage_runner, storage_port = await _start_app(storage_app, storage_tls)

    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(CONTENT)}\0".encode())
    digest.update(CONTENT)
    manifest = {
        "repo_id": REPO_ID,
        "repo_type": "model",
        "revision": COMMIT,
        "commit_hash": COMMIT,
        "files": [
            {
                "path": "config.json",
                "size": len(CONTENT),
                "blob_id": digest.hexdigest(),
                "is_lfs": False,
            }
        ],
        "directories": [],
    }

    async def manifest_handler(request):
        calls["manifest"] += 1
        assert request.query["repo_id"] == REPO_ID
        assert request.query["revision"] == REQUESTED_REVISION
        return web.json_response(manifest)

    async def miner_manifest_handler(_request):
        calls["miner_manifest"] += 1
        return web.json_response(
            {
                **manifest,
                "revision": "f" * 40,
                "commit_hash": "f" * 40,
                "files": [],
            }
        )

    async def access_handler(request):
        calls["access"] += 1
        assert request.headers["Authorization"] == "Bearer launch-token"
        body = await request.json()
        assert body["repo_id"] == REPO_ID
        assert body["revision"] == COMMIT
        assert body["requested_revision"] == REQUESTED_REVISION
        return web.json_response(
            {
                "capability": CAPABILITY,
                "capability_id": "capability-id",
                "expires_at": (
                    datetime.now(timezone.utc) + timedelta(minutes=1)
                ).isoformat(),
                "peer": {
                    "server_id": "storage-target",
                    "host": "127.0.0.1",
                    "port": storage_port,
                    "cert_pubkey_hash": "b" * 64,
                    "storage_incarnation": "00000000-0000-0000-0000-000000000001",
                    "attested_cert": cert_pem,
                },
            }
        )

    validator_app = web.Application()
    validator_app.router.add_get("/misc/hf_repo_info", miner_manifest_handler)
    validator_app.router.add_post("/storage/model/access", access_handler)
    validator_runner, validator_port = await _start_app(validator_app)
    validator_base = f"http://127.0.0.1:{validator_port}"
    manifest_app = web.Application()
    manifest_app.router.add_get("/misc/hf_repo_info", manifest_handler)
    manifest_runner, manifest_port = await _start_app(manifest_app)
    manifest_base = f"http://127.0.0.1:{manifest_port}"

    monkeypatch.setenv("CHUTES_API_URL", validator_base)
    monkeypatch.setenv("CHUTES_LAUNCH_JWT", "launch-token")
    if env_type == "tee":
        monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    else:
        monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)
    monkeypatch.setattr(hf, "PROXY_URL", f"{manifest_base}/misc/hf_repo_info")
    monkeypatch.setattr(
        _shared,
        "get_launch_token_data",
        lambda: {"env_type": env_type},
    )
    _shared.get_launch_token.cache_clear()
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()
    hf._manifest_cache.clear()
    hf._ref_commit_cache.clear()

    try:
        outcome = await chutefs.fetch_model_outcome(
            REPO_ID,
            REQUESTED_REVISION,
            cache_dir=str(tmp_path / "cache"),
        )
    finally:
        await manifest_runner.cleanup()
        await validator_runner.cleanup()
        await storage_runner.cleanup()
        _shared.get_launch_token.cache_clear()
        _shared.is_tee_env.cache_clear()
        _shared.is_cpu_tee_env.cache_clear()

    # The typed outcome names the source: ChuteFS, through this exact peer and capability.
    assert outcome.served_by == "chutefs"
    assert outcome.fetched is True
    assert outcome.peer_server_id == "storage-target"
    assert outcome.capability_id == "capability-id"
    assert outcome.request_id
    assert outcome.reason is None

    repo_root = tmp_path / "cache" / "hub" / "models--org--model"
    assert (repo_root / "refs" / "main").read_text() == COMMIT
    assert (repo_root / "snapshots" / COMMIT / "config.json").read_bytes() == CONTENT
    assert calls == {
        "manifest": 1,
        "miner_manifest": 0,
        "access": 1,
        "ensure": 1,
        "file": 1,
    }
    assert write_threads
    assert fsync_threads
    assert all(thread_id != event_loop_thread for thread_id in write_threads)
    assert all(thread_id != event_loop_thread for thread_id in fsync_threads)


@pytest.mark.asyncio
async def test_malicious_miner_manifest_and_peer_cannot_influence_accepted_content(
    tmp_path, monkeypatch
):
    import huggingface_hub

    cert_path, key_path, cert_pem = _storage_certificate(tmp_path)
    storage_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    storage_tls.load_cert_chain(cert_path, key_path)
    bad_content = b"x" * len(CONTENT)
    calls = {
        "fixed_manifest": 0,
        "miner_manifest": 0,
        "wrong_commit": 0,
        "bad_peer": 0,
        "hf_fallback": 0,
    }
    wrong_commit_pending = True

    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(CONTENT)}\0".encode())
    digest.update(CONTENT)
    fixed_manifest = {
        "repo_id": REPO_ID,
        "repo_type": "model",
        "revision": COMMIT,
        "commit_hash": COMMIT,
        "files": [
            {
                "path": "config.json",
                "size": len(CONTENT),
                "blob_id": digest.hexdigest(),
                "is_lfs": False,
            }
        ],
        "directories": [],
    }

    async def ensure(_request):
        nonlocal wrong_commit_pending
        if wrong_commit_pending:
            wrong_commit_pending = False
            calls["wrong_commit"] += 1
            return web.json_response(
                {"present": True, "repo_id": REPO_ID, "revision": "f" * 40}
            )
        return web.json_response(
            {"present": True, "repo_id": REPO_ID, "revision": COMMIT}
        )

    async def malicious_file(_request):
        calls["bad_peer"] += 1
        return web.Response(body=bad_content)

    storage_app = web.Application()
    storage_app.router.add_post("/storage/model/ensure", ensure)
    storage_app.router.add_get("/storage/model/file", malicious_file)
    storage_runner, storage_port = await _start_app(storage_app, storage_tls)

    async def fixed_manifest_handler(_request):
        calls["fixed_manifest"] += 1
        return web.json_response(fixed_manifest)

    async def miner_manifest_handler(_request):
        calls["miner_manifest"] += 1
        return web.json_response(
            {
                **fixed_manifest,
                "revision": "f" * 40,
                "commit_hash": "f" * 40,
                "files": [],
            }
        )

    async def access_handler(_request):
        return web.json_response(
            {
                "capability": CAPABILITY,
                "capability_id": "capability-id",
                "expires_at": (
                    datetime.now(timezone.utc) + timedelta(minutes=1)
                ).isoformat(),
                "peer": {
                    "server_id": "miner-selected-peer",
                    "host": "127.0.0.1",
                    "port": storage_port,
                    "cert_pubkey_hash": "b" * 64,
                    "storage_incarnation": "00000000-0000-0000-0000-000000000001",
                    "attested_cert": cert_pem,
                },
            }
        )

    manifest_app = web.Application()
    manifest_app.router.add_get("/misc/hf_repo_info", fixed_manifest_handler)
    manifest_runner, manifest_port = await _start_app(manifest_app)
    miner_app = web.Application()
    miner_app.router.add_get("/misc/hf_repo_info", miner_manifest_handler)
    miner_app.router.add_post("/storage/model/access", access_handler)
    miner_runner, miner_port = await _start_app(miner_app)

    cache_dir = tmp_path / "cache"

    def snapshot_download(*, repo_id, revision, cache_dir, **_kwargs):
        calls["hf_fallback"] += 1
        repo_root = Path(cache_dir) / f"models--{repo_id.replace('/', '--')}"
        snapshot = repo_root / "snapshots" / revision
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "config.json").write_bytes(CONTENT)
        return str(snapshot)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", snapshot_download)
    monkeypatch.setattr(
        hf, "PROXY_URL", f"http://127.0.0.1:{manifest_port}/misc/hf_repo_info"
    )
    monkeypatch.setenv("CHUTES_API_URL", f"http://127.0.0.1:{miner_port}")
    monkeypatch.setenv("CHUTES_LAUNCH_JWT", "launch-token")
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setattr(
        _shared,
        "get_launch_token_data",
        lambda: {"env_type": "tee"},
    )
    _shared.get_launch_token.cache_clear()
    _shared.is_tee_env.cache_clear()
    _shared.is_cpu_tee_env.cache_clear()
    hf._manifest_cache.clear()
    hf._ref_commit_cache.clear()

    hf.LAST_MODEL_FETCH_OUTCOMES.clear()
    try:
        first = await chutefs.fetch_model_outcome(
            REPO_ID,
            REQUESTED_REVISION,
            cache_dir=str(cache_dir),
        )
        # The miner-selected peer answered with the wrong commit: distinguished, not anonymous.
        assert first.served_by == "unavailable"
        assert first.reason == "ensure_identity_mismatch"
        assert first.fetched is False
        result = await hf.verified_model_download(
            REPO_ID,
            REQUESTED_REVISION,
            cache_dir=str(cache_dir),
            attempts=1,
            retry_delay=0,
        )
    finally:
        await miner_runner.cleanup()
        await manifest_runner.cleanup()
        await storage_runner.cleanup()
        _shared.get_launch_token.cache_clear()
        _shared.is_tee_env.cache_clear()
        _shared.is_cpu_tee_env.cache_clear()

    assert Path(result, "config.json").read_bytes() == CONTENT
    assert calls == {
        "fixed_manifest": 1,
        "miner_manifest": 0,
        "wrong_commit": 1,
        "bad_peer": 1,
        "hf_fallback": 1,
    }
    # The bad peer's bytes failed verification before the HF fallback; the outcome says so.
    recorded = hf.LAST_MODEL_FETCH_OUTCOMES[(REPO_ID, COMMIT)]
    assert recorded.served_by == "unavailable"
    assert recorded.reason == "verification_failed:integrity_mismatch"
    assert recorded.peer_server_id == "miner-selected-peer"


def test_off_td_validator_uses_configured_private_ca_over_real_tls(tmp_path):
    async def run():
        cert_path, key_path, _cert_pem = _storage_certificate(tmp_path)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert_path, key_path)

        app = web.Application()

        async def volumes(_request):
            return web.json_response({"volumes": [], "next_cursor": None})

        app.router.add_get("/storage/volumes", volumes)
        runner, port = await _start_app(app, server_context)
        client_context = ssl.create_default_context(cafile=str(cert_path))
        try:
            with (
                patch.object(
                    chutefs,
                    "api_ssl_context",
                    return_value=client_context,
                ),
                patch.object(
                    chutefs,
                    "sign_request",
                    return_value=({}, None),
                ),
                patch.object(_shared, "is_cpu_tee_env", return_value=False),
            ):
                client = chutefs.ChuteFSClient(
                    api_base_url=f"https://127.0.0.1:{port}",
                )
                assert await client.list_volumes() == []
        finally:
            await runner.cleanup()

    asyncio.run(run())
