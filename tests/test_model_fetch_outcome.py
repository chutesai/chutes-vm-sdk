"""``fetch_model_outcome`` names where model bytes came from, ``fetch_model`` keeps its boolean
contract, and ``CHUTES_CHUTEFS_REQUIRE_PEER_FETCH`` makes ``verified_model_download`` refuse the
HuggingFace fallback; outcomes go to the bounded ``LAST_MODEL_FETCH_OUTCOMES`` store.
"""

import asyncio
import base64
import hashlib
import ipaddress
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from loguru import logger

import chutes.config
from chutes.entrypoint import _shared
from chutes.util import chutefs, hf

COMMIT = "a" * 40
REPO_ID = "org/model"
CONTENT = b'{"model_type":"outcome"}'


def _clear_predicate_caches():
    for name in (
        "get_launch_token",
        "get_launch_token_data",
        "is_tee_env",
        "is_cpu_tee_env",
        "is_td_native_env",
    ):
        cache_clear = getattr(getattr(_shared, name), "cache_clear", None)
        if (
            cache_clear is not None
        ):  # a test may have replaced the predicate with a plain lambda
            cache_clear()


@pytest.fixture(autouse=True)
def _isolated_state():
    _clear_predicate_caches()
    hf._manifest_cache.clear()
    hf._ref_commit_cache.clear()
    hf.LAST_MODEL_FETCH_OUTCOMES.clear()
    yield
    _clear_predicate_caches()
    hf._manifest_cache.clear()
    hf._ref_commit_cache.clear()
    hf.LAST_MODEL_FETCH_OUTCOMES.clear()


def _manifest():
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(CONTENT)}\0".encode())
    digest.update(CONTENT)
    return {
        "repo_id": REPO_ID,
        "repo_type": "model",
        "revision": COMMIT,
        "commit_hash": COMMIT,
        "requested_revision": "main",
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


def _attested_identity_pems():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "workload-td")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .sign(key, hashes.SHA256())
    )
    return (
        base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode(),
        base64.b64encode(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        ).decode(),
    )


def _validator_tls(tmp_path: Path):
    """A private CA plus a 127.0.0.1 server certificate; returns (ca_b64, ssl server context)."""
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stub-validator-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = tmp_path / "validator.crt"
    key_path = tmp_path / "validator.key"
    cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    ca_b64 = base64.b64encode(ca_cert.public_bytes(serialization.Encoding.PEM)).decode()
    return ca_b64, context


async def _start_app(app, ssl_context=None):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ssl_context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


def _configure_td_native(monkeypatch, *, ca_b64, port):
    """TD-native GPU env with a real attested identity and the measured validator CA."""
    cert_b64, key_b64 = _attested_identity_pems()
    monkeypatch.setenv("CHUTES_LAUNCH_JWT", "launch-token")
    monkeypatch.setattr(_shared, "get_launch_token_data", lambda: {"env_type": "tee"})
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", cert_b64)
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", key_b64)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.delenv("CHUTES_HOST_ID", raising=False)
    if ca_b64 is None:
        monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)
    else:
        monkeypatch.setenv("CHUTES_API_CA_B64", ca_b64)
    monkeypatch.setenv("CHUTES_API_URL", f"https://127.0.0.1:{port}")
    _clear_predicate_caches()
    assert _shared.is_td_native_env() is True


def _denying_validator(calls, manifest):
    """Peer discovery and the cert authority succeed; capability issuance is refused (403)."""
    peer = {
        "server_id": "storage-target",
        "host": "127.0.0.1",
        "port": 1,
        "cert_pubkey_hash": "b" * 64,
        "storage_incarnation": "00000000-0000-0000-0000-000000000001",
    }

    async def model_target(_request):
        calls["target"] = calls.get("target", 0) + 1
        return web.json_response({"peers": [peer]})

    async def peer_cert(_request):
        calls["cert"] = calls.get("cert", 0) + 1
        return web.json_response(
            {"attested_cert": "-----BEGIN CERTIFICATE-----\nstub\n"}
        )

    async def capabilities(request):
        calls["capabilities"] = calls.get("capabilities", 0) + 1
        assert request.headers["Authorization"] == "Bearer launch-token"
        return web.json_response(
            {"detail": "lease lineage was revoked or changed"}, status=403
        )

    async def hf_repo_info(_request):
        calls["manifest"] = calls.get("manifest", 0) + 1
        return web.json_response(manifest)

    app = web.Application()
    app.router.add_get("/storage/peers/model-target", model_target)
    app.router.add_get("/storage/peers/cert/{server_id}", peer_cert)
    app.router.add_post("/storage/model/capabilities", capabilities)
    app.router.add_get("/misc/hf_repo_info", hf_repo_info)
    return app


def _capture_logs():
    lines = []
    handle = logger.add(
        lambda message: lines.append(message.record["message"]), level="DEBUG"
    )
    return lines, handle


def test_developer_config_is_isolated_from_the_suite():
    # The autouse conftest fixture points the SDK at an absent config so a developer's
    # ~/.chutes/config.ini [api] ca= can never leak a FileNotFoundError into the peer fetch.
    assert not Path(chutes.config.CONFIG_PATH).exists()
    assert chutes.config._config is None
    assert chutes.config.get_generic_config().api_ca is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, False),
        ("", False),
        ("false", False),
        ("0", False),
        ("yes", False),
        ("true", True),
        ("TRUE", True),
        ("1", True),
        (" 1 ", True),
    ],
)
def test_require_peer_fetch_switch_defaults_off(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv(hf.REQUIRE_PEER_FETCH_ENV, raising=False)
    else:
        monkeypatch.setenv(hf.REQUIRE_PEER_FETCH_ENV, value)
    assert hf.require_peer_fetch() is expected


def test_td_native_capability_denial_is_distinguished(tmp_path, monkeypatch):
    async def run():
        ca_b64, tls = _validator_tls(tmp_path)
        calls = {}
        runner, port = await _start_app(_denying_validator(calls, _manifest()), tls)
        try:
            _configure_td_native(monkeypatch, ca_b64=ca_b64, port=port)
            outcome = await chutefs.fetch_model_outcome(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
            fetched = await chutefs.fetch_model(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
        finally:
            await runner.cleanup()
        return outcome, fetched, calls

    outcome, fetched, calls = asyncio.run(run())
    assert outcome.served_by == "unavailable"
    assert outcome.reason == "capability_denied:403"
    assert outcome.peer_server_id == "storage-target"
    assert outcome.request_id
    assert outcome.capability_id is None
    assert outcome.fetched is False
    assert fetched is False
    assert calls["capabilities"] == 2


def test_require_peer_fetch_switch_refuses_hf_fallback(tmp_path, monkeypatch):
    import huggingface_hub

    hf_calls = {"fallback": 0}

    def snapshot_download(*, repo_id, revision, cache_dir, **_kwargs):
        hf_calls["fallback"] += 1
        repo_root = Path(cache_dir) / f"models--{repo_id.replace('/', '--')}"
        snapshot = repo_root / "snapshots" / revision
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "config.json").write_bytes(CONTENT)
        return str(snapshot)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", snapshot_download)

    async def run():
        ca_b64, tls = _validator_tls(tmp_path)
        calls = {}
        runner, port = await _start_app(_denying_validator(calls, _manifest()), tls)
        try:
            _configure_td_native(monkeypatch, ca_b64=ca_b64, port=port)
            # Switch ON: the denial fails closed before any snapshot_download.
            monkeypatch.setenv(hf.REQUIRE_PEER_FETCH_ENV, "true")
            refused = None
            try:
                await hf.verified_model_download(
                    REPO_ID,
                    "main",
                    cache_dir=str(tmp_path / "refused"),
                    attempts=1,
                    retry_delay=0,
                )
            except RuntimeError as exc:
                refused = exc
            refused_outcome = hf.LAST_MODEL_FETCH_OUTCOMES[(REPO_ID, COMMIT)]
            fallbacks_after_refusal = hf_calls["fallback"]

            # Switch OFF (default): the same denial degrades to the verified HF download and
            # the source line names it.
            monkeypatch.delenv(hf.REQUIRE_PEER_FETCH_ENV, raising=False)
            lines, handle = _capture_logs()
            try:
                path = await hf.verified_model_download(
                    REPO_ID,
                    "main",
                    cache_dir=str(tmp_path / "fallback"),
                    attempts=1,
                    retry_delay=0,
                )
            finally:
                logger.remove(handle)
        finally:
            await runner.cleanup()
        return refused, refused_outcome, fallbacks_after_refusal, path, lines

    refused, refused_outcome, fallbacks_after_refusal, path, lines = asyncio.run(run())
    assert isinstance(refused, RuntimeError)
    assert isinstance(refused.__cause__, hf.CacheVerificationError)
    assert refused.__cause__.reason == "chutefs_required"
    assert "capability_denied:403" in str(refused.__cause__)
    assert refused_outcome.served_by == "unavailable"
    assert refused_outcome.reason == "capability_denied:403"
    assert fallbacks_after_refusal == 0
    assert Path(path, "config.json").read_bytes() == CONTENT
    assert hf_calls["fallback"] == 1
    assert any(
        line == f"model_source=huggingface repo={REPO_ID} commit={COMMIT} "
        "reason=capability_denied:403"
        for line in lines
    ), lines


@pytest.mark.parametrize(
    ("misconfiguration", "expected_reason", "expected_log"),
    [
        # CHUTES_API_CA_B64 unset: _validator_base() refuses the unpinned attested channel first
        # (CacheVerificationError pinned_channel_unavailable): the exact class, typed.
        (
            "no_measured_ca",
            "verification_failed:pinned_channel_unavailable",
            "measured pinned CA",
        ),
        # Identity configured and CA present but the attested client context cannot be built:
        # _in_chute_validator_ctx raises ChuteFSError inside the handler.
        (
            "no_client_context",
            "client_error:ChuteFSError",
            "ChuteFSError: Attested validator TLS context is unavailable",
        ),
    ],
)
def test_td_native_pinned_channel_misconfiguration_is_distinguished(
    tmp_path, monkeypatch, misconfiguration, expected_reason, expected_log
):
    """TD-native WITH identity but a broken pinned channel: the exact class, never anonymous."""

    import huggingface_hub

    hf_calls = {"fallback": 0}

    def snapshot_download(*, repo_id, revision, cache_dir, **_kwargs):
        hf_calls["fallback"] += 1
        snapshot = (
            Path(cache_dir) / f"models--{repo_id.replace('/', '--')}" / "snapshots"
        )
        snapshot = snapshot / revision
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "config.json").write_bytes(CONTENT)
        return str(snapshot)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", snapshot_download)

    async def manifest_from_validator(_repo_id, _revision):
        return _manifest()

    async def run():
        ca_b64, tls = _validator_tls(tmp_path)
        calls = {}
        runner, port = await _start_app(_denying_validator(calls, _manifest()), tls)
        try:
            if misconfiguration == "no_measured_ca":
                _configure_td_native(monkeypatch, ca_b64=None, port=port)
            else:
                _configure_td_native(monkeypatch, ca_b64=ca_b64, port=port)
                monkeypatch.setattr(_shared, "cpu_tee_client_ssl_context", lambda: None)
            lines, handle = _capture_logs()
            try:
                outcome = await chutefs.fetch_model_outcome(
                    REPO_ID,
                    "main",
                    cache_dir=str(tmp_path / "cache"),
                    manifest=_manifest(),
                )
            finally:
                logger.remove(handle)
            # verified_model_download resolves the manifest over the same (broken) pinned
            # channel first (hf._manifest_target -> pinned_channel_unavailable) and would never
            # reach the peer fetch; supply the manifest so the SWITCH is what decides.
            monkeypatch.setattr(hf, "fetch_repo_manifest", manifest_from_validator)
            monkeypatch.setenv(hf.REQUIRE_PEER_FETCH_ENV, "true")
            refused = None
            try:
                await hf.verified_model_download(
                    REPO_ID,
                    "main",
                    cache_dir=str(tmp_path / "refused"),
                    attempts=1,
                    retry_delay=0,
                )
            except RuntimeError as exc:
                refused = exc
            refused_outcome = hf.LAST_MODEL_FETCH_OUTCOMES[(REPO_ID, COMMIT)]
            fallbacks_after_refusal = hf_calls["fallback"]
            # Switch OFF (default): the same misconfiguration degrades to the verified HF
            # download and the source line names the exact class.
            monkeypatch.delenv(hf.REQUIRE_PEER_FETCH_ENV, raising=False)
            fallback_lines, handle = _capture_logs()
            try:
                path = await hf.verified_model_download(
                    REPO_ID,
                    "main",
                    cache_dir=str(tmp_path / "fallback"),
                    attempts=1,
                    retry_delay=0,
                )
            finally:
                logger.remove(handle)
        finally:
            await runner.cleanup()
        return (
            outcome,
            lines,
            refused,
            refused_outcome,
            fallbacks_after_refusal,
            path,
            fallback_lines,
            calls,
        )

    (
        outcome,
        lines,
        refused,
        refused_outcome,
        fallbacks_after_refusal,
        path,
        fallback_lines,
        calls,
    ) = asyncio.run(run())
    assert outcome.served_by == "unavailable"
    assert outcome.reason == expected_reason
    assert any(expected_log in line and "HF fallback" in line for line in lines), lines
    assert (
        not calls
    )  # the pinned channel was never built, so no validator route was reached
    # With the evidence switch on, the peer fetch reports the same class and the run fails
    # closed on the switch itself, before any snapshot_download.
    assert isinstance(refused, RuntimeError)
    assert isinstance(refused.__cause__, hf.CacheVerificationError)
    assert refused.__cause__.reason == "chutefs_required"
    assert expected_reason in str(refused.__cause__)
    assert refused_outcome.served_by == "unavailable"
    assert refused_outcome.reason == expected_reason
    assert fallbacks_after_refusal == 0
    # Switch off: the HF stub served the bytes and the source line carries the class.
    assert Path(path, "config.json").read_bytes() == CONTENT
    assert hf_calls["fallback"] == 1
    assert (
        f"model_source=huggingface repo={REPO_ID} commit={COMMIT} reason={expected_reason}"
        in fallback_lines
    ), fallback_lines


def test_a_non_td_native_gpu_fetch_keeps_the_hf_fallback_with_a_typed_reason(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(_shared, "get_launch_token_data", lambda: {"env_type": "tee"})
    monkeypatch.delenv("CHUTES_LAUNCH_JWT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.setattr(chutefs, "api_ssl_context", lambda: None)
    _clear_predicate_caches()
    assert _shared.is_td_native_env() is False

    outcome = asyncio.run(
        chutefs.fetch_model_outcome(
            REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
        )
    )
    # No launch token: the launch-bound lane has nothing to present and degrades.
    assert outcome.served_by == "unavailable"
    assert outcome.reason == "launch_access_denied:None"
    assert (
        asyncio.run(
            chutefs.fetch_model(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
        )
        is False
    )


def test_client_error_reason_names_the_exception_type(tmp_path, monkeypatch):
    """A FileNotFoundError from a missing developer CA is named in the reason, not swallowed."""
    monkeypatch.setattr(_shared, "get_launch_token_data", lambda: {"env_type": "tee"})
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")

    def missing_ca():
        raise FileNotFoundError(
            2, "No such file or directory", "/tmp/chutes/ca.crt"
        )

    monkeypatch.setattr(chutefs, "api_ssl_context", missing_ca)
    _clear_predicate_caches()
    lines, handle = _capture_logs()
    try:
        outcome = asyncio.run(
            chutefs.fetch_model_outcome(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
        )
    finally:
        logger.remove(handle)
    assert outcome.served_by == "unavailable"
    assert outcome.reason == "client_error:FileNotFoundError"
    assert any(
        "FileNotFoundError: [Errno 2] No such file or directory: '/tmp/chutes/ca.crt'"
        in line
        and "HF fallback" in line
        for line in lines
    ), lines


def test_local_cache_outcome_short_circuits_without_network(tmp_path, monkeypatch):
    manifest = _manifest()
    repo_root = tmp_path / "cache" / "hub" / "models--org--model"
    blob = repo_root / "blobs" / manifest["files"][0]["blob_id"]
    blob.parent.mkdir(parents=True)
    blob.write_bytes(CONTENT)
    snapshot = repo_root / "snapshots" / COMMIT
    snapshot.mkdir(parents=True)
    (snapshot / "config.json").symlink_to(Path("..") / ".." / "blobs" / blob.name)
    (repo_root / "refs").mkdir()
    (repo_root / "refs" / "main").write_text(COMMIT)

    monkeypatch.setattr(
        chutefs,
        "_validator_connector",
        lambda: (_ for _ in ()).throw(AssertionError("network reached")),
    )
    outcome = asyncio.run(
        chutefs.fetch_model_outcome(
            REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=manifest
        )
    )
    assert outcome == chutefs.ModelFetchOutcome(served_by="local_cache")
    assert outcome.fetched is True


def test_last_model_fetch_outcomes_store_is_bounded():
    for index in range(40):
        hf._record_model_fetch_outcome(
            f"org/model-{index}",
            COMMIT,
            chutefs.ModelFetchOutcome(served_by="local_cache"),
        )
    assert len(hf.LAST_MODEL_FETCH_OUTCOMES) == hf._LAST_MODEL_FETCH_OUTCOMES_MAX == 32
    assert ("org/model-0", COMMIT) not in hf.LAST_MODEL_FETCH_OUTCOMES
    assert ("org/model-39", COMMIT) in hf.LAST_MODEL_FETCH_OUTCOMES
    # Re-recording moves a key to the newest position instead of duplicating it.
    hf._record_model_fetch_outcome(
        "org/model-8", COMMIT, chutefs.ModelFetchOutcome(served_by="chutefs")
    )
    assert len(hf.LAST_MODEL_FETCH_OUTCOMES) == 32
    assert next(reversed(hf.LAST_MODEL_FETCH_OUTCOMES)) == ("org/model-8", COMMIT)


def _non_json_200_validator(calls):
    """Peer discovery and the cert authority succeed; capability issuance answers 200 text/html
    (a front proxy or maintenance page on the pinned channel)."""
    peer = {
        "server_id": "storage-target",
        "host": "127.0.0.1",
        "port": 1,
        "cert_pubkey_hash": "b" * 64,
        "storage_incarnation": "00000000-0000-0000-0000-000000000001",
    }

    async def model_target(_request):
        return web.json_response({"peers": [peer]})

    async def peer_cert(_request):
        return web.json_response(
            {"attested_cert": "-----BEGIN CERTIFICATE-----\nstub\n"}
        )

    async def capabilities(request):
        calls["capabilities"] = calls.get("capabilities", 0) + 1
        assert request.headers["Authorization"] == "Bearer launch-token"
        return web.Response(
            status=200, text="<html>maintenance</html>", content_type="text/html"
        )

    app = web.Application()
    app.router.add_get("/storage/peers/model-target", model_target)
    app.router.add_get("/storage/peers/cert/{server_id}", peer_cert)
    app.router.add_post("/storage/model/capabilities", capabilities)
    return app


def test_non_json_capability_response_is_typed_and_never_logs_the_launch_token(
    tmp_path, monkeypatch
):
    """A 200 without JSON is its own reason; the launch JWT never reaches the chute log."""

    async def run():
        ca_b64, tls = _validator_tls(tmp_path)
        calls = {}
        runner, port = await _start_app(_non_json_200_validator(calls), tls)
        lines, handle = _capture_logs()
        try:
            _configure_td_native(monkeypatch, ca_b64=ca_b64, port=port)
            outcome = await chutefs.fetch_model_outcome(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
        finally:
            logger.remove(handle)
            await runner.cleanup()
        return outcome, lines, calls

    outcome, lines, calls = asyncio.run(run())
    assert calls["capabilities"] == 1
    assert outcome.served_by == "unavailable"
    assert outcome.reason == "capability_non_json"
    assert outcome.peer_server_id == "storage-target"
    assert any(
        "capability_non_json" in line and "HF fallback" in line for line in lines
    ), lines
    assert not [line for line in lines if "launch-token" in line], lines


def test_blanket_handler_redacts_client_response_errors(tmp_path, monkeypatch):
    """Any aiohttp ClientResponseError reaching the blanket handler is logged by str, never by
    repr: the repr embeds request_info.headers and with it ``Authorization: Bearer <JWT>``.
    """
    import aiohttp
    from multidict import CIMultiDict, CIMultiDictProxy
    from yarl import URL

    request_info = aiohttp.RequestInfo(
        url=URL("https://127.0.0.1:1/storage/peers/model-target"),
        method="GET",
        headers=CIMultiDictProxy(CIMultiDict({"Authorization": "Bearer launch-token"})),
        real_url=URL("https://127.0.0.1:1/storage/peers/model-target"),
    )
    error = aiohttp.ClientResponseError(
        request_info, (), status=502, message="Bad Gateway", headers=None
    )
    assert "launch-token" in repr(error)

    async def failing_peer(_session, _repo_id, _revision):
        raise error

    monkeypatch.setattr(_shared, "get_launch_token_data", lambda: {"env_type": "tee"})
    monkeypatch.setenv("CHUTES_LAUNCH_JWT", "launch-token")
    cert_b64, key_b64 = _attested_identity_pems()
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", cert_b64)
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", key_b64)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.setattr(chutefs, "_validator_connector", lambda: None)
    monkeypatch.setattr(chutefs, "_storage_peer", failing_peer)
    _clear_predicate_caches()
    lines, handle = _capture_logs()
    try:
        outcome = asyncio.run(
            chutefs.fetch_model_outcome(
                REPO_ID, "main", cache_dir=str(tmp_path / "cache"), manifest=_manifest()
            )
        )
    finally:
        logger.remove(handle)
    assert outcome.served_by == "unavailable"
    assert outcome.reason == "client_error:ClientResponseError"
    failure_lines = [line for line in lines if "ChuteFS model fetch failed" in line]
    assert failure_lines, lines
    assert (
        "ClientResponseError: 502 Bad Gateway url=https://127.0.0.1:1/storage/peers/"
        in (failure_lines[0])
    )
    assert not [line for line in lines if "launch-token" in line], lines
    assert chutefs._exception_detail(error) == (
        "502 Bad Gateway url=https://127.0.0.1:1/storage/peers/model-target"
    )
    assert chutefs._exception_detail(FileNotFoundError(2, "No such file")) == (
        "[Errno 2] No such file"
    )


def test_require_peer_fetch_refuses_when_the_peer_snapshot_does_not_resolve(
    tmp_path, monkeypatch
):
    """The peer fetch reported ChuteFS bytes but the local snapshot does not resolve: under the
    switch this is refused too (never a silent HuggingFace download); by default it degrades.
    """
    import huggingface_hub

    hf_calls = {"fallback": 0, "local": 0}

    def snapshot_download(
        *, repo_id, revision, cache_dir, local_files_only=False, **_kwargs
    ):
        if local_files_only:
            hf_calls["local"] += 1
            raise FileNotFoundError("snapshot is not resolvable locally")
        hf_calls["fallback"] += 1
        snapshot = (
            Path(cache_dir) / f"models--{repo_id.replace('/', '--')}" / "snapshots"
        )
        snapshot = snapshot / revision
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "config.json").write_bytes(CONTENT)
        return str(snapshot)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", snapshot_download)

    async def manifest_from_validator(_repo_id, _revision):
        return _manifest()

    peer_outcome = chutefs.ModelFetchOutcome(
        served_by="chutefs",
        peer_server_id="storage-target",
        request_id="request",
        capability_id="capability",
    )

    async def fetch_model_outcome(*_args, **_kwargs):
        return peer_outcome

    monkeypatch.setattr(hf, "fetch_repo_manifest", manifest_from_validator)
    monkeypatch.setattr(chutefs, "fetch_model_outcome", fetch_model_outcome)

    async def run():
        monkeypatch.setenv(hf.REQUIRE_PEER_FETCH_ENV, "true")
        refused = None
        try:
            await hf.verified_model_download(
                REPO_ID,
                "main",
                cache_dir=str(tmp_path / "refused"),
                attempts=1,
                retry_delay=0,
            )
        except RuntimeError as exc:
            refused = exc
        fallbacks_after_refusal = hf_calls["fallback"]
        monkeypatch.delenv(hf.REQUIRE_PEER_FETCH_ENV, raising=False)
        lines, handle = _capture_logs()
        try:
            path = await hf.verified_model_download(
                REPO_ID,
                "main",
                cache_dir=str(tmp_path / "fallback"),
                attempts=1,
                retry_delay=0,
            )
        finally:
            logger.remove(handle)
        return refused, fallbacks_after_refusal, path, lines

    refused, fallbacks_after_refusal, path, lines = asyncio.run(run())
    assert isinstance(refused, RuntimeError)
    assert isinstance(refused.__cause__, hf.CacheVerificationError)
    assert refused.__cause__.reason == "chutefs_required"
    assert "peer snapshot did not resolve" in str(refused.__cause__)
    assert fallbacks_after_refusal == 0
    assert hf.LAST_MODEL_FETCH_OUTCOMES[(REPO_ID, COMMIT)] is peer_outcome
    # Default posture: the HF fallback runs and the source line says so (not chutefs).
    assert Path(path, "config.json").read_bytes() == CONTENT
    assert hf_calls["fallback"] == 1
    assert hf_calls["local"] == 2
    assert (
        f"model_source=huggingface repo={REPO_ID} commit={COMMIT} reason=None" in lines
    ), lines
