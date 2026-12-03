import base64
import os
import re
import secrets
import ssl
import sys
import tempfile
import time
import hashlib
import aiohttp
import argparse
import mimetypes
import importlib
import importlib.util
from io import BytesIO
from functools import lru_cache
import jwt
from loguru import logger
from typing import List, Dict, Any, Tuple
from chutes.config import get_config
from chutes.util.api import api_session
from chutes.util.auth import (
    SingleUseNonceCache,
    build_v3_instance_message,
    leaf_spki_sha256,
    sign_request,
)
from chutes.constants import SIG_VERSION_HEADER, SIG_VERSION_V2, SIG_VERSION_V3
from fastapi import Request, status
from fastapi.responses import ORJSONResponse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from bittensor_wallet import Keypair

CHUTE_REF_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_]+$", re.I)


class TeeMiner:
    def __init__(self):
        self._validator_ss58: str | None = None
        self._miner_ss58: str | None = None
        self._keypair: Keypair | None = None
        # SPKI sha256 of the served workload leaf (CHUTES_TEE_TLS_CERT); the v3 validator
        # signature is bound to it, so requests signed for another instance never verify here.
        self._instance_spki: str | None = None


# v3 nonce policy: the same 540 s age window as v1/v2 plus a 5 s future leeway, single-use across
# both listeners of the process (main app and log-server thread): one shared cache.
V3_NONCE_MAX_AGE_SECONDS = 540
V3_NONCE_FUTURE_LEEWAY_SECONDS = 5
_v3_nonce_cache = SingleUseNonceCache(leeway_seconds=V3_NONCE_FUTURE_LEEWAY_SECONDS)
_AUTH_HEADER_NAMES = (
    "X-Chutes-Miner",
    "X-Chutes-Validator",
    "X-Chutes-Nonce",
    "X-Chutes-Signature",
    SIG_VERSION_HEADER,
)


def install_instance_identity(cert_pem: bytes | str) -> str:
    """Record the SPKI of the leaf this chute serves; the v3 verifier binds every request to it."""
    spki = leaf_spki_sha256(cert_pem)
    miner()._instance_spki = spki
    return spki


@lru_cache(maxsize=1)
def miner():
    """Validator transport identity; no in-container GPU verifier is loaded."""
    return TeeMiner()


@lru_cache(maxsize=1)
def get_launch_token():
    token = os.getenv("CHUTES_LAUNCH_JWT")
    return token


@lru_cache(maxsize=1)
def get_launch_token_data():
    token_data = {}
    token = get_launch_token()
    if token:
        token_data = jwt.decode(token, options={"verify_signature": False})
    return token_data


@lru_cache(maxsize=1)
def is_tee_env():
    token_data = get_launch_token_data()
    return token_data.get("env_type") == "tee"


@lru_cache(maxsize=1)
def is_cpu_tee_env():
    """CPU-only TEE chute: a TEE launch with no GPUs assigned (CHUTES_NVIDIA_DEVICES unset)."""
    return is_tee_env() and not os.environ.get("CHUTES_NVIDIA_DEVICES")


def has_attested_identity() -> bool:
    """True when CHUTES_TEE_TLS_CERT and CHUTES_TEE_TLS_KEY are both set. Not cached, so removing
    them after bootstrap fails closed."""
    return bool(
        os.environ.get("CHUTES_TEE_TLS_CERT") and os.environ.get("CHUTES_TEE_TLS_KEY")
    )


@lru_cache(maxsize=1)
def is_td_native_env():
    """TD-native trust: a TEE launch holding the TD's attestation-bound TLS identity, GPUs or not.

    The bootstrap signal only; run.py checks it against the verified launch context."""
    return is_tee_env() and has_attested_identity()


def pinned_validator_ssl_context() -> "ssl.SSLContext | None":
    """A context trusting only the measured validator CA (CHUTES_API_CA_B64), so the host cannot
    intercept with a system-trusted certificate; None when unset (callers use system trust)."""
    ca_b64 = os.environ.get("CHUTES_API_CA_B64")
    if not ca_b64:
        return None
    return ssl.create_default_context(cadata=base64.b64decode(ca_b64).decode())


def cpu_tee_client_ssl_context() -> "ssl.SSLContext | None":
    """An mTLS client context presenting this container's per-launch leaf (CHUTES_TEE_TLS_CERT/KEY),
    with the server pinned to the measured validator CA; None without the leaf. The boot key never
    enters the container."""
    cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    if not (cert_b64 and key_b64):
        return None
    ctx = pinned_validator_ssl_context()
    if ctx is None:
        # Without the measured validator CA, trust no server CA rather than the system store (which
        # the host could exploit): https validator calls fail closed.
        logger.warning(
            "TEE chute has no baked validator CA (CHUTES_API_CA_B64 unset); refusing system "
            "trust for the validator channel -- https will fail closed (expected only with a "
            "plaintext validator URL)."
        )
        ctx = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT
        )  # CERT_REQUIRED, no CAs loaded => fail closed
    shm = "/dev/shm" if os.path.isdir("/dev/shm") else None
    cert_path = key_path = None
    try:
        fd, cert_path = tempfile.mkstemp(dir=shm, suffix="_cert.pem")
        with os.fdopen(fd, "wb") as fh:
            fh.write(base64.b64decode(cert_b64))
        fd, key_path = tempfile.mkstemp(dir=shm, suffix="_key.pem")
        with os.fdopen(fd, "wb") as fh:
            fh.write(base64.b64decode(key_b64))
        # load_cert_chain reads the key material at once, so the temp files are removed right
        # after: the private key does not stay on the TEE's disk.
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        for path in (cert_path, key_path):
            if path and os.path.exists(path):
                os.unlink(path)
    return ctx


def validator_session(*, raise_for_status: bool) -> aiohttp.ClientSession:
    """A ClientSession for chute -> validator calls: through the measured relay when
    CHUTES_CONTROL_SOCKET is set, else with the container leaf and the measured validator CA when
    supplied, else system trust."""
    client_ctx = (
        cpu_tee_client_ssl_context()
        if os.environ.get("CHUTES_TEE_TLS_CERT")
        and os.environ.get("CHUTES_TEE_TLS_KEY")
        else None
    )
    if client_ctx is None:
        client_ctx = pinned_validator_ssl_context()
    if client_ctx is not None:
        return api_session(
            base_url=None,
            ssl_context=client_ctx,
            raise_for_status=raise_for_status,
        )
    return api_session(base_url=None, raise_for_status=raise_for_status)


class FakeStreamWriter:
    """
    Helper class for calculating sha256 for multi-part form posts (used in signature).
    """

    def __init__(self):
        self.output = BytesIO()

    async def write(self, chunk):
        self.output.write(chunk)

    async def drain(self):
        pass

    async def write_eof(self):
        pass


async def upload_logo(logo_path: str) -> str:
    """
    Upload a logo.
    """
    form_data = aiohttp.FormData()
    with open(logo_path, "rb") as infile:
        form_data.add_field(
            "logo",
            BytesIO(infile.read()),
            filename=os.path.basename(logo_path),
            content_type=mimetypes.guess_type(logo_path)[0] or "image/png",
        )
    payload = form_data()
    writer = FakeStreamWriter()
    await payload.write(writer)

    raw_data = writer.output.getvalue()
    async with api_session(get_config(), raise_for_status=True) as session:
        headers, payload_string = sign_request(payload=raw_data)
        headers["Content-Type"] = payload.content_type
        headers["Content-Length"] = str(len(raw_data))
        async with session.post(
            "/logos/",
            data=raw_data,
            headers=headers,
        ) as response:
            return (await response.json())["logo_id"]


def parse_args(args: List[Any], args_config: Dict[str, Any]):
    """
    Parse the CLI args (or manual dict) to run the chute.
    """
    parser = argparse.ArgumentParser()
    for arg, kwargs in args_config.items():
        parser.add_argument(arg, **kwargs)
    return parser.parse_args(args)


def load_chute(
    chute_ref_str: str,
    config_path: str | None,
    debug: bool,
) -> Tuple[Any, Any]:
    """
    Load a chute from the chute ref string via dynamic imports and such.
    """

    if not CHUTE_REF_RE.match(chute_ref_str):
        logger.error(
            f"Invalid module name '{chute_ref_str}', usage: [module_name:chute_name] [args]"
        )
        sys.exit(1)

    if config_path:
        os.environ["CHUTES_CONFIG_PATH"] = config_path

    if not debug:
        logger.remove()
        logger.add(sys.stdout, level="INFO")

    from chutes.chute import Chute, ChutePack

    sys.path.append(os.getcwd())
    module_name, chute_name = chute_ref_str.split(":")
    try:
        spec = importlib.util.spec_from_file_location(
            module_name, os.getcwd() + f"/{module_name}.py"
        )
        if spec is None:
            raise ImportError(f"Cannot find module {module_name} in {os.getcwd()}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    except ImportError as exc:
        logger.error(f"Unable to import module '{module_name}': {exc}")
        sys.exit(1)

    try:
        chute = getattr(module, chute_name)
        if not isinstance(chute, (Chute, ChutePack)):
            logger.error(
                f"'{chute_name}' in module '{module_name}' is not of type Chute or ChutePack"
            )
            sys.exit(1)
    except AttributeError:
        logger.error(f"Unable to find chute '{chute_name}' in module '{module_name}'")
        sys.exit(1)

    # A bytecode-derived hash on the chute for cache invalidation: the compiled code object is
    # already in memory, while the source file may be encrypted on disk.
    _chute_obj = chute.chute if isinstance(chute, ChutePack) else chute
    try:
        import marshal

        code_obj = spec.loader.get_code(module_name)
        if code_obj is not None:
            _chute_obj._source_hash = hashlib.sha256(
                marshal.dumps(code_obj)
            ).hexdigest()[:16]
        else:
            _chute_obj._source_hash = None
    except Exception:
        _chute_obj._source_hash = None

    return module, chute


async def authenticate_request(request: Request) -> tuple[bytes, ORJSONResponse]:
    """Authenticate a validator request by its hotkey signature.

    TD-native: v3 only (``X-Chutes-Sig-Version: 3``), a single-use ``{ts}.{hex16}`` nonce (< 540 s
    old, <= 5 s ahead) and an sr25519 signature over
    ``v3:{miner}:{validator}:{leaf_spki}:{METHOD}:{wire_target}:{nonce}:{body_sha256}``, with the
    served leaf's SPKI and the request-target as received (``scope["raw_path"]`` + ``?query``).
    Otherwise v1/v2 only. Rejections log header names, the version and the reason, never a value.
    """
    miner_hotkey = request.headers.get("X-Chutes-Miner")
    validator_hotkey = request.headers.get("X-Chutes-Validator")
    nonce = request.headers.get("X-Chutes-Nonce")
    signature = request.headers.get("X-Chutes-Signature")
    sig_version = request.headers.get(SIG_VERSION_HEADER)
    is_v2 = sig_version == SIG_VERSION_V2
    is_v3 = sig_version == SIG_VERSION_V3
    td_native = is_td_native_env()
    now = int(time.time())

    def _reject(reason: str, detail: str):
        present = [name for name in _AUTH_HEADER_NAMES if request.headers.get(name)]
        logger.warning(
            f"Rejected validator request: reason={reason} sig_version={sig_version!r} "
            f"td_native={td_native} present_headers={present} method={request.method}"
        )
        return None, ORJSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": detail},
        )

    try:
        nonce_ts = int(nonce.split(".", 1)[0]) if nonce else None
    except (ValueError, TypeError):
        nonce_ts = None
    if (
        any(not v for v in [miner_hotkey, validator_hotkey, nonce, signature])
        or validator_hotkey != miner()._validator_ss58
        or miner_hotkey != miner()._miner_ss58
        or nonce_ts is None
        or now - nonce_ts >= V3_NONCE_MAX_AGE_SECONDS
        # A v2/v3 nonce must carry the random suffix (`{ts}.{rand}`).
        or ((is_v2 or is_v3) and "." not in nonce)
    ):
        return _reject("missing", "go away (missing)")
    if td_native and not is_v3:
        return _reject("v3 required", "go away (v3 required)")
    if is_v3 and not td_native:
        return _reject("v3 outside TD-native mode", "go away (v3 unsupported)")
    instance_spki = miner()._instance_spki
    if is_v3 and not instance_spki:
        return _reject("no instance identity", "go away (no instance identity)")
    if is_v3 and nonce_ts > now + V3_NONCE_FUTURE_LEEWAY_SECONDS:
        return _reject("future nonce", "go away (future)")
    raw_body = await request.body()
    body_bytes = raw_body if request.method in ("POST", "PUT", "PATCH") else None
    if is_v3:
        raw_path = request.scope.get("raw_path")
        if raw_path is None:
            return _reject("no wire target", "go away (no wire target)")
        query = request.scope.get("query_string") or b""
        target = raw_path.decode("latin-1")
        if query:
            target = f"{target}?{query.decode('latin-1')}"
        body_sha256 = hashlib.sha256(raw_body).hexdigest() if raw_body else ""
        signature_string = build_v3_instance_message(
            miner_hotkey,
            validator_hotkey,
            instance_spki,
            request.method,
            target,
            nonce,
            body_sha256,
        )
    elif is_v2:
        # v2 binds the HTTP method + path (a captured read signature cannot be replayed to a
        # same-purpose destructive endpoint). Body hash is empty when there is no body.
        body_sha256 = hashlib.sha256(body_bytes).hexdigest() if body_bytes else ""
        query = request.url.query
        target = f"{request.url.path}?{query}" if query else request.url.path
        signature_string = f"v2:{miner_hotkey}:{validator_hotkey}:{request.method.upper()}:{target}:{nonce}:{body_sha256}"
    else:
        payload_string = (
            hashlib.sha256(body_bytes).hexdigest() if body_bytes else "chutes"
        )
        signature_string = ":".join(
            [
                miner_hotkey,
                validator_hotkey,
                nonce,
                payload_string,
            ]
        )
    try:
        signature_bytes = bytes.fromhex(signature)
    except ValueError:
        return _reject("malformed signature", "go away (sig)")
    if not miner()._keypair.verify(signature_string, signature_bytes):
        return _reject("bad signature", "go away (sig)")
    # The nonce is consumed only after the signature verifies, so an unauthenticated caller cannot
    # burn the validator's nonce; the cache is shared by the main app and the log server.
    if is_v3 and not _v3_nonce_cache.consume(
        f"{validator_hotkey}:{nonce}",
        float(nonce_ts + V3_NONCE_MAX_AGE_SECONDS + V3_NONCE_FUTURE_LEEWAY_SECONDS),
    ):
        return _reject("nonce replay", "go away (replay)")
    return body_bytes, None


def encrypt_response(symmetric_key, plaintext):
    """
    Encrypt the response using AES-CBC with PKCS7 padding.
    """
    padder = padding.PKCS7(128).padder()
    new_iv = secrets.token_bytes(16)
    cipher = Cipher(
        algorithms.AES(symmetric_key),
        modes.CBC(new_iv),
        backend=default_backend(),
    )
    padded_data = padder.update(plaintext.encode()) + padder.finalize()
    encryptor = cipher.encryptor()
    encrypted_data = encryptor.update(padded_data) + encryptor.finalize()
    response_cipher = base64.b64encode(encrypted_data).decode()
    return new_iv, response_cipher
