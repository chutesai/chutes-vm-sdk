"""
Run a native chute with delegated TLS and optional end-to-end ML-KEM.
"""

# ruff: noqa: E402
# flake8: noqa: E402

import sys

# Disable .pyc reading before any further imports. cache_tag=None tells
# importlib to skip __pycache__ entirely, preventing timed .pyc injection.
sys.implementation._cache_tag = None
sys.dont_write_bytecode = True

import os
import re
import asyncio
import aiohttp
import ssl
import site
import ctypes
import time
import uuid
import errno
import inspect
import typer
import psutil
import base64
import socket
import gzip
import struct
import secrets
import threading
import traceback
import orjson as json
from aiohttp import ClientError
from functools import lru_cache
from loguru import logger
from typing import Optional, Any
from datetime import datetime
from pydantic import BaseModel
from ipaddress import ip_address
from hypercorn.config import Config as HypercornConfig
from hypercorn.asyncio import serve as hypercorn_serve
from hypercorn.asyncio.tcp_server import TCPServer as _HypercornTCPServer

# Hypercorn's TCPServer._close doesn't catch TimeoutError from SSL shutdown,
# which causes "Unhandled exception in client_connected_cb" log spam when the
# remote peer drops the connection without completing TLS close_notify.
_original_tcp_close = _HypercornTCPServer._close


async def _patched_tcp_close(self):
    try:
        self.writer.write_eof()
    except (NotImplementedError, OSError, RuntimeError):
        pass
    try:
        self.writer.close()
        await self.writer.wait_closed()
    except (
        BrokenPipeError,
        ConnectionAbortedError,
        ConnectionResetError,
        RuntimeError,
        asyncio.CancelledError,
        TimeoutError,
        OSError,
    ):
        pass
    finally:
        await self.idle_task.stop()


_HypercornTCPServer._close = _patched_tcp_close
from fastapi import Request, Response, status, HTTPException
from fastapi.responses import ORJSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from chutes.entrypoint.verify import GpuVerifier
from chutes.util.hf import verify_cache, CacheVerificationError
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from bittensor_wallet import Keypair
from chutes.entrypoint._shared import (
    get_launch_token,
    get_launch_token_data,
    is_cpu_tee_env,
    is_td_native_env,
    load_chute,
    miner,
    authenticate_request,
    install_instance_identity,
    validator_session,
)
from chutes.entrypoint.ssh import setup_ssh_access
from chutes.chute import ChutePack, Job
from chutes.chute.cord import init_user_code_executor
from chutes.util.context import is_local, is_remote
from chutes.util.launch_context import install_launch_context
from chutes.entrypoint.native_runtime import (
    NATIVE_RUNTIME_VERSION, NativeWorkloadMiddleware, native_runtime, native_health, native_drain,
)

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}


_JOB_PORT_ENV = re.compile(r"^CHUTES_PORT_(TCP|UDP|HTTP)_([0-9]+)")


def _port_mappings_from_env(environ) -> list[dict]:
    """The job-port ``port_mappings`` entries advertised by the runner/miner as
    ``CHUTES_PORT_<PROTO>_<port>=<external port>`` (proto as declared: TCP/UDP/HTTP). The validator
    compares these against the job's declared ports at activation, so the projection follows the
    format tests/fixtures/cpu_job_ingress_contract_v1.json pins."""
    mappings = []
    for key, value in environ.items():
        port_match = _JOB_PORT_ENV.match(key)
        if port_match and value.isdigit():
            mappings.append(
                {
                    "proto": port_match.group(1),
                    "internal_port": int(port_match.group(2)),
                    "external_port": int(value),
                    "default": False,
                }
            )
    return mappings


def _is_disconnect_error(exc: Exception) -> bool:
    """
    Identify the transport/session teardown errors we expect when a client
    disappears while middleware is still draining a response body stream.
    """
    if isinstance(
        exc,
        (
            BrokenPipeError,
            ConnectionAbortedError,
            ConnectionResetError,
            asyncio.IncompleteReadError,
        ),
    ):
        return True
    if isinstance(exc, aiohttp.ClientConnectionError):
        return True
    if isinstance(exc, RuntimeError):
        message = str(exc).lower()
        if "session is closed" in message or "session closed" in message:
            return True
    return False


class _ConnStats:
    """Module-level connection stats tracker."""

    def __init__(self):
        self.concurrency = 1
        self.requests_in_flight = {}
        self._lock = None

    @property
    def lock(self):
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def get_stats(self) -> dict:
        now = time.time()
        in_flight = len(self.requests_in_flight)
        available = max(0, self.concurrency - in_flight)
        utilization = in_flight / self.concurrency if self.concurrency > 0 else 0.0
        oldest_age = None
        if self.requests_in_flight:
            oldest_age = max(0.0, now - min(self.requests_in_flight.values()))
        return {
            "concurrency": self.concurrency,
            "in_flight": in_flight,
            "available": available,
            "utilization": round(utilization, 4),
            "oldest_in_flight_age_secs": oldest_age,
        }


_conn_stats = _ConnStats()

# E2E routing: (public_api_path, method, stream) -> internal cord path, filled in _run_chute().
_public_api_path_map: dict[tuple[str, str, bool], str] = {}

# Internal cord paths E2E may reach: only cords with a public_api_path.
_e2e_allowed_paths: set[str] = set()

# Single-chute runtime metadata used by the E2E middleware.
_active_standard_template: str | None = None


def get_e2e_handle():
    """Native ML-KEM backend; host/in-container verifier libraries are not loaded."""
    from chutes.entrypoint.cpu_e2e import get_cpu_e2e_handle
    return get_cpu_e2e_handle()


def _free_request_e2e_context(request: Request) -> None:
    """Free a request context through the backend that allocated it."""
    e2e_ctx = getattr(request.state, "e2e_ctx", None)
    if e2e_ctx:
        get_e2e_handle().e2e_free_ctx(e2e_ctx)
        request.state.e2e_ctx = None


async def get_metrics():
    """
    Get the latest prometheus metrics.
    """
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


async def pong(request: Request) -> dict[str, Any]:
    """
    Echo incoming request as a liveness check.
    """
    if hasattr(request.state, "_encrypt"):
        return {"json": request.state._encrypt(json.dumps(request.state.decrypted))}
    return request.state.decrypted


async def get_token(request: Request) -> dict[str, Any]:
    """
    Fetch a token, useful in detecting proxies between the real deployment and API.
    """
    endpoint = request.state.decrypted.get(
        "endpoint", "https://api.chutes.ai/instances/token_check"
    )
    salt = request.state.decrypted.get("salt", 42)
    from chutes.entrypoint._shared import validator_session
    async with validator_session(raise_for_status=True) as session:
        async with session.get(endpoint, params={"salt": salt}) as resp:
            if hasattr(request.state, "_encrypt"):
                return {"json": request.state._encrypt(await resp.text())}
            return await resp.json()




class DevMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        """
        ``--dev`` dispatch: the JSON body as it is, no transport layer.
        """
        args = (
            await request.json() if request.method in ("POST", "PUT", "PATCH") else None
        )
        request.state.serialized = False
        request.state.decrypted = args
        return await call_next(request)


class NativeTransportMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, concurrency: int = 1):
        """
        Initialize a semaphore for concurrency control/limits.
        """
        super().__init__(app)
        _conn_stats.concurrency = concurrency

    async def _dispatch(self, request: Request, call_next):
        """
        Handle authentication and body decryption.
        """
        if request.client.host == "127.0.0.1" and not request.scope.get("path", "").startswith("/_native/"):
            return await call_next(request)

        body_bytes, failure_response = await authenticate_request(request)
        if failure_response:
            return failure_response
        request.state.native_validator_authenticated = True

        if request.method in ("POST", "PUT", "PATCH"):
            try:
                ciphertext = base64.b64decode(body_bytes)
                # TD-native (CPU TD or platform GPU TD): the body is base64(gzip(json)) with no
                # cipher layer of its own; TLS to the attested TD protects it.
                decrypted_bytes = ciphertext
                if not decrypted_bytes:
                    return ORJSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Decryption failed"},
                    )

                is_e2e = request.headers.get("X-E2E-Encrypted") == "true"
                request.state.e2e = False
                if is_e2e and _e2e_v2_required():
                    refused = _open_e2e_v2(request, decrypted_bytes)
                    if refused is not None:
                        return refused
                elif is_e2e:
                    try:
                        e2e_raw = decrypted_bytes
                        handle = get_e2e_handle()
                        e2e_ctx = handle.e2e_new_ctx()
                        if e2e_ctx is None:
                            return ORJSONResponse(
                                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                                content={"detail": "E2E context allocation failed"},
                            )
                        request.state.e2e_ctx = e2e_ctx
                        e2e_plaintext = handle.e2e_decrypt_request(e2e_ctx, e2e_raw)
                        if not e2e_plaintext:
                            _free_request_e2e_context(request)
                            return ORJSONResponse(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                content={"detail": "E2E decryption failed"},
                            )
                        e2e_plaintext = gzip.decompress(e2e_plaintext)
                        e2e_body = json.loads(e2e_plaintext)
                        e2e_response_pk_b64 = e2e_body.pop("e2e_response_pk", None)
                        if e2e_response_pk_b64:
                            pk_bytes = base64.b64decode(e2e_response_pk_b64)
                            handle.e2e_set_client_pk(e2e_ctx, pk_bytes)
                        e2e_is_stream = bool(e2e_body.get("stream", False))
                        request.state.e2e_stream = e2e_is_stream

                        # Streaming requests always report usage (billing).
                        if e2e_is_stream:
                            so = e2e_body.get("stream_options") or {}
                            so["include_usage"] = True
                            so["continuous_usage_stats"] = True
                            e2e_body["stream_options"] = so

                        request.state.decrypted = e2e_body
                        request.state.e2e = True
                    except Exception as exc:
                        return ORJSONResponse(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            content={"detail": f"E2E decryption failed: {exc}"},
                        )
                else:
                    try:
                        decrypted_bytes = gzip.decompress(decrypted_bytes)
                        request.state.decrypted = json.loads(decrypted_bytes)
                    except Exception:
                        request.state.decrypted = json.loads(
                            decrypted_bytes.rstrip(bytes(range(1, 17)))
                        )
            except Exception as exc:
                return ORJSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": f"Decryption failed: {exc}"},
                )

            # E2E responses are sealed in the response path; no transport _encrypt here.
            if not getattr(request.state, "e2e", False):

                def _encrypt(plaintext: bytes):
                    if isinstance(plaintext, str):
                        plaintext = plaintext.encode()
                    plaintext = gzip.compress(plaintext)
                    # TD-native: the response is base64(gzip(body)), no cipher layer of its own.
                    encrypted = plaintext
                    if not encrypted:
                        raise RuntimeError("Encryption failed")
                    return base64.b64encode(encrypted).decode()

                request.state._encrypt = _encrypt

        # E2E v1: remap the public API path now that the body says whether it streams.
        if request.headers.get("X-E2E-Encrypted") == "true" and _e2e_v2_required():
            return await _dispatch_e2e_v2(request, call_next)
        e2e_raw_path = getattr(request.state, "e2e_raw_path", None)
        if e2e_raw_path and _public_api_path_map:
            method = request.method.upper()
            e2e_is_stream = getattr(request.state, "e2e_stream", False)
            internal_path = _public_api_path_map.get(
                (e2e_raw_path, method, e2e_is_stream)
            )
            if not internal_path:
                internal_path = _public_api_path_map.get(
                    (e2e_raw_path, method, not e2e_is_stream)
                )
            if internal_path:
                logger.info(
                    f"Remapped E2E path {e2e_raw_path} -> {internal_path} (stream={e2e_is_stream})"
                )
                request.scope["path"] = internal_path

        return await call_next(request)

    async def dispatch(self, request: Request, call_next):
        """
        Rate-limiting wrapper around the actual dispatch function.
        """
        # Hypercorn shares scope["state"] (backing dict for request.state)
        # across all H2 streams on the same TCP connection.  Replace it with
        # a fresh dict so every request gets truly isolated per-request state.
        request.scope["state"] = {}

        request.request_id = str(uuid.uuid4())
        request.state.serialized = (
            request.headers.get("X-Chutes-Serialized") is not None
        )
        path = request.scope.get("path", "")

        expected_ip = request.headers.get("X-Conn-ExpIP")
        if expected_ip:
            client_ip = ip_address(request.client.host)
            if client_ip.is_private or str(client_ip) != expected_ip:
                return ORJSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "IP mismatch"},
                    headers={"X-Conn-ExpIP": expected_ip},
                )
            request.state.exp_ip = expected_ip

        # Localhost bypasses encryption (health checks).
        if request.client.host == "127.0.0.1":
            return await self._dispatch(request, call_next)

        # Metrics/stats from private IPs bypass encryption (prometheus).
        if path.endswith(("/_metrics", "/_conn_stats")):
            ip = ip_address(request.client.host)
            is_private = (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            )
            if is_private:
                return await call_next(request)
            return ORJSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "unauthorized"},
            )

        try:
            ciphertext = bytes.fromhex(path[1:])
            # TD-native: the path is hex(real_path padded), no cipher layer of its own.
            decrypted = ciphertext
            if not decrypted:
                return ORJSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": f"Bad path: {path}"},
                )
            actual_path = decrypted.decode().rstrip("?")
            # TD-native without E2E: map the public API path to its cord path here (E2E does it in
            # _dispatch, which needs the decrypted body to pick the stream variant).
            if (
                (is_cpu_tee_env() or is_td_native_env())
                and request.headers.get("X-E2E-Encrypted") != "true"
                and _public_api_path_map
            ):
                _cpu_m = request.method.upper()
                _cpu_internal = _public_api_path_map.get(
                    (actual_path, _cpu_m, False)
                ) or _public_api_path_map.get((actual_path, _cpu_m, True))
                if _cpu_internal:
                    actual_path = _cpu_internal
            logger.info(
                f"Decrypted request path: {actual_path} from input path: {path}"
            )

            # E2E reaches only cords with a public_api_path; _dispatch remaps the path once the
            # decrypted body says whether it streams.
            is_e2e_request = request.headers.get("X-E2E-Encrypted") == "true"
            if is_e2e_request and _public_api_path_map:
                method = request.method.upper()
                has_match = (
                    _public_api_path_map.get((actual_path, method, False))
                    or _public_api_path_map.get((actual_path, method, True))
                    or actual_path in _e2e_allowed_paths
                )
                if not has_match:
                    logger.warning(f"E2E request for disallowed path: {actual_path}")
                    return ORJSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={"detail": "Path not available via E2E"},
                    )
                request.state.e2e_raw_path = actual_path

            request.scope["path"] = actual_path
        except Exception:
            return ORJSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": f"Bad path: {path}"},
            )

        # Internal paths bypass rate limiting.
        if request.scope.get("path", "").startswith("/_"):
            return await self._dispatch(request, call_next)

        # Concurrency control with timeouts in case it didn't get cleaned up properly.
        async with _conn_stats.lock:
            now = time.time()
            if len(_conn_stats.requests_in_flight) >= _conn_stats.concurrency:
                purge_keys = []
                for key, val in _conn_stats.requests_in_flight.items():
                    if now - val >= 1800:
                        logger.warning(
                            f"Assuming this request is no longer in flight, killing: {key}"
                        )
                        purge_keys.append(key)
                if purge_keys:
                    for key in purge_keys:
                        _conn_stats.requests_in_flight.pop(key, None)
                    _conn_stats.requests_in_flight[request.request_id] = now
                else:
                    return ORJSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={
                            "error": "RateLimitExceeded",
                            "detail": f"Max concurrency exceeded: {_conn_stats.concurrency}, try again later.",
                        },
                    )
            else:
                _conn_stats.requests_in_flight[request.request_id] = now

        response = None
        try:
            try:
                response = await self._dispatch(request, call_next)
            except asyncio.CancelledError:
                # With H2, letting CancelledError propagate kills hypercorn's
                # TaskGroup and tears down all streams on the TCP connection.
                # Convert to a 499 response so the connection stays healthy.
                logger.info(f"Request cancelled (client disconnect): {path}")
                _conn_stats.requests_in_flight.pop(request.request_id, None)
                _free_request_e2e_context(request)
                return ORJSONResponse(
                    status_code=499,
                    content={"detail": "Client disconnected"},
                )

            in_flight = len(_conn_stats.requests_in_flight)
            available = max(0, _conn_stats.concurrency - in_flight)
            utilization = (
                in_flight / _conn_stats.concurrency
                if _conn_stats.concurrency > 0
                else 0.0
            )
            response.headers["X-Chutes-Conn-Used"] = str(in_flight)
            response.headers["X-Chutes-Conn-Available"] = str(available)
            response.headers["X-Chutes-Conn-Utilization"] = f"{utilization:.4f}"
            if hasattr(request.state, "exp_ip"):
                response.headers["X-Conn-ExpIP"] = request.state.exp_ip

            if hasattr(response, "body_iterator"):
                original_iterator = response.body_iterator
                is_e2e = getattr(request.state, "e2e", False)
                is_e2e_stream = (
                    is_e2e
                    and response.status_code >= 200
                    and response.status_code < 300
                    and getattr(request.state, "e2e_stream", False)
                )

                if getattr(request.state, "e2e_v2", False):
                    return await _e2e_v2_reply(request, response, original_iterator, is_e2e_stream)
                elif is_e2e_stream:
                    handle = get_e2e_handle()
                    e2e_ctx = getattr(request.state, "e2e_ctx", None)
                    # Remove Content-Length since encrypted SSE output is larger than original
                    if "content-length" in response.headers:
                        del response.headers["content-length"]
                    response.media_type = "text/event-stream"
                    is_vllm = _active_standard_template == "vllm"

                    async def e2e_wrapped_iterator():
                        try:
                            mlkem_ct = handle.e2e_stream_begin(e2e_ctx)
                            if mlkem_ct:
                                yield f"data: {json.dumps({'e2e_init': base64.b64encode(mlkem_ct).decode()}).decode()}\n\n".encode()

                            async for chunk in original_iterator:
                                if not chunk:
                                    continue
                                chunk_bytes = (
                                    chunk
                                    if isinstance(chunk, bytes)
                                    else chunk.encode()
                                )

                                # Extract usage data from SSE chunks for billing (vLLM/sglang only)
                                if is_vllm and b'"usage"' in chunk_bytes:
                                    try:
                                        line = chunk_bytes.decode()
                                        if line.startswith("data: "):
                                            obj = json.loads(line[6:])
                                            if "usage" in obj:
                                                yield f"data: {json.dumps({'usage': obj['usage']}).decode()}\n\n".encode()
                                    except Exception:
                                        pass

                                enc_chunk = handle.e2e_stream_chunk(
                                    e2e_ctx, chunk_bytes
                                )
                                if enc_chunk:
                                    yield f"data: {json.dumps({'e2e': base64.b64encode(enc_chunk).decode()}).decode()}\n\n".encode()

                        except asyncio.CancelledError:
                            logger.info("E2E stream cancelled (client disconnect)")
                            _conn_stats.requests_in_flight.pop(request.request_id, None)
                        except Exception as exc:
                            if _is_disconnect_error(exc):
                                logger.info(
                                    "E2E body iterator closed after client disconnect"
                                )
                                _conn_stats.requests_in_flight.pop(
                                    request.request_id, None
                                )
                                return
                            logger.warning(
                                f"Unhandled exception in E2E body iterator: {exc}"
                            )
                            _conn_stats.requests_in_flight.pop(request.request_id, None)
                            raise
                        finally:
                            handle.e2e_stream_end(e2e_ctx)
                            handle.e2e_free_ctx(e2e_ctx)
                            request.state.e2e_ctx = None
                            _conn_stats.requests_in_flight.pop(request.request_id, None)

                    response.body_iterator = e2e_wrapped_iterator()
                elif is_e2e:
                    handle = get_e2e_handle()
                    e2e_ctx = getattr(request.state, "e2e_ctx", None)
                    try:
                        body_parts = []
                        try:
                            async for chunk in original_iterator:
                                if chunk:
                                    body_parts.append(
                                        chunk
                                        if isinstance(chunk, bytes)
                                        else chunk.encode()
                                    )
                        except Exception as exc:
                            if _is_disconnect_error(exc):
                                logger.info(
                                    "Client disconnected while collecting non-stream E2E response"
                                )
                                return ORJSONResponse(
                                    status_code=499,
                                    content={"detail": "Client disconnected"},
                                )
                            raise
                        raw_body = b"".join(body_parts)

                        # Extract usage from plaintext before encrypting so
                        # the API can bill based on token counts.
                        usage = None
                        try:
                            resp_json = json.loads(raw_body)
                            if isinstance(resp_json, dict) and "usage" in resp_json:
                                usage = resp_json["usage"]
                        except Exception:
                            pass

                        compressed = gzip.compress(raw_body)
                        e2e_blob = handle.e2e_encrypt_response(e2e_ctx, compressed)
                        if e2e_blob is None:
                            raise RuntimeError("E2E encryption failed")

                        envelope = {"e2e": base64.b64encode(e2e_blob).decode()}
                        if usage:
                            envelope["usage"] = usage
                        envelope_bytes = json.dumps(envelope)

                        # TLS protects transport; the inner ML-KEM envelope remains opaque to the validator.
                        encrypted = envelope_bytes.encode() if isinstance(envelope_bytes, str) else envelope_bytes
                        if not encrypted:
                            raise RuntimeError("Transport encryption failed")
                        payload = base64.b64encode(encrypted)
                        return Response(
                            content=payload,
                            status_code=response.status_code,
                            headers={
                                k: v
                                for k, v in response.headers.items()
                                if k.lower() != "content-length"
                            },
                            media_type=response.media_type,
                        )
                    finally:
                        handle.e2e_free_ctx(e2e_ctx)
                        request.state.e2e_ctx = None
                        _conn_stats.requests_in_flight.pop(request.request_id, None)
                else:

                    async def wrapped_iterator():
                        try:
                            async for chunk in original_iterator:
                                yield chunk
                        except asyncio.CancelledError:
                            logger.info("Stream cancelled (client disconnect)")
                            _conn_stats.requests_in_flight.pop(request.request_id, None)
                        except Exception as exc:
                            if _is_disconnect_error(exc):
                                logger.info(
                                    "Body iterator closed after client disconnect"
                                )
                                _conn_stats.requests_in_flight.pop(
                                    request.request_id, None
                                )
                                return
                            logger.warning(
                                f"Unhandled exception in body iterator: {exc}"
                            )
                            _conn_stats.requests_in_flight.pop(request.request_id, None)
                            raise
                        finally:
                            _conn_stats.requests_in_flight.pop(request.request_id, None)

                    response.body_iterator = wrapped_iterator()
                return response
            return response
        finally:
            if not response or not hasattr(response, "body_iterator"):
                _conn_stats.requests_in_flight.pop(request.request_id, None)
                # Free e2e_ctx when no streaming iterator took ownership of it.
                _free_request_e2e_context(request)


# The claim-body capability and claim-answer marker of a restricted job launch; the validator
# uses the same value.
JOB_INPUT_AT_ACTIVATION = "at_activation"


def _job_input_at_claim(claim_answer: dict) -> dict | None:
    """The input a job starts with right after the claim: the claim answer's ``job_data`` -- or
    None for a restricted job launch, whose answer carries the ``job_input`` marker instead: its
    input arrives with the activation answer, after the placement's egress seal."""
    if claim_answer.get("job_input") == JOB_INPUT_AT_ACTIVATION:
        return None
    return claim_answer.get("job_data")


def _job_input_at_activation(marked: bool, activation_answer) -> dict | None:
    """A marked launch's input, from its activation answer: a JSON object, else exit 137 like a
    failed activation (fail closed, the job never starts); an unmarked launch takes nothing."""
    if not marked:
        return None
    job_data = (
        activation_answer.get("job_data") if isinstance(activation_answer, dict) else None
    )
    if not isinstance(job_data, dict):
        logger.error("Activation answer carries no job input, aborting...")
        sys.exit(137)
    return job_data


async def _gather_devices_and_initialize(
    host, port_mappings, chute_abspath, cert_pem=None, e2e_pubkey=None,
):
    """Claim a launch using the delegated leaf and native process identity."""
    from chutes.entrypoint.cpu_e2e import sign_e2e_pubkey

    if not (is_cpu_tee_env() or is_td_native_env()):
        raise RuntimeError("A launch is claimed only inside a managed TEE launch")
    token_data = get_launch_token_data()
    body = {
        "gpus": [], "port_mappings": port_mappings, "host": host,
        "run_path": os.path.abspath(__file__),
        "py_dirs": list(set(site.getsitepackages() + [site.getusersitepackages()])),
        "egress": token_data.get("egress", False),
        "lock_modules": token_data.get("lock_modules", False),
        "tls_cert": cert_pem,
        "native_process_incarnation": native_runtime.process_incarnation,
        "native_runtime_version": NATIVE_RUNTIME_VERSION,
        # A restricted job's input may arrive with the activation answer.
        "job_input": JOB_INPUT_AT_ACTIVATION,
    }
    if e2e_pubkey:
        signature = sign_e2e_pubkey(e2e_pubkey, token_data.get("sub", ""))
        if not signature:
            raise RuntimeError("Native ML-KEM public key could not be bound to the delegated identity")
        body.update(e2e_pubkey=e2e_pubkey, e2e_pubkey_sig=signature)
    response = await GpuVerifier.create(body).verify()
    return body["egress"], body["lock_modules"], response


def _assert_launch_trust_consistency() -> None:
    """Fail unless the verified launch context agrees with the bootstrap TD-native predicate.

    The verified context decides and is never silently upgraded or downgraded: a TD-native GPU TD
    needs a version-2 td_native gpu_per_workload_td_v1 context; the CPU TD flow takes a version-1
    CPU context or none.
    """
    from chutes.util.launch_context import LaunchContextError, get_launch_context

    try:
        context = get_launch_context()
    except LaunchContextError:
        context = None
    td_native = is_td_native_env()
    if context is not None and context.capability == "gpu_per_workload_td_v1":
        if context.trust_mode == "td_native" and not td_native:
            raise RuntimeError(
                "Verified launch context requires td_native trust, but this environment has no "
                "TEE launch or attestation-bound identity (CHUTES_TEE_TLS_CERT/KEY)."
            )
        if context.trust_mode != "td_native" and td_native:
            raise RuntimeError(
                "TD-native environment received a gpu_per_workload_td_v1 context with "
                f"trust_mode {context.trust_mode!r}; refusing the silent trust downgrade."
            )
    elif td_native:
        if os.environ.get("CHUTES_NVIDIA_DEVICES"):
            raise RuntimeError(
                "TD-native environment with assigned NVIDIA devices requires a verified "
                "version-2 gpu_per_workload_td_v1 launch context; received "
                + (
                    "a version-1 context"
                    if context is not None
                    else "no launch context"
                )
                + " -- refusing the silent trust upgrade."
            )
        if context is not None and context.compute_type != "cpu":
            raise RuntimeError(
                "TD-native environment received a version-1 GPU launch context; only the "
                "CPU TD flow may run under a version-1 context."
            )


def _signed_validator_problem(token_data: dict, validator_ss58: str | None) -> str | None:
    """Why ``--validator-ss58`` must not be trusted (it differs from the signed launch token's
    ``validator_ss58`` claim), or None. Defence in depth against a relayed or host-authored argv;
    a token without the claim is not checked.
    """
    signed = token_data.get("validator_ss58") if isinstance(token_data, dict) else None
    if not isinstance(signed, str) or not signed:
        return None
    if validator_ss58 == signed:
        return None
    return (
        "the --validator-ss58 argument does not equal the validator_ss58 claim of the signed "
        f"launch token (argv {validator_ss58!r}, signed {signed!r}); refusing to authenticate "
        "inbound requests against an unsigned validator identity"
    )


def _delegated_serving_cert_problem(
    cert_pem: bytes, issuer_pem: bytes | None
) -> str | None:
    """Why the injected TD-native serving cert must not be served, or None.

    Refuses a CA-capable certificate and, when CHUTES_TEE_TLS_ISSUER_CERT is set, a leaf it did not
    sign. The validator remains the authority on the leaf's claims.
    """
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509.oid import ExtensionOID

    try:
        leaf = x509.load_pem_x509_certificate(cert_pem)
    except ValueError as exc:
        return f"CHUTES_TEE_TLS_CERT is not a PEM certificate: {exc}"
    try:
        if leaf.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value.ca:
            return "CHUTES_TEE_TLS_CERT is CA-capable (basicConstraints CA:TRUE)"
    except x509.ExtensionNotFound:
        pass
    try:
        if leaf.extensions.get_extension_for_oid(
            ExtensionOID.KEY_USAGE
        ).value.key_cert_sign:
            return "CHUTES_TEE_TLS_CERT is CA-capable (keyUsage keyCertSign)"
    except x509.ExtensionNotFound:
        pass
    if issuer_pem is None:
        return None
    try:
        issuer = x509.load_pem_x509_certificate(issuer_pem)
    except ValueError as exc:
        return f"CHUTES_TEE_TLS_ISSUER_CERT is not a PEM certificate: {exc}"
    public_key = issuer.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                padding.PKCS1v15(),
                leaf.signature_hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                ec.ECDSA(leaf.signature_hash_algorithm),
            )
        else:
            return "CHUTES_TEE_TLS_ISSUER_CERT key type cannot sign a workload leaf"
    except (InvalidSignature, TypeError, ValueError):
        return "CHUTES_TEE_TLS_CERT is not signed by CHUTES_TEE_TLS_ISSUER_CERT"
    if leaf.issuer != issuer.subject:
        return (
            "CHUTES_TEE_TLS_CERT issuer name does not match CHUTES_TEE_TLS_ISSUER_CERT"
        )
    return None


def run_chute(
    chute_ref_str: str = typer.Argument(
        ..., help="chute to run, in the form MODULE:APP_NAME, similar to uvicorn"
    ),
    miner_ss58: str = typer.Option(None, help="miner hotkey ss58 address"),
    validator_ss58: str = typer.Option(None, help="validator hotkey ss58 address"),
    host: str | None = typer.Option("0.0.0.0", help="host to bind to"),
    port: int | None = typer.Option(8000, help="port to listen on"),
    logging_port: int | None = typer.Option(8001, help="logging port"),
    debug: bool = typer.Option(False, help="enable debug logging"),
    dev: bool = typer.Option(False, help="dev/local mode"),
    dev_job_data_path: str = typer.Option(None, help="dev mode: job payload JSON path"),
    dev_job_method: str = typer.Option(None, help="dev mode: job method"),
):
    ssl_certfile = None
    ssl_keyfile = None
    ssl_keyfile_password = None
    ssl_ca_certs = None

    async def _run_chute():
        """
        Run the chute (or job).
        """
        nonlocal ssl_certfile, ssl_keyfile, ssl_keyfile_password, ssl_ca_certs

        td_native = is_cpu_tee_env() or is_td_native_env()
        if not dev and not td_native:
            raise RuntimeError("This SDK runs a chute only in a managed TEE launch (or with --dev)")
        token = get_launch_token()
        token_data = get_launch_token_data()
        validator_problem = _signed_validator_problem(token_data, validator_ss58)
        if validator_problem:
            logger.error(validator_problem)
            sys.exit(137)
        e2e_pubkey = None
        if td_native and not dev:
            e2e_pubkey = get_e2e_handle().e2e_init()
            if not e2e_pubkey:
                raise RuntimeError("Native ML-KEM initialization failed")

        # TD-native: serve TLS with the per-launch leaf the in-TD agent issued (the TD's ingress
        # gate pins it); refuse to serve without one, or with one no gate could pin.
        if td_native and not dev:
            tee_cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
            tee_key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
            if not tee_cert_b64 or not tee_key_b64:
                logger.error(
                    "TD-native chute missing CHUTES_TEE_TLS_CERT/CHUTES_TEE_TLS_KEY; refusing to "
                    "serve plaintext (the untrusted host could read/tamper the user-data transport)."
                )
                sys.exit(137)
            tee_cert_pem_bytes = base64.b64decode(tee_cert_b64)
            tee_issuer_b64 = os.environ.get("CHUTES_TEE_TLS_ISSUER_CERT")
            tee_cert_problem = _delegated_serving_cert_problem(
                tee_cert_pem_bytes,
                base64.b64decode(tee_issuer_b64) if tee_issuer_b64 else None,
            )
            if tee_cert_problem:
                logger.error(
                    f"TD-native chute refuses to serve with the injected credential: "
                    f"{tee_cert_problem}"
                )
                sys.exit(137)
            # The claim sends this leaf as tls_cert; the E2E-key signature is checked under it.
            cert_pem = tee_cert_pem_bytes.decode()
            # v3 request signatures bind this leaf's SPKI, so one made for another instance fails.
            install_instance_identity(tee_cert_pem_bytes)
            tee_cert_path = f"/dev/shm/cputee_{secrets.token_hex(8)}_cert.pem"
            tee_key_path = f"/dev/shm/cputee_{secrets.token_hex(8)}_key.pem"
            with open(tee_cert_path, "wb") as _tls_f:
                _tls_f.write(tee_cert_pem_bytes)
            os.chmod(tee_cert_path, 0o600)
            with open(tee_key_path, "wb") as _tls_f:
                _tls_f.write(base64.b64decode(tee_key_b64))
            os.chmod(tee_key_path, 0o600)
            ssl_certfile = tee_cert_path
            ssl_keyfile = tee_key_path
            ssl_keyfile_password = None
            ssl_ca_certs = None
            logger.success(
                "TD-native: serving TLS with the agent-issued delegated workload leaf "
                "(validator pins it; host-routed transport is now encrypted + integrity-protected)."
            )

        # The log server uses the same leaf, so the log port the host forwards is TLS end to end;
        # the validator authenticates log fetches by signed request, not mTLS.
        from chutes.entrypoint.logger import launch_server as _launch_logging

        _logging_certfile = ssl_certfile
        _logging_keyfile = ssl_keyfile
        _logging_keyfile_password = ssl_keyfile_password

        def _run_logging_server():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(
                _launch_logging(
                    host=host or "0.0.0.0",
                    port=logging_port,
                    dev=dev,
                    certfile=_logging_certfile,
                    keyfile=_logging_keyfile,
                    keyfile_password=_logging_keyfile_password,
                )
            )

        logging_thread = threading.Thread(target=_run_logging_server, daemon=True)
        logging_thread.start()

        if dev:
            logger.info("setting CHUTES_DEV_MODE=true")
            os.environ["CHUTES_DEV_MODE"] = "true"
            logger.info("set CHUTES_DEV_MODE complete")
        logger.info(
            "context CHUTES_EXECUTION_CONTEXT={} is_remote={} is_local={}",
            os.getenv("CHUTES_EXECUTION_CONTEXT"),
            is_remote(),
            is_local(),
        )
        if is_local():
            logger.error("Cannot run chutes in local context!")
            sys.exit(1)
        logger.info("post-context guard ok")

        port_mappings = _runtime_port_mappings(os.environ, port, logging_port, td_native=td_native)
        external_host = os.getenv("CHUTES_EXTERNAL_HOST")

        job_data: dict | None = None
        job_id: str | None = None
        job_obj: Job | None = None
        job_method: str | None = None
        job_status_url: str | None = None
        job_input_marked: bool = False
        workspace_release: dict = {}
        activation_url: str | None = None
        allow_external_egress: bool | None = False
        lock_modules: bool = False
        server_shutdown_event = asyncio.Event()

        chute_filename = os.path.basename(chute_ref_str.split(":")[0] + ".py")
        chute_abspath: str = os.path.abspath(os.path.join(os.getcwd(), chute_filename))

        if token:
            (
                allow_external_egress,
                lock_modules,
                response,
            ) = await _gather_devices_and_initialize(
                external_host,
                port_mappings,
                chute_abspath,
                cert_pem=locals().get("cert_pem"),
                e2e_pubkey=locals().get("e2e_pubkey"),
            )
            job_id = response.get("job_id")
            job_method = response.get("job_method")
            job_status_url = response.get("job_status_url")
            job_input_marked = response.get("job_input") == JOB_INPUT_AT_ACTIVATION
            job_data = _job_input_at_claim(response)
            activation_url = response.get("activation_url")
            if "launch_context" in response or "storage_session" in response:
                install_launch_context(response)
            elif token_data.get("storage_session_exchange_allowed") is True:
                raise RuntimeError(
                    "Validator omitted the launch-bound ChuteFS context or storage session."
                )
            _assert_launch_trust_consistency()
            if td_native:
                native_runtime.bind(token_data["sub"], response["instance_id"])
            # E2E v2 (vms.chutes.ai endpoints): a job's runtime takes v2 requests only (endpoint_e2e).
            endpoint_e2e.configure(token_data, response)
            from chutes.util.mount_readiness import require_private_mounts
            await asyncio.to_thread(require_private_mounts, token_data, response)
            code = response["code"]
            from chutes.util.sealed_secrets import verify_private_source
            verify_private_source(code, token_data)
            with open(chute_abspath, "w") as outfile:
                outfile.write(code)

            # Secret environment variables, e.g. HF tokens for private models.
            custody = token_data.get("custody_context")
            if response.get("custody") != custody:
                raise RuntimeError("validator changed the signed custody launch selection")
            if custody is not None:
                from chutes.util.sealed_secrets import install_sealed_secrets
                install_sealed_secrets(custody)
            if response.get("secrets"):
                if custody is not None and response["secrets"] != {
                    "PYTHONDONTWRITEBYTECODE": "1", "SGLANG_DISABLE_CUDNN_CHECK": "1"
                }:
                    raise RuntimeError("sealed launch received unexpected plaintext secret values")
                for secret_key, secret_value in response["secrets"].items():
                    os.environ[secret_key] = secret_value
            # The workspace release stays in memory, out of os.environ (which child processes
            # inherit).
            workspace_release = _workspace_release_argument(response, job_input_marked)

        elif not dev:
            logger.error("No TEE launch token supplied!")
            sys.exit(1)

        logger.info("loading chute ref={}", chute_ref_str)
        chute_module, chute = load_chute(
            chute_ref_str=chute_ref_str, config_path=None, debug=debug
        )
        logger.info(
            "load_chute complete module={}", chute_module.__name__
        )
        chute = chute.chute if isinstance(chute, ChutePack) else chute
        global _active_standard_template
        _active_standard_template = getattr(chute, "_standard_template", None)

        # The token's lock_modules wins; a chute value that differs only warns.
        chute_lock = getattr(chute, "lock_modules", None)
        if chute_lock is not None and chute_lock != lock_modules:
            logger.warning(
                f"lock_modules mismatch: token={lock_modules}, chute={chute_lock} "
                f"(using token value={lock_modules})"
            )
        if job_method:
            job_obj = next(j for j in chute._jobs if j.name == job_method)

        if dev and dev_job_data_path:
            with open(dev_job_data_path) as infile:
                job_data = json.loads(infile.read())
            job_id = str(uuid.uuid4())
            job_method = dev_job_method
            job_obj = next(j for j in chute._jobs if j.name == dev_job_method)
            logger.info(f"Creating task, dev mode, for {job_method=}")

        logger.info("chute.initialize start")
        await chute.initialize()
        logger.info("chute.initialize complete")

        # Build public_api_path -> internal path mapping for E2E requests.
        for cord in chute._cords:
            if cord._public_api_path and cord.path:
                method = (cord._public_api_method or "POST").upper()
                stream = bool(cord._stream)
                _public_api_path_map[(cord._public_api_path, method, stream)] = (
                    cord.path
                )
                _e2e_allowed_paths.add(cord.path)
                logger.info(
                    f"E2E path map: ({cord._public_api_path}, {method}, stream={stream}) -> {cord.path}"
                )

        # Native admission runs inside transport authentication and tracks full streams.
        if td_native and not dev:
            chute.add_middleware(NativeWorkloadMiddleware)

        if dev:
            chute.add_middleware(DevMiddleware)
        else:
            # E2E v2: inside the transport, records that the application's answer ended normally.
            chute.add_middleware(E2EV2CompletionMiddleware)
            # Signed validator authentication with placement-bound TLS transport.
            chute.add_middleware(
                NativeTransportMiddleware,
                concurrency=chute.concurrency,
            )

        async def _wait_for_server_ready(timeout: float = 30.0):
            """Wait until the server is accepting connections."""
            import socket

            start = asyncio.get_event_loop().time()
            while (asyncio.get_event_loop().time() - start) < timeout:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex(("127.0.0.1", port))
                    sock.close()
                    if result == 0:
                        return True
                except Exception:
                    pass
                await asyncio.sleep(0.1)
            return False

        async def _do_activation():
            """Activate after server is listening."""
            if not activation_url:
                return
            if not await _wait_for_server_ready():
                logger.error("Server failed to start listening")
                raise Exception("Server not ready for activation")
            activated = False
            delivered = None
            for attempt in range(10):
                if attempt > 0:
                    await asyncio.sleep(attempt)
                try:
                    async with validator_session(raise_for_status=False) as session:
                        async with session.get(
                            activation_url, headers={"Authorization": token}
                        ) as resp:
                            if resp.ok:
                                answer = None
                                if job_input_marked:
                                    try:
                                        answer = json.loads(await resp.text())
                                    except Exception:
                                        answer = None
                                # Never log the answer body; "Instance activated:" is the
                                # API's startup log sentinel.
                                delivered = _job_input_at_activation(job_input_marked, answer)
                                logger.success("Instance activated: ok")
                                activated = True
                                break

                            logger.error(
                                f"Instance activation failed: {resp.status=}: {await resp.text()}"
                            )
                            if resp.status == 423:
                                break
                except Exception as e:
                    logger.error(
                        f"Unexpected error attempting to activate instance: {str(e)}"
                    )
            if not activated:
                logger.error("Failed to activate instance, aborting...")
                sys.exit(137)
            if delivered is not None:
                # A marked job starts only here, from the activation answer's input.
                await start_job_with_monitoring(**delivered)
                logger.info("Started job!")

        @chute.on_event("startup")
        async def activate_on_startup():
            if td_native:
                native_runtime.ready = True
            asyncio.create_task(_do_activation())

        async def _handle_conn_stats(request: Request):
            return _conn_stats.get_stats()

        if td_native and not dev:
            chute.add_api_route("/_native/health", native_health, methods=["POST"])
            chute.add_api_route("/_native/drain", native_drain, methods=["POST"])

        chute.add_api_route("/_ping", pong, methods=["POST"])
        chute.add_api_route("/_token", get_token, methods=["POST"])
        chute.add_api_route("/_metrics", get_metrics, methods=["GET"])
        chute.add_api_route("/_conn_stats", _handle_conn_stats, methods=["GET"])
        async def _handle_hf_check(request: Request):
            """
            Verify HuggingFace cache integrity.
            """
            data = request.state.decrypted
            repo_id = data.get("repo_id")
            revision = data.get("revision")
            full_hash_check = data.get("full_hash_check", False)

            if not repo_id or not revision:
                return {
                    "error": True,
                    "reason": "bad_request",
                    "message": "repo_id and revision are required",
                    "repo_id": repo_id,
                    "revision": revision,
                }

            try:
                result = await verify_cache(
                    repo_id=repo_id,
                    revision=revision,
                    full_hash_check=full_hash_check,
                )
                result["error"] = False
                return result
            except CacheVerificationError as e:
                return e.to_dict()

        chute.add_api_route("/_hf_check", _handle_hf_check, methods=["POST"])

        logger.success("Added all chutes internal endpoints.")

        async def _shutdown():
            if not job_obj:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Job task not found",
                )
            logger.warning("Shutdown requested.")
            if job_obj and not job_obj.cancel_event.is_set():
                job_obj.cancel_event.set()
            server_shutdown_event.set()
            return {"ok": True}

        # A restricted launch's job starts in _do_activation instead, after the egress seal.
        if job_id:
            job_task = None

            async def start_job_with_monitoring(**kwargs):
                nonlocal job_task
                ssh_process = None
                job_task = asyncio.create_task(
                    job_obj.run(
                        job_status_url=job_status_url,
                        **_job_run_arguments(kwargs, workspace_release),
                    )
                )

                async def start_ssh():
                    nonlocal ssh_process
                    ssh_process = await setup_ssh_access(kwargs.get("_ssh_public_key"))

                async def monitor_job():
                    try:
                        result = await job_task
                        logger.info(f"Job completed with result: {result}")
                    except Exception as e:
                        logger.error(f"Job failed with error: {e}")
                    finally:
                        logger.info("Job finished, shutting down server...")
                        if ssh_process:
                            try:
                                ssh_process.terminate()
                                await asyncio.sleep(0.5)
                                if ssh_process.poll() is None:
                                    ssh_process.kill()
                                logger.info("SSH server stopped")
                            except Exception as e:
                                logger.error(f"Error stopping SSH server: {e}")
                        server_shutdown_event.set()

                # sshd starts without a key too (the owner's arrives via /provision); a workspace
                # job starts it only after the restore, which replaces /app/workspace.
                if job_obj.ssh:
                    if _workspace_job(kwargs, workspace_release):
                        job_obj.on_workspace_ready = start_ssh
                    else:
                        await start_ssh()

                asyncio.create_task(monitor_job())

            if not job_input_marked:
                await start_job_with_monitoring(**job_data)
                logger.info("Started job!")

            chute.add_api_route("/_shutdown", _shutdown, methods=["POST"])
            logger.info("Added shutdown endpoint")

        import ssl as _ssl

        # Retry server startup to handle transient SSL cert loading failures
        # (e.g. a cert/key PEM whose validity starts after the first attempt).
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            try:
                bind_host = host or "0.0.0.0"
                bind_port = port or 8000
                chute_concurrency = max(1, int(getattr(chute, "concurrency", 1) or 1))
                init_user_code_executor(chute_concurrency)
                h2_max_streams = max(256, chute_concurrency * 8)

                config = HypercornConfig()
                config.bind = [f"{bind_host}:{bind_port}"]
                config.certfile = ssl_certfile
                config.keyfile = ssl_keyfile
                config.keyfile_password = ssl_keyfile_password
                config.ca_certs = ssl_ca_certs
                config.cert_reqs = (
                    _ssl.CERT_REQUIRED if ssl_ca_certs else _ssl.CERT_NONE
                )
                config.alpn_protocols = ["h2", "http/1.1"]
                config.h2_max_concurrent_streams = h2_max_streams
                config.keep_alive_timeout = 75
                config.graceful_timeout = 180 if td_native else 30

                logger.info(
                    "Starting Hypercorn with h2: bind={} h2_max_concurrent_streams={} chute_concurrency={}",
                    config.bind,
                    h2_max_streams,
                    chute_concurrency,
                )
                await hypercorn_serve(
                    chute, config, shutdown_trigger=server_shutdown_event.wait
                )
                break
            except OSError as exc:
                if attempt < max_attempts:
                    logger.warning(
                        f"Server SSL startup failed (attempt {attempt}/{max_attempts}): {exc}, retrying in 2s..."
                    )
                    await asyncio.sleep(2)
                else:
                    raise

    async def _logged_run():
        """
        Wrap the actual chute execution with the logging process, which is
        kept alive briefly after the main process terminates.
        """
        if not dev:
            miner()._miner_ss58 = miner_ss58
            miner()._validator_ss58 = validator_ss58
            miner()._keypair = Keypair(ss58_address=validator_ss58)

        exception_raised = False
        try:
            await _run_chute()
        except Exception as exc:
            logger.error(
                f"Unexpected error executing _run_chute(): {str(exc)}\n{traceback.format_exc()}"
            )
            exception_raised = True
            await asyncio.sleep(60)
            raise
        except BaseException as exc:
            logger.error(
                "Unexpected base exception executing _run_chute(): {} ({})\n{}",
                type(exc).__name__,
                str(exc),
                traceback.format_exc(),
            )
            exception_raised = True
            raise
        finally:
            if not exception_raised:
                await asyncio.sleep(30)

    asyncio.run(_logged_run())


def _runtime_port_mappings(environ, port, logging_port, *, td_native):
    """Advertise guest-facing ports, even when the container listener is remapped."""
    primary = 8000 if td_native else port
    mappings = [
        {"proto": "tcp", "internal_port": primary, "external_port": primary, "default": True},
        {"proto": "tcp", "internal_port": logging_port, "external_port": logging_port, "default": True},
    ]
    for index, key in enumerate(("CHUTES_PORT_PRIMARY", "CHUTES_PORT_LOGGING")):
        value = environ.get(key)
        if value and value.isdigit():
            mappings[index]["external_port"] = int(value)
    mappings.extend(_port_mappings_from_env(environ))
    return mappings


def _workspace_release_argument(response, marked):
    """The launch answer's ``workspace`` release as the job's ``_workspace_release`` argument, held
    in memory, never in os.environ. A restricted launch never gets one (its job fails closed); with
    no ``workspace`` in the answer the job runs without one.
    """
    release = response.get("workspace")
    if release is None:
        return {}
    from chutes.workspace import RELEASE_KEY, RESTRICTED_LAUNCH

    return {RELEASE_KEY: RESTRICTED_LAUNCH if marked else release}


def _job_run_arguments(job_input, workspace_release):
    """The job's arguments: its input, with a release only from the launch answer.

    A ``_workspace_release`` in the job input (job arguments are user-supplied) is dropped; with
    neither, the input is passed through unchanged.
    """
    if "_workspace_release" not in job_input and not workspace_release:
        return job_input
    arguments = {key: value for key, value in job_input.items() if key != "_workspace_release"}
    arguments.update(workspace_release)
    return arguments


def _workspace_job(job_input, workspace_release):
    """True when the job runs with a workspace: ``Job.run``'s own test, on the same arguments."""
    arguments = _job_run_arguments(job_input, workspace_release)
    return "_workspace" in arguments or "_workspace_release" in arguments


# E2E v2 (vms.chutes.ai endpoints; endpoint_e2e, wire format in cpu_e2e): a job's runtime takes v2
# only, every other runtime v1.
from fastapi.responses import StreamingResponse
from chutes.entrypoint import cpu_e2e as _cpu_e2e, endpoint_e2e


def _e2e_v2_required() -> bool:
    return endpoint_e2e.required()


class E2EV2CompletionMiddleware:
    """Installed inside ``NativeTransportMiddleware``: records in the request's state that the
    application's response ended normally (its last ``http.response.body`` has no
    ``more_body``). An application that raises mid-body ends the transport's body iterator
    exactly as a normal end does (``BaseHTTPMiddleware`` raises the error only after the
    response), so v2 seals a stream's end, or an answer, only with this record."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        state = scope.setdefault("state", {})

        async def recording(message):
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                state[_APP_COMPLETE] = True
            await send(message)

        await self.app(scope, receive, recording)


_APP_COMPLETE = "e2e_v2_app_complete"


def _app_complete(request: Request) -> bool:
    return getattr(request.state, _APP_COMPLETE, False) is True


def _open_e2e_v2(request: Request, blob: bytes):
    """Open, check and admit a v2 request (``endpoint_e2e.open_request``): its body goes to the
    route it binds. Returns the plaintext refusal, or None."""
    handle = get_e2e_handle()
    e2e_ctx = handle.e2e_new_ctx()
    if e2e_ctx is None:
        return ORJSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "E2E context allocation failed"},
        )
    request.state.e2e_ctx = e2e_ctx
    try:
        opened = endpoint_e2e.open_request(
            handle,
            e2e_ctx,
            blob,
            presented_path=getattr(request.state, "e2e_raw_path", None),
            method=request.method,
            routes=_public_api_path_map,
        )
    except endpoint_e2e.Refusal as exc:
        _free_request_e2e_context(request)
        logger.warning(f"E2E v2 request refused: {exc.code}")
        return ORJSONResponse(
            status_code=exc.status,
            content=endpoint_e2e.refusal_body(exc),
            headers={"Retry-After": str(exc.retry_after)} if exc.retry_after else None,
        )
    body = opened.body
    if opened.stream:
        # As v1: the application is asked for usage in its stream (in v2 it stays sealed).
        options = body.get("stream_options")
        options = options if isinstance(options, dict) else {}
        options["include_usage"] = True
        options["continuous_usage_stats"] = True
        body["stream_options"] = options
    request.state.decrypted = body
    request.state.e2e = True
    request.state.e2e_v2 = True
    request.state.e2e_stream = opened.stream
    request.state.e2e_internal_path = opened.internal_path
    return None


async def _dispatch_e2e_v2(request: Request, call_next):
    """An E2E request to a v2 runtime: served only when it opened as v2, on the route it binds
    (never the path the relay presented); anything else is refused before the application."""
    if not getattr(request.state, "e2e_v2", False):
        _free_request_e2e_context(request)
        return ORJSONResponse(
            status_code=status.HTTP_405_METHOD_NOT_ALLOWED
            if request.method.upper() != "POST"
            else status.HTTP_400_BAD_REQUEST,
            content={"detail": {"code": "e2e_v2_required"}},
        )
    request.scope["path"] = request.state.e2e_internal_path
    return await call_next(request)


def _sse_event(name: str, raw: bytes) -> bytes:
    return f"data: {json.dumps({name: base64.b64encode(raw).decode()}).decode()}\n\n".encode()


async def _e2e_v2_stream(request: Request, status_code: int, original_iterator):
    """A v2 stream: ``e2e_init``, the sealed head (the status), each chunk the application
    streamed, then the sealed end, sent only when the application's stream ended normally
    (``E2EV2CompletionMiddleware``; a stream cut anywhere is never mistaken for a whole one). No
    plaintext ``usage`` events."""
    handle = get_e2e_handle()
    e2e_ctx = getattr(request.state, "e2e_ctx", None)

    def sealed(kind: int, payload: bytes) -> bytes:
        chunk = handle.e2e_stream_chunk_v2(e2e_ctx, kind, payload)
        if chunk is None:
            raise RuntimeError("E2E v2 stream sealing failed")
        return _sse_event("e2e", chunk)

    try:
        mlkem_ct = handle.e2e_stream_begin_v2(e2e_ctx)
        if mlkem_ct is None:
            raise RuntimeError("E2E v2 stream setup failed")
        yield _sse_event("e2e_init", mlkem_ct)
        yield sealed(_cpu_e2e.CHUNK_HEAD, _cpu_e2e.status_header(status_code))
        async for chunk in original_iterator:
            if chunk:
                yield sealed(
                    _cpu_e2e.CHUNK_DATA, chunk if isinstance(chunk, bytes) else chunk.encode()
                )
        if not _app_complete(request):
            # The application failed mid-stream: no sealed end, so the client refuses the stream.
            logger.warning("E2E v2 stream: the application's stream did not end normally")
            return
        yield sealed(_cpu_e2e.CHUNK_END, b"")
    except asyncio.CancelledError:
        logger.info("E2E stream cancelled (client disconnect)")
        _conn_stats.requests_in_flight.pop(request.request_id, None)
    except Exception as exc:
        if _is_disconnect_error(exc):
            logger.info("E2E body iterator closed after client disconnect")
            _conn_stats.requests_in_flight.pop(request.request_id, None)
            return
        logger.warning(f"Unhandled exception in E2E v2 body iterator: {exc}")
        _conn_stats.requests_in_flight.pop(request.request_id, None)
        raise
    finally:
        handle.e2e_stream_end(e2e_ctx)
        handle.e2e_free_ctx(e2e_ctx)
        request.state.e2e_ctx = None
        _conn_stats.requests_in_flight.pop(request.request_id, None)


def _e2e_v2_headers(response) -> dict:
    """The only headers a v2 answer carries: this runtime's own (``X-Chutes-Conn-*``,
    ``X-Conn-ExpIP``), never the application's, which would travel in plaintext beside the sealed
    answer."""
    return {
        k: v
        for k, v in response.headers.items()
        if k.lower().startswith("x-chutes-conn-") or k.lower() == "x-conn-expip"
    }


async def _e2e_v2_reply(request: Request, response, original_iterator, stream: bool):
    """The application's answer to a v2 request. A 2xx answer to a stream request streams
    (``_e2e_v2_stream``); any other answer, a stream request's error included, is sealed whole with
    its status, bound to the request: the envelope ``{"e2e": …}`` carries nothing else, and no
    header of the application's goes with either (``_e2e_v2_headers``)."""
    if stream:
        return StreamingResponse(
            _e2e_v2_stream(request, response.status_code, original_iterator),
            status_code=response.status_code,
            headers=_e2e_v2_headers(response),
            media_type="text/event-stream",
        )
    handle = get_e2e_handle()
    e2e_ctx = getattr(request.state, "e2e_ctx", None)
    try:
        parts = []
        try:
            async for chunk in original_iterator:
                if chunk:
                    parts.append(chunk if isinstance(chunk, bytes) else chunk.encode())
        except Exception as exc:
            if _is_disconnect_error(exc):
                logger.info("Client disconnected while collecting non-stream E2E response")
                return ORJSONResponse(status_code=499, content={"detail": "Client disconnected"})
            raise
        if not _app_complete(request):
            # A partial answer is never sealed: the relay answers an unsealed error instead.
            raise RuntimeError("E2E v2: the application's answer did not end normally")
        plain = _cpu_e2e.encode_answer(response.status_code, b"".join(parts))
        blob = handle.e2e_encrypt_response_v2(e2e_ctx, gzip.compress(plain))
        if blob is None:
            raise RuntimeError("E2E encryption failed")
        # TD-native transport: base64 of the envelope (TLS to the attested TD protects it).
        payload = base64.b64encode(json.dumps({"e2e": base64.b64encode(blob).decode()}))
        return Response(
            content=payload,
            status_code=response.status_code,
            headers=_e2e_v2_headers(response),
            media_type="application/octet-stream",
        )
    finally:
        handle.e2e_free_ctx(e2e_ctx)
        request.state.e2e_ctx = None
        _conn_stats.requests_in_flight.pop(request.request_id, None)
