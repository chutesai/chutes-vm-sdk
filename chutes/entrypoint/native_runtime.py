"""Placement-bound readiness and graceful draining for the native workload process.

This is availability telemetry. It is never an attestation or authorization proof.
The surrounding transport authenticates validator control requests before this layer.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import uuid

from fastapi import HTTPException, Request
from starlette.responses import JSONResponse


NATIVE_RUNTIME_VERSION = "native-runtime-v1"
_CONTROL_PATHS = frozenset({
    "/_native/health", "/_native/drain", "/_ping", "/_token", "/_metrics",
    "/_conn_stats", "/_shutdown",
})


class NativeRuntimeState:
    def __init__(self):
        self.process_incarnation = uuid.uuid4().hex
        self.config_id = None
        self.instance_id = None
        self.ready = False
        self.draining = False
        self.active_requests = 0
        self.last_request_completed_at = None
        self._drain_operation = None
        self._drain_digest = None

    def bind(self, config_id: str, instance_id: str):
        if not all(isinstance(v, str) and 0 < len(v) <= 256 for v in (config_id, instance_id)):
            raise RuntimeError("Native runtime requires a verified placement identity")
        if self.config_id is not None and (self.config_id, self.instance_id) != (config_id, instance_id):
            raise RuntimeError("Cannot rebind a running native process")
        self.config_id, self.instance_id = config_id, instance_id

    def _validate_identity(self, payload, version, fields):
        if not isinstance(payload, dict) or set(payload) != fields or payload.get("version") != version:
            raise HTTPException(400, "Invalid native control message")
        if self.config_id is None or (payload.get("config_id"), payload.get("instance_id")) != (self.config_id, self.instance_id):
            raise HTTPException(409, "Native placement identity mismatch")

    def health(self, payload):
        self._validate_identity(payload, "native-health-v1", {"version", "nonce", "config_id", "instance_id"})
        if not isinstance(payload["nonce"], str) or re.fullmatch(r"[0-9a-f]{64}", payload["nonce"]) is None:
            raise HTTPException(400, "Invalid native health nonce")
        return {
            **payload, "process_incarnation": self.process_incarnation,
            "ready": self.ready and not self.draining, "draining": self.draining,
            "active_requests": self.active_requests,
            "last_request_completed_at": self.last_request_completed_at,
        }

    def drain(self, payload):
        self._validate_identity(payload, "native-drain-v1", {
            "version", "operation_id", "config_id", "instance_id",
            "process_incarnation", "deadline", "reason",
        })
        if payload["process_incarnation"] != self.process_incarnation:
            raise HTTPException(409, "Native process incarnation mismatch")
        if any(not isinstance(payload[k], str) or not 0 < len(payload[k]) <= 256 for k in ("operation_id", "reason", "deadline")):
            raise HTTPException(400, "Invalid drain operation")
        try:
            deadline = datetime.fromisoformat(payload["deadline"].replace("Z", "+00:00"))
            if deadline.utcoffset() is None:
                raise ValueError("Timezone required")
        except ValueError as exc:
            raise HTTPException(400, "Invalid drain deadline") from exc
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if self._drain_operation is not None and (self._drain_operation, self._drain_digest) != (payload["operation_id"], digest):
            raise HTTPException(409, "A different drain operation is already active")
        # Never reopen admission, even if the caller times out or retries after the deadline.
        self._drain_operation, self._drain_digest = payload["operation_id"], digest
        self.draining = True
        return {
            k: payload[k] for k in ("version", "operation_id", "config_id", "instance_id", "process_incarnation")
        } | {"state": "drained" if self.active_requests == 0 else "draining", "active_requests": self.active_requests}


native_runtime = NativeRuntimeState()


def _authenticated_payload(request: Request):
    if getattr(request.state, "native_validator_authenticated", False) is not True:
        raise HTTPException(403, "Authenticated validator control required")
    return getattr(request.state, "decrypted", None)


async def native_health(request: Request):
    return native_runtime.health(_authenticated_payload(request))


async def native_drain(request: Request):
    return native_runtime.drain(_authenticated_payload(request))


class NativeWorkloadMiddleware:
    """Install inside transport auth so admission sees the authenticated, decoded route.

    Count the entire ASGI call, including streamed responses and disconnect cleanup.
    BaseHTTPMiddleware.call_next alone ends too early to establish a drained workload.
    """

    def __init__(self, app, runtime=None):
        self.app = app
        self.runtime = runtime if runtime is not None else native_runtime

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in _CONTROL_PATHS:
            return await self.app(scope, receive, send)
        if self.runtime.draining:
            return await JSONResponse(
                {"detail": "Placement is draining; request was not dispatched"},
                status_code=503, headers={"Retry-After": "1", "X-Chutes-Request-Dispatched": "false"},
            )(scope, receive, send)
        self.runtime.active_requests += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self.runtime.active_requests -= 1
            self.runtime.last_request_completed_at = datetime.now(timezone.utc).isoformat()
