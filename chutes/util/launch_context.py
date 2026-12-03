"""Authoritative verified launch context installed before user code imports."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional


class LaunchContextError(RuntimeError):
    """Verified launch context or scoped-session contract violation."""


_ISOLATION_UNIT_ID_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class LaunchContext:
    """Verified launch identity for version-1 and version-2 contexts.

    The version-2 (capability gpu_per_workload_td_v1) fields default to None,
    so one class serves both versions and dataclass equality, which the ChuteFS
    launch-session identity checks and the single-install guard rely on,
    compares whole contexts.  On a version-1 context every version-2 field is None.
    """

    user_id: str
    chute_id: str
    config_id: str
    instance_id: str
    job_id: Optional[str]
    compute_type: str
    management_mode: str
    server_id: str
    default_volume_id: str
    verified_at: str
    trust_mode: Optional[str] = None
    physical_host_id: Optional[str] = None
    attestation_id: Optional[str] = None
    lease_id: Optional[str] = None
    lease_generation: Optional[int] = None
    isolation_unit_ids: Optional[tuple[str, ...]] = None
    gpu_uuids: Optional[tuple[str, ...]] = None
    capability: Optional[str] = None


class _LaunchSessionState:
    __slots__ = (
        "context",
        "access_token",
        "access_expires_at",
        "refresh_token",
        "refresh_expires_at",
        "reexchange_token",
        "allowed_operations",
        "generation",
        "_refresh_lock",
    )

    def __init__(
        self,
        context: LaunchContext,
        *,
        access_token: str,
        access_expires_at: str,
        refresh_token: str,
        refresh_expires_at: str,
        reexchange_token: str,
        allowed_operations: tuple[str, ...],
        generation: int,
    ) -> None:
        self.context = context
        self.access_token = access_token
        self.access_expires_at = access_expires_at
        self.refresh_token = refresh_token
        self.refresh_expires_at = refresh_expires_at
        self.reexchange_token = reexchange_token
        self.allowed_operations = allowed_operations
        self.generation = generation
        self._refresh_lock: asyncio.Lock | None = None

    @property
    def refresh_lock(self) -> asyncio.Lock:
        if self._refresh_lock is None:
            self._refresh_lock = asyncio.Lock()
        return self._refresh_lock

    def replace_tokens(self, payload: dict[str, Any]) -> None:
        _validate_session_payload(payload)
        self.access_token = payload["access_token"]
        self.access_expires_at = payload["access_expires_at"]
        self.refresh_token = payload["refresh_token"]
        self.refresh_expires_at = payload["refresh_expires_at"]
        self.reexchange_token = payload["reexchange_token"]
        self.allowed_operations = tuple(payload["allowed_operations"])
        self.generation = payload["generation"]

    def __repr__(self) -> str:
        return (
            "_LaunchSessionState("
            f"context={self.context!r}, access_token=<redacted>, refresh_token=<redacted>, "
            "reexchange_token=<redacted>, "
            f"access_expires_at={self.access_expires_at!r}, "
            f"refresh_expires_at={self.refresh_expires_at!r})"
        )


_launch_state: _LaunchSessionState | None = None


def _required_string(payload: dict[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value:
        raise LaunchContextError(f"Verified launch context has no valid {field}.")
    return value


def _validate_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise LaunchContextError(f"Verified launch session has invalid {field}.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LaunchContextError(
            f"Verified launch session has invalid {field}."
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise LaunchContextError(
            f"Verified launch session has timezone-naive {field}."
        )
    return value


def _parse_context(payload: dict[str, Any]) -> LaunchContext:
    """Dispatch on version: 1 to the v1 parser, the exact integer 2 to the v2
    parser, anything else rejected.  The v1 branch compares with ``==``, the same
    check the v1 parser applies, so both accept the same values."""
    if not isinstance(payload, dict):
        raise LaunchContextError("Verified launch context has an unexpected shape.")
    version = payload.get("version")
    if version == 1:
        return _parse_context_v1(payload)
    if type(version) is int and version == 2:
        return _parse_context_v2(payload)
    raise LaunchContextError("Verified launch context version is unsupported.")


def _parse_context_v1(payload: dict[str, Any]) -> LaunchContext:
    required = {
        "schema",
        "version",
        "user_id",
        "chute_id",
        "config_id",
        "instance_id",
        "job_id",
        "compute_type",
        "management_mode",
        "server_id",
        "default_volume_id",
        "storage_session_exchange_allowed",
        "verified_at",
    }
    if not isinstance(payload, dict) or set(payload) != required:
        raise LaunchContextError("Verified launch context has an unexpected shape.")
    if (
        payload.get("schema") != "chutes.launch-context"
        or payload.get("version") != 1
        or payload.get("storage_session_exchange_allowed") is not True
        or payload.get("compute_type") not in {"cpu", "gpu"}
        or payload.get("management_mode") not in {"platform", "miner"}
        or (
            payload.get("compute_type") == "cpu"
            and payload.get("management_mode") != "platform"
        )
        or (
            payload.get("job_id") is not None
            and not isinstance(payload.get("job_id"), str)
        )
    ):
        raise LaunchContextError("Verified launch context identity is invalid.")
    verified_at = _validate_timestamp(
        _required_string(payload, "verified_at"), "verified_at"
    )
    return LaunchContext(
        user_id=_required_string(payload, "user_id"),
        chute_id=_required_string(payload, "chute_id"),
        config_id=_required_string(payload, "config_id"),
        instance_id=_required_string(payload, "instance_id"),
        job_id=payload["job_id"],
        compute_type=payload["compute_type"],
        management_mode=payload["management_mode"],
        server_id=_required_string(payload, "server_id"),
        default_volume_id=_required_string(payload, "default_volume_id"),
        verified_at=verified_at,
    )


def _sorted_unique_strings(
    payload: dict[str, Any],
    field: str,
    *,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...]:
    value = payload.get(field)
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= 64
        or any(not isinstance(item, str) or not item for item in value)
        or value != sorted(set(value))
        or (pattern is not None and any(not pattern.fullmatch(item) for item in value))
    ):
        raise LaunchContextError(f"Verified launch context has invalid {field}.")
    return tuple(value)


def _parse_context_v2(payload: dict[str, Any]) -> LaunchContext:
    """Exact-set parser for chutes.launch-context version 2.

    Version 2 keeps the version-1 schema literal and adds the per-workload-TD
    (capability gpu_per_workload_td_v1) identity fields.  The key set is
    exact-equality: any added or removed key is rejected.
    """
    required = {
        "schema",
        "version",
        "user_id",
        "chute_id",
        "config_id",
        "instance_id",
        "job_id",
        "compute_type",
        "management_mode",
        "trust_mode",
        "physical_host_id",
        "server_id",
        "attestation_id",
        "lease_id",
        "lease_generation",
        "isolation_unit_ids",
        "gpu_uuids",
        "default_volume_id",
        "storage_session_exchange_allowed",
        "capability",
        "verified_at",
    }
    if not isinstance(payload, dict) or set(payload) != required:
        raise LaunchContextError("Verified launch context has an unexpected shape.")
    if (
        payload.get("schema") != "chutes.launch-context"
        or type(payload.get("version")) is not int
        or payload.get("version") != 2
        or payload.get("storage_session_exchange_allowed") is not True
        or payload.get("compute_type") != "gpu"
        or payload.get("management_mode") != "platform"
        or payload.get("trust_mode") not in {"td_native", "legacy_confidential"}
        or payload.get("capability") != "gpu_per_workload_td_v1"
        or (
            payload.get("job_id") is not None
            and not isinstance(payload.get("job_id"), str)
        )
        or not isinstance(payload.get("lease_generation"), int)
        or isinstance(payload.get("lease_generation"), bool)
        or payload["lease_generation"] < 1
    ):
        raise LaunchContextError("Verified launch context identity is invalid.")
    isolation_unit_ids = _sorted_unique_strings(
        payload, "isolation_unit_ids", pattern=_ISOLATION_UNIT_ID_RE
    )
    gpu_uuids = _sorted_unique_strings(payload, "gpu_uuids")
    verified_at = _validate_timestamp(
        _required_string(payload, "verified_at"), "verified_at"
    )
    return LaunchContext(
        user_id=_required_string(payload, "user_id"),
        chute_id=_required_string(payload, "chute_id"),
        config_id=_required_string(payload, "config_id"),
        instance_id=_required_string(payload, "instance_id"),
        job_id=payload["job_id"],
        compute_type=payload["compute_type"],
        management_mode=payload["management_mode"],
        server_id=_required_string(payload, "server_id"),
        default_volume_id=_required_string(payload, "default_volume_id"),
        verified_at=verified_at,
        trust_mode=payload["trust_mode"],
        physical_host_id=_required_string(payload, "physical_host_id"),
        attestation_id=_required_string(payload, "attestation_id"),
        lease_id=_required_string(payload, "lease_id"),
        lease_generation=payload["lease_generation"],
        isolation_unit_ids=isolation_unit_ids,
        gpu_uuids=gpu_uuids,
        capability=payload["capability"],
    )


def _validate_session_payload(payload: dict[str, Any]) -> None:
    required = {
        "schema",
        "version",
        "access_token",
        "access_expires_at",
        "refresh_token",
        "refresh_expires_at",
        "reexchange_token",
        "allowed_operations",
        "generation",
    }
    if not isinstance(payload, dict) or set(payload) != required:
        raise LaunchContextError(
            "Verified launch storage session has an unexpected shape."
        )
    if (
        payload.get("schema") != "chutes.chutefs-launch-session"
        or payload.get("version") != 1
        or not isinstance(payload.get("access_token"), str)
        or not payload["access_token"]
        or not isinstance(payload.get("refresh_token"), str)
        or not payload["refresh_token"]
        or not isinstance(payload.get("reexchange_token"), str)
        or not payload["reexchange_token"]
        or payload.get("allowed_operations") != ["put", "get", "list", "delete"]
        or not isinstance(payload.get("generation"), int)
        or isinstance(payload.get("generation"), bool)
        or payload["generation"] < 1
    ):
        raise LaunchContextError("Verified launch storage session scope is invalid.")
    _validate_timestamp(payload.get("access_expires_at"), "access_expires_at")
    _validate_timestamp(payload.get("refresh_expires_at"), "refresh_expires_at")


def install_launch_context(verified_response: dict[str, Any]) -> LaunchContext:
    """Install only validator-verified response data; unverified launch JWT claims are never used."""
    global _launch_state
    if not isinstance(verified_response, dict):
        raise LaunchContextError("Verified launch response is not an object.")
    context = _parse_context(verified_response.get("launch_context"))
    session = verified_response.get("storage_session")
    _validate_session_payload(session)
    for outer_field, context_field in (
        ("chute_id", "chute_id"),
        ("instance_id", "instance_id"),
        ("verified_at", "verified_at"),
        # Version-2 identity fields: an outer value, where present, must match
        # the nested context exactly (a version-1 context carries None for
        # attestation_id/lease_id, so any outer claim of them fails closed).
        ("attestation_id", "attestation_id"),
        ("server_id", "server_id"),
        ("lease_id", "lease_id"),
    ):
        outer = verified_response.get(outer_field)
        if outer is not None and outer != getattr(context, context_field):
            raise LaunchContextError(
                f"Verified launch response {outer_field} differs from nested launch context."
            )
    new_state = _LaunchSessionState(
        context,
        access_token=session["access_token"],
        access_expires_at=session["access_expires_at"],
        refresh_token=session["refresh_token"],
        refresh_expires_at=session["refresh_expires_at"],
        reexchange_token=session["reexchange_token"],
        allowed_operations=tuple(session["allowed_operations"]),
        generation=session["generation"],
    )
    if _launch_state is not None and _launch_state.context != context:
        raise LaunchContextError(
            "A different verified launch context is already installed."
        )
    _launch_state = new_state
    return context


def get_launch_context() -> LaunchContext:
    if _launch_state is None:
        raise LaunchContextError(
            "No verified launch context is installed; this API is available only inside a "
            "verified chute launch."
        )
    return _launch_state.context


def _get_launch_session_state() -> _LaunchSessionState:
    if _launch_state is None:
        get_launch_context()
    return _launch_state


def _clear_launch_context_for_tests() -> None:
    global _launch_state
    _launch_state = None
