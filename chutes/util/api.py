"""Shared HTTP client configuration for Chutes API calls."""

from __future__ import annotations

import ssl
from typing import Any

import aiohttp
from chutes.util.control_relay import RelaySession, socket_path

from chutes.config import Config, GenericConfig, get_config, get_generic_config
from chutes.exception import AuthenticationRequired, NotConfigured

_DEFAULT = object()


def _generic_config(
    config: Config | GenericConfig | Any | None = None,
) -> GenericConfig:
    if config is not None:
        return getattr(config, "generic", config)
    try:
        return get_config().generic
    except (AuthenticationRequired, NotConfigured):
        return get_generic_config()


def api_ssl_context(
    config: Config | GenericConfig | Any | None = None,
) -> ssl.SSLContext | None:
    """Return the configured private-CA trust context, or system trust when unset."""
    ca_path = getattr(_generic_config(config), "api_ca", None)
    return ssl.create_default_context(cafile=ca_path) if ca_path else None


def api_connector(
    config: Config | GenericConfig | Any | None = None,
    *,
    ssl_context: ssl.SSLContext | None | object = _DEFAULT,
    **kwargs: Any,
) -> aiohttp.TCPConnector:
    """Create a fresh connector honoring the configured Chutes API CA."""
    context = api_ssl_context(config) if ssl_context is _DEFAULT else ssl_context
    if context is not None:
        kwargs["ssl"] = context
    return aiohttp.TCPConnector(**kwargs)


def api_session(
    config: Config | GenericConfig | Any | None = None,
    *,
    base_url: str | None | object = _DEFAULT,
    ssl_context: ssl.SSLContext | None | object = _DEFAULT,
    connector_kwargs: dict[str, Any] | None = None,
    **kwargs: Any,
) -> aiohttp.ClientSession:
    """Create a Chutes API session with one consistent private-CA policy."""
    generic = _generic_config(config)
    resolved_base_url = generic.api_base_url if base_url is _DEFAULT else base_url
    if socket_path():
        return RelaySession(base_url=resolved_base_url, **kwargs)
    if "connector" not in kwargs:
        kwargs["connector"] = api_connector(
            generic,
            ssl_context=ssl_context,
            **(connector_kwargs or {}),
        )
    if resolved_base_url is not None:
        kwargs["base_url"] = str(resolved_base_url).rstrip("/")
    return aiohttp.ClientSession(**kwargs)
