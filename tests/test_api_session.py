from types import SimpleNamespace
from unittest.mock import patch

from chutes.util import api


def _config(api_ca="/private/validator-ca.pem"):
    return SimpleNamespace(
        generic=SimpleNamespace(
            api_base_url="https://validator.test/",
            api_ca=api_ca,
        )
    )


def test_api_ssl_context_loads_configured_private_ca():
    context = object()
    with patch.object(
        api.ssl,
        "create_default_context",
        return_value=context,
    ) as create_context:
        assert api.api_ssl_context(_config()) is context

    create_context.assert_called_once_with(cafile="/private/validator-ca.pem")


def test_api_session_centralizes_base_url_and_connector():
    connector = object()
    session = object()
    config = _config()
    with (
        patch.object(api, "api_connector", return_value=connector) as make_connector,
        patch.object(
            api.aiohttp,
            "ClientSession",
            return_value=session,
        ) as make_session,
    ):
        assert api.api_session(config, raise_for_status=True) is session

    make_connector.assert_called_once_with(
        config.generic,
        ssl_context=api._DEFAULT,
    )
    make_session.assert_called_once_with(
        raise_for_status=True,
        connector=connector,
        base_url="https://validator.test",
    )


def test_api_session_can_use_pinned_mtls_context_without_configured_ca():
    context = object()
    connector = object()
    with (
        patch.object(api, "api_connector", return_value=connector) as make_connector,
        patch.object(api.aiohttp, "ClientSession", return_value=object()),
    ):
        api.api_session(
            _config(api_ca=None),
            base_url=None,
            ssl_context=context,
        )

    make_connector.assert_called_once_with(
        _config(api_ca=None).generic,
        ssl_context=context,
    )
