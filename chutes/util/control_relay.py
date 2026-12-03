"""Managed workload transport over the measured per-placement Unix relay.

The relay selects upstream authorities. Workloads name only API operations or a
validator-discovered storage server ID; no URL/CONNECT forwarding is supported.
"""
import os
import re
from urllib.parse import urlsplit, urlunsplit

import aiohttp


def socket_path():
    path = os.environ.get("CHUTES_CONTROL_SOCKET")
    if path is not None and path != "/run/chutes-control/control.sock":
        raise RuntimeError("managed control socket path is not canonical")
    return path


class RelaySession:
    def __init__(self, *, base_url=None, peer_id=None, **kwargs):
        path = socket_path()
        if not path:
            raise RuntimeError("managed placement relay is unavailable")
        if peer_id is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", peer_id):
            raise RuntimeError("storage peer has no canonical validator identity")
        # The supplied TCP connector has not opened connections yet; it must not
        # enter this session. Callers avoid building one in relay mode.
        kwargs.pop("connector", None)
        self._base = str(base_url or os.environ.get("CHUTES_MANAGED_CONTROL_URL") or "").rstrip("/")
        self._peer_id = peer_id
        self._session = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=path), **kwargs)

    def request(self, method, url, **kwargs):
        parsed = urlsplit(str(url))
        if parsed.username or parsed.password or parsed.fragment:
            raise ValueError("invalid control operation URL")
        if self._peer_id is None and parsed.netloc:
            origins = {urlsplit(value).netloc for value in (
                self._base, os.environ.get("CHUTES_MANAGED_CONTROL_URL", ""),
                os.environ.get("CHUTES_API_URL", "")) if value}
            if parsed.netloc not in origins:
                raise ValueError("control request authority differs from measured routing")
        prefix = f"/peer/{self._peer_id}" if self._peer_id else ""
        path = parsed.path
        if not path.startswith("/"):
            path = "/" + path
        kwargs.pop("ssl", None)
        kwargs["allow_redirects"] = False
        target = urlunsplit(("http", "chutes-control", prefix + path, parsed.query, ""))
        return self._session.request(method, target, **kwargs)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def put(self, url, **kwargs):
        return self.request("PUT", url, **kwargs)

    def delete(self, url, **kwargs):
        return self.request("DELETE", url, **kwargs)

    def patch(self, url, **kwargs):
        return self.request("PATCH", url, **kwargs)

    @property
    def closed(self):
        return self._session.closed

    async def close(self):
        await self._session.close()

    async def __aenter__(self):
        await self._session.__aenter__()
        return self

    async def __aexit__(self, *args):
        return await self._session.__aexit__(*args)


def peer_session(peer, *, ssl_context):
    if socket_path():
        return RelaySession(peer_id=peer["server_id"])
    return aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_context))
