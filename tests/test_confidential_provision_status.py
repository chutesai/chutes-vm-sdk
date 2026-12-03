"""The SDK presents its provision token on every /provision/status read.

The guest publishes the placement identifiers only to a verified token (tokenless reads carry
the public fields only); a rejected tokened read is reported as a token problem and never
retried tokenless. The two payload shapes below are the guest agent's public and placement
status payloads.
"""

import json

import httpx
import pytest

import chutes.entrypoint.confidential as confidential

HOST_KEYS = [{"type": "ssh-ed25519", "public_key": "AAAAC3NzaC1lZDI1NTE5AAAAIHostKey"}]
PUBLIC_PAYLOAD = {
    "provisioned": True,
    "allow_reprovision": False,
    "server_id": "srv-1",
    "ssh_host_keys": HOST_KEYS,
    "wireguard": None,
    # The guest names the SSH-only gateway peer it enforces.
    "capabilities": ["gateway-peer/v1"],
}
TOKENED_PAYLOAD = {
    **PUBLIC_PAYLOAD,
    "placed_config_id": "cfg-1",
    "placement_generation": 1,
    "enrollment_generation": 1,
    "placement_binding": None,
}
TOKEN = "header.payload.signature"


def _claims(monkeypatch, claims):
    import jwt

    monkeypatch.setattr(jwt, "decode", lambda *_args, **_kwargs: claims)


def _install_transport(monkeypatch, handler):
    """Every httpx.Client the SDK opens (pinned ``verify=`` context and all) talks to ``handler``."""
    requests = []

    def _handle(request):
        requests.append(request)
        return handler(request)

    client = httpx.Client

    def pinned_client(*args, **kwargs):
        kwargs.pop("verify", None)
        return client(transport=httpx.MockTransport(_handle), **kwargs)

    monkeypatch.setattr(httpx, "Client", pinned_client)
    return requests


def _status_handler(request):
    """The guest: the public payload tokenless, the full payload for the bearer TOKEN."""
    assert request.url.path == "/provision/status"
    if request.headers.get("Authorization") == f"Bearer {TOKEN}":
        return httpx.Response(200, json=TOKENED_PAYLOAD)
    assert "Authorization" not in request.headers
    return httpx.Response(200, json=PUBLIC_PAYLOAD)


def test_status_reads_send_bearer_when_token_held(monkeypatch):
    _claims(monkeypatch, {"scope": "workload_owner", "config_id": "cfg-1"})
    requests = _install_transport(monkeypatch, _status_handler)
    keys = confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, TOKEN, None)
    assert keys == HOST_KEYS
    assert [r.headers.get("Authorization") for r in requests] == [f"Bearer {TOKEN}"]


def test_reduced_tokenless_then_tokened_full_payload_yields_host_keys(monkeypatch):
    """The tokenless probe (no token held) yields the host keys from the reduced payload; with
    a token the guest's full payload passes the placement comparison."""
    requests = _install_transport(monkeypatch, _status_handler)
    assert confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, None, None) == HOST_KEYS
    assert [r.headers.get("Authorization") for r in requests] == [None]
    _claims(monkeypatch, {"scope": "workload_owner", "config_id": "cfg-1", "placement_generation": 1})
    requests.clear()
    assert confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, TOKEN, None) == HOST_KEYS
    assert requests[0].headers["Authorization"] == f"Bearer {TOKEN}"


def test_no_token_reads_stay_tokenless(monkeypatch):
    requests = _install_transport(monkeypatch, _status_handler)
    confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, None, None)
    assert all("Authorization" not in r.headers for r in requests)


def test_tokened_status_401_raises_and_never_retries_tokenless(monkeypatch):
    _claims(monkeypatch, {"scope": "workload_owner", "config_id": "cfg-1"})

    def refuse(request):
        return httpx.Response(401, json={"detail": "provisioning token predates workload placement"})

    requests = _install_transport(monkeypatch, refuse)
    with pytest.raises(RuntimeError, match="provision status 401") as refused:
        confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, TOKEN, None)
    assert "predates workload placement" in str(refused.value)
    assert "did not accept this connection token" in str(refused.value)
    # Exactly one request: no tokenless retry, no /provision.
    assert len(requests) == 1 and requests[0].headers["Authorization"] == f"Bearer {TOKEN}"


def test_provision_post_then_status_reread_presents_the_token(monkeypatch):
    """The one-shot 409 path re-reads status with the token so the comparison still sees the
    placement identifiers."""
    _claims(monkeypatch, {"scope": "workload_owner", "config_id": "cfg-1"})
    unprovisioned = {**TOKENED_PAYLOAD, "provisioned": False}

    def handler(request):
        if request.url.path == "/provision":
            assert request.headers["Authorization"] == f"Bearer {TOKEN}"
            return httpx.Response(409, json={"detail": "already provisioned"})
        assert request.headers.get("Authorization") == f"Bearer {TOKEN}"
        return httpx.Response(200, json=unprovisioned)

    requests = _install_transport(monkeypatch, handler)
    assert confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, TOKEN, "ssh-ed25519 AAAA u") == HOST_KEYS
    assert [r.url.path for r in requests] == ["/provision/status", "/provision", "/provision/status"]
    assert all(r.headers.get("Authorization") == f"Bearer {TOKEN}" for r in requests)


def test_idle_path_guest_ops_token_accepts_null_placement_payload(monkeypatch):
    """The idle guest-login path: a guest_ops token, the guest answers the full payload with the
    four placement keys null; the host keys are returned and no 'placement changed' is raised."""
    _claims(monkeypatch, {"scope": "guest_ops", "ops_id": "ops-1"})
    idle = {**PUBLIC_PAYLOAD, "provisioned": False, "placed_config_id": None, "placement_generation": None,
            "enrollment_generation": None, "placement_binding": None}
    requests = _install_transport(monkeypatch, lambda request: httpx.Response(200, json=idle))
    assert confidential._provision_and_get_host_keys(object(), "10.0.0.2", 8444, TOKEN, None) == HOST_KEYS
    assert requests[0].headers["Authorization"] == f"Bearer {TOKEN}"


def test_wireguard_status_read_presents_the_token_and_tolerates_failure(monkeypatch):
    """The WireGuard-only read keeps tolerating a non-200 (no host keys) but sends the bearer."""
    _claims(monkeypatch, {"scope": "workload_owner", "config_id": "cfg-1"})
    seen = []

    def handler(request):
        seen.append((request.url.path, request.headers.get("Authorization")))
        if request.url.path == "/wg/peer":
            return httpx.Response(200, json={"server_pubkey": "S", "listen_port": 51820,
                                             "overlay_client_ip": "10.66.0.2", "overlay_cidr": "10.66.0.0/24"})
        return httpx.Response(503, json={"detail": "not ready"})

    _install_transport(monkeypatch, handler)
    monkeypatch.setattr(confidential, "_wg_genkey", lambda: ("priv", "pub"))
    monkeypatch.setattr(confidential, "_wg_conf_dir", lambda: __import__("pathlib").Path("/nonexistent"))
    source = __import__("inspect").getsource(confidential)
    assert "status_resp = _provision_status(client, base, token)" in source
    # Drive only the status read the way the tunnel bring-up does.
    with httpx.Client() as client:
        resp = confidential._provision_status(client, "https://h:8444", TOKEN)
    assert resp.status_code == 503
    assert seen == [("/provision/status", f"Bearer {TOKEN}")]
    assert json.loads(resp.text)["detail"] == "not ready"
