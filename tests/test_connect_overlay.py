"""``chutes connect --overlay ssh`` and ``--refresh``: an SSH-only connection requires the attested
guest to name ``gateway-peer/v1`` and answer ``overlay: ssh`` before any tunnel; ``--refresh``
re-presents the existing peer with a fresh token. End to end with the website, verifier and guest
stubbed."""

import json

import httpx
import pytest

import chutes.entrypoint.confidential as c
import chutes.entrypoint.website_auth as auth
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    WG_SERVER_KEY,
    Site,
    attest_fixture,
)
from test_connect_profile_ssh_key import PEER, STATUS, Guest

CONF = f"""[Interface]
PrivateKey = client-priv-existing
Address = 10.66.0.7/32
MTU = 1200

[Peer]
PublicKey = {WG_SERVER_KEY}
Endpoint = 198.51.100.7:51820
AllowedIPs = 10.66.0.0/24
PersistentKeepalive = 25
"""


class OverlayGuest(Guest):
    """A guest that enforces the SSH-only peer (``capable``) and grants it (``grants``)."""

    def __init__(self, site, *, capable=True, grants=True, client_ip="10.66.0.2", **kwargs):
        super().__init__(site, provisioned=True, **kwargs)
        self.capable, self.grants, self.client_ip = capable, grants, client_ip
        self.peers = []

    def status(self):
        body = super().status()
        if self.capable:
            body["capabilities"] = ["gateway-peer/v1"]
        return body

    def __call__(self, request):
        if request.url.path == "/wg/peer":
            self.peers.append(json.loads(request.content)["client_pubkey"])
            body = {
                "server_pubkey": WG_SERVER_KEY,
                "listen_port": 51820,
                "overlay_server_ip": "10.66.0.1",
                "overlay_client_ip": self.client_ip,
                "overlay_cidr": "10.66.0.0/24",
            }
            if self.grants:
                body["overlay"] = "ssh"
            return httpx.Response(200, json=body)
        return super().__call__(request)


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    site = Site(monkeypatch, tmp_path, attest)
    broker = auth._request

    def echoing(profile, operation, body, token=None):
        # The website relays the validator's answer, which echoes the SSH-only overlay it minted.
        answer = broker(profile, operation, body, token)
        if operation == "connect" and body.get("overlay") and site.echo_overlay:
            answer = {**answer, "connection": {**answer["connection"], "overlay": body["overlay"]}}
        return answer

    site.echo_overlay = True
    monkeypatch.setattr(auth, "_request", echoing)
    return site


def connect_bodies(site):
    return [body for operation, body in site.broker_calls if operation == "connect"]


def test_an_ssh_only_peer_is_asked_for_and_granted(site, tmp_path):
    guest = OverlayGuest(site)
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code == 0, outcome.output
    assert connect_bodies(site)[-1]["overlay"] == "ssh"
    assert guest.peers == ["client-pub"] and PEER in site.requests
    # The status was read before the peer, on the attested channel.
    assert site.requests.index(STATUS) < site.requests.index(PEER)
    assert (tmp_path / "chutes0.conf").exists()



def test_the_ssh_only_peer_lists_no_application_port(site, tmp_path):
    """Under --overlay ssh the summary lists none of the job's application ports, which the
    SSH-only peer cannot reach, and says so."""
    OverlayGuest(site)
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code == 0, outcome.output
    assert "Application (" not in outcome.output
    assert "Application ports: not reachable over the SSH-only peer" in outcome.output
    assert "SSH: " in outcome.output

def test_a_guest_that_does_not_enforce_it_is_refused_before_the_peer(site, tmp_path):
    guest = OverlayGuest(site, capable=False)
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code == 1, outcome.output
    assert "does not enforce the SSH-only peer" in " ".join(outcome.output.split())
    assert guest.peers == [] and PEER not in site.requests
    assert not (tmp_path / "chutes0.conf").exists()


def test_a_guest_that_does_not_grant_it_is_refused_before_the_tunnel(site, tmp_path, monkeypatch):
    OverlayGuest(site, grants=False)
    calls = []
    monkeypatch.setattr(c, "_wgquick", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(c, "wgquick_look", lambda *args: False)
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code == 1, outcome.output
    assert "did not grant an SSH-only" in outcome.output
    assert calls == [] and not (tmp_path / "chutes0.conf").exists()


def test_a_website_that_did_not_grant_it_is_refused_before_the_machine(site):
    guest = OverlayGuest(site)
    site.echo_overlay = False
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh")
    assert outcome.exit_code != 0
    assert "did not grant an SSH-only (ssh) connection" in outcome.output + str(outcome.stderr_bytes or b"")
    assert guest.peers == []


def test_without_the_flag_nothing_changes(site):
    guest = OverlayGuest(site, capable=False, grants=False)
    outcome = site.run("connect", "--no-key-push")
    assert outcome.exit_code == 0, outcome.output
    assert "overlay" not in connect_bodies(site)[-1]
    assert guest.peers == ["client-pub"]


def test_an_unknown_overlay_is_refused(site):
    OverlayGuest(site)
    outcome = site.run("connect", "--no-key-push", "--overlay", "all")
    assert outcome.exit_code != 0
    assert connect_bodies(site) == [] and "--overlay takes ssh" in outcome.output


def test_refresh_re_presents_the_existing_peer_without_touching_the_tunnel(site, tmp_path, monkeypatch):
    (tmp_path / "chutes0.conf").write_text(CONF)
    guest = OverlayGuest(site, client_ip="10.66.0.7")
    calls, derived = [], []
    monkeypatch.setattr(c, "_wgquick", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(c, "wgquick_look", lambda *args: False)
    monkeypatch.setattr(c, "_wg_genkey", lambda: pytest.fail("refresh made a new key"))
    monkeypatch.setattr(c, "_wg_pubkey", lambda private: derived.append(private) or "existing-pub")
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh", "--refresh")
    assert outcome.exit_code == 0, outcome.output
    assert derived == ["client-priv-existing"] and guest.peers == ["existing-pub"]
    assert calls == [] and (tmp_path / "chutes0.conf").read_text() == CONF
    assert not (tmp_path / "chutes0.known_hosts").exists()
    assert "Peer refreshed: 10.66.0.7 -> 10.66.0.1" in outcome.output
    # The machine was checked again with fresh evidence.
    assert "evidence" in site.operations()


def test_a_refresh_answered_with_another_peer_is_refused(site, tmp_path, monkeypatch):
    (tmp_path / "chutes0.conf").write_text(CONF)
    OverlayGuest(site, client_ip="10.66.0.9")
    monkeypatch.setattr(c, "_wg_pubkey", lambda private: "existing-pub")
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh", "--refresh")
    assert outcome.exit_code == 1, outcome.output
    assert "another peer or key" in " ".join(outcome.output.split())


def test_refresh_needs_the_tunnel_file(site, tmp_path):
    OverlayGuest(site)
    outcome = site.run("connect", "--no-key-push", "--overlay", "ssh", "--refresh")
    assert outcome.exit_code == 1
    assert "--refresh needs this client's tunnel file" in " ".join(outcome.output.split())
    assert PEER not in site.requests
