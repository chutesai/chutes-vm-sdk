"""Signing with a Bittensor hotkey (btauth/1, ``chutes.vms_gamma``): the payload equals the golden
vectors byte for byte, the signatures verify, the body and query are signed exactly as sent, every
attempt is signed again, the hotkey file is checked without its secret ever showing, and ``vms auth
gamma``, ``status``, ``logout``, the precedence of credentials and the CLI brokers' calls, against
the mock of ``/api/v1`` (``vms_api_support``), which checks each signature as the site does."""

from __future__ import annotations

import json
import os
import stat

import pytest
from typer.testing import CliRunner

from chutes import cli, cli_contract, vms_api, vms_gamma
from chutes.entrypoint import vms_containers
from chutes.entrypoint import website_auth as auth
from vms_api_support import (
    GAMMA_HOTKEY, GAMMA_SEED, KEY, OTHER_RECEIVER, RECEIVER, USER, VECTORS, WHOAMI_RECEIVER, ApiV1,
    Refusal, Response, btauth_payload, gamma_keyfile,
)


keyfile = gamma_keyfile


@pytest.fixture
def wallets(tmp_path):
    root = tmp_path / "wallets"
    keyfile(root)
    return root


@pytest.fixture
def api(monkeypatch, tmp_path, wallets):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "trust"))
    for name in (vms_api.KEY_ENV, vms_gamma.WALLET_ENV, vms_gamma.HOTKEY_ENV, vms_gamma.WALLET_PATH_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vms_api, "_owners", {})
    monkeypatch.setattr(vms_api, "_documents", {})
    monkeypatch.setattr(vms_gamma, "_signers", {})
    monkeypatch.setattr(vms_gamma, "_receivers", {})
    for module in (vms_containers, vms_api, auth):
        if hasattr(module, "_sleep"):
            monkeypatch.setattr(module, "_sleep", lambda seconds: None)
    return ApiV1(gamma={GAMMA_HOTKEY: True}).install(monkeypatch)


def use_env(monkeypatch, wallets, wallet="ci-wallet", hotkey="ci-hotkey"):
    monkeypatch.setenv(vms_gamma.WALLET_ENV, wallet)
    monkeypatch.setenv(vms_gamma.HOTKEY_ENV, hotkey)
    monkeypatch.setenv(vms_gamma.WALLET_PATH_ENV, str(wallets))


def run(*arguments):
    return CliRunner().invoke(cli.app, list(arguments))


def document(outcome):
    lines = outcome.stdout.splitlines()
    assert outcome.exit_code == 0, outcome.output
    return json.loads(lines[-1])


def error(outcome):
    return json.loads(outcome.stderr.splitlines()[-1])["error"]


SEED_TEXT = GAMMA_SEED.removeprefix("0x")


def assert_no_secret(*texts):
    for text in texts:
        assert SEED_TEXT not in text.lower() and SEED_TEXT[:16] not in text.lower()


# --- the payload and the signature ----------------------------------------------------------------


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_the_payload_is_each_golden_vectors_byte_for_byte(case):
    body = bytes.fromhex(case["body_hex"])
    hotkey, receiver = case["headers"]["X-Bittensor-Hotkey"], case["headers"]["X-Bittensor-Receiver"]
    payload = vms_gamma.build_payload(
        scheme=case["scheme"], method=case["method"], target=case["target"], body=body,
        nonce=int(case["nonce"]), hotkey=hotkey, receiver=receiver,
    )
    assert payload == case["payload"].encode()
    if case["scheme"] == "sr25519":
        assert payload == btauth_payload(case["method"], case["target"], body, case["nonce"], hotkey, receiver)


@pytest.mark.parametrize("case", [c for c in VECTORS["cases"] if c["scheme"] == "sr25519"], ids=lambda c: c["name"])
def test_this_clients_headers_are_the_vectors_and_its_signature_verifies(wallets, case, monkeypatch):
    monkeypatch.setattr(vms_gamma, "_signers", {})
    from bittensor_wallet import Keypair

    signer = vms_gamma.load_signer("ci-wallet", "ci-hotkey", str(wallets))
    assert signer.ss58 == VECTORS["sender_ss58"]
    headers = signer.headers(case["method"], case["target"], bytes.fromhex(case["body_hex"]),
                             VECTORS["receiver_ss58"], nonce=int(case["nonce"]))
    signature = bytes.fromhex(headers.pop("X-Bittensor-Signature").removeprefix("0x"))
    expected = dict(case["headers"])
    vector_signature = bytes.fromhex(expected.pop("X-Bittensor-Signature").removeprefix("0x"))
    assert headers == expected
    verifier = Keypair(ss58_address=signer.ss58)
    assert verifier.verify(case["payload"].encode(), signature)
    # The vector's own signature (made by the bittensor SDK) verifies too.
    assert verifier.verify(case["payload"].encode(), vector_signature)
    # For another receiver it is not this signature.
    other = case["payload"].replace(VECTORS["receiver_ss58"], VECTORS["other_receiver_ss58"]).encode()
    assert not verifier.verify(other, signature)


def test_every_signature_has_a_fresh_nonce(wallets):
    signer = vms_gamma.load_signer("ci-wallet", "ci-hotkey", str(wallets))
    nonces = {signer.headers("GET", "/api/v1/whoami", b"", RECEIVER)["X-Bittensor-Nonce"] for _ in range(20)}
    assert len(nonces) == 20
    assert "seed" not in repr(signer).lower() and SEED_TEXT not in repr(signer).lower()


def test_the_whoami_is_the_hotkeys_own_users_me_for_api_chutes_ai(wallets):
    from bittensor_wallet import Keypair

    signer = vms_gamma.load_signer("ci-wallet", "ci-hotkey", str(wallets))
    headers = signer.headers("POST", "/api/v1/containers", b"{}", RECEIVER, whoami=WHOAMI_RECEIVER)
    assert headers["X-Gamma-Whoami-Receiver"] == WHOAMI_RECEIVER
    nonce = int(headers["X-Gamma-Whoami-Nonce"])
    payload = btauth_payload("GET", "/users/me", b"", nonce, signer.ss58, WHOAMI_RECEIVER)
    signature = bytes.fromhex(headers["X-Gamma-Whoami-Signature"].removeprefix("0x"))
    verifier = Keypair(ss58_address=signer.ss58)
    assert verifier.verify(payload, signature)
    # For that one read at api.chutes.ai only: not the request's, not for the site's receiver.
    request = btauth_payload("POST", "/api/v1/containers", b"{}", nonce, signer.ss58, RECEIVER)
    assert not verifier.verify(request, signature)
    site = btauth_payload("GET", "/users/me", b"", nonce, signer.ss58, RECEIVER)
    assert not verifier.verify(site, signature)
    # Never for the site's own receiver; and none without a whoami receiver.
    with pytest.raises(ValueError):
        signer.headers("GET", "/api/v1/whoami", b"", RECEIVER, whoami=RECEIVER)
    assert "X-Gamma-Whoami-Signature" not in signer.headers("GET", "/api/v1/whoami", b"", RECEIVER)
    # Each attempt's whoami has a fresh nonce too.
    nonces = {
        signer.headers("GET", "/api/v1/whoami", b"", RECEIVER, whoami=WHOAMI_RECEIVER)["X-Gamma-Whoami-Nonce"]
        for _ in range(20)
    }
    assert len(nonces) == 20


@pytest.mark.parametrize(
    "change",
    [
        {"receiver": OTHER_RECEIVER},
        {"receiver": RECEIVER},
        {"url": "https://api.chutes.ai/users/me/keys"},
        {"method": "POST"},
        {"headers": {"receiver": "X-Other"}},
        "not a description",
    ],
    ids=["not-a-publisher", "the-sites-receiver", "another-url", "another-method", "other-headers", "junk"],
)
def test_a_whoami_the_client_would_not_sign_stops_before_anything_is_signed(api, wallets, monkeypatch, change):
    original = api.handle

    def described(method, url, body, params, headers, data=None):
        answer = original(method, url, body, params, headers, data)
        if url.endswith("/api/v1/gamma"):
            site = json.loads(answer._raw)
            whoami = change if isinstance(change, str) else {**site["whoami"], **change}
            answer = Response(200, {**site, "whoami": whoami})
        return answer

    monkeypatch.setattr(api, "handle", described)
    outcome = run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
                  "--wallet-path", str(wallets), "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_PLATFORM
    assert error(outcome)["code"] == "gamma_discovery_invalid"
    assert api.signed == [] and not vms_gamma.config_path("vms").exists()


def test_a_config_saved_without_a_whoami_receiver_reads_the_sites(api, wallets):
    assert run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
               "--wallet-path", str(wallets), "--profile", "vms", "--json").exit_code == 0
    path = vms_gamma.config_path("vms")
    saved = json.loads(path.read_text())
    del saved["whoami"]
    path.write_text(json.dumps(saved))
    os.chmod(path, 0o600)
    vms_gamma.forget()
    api.whoamis.clear()
    assert document(run("whoami", "--profile", "vms", "--json"))["credential"] == "gamma"
    assert [receiver for receiver, _ in api.whoamis] == [WHOAMI_RECEIVER]


# --- the hotkey file ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"missing": True}, "gamma_wallet_not_found"),
        ({"raw": b"$NACL" + b"\x00" * 64}, "gamma_hotkey_unsupported"),
        ({"raw": b"not json at all"}, "gamma_hotkey_unsupported"),
        ({"cryptoType": 4}, "gamma_hotkey_unsupported"),
        ({"cryptoType": 0}, "gamma_hotkey_unsupported"),
        ({"secretSeed": None}, "gamma_hotkey_unsupported"),
        ({"secretSeed": "0x1234"}, "gamma_hotkey_unsupported"),
        ({"ss58Address": VECTORS["other_receiver_ss58"]}, "gamma_hotkey_unsupported"),
    ],
    ids=["missing", "encrypted", "not-json", "hashed", "ed25519", "no-seed", "short-seed", "other-address"],
)
def test_a_hotkey_file_this_client_cant_use_is_exit_3_without_its_secret(tmp_path, monkeypatch, change, code):
    monkeypatch.setattr(vms_gamma, "_signers", {})
    root = tmp_path / "wallets"
    change = dict(change)
    if change.get("missing"):
        (root / "w" / "hotkeys").mkdir(parents=True)
    elif "raw" in change:
        path = root / "w" / "hotkeys" / "h"
        path.parent.mkdir(parents=True)
        path.write_bytes(change["raw"])
    else:
        fields = {"seed": GAMMA_SEED, "address": GAMMA_HOTKEY}
        if "secretSeed" in change:
            fields["seed"] = change.pop("secretSeed")
        if "ss58Address" in change:
            fields["address"] = change.pop("ss58Address")
        keyfile(root, "w", "h", **fields, **change)
    with pytest.raises(cli_contract.CliError) as raised:
        vms_gamma.load_signer("w", "h", str(root))
    assert raised.value.code == code and raised.value.exit_code == cli_contract.EXIT_AUTH
    assert_no_secret(str(raised.value), raised.value.hint or "")


@pytest.mark.parametrize("name", ["../w", "w/x", "..", ".", "", "a" * 65])
def test_a_wallet_name_is_one_path_segment(tmp_path, name):
    with pytest.raises(cli_contract.CliError) as raised:
        vms_gamma.load_signer(name, "h", str(tmp_path))
    assert raised.value.exit_code == cli_contract.EXIT_USAGE


# --- vms auth gamma ----------------------------------------------------------------------------------


def test_auth_gamma_checks_the_hotkey_and_saves_where_it_is_not_the_key(api, wallets):
    outcome = run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
                  "--wallet-path", str(wallets), "--profile", "vms", "--json")
    result = document(outcome)
    assert result["kind"] == "gamma" and result["id"] == GAMMA_HOTKEY
    assert result["user_id"] == USER and result["credential"] == "gamma" and "gamma_only" not in result
    assert result["receiver"] == RECEIVER and result["wallet"] == "ci-wallet" and result["hotkey_name"] == "ci-hotkey"
    # The receiver is read without a credential; whoami is signed, with no Authorization.
    assert api.calls()[:2] == [("GET", "/api/v1/gamma"), ("GET", "/api/v1/whoami")]
    (discovery,) = api.headers("/api/v1/gamma")
    assert "Authorization" not in discovery and "X-Bittensor-Signature" not in discovery
    (whoami,) = api.headers("/api/v1/whoami")
    assert "Authorization" not in whoami and whoami["X-Bittensor-Hotkey"] == GAMMA_HOTKEY
    assert api.signed == [("GET", "/api/v1/whoami", b"", int(whoami["X-Bittensor-Nonce"]))]
    # With the hotkey's own GET https://api.chutes.ai/users/me, for api.chutes.ai's receiver.
    assert api.whoamis == [(WHOAMI_RECEIVER, int(whoami["X-Gamma-Whoami-Nonce"]))]
    path = vms_gamma.config_path("vms")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    saved = json.loads(path.read_text())
    assert saved == {"schema": "chutes.vms-gamma.v1", "profile": "vms", "wallet": "ci-wallet",
                     "hotkey": "ci-hotkey", "path": str(wallets), "ss58": GAMMA_HOTKEY, "receiver": RECEIVER,
                     "whoami": WHOAMI_RECEIVER}
    assert_no_secret(path.read_text(), outcome.stdout, outcome.stderr)
    # The saved hotkey signs the next command.
    result = document(run("whoami", "--profile", "vms", "--json"))
    assert result["credential"] == "gamma" and result["gamma"] == {"hotkey": GAMMA_HOTKEY}
    assert result["key"] is None
    assert "Authorization" not in api.headers("/api/v1/whoami")[-1]


def test_an_unfunded_hotkey_is_exit_7_and_nothing_is_saved(api, wallets):
    api.gamma = {}
    outcome = run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
                  "--wallet-path", str(wallets), "--profile", "vms", "--json")
    assert outcome.exit_code == cli_contract.EXIT_FUNDS
    failure = error(outcome)
    assert failure["code"] == "insufficient_balance" and failure["http_status"] == 402
    assert "gamma" in failure["hint"]
    assert not vms_gamma.config_path("vms").exists()


def test_a_site_without_hotkey_signatures_is_exit_3(api, wallets, monkeypatch):
    original = api.handle

    def handle(method, url, body, params, headers, data=None):
        if url.endswith("/api/v1/gamma"):
            return Response(404, {"error": {"code": "not_found", "message": "Not Found", "retryable": False,
                                            "request_id": "v1-x"}}, {"X-Compute-Problem": "not_found"})
        return original(method, url, body, params, headers, data)

    monkeypatch.setattr(api, "handle", handle)
    outcome = run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
                  "--wallet-path", str(wallets), "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_not_enabled"


def test_a_missing_hotkey_file_is_exit_3_before_anything_is_sent(api, tmp_path):
    outcome = run("auth", "gamma", "--wallet", "nobody", "--hotkey", "none",
                  "--wallet-path", str(tmp_path / "empty"), "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_wallet_not_found"
    assert api.requests == []


# --- every request signed exactly as sent ----------------------------------------------------------


def test_the_body_and_query_are_signed_exactly_as_sent(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    vms_api.request("vms", "GET", "/containers", params={"label": ["team=ml", "env prod&x"], "runtime": None})
    method, target, raw, _ = api.signed[-1]
    assert method == "GET" and raw == b""
    assert target == "/api/v1/containers?label=team%3Dml&label=env+prod%26x"
    outcome = run("ssh-key", "add", "laptop", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    method, target, raw, _ = api.signed[-1]
    assert (method, target) == ("POST", "/api/v1/ssh-keys")
    (body,) = api.bodies("/api/v1/ssh-keys")
    assert raw == json.dumps(body, separators=(",", ":")).encode()
    (headers,) = api.headers("/api/v1/ssh-keys")
    assert headers["Content-Type"] == "application/json" and "Authorization" not in headers


def test_every_attempt_is_signed_again(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    monkeypatch.setenv("CHUTES_VMS_RETRY_WAIT", "60")
    from chutes.util import rate_limit

    monkeypatch.setattr(rate_limit, "_sleep", lambda seconds: None)
    api.answers.append(("POST", "/api/v1/ssh-keys", Refusal(429, "gamma_rate_limited", "Too many.", {"Retry-After": "1"})))
    outcome = run("ssh-key", "add", "laptop", "--profile", "vms", "--json")
    assert outcome.exit_code == 0, outcome.output
    posts = [item for item in api.signed if item[:2] == ("POST", "/api/v1/ssh-keys")]
    assert len(posts) == 2 and posts[0][2] == posts[1][2] and posts[0][3] != posts[1][3]
    first, second = api.headers("/api/v1/ssh-keys")
    assert first["Idempotency-Key"] == second["Idempotency-Key"]
    assert first["X-Bittensor-Signature"] != second["X-Bittensor-Signature"]


def test_a_replayed_signature_is_refused_by_the_site(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    vms_api.request("vms", "GET", "/whoami")
    (headers,) = api.headers("/api/v1/whoami")
    replay = api.handle("GET", "https://vms.chutes.ai/api/v1/whoami", None, {}, dict(headers))
    assert replay.status_code == 401 and json.loads(replay._raw)["error"]["code"] == "gamma_replayed"
    refusal = vms_api.error_from(401, replay.headers, json.loads(replay._raw), method="GET", path="/whoami")
    assert refusal.exit_code == cli_contract.EXIT_AUTH


def test_a_changed_receiver_is_never_taken_silently(api, wallets):
    assert run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
               "--wallet-path", str(wallets), "--profile", "vms", "--json").exit_code == 0
    vms_gamma.forget()
    api.receiver = OTHER_RECEIVER
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_receiver"
    receivers = [headers["X-Bittensor-Receiver"] for headers in api.headers("/api/v1/whoami")]
    assert receivers[-1] == RECEIVER
    assert json.loads(vms_gamma.config_path("vms").read_text())["receiver"] == RECEIVER
    # Signing in again reads the site's receiver, and saves it.
    assert run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
               "--wallet-path", str(wallets), "--profile", "vms", "--json").exit_code == 0
    assert json.loads(vms_gamma.config_path("vms").read_text())["receiver"] == OTHER_RECEIVER


def test_a_receiver_that_is_an_api_chutes_ai_publisher_is_refused(api, wallets, monkeypatch):
    monkeypatch.setattr(vms_gamma, "production_publishers", lambda: frozenset({RECEIVER}))
    outcome = run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
                  "--wallet-path", str(wallets), "--profile", "vms", "--json")
    assert outcome.exit_code == 12 and error(outcome)["code"] == "gamma_discovery_invalid"
    assert ("GET", "/api/v1/whoami") not in api.calls()
    assert not vms_gamma.config_path("vms").exists()


def test_an_unreadable_services_document_refuses_rather_than_trusts(monkeypatch):
    import requests

    class Down:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, *args, **kwargs):
            raise requests.ConnectionError("down")

    monkeypatch.setattr(vms_gamma, "_publishers", {})
    monkeypatch.setattr(requests, "Session", Down)
    with pytest.raises(cli_contract.CliError) as refused:
        vms_gamma.production_publishers()
    assert refused.value.code == "gamma_discovery_invalid"


@pytest.mark.parametrize("code", ["gamma_signature_invalid", "gamma_stale", "gamma_protected", "gamma_replayed"])
def test_a_refused_signature_is_exit_3(api, wallets, monkeypatch, code):
    use_env(monkeypatch, wallets)
    api.answers.append(("GET", "/api/v1/whoami", Refusal(401, code, "refused")))
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == code


def test_unavailable_is_exit_12_and_rate_limited_exit_11(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    monkeypatch.setenv("CHUTES_VMS_RETRY_WAIT", "0")
    api.answers.append(("GET", "/api/v1/whoami", Refusal(503, "gamma_unavailable", "later")))
    assert run("whoami", "--profile", "vms", "--json").exit_code == 12
    api.answers.append(("GET", "/api/v1/whoami", Refusal(429, "gamma_rate_limited", "later")))
    assert run("whoami", "--profile", "vms", "--json").exit_code == 11


# --- which credential ------------------------------------------------------------------------------------


def test_a_key_in_the_environment_comes_before_a_hotkey(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    monkeypatch.setenv(vms_api.KEY_ENV, KEY)
    assert document(run("whoami", "--profile", "vms", "--json"))["credential"] == "api_key"
    assert api.headers("/api/v1/whoami")[-1]["Authorization"] == "Bearer " + KEY
    assert api.signed == []


def test_a_hotkey_comes_before_a_saved_key(api, wallets, monkeypatch):
    vms_api.write_key_file("vms", KEY, {"label": "x", "scopes": ["compute"], "expires_at": "2099-01-01T00:00:00Z"},
                           USER, "agent-test")
    use_env(monkeypatch, wallets)
    assert document(run("whoami", "--json"))["credential"] == "gamma"
    monkeypatch.delenv(vms_gamma.WALLET_ENV)
    monkeypatch.delenv(vms_gamma.HOTKEY_ENV)
    assert document(run("whoami", "--profile", "vms", "--json"))["credential"] == "api_key"


def test_a_half_named_or_broken_hotkey_stops_the_command(api, wallets, monkeypatch):
    monkeypatch.setenv(vms_gamma.WALLET_ENV, "ci-wallet")
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_config_invalid"
    use_env(monkeypatch, wallets, hotkey="missing")
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_wallet_not_found"
    assert api.requests == []


def test_a_saved_config_another_user_could_change_is_refused(api, wallets):
    assert run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
               "--wallet-path", str(wallets), "--profile", "vms", "--json").exit_code == 0
    os.chmod(vms_gamma.config_path("vms"), 0o644)
    outcome = run("whoami", "--profile", "vms", "--json")
    assert outcome.exit_code == 3 and error(outcome)["code"] == "gamma_config_invalid"


def test_status_and_logout(api, wallets):
    assert run("auth", "gamma", "--wallet", "ci-wallet", "--hotkey", "ci-hotkey",
               "--wallet-path", str(wallets), "--profile", "vms", "--json").exit_code == 0
    result = document(run("auth", "status", "--profile", "vms", "--json"))
    assert result["kind"] == "auth_status" and result["credential"] == "gamma" and result["hotkey"] == GAMMA_HOTKEY
    assert result["user_id"] == USER and "gamma_only" not in result
    before = (wallets / "ci-wallet" / "hotkeys" / "ci-hotkey").read_bytes()
    result = document(run("auth", "logout", "--profile", "vms", "--json"))
    assert result["credentials"] == [{"kind": "gamma", "id": GAMMA_HOTKEY}]
    assert not vms_gamma.config_path("vms").exists()
    assert (wallets / "ci-wallet" / "hotkeys" / "ci-hotkey").read_bytes() == before
    # Nothing was revoked at the site: a hotkey has no key there.
    assert ("DELETE", "/api/v1/keys/current") not in api.calls()


# --- the CLI brokers' calls --------------------------------------------------------------------------------


def test_a_broker_call_goes_to_api_v1_signed(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    seen = []

    def broker(method, path, body, headers):
        seen.append((path, body, headers))
        return Response(200, {"items": []})

    api.broker = broker
    credential = auth._load("vms")
    assert credential["kind"] == "gamma" and credential["owner_id"] == USER
    assert credential["access_token"] == "gamma:" + GAMMA_HOTKEY
    answer = auth._request("vms", "volumes/list", {"limit": 5}, credential["access_token"])
    assert answer == {"items": []}
    ((path, body, headers),) = seen
    assert path == "/api/v1/cli/volumes/list" and body == {"limit": 5}
    assert "Authorization" not in headers and headers["X-Bittensor-Hotkey"] == GAMMA_HOTKEY
    method, target, raw, _ = api.signed[-1]
    assert (method, target, raw) == ("POST", "/api/v1/cli/volumes/list", b'{"limit":5}')


def test_a_hotkey_does_not_pair(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    with pytest.raises(ValueError, match="does not pair"):
        auth._request("vms", "logout", {}, "gamma:" + GAMMA_HOTKEY)


def test_a_broker_refusal_of_the_signature_is_the_apis(api, wallets, monkeypatch):
    use_env(monkeypatch, wallets)
    api.broker = lambda *args: Response(200, {})
    api.answers.append(("POST", None, Refusal(402, "insufficient_balance", "Fund it.")))
    with pytest.raises(cli_contract.CliError) as raised:
        auth._request("vms", "volumes/list", {}, auth._load("vms")["access_token"])
    assert raised.value.code == "insufficient_balance" and raised.value.exit_code == cli_contract.EXIT_FUNDS


def test_doctor_names_the_hotkey_and_creates_nothing(wallets, monkeypatch, tmp_path):
    from chutes.entrypoint import doctor

    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.delenv(vms_api.KEY_ENV, raising=False)
    monkeypatch.setattr(vms_gamma, "_signers", {})
    use_env(monkeypatch, wallets)
    check = doctor.check_session("vms")
    assert check["status"] == "ok" and GAMMA_HOTKEY in check["detail"]
    assert not (tmp_path / "profiles").exists()
    assert_no_secret(json.dumps(check))
    use_env(monkeypatch, wallets, hotkey="missing")
    monkeypatch.setattr(vms_gamma, "_signers", {})
    assert doctor.check_session("vms")["status"] == "fail"


def test_logout_forgets_a_broken_saved_hotkey_too(api, wallets):
    path = vms_gamma.config_path("vms")
    path.write_text("not a config")
    os.chmod(path, 0o600)
    result = document(run("auth", "logout", "--profile", "vms", "--json"))
    assert result["credentials"] == [{"kind": "gamma", "id": None}] and not path.exists()
