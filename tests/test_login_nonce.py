"""``chutes login`` signs with the hotkey only a login nonce of the validator's shape
(``str(uuid.uuid4())``: a canonical lower-case UUID string), never whatever string the server
returns."""

from types import SimpleNamespace

import pytest

from chutes.entrypoint import login as login_module
from chutes.util.auth import build_v2_message, get_signing_message

HOTKEY = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
UUID = "0f8fad5b-d9cb-469f-a165-70867728950e"


class _Response:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    async def json(self):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


class _Session:
    def __init__(self, body):
        self._body = body

    def get(self, path):
        assert path == "/idp/cli_login/nonce"
        return _Response(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


@pytest.fixture
def cli_login(monkeypatch):
    """Run ``chutes login`` (no browser) against a server that answers ``nonce``; returns the
    runner and the list of every message the hotkey signed."""
    signed = []

    def sign(message):
        signed.append(message)
        return b"\xab\xcd"

    config = SimpleNamespace(
        auth=SimpleNamespace(hotkey_seed="11" * 32, hotkey_ss58address=HOTKEY),
        generic=SimpleNamespace(api_base_url="https://validator.invalid", api_ca=None),
    )
    monkeypatch.setattr(login_module, "get_config", lambda: config)
    monkeypatch.setattr(
        login_module,
        "Keypair",
        SimpleNamespace(create_from_seed=lambda _seed: SimpleNamespace(sign=sign)),
    )

    def run(nonce):
        monkeypatch.setattr(
            login_module, "api_session", lambda *_a, **_k: _Session({"nonce": nonce})
        )
        login_module.login(wallets_path="unused", wallet=None, hotkey=None, browser=False)

    return run, signed


def test_a_uuid_nonce_is_signed_as_it_is(cli_login, capsys):
    run, signed = cli_login
    run(UUID)
    assert signed == [UUID.encode()]
    output = capsys.readouterr().out.replace("\n", "")
    assert f"hotkey={HOTKEY}&signature=abcd&nonce={UUID}" in output


@pytest.mark.parametrize(
    "nonce",
    [
        # The other messages this client signs with the hotkey (chutes.util.auth).
        get_signing_message(HOTKEY, "1700000000", None, purpose="chutes"),
        get_signing_message(HOTKEY, "1700000000", '{"username": "alice"}'),
        build_v2_message(HOTKEY, "POST", "/api_keys/", "1700000000.00112233aabbccdd", None),
        f"{HOTKEY}:new-fingerprint:1700000000",
        f"{UUID[:8]}:{UUID[9:]}",
        UUID.upper(),
        f" {UUID}",
        f"{UUID} ",
        f"{UUID}\n",
        UUID.replace("-", " "),
        UUID.replace("-", ""),
        "{" + UUID + "}",
        f"urn:uuid:{UUID}",
        f"{UUID} I authorize the transfer of this account",
        UUID + UUID,
        UUID[:-1],
        UUID[:-1] + "g",
        UUID[:-1] + "١",
        "",
        None,
        1700000000,
        [UUID],
        UUID.encode(),
    ],
)
def test_any_other_nonce_is_refused_and_nothing_is_signed(cli_login, capsys, nonce):
    run, signed = cli_login
    with pytest.raises(SystemExit) as refusal:
        run(nonce)
    assert refusal.value.code == 1
    assert signed == []
    assert "signature=" not in capsys.readouterr().out
