"""The guest's /wg/peer answer is checked before any of it reaches the wg-quick file, which
``--sudo`` (the default) runs as root: a newline in a value would add a ``PostUp`` line that runs
on the user's machine. Every refused answer exits with its reason, writes no file and never runs
wg-quick, under ``chutes ssh``, ``chutes connect`` and the ``chutes vm`` path."""

import base64

import httpx
import pytest

from chutes.entrypoint import confidential
from runtime_statement_support import WG_SERVER_KEY
from tests.test_confidential_placement_identity import Harness
from tests.test_ssh_connect_inert_output import HOSTILE_OVERLAY, HOSTILE_PUBKEY

REAL_CLIENT = httpx.Client
GOOD = {
    "server_pubkey": WG_SERVER_KEY,
    "listen_port": 51820,
    "overlay_server_ip": "10.66.0.1",
    "overlay_client_ip": "10.66.0.2",
    "overlay_cidr": "10.66.0.0/24",
}
POSTUP = "\nPostUp = touch /tmp/chutes-wg-postup"
INJECTED = {**GOOD, "overlay_client_ip": "10.66.0.2" + POSTUP}
CONTROL = "contains a control character or line break"
NOT_KEY = "server_pubkey is not a WireGuard public key (base64 of 32 bytes)"
NOT_PORT = "listen_port is not an integer from 1 to 65535"
NOT_CIDR = "overlay_cidr is not an IPv4 network in CIDR form"
NOT_PRIVATE = "is not a private prefix"


def _b64(raw):
    return base64.b64encode(raw).decode()


# The key's last data character carries two unused bits: "N" decodes to the same 32 bytes as "M".
NONCANONICAL_KEY = WG_SERVER_KEY[:-2] + "N="
assert WG_SERVER_KEY[-2:] == "M=" and base64.b64decode(NONCANONICAL_KEY) == b"s" * 32

REFUSED = {
    # Line breaks and control characters, in every field.
    "PostUp after the client address": ({"overlay_client_ip": "10.66.0.2" + POSTUP}, CONTROL),
    "PostUp in a new Interface section after the CIDR": (
        {"overlay_cidr": "10.66.0.0/24\n[Interface]" + POSTUP},
        CONTROL,
    ),
    "PostUp after the key": ({"server_pubkey": WG_SERVER_KEY + POSTUP}, CONTROL),
    "PostUp after the server address": ({"overlay_server_ip": "10.66.0.1" + POSTUP}, CONTROL),
    "PostUp after the port": ({"listen_port": "51820" + POSTUP}, CONTROL),
    "carriage return": ({"overlay_client_ip": "10.66.0.2\r"}, CONTROL),
    "NUL": ({"overlay_cidr": "10.66.0.0/24\x00"}, CONTROL),
    "tab": ({"server_pubkey": "\t" + WG_SERVER_KEY}, CONTROL),
    "escape sequence": ({"overlay_server_ip": HOSTILE_OVERLAY}, CONTROL),
    "escape in the key": ({"server_pubkey": HOSTILE_PUBKEY}, CONTROL),
    "next line U+0085": ({"overlay_client_ip": "10.66.0.2\x85PostUp = id"}, CONTROL),
    "line separator U+2028": ({"overlay_client_ip": "10.66.0.2\u2028PostUp = id"}, CONTROL),
    "bidi override U+202E": ({"overlay_server_ip": "10.66.0.1\u202e"}, CONTROL),
    # The key.
    "key not base64": ({"server_pubkey": "server-pub"}, NOT_KEY),
    "key of 31 bytes": ({"server_pubkey": _b64(b"s" * 31)}, NOT_KEY),
    "key of 33 bytes": ({"server_pubkey": _b64(b"s" * 33)}, NOT_KEY),
    "key without its padding": ({"server_pubkey": WG_SERVER_KEY.rstrip("=")}, NOT_KEY),
    "key with non-canonical unused bits": ({"server_pubkey": NONCANONICAL_KEY}, NOT_KEY),
    "key with a space": ({"server_pubkey": " " + WG_SERVER_KEY}, NOT_KEY),
    "key urlsafe alphabet": ({"server_pubkey": _b64(b"\xfb" * 32).replace("+", "-")}, NOT_KEY),
    "key as a number": ({"server_pubkey": 5}, NOT_KEY),
    "key null": ({"server_pubkey": None}, NOT_KEY),
    # The port.
    "port 0": ({"listen_port": 0}, NOT_PORT),
    "port 65536": ({"listen_port": 65536}, NOT_PORT),
    "port negative": ({"listen_port": -1}, NOT_PORT),
    "port as text": ({"listen_port": "51820"}, NOT_PORT),
    "port as a float": ({"listen_port": 51820.0}, NOT_PORT),
    "port true": ({"listen_port": True}, NOT_PORT),
    "port null": ({"listen_port": None}, NOT_PORT),
    # The CIDR.
    "public prefix": (
        {
            "overlay_cidr": "203.0.113.0/24",
            "overlay_server_ip": "203.0.113.1",
            "overlay_client_ip": "203.0.113.2",
        },
        NOT_PRIVATE,
    ),
    "link-local prefix (the metadata server)": ({"overlay_cidr": "169.254.0.0/16"}, NOT_PRIVATE),
    "loopback prefix": ({"overlay_cidr": "127.0.0.0/8"}, NOT_PRIVATE),
    "shared address space": ({"overlay_cidr": "100.64.0.0/10"}, NOT_PRIVATE),
    "a prefix wider than 10.0.0.0/8": ({"overlay_cidr": "10.0.0.0/7"}, NOT_PRIVATE),
    "the default route": ({"overlay_cidr": "0.0.0.0/0"}, NOT_PRIVATE),
    "host bits set": ({"overlay_cidr": "10.66.0.1/24"}, NOT_CIDR),
    "no prefix length": ({"overlay_cidr": "10.66.0.0"}, NOT_CIDR),
    "netmask form": ({"overlay_cidr": "10.66.0.0/255.255.255.0"}, NOT_CIDR),
    "two prefixes": ({"overlay_cidr": "10.66.0.0/24, 0.0.0.0/0"}, NOT_CIDR),
    "IPv6 prefix": ({"overlay_cidr": "fd00::/64"}, NOT_CIDR),
    "CIDR as a list": ({"overlay_cidr": ["10.66.0.0/24"]}, NOT_CIDR),
    # The addresses.
    "client outside the CIDR": (
        {"overlay_client_ip": "10.67.0.2"},
        "overlay_client_ip 10.67.0.2 is not in overlay_cidr 10.66.0.0/24",
    ),
    "server outside the CIDR": (
        {"overlay_server_ip": "192.168.1.1"},
        "overlay_server_ip 192.168.1.1 is not in overlay_cidr 10.66.0.0/24",
    ),
    "client with a prefix length": (
        {"overlay_client_ip": "10.66.0.2/32"},
        "overlay_client_ip is not an IPv4 address",
    ),
    "client with leading zeros": (
        {"overlay_client_ip": "010.066.000.002"},
        "overlay_client_ip is not an IPv4 address",
    ),
    "client IPv6": ({"overlay_client_ip": "fd00::2"}, "overlay_client_ip is not an IPv4 address"),
    "client a host name": (
        {"overlay_client_ip": "localhost"},
        "overlay_client_ip is not an IPv4 address",
    ),
    "client as a number": ({"overlay_client_ip": 172097538}, "overlay_client_ip is not an IPv4"),
    "server with shell text": (
        {"overlay_server_ip": "10.66.0.1 $(id) [bold]x[/bold]"},
        "overlay_server_ip is not an IPv4 address",
    ),
}


def test_the_guest_answer_passes_as_it_is():
    assert confidential._wg_peer_answer(dict(GOOD, overlay="ssh"), None) == GOOD


def test_the_wg_port_option_replaces_the_answer_s_port():
    assert confidential._wg_peer_answer(GOOD, 51821)["listen_port"] == 51821


@pytest.mark.parametrize("wg_port", [0, 65536, -1, True, "51820"])
def test_an_invalid_wg_port_option_is_refused(wg_port):
    with pytest.raises(confidential.WireGuardAnswerRefused, match="not an integer from 1"):
        confidential._wg_peer_answer(GOOD, wg_port)


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_each_invalid_value_is_refused_with_its_reason(case):
    changes, reason = REFUSED[case]
    with pytest.raises(confidential.WireGuardAnswerRefused) as refused:
        confidential._wg_peer_answer({**GOOD, **changes}, None)
    message = str(refused.value)
    assert reason in message
    assert message.startswith(
        "the guest's /wg/peer answer was refused and no tunnel file was written: "
    )
    # The refusal names the field, never the guest's raw text.
    assert "PostUp" not in message and "\x1b" not in message and "$(id)" not in message


@pytest.mark.parametrize("missing", confidential.WG_ANSWER_FIELDS)
def test_an_answer_without_a_field_is_refused(missing):
    answer = {name: value for name, value in GOOD.items() if name != missing}
    with pytest.raises(confidential.WireGuardAnswerRefused, match=f"it has no {missing}$"):
        confidential._wg_peer_answer(answer, None)


@pytest.mark.parametrize("answer", [[GOOD], "answer", None])
def test_an_answer_that_is_not_an_object_is_refused(answer):
    with pytest.raises(confidential.WireGuardAnswerRefused, match="not a JSON object"):
        confidential._wg_peer_answer(answer, None)


# --- end to end -----------------------------------------------------------------------------------


def _guest_answering(answer):
    def guest(request):
        if request.url.path == "/wg/peer":
            return httpx.Response(200, json=answer)
        return Harness.default_guest(request)

    return guest


@pytest.mark.parametrize(
    "name, prefix",
    [
        ("ssh", "could not bring up the WireGuard tunnel: "),
        ("connect", "could not bring up the WireGuard tunnel over the attested channel: "),
    ],
)
@pytest.mark.parametrize(
    "answer",
    [
        INJECTED,
        {**GOOD, "overlay_cidr": "10.66.0.0/24\n[Interface]" + POSTUP},
        {**GOOD, "server_pubkey": WG_SERVER_KEY + POSTUP},
    ],
    ids=["client address", "CIDR", "key"],
)
def test_the_postup_injection_is_refused_before_any_file(
    monkeypatch, tmp_path, name, prefix, answer
):
    harness = Harness(monkeypatch, tmp_path, guest=_guest_answering(answer))
    wgquick = []
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
    result = harness.run(name)
    assert result.exit_code == 1, result.output
    assert ("POST", "/wg/peer") in harness.requests
    printed = " ".join(result.output.split())
    assert prefix + "the guest's /wg/peer answer was refused and no tunnel file was written: " in (
        printed
    )
    assert CONTROL in printed and "PostUp" not in printed
    assert wgquick == [] and list(tmp_path.glob("*.conf")) == []


def _tunnel(monkeypatch, tmp_path, answer):
    """``_establish_wg_tunnel`` as ``chutes vm connect`` and ``chutes vm ssh`` call it."""
    wgquick = []

    def client(*args, **kwargs):
        kwargs.pop("verify", None)

        def guest(request):
            if request.url.path == "/wg/peer":
                return httpx.Response(200, json=answer)
            return httpx.Response(503, json={"detail": "not ready"})

        return REAL_CLIENT(transport=httpx.MockTransport(guest), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(confidential, "_wg_genkey", lambda: ("client-priv", "client-pub"))
    monkeypatch.setattr(confidential, "_wg_conf_dir", lambda: tmp_path)
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args[1]) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)

    def run():
        return confidential._establish_wg_tunnel(
            "203.0.113.10", 8444, "owner-token", object(), 51820, "chutesvm0", True, 5.0
        )

    return run, wgquick


def test_the_vm_path_writes_the_checked_answer(monkeypatch, tmp_path):
    run, wgquick = _tunnel(monkeypatch, tmp_path, GOOD)
    tunnel = run()
    assert tunnel["overlay_server_ip"] == "10.66.0.1" and tunnel["server_pub"] == WG_SERVER_KEY
    assert (tmp_path / "chutesvm0.conf").read_text() == (
        "[Interface]\n"
        "PrivateKey = client-priv\n"
        "Address = 10.66.0.2/32\n"
        "MTU = 1200\n\n"
        "[Peer]\n"
        f"PublicKey = {WG_SERVER_KEY}\n"
        "Endpoint = 203.0.113.10:51820\n"
        "AllowedIPs = 10.66.0.0/24\n"
        "PersistentKeepalive = 25\n"
    )
    assert wgquick == ["up"]


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_the_vm_path_refuses_every_invalid_answer_before_any_file(monkeypatch, tmp_path, case):
    changes, reason = REFUSED[case]
    run, wgquick = _tunnel(monkeypatch, tmp_path, {**GOOD, **changes})
    with pytest.raises(confidential.WireGuardAnswerRefused) as refused:
        run()
    assert reason in str(refused.value)
    assert wgquick == [] and list(tmp_path.iterdir()) == []
