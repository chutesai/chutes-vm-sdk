"""Signing vms API requests with a Bittensor hotkey (btauth/1).

A hotkey funded at Chutes with gamma acts as its Chutes account on vms.chutes.ai: every ``/api/v1``
request carries the btauth/1 headers (``X-Bittensor-Version``, ``-Hotkey``, ``-Receiver``,
``-Nonce``, ``-Signature``) instead of ``Authorization``. The signature covers eight lines: the
protocol, the scheme, the method, the request target (path and query exactly as sent), the SHA-256
of the body exactly as sent, a nanosecond nonce, the hotkey and the site's receiver. Every attempt,
retries included, is signed again with a fresh nonce.

The receiver is the site's own (``GET /api/v1/gamma``). Beside each request the hotkey also signs
its own ``GET https://api.chutes.ai/users/me`` for the api.chutes.ai gamma service hotkey the site
names (``whoami``), sent in the ``X-Gamma-Whoami-*`` headers: the site's validator relays it to
api.chutes.ai, once, to learn the account the hotkey acts as. That signature acts at api.chutes.ai
for that one read only, within its ten seconds. The hotkey is read from a wallet's keyfile
(``<wallet path>/<wallet>/hotkeys/<hotkey>``, unencrypted, sr25519), only its ``secretSeed``, and
only in memory; this client never prints, logs or stores key material. ``vms auth gamma`` saves
where the hotkey is (``<profile dir>/<profile>.gamma.json``, mode 0600), never the key itself;
``CHUTES_VMS_GAMMA_WALLET`` and ``CHUTES_VMS_GAMMA_HOTKEY`` (and ``CHUTES_VMS_GAMMA_WALLET_PATH``)
name it for one run instead."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from chutes import cli_contract

PROTOCOL = "btauth/1"
VERSION = "1"
SCHEME = "sr25519"
HEADER_VERSION = "X-Bittensor-Version"
HEADER_HOTKEY = "X-Bittensor-Hotkey"
HEADER_RECEIVER = "X-Bittensor-Receiver"
HEADER_NONCE = "X-Bittensor-Nonce"
HEADER_SIGNATURE = "X-Bittensor-Signature"
HEADER_CRYPTO = "X-Bittensor-Crypto"
HEADER_WHOAMI_RECEIVER = "X-Gamma-Whoami-Receiver"
HEADER_WHOAMI_NONCE = "X-Gamma-Whoami-Nonce"
HEADER_WHOAMI_SIGNATURE = "X-Gamma-Whoami-Signature"
HEADER_WHOAMI_CRYPTO = "X-Gamma-Whoami-Crypto"
WHOAMI_METHOD = "GET"
WHOAMI_URL = "https://api.chutes.ai/users/me"
WHOAMI_TARGET = "/users/me"
WHOAMI_HEADERS = {
    "receiver": HEADER_WHOAMI_RECEIVER,
    "nonce": HEADER_WHOAMI_NONCE,
    "signature": HEADER_WHOAMI_SIGNATURE,
    "crypto": HEADER_WHOAMI_CRYPTO,
}

PROFILE = "vms"
WALLET_ENV = "CHUTES_VMS_GAMMA_WALLET"
HOTKEY_ENV = "CHUTES_VMS_GAMMA_HOTKEY"
WALLET_PATH_ENV = "CHUTES_VMS_GAMMA_WALLET_PATH"
DEFAULT_WALLET_PATH = "~/.bittensor/wallets"
CONFIG_SCHEMA = "chutes.vms-gamma.v1"
DISCOVERY_PATH = "/gamma"
MAX_CONFIG = 16 * 1024
MAX_KEYFILE = 64 * 1024
# A wallet or hotkey name as btcli makes them: one path segment.
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
SEED = re.compile(r"0x[0-9a-fA-F]{64}")
SS58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]{46,48}")
# The keyfile's crypto type when it names one: sr25519 (the default of btcli and SDK wallets).
SR25519_TYPE = 1
# Encrypted keyfiles start with one of these markers.
_ENCRYPTED = (b"$NACL", b"$BT", b"$ANSIBLE_VAULT", b"$ANS")

UNSUPPORTED = "gamma_hotkey_unsupported"
NOT_FOUND = "gamma_wallet_not_found"
CONFIG_INVALID = "gamma_config_invalid"
NOT_OFFERED = "gamma_not_enabled"
HINT = (
    "Name an unencrypted sr25519 hotkey: vms auth gamma --wallet NAME --hotkey NAME "
    "(see btcli wallet list)."
)


def _refusal(code: str, message: str, hint: Optional[str] = HINT,
             exit_code: int = cli_contract.EXIT_AUTH):
    return cli_contract.CliError(code, message, exit_code=exit_code, hint=hint)


def build_payload(*, scheme: str, method: str, target: str, body: bytes, nonce: int, hotkey: str,
                  receiver: Optional[str]) -> bytes:
    """The exact bytes btauth/1 signs: eight lines joined by a newline, no trailing newline."""
    return "\n".join(
        (
            PROTOCOL,
            scheme,
            method.upper(),
            target,
            hashlib.sha256(body).hexdigest(),
            str(nonce),
            hotkey,
            receiver or "-",
        )
    ).encode()


def valid_ss58(value) -> bool:
    """Whether ``value`` is an ss58 account address."""
    if not isinstance(value, str) or not SS58.fullmatch(value):
        return False
    from bittensor_wallet import Keypair

    try:
        Keypair(ss58_address=value)
    except Exception:  # noqa: BLE001 - any refusal of the address
        return False
    return True


@dataclass
class Signer:
    """One hotkey, loaded in memory, that signs requests. ``repr`` never shows the key."""

    wallet: str
    hotkey: str
    path: str
    ss58: str
    _keypair: object = field(repr=False, compare=False, default=None)

    def headers(self, method: str, target: str, body: bytes, receiver: str,
                nonce: Optional[int] = None, whoami: Optional[str] = None) -> dict:
        """The btauth/1 headers of one request (a fresh nanosecond nonce unless one is given), and
        with ``whoami`` (an api.chutes.ai gamma service hotkey) the hotkey's own signed
        ``GET https://api.chutes.ai/users/me`` for it, with a fresh nonce of its own."""
        nonce = time.time_ns() if nonce is None else int(nonce)
        payload = build_payload(
            scheme=SCHEME, method=method, target=target, body=body, nonce=nonce,
            hotkey=self.ss58, receiver=receiver,
        )
        signature = self._keypair.sign(payload)
        headers = {
            HEADER_VERSION: VERSION,
            HEADER_HOTKEY: self.ss58,
            HEADER_RECEIVER: receiver,
            HEADER_NONCE: str(nonce),
            HEADER_SIGNATURE: "0x" + bytes(signature).hex(),
        }
        if whoami is not None:
            if whoami == receiver:
                raise ValueError("The whoami is signed for api.chutes.ai, never for the site.")
            whoami_nonce = time.time_ns()
            whoami_payload = build_payload(
                scheme=SCHEME, method=WHOAMI_METHOD, target=WHOAMI_TARGET, body=b"",
                nonce=whoami_nonce, hotkey=self.ss58, receiver=whoami,
            )
            headers.update({
                HEADER_WHOAMI_RECEIVER: whoami,
                HEADER_WHOAMI_NONCE: str(whoami_nonce),
                HEADER_WHOAMI_SIGNATURE: "0x" + bytes(self._keypair.sign(whoami_payload)).hex(),
            })
        return headers


def _name(value, what: str) -> str:
    if not isinstance(value, str) or not NAME.fullmatch(value) or value in (".", ".."):
        raise _refusal(
            "usage_error",
            f"The {what} name must be one wallet path segment (letters, digits, '.', '_', '-').",
            exit_code=cli_contract.EXIT_USAGE, hint=None,
        )
    return value


def keyfile_path(wallet: str, hotkey: str, wallet_path: Optional[str] = None) -> Path:
    root = Path(os.path.expanduser(wallet_path or DEFAULT_WALLET_PATH))
    return root / _name(wallet, "wallet") / "hotkeys" / _name(hotkey, "hotkey")


_signers: dict = {}


def load_signer(wallet: str, hotkey: str, wallet_path: Optional[str] = None) -> Signer:
    """The hotkey of ``wallet``'s keyfile, checked: unencrypted JSON, sr25519, its ``secretSeed``
    giving the address the file names. Refusals name the file and the reason, never its content."""
    path = keyfile_path(wallet, hotkey, wallet_path)
    where = str(path)
    if where in _signers:
        return _signers[where]
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise _refusal(NOT_FOUND, f"No hotkey file at {where}.") from None
    except OSError:
        raise _refusal(NOT_FOUND, f"The hotkey file {where} can't be opened.") from None
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise _refusal(NOT_FOUND, f"{where} is not a regular file.")
        raw = stream.read(MAX_KEYFILE + 1)
    if raw.lstrip().startswith(_ENCRYPTED):
        raise _refusal(UNSUPPORTED, f"The hotkey file {where} is encrypted; this client signs "
                                    "with an unencrypted hotkey file only.")
    try:
        document = json.loads(raw) if len(raw) <= MAX_KEYFILE else None
    except ValueError:
        document = None
    finally:
        raw = None
    if not isinstance(document, dict):
        raise _refusal(UNSUPPORTED, f"{where} is not a hotkey file this client reads.")
    crypto_type = document.get("cryptoType", document.get("crypto_type", SR25519_TYPE))
    if crypto_type != SR25519_TYPE:
        raise _refusal(UNSUPPORTED, f"The hotkey in {where} is not an sr25519 key; this client signs with "
                                    "sr25519 hotkeys only.")
    seed = document.get("secretSeed")
    named = document.get("ss58Address")
    document = None
    if not isinstance(seed, str) or not SEED.fullmatch(seed):
        raise _refusal(UNSUPPORTED, f"{where} holds no secret seed this client reads.")
    from bittensor_wallet import Keypair

    try:
        keypair = Keypair.create_from_seed(seed.lower())
    except Exception:  # noqa: BLE001 - never the seed in the message
        raise _refusal(UNSUPPORTED, f"{where} holds no secret seed this client reads.") from None
    finally:
        seed = None
    if named is not None and named != keypair.ss58_address:
        raise _refusal(UNSUPPORTED, f"The secret in {where} does not give the address the file names.")
    signer = Signer(wallet=wallet, hotkey=hotkey, path=where, ss58=keypair.ss58_address, _keypair=keypair)
    _signers[where] = signer
    return signer


def forget() -> None:
    """Drop the hotkeys and receivers loaded in this process (tests)."""
    _signers.clear()
    _receivers.clear()
    _publishers.clear()


# --- where the hotkey is: the saved config and the environment ---------------------------------


def config_path(profile: str) -> Path:
    from chutes.entrypoint import website_auth

    return website_auth._profile_path(profile).with_name(f"{profile}.gamma.json")


@dataclass
class Config:
    profile: str
    wallet: str
    hotkey: str
    wallet_path: Optional[str]
    source: str  # "environment" or "file"
    ss58: Optional[str] = None
    receiver: Optional[str] = None
    path: Optional[str] = None
    whoami: Optional[str] = None


def env_config(profile: str) -> Optional[Config]:
    """The hotkey the environment names for the vms profile, or None. Naming only one of the
    wallet and the hotkey is refused (exit 3) rather than ignored."""
    if profile != PROFILE:
        return None
    wallet = os.environ.get(WALLET_ENV, "").strip()
    hotkey = os.environ.get(HOTKEY_ENV, "").strip()
    if not wallet and not hotkey:
        return None
    if not wallet or not hotkey:
        raise _refusal(CONFIG_INVALID, f"Set both {WALLET_ENV} and {HOTKEY_ENV}, or neither.")
    return Config(profile, _name(wallet, "wallet"), _name(hotkey, "hotkey"),
                  os.environ.get(WALLET_PATH_ENV, "").strip() or None, "environment")


def read_config(profile: str) -> Optional[Config]:
    """The hotkey ``vms auth gamma`` saved for ``profile``, or None. A file this client did not
    write, or one another user could change, is refused (exit 3)."""
    path = config_path(profile)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise _refusal(CONFIG_INVALID, f"{path} must be a regular file you own, with mode 0600.",
                           hint="Run vms auth gamma again.")
        raw = stream.read(MAX_CONFIG + 1)
    try:
        value = json.loads(raw) if len(raw) <= MAX_CONFIG else None
    except ValueError:
        value = None
    if (
        not isinstance(value, dict)
        or value.get("schema") != CONFIG_SCHEMA
        or value.get("profile") != profile
        or not isinstance(value.get("wallet"), str)
        or not isinstance(value.get("hotkey"), str)
        or not (value.get("path") is None or isinstance(value.get("path"), str))
        or not (value.get("receiver") is None or valid_ss58(value.get("receiver")))
        or not (value.get("whoami") is None or valid_ss58(value.get("whoami")))
    ):
        raise _refusal(CONFIG_INVALID, f"{path} is not a hotkey config this client wrote.",
                       hint="Run vms auth gamma again.")
    ss58 = value.get("ss58") if isinstance(value.get("ss58"), str) else None
    return Config(profile, _name(value["wallet"], "wallet"), _name(value["hotkey"], "hotkey"),
                  value.get("path"), "file", ss58=ss58, receiver=value.get("receiver"),
                  path=str(path), whoami=value.get("whoami"))


def write_config(profile: str, signer: Signer, wallet_path: Optional[str], receiver: str,
                 whoami: Optional[str] = None) -> str:
    """Save where ``signer``'s hotkey is for ``profile``, and the site's receiver and whoami
    receiver (mode 0600; no key material)."""
    path = config_path(profile)
    document = {
        "schema": CONFIG_SCHEMA,
        "profile": profile,
        "wallet": signer.wallet,
        "hotkey": signer.hotkey,
        "path": wallet_path,
        "ss58": signer.ss58,
        "receiver": receiver,
        "whoami": whoami,
    }
    descriptor, temporary = tempfile.mkstemp(prefix=".gamma-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(document, stream, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return str(path)


def remove_config(profile: str) -> bool:
    try:
        config_path(profile).unlink()
    except FileNotFoundError:
        return False
    return True


def configured(profile: str) -> Optional[Config]:
    """The hotkey commands for ``profile`` sign with: the environment's, else the saved one."""
    return env_config(profile) or read_config(profile)


# --- the site's receiver ---------------------------------------------------------------------------

_receivers: dict = {}


# Where api.chutes.ai publishes its gamma service hotkeys: a site's receiver is never one of them,
# so a signature made for the site can never act at api.chutes.ai.
SERVICES_URL = "https://api.chutes.ai/gamma/services.json"
_publishers: dict = {}


def production_publishers() -> frozenset:
    """api.chutes.ai's gamma service hotkeys (its services document's ``publishers``), read once
    per process. Unreadable: refused (exit 12), never assumed empty."""
    if "hotkeys" not in _publishers:
        import requests

        try:
            with requests.Session() as session:
                session.trust_env = False
                response = session.get(SERVICES_URL, timeout=(5, 20), allow_redirects=False)
                document = response.json() if response.status_code == 200 else None
        except (requests.RequestException, ValueError):
            document = None
        publishers = document.get("publishers") if isinstance(document, dict) else None
        if not isinstance(publishers, list):
            raise cli_contract.CliError(
                "gamma_discovery_invalid",
                "Could not read api.chutes.ai's gamma services document to check the site's "
                "receiver against it.",
                exit_code=cli_contract.EXIT_PLATFORM,
            )
        _publishers["hotkeys"] = frozenset(
            item.get("hotkey") for item in publishers if isinstance(item, dict)
        )
    return _publishers["hotkeys"]


def discover(profile: str, *, fresh: bool = False) -> dict:
    """The site's btauth/1 description (``GET /api/v1/gamma``, public), read once per process. Its
    receiver must not be one of api.chutes.ai's gamma service hotkeys."""
    if fresh or profile not in _receivers:
        from chutes import vms_api

        try:
            answer = vms_api.request(profile, "GET", DISCOVERY_PATH, authenticated=False)
        except vms_api.ApiError as exc:
            if exc.http_status in (404, 405):
                raise _refusal(
                    NOT_OFFERED, "This site does not take hotkey signatures.", hint=None
                ) from None
            raise
        if (
            not isinstance(answer, dict)
            or answer.get("protocol") != PROTOCOL
            or not valid_ss58(answer.get("receiver"))
        ):
            raise cli_contract.CliError(
                "gamma_discovery_invalid",
                "The site's hotkey signature description is not one this client reads.",
                exit_code=cli_contract.EXIT_PLATFORM,
            )
        if SCHEME not in (answer.get("schemes") or [SCHEME]):
            raise _refusal(NOT_OFFERED, "This site does not take sr25519 hotkey signatures.", hint=None)
        if answer["receiver"] in production_publishers():
            raise cli_contract.CliError(
                "gamma_discovery_invalid",
                "The site names one of api.chutes.ai's gamma service hotkeys as its receiver: "
                "nothing was signed.",
                exit_code=cli_contract.EXIT_PLATFORM,
            )
        site_whoami(answer)
        _receivers[profile] = answer
    return _receivers[profile]


def site_whoami(answer: dict) -> Optional[str]:
    """The api.chutes.ai gamma service hotkey the site asks the whoami to be signed for (its
    ``whoami``), or None when it asks for none. It must be one api.chutes.ai publishes, so the
    whoami acts nowhere but there, and only as ``GET /users/me``."""
    whoami = answer.get("whoami")
    if whoami is None:
        return None
    if (
        not isinstance(whoami, dict)
        or whoami.get("method") != WHOAMI_METHOD
        or whoami.get("url") != WHOAMI_URL
        or whoami.get("headers") != WHOAMI_HEADERS
        or not valid_ss58(whoami.get("receiver"))
        or whoami["receiver"] == answer.get("receiver")
        or whoami["receiver"] not in production_publishers()
    ):
        raise cli_contract.CliError(
            "gamma_discovery_invalid",
            "The site's whoami description is not one this client signs: nothing was signed.",
            exit_code=cli_contract.EXIT_PLATFORM,
        )
    return whoami["receiver"]


def whoami_receiver(profile: str, config: Config, *, fresh: bool = False) -> Optional[str]:
    """The api.chutes.ai gamma service hotkey this profile's whoami names: the saved one, else
    the site's (``GET /api/v1/gamma``); None when the site asks for none."""
    if config.whoami and not fresh:
        return config.whoami
    return site_whoami(discover(profile, fresh=fresh))


def receiver(profile: str, config: Config, *, fresh: bool = False) -> str:
    """The receiver this profile's requests name: the saved one, else the site's."""
    if config.receiver and not fresh:
        return config.receiver
    return discover(profile, fresh=fresh)["receiver"]
