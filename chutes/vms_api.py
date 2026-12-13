"""The vms API key and the public vms API (``/api/v1``) of vms.chutes.ai.

A vms API key is ``cvk_<16 hex id>_<43 base64url>``. This client takes it from
``CHUTES_VMS_API_KEY``, else from the file ``vms auth login`` saved beside the website profiles
(``<profile dir>/<profile>.api-key.json``, mode 0600). The key goes only to the profile's fixed
origin, as ``Authorization: Bearer``, and never on the command line.

A Bittensor hotkey can sign the requests instead (btauth/1, ``chutes.vms_gamma``): named by
``CHUTES_VMS_GAMMA_WALLET`` and ``CHUTES_VMS_GAMMA_HOTKEY``, or saved by ``vms auth gamma``. A key
in ``CHUTES_VMS_API_KEY`` is used before a hotkey, and a hotkey before a saved key. A signed
request sends its body and query exactly as signed, and every attempt is signed again.

Every ``/api/v1`` refusal is ``{"error": {"code", "message", "retryable", "request_id"}}`` with the
code also in ``X-Compute-Problem``; :class:`ApiError` carries it into the command line's error
object (``cli_contract``) with its exit code. Creates and state changes send ``Idempotency-Key``: a
replay of the same request answers the first answer, so a request whose answer was lost is sent
again with the same key."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlencode

import requests

from chutes import cli_contract, vms_gamma
from chutes.util import rate_limit

PREFIX = "/api/v1"
KEY_ENV = "CHUTES_VMS_API_KEY"
KEY_PROFILE = "vms"
KEY = re.compile(r"cvk_([0-9a-f]{16})_[A-Za-z0-9_-]{43}")
KEY_FILE_SCHEMA = "chutes.vms-api-key.v1"
SCOPES = ("compute", "connect", "read", "sandbox")
MAX_ANSWER = 8 * 1024 * 1024
MAX_KEY_FILE = 16 * 1024
IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}")
IDEMPOTENCY_ENV = "CHUTES_VMS_IDEMPOTENCY_KEY"
# A request still running under the same Idempotency-Key is asked again this many times.
IN_PROGRESS_ATTEMPTS = 30
_NAMESPACE = uuid.UUID("6c1d4a59-7f0e-5b8a-9d3c-2e4f6a8b0c1d")
# A hotkey credential's stand-in for a token in the CLI brokers' calls (``website_auth``): the
# prefix and the hotkey's address, never a secret.
GAMMA_TOKEN_PREFIX = "gamma:"
API_KEY, GAMMA = "api_key", "gamma"
_sleep = time.sleep


class KeyFileError(ValueError):
    """A saved key file this client refuses to read (its owner, mode or content)."""


@dataclass
class Credential:
    """The credential a command uses (a vms API key, or a hotkey that signs), and what is known of
    it on this computer."""

    key: str
    source: str  # "environment" or "file"
    profile: str = KEY_PROFILE
    user_id: Optional[str] = None
    username: Optional[str] = None
    scopes: tuple = ()
    expires_at: Optional[float] = None
    label: Optional[str] = None
    path: Optional[str] = None
    extra: dict = field(default_factory=dict)
    kind: str = API_KEY
    signer: Optional[vms_gamma.Signer] = field(default=None, repr=False)
    gamma: Optional[vms_gamma.Config] = field(default=None, repr=False)

    @property
    def key_id(self) -> Optional[str]:
        if self.kind != API_KEY:
            return None
        return KEY.fullmatch(self.key).group(1)

    @property
    def hotkey(self) -> Optional[str]:
        return self.signer.ss58 if self.signer is not None else None

    @property
    def cache_id(self) -> str:
        """What identifies this credential on this computer (never a secret)."""
        return self.key_id if self.kind == API_KEY else GAMMA_TOKEN_PREFIX + self.hotkey

    @property
    def token(self) -> str:
        """The value the CLI brokers' calls carry for this credential (``website_auth._request``)."""
        return self.key if self.kind == API_KEY else GAMMA_TOKEN_PREFIX + self.hotkey

    def public(self) -> dict:
        """What may be printed: never the key itself."""
        if self.kind == GAMMA:
            return {
                "kind": GAMMA,
                "hotkey": self.hotkey,
                "wallet": self.signer.wallet,
                "hotkey_name": self.signer.hotkey,
                "source": self.source,
                "path": self.path,
            }
        return {
            "id": self.key_id,
            "source": self.source,
            "label": self.label,
            "scopes": list(self.scopes),
            "expires_at": _iso(self.expires_at),
            "path": self.path,
        }


def _iso(epoch) -> Optional[str]:
    if type(epoch) not in (int, float):
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def _epoch(value) -> Optional[float]:
    """An ISO-8601 UTC time (``2026-12-14T12:57:49Z``) as epoch seconds, else None."""
    if not isinstance(value, str):
        return None
    try:
        import calendar

        return float(calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return None


def key_path(profile: str):
    """Where ``vms auth login`` keeps the profile's key: beside the website profile."""
    from chutes.entrypoint import website_auth

    return website_auth._profile_path(profile).with_name(f"{profile}.api-key.json")


def env_key(profile: str) -> Optional[str]:
    """``CHUTES_VMS_API_KEY`` for the vms profile (None when unset); a value that is not a vms
    API key is refused (exit 3) rather than ignored."""
    if profile != KEY_PROFILE:
        return None
    value = os.environ.get(KEY_ENV, "").strip()
    if not value:
        return None
    if not KEY.fullmatch(value):
        raise cli_contract.CliError(
            "key_invalid",
            f"{KEY_ENV} is not a vms API key (cvk_ followed by its id and secret).",
            exit_code=cli_contract.EXIT_AUTH,
            hint="Copy the key again from Account → API keys, or run vms auth login.",
        )
    return value


def read_key_file(profile: str) -> Optional[Credential]:
    """The saved key of ``profile`` (None when there is none). An expired one is None too."""
    path = key_path(profile)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise KeyFileError(f"{path} must be a regular file you own, with mode 0600.")
        raw = stream.read(MAX_KEY_FILE + 1)
    try:
        value = json.loads(raw) if len(raw) <= MAX_KEY_FILE else None
    except ValueError:
        value = None
    if (
        not isinstance(value, dict)
        or value.get("schema") != KEY_FILE_SCHEMA
        or value.get("profile") != profile
        or not isinstance(value.get("api_key"), str)
        or not KEY.fullmatch(value["api_key"])
    ):
        raise KeyFileError(f"{path} is not a vms API key file this client wrote. Run vms auth login.")
    expires = _epoch(value.get("expires_at"))
    if expires is not None and expires <= time.time():
        return None
    return Credential(
        key=value["api_key"],
        source="file",
        profile=profile,
        user_id=value.get("user_id") if isinstance(value.get("user_id"), str) else None,
        username=value.get("username") if isinstance(value.get("username"), str) else None,
        scopes=tuple(s for s in value.get("scopes") or () if s in SCOPES),
        expires_at=expires,
        label=value.get("label") if isinstance(value.get("label"), str) else None,
        path=str(path),
    )


def write_key_file(profile: str, api_key: str, view: dict, user_id, username) -> str:
    """Save ``api_key`` for ``profile`` (mode 0600, replacing the previous one atomically)."""
    if not KEY.fullmatch(api_key):
        raise ValueError("The website's answer holds no vms API key.")
    path = key_path(profile)
    document = {
        "schema": KEY_FILE_SCHEMA,
        "profile": profile,
        "api_key": api_key,
        "key_id": KEY.fullmatch(api_key).group(1),
        "label": view.get("label"),
        "scopes": [s for s in view.get("scopes") or () if s in SCOPES],
        "expires_at": view.get("expires_at"),
        "user_id": user_id,
        "username": username,
    }
    descriptor, temporary = tempfile.mkstemp(prefix=".api-key-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(document, stream, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return str(path)


def remove_key_file(profile: str) -> bool:
    try:
        key_path(profile).unlink()
    except FileNotFoundError:
        return False
    return True


def gamma_credential(profile: str) -> Optional[Credential]:
    """The hotkey commands for ``profile`` sign with (the environment's, else the one ``vms auth
    gamma`` saved), loaded and checked; None when none is named. A hotkey that is named but can't
    be used stops the command (exit 3)."""
    config = vms_gamma.configured(profile)
    if config is None:
        return None
    signer = vms_gamma.load_signer(config.wallet, config.hotkey, config.wallet_path)
    if config.ss58 is not None and config.ss58 != signer.ss58:
        raise cli_contract.CliError(
            vms_gamma.CONFIG_INVALID,
            f"The hotkey file {signer.path} no longer holds the hotkey vms auth gamma saved.",
            exit_code=cli_contract.EXIT_AUTH,
            hint="Run vms auth gamma again.",
        )
    return Credential(key="", source=config.source, profile=profile, kind=GAMMA, signer=signer,
                      gamma=config, path=config.path)


def credential(profile: str) -> Optional[Credential]:
    """The credential a command for ``profile`` uses: ``CHUTES_VMS_API_KEY``, else a hotkey (the
    environment's, then the saved one), else the saved key, else None."""
    value = env_key(profile)
    if value is not None:
        return Credential(key=value, source="environment", profile=profile)
    gamma = gamma_credential(profile)
    if gamma is not None:
        return gamma
    return read_key_file(profile)


NO_KEY = (
    "No vms API key: set CHUTES_VMS_API_KEY (Account → API keys on vms.chutes.ai), run "
    "vms auth login, or sign with a hotkey (vms auth gamma)."
)


def require(profile: str) -> Credential:
    """The key for ``profile``, or a refusal with exit 3 (``not_signed_in``)."""
    found = credential(profile)
    if found is None:
        raise cli_contract.CliError(
            "not_signed_in", NO_KEY, exit_code=cli_contract.EXIT_AUTH,
            hint=cli_contract._HINTS[cli_contract.EXIT_AUTH],
        )
    return found


_owners: dict = {}


def owner_of(found: Credential) -> tuple:
    """``(user_id, username)`` of the key's account: from its saved file, else ``whoami`` (once
    per key in a process)."""
    if found.user_id:
        return found.user_id, found.username
    if found.cache_id not in _owners:
        answer = request(found.profile, "GET", "/whoami", credential=found)
        user_id = answer.get("user_id") if isinstance(answer, dict) else None
        if not isinstance(user_id, str) or not user_id:
            raise ValueError("The website's whoami answer names no account.")
        _owners[found.cache_id] = (user_id, answer.get("username"))
    found.user_id, found.username = _owners[found.cache_id]
    return found.user_id, found.username


# --- errors ----------------------------------------------------------------------------------


class ApiError(cli_contract.CliError):
    """A refusal of the vms API, as the command line's error object."""


def _inert(value, limit=2000) -> str:
    return cli_contract._inert(value)[:limit]


def _code(value) -> Optional[str]:
    return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", value) else None


def error_from(status: int, headers, body, *, method: str, path: str) -> ApiError:
    """The :class:`ApiError` of one refusal: the schema's code (else ``X-Compute-Problem``, else
    ``http_<status>``), its message, request id, ``Retry-After`` and details."""
    error = body.get("error") if isinstance(body, dict) else None
    error = error if isinstance(error, dict) else {}
    code = _code(error.get("code")) or _code(headers.get("X-Compute-Problem")) or f"http_{status}"
    message = error.get("message")
    if not isinstance(message, str) or not message:
        detail = body.get("detail") if isinstance(body, dict) else None
        message = detail if isinstance(detail, str) and detail else f"{method} {PREFIX}{path} answered HTTP {status}"
    request_id = error.get("request_id") or headers.get("X-Request-Id")
    request_id = request_id if isinstance(request_id, str) and len(request_id) <= 128 else None
    retry_after = rate_limit.retry_after(_Headers(headers))
    exit_code = cli_contract._code_exit(code) or cli_contract._status_exit(status) or cli_contract.EXIT_ERROR
    retryable = bool(error.get("retryable")) if isinstance(error.get("retryable"), bool) else (
        status == 429 or status >= 500
    )
    details = error.get("details")
    return ApiError(
        code,
        _inert(message),
        exit_code=exit_code,
        http_status=status,
        retryable=retryable or exit_code in (cli_contract.EXIT_RATE_LIMITED, cli_contract.EXIT_PLATFORM),
        retry_after=retry_after,
        hint=cli_contract._CODE_HINTS.get(code) or cli_contract._HINTS.get(exit_code),
        request_id=request_id,
        details={"validation": details} if isinstance(details, list) else None,
    )


class _Headers:
    def __init__(self, headers):
        self.headers = headers


# --- requests ---------------------------------------------------------------------------------


def idempotency_key(value: Optional[str] = None) -> str:
    """The key a create or change sends: ``value`` (or ``CHUTES_VMS_IDEMPOTENCY_KEY``), checked,
    else a new random one."""
    value = value if value is not None else (os.environ.get(IDEMPOTENCY_ENV) or None)
    if value is None:
        return str(uuid.uuid4())
    if not IDEMPOTENCY_KEY.fullmatch(value):
        raise cli_contract.CliError(
            "usage_error",
            "--idempotency-key is 1 to 128 letters, digits, '.', '_', ':' or '-'.",
            exit_code=cli_contract.EXIT_USAGE,
        )
    return value


def derived_uuid(key: str, purpose: str) -> str:
    """A UUID for one step of a command run with ``key`` (the website keys some steps by UUID):
    the key itself when it is a UUID and the step is the command's own, else a UUID derived from
    both, so a retry with the same key sends the same one."""
    try:
        if purpose == "" and str(uuid.UUID(key)) == key:
            return key
    except ValueError:
        pass
    return str(uuid.uuid5(_NAMESPACE, f"{key}\x00{purpose}"))


def _user_agent() -> str:
    try:
        from importlib.metadata import version

        return f"chutes-vms-cli/{version('chutes')}"
    except Exception:  # noqa: BLE001 - only a label
        return "chutes-vms-cli"


def _read(response) -> object:
    raw = bytearray()
    for chunk in response.iter_content(65536):
        raw.extend(chunk)
        if len(raw) > MAX_ANSWER:
            raise ValueError("The website's answer exceeds 8 MiB.")
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _notice(text) -> None:
    import typer

    typer.echo(text, err=True)


def _query(params: Optional[dict]) -> str:
    """``params`` as the query string a signed request sends (``None`` values left out)."""
    if not params:
        return ""
    return urlencode([(name, value) for name, value in params.items() if value is not None], doseq=True)


class _Signed:
    """A hotkey-signed request's fixed parts: the URL and body bytes exactly as sent, and the
    receiver; ``headers()`` signs one attempt with a fresh nonce."""

    def __init__(self, profile: str, found: Credential, method: str, origin: str, path: str, body,
                 params: Optional[dict]):
        query = _query(params)
        # The URL as ``requests`` sends it, so the signed target is the one on the wire.
        self.url = requests.utils.requote_uri(origin + PREFIX + path + ("?" + query if query else ""))
        self.target = self.url[len(origin):]
        self.data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        self.profile, self.found, self.method = profile, found, method
        self.receiver = vms_gamma.receiver(profile, found.gamma)

    def headers(self) -> dict:
        return self.found.signer.headers(self.method, self.target, self.data or b"", self.receiver)

    def refresh_receiver(self) -> bool:
        """After the site refused the receiver: the site's current one (saved again when it came
        from the saved config). True when it changed."""
        current = vms_gamma.receiver(self.profile, self.found.gamma, fresh=True)
        if current == self.receiver:
            return False
        self.receiver = current
        config = self.found.gamma
        if config.source == "file":
            vms_gamma.write_config(self.profile, self.found.signer, config.wallet_path, current)
        config.receiver = current
        return True


def gamma_headers(profile: str, method: str, url: str, data: Optional[bytes], token: str) -> dict:
    """The btauth/1 headers of one CLI broker call (``website_auth``) of the hotkey named by
    ``token`` (``gamma:<address>``), for ``url`` and ``data`` exactly as sent."""
    from chutes.entrypoint import website_auth

    found = credential(profile)
    if found is None or found.kind != GAMMA or found.token != token:
        raise cli_contract.CliError(
            "not_signed_in", "The hotkey this command was started with is no longer configured.",
            exit_code=cli_contract.EXIT_AUTH, hint="Run vms auth gamma again.",
        )
    origin = website_auth._profile(profile)["origin"]
    if not url.startswith(origin + "/"):
        raise ValueError("A signed request goes only to the profile's own origin.")
    return found.signer.headers(
        method, url[len(origin):], data or b"", vms_gamma.receiver(profile, found.gamma)
    )


def refresh_gamma_receiver(profile: str, token: str) -> bool:
    """``_Signed.refresh_receiver`` for a CLI broker call: True when the site's receiver changed."""
    found = credential(profile)
    if found is None or found.kind != GAMMA or found.token != token:
        return False
    previous = vms_gamma.receiver(profile, found.gamma)
    current = vms_gamma.receiver(profile, found.gamma, fresh=True)
    if current == previous:
        return False
    if found.gamma.source == "file":
        vms_gamma.write_config(profile, found.signer, found.gamma.wallet_path, current)
    return True


def request(
    profile: str,
    method: str,
    path: str,
    *,
    body=None,
    params: Optional[dict] = None,
    idempotency: Optional[str] = None,
    credential: Optional[Credential] = None,
    authenticated: bool = True,
    read: Optional[bool] = None,
):
    """One ``/api/v1`` request to ``profile``'s fixed origin; the answer's JSON, or
    :class:`ApiError`. A 429 is sent again as ``rate_limit`` allows (always for a read or a
    request with an Idempotency-Key, whose replay is safe), and a 409 ``idempotency_in_progress``
    after its ``Retry-After``, within the same waiting budget. A hotkey-signed request signs
    every attempt again, and is sent once more with the site's current receiver if the site
    refused the one it named (``gamma_receiver``)."""
    from chutes.entrypoint import website_auth

    origin = website_auth._profile(profile)["origin"]
    headers = {
        "Accept": "application/json",
        "User-Agent": _user_agent(),
        website_auth.CAPABILITIES_HEADER: ", ".join(website_auth.client_capabilities(profile)),
    }
    signed = None
    if authenticated:
        found = credential or require(profile)
        if found.kind == GAMMA:
            signed = _Signed(profile, found, method, origin, path, body, params)
        else:
            headers["Authorization"] = "Bearer " + found.key
    if body is not None:
        headers["Content-Type"] = "application/json"
    if idempotency is not None:
        headers["Idempotency-Key"] = idempotency
    read = method in ("GET", "HEAD") if read is None else read
    url = origin + PREFIX + path

    def send(session):
        if signed is None:
            return session.request(
                method, url, json=body, params=params, headers=headers, timeout=(5, 120),
                allow_redirects=False, stream=True,
            )
        return session.request(
            method, signed.url, data=signed.data, headers={**headers, **signed.headers()},
            timeout=(5, 120), allow_redirects=False, stream=True,
        )

    budget, waited = rate_limit.max_wait(), 0.0
    receiver_refreshed = False
    for attempt in range(IN_PROGRESS_ATTEMPTS):
        with requests.Session() as session:
            session.trust_env = False
            with rate_limit.send(
                lambda: send(session),
                read=read or idempotency is not None,
                label=f"{method} {PREFIX}{path}",
                notice=_notice,
            ) as response:
                status = response.status_code
                answer = _read(response)
                if 200 <= status < 300:
                    return answer
                error = error_from(status, response.headers, answer, method=method, path=path)
        if error.code == "gamma_receiver" and signed is not None and not receiver_refreshed:
            receiver_refreshed = True
            if signed.refresh_receiver():
                continue
            raise error
        if error.code != "idempotency_in_progress" or idempotency is None:
            raise error
        wait = float(max(error.retry_after or 2, 1))
        if waited + wait > budget:
            raise error
        _notice(
            f"{method} {PREFIX}{path}: the first request with this idempotency key is still "
            f"running; asking again in {math.ceil(wait)} s."
        )
        _sleep(wait)
        waited += wait
    raise error


# --- what this site's API takes -------------------------------------------------------------------

_documents: dict = {}


def openapi(profile: str) -> dict:
    """The site's published API document (``/api/v1/openapi.json``, public), read once per
    process."""
    if profile not in _documents:
        answer = request(profile, "GET", "/openapi.json", authenticated=False)
        _documents[profile] = answer if isinstance(answer, dict) else {}
    return _documents[profile]


def _properties(document: dict, schema) -> dict:
    if isinstance(schema, dict) and "$ref" in schema:
        schema = (document.get("components") or {}).get("schemas", {}).get(schema["$ref"].rsplit("/", 1)[-1])
    if isinstance(schema, dict) and isinstance(schema.get("anyOf"), list):
        for item in schema["anyOf"]:
            found = _properties(document, item)
            if found:
                return found
    return (schema or {}).get("properties") or {} if isinstance(schema, dict) else {}


def _body_fields(document: dict, method: str, path: str) -> set:
    operation = ((document.get("paths") or {}).get(PREFIX + path) or {}).get(method.lower()) or {}
    content = ((operation.get("requestBody") or {}).get("content") or {}).get("application/json") or {}
    return set(_properties(document, content.get("schema")))


def _query_parameters(document: dict, method: str, path: str) -> set:
    operation = ((document.get("paths") or {}).get(PREFIX + path) or {}).get(method.lower()) or {}
    return {item.get("name") for item in operation.get("parameters") or () if item.get("in") == "query"}


# Each optional field of a create, and where the site's document must name it before it is sent.
FEATURES = {
    "container_ttl": ("POST", "/containers/reviews/{review_id}/launch", "ttl_seconds"),
    "container_labels": ("POST", "/containers/reviews/{review_id}/launch", "labels"),
    "vm_ttl": ("POST", "/vms/reviews/{review_id}/launch", "ttl_seconds"),
    "vm_labels": ("POST", "/vms/reviews/{review_id}/launch", "labels"),
    "key_budget": ("POST", "/auth/device", "budget_usd"),
}
FILTERS = {
    "container_label_filter": ("GET", "/containers", "label"),
    "cloud_label_filter": ("GET", "/traditional-cloud/containers", "label"),
    "vm_label_filter": ("GET", "/vms", "label"),
}


def supports(profile: str, feature: str) -> bool:
    """Whether the site's API takes ``feature`` (a :data:`FEATURES` or :data:`FILTERS` name): a
    field the site does not name is never sent, so it can't be dropped silently."""
    document = openapi(profile)
    if feature in FEATURES:
        method, path, name = FEATURES[feature]
        return name in _body_fields(document, method, path)
    method, path, name = FILTERS[feature]
    return name in _query_parameters(document, method, path)


def require_feature(profile: str, feature: str, flag: str) -> None:
    """Refuse ``flag`` (exit 2) before anything is sent when the site's API does not take it."""
    if not supports(profile, feature):
        raise cli_contract.CliError(
            "option_unsupported",
            f"{flag} is not offered by this site's API yet: nothing was sent.",
            exit_code=cli_contract.EXIT_USAGE,
        )
