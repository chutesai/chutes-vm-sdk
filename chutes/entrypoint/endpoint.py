"""``chutes endpoint``: save an endpoint's trust file, manage its keys, call it.

``trust save`` writes the website's endpoint trust record, checked as ``chutes trust save`` checks
a deployment (``chutes.endpoint.trust``), once to ``~/.chutes/endpoints/<id>.json``. ``call``
verifies the instance, then encrypts to it with E2E v2 (``chutes.endpoint.EndpointClient``),
reading the key from ``--key-file`` or ``$CHUTES_ENDPOINT_KEY``, never the command line. ``vm`` is
``chutes.entrypoint.vm_endpoint``. A trust file stays bound to the profile it was saved under; the
website relays the requests for the paired session (:func:`cli_request`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import List, Optional

import requests
import typer

endpoint_app = typer.Typer(
    no_args_is_help=True,
    help="Call a vms.chutes.ai endpoint: verify its machine first, then encrypt to it.",
)
trust_app = typer.Typer(no_args_is_help=True, help="Save an endpoint's trust file (written once).")
keys_app = typer.Typer(no_args_is_help=True, help="Create, list and revoke your endpoint keys.")
endpoint_app.add_typer(trust_app, name="trust")
endpoint_app.add_typer(keys_app, name="keys")


def _register_vm_app():
    from chutes.entrypoint.vm_endpoint import vm_app

    endpoint_app.add_typer(vm_app, name="vm")


_register_vm_app()

KEY_ENV = "CHUTES_ENDPOINT_KEY"
MAX_DATA_BYTES = 32 * 1024 * 1024
MAX_ANSWER_BYTES = 2 * 1024 * 1024
_KEY_ID = re.compile(r"[0-9a-f]{32}")


def _auth():
    from chutes.entrypoint import website_auth

    return website_auth


def required_profile(profile):
    """The command's website: ``--profile``, else the installation's default."""
    return _auth().required_profile(profile)


PROFILE_HELP = "The website: vms. Default: the site this client was installed for."


def _inert(value) -> str:
    from chutes.entrypoint.website_auth import _inert as inert

    return inert(value)


def _fail(exc, code=None):
    """Stop with ``exc`` under the agent contract (its exit code and error object)."""
    from chutes import cli_contract

    cli_contract.fail(exc)


OPERATIONS = (
    "trust-record",
    "keys-create",
    "keys-list",
    "keys-revoke",
    # Your own TDX VM endpoints.
    "vm-status",
    "vm-replicas",
    "vm-delete",
    "vm-deploy",
)
# The operations that only read: a rate-limited one is sent again (``chutes.util.rate_limit``).
READ_OPERATIONS = frozenset({"trust-record", "keys-list", "vm-status"})
# The website's codes with their own sentence; any other code is named as it is.
WEBSITE_PROBLEMS = {
    "endpoint_not_found": "The website shows you no such endpoint.",
    "endpoint_forbidden": "This endpoint is not yours to do that with.",
    "endpoint_trust_record_not_found": (
        "The website has no trust record for this endpoint: it was not deployed through this "
        "site, its creation has not finished, or it was removed."
    ),
    "endpoint_trust_record_mismatch": (
        "The validator's endpoint differs from the website's launch record; do not call it."
    ),
    "update_program_client": (
        "This endpoint needs a newer program client: install the one the website serves."
    ),
    "endpoint_not_vm": "This endpoint does not run its own TDX VM.",
    "cvm_endpoint_not_stopped": (
        "Scale the endpoint to 0 replicas and wait for its VMs to be deleted first."
    ),
    "cvm_endpoint_disabled": "The endpoint is disabled: it cannot be scaled up.",
    "cvm_instance_limit": "Your account holds as many TDX VMs as it may.",
    "cvm_capacity": "The site runs as many TDX VMs as it takes now.",
    "beta_tdx_vm_limit": "Your account holds as many TDX VMs as it may.",
    "vm_endpoint_needs_approval": "This review waits for Chutes to approve its key-service port.",
}


# A code whose sentence depends on the operation: the website refuses keys-create with
# endpoint_forbidden only to the owner of an isolated endpoint (its callers create their keys).
OPERATION_PROBLEMS = {
    ("keys-create", "endpoint_forbidden"): (
        "You can't call your own isolated endpoint: only the callers you listed create keys."
    ),
}


class WebsiteRefusal(ValueError):
    def __init__(self, operation, status, code, profile=None):
        self.status, self.code = status, code
        text = (
            f"The website refused endpoints/{operation} (HTTP {status}"
            + (f", {code}" if code else "")
            + ")."
        )
        if (operation, code) in OPERATION_PROBLEMS:
            text += " " + OPERATION_PROBLEMS[(operation, code)]
        elif code in WEBSITE_PROBLEMS:
            text += " " + WEBSITE_PROBLEMS[code]
        elif status == 401:
            from chutes.entrypoint import website_auth as auth

            flag = auth.profile_flag(profile) if profile else " --profile <profile>"
            text += f" Sign in again: vms auth login{flag}."
        super().__init__(text)


def cli_request(profile, operation, body):
    """``POST /api/compute/cli/endpoints/<operation>`` with the paired CLI session, or
    ``/api/v1/cli/endpoints/<operation>`` with a vms API key (``vms auth login``): the
    profile's fixed origin, ``Authorization: Bearer <credential>``,
    this client's capabilities, no redirects, no proxy settings, a bounded JSON answer. A refusal
    is :class:`WebsiteRefusal` with its status and ``X-Compute-Problem`` code."""
    from chutes.entrypoint import website_auth as auth

    if operation not in OPERATIONS:
        raise ValueError("Unsupported endpoint operation.")
    auth._profile(profile)
    credential = auth._load(profile)
    token = credential["access_token"]
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        auth.CAPABILITIES_HEADER: ", ".join(auth.client_capabilities(profile)),
    }
    from chutes.util import rate_limit

    # A vms API key's (or a hotkey's) calls go to /api/v1/cli/endpoints/<operation>, a paired
    # session's to /api/compute/cli/endpoints/<operation>; the origin is the profile's either way.
    url = auth.cli_url(profile, "endpoints/" + operation, token)
    # A hotkey signs the body bytes it sends, and every attempt again.
    data = json.dumps(body, separators=(",", ":")).encode() if auth.token_is_gamma(token) else None

    def send(session):
        if data is not None:
            return session.request(
                "POST",
                url,
                data=data,
                headers={**headers, **auth.credential_headers(profile, "POST", url, data, token)},
                timeout=(5, 60),
                allow_redirects=False,
                stream=True,
            )
        return session.request(
            "POST",
            url,
            json=body,
            headers={**headers, **auth.credential_headers(profile, "POST", url, None, token)},
            timeout=(5, 60),
            allow_redirects=False,
            stream=True,
        )

    with requests.Session() as session:
        session.trust_env = False
        with rate_limit.send(
            lambda: send(session),
            read=operation in READ_OPERATIONS,
            label=f"endpoints/{operation}",
            notice=lambda text: typer.echo(text, err=True),
        ) as response:
            raw = bytearray()
            for chunk in response.iter_content(65536):
                raw.extend(chunk)
                if len(raw) > MAX_ANSWER_BYTES:
                    raise ValueError("The website's answer exceeds 2 MiB.")
            if not 200 <= response.status_code < 300:
                raise WebsiteRefusal(
                    operation, response.status_code, auth._problem_code(response), profile
                )
    try:
        value = json.loads(bytes(raw)) if raw else {}
    except ValueError:
        raise ValueError("The website's answer is not JSON.") from None
    if not isinstance(value, dict):
        raise ValueError("The website's answer is not a JSON object.")
    return value


# --- trust save ----------------------------------------------------------------------------------


def _vm_options_given(vm_options) -> bool:
    return any(
        value not in (None, (), [])
        for value in (
            vm_options.get("measurement_key_sha256"),
            vm_options.get("image_sha256"),
            vm_options.get("output_check"),
            tuple(vm_options.get("markers") or ()),
        )
    )


def _vm_pins_differ(trust, callers, vm_options) -> bool:
    """A saved v3 file and the pins given now (each one given only; the markers as a set, since
    each is distinct and their order means nothing to the check)."""
    vm = trust.vm
    check = trust.output_check
    given_check = vm_options.get("output_check")
    markers = set(vm_options.get("markers") or ())
    return (
        (vm_options.get("measurement_key_sha256") not in (None, vm["measurement_key_sha256"]))
        or (vm_options.get("image_sha256") not in (None, vm["image_sha256"]))
        or (
            callers is not None
            and {owner_trust_canonical(item) for item in callers} != set(trust.callers)
        )
        or (given_check is not None and (check is None or markers != set(check["markers"])))
    )


def ensure_saved(
    profile,
    endpoint,
    image_digests=(),
    code_sha256s=(),
    callers=None,
    vm_options=None,
):
    """``chutes endpoint trust save``. Returns ``(trust, existed)``. ``vm_options`` (a TDX VM
    endpoint's: ``measurement_key_sha256``, ``image_sha256``, ``output_check``, ``markers``) are
    refused for a container endpoint, and the container pins for a TDX VM endpoint."""
    from chutes.endpoint import trust as endpoint_trust
    from chutes.entrypoint import website_auth as auth

    vm_options = dict(vm_options or {})
    # Accept fingerprints in upper case or with group separators, as owners copy them.
    for name, flag in (
        ("measurement_key_sha256", "--measurement-key-sha256"),
        ("image_sha256", "--image-sha256"),
    ):
        vm_options[name] = endpoint_trust.normalize_sha256(vm_options.get(name), flag)
    container_pins = bool(image_digests or code_sha256s)
    auth._profile(profile)
    endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
    directory = endpoint_trust.ensure_endpoints_dir()
    path = directory / f"{endpoint_id}.json"
    if os.path.lexists(path):
        # Written once: an existing file is only read back, never rewritten.
        trust = endpoint_trust.load(path)
        if trust.endpoint_id != endpoint_id or trust.profile != profile:
            raise endpoint_trust.EndpointTrustRefusal(
                "endpoint_trust_invalid",
                f"The endpoint trust file {path} is for another endpoint or profile. It is not "
                "overwritten.",
            )
        if trust.kind == endpoint_trust.VM_KIND:
            if container_pins:
                raise ValueError(_VM_FLAGS_LINE)
            differs = _vm_pins_differ(trust, callers, vm_options)
        else:
            if _vm_options_given(vm_options):
                raise ValueError(_CONTAINER_FLAGS_LINE)
            pinned_callers = (
                None if callers is None else {owner_trust_canonical(item) for item in callers}
            )
            differs = (
                (image_digests and set(image_digests) != set(trust.pins["image_digests"]))
                or (code_sha256s and set(code_sha256s) != set(trust.pins["code_sha256s"]))
                or (pinned_callers is not None and pinned_callers != set(trust.callers))
            )
        if differs:
            raise endpoint_trust.EndpointTrustRefusal(
                "endpoint_trust_exists",
                f"An endpoint trust file with other pins exists: {path}. It is written once; "
                "remove it yourself to save other pins.",
            )
        return trust, True
    record = cli_request(profile, "trust-record", {"endpoint_id": endpoint_id})
    if isinstance(record, dict) and record.get("schema") == endpoint_trust.RECORD_SCHEMA_V2:
        if container_pins:
            raise ValueError(_VM_FLAGS_LINE)
        value = endpoint_trust.vm_document_from_record(
            profile,
            endpoint_id,
            record,
            measurement_key_sha256=vm_options.get("measurement_key_sha256"),
            image_sha256=vm_options.get("image_sha256"),
            callers=callers,
            output_check=vm_options.get("output_check"),
            markers=tuple(vm_options.get("markers") or ()),
        )
    else:
        if _vm_options_given(vm_options):
            raise ValueError(_CONTAINER_FLAGS_LINE)
        value = endpoint_trust.document_from_record(
            profile,
            endpoint_id,
            record,
            image_digests=image_digests,
            code_sha256s=code_sha256s,
            callers=callers,
        )
    try:
        return endpoint_trust.write_once(endpoint_id, value), False
    except FileExistsError:
        raise ValueError(
            f"An endpoint trust file appeared while saving: {path}. Run the command again."
        ) from None


_VM_FLAGS_LINE = (
    "This endpoint runs its owner's own TDX VM: --image-digest and --code-sha256 are a "
    "container endpoint's; it takes --measurement-key-sha256, --image-sha256 and --output-check."
)
_CONTAINER_FLAGS_LINE = (
    "--measurement-key-sha256, --image-sha256, --output-check and --marker are for an endpoint "
    "that runs its owner's own TDX VM; this one is a container endpoint."
)


def owner_trust_canonical(value):
    from chutes.entrypoint.owner_trust import canonical_uuid

    return canonical_uuid(value) or value


CALLERS_LINE = (
    "Every listed caller is trusted as much as the owner's code: the owner chose this set, and "
    "the endpoint's code can answer any caller with what it received. A call is refused when "
    "the endpoint's current callers differ from these."
)


# What an isolated endpoint's owner gives up, and who enforces it: the machine (its signed runtime
# statement, which ``chutes endpoint call`` checks before it encrypts anything) and the validator
# (the launch's signed isolation claim, its own rules, and who may call).
ISOLATED_LINE = (
    "Isolated: the owner has no access to the running container. The machine enforces this (no "
    "shell, tunnel, logs, output files, ports, volume, root or outbound access) and states it, "
    "with these callers, in its signed runtime statement, which this client checks before every "
    "call. Chutes' validator signs the launch's isolation claim, enforces the same rules and "
    "alone decides who may call."
)


def callers_text(trust) -> str:
    return ", ".join(trust.callers) or "anyone with one of your keys (owner mode)"


def call_problem(exc, path: str, stream: bool):
    """What ``chutes endpoint call`` prints for a refusal: the command's own words where the
    library's name a Python argument or only a code; else the refusal itself."""
    from chutes.endpoint import EndpointHTTPError, EndpointRefusal

    if isinstance(exc, EndpointRefusal) and exc.code == "endpoint_stream_mismatch":
        return f"{path} doesn't stream: call it without --stream." if stream else (
            f"{path} streams: add --stream."
        )
    if isinstance(exc, EndpointHTTPError) and not exc.encrypted and exc.status == 401 and (
        exc.code == "endpoint_key_invalid"
    ):
        return "This key was revoked or isn't a key of this endpoint."
    return exc


VM_LINE = (
    "This endpoint runs its owner's own Intel TDX VM image on Google Cloud, with no Chutes code "
    "inside. Before every call to a new VM (and at least every 15 minutes) this client checks its "
    "quote with Intel's collateral, Google's record of the instance in Chutes' customer-VM project, "
    "the boot measurements the owner signed for this image, and that the quote binds the key it "
    "encrypts to. Chutes isolates the VM from the network; what the owner's code does with what it "
    "receives is the owner's."
)


def _print_vm_trust(trust, existed):
    def echo(text):
        typer.echo(_inert(text))

    vm, platform = trust.vm, trust.vm_platform
    echo(
        ("Endpoint trust file already saved: " if existed else "Saved endpoint trust file: ")
        + str(trust.path)
    )
    echo(f"sha256: {trust.sha256}")
    echo(
        f"Endpoint {trust.endpoint_id} · owner {trust.owner} · mode {trust.mode} · your own TDX VM"
    )
    echo(f"Image {vm['image_id']} · archive sha256 {vm['image_sha256']}")
    echo(f"Measurement key sha256: {vm['measurement_key_sha256']}")
    echo(
        f"Machine type {vm['machine_type']} · region {vm['region']} · Chutes' customer-VM project "
        + ", ".join(platform["project_numbers"])
    )
    floor = platform["firmware_floor"]
    echo(
        f"Firmware floor: changelist {floor['min_cl_spec']}, SVN {floor['min_svn']}, "
        f"{len(floor['denied_builds'])} denied build(s)"
    )
    echo(f"Callers: {callers_text(trust)}")
    if trust.callers:
        echo(CALLERS_LINE)
    echo(
        "Routes: "
        + ", ".join(
            f"{route['path']}{' (stream)' if route['stream'] else ''}" for route in trust.routes
        )
    )
    check = trust.output_check
    echo(
        "Output check: "
        + (
            f"extractive ({check['rule']}), markers " + (", ".join(check["markers"]) or "none")
            if check is not None
            else "off"
        )
    )
    echo(VM_LINE)
    echo(
        f"Call with: chutes endpoint call {trust.endpoint_id} <path> --data '<json>' "
        f"--key-file <key file> (or ${KEY_ENV})"
    )


def _print_trust(trust, existed):
    from chutes.endpoint import trust as endpoint_trust

    if trust.kind == endpoint_trust.VM_KIND:
        _print_vm_trust(trust, existed)
        return
    deployment = trust.deployment
    platform = trust.platform

    def echo(text):
        typer.echo(_inert(text))

    echo(
        ("Endpoint trust file already saved: " if existed else "Saved endpoint trust file: ")
        + str(trust.path)
    )
    echo(f"sha256: {trust.sha256}")
    echo(f"Endpoint {trust.endpoint_id} · owner {trust.owner} · mode {trust.mode}")
    where = (
        f"bare metal {platform['tee_type']} (release {platform['release_id']}, receipt "
        f"{deployment['anchors']['receipt_ids'][0]})"
        if trust.bare_metal
        else f"GCP {platform['tee_type']} {platform['measurement_name']} (release {platform['release_id']}, "
        f"zone {deployment['instance_policy']['zone']})"
    )
    echo(f"Platform: {where}")
    echo(f"Callers: {callers_text(trust)}")
    if trust.callers:
        echo(CALLERS_LINE)
    echo("Image digests: " + ", ".join(trust.pins["image_digests"]))
    echo("Code sha256: " + ", ".join(trust.pins["code_sha256s"]))
    echo(
        "Routes: "
        + ", ".join(
            f"{route['path']}{' (stream)' if route['stream'] else ''}" for route in trust.routes
        )
    )
    if trust.mode == "isolated":
        echo(ISOLATED_LINE)
    echo(
        f"Call with: chutes endpoint call {trust.endpoint_id} <path> --data '<json>' "
        f"--key-file <key file> (or ${KEY_ENV})"
    )


@trust_app.command("save")
def trust_save(
    endpoint: str = typer.Argument(..., help="The endpoint id (the endpoint's chute id)."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    image_digest: Optional[List[str]] = typer.Option(
        None, "--image-digest", help="An accepted container image digest (sha256:...); repeatable."
    ),
    code_sha256: Optional[List[str]] = typer.Option(
        None, "--code-sha256", help="An accepted code hash (64 hex); repeatable."
    ),
    callers: Optional[List[str]] = typer.Option(
        None,
        "--callers",
        help="A caller account (user id) you accept; repeatable. The endpoint's set must be "
        "exactly these.",
    ),
    measurement_key_sha256: Optional[str] = typer.Option(
        None,
        "--measurement-key-sha256",
        help="Your own TDX VM endpoint (required for one): the SHA-256 of its owner's measurement "
        "key, as the owner gave it to you outside this website (64 hex digits; upper case and "
        "spaces, colons or hyphens between groups are accepted).",
    ),
    image_sha256: Optional[str] = typer.Option(
        None,
        "--image-sha256",
        help="Your own TDX VM endpoint: the image archive sha256 you accept.",
    ),
    output_check: Optional[str] = typer.Option(
        None,
        "--output-check",
        help="Your own TDX VM endpoint: extractive-v1 checks that every answer is made of words of "
        "the request's own messages, in order (non-streaming routes only).",
    ),
    marker: Optional[List[str]] = typer.Option(
        None, "--marker", help="A marker word the extractive check admits; repeatable, 0 to 16."
    ),
):
    """Save the endpoint's trust file: its base image or release receipt checked against the keys
    built into this client, its owner, chute, routes, and the image digests and code hashes you
    accept (default: the ones the website's record names). For an endpoint that runs its owner's
    own TDX VM: the site's signed customer-VM platform, the image and the owner's measurement key
    (--measurement-key-sha256 is required). Written once."""
    try:
        trust, existed = ensure_saved(
            required_profile(profile),
            endpoint,
            image_digest or (),
            code_sha256 or (),
            callers or None,
            vm_options={
                "measurement_key_sha256": measurement_key_sha256,
                "image_sha256": image_sha256,
                "output_check": output_check,
                "markers": tuple(marker or ()),
            },
        )
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    _print_trust(trust, existed)
    from chutes import cli_contract

    cli_contract.result(
        "endpoint_trust",
        trust.endpoint_id,
        trust_file=str(trust.path),
        sha256=trust.sha256,
        mode=trust.mode,
        already_saved=bool(existed),
    )


# --- keys ----------------------------------------------------------------------------------------


def _full_key(answer) -> str:
    """The key a create answer shows once: ``secret`` is the whole
    ``X-Chutes-Endpoint-Key`` value, ``cek_<key_id>_<secret>``, naming the answer's ``key_id``."""
    from chutes.endpoint.client import KEY_PATTERN

    secret, key_id = answer.get("secret"), answer.get("key_id")
    if (
        not isinstance(secret, str)
        or KEY_PATTERN.fullmatch(secret) is None
        or not isinstance(key_id, str)
        or secret[4:36] != key_id
    ):
        raise ValueError("The website's answer carries no endpoint key for the key it names.")
    return secret


def create_key(profile, endpoint_id, name):
    return cli_request(profile, "keys-create", {"endpoint_id": endpoint_id, "name": name})


def list_keys(profile, endpoint_id):
    answer = cli_request(profile, "keys-list", {"endpoint_id": endpoint_id})
    items = answer.get("items")
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("The website's key list is malformed.")
    return items


def revoke_key(profile, endpoint_id, key_id):
    return cli_request(profile, "keys-revoke", {"endpoint_id": endpoint_id, "key_id": key_id})


def _write_key_file(path: Path, key: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(key + "\n")


@keys_app.command("create")
def keys_create(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    name: str = typer.Option(..., help="A name for the key."),
    out: Optional[Path] = typer.Option(
        None, help="Write the key to this new file (mode 0600) instead of printing it."
    ),
):
    """Create an endpoint key. It is shown once."""
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        if not 1 <= len(name) <= 64 or not name.isprintable():
            raise ValueError("--name is 1 to 64 printable characters.")
        answer = create_key(required_profile(profile), endpoint_id, name)
        key = _full_key(answer)
        if out is not None:
            _write_key_file(out, key)
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    from chutes import cli_contract

    typer.echo(_inert(f"Created key {key[4:36]} ({name}) for endpoint {endpoint_id}."))
    if out is not None:
        typer.echo(_inert(f"Key written to {out} (mode 0600). It is not shown again."))
        cli_contract.result(
            "endpoint_key", key[4:36], endpoint_id=endpoint_id, name=name, key_file=str(out)
        )
    else:
        if not cli_contract.json_mode():
            typer.echo(key)
        typer.echo("Store it now: it is not shown again.", err=True)
        cli_contract.result("endpoint_key", key[4:36], endpoint_id=endpoint_id, name=name, key=key)


@keys_app.command("list")
def keys_list(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """List your keys of the endpoint (no secret is ever listed)."""
    from chutes.endpoint import trust as endpoint_trust

    try:
        items = list_keys(required_profile(profile), endpoint_trust.canonical_endpoint_id(endpoint))
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    from chutes import cli_contract

    if not items:
        typer.echo("No keys.")
    for item in items:
        state = "revoked" if item.get("revoked_at") else "live"
        typer.echo(
            _inert(
                f"{item.get('key_id')}  {item.get('name')}  {state}  created {item.get('created_at')}"
                f"  last used {item.get('last_used_at') or 'never'}"
            )
        )
    cli_contract.items(
        "endpoint_key_list",
        (
            {
                "kind": "endpoint_key",
                "id": item.get("key_id"),
                "name": item.get("name"),
                "state": "revoked" if item.get("revoked_at") else "live",
                "created_at": item.get("created_at"),
                "last_used_at": item.get("last_used_at"),
                "revoked_at": item.get("revoked_at"),
            }
            for item in items
        ),
        endpoint_id=endpoint_trust.canonical_endpoint_id(endpoint),
    )


@keys_app.command("revoke")
def keys_revoke(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    key_id: str = typer.Argument(..., help="The key id (32 hex)."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help="Revoke without asking (needed without a terminal)."),
):
    """Revoke one of your endpoint keys (it cannot be undone)."""
    from chutes import cli_contract
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        if not _KEY_ID.fullmatch(key_id):
            raise cli_contract.CliError(
                "usage_error", "A key id is 32 lowercase hexadecimal characters.",
                exit_code=cli_contract.EXIT_USAGE,
            )
        site = required_profile(profile)
        if not cli_contract.confirm(
            f"Revoke key {key_id} of endpoint {endpoint_id}? It cannot be undone.",
            yes=yes,
            what="Revoking an endpoint key",
        ):
            raise cli_contract.CliError("declined", "Nothing was revoked.")
        answer = revoke_key(site, endpoint_id, key_id)
        if answer.get("revoked") is not True:
            raise ValueError("The website did not confirm the revocation.")
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        _fail(exc)
    typer.echo(_inert(f"Revoked key {key_id}."))
    cli_contract.result("endpoint_key", key_id, endpoint_id=endpoint_id, revoked=True)


# --- call ----------------------------------------------------------------------------------------


def read_key(key_file: Optional[Path]) -> str:
    """The endpoint key from ``--key-file`` (yours, not readable by others) or ``$CHUTES_ENDPOINT_KEY``."""
    if key_file is not None:
        descriptor = os.open(key_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                from chutes.cli_contract import InputError

                raise InputError("--key-file must be a regular file of yours with mode 0600.")
            return stream.read(512).decode("ascii", "replace").strip()
    value = os.environ.get(KEY_ENV)
    if not value:
        from chutes.cli_contract import InputError

        raise InputError(f"Give the endpoint key with --key-file or ${KEY_ENV}.")
    return value.strip()


def read_data(data: str):
    """``--data``: a JSON object, or ``@FILE`` naming one."""
    if data.startswith("@"):
        with open(data[1:], "rb") as stream:
            raw = stream.read(MAX_DATA_BYTES + 1)
        if len(raw) > MAX_DATA_BYTES:
            raise ValueError(f"--data exceeds {MAX_DATA_BYTES} bytes.")
    else:
        raw = data.encode("utf-8")
    from chutes.cli_contract import InputError

    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise InputError("--data is not JSON.") from None
    if not isinstance(value, dict):
        raise InputError("--data must be a JSON object.")
    return value


def _render(rows, *, only_failed):
    """The check's rows on standard error (standard output carries the answer only)."""
    from chutes.entrypoint.confidential import err_console
    from chutes.entrypoint.runtime_statement_check import _render as render

    render(rows, only_failed=only_failed, details=True, out=err_console)


def _print_answer(answer):
    if isinstance(answer, (bytes, bytearray)):
        sys.stdout.buffer.write(bytes(answer))
        sys.stdout.buffer.flush()
    else:
        typer.echo(json.dumps(answer, indent=2, ensure_ascii=False))


def _json_answer(endpoint_id, path, answer, *, stream: bool, plain: bool) -> None:
    """``endpoint call --json``: the answer in the result object (``answer`` for JSON, else
    ``text``, or ``answer_base64`` for bytes that are not UTF-8; a stream's chunks joined)."""
    import base64

    from chutes import cli_contract

    fields = {"path": path, "verified": not plain, "stream": stream}
    if stream:
        answer = b"".join(bytes(chunk) for chunk in answer)
    if isinstance(answer, (bytes, bytearray)):
        try:
            fields["text"] = bytes(answer).decode("utf-8")
        except UnicodeDecodeError:
            fields["answer_base64"] = base64.b64encode(bytes(answer)).decode("ascii")
    else:
        fields["answer"] = answer
    cli_contract.result("endpoint_call", endpoint_id, **fields)


@endpoint_app.command("call")
def call(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    path: str = typer.Argument(..., help="A declared route path, e.g. /v1/generate."),
    data: str = typer.Option(..., "--data", help="The JSON object to send, or @FILE."),
    stream: bool = typer.Option(False, "--stream", help="Call a streaming route (SSE)."),
    plain: bool = typer.Option(
        False, "--plain", help="Owner mode only: the plaintext relay (no end-to-end encryption)."
    ),
    details: bool = typer.Option(False, "--details", help="Print each verification check."),
    trust_file: Optional[Path] = typer.Option(
        None, help="The endpoint trust file (default ~/.chutes/endpoints/<id>.json)."
    ),
    key_file: Optional[Path] = typer.Option(
        None, help=f"A file holding the endpoint key (else ${KEY_ENV})."
    ),
    base_url: Optional[str] = typer.Option(
        None, help="The site validator origin (default: the profile's)."
    ),
    ca_file: Optional[Path] = typer.Option(
        None, help="The validator CA (default: the profile's built-in one)."
    ),
    profile: Optional[str] = typer.Option(
        None,
        help=PROFILE_HELP + " A trust file names its own; with --plain and no trust file, the "
        "site whose validator to call.",
    ),
    affinity: Optional[str] = typer.Option(
        None,
        help="A session key: calls with the same one go to the same instance while it is listed.",
    ),
    require_output_check: bool = typer.Option(
        False, help="Refuse a trust file that does not turn the extractive-output check on."
    ),
):
    """Call an endpoint route. E2E (the default): the instance's runtime statement (or, for your
    own TDX VM, its quote and signed measurements) is verified against your trust file before
    anything is encrypted; the answer is decrypted here."""
    from chutes.endpoint import (
        EndpointClient,
        EndpointError,
        EndpointRefusal,
        EndpointVerificationFailed,
        website_view,
    )
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        body = read_data(data)
        key = read_key(key_file)
        path_file = trust_file or endpoint_trust.default_path(endpoint_id)
        trust = None
        if not plain or trust_file is not None or os.path.lexists(path_file):
            trust = endpoint_trust.load(path_file)
        if trust is not None and trust.mode == "isolated" and plain:
            raise EndpointRefusal(
                "endpoint_e2e_required", "an isolated endpoint takes E2E calls only"
            )
        if trust is not None and profile is not None:
            # The trust file stays bound to the profile it was saved under.
            _auth()._profile(profile)
            if profile != trust.profile:
                raise endpoint_trust.EndpointTrustRefusal(
                    "endpoint_trust_other_profile",
                    f"The endpoint trust file {trust.path} was saved under --profile "
                    f"{trust.profile}, not --profile {profile}.",
                )
        origin = base_url or (
            trust.validator_origin
            if trust is not None
            else endpoint_trust.VALIDATOR_ORIGINS.get(_auth().resolve_profile(profile))
        )
        if origin is None:
            raise ValueError(
                "No site validator is known for this profile: give --base-url and --ca-file."
            )
        # The endpoint's current callers come from its view, through the website with the
        # paired session of the trust file's profile (a key alone reads no view).
        view = website_view(trust.profile) if trust is not None and not plain else None
        client = EndpointClient(
            origin,
            endpoint_id,
            key,
            trust,
            ca_file=ca_file,
            view=view,
            require_output_check=require_output_check,
        )
    except (ValueError, OSError, EndpointError) as exc:
        _fail(exc)
    try:
        if plain:
            answer = client.call_plain(path, body, stream=stream)
        else:
            answer = client.call(path, body, stream=stream, affinity=affinity)
            if details and client.last_rows:
                _render(client.last_rows, only_failed=False)
            if details:
                typer.echo(_inert(f"Callers: {callers_text(trust)}"), err=True)
                if trust.callers:
                    typer.echo(CALLERS_LINE, err=True)
            if client.vm:
                verified = (
                    f"Verified endpoint {endpoint_id}: an Intel TDX VM on Google Cloud in Chutes' "
                    "customer-VM project, booting measurements its owner signed for this image, "
                    "holding the key its quote binds."
                    + (
                        " Its answer passed the extractive-output check and was rebuilt from your "
                        "request's words."
                        if trust.output_check is not None
                        else ""
                    )
                )
            else:
                verified = (
                    f"Verified endpoint {endpoint_id}: the instance's attested key; owner, chute, "
                    "image digest and code hash match your trust file."
                )
            typer.echo(
                _inert(
                    verified
                    + " Sent with E2E v2, bound to this endpoint, instance and route; only the "
                    "instance's sealed "
                    f"{'stream, numbered to its sealed end,' if stream else 'answer, with its status,'}"
                    " is accepted."
                ),
                err=True,
            )
        from chutes import cli_contract

        if cli_contract.json_mode():
            _json_answer(endpoint_id, path, answer, stream=stream, plain=plain)
        elif stream:
            for chunk in answer:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
        else:
            _print_answer(answer)
    except EndpointVerificationFailed as exc:
        _render(exc.rows, only_failed=not details)
        _fail(exc)
    except (EndpointError, ValueError, OSError) as exc:
        if details and client.last_rows:
            _render(client.last_rows, only_failed=False)
        from chutes import cli_contract

        problem = call_problem(exc, path, stream)
        error = cli_contract.classify(exc)
        if isinstance(problem, str):
            error.message = _inert(problem)
        _fail(error)
