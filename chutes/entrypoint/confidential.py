"""`chutes ssh` and `chutes connect` for confidential (Intel TDX / AMD SEV-SNP) instances.

Before any key leaves this computer the client verifies the instance's hardware evidence under the
vendor's chain, its binding to this client's nonce and the attested TLS key, and its measurements
against a signed manifest; on Google Cloud also the instance identity (SEV-SNP: the Google-signed
vTPM AK; TDX: Google's provenance of the instance, chutes-attest 0.6.0 or later). With the owner's
trust file it also checks the agent-signed runtime statement (``runtime_statement_check``).
`chutes ssh` then pushes an SSH key over the attested channel, pins the attested host key and runs
ssh over the attested WireGuard overlay.
"""

import contextlib
import functools
import inspect
import os
import ipaddress
import re
import shlex
import shutil
import stat
import subprocess  # nosec B404 - launches the user's own ssh client with fixed, quoted args
import tempfile
import time
from pathlib import Path
from typing import Iterator, Optional
from uuid import UUID

import typer
from chutes import cli_contract
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from chutes.entrypoint import amd_kds
from chutes.exception import NotConfigured
from chutes.util.api import api_session
from chutes.util.placement_identity import identity_mismatches
from chutes.entrypoint.website_auth import (
    with_connection_profile, active_discovery, connection_details_enabled,
    print_connection_summary, verify_published_manifest, profile_ssh_identity,
    verify_with_vtpm_quote_retry, profile_flag, NATIVE_PROFILE_HELP,
)

# emoji=False: Rich would otherwise replace ``:name:`` codes in served text (a validator-chosen
# ``config_id`` of ``cfg:cross_mark:x`` is not an emoji), even with markup off.
console = Console(emoji=False)
# Refusals printed here are also the agent contract's error message (cli_contract).
err_console = cli_contract.recording_console(stderr=True, emoji=False)


def _verification_failed() -> "typer.Exit":
    """The exit of a printed verification refusal: exit 10, ``verification_failed``."""
    return cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed")


def _refused(code: str = "connection_refused") -> "typer.Exit":
    """The exit of any other printed refusal: exit 1 with ``code``."""
    return cli_contract.stop(cli_contract.EXIT_ERROR, code)


def _no_verdict() -> "typer.Exit":
    """The exit when the GPUs were neither verified nor refused, because a service that the check
    asks gave no answer: exit 12, ``verifier_no_answer``. The same command may be run again."""
    return cli_contract.stop(cli_contract.EXIT_PLATFORM, "verifier_no_answer")


def _printable(value, keep_newlines: bool = False) -> str:
    """``value`` with every non-printable character (ESC, CR, a bidi override; a newline too unless
    ``keep_newlines``) shown as its backslash escape -- for a ``Text``, which reads no markup."""
    return "".join(
        char if char.isprintable() or (keep_newlines and char == "\n")
        else char.encode("unicode_escape").decode("ascii")
        for char in str(value)
    )


def _console_text(value, keep_newlines: bool = False) -> str:
    """``value`` as inert console text. Text the API, the validator, an attested document or a
    certificate chose never acts on the console: every non-printable character (ESC, CR, a bidi
    override; a newline too unless ``keep_newlines``) is shown as its backslash escape, so no
    OSC 8 hyperlink, OSC 52 clipboard write or forged line reaches the terminal, and Rich markup
    is escaped, so no ``[link=...]`` tag, style or stray closing tag is interpreted."""
    return escape(_printable(value, keep_newlines))


# Lowest chutes-attest: 0.2.0 is the first that verifies the tagged public-quote slot and runs the
# validator's dcap-qvl 0.5.3 policy; older versions fail with a misleading "nonce mismatch".
ATTEST_MIN_VERSION = (0, 2, 0)
# GCP TDX: 0.3.0 reads gcp_tdx.identity_key_ids; Connect needs 0.6.0, the first that checks
# Google's provenance of the instance (older results rest on the validator's word alone).
GCP_TDX_MARKER_ATTEST_MIN_VERSION = (0, 3, 0)
GCP_TDX_ATTEST_MIN_VERSION = (0, 6, 0)
# AMD Turin manifests (SNP policy module 2) need chutes-attest 0.4.0.
SNP_ATTEST_MIN_VERSION = (0, 4, 0)
# AMD Siena manifests (SNP policy module 3) need chutes-attest 0.5.0.
SNP_V3_ATTEST_MIN_VERSION = (0, 5, 0)
# The SNP policy module a processor model needs at least, and each module's chutes-attest floor.
_SNP_MODEL_MODULES = {"Turin": 2, "Siena": 3}
_SNP_MODULE_FLOORS = {2: (SNP_ATTEST_MIN_VERSION, "Turin"), 3: (SNP_V3_ATTEST_MIN_VERSION, "Siena")}
# The chutes-attest release (v0.13.0) and commit the install line pins.
CHUTES_ATTEST_REPOSITORY = "https://github.com/chutesai/chutes-attest"
CHUTES_ATTEST_VERSION = "0.13.0"
CHUTES_ATTEST_COMMIT = "deed6720e8ecb544d855cff14b1bb5fe17974a00"
CHUTES_ATTEST_INSTALL = (
    f"pip install git+{CHUTES_ATTEST_REPOSITORY}@{CHUTES_ATTEST_COMMIT}"
)
_ATTEST_HELP = (
    f"chutes-attest is not published on PyPI: install {CHUTES_ATTEST_VERSION} from "
    f"{CHUTES_ATTEST_REPOSITORY} at its pinned commit with: {CHUTES_ATTEST_INSTALL}  (it pulls "
    "dcap-qvl 0.5.3, the version the validator pins)."
)
# `chutes ssh --help` and `chutes connect --help`: where their verifier comes from.
ATTEST_EPILOG = (
    "The verifier is chutes-attest. The program client the website serves includes it. It is "
    f"not published on PyPI; to install it yourself:\n\n{CHUTES_ATTEST_INSTALL}"
)


def _verifier_version_ok(version, floor=ATTEST_MIN_VERSION) -> bool:
    """A final (or post/local) release at or above the floor; pre- and dev releases are refused."""
    if not isinstance(version, str):
        return False
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\.post\d+)?(?:\+[0-9A-Za-z.]+)?", version)
    return bool(match) and tuple(int(part) for part in match.groups()) >= floor


def _installed_verifier_version():
    """The installed chutes-attest's ``__version__`` (None when it is absent or names none)."""
    try:
        import chutes_attest
    except Exception:  # noqa: BLE001 - an absent verifier has no version
        return None
    return getattr(chutes_attest, "__version__", None)


def snp_policy_module(snp) -> int:
    """The SNP policy module an SEV-SNP pin (the manifest's ``snp`` block, a mapping or
    chutes-attest's model) needs: the module version it is served under or its processor model's
    (Turin 2, Siena 3), whichever is higher; 1 for a Genoa or Milan pin naming no version."""
    get = snp.get if isinstance(snp, dict) else functools.partial(getattr, snp)
    version = get("policy_module_version", None)
    model = get("processor_model", None)
    served = version if type(version) is int else 1
    # A non-string model (malformed) names no module; the verifier's own grammar refuses it.
    return max(served, _SNP_MODEL_MODULES.get(model, 1) if isinstance(model, str) else 1)


def snp_policy_module_2(snp) -> bool:
    """Whether an SEV-SNP pin needs SNP policy module 2 or later (:func:`snp_policy_module`): it
    pins AMD Turin or Siena or is served under module version 2 or later."""
    return snp_policy_module(snp) >= 2


def snp_attest_floor(snp) -> Optional[tuple]:
    """``(module, floor, model)`` of the newest SNP policy module this client knows that ``snp``
    needs (``SNP_V3_ATTEST_MIN_VERSION`` for module 3, AMD Siena; ``SNP_ATTEST_MIN_VERSION`` for
    module 2, AMD Turin); None when it needs neither. A later module keeps the newest floor; the
    verifier's own module-version check refuses the rest."""
    known = [module for module in _SNP_MODULE_FLOORS if module <= snp_policy_module(snp)]
    if not known:
        return None
    module = max(known)
    floor, model = _SNP_MODULE_FLOORS[module]
    return module, floor, model


def _version_text(version: tuple) -> str:
    return ".".join(str(part) for part in version)


def _raw_snp_block(manifest_bytes: bytes) -> Optional[dict]:
    """The signed manifest's ``snp`` mapping when its ``tee_type`` is SEV-SNP (read as JSON, for
    a manifest the installed chutes-attest does not load); else None."""
    import json

    try:
        document = json.loads(manifest_bytes)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    tee_type = document.get("tee_type")
    if not isinstance(tee_type, str) or tee_type.strip().lower() not in _SNP_TEE_TYPES:
        return None
    snp = document.get("snp")
    return snp if isinstance(snp, dict) else None


def snp_attest_floor_problem(snp) -> Optional[str]:
    """The refusal text when ``snp`` needs SNP policy module 2 or 3 (:func:`snp_attest_floor`)
    and the installed chutes-attest is below that module's floor (0.4.0, 0.5.0) or a pre-release;
    else None."""
    floor = snp_attest_floor(snp) if snp is not None else None
    if floor is None:
        return None
    module, version, model = floor
    installed = _installed_verifier_version()
    if _verifier_version_ok(installed, version):
        return None
    get = snp.get if isinstance(snp, dict) else functools.partial(getattr, snp)
    pinned = get("processor_model", None)
    return (
        f"chutes-attest {installed or '(no version)'} is below the {_version_text(version)} floor "
        f"of SNP policy module {module} (AMD {model}) or a pre-release: it refuses an SEV-SNP "
        f"manifest served under SNP policy module {module} and cannot verify an AMD "
        f"{pinned if isinstance(pinned, str) else model} pin under it"
    )


def _require_verifier():
    """Import the standalone, auditable verifier. chutes-attest is installed separately (it is
    not on PyPI)."""
    try:
        import chutes_attest
        from chutes_attest.manifest import (
            MeasurementManifest,
            verify_manifest_key_signature,
            verify_manifest_signature,
        )
        from chutes_attest.verifier import pinned_ssl_context, verify_instance
    except Exception as exc:  # noqa: BLE001
        err_console.print(
            f"[red]the confidential-instance verifier is not available:[/red] {exc}\n{_ATTEST_HELP}"
        )
        raise _refused("verifier_unavailable")
    installed = getattr(chutes_attest, "__version__", None)
    if not _verifier_version_ok(installed):
        err_console.print(
            f"[red]chutes-attest {installed or '(no version, < 0.2.0)'} is below the 0.2.0 floor "
            "or a pre-release[/red]: it cannot verify the tagged public-quote slot of current "
            f"images and would report a misleading nonce mismatch.\n{_ATTEST_HELP}"
        )
        raise _refused("verifier_unavailable")
    return (
        verify_instance,
        MeasurementManifest,
        pinned_ssl_context,
        verify_manifest_key_signature,
        verify_manifest_signature,
    )


def _render_verification(result, host: str, port: int) -> None:
    """Print the attestation transcript: each check, the measurements, and the verdict."""
    import hashlib

    # The host can come from the API's discovery and a detail can carry served text: inert only.
    table = Table(
        title=f"Attestation verification for {_console_text(host)}:{_console_text(port)}"
    )
    table.add_column("check", style="bold")
    table.add_column("result")
    table.add_column("detail", overflow="fold")
    for check in result.checks:
        if getattr(check, "skipped", False):
            mark = "[yellow]SKIPPED[/yellow]"
        else:
            mark = "[green]PASS[/green]" if check.passed else "[red]FAIL[/red]"
        table.add_row(check.name, mark, _console_text(check.detail or "", keep_newlines=True))
    console.print(table)
    # The tri-state per trust root (verified / partial / failed); never a boolean map.
    roots = getattr(result, "trust_root_status", None)
    if roots:
        console.print("Trust roots: " + ", ".join(f"{name}={state}" for name, state in sorted(roots.items())))
        console.print(f"Reproduced bare-metal guest: {getattr(result, 'reproduced_bare_metal', False)}; provider-dependent components: {getattr(result, 'provider_dependent', False)}")
    serving = getattr(result, "serving_spki_sha256", None)
    if serving:
        console.print(f"attested serving TLS key (spki sha256): {serving}")
    e2e_pubkey = getattr(result, "e2e_pubkey", None)
    if e2e_pubkey:
        console.print(f"attested E2E key sha256: {hashlib.sha256(e2e_pubkey.encode()).hexdigest()}")
    # Validator-chosen statement fields (a repr: control characters escaped), never markup.
    placement = getattr(result, "placement_identity", None)
    if placement:
        console.print(f"attested placement identity: {placement}", markup=False)
    identity = getattr(result, "gcp_instance_identity", None)
    if identity:
        console.print(f"GCE instance identity (Google-signed AK): {identity}", markup=False)
    # Validator-chosen claims, verified under the manifest's launch key ids (JSON: control
    # and non-ASCII characters escaped), never markup. The token only names the instance.
    model_a = getattr(result, "model_a_identity", None)
    if model_a:
        import json

        console.print(
            "validator's signed identity statement for the instance: "
            + json.dumps(model_a, sort_keys=True),
            markup=False,
        )
    # Google's provenance of that instance (chutes-attest 0.6.0; the registry's answer is served
    # text: JSON, never markup).
    provenance = getattr(result, "gcp_tdx_provenance", None)
    if provenance:
        import json

        console.print(
            "Google TDX provenance (MR_OWNER = SHA-384 of the PZID; the host in Google's "
            "registry): " + json.dumps(provenance, sort_keys=True),
            markup=False,
        )
    if getattr(result, "quote", None) is not None:
        console.print(
            f"TDX status: [bold]{result.tdx_status}[/bold]"
            + (
                f"  advisories: {', '.join(result.advisory_ids)}"
                if result.advisory_ids
                else ""
            )
        )
        console.print(f"MRTD:  {result.quote.mrtd}")
        for name, value in result.quote.rtmrs.items():
            console.print(f"{name.upper()}: {value}")
        console.print(f"pinned TLS pubkey sha256: {result.pinned_cert_pubkey_sha256}")


def _public_half(private: Path) -> Optional[str]:
    """The public key line of an SSH private key; None for one with a passphrase and for any other file."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    try:
        with open(private, "rb") as stream:
            key = serialization.load_ssh_private_key(stream.read(16385), password=None)
        return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        return None


def _read_user_pubkey(identity: Optional[str]) -> tuple[str, Optional[str]]:
    """Return (ssh_public_key_line, identity_private_key_path).

    The user's own key: an explicit --identity (its .pub, else worked out from the private key, as for a
    copy of the profile's key, which has none), else the first default key found. This
    never generates a keypair; with a website profile and no --identity, the commands use the
    profile's key instead (``website_auth.profile_ssh_identity``, created once).
    """
    if identity:
        ident = Path(identity).expanduser()
        # Accept either a private key (its public key is <path>.pub by SSH convention) or a .pub.
        if ident.name.endswith(".pub"):
            pub = ident
            priv = Path(str(ident)[: -len(".pub")])
        else:
            pub = Path(str(ident) + ".pub")
            priv = ident
        if not pub.exists():
            public = _public_half(priv) if ident is priv else None
            if public is not None:
                return public, str(priv)
            err_console.print(f"[red]public key not found:[/red] {pub}")
            raise _refused()
        return pub.read_text().strip(), (str(priv) if priv.exists() else None)
    candidates: list[Path] = []
    for name in ("id_ed25519", "id_ecdsa", "id_rsa"):
        p = Path.home() / ".ssh" / f"{name}.pub"
        if p.exists():
            candidates.append(p)
    if not candidates:
        err_console.print(
            "[red]no SSH public key found[/red] (looked for ~/.ssh/id_ed25519.pub, id_ecdsa.pub, "
            "id_rsa.pub). Pass --identity <path-to-your-private-key>."
        )
        raise _refused()
    pub = candidates[0]
    return pub.read_text().strip(), str(pub)[: -len(".pub")]


def _known_hosts_spec(host: str, port: int) -> str:
    """known_hosts host field: bare host for :22, else the [host]:port form ssh uses."""
    return host if port == 22 else f"[{host}]:{port}"


PLACEMENT_MISMATCH = (
    "workload placement differs from the verified statement; request a fresh connection"
)


class PlacementMismatch(RuntimeError):
    """A guest payload or the provisioning token names another placement than the verified
    runtime statement (receipt mode): the connection is refused with exit 1."""


class ApiLookupError(RuntimeError):
    """A chutes API lookup (instance discovery, a job) failed; the message carries the API's
    answer, so :func:`_lookup_or_exit` prints it inert and exits 2 rather than letting a traceback
    carry it to the terminal raw."""


def _lookup_or_exit(lookup, *args, **kwargs):
    """``lookup(*args, **kwargs)``, with a failed chutes API lookup printed as inert text (the
    API chose the answer it carries) and exit 2 before any connection."""
    try:
        return lookup(*args, **kwargs)
    except NotConfigured:
        from chutes.entrypoint import website_auth

        # An instance id is looked up with the Chutes API's own configuration. A website's client has none, and
        # its containers are named by their job.
        if website_auth.default_profile() is None:
            raise
        cli_contract.fail(cli_contract.InputError(
            "Name the container's job: --job JOB_ID (job_id in vms get ID --json). For a shell with the container's id: vms container ssh ID. For a VM: vms vm connect ID."
        ))
    except ApiLookupError as exc:
        err_console.print(f"[red]{_console_text(exc)}[/red]")
        raise _refused() from None


def _same_generation(value, expected) -> bool:
    """A generation counter names ``expected`` only as the same JSON integer (Python's
    ``True == 1 == 1.0`` is never a placement's counter). A null ``expected`` matches only a null or
    absent counter; any other ``expected`` (not an integer) matches nothing."""
    if expected is None:
        return value is None
    return type(expected) is int and type(value) is int and value == expected


def _require_verified_placement(payload, identity: dict) -> None:
    """(c) A placement payload the guest returned must name the verified statement's placement:
    its config and generation counters (each the same JSON integer, :func:`_same_generation`). A
    tokenless status read names no placement at all and is refused too -- receipt mode needs the
    provisioning token (discovery supplies it)."""
    generation = identity.get("generation") if isinstance(identity.get("generation"), dict) else {}
    config_id = identity.get("config_id")
    if not isinstance(payload, dict) or not config_id or payload.get("placed_config_id") != config_id:
        raise PlacementMismatch(PLACEMENT_MISMATCH)
    for name in ("enrollment_generation", "placement_generation"):
        if not _same_generation(payload.get(name), generation.get(name)):
            raise PlacementMismatch(PLACEMENT_MISMATCH)


def _require_token_names_verified_placement(token: Optional[str], identity: dict) -> None:
    """(b) The provisioning token's unverified claims (the guest verifies the signature) must name
    the verified placement: server, config and the enrollment and placement generations. One
    placement's statement presented with another placement's token under the same agent key is
    refused before any host key is pinned."""
    if not token:
        return
    import jwt

    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except Exception:  # noqa: BLE001 - an undecodable token names no verified placement
        raise PlacementMismatch(PLACEMENT_MISMATCH) from None
    generation = identity.get("generation") if isinstance(identity.get("generation"), dict) else {}
    if not isinstance(claims, dict) or any(
        claims.get(name) != identity.get(name) for name in ("server_id", "config_id")
    ) or not all(
        _same_generation(claims.get(name), generation.get(name))
        for name in ("enrollment_generation", "placement_generation")
    ):
        raise PlacementMismatch(PLACEMENT_MISMATCH)


def _host_keys_for_token(
    response: dict, token: Optional[str], verified_identity: Optional[dict] = None
) -> list[dict]:
    """Compare the attested server's snapshot with the discovery capability's placement, so another
    placement's host keys are never pinned after a status/provision race. The token decode grants no
    authority (the guest verifies the signature). With ``verified_identity`` (receipt mode) the
    payload must first name that placement (:func:`_require_verified_placement`, exit 1).
    """
    if verified_identity is not None:
        _require_verified_placement(response, verified_identity)
    if token:
        import jwt

        claims = jwt.decode(token, options={"verify_signature": False})
        if claims.get("scope") == "workload_owner":
            if response.get("placed_config_id") != claims.get("config_id"):
                raise RuntimeError("workload placement changed; request a fresh connection")
            binding = claims.get("placement_binding")
            if binding is not None and response.get("placement_binding") != binding:
                raise RuntimeError("GPU placement or guest boot changed; request a fresh connection")
            for name in ("placement_generation", "enrollment_generation"):
                if claims.get(name) is not None and not _same_generation(response.get(name), claims[name]):
                    raise RuntimeError("workload generation changed; request a fresh connection")
    keys = response.get("ssh_host_keys", [])
    return [key for key in keys if isinstance(key, dict) and isinstance(key.get("public_key"), str) and "\n" not in key["public_key"] and "\r" not in key["public_key"]]


def _provision_status(client, base: str, token: Optional[str]):
    """GET /provision/status over the attested channel, presenting the provision token when one is
    held: the guest publishes the placement identifiers only to a verified token. The read does not
    consume the token."""
    return client.get(
        f"{base}/provision/status",
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )


def _provision_status_json(client, base: str, token: Optional[str]) -> dict:
    """A status read that must succeed. A rejected TOKENED read (401: wrong scope, minted
    before the placement, expired or fenced) is reported as such and never retried tokenless:
    the reduced payload would only fail later inside _host_keys_for_token with a misleading
    'placement changed' message."""
    resp = _provision_status(client, base, token)
    if resp.status_code != 200:
        detail = resp.text.strip()
        if token:
            raise RuntimeError(
                f"provision status {resp.status_code}: {detail} (the guest did not accept this "
                "connection token: wrong scope, minted before the placement, expired or fenced; "
                "request a fresh connection)"
            )
        raise RuntimeError(f"provision status {resp.status_code}: {detail}")
    return resp.json()


class ProvisionRefused(RuntimeError):
    """The attested guest answered ``/provision`` with a refusal other than 409 (one-shot): the
    key was not added. Every placement check had passed (they run before the write)."""


# The guest's refusal of a key that its Chutes-managed volume's approval does not name.
CUSTODY_PINNED = "custody policy pins the owner access key"
CUSTODY_PINNED_TEXT = (
    "This container's volume opens a shell only for SSH keys you approved before it started. "
    "Deploy again after chutes volume approve VOLUME --review REVIEW_ID --ssh-key {key}."
)


def provision_refusal_text(status: int, body: str, user_pubkey) -> str:
    """The text of a ``/provision`` refusal: the custody pin's own sentence, naming the key this
    client pushed by its ``SHA256:`` fingerprint (``--ssh-key`` finds it on this computer; no key
    material is printed), else ``provisioning failed (status): body``."""
    if CUSTODY_PINNED in body:
        from chutes.entrypoint import volume_approval as va

        try:
            key = va.fingerprint(va.canonical_ssh_key(user_pubkey)[0])
        except (ValueError, TypeError):
            key = "YOUR_KEY.pub"
        return CUSTODY_PINNED_TEXT.format(key=key)
    return f"provisioning failed ({status}): {body}"


# ``chutes connect --no-key-push`` never adds a key; a job that holds none
# has nothing to log in with, so Connect refuses before the tunnel.
NO_KEY_HELD = (
    "This job holds no SSH key: it was launched without one, so there is nothing to connect with. "
    "Launch it with an SSH key (Easy connect), or connect with chutes ssh, which adds this client's key."
)


class NoKeyHeld(RuntimeError):
    """``--no-key-push``: the attested guest's status says it holds no SSH key."""


# ``--overlay ssh`` asks for an SSH-only WireGuard peer (the job's sshd only, reclaimed at token
# expiry); a guest whose attested status does not name the capability is refused before /wg/peer.
GATEWAY_PEER_CAPABILITY = "gateway-peer/v1"
OVERLAYS = ("ssh",)


class OverlayRefused(RuntimeError):
    """``--overlay``: the attested guest does not enforce the SSH-only peer, or did not grant it."""


def _wg_conf_values(conf_path: Path) -> dict:
    """The fields ``--refresh`` reuses from this client's own tunnel file: its private key, its
    overlay address and the guest's public key (the shape ``_establish_wg_tunnel`` writes)."""
    values, section = {}, None
    for line in conf_path.read_text().splitlines():
        line = line.strip()
        if line in ("[Interface]", "[Peer]"):
            section = line
        elif "=" in line and section:
            name, _, value = line.partition("=")
            values[(section, name.strip())] = value.strip()
    try:
        return {
            "private_key": values[("[Interface]", "PrivateKey")],
            "address": values[("[Interface]", "Address")].split("/", 1)[0],
            "server_pubkey": values[("[Peer]", "PublicKey")],
        }
    except KeyError:
        raise RuntimeError(f"{conf_path} is not a tunnel file of this client") from None


def _wg_pubkey(private_key: str) -> str:
    """The WireGuard public key of ``private_key`` (base64 of 32 bytes)."""
    from chutes.entrypoint import vms_tunnel

    try:
        return vms_tunnel.public_key(private_key)
    except (ValueError, TypeError):
        raise RuntimeError("the tunnel file's private key is not a WireGuard key") from None


def _provision_and_get_host_keys(
    pinned_ctx,
    host: str,
    provision_port: int,
    token: Optional[str],
    user_pubkey: Optional[str],
    *,
    verified_identity: Optional[dict] = None,
    announce: bool = True,
    require_provisioned: bool = False,
    status_check=None,
) -> list[dict]:
    """Over the attested channel: push the user's SSH key (with a token) and return the instance's
    attested SSH host keys, from /provision/status when the instance is already provisioned
    (one-shot) or nothing is pushed. In receipt mode every placement payload must name
    ``verified_identity``. ``announce=False`` drops the "already provisioned" note;
    ``require_provisioned`` raises :class:`NoKeyHeld` when the guest holds no key, before anything
    is posted; ``status_check`` runs on the first status, after its placement checks."""
    import httpx

    def already():
        if announce:
            console.print(
                "[dim]instance already provisioned (one-shot); using existing authorized key[/dim]"
            )

    base = f"https://{host}:{provision_port}"
    with httpx.Client(verify=pinned_ctx, timeout=30.0) as client:
        # Read status first: /provision must not spend the single-use token, which /wg/peer
        # also needs. The status read presents the token without consuming it.
        sj = _provision_status_json(client, base, token)
        _host_keys_for_token(sj, token, verified_identity)
        if status_check is not None:
            status_check(sj)
        if require_provisioned and sj.get("provisioned") is not True:
            raise NoKeyHeld(NO_KEY_HELD)
        if token and user_pubkey and not sj.get("provisioned"):
            resp = client.post(
                f"{base}/provision",
                headers={"Authorization": f"Bearer {token}"},
                json={"ssh_authorized_key": user_pubkey},
            )
            if resp.status_code == 200:
                return _host_keys_for_token(resp.json(), token, verified_identity)
            if resp.status_code != 409:
                raise ProvisionRefused(
                    provision_refusal_text(resp.status_code, resp.text.strip(), user_pubkey)
                )
            already()
            sj = _provision_status_json(client, base, token)
        elif sj.get("provisioned"):
            already()
        return _host_keys_for_token(sj, token, verified_identity)


def _valid_port(value) -> bool:
    """A TCP/UDP port the SDK accepts from an API answer: an int 1..65535 (a bool is no port)."""
    return type(value) is int and 1 <= value <= 65535


def _overlay_ssh_port(target: dict) -> Optional[int]:
    """The sshd the owner is pointed at over the tunnel: the discovered/CLI port (2202 when none
    was named), or None when the validator reported ``ssh_port: null`` (a placed workload without
    a job sshd) or the value is not a valid port -- no SSH hint and no known_hosts pin then."""
    if "ssh_port" in target and target["ssh_port"] is None:
        return None
    port = target.get("ssh_port", 2202)
    return port if _valid_port(port) else None


def _placement_binding_kind(binding):
    """Classify only known, bounded bindings; a VM tag cannot weaken GPU discovery."""
    if binding is None:
        return None
    gpu_fields = {"server_id", "config_id", "lease_id", "lease_generation",
                  "host_boot_generation", "process_incarnation", "cert_spki_sha256"}
    vm_fields = {"schema", "server_id", "config_id", "vm_id", "launch_generation",
                 "reservation_id", "cert_spki_sha256"}
    gpu_vm_fields = {"schema", "compute_type", "server_id", "vm_id", "artifact_id",
                     "launch_generation", "mount_declarations_sha256", "lease_id",
                     "lease_generation", "host_boot_generation", "process_incarnation",
                     "cert_spki_sha256"}
    valid = isinstance(binding, dict)
    kind = None
    if valid and set(binding) == gpu_fields:
        kind = "gpu"
        generations = ("lease_generation", "host_boot_generation")
        identities = ("server_id", "config_id", "lease_id", "process_incarnation")
    elif (valid and set(binding) == gpu_vm_fields
          and binding["schema"] == "chutes.vm-placement.v2" and binding["compute_type"] == "gpu"):
        kind = "gpu"
        generations = ("launch_generation", "lease_generation", "host_boot_generation")
        identities = ("server_id", "vm_id", "artifact_id", "lease_id", "process_incarnation")
        try:
            valid = (all(isinstance(binding[name], str) and str(UUID(binding[name])) == binding[name]
                         for name in ("vm_id", "artifact_id", "lease_id", "process_incarnation"))
                     and isinstance(binding["mount_declarations_sha256"], str)
                     and re.fullmatch(r"[a-f0-9]{64}", binding["mount_declarations_sha256"]) is not None)
        except (ValueError, AttributeError):
            valid = False
    elif valid and set(binding) == vm_fields and binding["schema"] == "chutes.vm-placement.v1":
        kind = "cpu"
        generations = ("launch_generation",)
        identities = ("server_id", "config_id", "vm_id", "reservation_id")
        try:
            valid = (binding["config_id"] == binding["reservation_id"] and all(
                isinstance(binding[name], str) and str(UUID(binding[name])) == binding[name]
                for name in ("config_id", "vm_id", "reservation_id")
            ))
        except (ValueError, AttributeError):
            valid = False
    else:
        valid = False
    if valid:
        valid = (all(type(binding[name]) is int and binding[name] > 0 for name in generations)
                 and all(isinstance(binding[name], str) and 1 <= len(binding[name]) <= 256
                         and not any(ord(c) < 32 for c in binding[name]) for name in identities)
                 and isinstance(binding["cert_spki_sha256"], str)
                 and re.fullmatch(r"[a-f0-9]{64}", binding["cert_spki_sha256"]) is not None)
    if not valid:
        err_console.print("[red]Invalid or unsupported placement binding[/red]")
        raise _refused()
    return kind


def _token_placement_binding(token):
    """Unverified hints can only strengthen the required attestation, never authorize access."""
    if token is None:
        return None
    if not isinstance(token, str) or len(token.encode()) > 8192:
        err_console.print("[red]Invalid bounded provisioning token[/red]")
        raise _refused()
    try:
        import jwt
        claims = jwt.decode(token, options={"verify_signature": False})
    except Exception:
        # The guest authenticates opaque token forms itself; derive no authority here.
        return None
    binding = claims.get("placement_binding")
    if binding is None:
        return None
    _placement_binding_kind(binding)
    return binding


def _resolve_target(
    instance: Optional[str],
    host: Optional[str],
    attest_port: int,
    provision_port: int,
    ssh_port: int,
    token: Optional[str],
    manifest_path: Optional[str],
    wg_port: Optional[int] = None,
    *,
    receipt_mode: bool = False,
    discover=None,
) -> dict:
    """Resolve connection info: explicit --host wins; else look it up via the chutes API (the user's
    authenticated session). chutes only provides WHERE the instance is + a provisioning token; it is
    NOT trusted for the attestation itself."""
    if host is not None:
        token_binding = _token_placement_binding(token)
        return {
            "host": host,
            "attest_port": attest_port,
            "provision_port": provision_port,
            "ssh_port": ssh_port,
            "wg_port": wg_port,
            "token": token,
            "placement_binding": token_binding,
            "compute_type": _placement_binding_kind(token_binding),
            "manifest_path": manifest_path,
        }
    if not instance:
        err_console.print("[red]provide an instance id or --host[/red]")
        raise _refused()
    info = (discover or _discover_instance)(instance)
    token_binding = _token_placement_binding(token or info.get("provision_token"))
    discovered_binding = info.get("placement_binding")
    _placement_binding_kind(discovered_binding)
    if token_binding is not None and info.get("placement_binding") not in (None, token_binding):
        err_console.print("[red]Discovered placement differs from provisioning token[/red]")
        raise _refused()
    binding = discovered_binding or token_binding
    binding_kind = _placement_binding_kind(binding)
    if binding_kind is not None and info.get("compute_type") not in (None, binding_kind):
        err_console.print("[red]Discovered compute type differs from placement binding[/red]")
        raise _refused()
    # Discovery's ports reach connections and printed commands: only ints 1..65535 (null for an
    # optional port) are accepted, else exit 2 before any connection.
    ports = {}
    for name, default, optional in (
        ("attest_port", attest_port, False),
        ("provision_port", provision_port, False),
        ("ssh_port", ssh_port, True),
        ("wg_port", wg_port, True),
        ("serving_port", None, True),
    ):
        value = info.get(name, default)
        if not (_valid_port(value) or (optional and value is None)):
            err_console.print(
                f"[red]discovery named an invalid {name}[/red] (an integer 1..65535"
                f"{' or null' if optional else ''}); refusing to connect"
            )
            raise _refused()
        ports[name] = value
    if manifest_path is None and not receipt_mode:
        err_console.print(
            "[red]refusing the validator-discovered unsigned measurement manifest[/red]\n"
            "Pass --manifest with an explicit user-supplied manifest. Validator discovery may "
            "locate the instance, but it is not an independent image-trust root."
        )
        raise _refused()
    # The instance id is the user's argument or, with --job, the server id the API's job answer
    # named: printed inert like the host.
    if connection_details_enabled():
        console.print(
            f"[dim]discovered {_console_text(instance)} at {_console_text(info['host'])} via the chutes API (discovery only — trust is the attestation below)[/dim]"
        )
    return {
        "host": info["host"],
        "attest_port": ports["attest_port"],
        "provision_port": ports["provision_port"],
        "ssh_port": ports["ssh_port"],
        "wg_port": ports["wg_port"],
        "token": token or info.get("provision_token"),
        "placement_binding": binding,
        "compute_type": binding_kind or info.get("compute_type"),
        "manifest_path": manifest_path,
        # Native CPU discovery: the attested agent SPKI, the placement's instance, its serving
        # port and the placement identity; absent keys read as None.
        "cert_spki_sha256": info.get("cert_spki_sha256"),
        "instance_id": info.get("instance_id"),
        "placement_identity": info.get("placement_identity"),
        "serving_port": ports["serving_port"],
        # The serving key discovery names, an input of the runtime statement check.
        "serving_spki_sha256": info.get("serving_spki_sha256"),
        # On GCP TDX, the validator's signed identity statement for the instance
        # (self-authenticating: chutes-attest verifies it under the signed manifest's key ids,
        # never on discovery's word) and the server the user named, which it must name.
        "model_a_identity": info.get("model_a_identity"),
        "server_id": instance,
    }


_GCP_IDENTITY_REQUIRED = {"expected_project_id", "expected_instance_id", "expected_zone"}
_GCP_IDENTITY_OPTIONAL = {"expected_project_number", "expected_instance_name"}
_SNP_TEE_TYPES = ("sev-snp", "snp", "amd-snp")


def _load_gcp_identity(path: Optional[str]) -> Optional[dict]:
    """Read --gcp-identity FILE: the exact GCE instance (chutes-attest's intent grammar)."""
    if path is None:
        return None
    import json

    try:
        raw = Path(path).expanduser().read_bytes()
        if len(raw) > 65536:
            raise ValueError("the file exceeds 64 KiB")
        identity = json.loads(raw)
        if not isinstance(identity, dict):
            raise ValueError("expected a JSON object")
        if not _GCP_IDENTITY_REQUIRED <= set(identity) or set(identity) - _GCP_IDENTITY_REQUIRED - _GCP_IDENTITY_OPTIONAL:
            raise ValueError("it must name expected_project_id, expected_zone and expected_instance_id")
        for name, value in identity.items():
            if name in ("expected_instance_id", "expected_project_number"):
                if type(value) is not int or value < 1:
                    raise ValueError(f"{name} must be a positive integer")
            elif not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a nonempty string")
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]invalid --gcp-identity file:[/red] {exc}")
        raise _refused() from None
    return identity


def _gcp_identity_split(loaded_manifest, expected_gcp_identity) -> bool:
    """Apply chutes-attest's GCE identity rule before verify_instance (and before any connection
    to the instance): required for a GCP SEV-SNP manifest (its vTPM step), refused otherwise.
    Returns True for a GCP TDX manifest (its instance is the one the verified identity statement
    names, whose Google provenance chutes-attest checks; no identity file applies)."""
    tee_type = (getattr(loaded_manifest, "tee_type", "tdx") or "tdx").strip().lower()
    provider = (getattr(loaded_manifest, "provider", "") or "").strip().lower()
    snp = getattr(loaded_manifest, "snp", None)
    runs_vtpm = tee_type in _SNP_TEE_TYPES and snp is not None and bool(getattr(snp, "vtpm_pcrs", None))
    gcp_tdx = tee_type not in _SNP_TEE_TYPES and provider == "gcp"
    if runs_vtpm and expected_gcp_identity is None:
        err_console.print(
            "[red]a GCP SEV-SNP manifest requires --gcp-identity FILE[/red] (your exact project id, "
            "zone and numeric instance id): without it any Google-signed AK would be accepted."
        )
        raise _refused()
    if not runs_vtpm and expected_gcp_identity is not None:
        if gcp_tdx:
            err_console.print(
                "[red]--gcp-identity applies only to a GCP SEV-SNP manifest[/red]: on GCP TDX the "
                "instance is the one the validator's signed identity statement names, and Google's "
                "provenance checks it; drop --gcp-identity."
            )
        else:
            err_console.print("[red]--gcp-identity applies only to a GCP SEV-SNP manifest[/red] (its vTPM step).")
        raise _refused()
    return gcp_tdx


# The placement owner's token (the provision token of the connection discovery) is an owner
# capability: a compact JWS the TD accepts on its owner routes. Checked with a full match
# (never ^...$, whose $ admits a trailing newline) and never echoed.
_OWNER_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
OWNER_TOKEN_MAX_BYTES = 8192
OWNER_TOKEN_LEEWAY_SECONDS = 60


def _owner_token_shape_ok(token) -> bool:
    return (
        isinstance(token, str)
        and len(token.encode()) <= OWNER_TOKEN_MAX_BYTES
        and _OWNER_TOKEN_RE.fullmatch(token) is not None
    )


def _owner_token_unverified_exp(token: str) -> Optional[int]:
    """chutes-attest's expiry read (`chutes_attest.verifier._unverified_exp`), so the SDK applies
    exactly the verifier's pre-connection rule: the payload segment alone, base64url + JSON with
    the standard library; an undecodable payload or a non-integer `exp` is left to the TD."""
    import base64
    import json

    payload = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, TypeError):
        return None
    exp = claims.get("exp") if isinstance(claims, dict) else None
    return exp if type(exp) is int else None


def _owner_token_problem(token) -> Optional[str]:
    """A fixed reason when a GPU verification cannot present this owner token, else None."""
    import time

    if token is None or token == "":
        return (
            "GPU owner verification requires the placement owner's token (the provision "
            "token of the connection discovery)"
        )
    if not _owner_token_shape_ok(token):
        return "the placement owner's token is not a compact JWS of at most 8192 bytes"
    exp = _owner_token_unverified_exp(token)
    if exp is not None and exp + OWNER_TOKEN_LEEWAY_SECONDS <= time.time():
        return "the placement owner's token has expired; request a fresh connection"
    return None


def _model_a_identity_inputs(loaded_manifest, gcp_tdx: bool, token, expected_server_id) -> dict:
    """The identity-statement inputs, decided from the signed manifest before any connection. A GCP
    TDX manifest needs chutes-attest 0.6.0 or later and ``gcp_tdx.identity_key_ids``, and the
    discovered identity statement is required (exit 2 otherwise); every other manifest never passes
    one."""
    if not gcp_tdx:
        return {}
    installed = _installed_verifier_version()
    if not _verifier_version_ok(installed, GCP_TDX_ATTEST_MIN_VERSION):
        err_console.print(
            f"[red]chutes-attest {_console_text(installed or '(no version)')} is below the 0.6.0 "
            "floor of the GCP TDX connect path or a pre-release[/red]: it does not check Google's "
            "provenance of a GCP TDX instance (MR_OWNER and Google's host registry), so the "
            "instance would rest on the validator's word alone. Install the program client the "
            "website serves.\n"
            f"{_ATTEST_HELP}"
        )
        raise _refused()
    if getattr(loaded_manifest, "gcp_tdx", None) is None:
        err_console.print(
            "[red]this GCP TDX manifest names no gcp_tdx.identity_key_ids[/red]: nothing would "
            "name the instance for Google to vouch for, so the connection would rest on the image "
            "measurements alone; refusing to connect. A Google Cloud job's trust file and the "
            "website's catalog name them."
        )
        raise _refused()
    if token is None or not (isinstance(expected_server_id, str) and expected_server_id):
        err_console.print(
            "[red]this GCP TDX manifest names gcp_tdx.identity_key_ids: verification requires the "
            "validator's signed identity statement for the instance[/red], which the connection "
            "discovery of the named instance returns (a --host target has none); refusing to "
            "connect"
        )
        raise _refused()
    if not _owner_token_shape_ok(token):
        err_console.print(
            "[red]the discovered identity statement is not a compact JWS of at most 8192 "
            "bytes[/red]; refusing to connect"
        )
        raise _refused()
    return {"model_a_identity": token}


def _model_a_identity_names_or_exit(result, expected_server_id) -> None:
    """After a passing verification: the verified identity statement must name the server the user
    asked for, and Google's provenance must vouch for exactly that instance; exit 1 otherwise."""
    named = getattr(result, "model_a_identity", None)
    if not isinstance(named, dict) or named.get("server_id") != expected_server_id:
        err_console.print(
            "[red]the verified identity statement does not name the instance you asked for; "
            "refusing to connect[/red]"
        )
        raise _verification_failed()
    provenance = getattr(result, "gcp_tdx_provenance", None)
    if not isinstance(provenance, dict) or any(
        str(provenance.get(key)) != str(named.get(key))
        for key in ("project_number", "zone", "instance_id")
    ):
        err_console.print(
            "[red]Google's provenance does not vouch for the instance the validator names "
            "(MR_OWNER and Google's host registry); refusing to connect[/red]"
        )
        raise _verification_failed()


MAX_MANIFEST_BYTES = 1024 * 1024


def _read_manifest_bytes(path) -> bytes:
    """The measurement manifest, read once and bounded (cosign verifies, the parser reads, these
    bytes)."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError(f"the manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    return data


@contextlib.contextmanager
def _private_manifest_copy(data: bytes) -> Iterator[str]:
    """A private copy of the manifest bytes (a fresh 0700 directory, a 0600 file): the signature
    is verified and the manifest parsed from the same bytes, so whoever can rewrite the user's
    path (shared, network-mounted, a FIFO) cannot swap an unsigned manifest in between."""
    with tempfile.TemporaryDirectory(prefix="chutes-manifest-") as directory:
        path = os.path.join(directory, "manifest.json")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        yield path


def _verifier_unavailable_class():
    try:
        from chutes_attest.tdx_verify import VerifierUnavailable
    except Exception:  # noqa: BLE001 - an older or absent verifier has no no-verdict class
        return None
    return VerifierUnavailable


def _amd_kds_reuse(function):
    """``function`` under ``amd_kds.reuse``, so the instance's and the runtime statement check's
    SEV-SNP verifications fetch a chip's VCEK and chain from AMD KDS once; a refused substitution
    exits 2 before any verification."""

    @functools.wraps(function)
    def scoped(*args, **kwargs):
        try:
            with amd_kds.reuse():
                return function(*args, **kwargs)
        except amd_kds.KdsReuseRefused as exc:
            err_console.print(f"[red]{_console_text(exc)}[/red]")
            raise _refused() from None

    return scoped


def _firmware_floor_manifest(loaded_manifest, manifest_bytes, manifest_class, host, attest_port, timeout):
    """``(manifest, admission)``: the verified manifest unchanged with None when it carries no
    firmware floor (or the site's current entry turned it off); else the substituted copy and the
    admission (``container_firmware``). A malformed floor exits 2; a refusal exits 1, before
    anything says the instance verified."""
    import json

    from chutes.entrypoint import container_firmware

    try:
        floor = container_firmware.parse_floor(json.loads(manifest_bytes))
    except container_firmware.ContainerFirmwareRefusal as exc:
        err_console.print(f"[red]{_console_text(exc)}[/red]")
        raise _refused() from None
    if floor is None:
        return loaded_manifest, None
    try:
        from chutes.entrypoint.website_auth import connection_firmware_floor

        effective = connection_firmware_floor(floor)
        if effective is None:
            console.print(
                "[dim]The site's current catalog compares this base image's firmware literally "
                "(no firmware floor).[/dim]"
            )
            return loaded_manifest, None
        admission = container_firmware.admit_at_connect(
            host, attest_port, effective, timeout=timeout,
            echo=(console.print if connection_details_enabled() else None),
        )
        document = container_firmware.substitute(json.loads(manifest_bytes), admission)
        substituted = manifest_class.model_validate(document)
    except container_firmware.ContainerFirmwareRefusal as exc:
        err_console.print(f"[red]{_console_text(exc)}; refusing to connect[/red]")
        raise (
            _refused(exc.code)
            if exc.code in ("firmware_floor_invalid", "firmware_preread_failed")
            else _verification_failed()
        ) from None
    except ValueError as exc:
        err_console.print(
            f"[red]the firmware-substituted manifest does not load: {_console_text(exc)}[/red]"
        )
        raise _refused() from None
    console.print(f"[dim]{_console_text(admission.display())}[/dim]", soft_wrap=True)
    return substituted, admission


# How long one read from a machine with GPUs may take: it collects NVIDIA's evidence of every GPU and
# NVSwitch for the owner's request, within 110 seconds.
GPU_EVIDENCE_SECONDS = 120.0
GPU_ROW = "nvidia_evidence"  # chutes-attest's check of the GPUs
# How long to ask again while the machine has no evidence yet, and how often.
GPU_READY_SECONDS, GPU_READY_INTERVAL = 120.0, 10.0
_GPU_NOT_READY = re.compile(r": HTTP (?:409|503)$")


# The first chutes-attest release that checks GPUs.
GPU_ATTEST_VERSION = "0.13.0"


def gpu_verifier_problem() -> Optional[str]:
    """Why the installed chutes-attest cannot check GPUs, or None. An older one needs a program that
    is not published, and passes eight GPUs without the evidence of their NVSwitches."""
    import importlib.util

    if importlib.util.find_spec("chutes_attest.gpu_nras") is not None:
        return None
    return (
        f"chutes-attest {_installed_verifier_version() or '(no version)'} cannot check GPUs: that needs "
        f"{GPU_ATTEST_VERSION} or later. Install the current program client, which includes it"
    )


def gpu_evidence_retryable(result) -> bool:
    """Whether everything but the GPUs verified and the machine answered that their evidence is not
    available yet (HTTP 409 or 503)."""
    failed = [c for c in getattr(result, "checks", None) or [] if getattr(c, "passed", None) is not True]
    return [c.name for c in failed] == [GPU_ROW] and bool(_GPU_NOT_READY.search(str(failed[0].detail)))


def _verify_gpus_when_ready(verify):
    """``verify()``, and again while the machine still collects the evidence of its GPUs."""
    deadline = time.monotonic() + GPU_READY_SECONDS
    result = verify()
    while gpu_evidence_retryable(result) and time.monotonic() + GPU_READY_INTERVAL < deadline:
        err_console.print("[dim]The machine has no evidence of its GPUs yet; asking again in 10 s.[/dim]")
        time.sleep(GPU_READY_INTERVAL)
        result = verify()
    return result


@_amd_kds_reuse
def _verify_or_exit(
    host: str,
    attest_port: int,
    manifest_path: Optional[str],
    nonce,
    allow_advisories,
    timeout,
    manifest_signature: Optional[str] = None,
    manifest_key: Optional[str] = None,
    manifest_bundle: Optional[str] = None,
    manifest_identity: Optional[str] = None,
    manifest_oidc_issuer: Optional[str] = None,
    expected_gpu_binding: Optional[dict] = None,
    require_gpu: bool = False,
    receipt_path=None, intent_path=None, receipt_key=None, provenance_key=None,
    l0_publisher_keys=None, transparency_checkpoint=None, transparency_entries=None, evidence_url=None,
    require_receipt=False,
    expected_gcp_identity: Optional[dict] = None,
    serving_port: Optional[int] = None,
    owner_token: Optional[str] = None,
    expected_cert_spki_sha256=None,
    discovered_placement=None,
    model_a_identity: Optional[str] = None,
    expected_server_id: Optional[str] = None,
    statement_inputs: Optional[dict] = None,
):
    """Run the verifier against the instance, print the transcript, and exit unless every check
    passes; returns the VerificationResult. With ``statement_inputs`` (manifest mode) the runtime
    statement check runs after the hardware checks pass and before any success output.
    """
    import asyncio

    if require_receipt or any(value is not None for value in (receipt_path, intent_path, receipt_key, provenance_key, l0_publisher_keys, transparency_checkpoint, transparency_entries, evidence_url)):
        from chutes.entrypoint.receipt_verification import verify_with_receipt
        if expected_gcp_identity is not None:
            err_console.print("[red]--gcp-identity is manifest-mode only[/red]; receipt mode reads the intent's gcp_identity.")
            raise _refused()
        gpus = require_gpu or expected_gpu_binding is not None
        problem = gpu_verifier_problem() if gpus else None
        if problem is not None:
            err_console.print(f"[red]{_console_text(problem)}[/red]")
            raise _refused("verifier_unsupported")
        try:
            result = verify_with_receipt(host, attest_port, receipt_path=receipt_path,
                intent_path=intent_path, receipt_key=receipt_key, provenance_key=provenance_key,
                l0_publisher_keys=l0_publisher_keys, transparency_checkpoint=transparency_checkpoint,
                transparency_entries=transparency_entries,
                evidence_url=evidence_url, nonce=nonce, allow_advisories=allow_advisories, timeout=timeout,
                serving_port=serving_port, discovered_placement=discovered_placement)
        except Exception as exc:
            err_console.print(
                f"[red]receipt verification could not complete: {_console_text(exc)}[/red]"
            )
            unavailable = _verifier_unavailable_class() if gpus else None
            if unavailable is not None and isinstance(exc, unavailable):
                raise _no_verdict() from None
            raise _refused() from None
        failed = (not result.passed or (require_gpu and result.gpu_placement_binding is None)
                  or (expected_gpu_binding is not None and result.gpu_placement_binding != expected_gpu_binding))
        if failed or connection_details_enabled():
            _render_verification(result, host, attest_port)
        if failed:
            err_console.print("[red]Receipt/intent verification failed; refusing to connect.[/red]")
            raise _verification_failed()
        if serving_port is not None and not any(
            check.name == "serving_tls" and check.passed for check in getattr(result, "checks", [])
        ):
            err_console.print(
                "[red]the serving port was not verified against the statement's serving "
                "key (serving_tls); refusing to connect[/red]"
            )
            raise _verification_failed()
        return result

    if not manifest_path:
        err_console.print(
            "[red]an explicit user-supplied measurement manifest is required[/red] — refusing "
            "hardware-only verification without an independent image identity."
        )
        raise _refused()
    if serving_port is not None:
        err_console.print(
            "[red]--serving-port needs receipt mode[/red]: the serving TLS leaf is attested by the "
            "signed runtime statement, which manifest verification does not read."
        )
        raise _refused()
    key_mode = bool(manifest_signature and manifest_key)
    keyless_mode = bool(
        manifest_bundle and manifest_identity and manifest_oidc_issuer
    )
    if key_mode == keyless_mode:
        err_console.print(
            "[red]choose exactly one cosign verification mode for the measurement manifest[/red]\n"
            "Use --manifest-signature with --manifest-key, or use --manifest-bundle with "
            "--manifest-identity and --manifest-oidc-issuer. An unsigned manifest is not an "
            "independent image-trust root."
        )
        raise _refused()
    (
        verify_instance,
        MeasurementManifest,
        _,
        verify_manifest_key_signature,
        verify_manifest_signature,
    ) = _require_verifier()
    try:
        manifest_bytes = _read_manifest_bytes(manifest_path)
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]cannot read the measurement manifest:[/red] {exc}")
        raise _refused()
    # One read: cosign verifies a private copy of exactly the bytes that are then parsed.
    with _private_manifest_copy(manifest_bytes) as private_manifest:
        try:
            if key_mode:
                # A website profile's catalog reference is checked in-process against its signed
                # catalog's bytes; every other reference uses cosign.
                if not verify_published_manifest(private_manifest, manifest_signature, manifest_key):
                    verify_manifest_key_signature(
                        private_manifest,
                        manifest_signature,
                        manifest_key,
                    )
            else:
                verify_manifest_signature(
                    private_manifest,
                    manifest_bundle,
                    manifest_identity,
                    manifest_oidc_issuer,
                )
        except Exception as exc:  # noqa: BLE001
            detail = str(exc).replace(private_manifest, str(manifest_path))
            err_console.print(
                f"[red]measurement manifest signature verification failed:[/red] {detail}"
            )
            raise _refused()
        try:
            loaded_manifest = MeasurementManifest.load(private_manifest)
        except ValueError as exc:
            # Name the chutes-attest floor the manifest needs (GCP TDX, Turin, Siena); exit 2.
            installed = _installed_verifier_version()
            hints = []
            if not _verifier_version_ok(installed, GCP_TDX_MARKER_ATTEST_MIN_VERSION):
                hints.append(
                    "A GCP TDX manifest that names gcp_tdx.identity_key_ids carries a "
                    "td_identity marker chutes-attest older than 0.3.0 rejects: the GCP TDX "
                    "connect path needs >= 0.6.0."
                )
            raw_snp = _raw_snp_block(manifest_bytes)
            floor = snp_attest_floor(raw_snp) if raw_snp is not None else None
            if floor is not None and not _verifier_version_ok(installed, floor[1]):
                module, version, model = floor
                hints.append(
                    f"This SEV-SNP manifest needs SNP policy module {module} (an AMD {model} pin "
                    f"or a manifest served under module {module}), which chutes-attest older than "
                    f"{_version_text(version)} cannot load: it needs >= {_version_text(version)}."
                )
            hint = "".join(f"\n{text}" for text in hints) + (f"\n{_ATTEST_HELP}" if hints else "")
            detail = str(exc).replace(private_manifest, str(manifest_path))
            err_console.print(
                "[red]the signed measurement manifest is not valid for chutes-attest "
                f"{_console_text(installed or '(no version)')}:[/red] "
                f"{_console_text(detail, keep_newlines=True)}"
                f"{_console_text(hint, keep_newlines=True)}"
            )
            raise _refused()
    if (require_gpu or expected_gpu_binding is not None) and getattr(loaded_manifest, "gpu", None) is None:
        err_console.print("[red]GPU access requires an explicitly signed GPU measurement manifest[/red]")
        raise _refused()
    if getattr(loaded_manifest, "gpu", None) is not None:
        problem = gpu_verifier_problem()
        if problem is not None:
            err_console.print(f"[red]{_console_text(problem)}[/red]")
            raise _refused("verifier_unsupported")
        timeout = max(timeout, GPU_EVIDENCE_SECONDS)
    # An SNP manifest above the installed chutes-attest's floor is refused before any connection.
    if (getattr(loaded_manifest, "tee_type", "tdx") or "tdx").strip().lower() in _SNP_TEE_TYPES:
        problem = snp_attest_floor_problem(getattr(loaded_manifest, "snp", None))
        if problem is not None:
            err_console.print(f"[red]{_console_text(problem)}[/red]\n{_ATTEST_HELP}")
            raise _refused()
    # chutes-runtime-events/v1: a manifest naming runtime events needs a chutes-attest that replays
    # them (an older one would ignore the block); under the client floor an image without them is
    # refused. Before any connection.
    from chutes.entrypoint import runtime_statement_check as _statement_check

    problem = _statement_check.runtime_events_problem(manifest_bytes)
    if problem is not None:
        err_console.print(f"[red]{_console_text(problem)}[/red]\n{_ATTEST_HELP}")
        raise _refused()
    # Discovery may already have run; this still precedes every connection to the instance.
    gcp_tdx = _gcp_identity_split(loaded_manifest, expected_gcp_identity)
    model_a_kwargs = _model_a_identity_inputs(
        loaded_manifest, gcp_tdx, model_a_identity, expected_server_id
    )
    # A GCP manifest with a firmware floor is verified as a copy carrying the guest's
    # Google-endorsed firmware value, before any other contact with the guest.
    loaded_manifest, firmware_admission = _firmware_floor_manifest(
        loaded_manifest, manifest_bytes, MeasurementManifest, host, attest_port, timeout
    )
    owner_kwargs, verified_manifest = {}, loaded_manifest
    if getattr(loaded_manifest, "gpu", None) is None:
        pass
    elif (statement_inputs or {}).get(_statement_check.PURPOSE) == _statement_check.PURPOSE_IMAGE_KEY:
        # A connection for an image's key carries no owner token: the statement check below, which
        # it always has, verifies the GPUs from the evidence in the machine's signed statement.
        verified_manifest = loaded_manifest.model_copy(update={"gpu": None})
    else:
        problem = _owner_token_problem(owner_token)
        if problem is not None:
            err_console.print(f"[red]{problem}[/red]")
            raise _refused()
        owner_kwargs["owner_token"] = owner_token
    if connection_details_enabled():
        console.print(
            f"[bold]Verifying {_console_text(host)} directly (hardware evidence and the signed "
            "manifest)…[/bold]"
        )
    verifier_unavailable = _verifier_unavailable_class()
    try:
        # One verification; only a website-profile connection to a GCP SEV-SNP guest repeats it
        # after a /vtpm/quote 404 or 503, within a bounded window (website_auth).
        result = _verify_gpus_when_ready(
            lambda: asyncio.run(
                verify_with_vtpm_quote_retry(
                    lambda: verify_instance(
                        host=host,
                        port=attest_port,
                        manifest=verified_manifest,
                        nonce=nonce,
                        allow_advisories=allow_advisories,
                        timeout=timeout,
                        expected_gcp_identity=expected_gcp_identity,
                        **owner_kwargs,
                        **model_a_kwargs,
                    ),
                    loaded_manifest,
                )
            )
        )
    except Exception as exc:  # noqa: BLE001 - only the no-verdict class is mapped
        if verifier_unavailable is not None and isinstance(exc, verifier_unavailable):
            err_console.print(
                "[red]verification could not complete[/red] (no verdict: the verifier's own "
                f"inputs were unavailable or stale): {_console_text(exc)}"
            )
            if getattr(loaded_manifest, "gpu", None) is not None:
                raise _no_verdict() from None
            raise _refused() from None
        raise
    binding_mismatch = (expected_gpu_binding is not None
                        and getattr(result, "gpu_placement_binding", None) != expected_gpu_binding)
    spki_mismatch = (expected_cert_spki_sha256 is not None
                     and getattr(result, "pinned_cert_pubkey_sha256", None) != expected_cert_spki_sha256)
    # A website profile's summary hides the checks only when every check passed.
    if not result.passed or binding_mismatch or spki_mismatch or connection_details_enabled():
        _render_verification(result, host, attest_port)
    if binding_mismatch:
        err_console.print("[red]attested GPU placement does not match the discovered owner placement[/red]")
        raise _verification_failed()
    if (expected_cert_spki_sha256 is not None
            and getattr(result, "pinned_cert_pubkey_sha256", None) != expected_cert_spki_sha256):
        # Another TD answering the host-chosen address fails here (defence against the
        # host only; against a lying API the receipt path's identity compare is the defence).
        err_console.print(
            "[red]the attested key differs from the discovered placement's attested SPKI "
            "(cert_spki_sha256); refusing to connect[/red]"
        )
        raise _verification_failed()
    if not result.passed:
        err_console.print(
            Panel.fit(
                "[bold red]NOT VERIFIED[/bold red] — refusing to connect.",
                border_style="red",
            )
        )
        raise _verification_failed()
    try:
        # A manifest naming runtime events: the quote's register replayed to a log prefix with no
        # operator login (row runtime_events); a verifier that returned no such row refuses.
        _statement_check.direct_recorded_placement(result, manifest_bytes)
    except ValueError as exc:
        err_console.print(f"[red]{_console_text(exc)}; refusing to connect[/red]")
        raise _verification_failed() from None
    if model_a_kwargs:
        _model_a_identity_names_or_exit(result, expected_server_id)
    if statement_inputs is not None:
        # Before the first line that says the instance verified.
        from chutes.entrypoint import runtime_statement_check

        runtime_statement_check.check_or_exit(
            statement_inputs,
            manifest=loaded_manifest,
            manifest_bytes=manifest_bytes,
            cert_spki_sha256=getattr(result, "pinned_cert_pubkey_sha256", None),
            expected_gcp_identity=expected_gcp_identity,
            model_a_identity=(model_a_identity if model_a_kwargs else None),
            **({"firmware": firmware_admission} if firmware_admission is not None else {}),
        )
    tee_label = (
        "AMD SEV-SNP"
        if (getattr(result, "tee_type", "tdx") or "tdx").lower()
        in ("sev-snp", "snp", "amd-snp")
        else "Intel TDX"
    )
    suffix = ""
    identity = getattr(result, "gcp_instance_identity", None)
    if identity:
        instance = "/".join(
            _console_text(identity.get(key)) for key in ("project_id", "zone", "instance_id")
        )
        suffix = f" (GCP: Google-rooted vTPM, instance {instance})"
    elif gcp_tdx and model_a_kwargs:
        # The instance the validator's signed identity statement names, vouched for by Google
        # (_model_a_identity_names_or_exit required the provenance to name the same instance).
        provenance = result.gcp_tdx_provenance
        instance = "/".join(
            _console_text(provenance.get(key)) for key in ("project_number", "zone", "instance_id")
        )
        suffix = (
            f" (GCP TDX: instance {instance}, Google provenance: MR_OWNER set by Google's host, "
            f"a Google host in {_console_text(provenance.get('registry_zone'))})"
        )
    if not connection_details_enabled():
        # The summary keeps the GCP identity line: it states what was (or was not) attested.
        if suffix:
            console.print(f"[dim]{suffix.strip()}[/dim]", soft_wrap=True)
        return result
    console.print(
        Panel.fit(
            f"[bold green]VERIFIED[/bold green] — genuine {tee_label} TEE, bound to this channel, "
            f"running the expected image.{suffix}",
            border_style="green",
        )
    )
    return result


def _default_relay_url(instance_id: str) -> str:
    """The validator relay of the discovered instance on the configured API origin."""
    from urllib.parse import quote

    from chutes.config import get_config

    base = get_config().generic.api_base_url.rstrip("/")
    return f"{base}/instances/{quote(instance_id, safe='')}/evidence"


def _connection_inputs(
    target: dict,
    *,
    direct_host: bool,
    receipt_mode: bool,
    evidence_url: Optional[str],
    no_serving_tls: bool,
    serving_port_option: Optional[int] = None,
) -> dict:
    """What the verifier needs from discovery, decided before any connection.

    Receipt mode uses the discovered instance's validator relay unless ``--evidence-url`` is given;
    a ``--host`` target needs ``--evidence-url`` and ``--provision-token`` (exit 2 otherwise). A
    discovered serving port is always checked, and ``--no-serving-tls`` (``--host`` only) with
    ``--serving-port`` exits 2. Manifest mode on a native CPU target compares the attested SPKI."""
    native_cpu = (
        not direct_host
        and target.get("compute_type") == "cpu"
        and target.get("placement_binding") is None
    )
    if no_serving_tls and not direct_host:
        err_console.print(
            "[red]--no-serving-tls applies only to --host targets: a discovered serving port is "
            "always checked[/red]"
        )
        raise _refused()
    if no_serving_tls and isinstance(serving_port_option, int):
        err_console.print(
            "[red]--no-serving-tls contradicts --serving-port[/red]: an explicit serving port is "
            "always checked (serving_tls); pass only one of them"
        )
        raise _refused()
    inputs = {"native_cpu": native_cpu, "evidence_url": evidence_url, "serving_port": None,
              "discovered_placement": None, "expected_cert_spki_sha256": None}
    if not receipt_mode:
        if native_cpu:
            if not target.get("cert_spki_sha256"):
                err_console.print(
                    "[red]discovery published no attested SPKI (cert_spki_sha256) for this CPU "
                    "placement; refusing to connect[/red]"
                )
                raise _verification_failed()
            inputs["expected_cert_spki_sha256"] = target["cert_spki_sha256"]
        return inputs
    if no_serving_tls:
        console.print(
            "[yellow]warning: --no-serving-tls -- the live serving endpoint is not compared with "
            "the statement's serving key[/yellow]"
        )
    if evidence_url is None:
        if direct_host:
            err_console.print(
                "[red]a --host target needs --evidence-url: the client does not read the agent's "
                "direct statement listener; use the validator relay[/red]"
            )
            raise _refused()
        instance_id = target.get("instance_id")
        if not isinstance(instance_id, str) or not instance_id:
            err_console.print(
                "[red]discovery named no instance for the evidence relay; refusing to connect[/red]"
            )
            raise _verification_failed()
        inputs["evidence_url"] = _default_relay_url(instance_id)
    if direct_host and not target.get("token"):
        err_console.print(
            "[red]a --host target in receipt mode needs --provision-token: the guest publishes "
            "the placement identifiers only to a provisioning token, and every placement payload "
            "must name the verified statement's placement[/red]"
        )
        raise _refused()
    if not direct_host:
        identity = target.get("placement_identity")
        binding = target.get("placement_binding")
        config_id = identity.get("config_id") if isinstance(identity, dict) else None
        if config_id is None and isinstance(binding, dict):
            config_id = binding.get("config_id")
        inputs["discovered_placement"] = {"config_id": config_id, "instance_id": target.get("instance_id")}
        inputs["serving_port"] = target.get("serving_port")
    return inputs


def _serving_port_to_check(explicit, discovered):
    """The serving port receipt mode dials: ``--serving-port`` when given, else the discovered port;
    an explicit port that differs from a discovered one exits 2 before any connection."""
    explicit = explicit if isinstance(explicit, int) else None
    if explicit is not None and discovered is not None and explicit != discovered:
        err_console.print(
            f"[red]--serving-port {explicit} differs from the serving port discovery names for this "
            f"placement ({_console_text(discovered)})[/red]: a discovered serving port is always "
            "checked; refusing to connect"
        )
        raise _refused()
    return explicit if explicit is not None else discovered


def _verified_placement_or_exit(result, target: dict, token: Optional[str], *, native_cpu: bool) -> dict:
    """Receipt mode, before any host key is pinned: (a) the verified statement carries a
    placement identity and, on a native CPU target, agrees KEY-WISE with discovery's
    ``placement_identity`` (a GPU target's binding was compared by _verify_or_exit); (b) the
    provisioning token's claims name the same placement. Any difference exits 1."""
    identity = getattr(result, "placement_identity", None)
    if not isinstance(identity, dict):
        err_console.print(
            "[red]the verified statement carries no placement identity; refusing to connect[/red]"
        )
        raise _verification_failed()
    if native_cpu:
        published = target.get("placement_identity")
        if published is None:
            err_console.print(
                "[red]discovery published no placement identity for this CPU placement; "
                "refusing to connect[/red]"
            )
            raise _verification_failed()
        mismatches = identity_mismatches(published, identity)
        if mismatches:
            # The names are the published identity's keys, chosen by the API: printed inert.
            differs = ", ".join(_console_text(name) for name in mismatches)
            err_console.print(f"[red]{PLACEMENT_MISMATCH} (differs: {differs})[/red]")
            raise _verification_failed()
    try:
        _require_token_names_verified_placement(token, identity)
    except PlacementMismatch as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise _verification_failed() from None
    return identity


_STATEMENT_NONCE_RE = re.compile(r"[0-9a-f]{64}")


def _statement_inputs(target: dict, job: Optional[str], nonce, receipt_mode: bool) -> Optional[dict]:
    """The discovery half of the runtime statement check's context, decided before any connection,
    for a website connection with the owner's v2 trust file; else None. Only the provisioning
    token's four placement claims (unverified) enter it. ``--nonce`` must be 64 lowercase hex (exit
    2 otherwise); without it a fresh 32-byte nonce is used.
    """
    if receipt_mode:
        return None
    from chutes.entrypoint.website_auth import statement_check_answer

    answer = statement_check_answer()
    if answer is None:
        return None
    if nonce is not None and (
        not isinstance(nonce, str) or _STATEMENT_NONCE_RE.fullmatch(nonce) is None
    ):
        err_console.print("[red]--nonce must be 64 lowercase hexadecimal characters[/red]")
        raise _refused()
    import secrets

    from chutes.entrypoint import runtime_statement_check as check

    return {
        "job_id": job,
        "owner": answer["owner"],
        "placement_identity": target.get("placement_identity"),
        "server_id": target.get("server_id"),
        "instance_id": target.get("instance_id"),
        "serving_spki_sha256": target.get("serving_spki_sha256"),
        "token_placement_claims": check.token_placement_claims(target.get("token")),
        "expected_placement": answer["expected_placement"],
        "owner_trust": answer["owner_trust"],
        "website_record": answer["website_record"],
        "nonce": nonce if nonce is not None else secrets.token_hex(32),
        # A statement asked again while the machine starts uses a fresh nonce,
        # unless --nonce named this one.
        "nonce_given": nonce is not None,
        "allowed_dev_flags": check.allowed_dev_flags(answer["profile"]),
        # The trust file's mode (the bare-metal check for bare-metal-receipt-statement)
        # and a bare-metal file's receipt block (anchors, policy, receipt ids and receipt).
        "mode": answer["mode"],
        "receipt": answer["receipt"],
        "verified_identity": None,
        # Container rental: set on a pass from the verified statement (``workload.container_root``,
        # which the check made equal to the trust file's pin).
        "container_root": None,
    }


def _default_login_user(statement_inputs: Optional[dict]) -> str:
    """The SSH login user when ``--ssh-user`` is not given (container rental): ``root`` when the
    verified runtime statement states root inside the container, else ``chutes`` (UID 1000). Only
    a website connection made with a v2 trust file runs the statement check; every
    other connection keeps ``chutes``."""
    return "root" if (statement_inputs or {}).get("container_root") is True else "chutes"


def _job_login_user(statement_inputs: Optional[dict], target: dict, profile, job) -> str:
    """:func:`_default_login_user`, and on a GPU machine, whose jobs have no statement that names it, ``root`` when the
    website lists the container with root (as ``vms exec`` does). It only picks the name to log in with; the machine is
    verified and its host key pinned either way."""
    if (statement_inputs or {}).get("container_root") is None and target.get("compute_type") == "gpu" and isinstance(profile, str) and job:
        from chutes.entrypoint import vms_containers

        with contextlib.suppress(*vms_containers.ERRORS):
            if vms_containers.read(profile, str(job), "job")["container_root"]:
                return "root"
    return _default_login_user(statement_inputs)


class MachineVolumeStop(RuntimeError):
    """The verified machine opened a volume it must not have (``volume_approval``'s
    :class:`MachineVolumeRefusal`): Connect stops before any key push or tunnel, exit 2."""


def _machine_volume_check(profile, job, statement_inputs, token):
    """For a Google Cloud job connected with its trust file (the runtime statement check ran: the
    machine is verified), the check of the volume the machine states it opened, called with the
    first tokened status read over the attested channel (``volume_approval.
    machine_volume_lines``); else None. Its lines are printed; a refusal raises
    :class:`MachineVolumeStop`."""
    from chutes.entrypoint import owner_trust
    from chutes.entrypoint import volume_approval as va

    if (
        not isinstance(profile, str)
        or not token
        or not statement_inputs
        or statement_inputs.get("mode") != owner_trust.MODE
    ):
        return None

    job_id = owner_trust.canonical_uuid(job)

    def check(status):
        try:
            lines = va.machine_volume_lines(profile, job_id, status)
        except va.MachineVolumeRefusal as exc:
            raise MachineVolumeStop(str(exc)) from None
        for line in lines:
            typer.echo(_printable(line))

    return check


def _stop_for_volume(exc) -> None:
    err_console.print(f"[red]{_console_text(exc)}[/red]")
    raise _refused()


def _json_needs_command(function):
    """``chutes ssh --json`` runs one command: without --command it stops before any request (an
    interactive shell has no result object)."""
    signature = inspect.signature(function)

    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        if cli_contract.json_mode() and not signature.bind(*args, **kwargs).arguments.get("command"):
            raise typer.BadParameter("--json runs one command: add --command (-C)")
        return function(*args, **kwargs)

    return wrapped


@_json_needs_command
@with_connection_profile("job")
def instance_ssh(
    instance: Optional[str] = typer.Argument(
        None,
        help="Instance/server id to look up via the chutes API (or use --host or --job).",
    ),
    host: Optional[str] = typer.Option(
        None, help="Instance host/IP directly (skips chutes API lookup)."
    ),
    job: Optional[str] = typer.Option(
        None,
        "--job",
        help="Resolve the server from a job id (`chutes jobs run` output).",
    ),
    attest_port: int = typer.Option(8443, help="Attestation TLS port on the instance."),
    provision_port: int = typer.Option(
        8444, help="chutes-provision TLS port on the instance."
    ),
    ssh_port: int = typer.Option(
        2202, help="SSH port (chute-job sshd is 2202; a raw user-instance is 22)."
    ),
    ssh_user: Optional[str] = typer.Option(
        None,
        help="Login user on the instance. Default: root in a container with root (by the verified "
        "runtime statement; with a GPU as the website lists it), else chutes.",
    ),
    identity: Optional[str] = typer.Option(
        None,
        "--identity",
        "-i",
        help="Your SSH private key (its .pub is pushed). Default: with a website profile, the "
        "profile's own key; otherwise ~/.ssh/id_*.",
    ),
    manifest: Optional[str] = typer.Option(
        None, help="Expected-measurements manifest (JSON) for the image-identity check."
    ),
    manifest_signature: Optional[str] = typer.Option(
        None,
        help="Detached cosign signature for --manifest.",
    ),
    manifest_key: Optional[str] = typer.Option(
        None,
        help="Explicitly trusted cosign public key for --manifest.",
    ),
    manifest_bundle: Optional[str] = typer.Option(
        None,
        help="Cosign keyless bundle for --manifest (includes Rekor proof).",
    ),
    manifest_identity: Optional[str] = typer.Option(
        None,
        help="Expected Fulcio certificate identity for --manifest-bundle.",
    ),
    manifest_oidc_issuer: Optional[str] = typer.Option(
        None,
        help="Expected Fulcio OIDC issuer for --manifest-bundle.",
    ),
    receipt: Optional[str] = typer.Option(None, help="Customer-approved release receipt JSON."),
    intent: Optional[str] = typer.Option(None, help="Customer-authored expected placement JSON."),
    receipt_key: Optional[str] = typer.Option(None, help="Explicit receipt signing public key."),
    provenance_key: Optional[str] = typer.Option(None, help="Explicit build provenance public key."),
    l0_publisher_keys: Optional[str] = typer.Option(None, help="Trusted L0 publisher key registry."),
    transparency_checkpoint: Optional[str] = typer.Option(None, help="Previously saved receipt-log checkpoint."),
    transparency_entries: Optional[str] = typer.Option(None, help="Receipt-log consistency entries JSON (up to 4 MiB)."),
    evidence_url: Optional[str] = typer.Option(None, help="Evidence relay URL on the configured validator API."),
    require_receipt: bool = typer.Option(False, help="Refuse verification without a receipt and intent."),
    no_serving_tls: bool = typer.Option(
        False,
        "--no-serving-tls",
        help="--host targets only: skip the live serving-endpoint check (prints a warning); "
        "refused with --serving-port, which is always checked.",
    ),
    provision_token: Optional[str] = typer.Option(
        None, help="Validator-issued provisioning token (authorizes pushing your key)."
    ),
    nonce: Optional[str] = typer.Option(
        None,
        help="64-hex nonce for the hardware quote and, for a job checked with its trust file, the "
        "runtime statement; fresh random if omitted.",
    ),
    allow_advisories: bool = typer.Option(
        False,
        help="Accept a TCB status with SW-hardening/config advisories (still reported).",
    ),
    no_provision: bool = typer.Option(
        False, help="Do not push a key; just verify + pin the host key + connect."
    ),
    command: Optional[str] = typer.Option(
        None,
        "--command",
        "-C",
        help="Run this command on the instance and exit (non-interactive).",
    ),
    tunnel: bool = typer.Option(
        True,
        "--tunnel/--no-tunnel",
        help="Reach SSH over the attested WireGuard overlay (a job's SSH port is reachable only "
        "over it). --no-tunnel SSHes to the host directly (only when the SSH port is directly "
        "reachable, e.g. a --host you expose yourself).",
    ),
    wg_quick: bool = typer.Option(
        False,
        "--wg-quick",
        help="Bring the tunnel up as a network interface with wg-quick (root for the tun) "
        "instead of the client's tunnel in user space (vms-tunnel), which needs no root.",
    ),
    iface: str = typer.Option(
        "chutes0", help="Local WireGuard interface name (--wg-quick)."
    ),
    wg_port: Optional[int] = typer.Option(
        None, help="Override the instance WireGuard UDP port."
    ),
    use_sudo: bool = typer.Option(
        True, "--sudo/--no-sudo", help="Use sudo for wg-quick (--wg-quick; root for the tun)."
    ),
    timeout: float = typer.Option(30.0, help="Per-request timeout (seconds)."),
    gcp_identity: Optional[str] = typer.Option(
        None,
        help="JSON file naming your exact GCE instance (expected_project_id, expected_zone, "
        "expected_instance_id; optional expected_project_number, expected_instance_name). "
        "Required for a GCP SEV-SNP manifest; refused for GCP TDX, where the validator's signed "
        "identity statement names the instance and Google's provenance checks it.",
    ),
    serving_port: Optional[int] = typer.Option(
        None,
        min=1,
        max=65535,
        help="Receipt mode: also connect to this port and require its TLS leaf to be the "
        "attested serving key.",
    ),
    profile: Optional[str] = typer.Option(None, help=NATIVE_PROFILE_HELP),
    trust_file: Optional[str] = typer.Option(
        None,
        help="Your local trust file, the v2 file `chutes trust save` wrote for the job's review; "
        "required for a Google Cloud or bare-metal job. Never falls back to published trust.",
    ),
    details: bool = typer.Option(False, "--details", help="Show verification checks and measurements for a website profile."),
):
    """Attest, then SSH into a confidential instance over a channel pinned to the attested host key.

    A job's SSH port is reachable only over the attested WireGuard overlay. By default ssh reaches
    it through the client's tunnel in user space (vms-tunnel: no root, no interface); --wg-quick,
    or a client installed without vms-tunnel, brings the tunnel up as an interface instead (like
    `chutes connect`). Pass --no-tunnel for an instance whose SSH port you expose directly.

    With --json, --command is needed: its exit status, standard output and error are the result
    object's (an interactive shell has no result)."""
    helper = None
    if tunnel is True and wg_quick is not True:
        # Before anything is sent to the machine: the user-space tunnel and ssh are here.
        helper = userspace_tunnel_helper()
        if helper is not None:
            from chutes.entrypoint import vms_tunnel

            try:
                vms_tunnel.ssh_path()
            except cli_contract.CliError as exc:
                cli_contract.fail(exc)
    userspace = helper is not None
    _, _, pinned_ssl_context, _, _ = _require_verifier()
    if job and not instance and not host:
        instance = _lookup_or_exit(_server_id_from_job, job)
    receipt_mode = require_receipt is True or any(isinstance(value, str) for value in (receipt, intent, receipt_key, provenance_key, l0_publisher_keys, transparency_checkpoint, transparency_entries, evidence_url))
    target = _lookup_or_exit(
        _resolve_target,
        instance,
        host,
        attest_port,
        provision_port,
        ssh_port,
        provision_token,
        manifest,
        wg_port,
        receipt_mode=receipt_mode,
    )
    resolved_host = target["host"]
    attest_port = target["attest_port"]
    provision_port = target["provision_port"]
    ssh_port = target["ssh_port"]
    if ssh_port is None:
        # The validator reports no sshd for this placement (a placed cord chute: owner access
        # is container-only, there is no job sshd and the guest login is not for placed owners).
        err_console.print(
            "[red]this workload exposes no SSH listener[/red] (no @chute.job sshd; owner access "
            "to a placed workload is container-only). Use `chutes connect` for its job ports."
        )
        raise _refused()
    token = target["token"]
    wg_port = target.get("wg_port") or wg_port
    inputs = _connection_inputs(
        target,
        direct_host=host is not None,
        receipt_mode=receipt_mode,
        evidence_url=evidence_url if isinstance(evidence_url, str) else None,
        no_serving_tls=no_serving_tls is True,
        serving_port_option=serving_port,
    )
    # The runtime statement check of a job connected with its trust file (None: no check).
    statement_inputs = _statement_inputs(target, job, nonce, receipt_mode)
    result = _verify_or_exit(
        resolved_host,
        attest_port,
        target["manifest_path"],
        nonce,
        allow_advisories,
        timeout,
        manifest_signature,
        manifest_key,
        manifest_bundle,
        manifest_identity,
        manifest_oidc_issuer,
        expected_gpu_binding=target.get("placement_binding"),
        require_gpu=target.get("compute_type") == "gpu",
        receipt_path=receipt if isinstance(receipt, str) else None,
        intent_path=intent if isinstance(intent, str) else None,
        receipt_key=receipt_key if isinstance(receipt_key, str) else None,
        provenance_key=provenance_key if isinstance(provenance_key, str) else None,
        l0_publisher_keys=l0_publisher_keys if isinstance(l0_publisher_keys, str) else None,
        transparency_checkpoint=transparency_checkpoint if isinstance(transparency_checkpoint, str) else None,
        transparency_entries=transparency_entries if isinstance(transparency_entries, str) else None,
        evidence_url=inputs["evidence_url"],
        require_receipt=require_receipt is True,
        expected_gcp_identity=_load_gcp_identity(gcp_identity if isinstance(gcp_identity, str) else None),
        serving_port=_serving_port_to_check(serving_port, inputs["serving_port"]),
        owner_token=token,
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"],
        discovered_placement=inputs["discovered_placement"],
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=statement_inputs,
    )
    # Receipt mode checks the placement before any key is pinned; otherwise the statement
    # check's verified placement (None without one) binds /provision and /wg/peer.
    verified_identity = (
        _verified_placement_or_exit(result, target, token, native_cpu=inputs["native_cpu"])
        if receipt_mode
        else (statement_inputs or {}).get("verified_identity")
    )

    user_pubkey, identity_path = (None, None)
    if not no_provision:
        user_pubkey, identity_path = (
            profile_ssh_identity(profile)
            if isinstance(profile, str) and identity is None
            else _read_user_pubkey(identity)
        )
    elif identity:
        _, identity_path = _read_user_pubkey(identity)
    elif isinstance(profile, str):
        _, identity_path = profile_ssh_identity(profile)
    if isinstance(profile, str) and not identity_path:
        raise typer.BadParameter("Profile SSH requires the private key matching --identity.")

    # Push the key (if any) and fetch the attested host keys over the provision channel, which the
    # host forwards, so this works before the tunnel is up.
    pinned_ctx = pinned_ssl_context(result.pinned_cert_pem)
    volume_check = _machine_volume_check(profile, job, statement_inputs, token)
    try:
        host_keys = _provision_and_get_host_keys(
            pinned_ctx, resolved_host, provision_port, token, user_pubkey,
            verified_identity=verified_identity,
            **({"status_check": volume_check} if volume_check is not None else {}),
        )
    except PlacementMismatch as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise _verification_failed()
    except MachineVolumeStop as exc:
        _stop_for_volume(exc)
    except Exception as exc:  # noqa: BLE001
        err_console.print(
            f"[red]could not provision / fetch attested host key:[/red] {_console_text(exc)}"
        )
        raise _refused()

    if not host_keys:
        err_console.print(
            "[red]the instance returned no attested SSH host key[/red] — cannot pin; refusing to "
            "connect (a host-key prompt here would defeat the attestation)."
        )
        raise _refused()

    # SSH rides the attested WireGuard overlay (the host does not forward the SSH port). Bring the
    # tunnel up and target the overlay IP; --no-tunnel connects to the host directly.
    ssh_target = resolved_host
    tunnel_file = None
    if tunnel:
        try:
            tun = _establish_wg_tunnel(
                resolved_host,
                provision_port,
                token,
                pinned_ctx,
                wg_port,
                iface,
                use_sudo,
                timeout,
                verified_identity=verified_identity,
                **({"userspace": True} if userspace else {}),
            )
        except PlacementMismatch as exc:
            err_console.print(f"[red]{exc}[/red]")
            raise _verification_failed()
        except Exception as exc:  # noqa: BLE001
            err_console.print(
                f"[red]could not bring up the WireGuard tunnel:[/red] {_console_text(exc)}"
            )
            raise _refused()
        ssh_target = tun["overlay_server_ip"]
        tunnel_file = tun.get("tunnel_file")
        # Prefer the host keys returned alongside the tunnel if the earlier call returned none.
        host_keys = host_keys or tun.get("host_keys") or []
        if not print_connection_summary(tun, iface):
            console.print(
                f"[bold]WireGuard tunnel {'in user space' if tunnel_file else 'up'}[/bold]; "
                f"SSHing over the overlay to {_console_text(ssh_target)}:{_console_text(ssh_port)}"
                + (
                    ""
                    if tunnel_file
                    else f" (disconnect later with: chutes connect --iface {_console_text(iface)} --down)"
                )
            )

    hostspec = _known_hosts_spec(ssh_target, ssh_port)
    kh_lines = []
    fps = []
    for k in host_keys:
        pub = k.get("public_key")
        if pub:
            kh_lines.append(f"{hostspec} {pub}")
            fps.append(f"{k.get('type', '?')} {k.get('fingerprint', '?')}")
    if connection_details_enabled():
        console.print(
            "[bold]Pinned attested SSH host key(s)[/bold] (delivered over the attested channel):"
        )
        for fp in fps:
            console.print(f"  {_console_text(fp)}")

    fd, kh_path = tempfile.mkstemp(prefix="chutes_known_hosts_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(kh_lines) + "\n")
        os.chmod(kh_path, stat.S_IRUSR | stat.S_IWUSR)

        cmd = [
            "ssh",
            "-o",
            f"UserKnownHostsFile={kh_path}",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-p",
            str(ssh_port),
        ]
        if identity_path:
            cmd += ["-o", "IdentitiesOnly=yes", "-i", identity_path]
        cmd += ["-o", "ConnectTimeout=15"]
        if tunnel_file:
            from chutes.entrypoint import vms_tunnel

            # The user-space tunnel carries ssh's one connection to the overlay address. Every
            # machine's overlay address is the same: no connection sharing from the user's ssh
            # configuration may carry this session to another machine's tunnel.
            cmd += [
                "-o",
                "ProxyCommand="
                + vms_tunnel.proxy_command(helper, Path(tunnel_file), ssh_target, ssh_port),
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
            ]
        login_user = (
            ssh_user if isinstance(ssh_user, str) else _job_login_user(statement_inputs, target, profile, job)
        )
        cmd.append(f"{login_user}@{ssh_target}")
        if command:
            cmd.append(command)
        if connection_details_enabled():
            # The argv the SDK runs, shell-quoted and inert.
            console.print(
                f"[dim]$ {_console_text(shlex.join(cmd))}[/dim]\n"
                "[green]Connecting — pinned to the attested host key.[/green]"
            )
        captured: dict = {}
        run = cli_contract.capture_run(captured) if cli_contract.json_mode() else subprocess.run
        # ssh runs the ProxyCommand with $SHELL; a POSIX shell reads its quoting.
        completed = run(cmd, **({"env": {**os.environ, "SHELL": "/bin/sh"}} if tunnel_file else {}))  # nosec B603 - fixed argv, no shell
        cli_contract.result(
            "ssh_command",
            str(job) if job else (instance or resolved_host),
            exit_code=completed.returncode,
            user=login_user,
            host=ssh_target,
            port=ssh_port,
            **captured,
        )
        raise typer.Exit(code=completed.returncode)
    finally:
        for path in (kh_path, tunnel_file):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass


def userspace_tunnel_helper() -> Optional[str]:
    """The ``vms-tunnel`` program of the tunnel in user space (no root), or None: a client
    installed without it (the program bundle) brings the tunnel up as an interface with wg-quick
    instead, and says so on standard error. A ``CHUTES_VMS_TUNNEL`` that names no executable file
    stops the command here, before anything is sent to the machine."""
    from chutes.entrypoint import vms_tunnel

    try:
        return vms_tunnel.helper_path()
    except cli_contract.CliError as exc:
        if os.environ.get(vms_tunnel.HELPER_ENV, "").strip():
            cli_contract.fail(exc)
    err_console.print(
        "[yellow]vms-tunnel is not installed: the tunnel comes up as an interface with "
        "wg-quick (root for the tun).[/yellow]"
    )
    return None


def _userspace_files(iface: str) -> tuple:
    """``chutes connect``'s files of a tunnel in user space for ``iface``: its ``vms-tunnel`` file
    and the pinned known_hosts."""
    directory = _wg_conf_dir()
    return directory / f"{iface}.tunnel.json", directory / f"{iface}.known_hosts"


def _remove_userspace_tunnel(iface: str) -> bool:
    """Remove ``chutes connect``'s user-space tunnel files of ``iface``; whether there was one."""
    tunnel_file, known_hosts = _userspace_files(iface)
    if not os.path.lexists(tunnel_file):
        return False
    for path in (tunnel_file, known_hosts):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    return True


def _wg_genkey() -> tuple[str, str]:
    """Generate an ephemeral WireGuard keypair locally (the user's own tunnel key)."""
    from chutes.entrypoint import vms_tunnel

    return vms_tunnel.keypair()


def _wg_conf_dir() -> Path:
    d = Path.home() / ".config" / "chutes" / "wg"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, stat.S_IRWXU)
    return d


# --- a tunnel as a network interface (wg-quick, root) ---------------------------------------------
#
# The interface has the tunnel file's name, which the user may have chosen (``--iface``), and which may be that of a VPN
# of their own. Whatever has this name and is not this program's is refused, before anything is ended, written or started.

# Where this file is, AppArmor lets wg-quick read its own folder only (Ubuntu since 25.04), not a file in the home folder.
WG_QUICK_RULE = Path("/etc/apparmor.d/wg-quick")
# wg-quick's own folders (the first one everywhere, the others with Homebrew). Only root may look into them.
WG_QUICK_FOLDERS = (Path("/etc/wireguard"), Path("/usr/local/etc/wireguard"), Path("/opt/homebrew/etc/wireguard"))
WG_QUICK_MARK = "# made by the vms program"
INTERFACES = Path("/sys/class/net")
MAC_NAMES = Path("/var/run/wireguard")  # macOS calls a tunnel utunN; wg-quick keeps that in NAME.name, also after a crash
# As root, NAME KEY MARK INTERFACES MAC_NAMES FILE...; nothing is changed. Whose the interface NAME is, its own key says: it is
# ours when that is KEY, or the one of the first FILE, once that has the line MARK. Exit 30: it is there and not ours. 10 for the first
# FILE (or link) without the line MARK, 11 for the second, and so on. Else 7 when an interface of ours is there, 0 when none is.
WG_QUICK_LOOK = """
name=$1 key=$2 mark=$3 net=$4 mac=$5; shift 5
marked() { grep -qxF -- "$mark" "$1" 2>/dev/null; }
real=$name
if [ -d "$net" ]; then
  [ -e "$net/$name" ] || real=
else  # as wg-quick does it there
  real=$(cat "$mac/$name.name" 2>/dev/null)
  [ -n "$real" ] && [ -S "$mac/$real.sock" ] || real=
  if [ -n "$real" ]; then
    apart=$(($(stat -f %m "$mac/$real.sock" 2>/dev/null || echo 200) - $(stat -f %m "$mac/$name.name" 2>/dev/null || echo 100)))
    [ $apart -lt 2 ] && [ $apart -gt -2 ] || real=
  fi
fi
found=0
if [ -n "$real" ]; then
  now=$(wg show "$real" public-key 2>/dev/null)
  if [ -n "$now" ] && [ "$now" = "$key" ]; then found=7
  elif [ -n "$now" ] && marked "$1" && [ "$(sed -n 's/^PrivateKey = //p' "$1" | wg pubkey 2>/dev/null)" = "$now" ]; then found=7
  else exit 30; fi
fi
code=10
for file; do
  if [ -e "$file" ] || [ -L "$file" ]; then marked "$file" || exit $code; fi
  code=$((code + 1))
done
exit $found
"""
# As root in one command, so that a password mistyped in between can't pass for "no such file": exit 9 for a FILE (or link)
# without the line MARK; else SOURCE becomes FILE.
WG_QUICK_COPY = """
if [ -e "$1" ] || [ -L "$1" ]; then grep -qxF -- "$2" "$1" || exit 9; fi
install -D -m 600 -- "$3" "$1"
"""


class TunnelNameTaken(RuntimeError):
    """An interface, or a file in wg-quick's folder, has the tunnel's name and is not this program's."""


def wgquick_name(conf_path) -> str:
    """What ``wg-quick`` is called with: the tunnel file, or, where it may not read that, the name of its copy."""
    return Path(conf_path).stem if os.path.exists(WG_QUICK_RULE) else str(conf_path)


def interface_addresses(name: str) -> Optional[set]:
    """The IPv4 addresses of the interface ``name``, as every user can see them; None when there is none. macOS calls a tunnel
    utunN, and only root can read which: there it is the addresses of all interfaces."""
    import fcntl
    import socket
    import struct

    if INTERFACES.is_dir():
        if not os.path.exists(INTERFACES / name):
            return None
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
            answer = fcntl.ioctl(asked.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))  # SIOCGIFADDR
            return {socket.inet_ntoa(answer[20:24])}
        return set()
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        made = (MAC_NAMES / f"{name}.name").stat().st_mtime
        # wg-quick's own rule: a socket of the same moment, or a crash has left the name.
        if any(abs(made - file.stat().st_mtime) < 2 for file in MAC_NAMES.glob("*.sock")):
            said = subprocess.run(["/sbin/ifconfig", "-a"], capture_output=True, text=True, timeout=15, check=False).stdout  # nosec B603 - fixed argv
            return set(re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)", said))
    return None


def _as_root(use_sudo: bool, *argv) -> int:
    return subprocess.run([*(["sudo"] if use_sudo else []), *argv]).returncode  # nosec B603 - fixed argv, fixed scripts


def wgquick_look(conf_path, use_sudo: bool) -> bool:
    """Everything that a start needs, with nothing changed yet; whether an interface of ours is up. RuntimeError with the reason
    when the start can't succeed: :class:`TunnelNameTaken`, no wg-quick, no root, or a password that sudo refused."""
    if shutil.which("wg-quick", path=f"{os.environ.get('PATH', '')}:/usr/sbin:/usr/bin") is None:
        raise RuntimeError("wg-quick is not installed (Debian and Ubuntu: apt-get install wireguard-tools)")
    if not use_sudo and os.geteuid() != 0:
        raise RuntimeError("a tunnel interface needs root: leave out --no-sudo")
    name, key = Path(conf_path).stem, ""
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        key = _wg_pubkey(_wg_conf_values(Path(conf_path))["private_key"])
    files = [str(folder / f"{name}.conf") for folder in WG_QUICK_FOLDERS]
    code = _as_root(use_sudo, "sh", "-c", WG_QUICK_LOOK, "sh", name, key, WG_QUICK_MARK, str(INTERFACES), str(MAC_NAMES), *files)
    if code == 30:
        raise TunnelNameTaken(
            f"an interface named {name} is up already, and its key is not of a tunnel that this program knows, so it stays as it is"
            + ". Only if it is an old tunnel of this program: "
            + (f"sudo ip link delete {name}" if INTERFACES.is_dir() else "it ends when this computer restarts")
        )
    if 10 <= code < 10 + len(files):
        raise TunnelNameTaken(f"{files[code - 10]} is there already and was not made by this program, so it stays as it is")
    if code not in (0, 7):
        raise RuntimeError("the tunnel interface needs root, and sudo refused: its reason is in the lines above")
    return code == 7


def interface_start(conf_path, text: str, use_sudo: bool) -> None:
    """Bring the tunnel up as an interface, in place of an earlier one of ours. RuntimeError with the reason otherwise."""
    if wgquick_look(conf_path, use_sudo) and _wgquick(conf_path, "down", use_sudo) != 0:
        # Its file stays the one that it runs with: written anew, nothing would prove any more that it is ours.
        raise RuntimeError("the tunnel interface that is up did not end, so nothing was changed: the reason is in the lines above")
    descriptor = os.open(str(conf_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text)
    if _wgquick(conf_path, "up", use_sudo) != 0:
        raise RuntimeError("the tunnel interface did not start: the reason is in the lines above")


def interface_stop(conf_path, use_sudo: bool) -> Optional[int]:
    """End the tunnel's interface: wg-quick's exit status, or None when none was up. No copy of the tunnel file stays."""
    if wgquick_look(conf_path, use_sudo):
        return _wgquick(conf_path, "down", use_sudo)
    if wgquick_name(conf_path) != str(conf_path):
        _remove_copy(str(WG_QUICK_FOLDERS[0] / f"{Path(conf_path).stem}.conf"), use_sudo)
    return None


def _remove_copy(copy: str, use_sudo: bool) -> None:
    if _as_root(use_sudo, "rm", "-f", copy) != 0:
        err_console.print(f"[yellow]A copy of the tunnel's key is still there. Remove it: sudo rm -f {escape(copy)}[/yellow]")


def _wgquick(conf_path: "Path", action: str, use_sudo: bool) -> int:
    """Run wg-quick up/down with the userspace backend (wireguard-go) where the kernel has no WireGuard. Where wg-quick
    may read its own folder only, a copy of the tunnel file lies there for as long as the interface does. For a name that
    :func:`wgquick_look` has let pass."""
    name, backend = wgquick_name(conf_path), ("env", "WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go", "wg-quick")
    copy = str(WG_QUICK_FOLDERS[0] / f"{Path(conf_path).stem}.conf")
    if name == str(conf_path):
        # "down" without the file at home: the interface was found to be ours by the copy.
        named = copy if action == "down" and not Path(conf_path).exists() else name
        full = (["sudo", "-E"] if use_sudo else []) + [*backend, action, named]
        return subprocess.run(full).returncode  # nosec B603 - fixed argv, no shell
    if action == "up" or Path(conf_path).exists():  # "down" without the file at home: the copy itself is there, or it wouldn't be ours
        with tempfile.TemporaryDirectory(prefix="chutes_wg_") as folder:  # mode 0700
            marked = Path(folder, f"{name}.conf")
            marked.touch(mode=0o600)
            marked.write_text(f"{WG_QUICK_MARK}\n{Path(conf_path).read_text()}")
            code = _as_root(use_sudo, "sh", "-c", WG_QUICK_COPY, "sh", copy, WG_QUICK_MARK, str(marked))
        if code == 9:
            raise TunnelNameTaken(f"{copy} is there already and was not made by this program, so it stays as it is")
        if code != 0:
            return 1
    code = _as_root(use_sudo, *backend, action, name)
    # The copy has the tunnel's key, and "down" needs it for as long as the interface is there.
    if (action == "down" and code == 0) or (code != 0 and not os.path.exists(INTERFACES / name)):
        _remove_copy(copy, use_sudo)
    return code


class WireGuardAnswerRefused(RuntimeError):
    """The guest's /wg/peer answer holds a value this client does not write into the wg-quick
    file (which ``--sudo`` runs as root); nothing is written."""


# The /wg/peer fields that reach the tunnel file, the known_hosts file or the ssh command line.
WG_ANSWER_FIELDS = (
    "server_pubkey",
    "listen_port",
    "overlay_server_ip",
    "overlay_client_ip",
    "overlay_cidr",
)
# RFC 1918. The tunnel file gives the client a /32, so the overlay is IPv4.
_WG_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _wg_port_ok(value) -> bool:
    return type(value) is int and 1 <= value <= 65535


def _wg_peer_answer(wg, wg_port: Optional[int]) -> dict:
    """The guest's /wg/peer answer, checked before any of it is written or used: no field holds a
    control character or line break; ``server_pubkey`` is a WireGuard key (canonical base64 of 32
    bytes); ``listen_port`` (and ``--wg-port``, which replaces it) an integer from 1 to 65535;
    ``overlay_cidr`` an IPv4 network in canonical CIDR form inside RFC 1918; ``overlay_client_ip``
    and ``overlay_server_ip`` canonical IPv4 addresses in it. Returns those fields, the port the
    file uses as ``listen_port``; else :class:`WireGuardAnswerRefused`."""
    import base64
    import binascii
    import unicodedata

    def refuse(what: str):
        return WireGuardAnswerRefused(
            f"the guest's /wg/peer answer was refused and no tunnel file was written: {what}"
        )

    if not isinstance(wg, dict):
        raise refuse("it is not a JSON object")
    for name in WG_ANSWER_FIELDS:
        if name not in wg:
            raise refuse(f"it has no {name}")
        value = wg[name]
        if isinstance(value, str) and any(
            unicodedata.category(char)[0] == "C" or unicodedata.category(char) in ("Zl", "Zp")
            for char in value
        ):
            raise refuse(f"{name} contains a control character or line break")
    key = wg["server_pubkey"]
    try:
        raw = base64.b64decode(key, validate=True) if isinstance(key, str) else b""
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != key:
        raise refuse("server_pubkey is not a WireGuard public key (base64 of 32 bytes)")
    if not _wg_port_ok(wg["listen_port"]):
        raise refuse("listen_port is not an integer from 1 to 65535")
    if wg_port is not None and not _wg_port_ok(wg_port):
        raise refuse("the WireGuard port is not an integer from 1 to 65535")
    cidr = wg["overlay_cidr"]
    try:
        network = ipaddress.IPv4Network(cidr, strict=True) if isinstance(cidr, str) else None
    except ValueError:
        network = None
    if network is None or str(network) != cidr:
        raise refuse("overlay_cidr is not an IPv4 network in CIDR form (such as 10.66.0.0/24)")
    if not any(network.subnet_of(private) for private in _WG_PRIVATE_NETWORKS):
        raise refuse(
            f"overlay_cidr {network} is not a private prefix "
            "(10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)"
        )
    for name in ("overlay_client_ip", "overlay_server_ip"):
        value = wg[name]
        try:
            address = ipaddress.IPv4Address(value) if isinstance(value, str) else None
        except ValueError:
            address = None
        if address is None or str(address) != value:
            raise refuse(f"{name} is not an IPv4 address")
        if address not in network:
            raise refuse(f"{name} {address} is not in overlay_cidr {network}")
    return {
        "server_pubkey": key,
        "listen_port": wg_port or wg["listen_port"],
        "overlay_server_ip": wg["overlay_server_ip"],
        "overlay_client_ip": wg["overlay_client_ip"],
        "overlay_cidr": cidr,
    }


def _establish_wg_tunnel(
    resolved_host: str,
    provision_port: int,
    token: Optional[str],
    pinned_ctx,
    wg_port: Optional[int],
    iface: str,
    use_sudo: bool,
    timeout: float,
    *,
    verified_identity: Optional[dict] = None,
    overlay: Optional[str] = None,
    refresh: bool = False,
    status_check=None,
    userspace: bool = False,
) -> dict:
    """Bring up a WireGuard tunnel to the attested instance, its key read over the attested
    channel; returns the overlay IPs, the attested SSH host keys and the conf path.
    ``overlay="ssh"`` requires the guest to grant the SSH-only peer (:class:`OverlayRefused`);
    ``refresh`` re-presents the existing peer with a fresh token; ``status_check`` runs on the
    tokened status read that, in receipt mode, must name the verified placement first.

    ``userspace``: no interface and no wg-quick; the peer's ``vms-tunnel`` file (mode 0600, a new
    name in the tunnel directory) is returned as ``tunnel_file`` and the caller removes it."""
    import httpx

    conf_path = _wg_conf_dir() / f"{iface}.conf"
    existing = None
    if refresh and userspace:
        raise RuntimeError("a user-space tunnel has no tunnel file to refresh")
    if refresh:
        if not conf_path.exists():
            raise RuntimeError(f"no tunnel to refresh: {conf_path} does not exist")
        existing = _wg_conf_values(conf_path)
        client_priv, client_pub = existing["private_key"], _wg_pubkey(existing["private_key"])
    else:
        client_priv, client_pub = _wg_genkey()
    base = f"https://{resolved_host}:{provision_port}"
    with httpx.Client(verify=pinned_ctx, timeout=timeout) as client:
        if verified_identity is not None or overlay is not None or status_check is not None:
            status = _provision_status_json(client, base, token)
            if verified_identity is not None:
                _host_keys_for_token(status, token, verified_identity)
            if status_check is not None:
                # The volume the verified machine opened, before its peer is requested.
                status_check(status)
            if overlay is not None:
                capabilities = status.get("capabilities")
                if not isinstance(capabilities, list) or GATEWAY_PEER_CAPABILITY not in capabilities:
                    raise OverlayRefused(
                        "This machine's guest does not enforce the SSH-only peer "
                        f"({GATEWAY_PEER_CAPABILITY}): Easy connect needs a newer guest image."
                    )
        resp = client.post(
            f"{base}/wg/peer",
            headers={"Authorization": f"Bearer {token}"} if token else {},
            json={"client_pubkey": client_pub},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"/wg/peer {resp.status_code}: {resp.text.strip()}")
        wg = resp.json()
        # Every value written below is checked first: the file runs under `sudo wg-quick`, which
        # also runs any PostUp line a value could smuggle in.
        answer = _wg_peer_answer(wg, wg_port)
        if overlay is not None and wg.get("overlay") != overlay:
            raise OverlayRefused(f"The guest did not grant an SSH-only ({overlay}) peer.")
        if existing is not None and (
            answer["overlay_client_ip"] != existing["address"]
            or answer["server_pubkey"] != existing["server_pubkey"]
        ):
            raise RuntimeError(
                "The guest answered the refresh with another peer or key; the tunnel is not "
                "this placement's."
            )
        # A non-200 yields no host keys; the read still presents the token.
        status_resp = _provision_status(client, base, token)
        host_keys = (
            _host_keys_for_token(status_resp.json(), token)
            if status_resp.status_code == 200
            else []
        )
    server_pub = answer["server_pubkey"]
    listen_port = answer["listen_port"]
    result = {
        "server_pub": server_pub,
        "listen_port": listen_port,
        "overlay_server_ip": answer["overlay_server_ip"],
        "overlay_client_ip": answer["overlay_client_ip"],
        "overlay_cidr": answer["overlay_cidr"],
        "host_keys": host_keys,
        "conf_path": conf_path,
    }
    if userspace:
        from chutes.entrypoint import vms_tunnel

        fd, tunnel_file = tempfile.mkstemp(prefix="tunnel-", suffix=".json", dir=_wg_conf_dir())
        with os.fdopen(fd, "w") as fh:
            fh.write(
                vms_tunnel.config_text(
                    {
                        "private_key": client_priv,
                        "server_pubkey": server_pub,
                        "endpoint_host": resolved_host,
                        "endpoint_port": listen_port,
                        "overlay_client_ip": answer["overlay_client_ip"],
                        "overlay_cidr": answer["overlay_cidr"],
                    }
                )
            )
        os.chmod(tunnel_file, stat.S_IRUSR | stat.S_IWUSR)
        return {**result, "conf_path": None, "tunnel_file": tunnel_file, "private_key": client_priv}
    from chutes.entrypoint import vms_tunnel

    conf = (
        "[Interface]\n"
        f"PrivateKey = {client_priv}\n"
        f"Address = {answer['overlay_client_ip']}/32\n"
        f"MTU = {vms_tunnel.MTU}\n\n"
        "[Peer]\n"
        f"PublicKey = {server_pub}\n"
        f"Endpoint = {resolved_host}:{listen_port}\n"
        f"AllowedIPs = {answer['overlay_cidr']}\n"
        "PersistentKeepalive = 25\n"
    )
    if existing is None:
        try:
            interface_start(conf_path, conf, use_sudo)
        except TunnelNameTaken as exc:
            raise RuntimeError(f"{exc}. Take another name for the interface with --iface") from None
    return result


def _fetch_owner_secrets(
    resolved_host: str,
    provision_port: int,
    token: Optional[str],
    pinned_ctx,
    timeout: float,
) -> Optional[dict]:
    """GET /provision/owner-secrets over the attested channel with the provisioning token: the
    ``{name: value}`` map on 200, else None (nothing is printed; the tunnel is already up)."""
    if not token:
        return None
    import httpx

    try:
        with httpx.Client(verify=pinned_ctx, timeout=timeout) as client:
            resp = client.get(
                f"https://{resolved_host}:{provision_port}/provision/owner-secrets",
                headers={"Authorization": f"Bearer {token}"},
            )
    except Exception:  # noqa: BLE001 - optional read-out; the tunnel is already established
        return None
    if resp.status_code != 200:
        return None
    try:
        secrets = resp.json().get("secrets")
    except ValueError:
        return None
    return secrets if isinstance(secrets, dict) else None


def _owner_secret_lines(
    secrets: dict, overlay_server_ip: str, declared_ports: Optional[set] = None
) -> list[str]:
    """One ``name: value`` line per secret; a ``jupyter_token`` also yields the ready-to-open URL
    only when 8888 is among the job's declared ports (known from ``--job`` data); with no declared
    set (no ``--job``, or job data without ports) just the pair is printed."""
    lines = []
    for name in sorted(secrets):
        value = secrets[name]
        lines.append(f"{name}: {value}")
        if name == "jupyter_token" and declared_ports and 8888 in declared_ports:
            lines.append(f"  http://{overlay_server_ip}:8888/?token={value}")
    return lines


def _job_declared_ports(job_data: Optional[dict]) -> Optional[set]:
    """Declared job ports from `chutes jobs get` data when the response carries them; None when the
    API response has no port information (the URL hint is then not printed)."""
    if not isinstance(job_data, dict):
        return None
    ports = job_data.get("ports") or job_data.get("job_ports")
    if not isinstance(ports, list):
        return None
    declared = set()
    for entry in ports:
        try:
            declared.add(int(entry["port"] if isinstance(entry, dict) else entry))
        except (KeyError, TypeError, ValueError):
            continue
    return declared


def _application_address_lines(job_data, overlay_server_ip):
    """Combine declared protocols/ports with the attested tunnel's actual address."""
    if not isinstance(job_data, dict):
        return []
    ports = job_data.get("ports") or job_data.get("job_ports")
    if not isinstance(ports, list):
        return []
    try:
        address = ipaddress.ip_address(overlay_server_ip)
    except ValueError:
        return []
    host = f"[{address}]" if address.version == 6 else str(address)
    lines, seen = [], set()
    for declaration in ports:
        entry = declaration if isinstance(declaration, dict) else {"port": declaration}
        port, proto = entry.get("port"), entry.get("proto", "tcp")
        if (type(port) is not int or not 1 <= port <= 65535
                or not isinstance(proto, str) or proto not in {"http", "tcp", "udp"}):
            continue
        if (port, proto) in seen:
            continue
        seen.add((port, proto))
        location = f"http://{host}:{port}/" if proto == "http" else f"{host}:{port}"
        line = f"Application ({proto.upper()}): {location}"
        target = entry.get("target_port")
        if type(target) is int and 1 <= target <= 65535 and target != port:
            line += f" (container port {target})"
        lines.append(line)
    return lines


@with_connection_profile("job")
def instance_connect(
    instance: Optional[str] = typer.Argument(
        None,
        help="Instance/server id to look up via the chutes API (or use --host or --job).",
    ),
    host: Optional[str] = typer.Option(
        None, help="Instance host/IP directly (skips chutes lookup)."
    ),
    job: Optional[str] = typer.Option(
        None,
        "--job",
        help="Resolve the server from a job id (`chutes jobs run` output).",
    ),
    attest_port: int = typer.Option(8443, help="Attestation TLS port on the instance."),
    provision_port: int = typer.Option(
        8444, help="chutes-provision TLS port on the instance."
    ),
    manifest: Optional[str] = typer.Option(
        None, help="Expected-measurements manifest (JSON)."
    ),
    manifest_signature: Optional[str] = typer.Option(
        None,
        help="Detached cosign signature for --manifest.",
    ),
    manifest_key: Optional[str] = typer.Option(
        None,
        help="Explicitly trusted cosign public key for --manifest.",
    ),
    manifest_bundle: Optional[str] = typer.Option(
        None,
        help="Cosign keyless bundle for --manifest (includes Rekor proof).",
    ),
    manifest_identity: Optional[str] = typer.Option(
        None,
        help="Expected Fulcio certificate identity for --manifest-bundle.",
    ),
    manifest_oidc_issuer: Optional[str] = typer.Option(
        None,
        help="Expected Fulcio OIDC issuer for --manifest-bundle.",
    ),
    receipt: Optional[str] = typer.Option(None, help="Customer-approved release receipt JSON."),
    intent: Optional[str] = typer.Option(None, help="Customer-authored expected placement JSON."),
    receipt_key: Optional[str] = typer.Option(None, help="Explicit receipt signing public key."),
    provenance_key: Optional[str] = typer.Option(None, help="Explicit build provenance public key."),
    l0_publisher_keys: Optional[str] = typer.Option(None, help="Trusted L0 publisher key registry."),
    transparency_checkpoint: Optional[str] = typer.Option(None, help="Previously saved receipt-log checkpoint."),
    transparency_entries: Optional[str] = typer.Option(None, help="Receipt-log consistency entries JSON (up to 4 MiB)."),
    evidence_url: Optional[str] = typer.Option(None, help="Evidence relay URL on the configured validator API."),
    require_receipt: bool = typer.Option(False, help="Refuse verification without a receipt and intent."),
    no_serving_tls: bool = typer.Option(
        False,
        "--no-serving-tls",
        help="--host targets only: skip the live serving-endpoint check (prints a warning); "
        "refused with --serving-port, which is always checked.",
    ),
    provision_token: Optional[str] = typer.Option(
        None, help="Validator-issued provisioning token."
    ),
    nonce: Optional[str] = typer.Option(
        None,
        help="64-hex nonce for the hardware quote and, for a job checked with its trust file, the "
        "runtime statement; fresh random if omitted.",
    ),
    allow_advisories: bool = typer.Option(
        False, help="Accept SW-hardening/config TCB advisories."
    ),
    timeout: float = typer.Option(30.0, help="Per-request timeout (seconds)."),
    iface: str = typer.Option("chutes0", help="Local WireGuard interface name."),
    wg_port: Optional[int] = typer.Option(
        None, help="Override the instance WireGuard UDP port."
    ),
    down: bool = typer.Option(
        False, help="Tear down a previously-established tunnel and exit."
    ),
    use_sudo: bool = typer.Option(
        True, "--sudo/--no-sudo", help="Use sudo for wg-quick (--wg-quick; root for the tun)."
    ),
    wg_quick: bool = typer.Option(
        False,
        "--wg-quick",
        help="Bring the tunnel up as a network interface with wg-quick (root for the tun), so any "
        "tool reaches the job's ports, instead of the client's tunnel in user space (vms-tunnel), "
        "which needs no root and carries ssh.",
    ),
    gcp_identity: Optional[str] = typer.Option(
        None,
        help="JSON file naming your exact GCE instance (expected_project_id, expected_zone, "
        "expected_instance_id; optional expected_project_number, expected_instance_name). "
        "Required for a GCP SEV-SNP manifest; refused for GCP TDX, where the validator's signed "
        "identity statement names the instance and Google's provenance checks it.",
    ),
    serving_port: Optional[int] = typer.Option(
        None,
        min=1,
        max=65535,
        help="Receipt mode: also connect to this port and require its TLS leaf to be the "
        "attested serving key.",
    ),
    profile: Optional[str] = typer.Option(None, help=NATIVE_PROFILE_HELP),
    trust_file: Optional[str] = typer.Option(
        None,
        help="Your local trust file, the v2 file `chutes trust save` wrote for the job's review; "
        "required for a Google Cloud or bare-metal job. Never falls back to published trust.",
    ),
    details: bool = typer.Option(False, "--details", help="Show verification checks and measurements for a website profile."),
    no_key_push: bool = typer.Option(
        False,
        "--no-key-push",
        help="Never add an SSH key to the job: read its attested host keys only, and refuse a job "
        "that holds no key. Chutes' SSH gateway connects with this for Easy connect.",
    ),
    overlay: Optional[str] = typer.Option(
        None,
        "--overlay",
        help="ssh: ask for an SSH-only tunnel peer, which the guest admits to the job's SSH only "
        "and drops at its token's expiry; refused unless the attested guest enforces it "
        "(gateway-peer/v1). Chutes' SSH gateway connects with this.",
    ),
    refresh: bool = typer.Option(
        False,
        "--refresh",
        help="Check the machine again and re-present this client's existing peer (the --iface "
        "tunnel file) with a fresh token, without touching the tunnel.",
    ),
    volume_key_wait: bool = typer.Option(
        False,
        "--volume-key-wait",
        hidden=True,
        help="A job whose container waits for its volume key: discover it for the unlock prompt "
        "(purpose volume-key; no runtime statement exists yet). Chutes' SSH gateway uses this "
        "with --overlay ssh --no-key-push.",
    ),
):
    """Attest, then open a WireGuard tunnel to a confidential instance, its key read over the
    attested channel.

    By default the tunnel is the client's own in user space (vms-tunnel: no root, no interface):
    the printed SSH line reaches the job through it, pinned to the attested host keys. --wg-quick,
    or a client installed without vms-tunnel, brings it up as a network interface instead (root for
    the tun), so any tool reaches the job's ports at the overlay address.

    With a website --profile and a job SSH listener, it first adds the profile's own SSH key over
    the attested provision channel (as `chutes ssh --profile` does; a job that already holds a key
    keeps it), and the printed SSH line names that key."""
    conf_path = _wg_conf_dir() / f"{iface}.conf"
    if overlay is not None and overlay not in OVERLAYS:
        raise typer.BadParameter("--overlay takes ssh")
    if refresh and (down or not conf_path.exists()):
        err_console.print(
            f"[red]--refresh needs this client's tunnel file {conf_path} (and not --down)[/red]"
        )
        raise _refused()

    if down:
        removed = _remove_userspace_tunnel(iface)
        # Without the file at home an interface may still be ours, or a copy may lie there: only root can tell.
        maybe = os.path.exists(INTERFACES / iface) or (wgquick_name(conf_path) != str(conf_path) and shutil.which("wg-quick") is not None)
        if not conf_path.exists() and (removed or not maybe):
            if removed:
                typer.echo(f"Removed the user-space tunnel {iface}.")
            else:
                console.print(f"[yellow]no tunnel config at {conf_path}[/]")
            cli_contract.result("tunnel", None, interface=iface, down=True, was_up=removed)
            raise typer.Exit(code=0)
        try:
            rc = interface_stop(conf_path, use_sudo)
        except RuntimeError as exc:
            err_console.print(f"[red]{escape(str(exc))}[/red]")
            raise _refused()
        if rc in (None, 0):
            from chutes.entrypoint import owner_vm

            if iface == owner_vm.WG_IFACE:
                owner_vm.forget_tunnel_file()
        if rc is None:
            typer.echo(f"No tunnel {iface} was up.")
        cli_contract.result("tunnel", None, interface=iface, down=rc in (None, 0), was_up=rc is not None)
        raise typer.Exit(code=0 if rc is None else 1 if rc else 0)

    # The SSH gateway's connections (--overlay, --refresh, --volume-key-wait) keep the interface.
    helper = None
    if wg_quick is not True and overlay is None and refresh is not True and volume_key_wait is not True:
        helper = userspace_tunnel_helper()
    userspace = helper is not None

    _, _, pinned_ssl_context, _, _ = _require_verifier()
    job_data: Optional[dict] = None
    if job and not instance and not host:
        job_data = _lookup_or_exit(_job_data, job)
        instance = _lookup_or_exit(_server_id_from_job_data, job, job_data)
    receipt_mode = require_receipt is True or any(isinstance(value, str) for value in (receipt, intent, receipt_key, provenance_key, l0_publisher_keys, transparency_checkpoint, transparency_entries, evidence_url))
    target = _lookup_or_exit(
        _resolve_target,
        instance,
        host,
        attest_port,
        provision_port,
        2202,
        provision_token,
        manifest,
        wg_port,
        receipt_mode=receipt_mode,
    )
    resolved_host = target["host"]
    attest_port = target["attest_port"]
    provision_port = target["provision_port"]
    token = target["token"]
    wg_port = target.get("wg_port") or wg_port
    inputs = _connection_inputs(
        target,
        direct_host=host is not None,
        receipt_mode=receipt_mode,
        evidence_url=evidence_url if isinstance(evidence_url, str) else None,
        no_serving_tls=no_serving_tls is True,
        serving_port_option=serving_port,
    )
    # The runtime statement check of a job connected with its trust file (None: no check).
    # A container waiting for its volume key has no runtime statement yet: the unlock prompt is
    # verified by the machine's hardware evidence and attested key alone.
    if volume_key_wait is True and (receipt_mode or overlay != "ssh" or no_key_push is not True):
        err_console.print(
            "[red]--volume-key-wait is the SSH gateway's unlock hop: it needs --overlay ssh and "
            "--no-key-push, without receipt flags[/red]"
        )
        raise _refused()
    statement_inputs = (
        None if volume_key_wait is True else _statement_inputs(target, job, nonce, receipt_mode)
    )
    result = _verify_or_exit(
        resolved_host,
        attest_port,
        target["manifest_path"],
        nonce,
        allow_advisories,
        timeout,
        manifest_signature,
        manifest_key,
        manifest_bundle,
        manifest_identity,
        manifest_oidc_issuer,
        expected_gpu_binding=target.get("placement_binding"),
        require_gpu=target.get("compute_type") == "gpu",
        receipt_path=receipt if isinstance(receipt, str) else None,
        intent_path=intent if isinstance(intent, str) else None,
        receipt_key=receipt_key if isinstance(receipt_key, str) else None,
        provenance_key=provenance_key if isinstance(provenance_key, str) else None,
        l0_publisher_keys=l0_publisher_keys if isinstance(l0_publisher_keys, str) else None,
        transparency_checkpoint=transparency_checkpoint if isinstance(transparency_checkpoint, str) else None,
        transparency_entries=transparency_entries if isinstance(transparency_entries, str) else None,
        evidence_url=inputs["evidence_url"],
        require_receipt=require_receipt is True,
        expected_gcp_identity=_load_gcp_identity(gcp_identity if isinstance(gcp_identity, str) else None),
        serving_port=_serving_port_to_check(serving_port, inputs["serving_port"]),
        owner_token=token,
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"],
        discovered_placement=inputs["discovered_placement"],
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=statement_inputs,
    )
    # Receipt mode checks the placement before any key is pinned; otherwise the statement
    # check's verified placement (None without one) binds /provision and /wg/peer.
    verified_identity = (
        _verified_placement_or_exit(result, target, token, native_cpu=inputs["native_cpu"])
        if receipt_mode
        else (statement_inputs or {}).get("verified_identity")
    )

    pinned_ctx = pinned_ssl_context(result.pinned_cert_pem)
    # The discovered `ssh_port` of null means the placement exposes no sshd (a placed cord chute:
    # owner access is container-only) -- no key push, no SSH hint, no known_hosts pin.
    overlay_ssh_port = _overlay_ssh_port(target)
    # A profile connection adds the profile's SSH key to the job's SSH bridge before the tunnel,
    # with the same checks and one-shot rule as `chutes ssh`.
    profile_key: Optional[str] = None
    provision_refusal: Optional[str] = None
    provisioned_keys: list = []
    # The volume the verified machine opened, checked at the first status read (the key push's,
    # else the tunnel's), before anything is sent to it. Not for the SSH gateway's unlock hop.
    volume_check = (
        None
        if volume_key_wait is True
        else _machine_volume_check(profile, job, statement_inputs, token)
    )
    tunnel_check = volume_check
    if no_key_push is True and overlay_ssh_port is not None:
        tunnel_check = None
        # The SSH gateway's connection: no key is ever sent; the job must already hold one (the
        # owner's, seeded at launch), and its attested host keys are read over the same channel.
        try:
            provisioned_keys = _provision_and_get_host_keys(
                pinned_ctx,
                resolved_host,
                provision_port,
                token,
                None,
                verified_identity=verified_identity,
                announce=connection_details_enabled(),
                require_provisioned=True,
                **({"status_check": volume_check} if volume_check is not None else {}),
            )
        except PlacementMismatch as exc:
            err_console.print(f"[red]{exc}[/red]")
            raise _verification_failed()
        except MachineVolumeStop as exc:
            _stop_for_volume(exc)
        except NoKeyHeld as exc:
            err_console.print(f"[red]{_console_text(exc)}[/red]")
            raise _refused()
        except Exception as exc:  # noqa: BLE001 - the same refusal as a key push's, before any tunnel
            err_console.print(
                f"[red]could not fetch the attested host key:[/red] {_console_text(exc)}"
            )
            raise _refused()
    elif isinstance(profile, str) and overlay_ssh_port is not None:
        tunnel_check = None
        profile_public_key, profile_key = profile_ssh_identity(profile)
        try:
            provisioned_keys = _provision_and_get_host_keys(
                pinned_ctx,
                resolved_host,
                provision_port,
                token,
                profile_public_key,
                verified_identity=verified_identity,
                announce=connection_details_enabled(),
                **({"status_check": volume_check} if volume_check is not None else {}),
            )
        except PlacementMismatch as exc:
            err_console.print(f"[red]{exc}[/red]")
            raise _verification_failed()
        except MachineVolumeStop as exc:
            _stop_for_volume(exc)
        except ProvisionRefused as exc:
            # The guest refused the key after every check passed: the tunnel (job ports) is
            # still useful, and the SSH line says why it cannot log in.
            provision_refusal = str(exc)
        except Exception as exc:  # noqa: BLE001 - `chutes ssh`'s refusal, before any tunnel
            err_console.print(
                f"[red]could not provision / fetch attested host key:[/red] {_console_text(exc)}"
            )
            raise _refused()

    try:
        tun = _establish_wg_tunnel(
            resolved_host,
            provision_port,
            token,
            pinned_ctx,
            wg_port,
            iface,
            use_sudo,
            timeout,
            verified_identity=verified_identity,
            overlay=overlay,
            refresh=refresh,
            **({"status_check": tunnel_check} if tunnel_check is not None else {}),
            **({"userspace": True} if userspace else {}),
        )
    except PlacementMismatch as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise _verification_failed()
    except MachineVolumeStop as exc:
        _stop_for_volume(exc)
    except OverlayRefused as exc:
        err_console.print(f"[red]{_console_text(exc)}[/red]")
        raise _refused()
    except Exception as exc:  # noqa: BLE001
        err_console.print(
            "[red]could not bring up the WireGuard tunnel over the attested channel:[/red] "
            f"{_console_text(exc)}"
        )
        raise _refused()

    server_pub = tun["server_pub"]
    overlay_server_ip = tun["overlay_server_ip"]
    overlay_client_ip = tun["overlay_client_ip"]
    if refresh:
        # The guest kept this client's peer for the fresh token's lifetime; the tunnel, its file
        # and the pinned host keys are left as they are.
        typer.echo(
            f"Peer refreshed: {_printable(overlay_client_ip)} -> {_printable(overlay_server_ip)}"
        )
        cli_contract.result(
            "tunnel", str(job) if job else None, refreshed=True, interface=iface,
            overlay_server_ip=overlay_server_ip, overlay_client_ip=overlay_client_ip,
        )
        return
    host_keys = tun["host_keys"] or provisioned_keys
    tunnel_file = None
    if userspace:
        # The connection's vms-tunnel file, kept under the interface's name until --down (a
        # newer connect replaces it): ssh runs vms-tunnel with it for each connection.
        tunnel_file, _ = _userspace_files(iface)
        os.replace(tun["tunnel_file"], tunnel_file)
        tun = {**tun, "tunnel_file": str(tunnel_file), "persistent": True}
    if connection_details_enabled():
        console.print(
            (
                "[bold]WireGuard tunnel ready in user space[/bold] (vms-tunnel) to the attested endpoint "
                if userspace
                else "[bold]WireGuard tunnel up[/bold] (userspace wireguard-go) to the attested endpoint "
            )
            + f"{_console_text(str(server_pub)[:16])}… at "
            f"{_console_text(resolved_host)}:{_console_text(tun['listen_port'])}"
        )

    # Pin the attested SSH host key for the overlay address, so ssh over the tunnel never prompts.
    rerun = "chutes ssh"
    if isinstance(profile, str):
        # --profile only when it is not this installation's default.
        rerun = shlex.join(
            ["chutes", "ssh", "--job", str(job)]
            + profile_flag(profile).split()
            + (["--trust-file", str(trust_file)] if isinstance(trust_file, (str, Path)) else [])
        )
    if overlay_ssh_port is None:
        ssh_hint = "(no SSH listener is exposed by this workload; use its job ports)"
    elif provision_refusal is not None:
        ssh_hint = f"(the job did not accept this profile's SSH key: {provision_refusal})"
    elif not host_keys:
        ssh_hint = f"(SSH host keys are not ready; rerun {rerun} after the job listener starts)"
    else:
        # overlay_ssh_port is a validated int 1..65535 (_overlay_ssh_port): the known_hosts line
        # and the hint below carry no other text from the API's discovery answer.
        kh = _wg_conf_dir() / f"{iface}.known_hosts"
        with open(kh, "w") as fh:
            for k in host_keys:
                if k.get("public_key"):
                    # known_hosts uses the [host]:port form for non-22 ports.
                    hostspec = (
                        overlay_server_ip
                        if overlay_ssh_port == 22
                        else f"[{overlay_server_ip}]:{overlay_ssh_port}"
                    )
                    fh.write(f"{hostspec} {k['public_key']}\n")
        # A copy-paste command: every argument shell-quoted. A profile's line names the key it
        # added (its path only, never key material) so ssh offers no other identity. Through the
        # user-space tunnel ssh runs vms-tunnel itself; every machine's overlay address is the
        # same, so no connection sharing from the user's ssh configuration carries it elsewhere.
        from chutes.entrypoint import vms_tunnel

        proxy = []
        if tunnel_file is not None:
            proxy = [
                "-o",
                "ProxyCommand="
                + vms_tunnel.proxy_command(helper, tunnel_file, overlay_server_ip, overlay_ssh_port),
                "-o",
                "ControlPath=none",
            ]
        ssh_hint = shlex.join(
            [
                "ssh",
                *(["-i", profile_key, "-o", "IdentitiesOnly=yes"] if profile_key else []),
                "-p",
                str(overlay_ssh_port),
                "-o",
                vms_tunnel.path_option("UserKnownHostsFile", kh),
                "-o",
                "StrictHostKeyChecking=yes",
                *proxy,
                f"{_job_login_user(statement_inputs, target, profile, job)}@{overlay_server_ip}",
            ]
        )

    cli_contract.result(
        "tunnel",
        str(job) if job else None,
        verified=True,
        interface=None if userspace else iface,
        mode="userspace" if userspace else "interface",
        tunnel_file=str(tunnel_file) if tunnel_file is not None else None,
        overlay_server_ip=overlay_server_ip,
        overlay_client_ip=overlay_client_ip,
        ssh=ssh_hint if host_keys and overlay_ssh_port is not None and provision_refusal is None else None,
        disconnect=f"chutes connect --iface {iface} --down",
    )
    # The job's application ports are at the overlay address, which only a tunnel interface
    # routes: through the tunnel in user space ssh reaches the job, nothing else.
    ports_note = (
        "Application ports: reachable at the overlay address through a tunnel interface: "
        "chutes connect --wg-quick (root)."
    )
    if print_connection_summary(tun, iface):
        if overlay == "ssh":
            # The SSH-only peer reaches the job's sshd alone: none of the job's application ports
            # is reachable over it, so none is listed.
            typer.echo(
                "Application ports: not reachable over the SSH-only peer (--overlay ssh); "
                "connect without --overlay to reach them."
            )
        elif userspace:
            if _application_address_lines(job_data, overlay_server_ip):
                typer.echo(ports_note)
        else:
            for address in _application_address_lines(job_data, overlay_server_ip):
                typer.echo(_printable(address))
        typer.echo(f"SSH: {_printable(ssh_hint)}")
    else:
        # Built as Text: nothing in it is read as Rich markup (the hint is printed verbatim).
        console.print(
            Panel.fit(
                Text.assemble(
                    (
                        "Tunnel ready in user space (vms-tunnel: no root)." if userspace else "Tunnel up.",
                        "bold green",
                    ),
                    "\nOverlay instance IP: ",
                    (_printable(overlay_server_ip), "bold"),
                    f"   (your IP: {_printable(overlay_client_ip)})\n",
                    "SSH through the tunnel:\n  " if userspace else "Use normal tools over the attested tunnel, e.g.:\n  ",
                    _printable(ssh_hint),
                    f"\n{ports_note}" if userspace and _application_address_lines(job_data, overlay_server_ip) else "",
                    f"\nDisconnect with:  chutes connect --iface {_printable(iface)} --down",
                ),
                border_style="green",
            )
        )

    # Secrets the workload published for its owner (e.g. a notebook token), read over the attested
    # channel; skipped under --no-key-push, whose SSH gateway connection needs none.
    secrets = (
        None
        if no_key_push is True
        else _fetch_owner_secrets(resolved_host, provision_port, token, pinned_ctx, timeout)
    )
    if secrets:
        # Values the workload chose: one inert line each (no markup, no control characters).
        lines = _owner_secret_lines(secrets, overlay_server_ip, _job_declared_ports(job_data))
        console.print(
            Panel.fit(
                Text.assemble(
                    ("Owner secrets published by the workload:", "bold"),
                    "\n",
                    "\n".join(_printable(line) for line in lines),
                ),
                border_style="cyan",
            )
        )


def _job_data(job_id: str) -> dict:
    """GET /jobs/{job_id} with the user's authenticated session (purpose "jobs")."""
    import asyncio

    from chutes.config import get_config
    from chutes.util.auth import sign_request

    paired = active_discovery("job", job_id)
    if paired is not None:
        return paired

    async def _go() -> dict:
        config = get_config()
        headers, _ = sign_request(purpose="jobs")
        async with api_session(config) as session:
            async with session.get(f"/jobs/{job_id}", headers=headers) as resp:
                if resp.status != 200:
                    raise ApiLookupError(
                        f"job lookup failed ({resp.status}): {await resp.text()}"
                    )
                return await resp.json()

    return asyncio.run(_go())


def _server_id_from_job_data(job_id: str, data: dict) -> str:
    server_id = data.get("server_id")
    if not server_id:
        raise ApiLookupError(
            f"job {job_id} is not scheduled onto a server yet; re-run once `chutes jobs get "
            f"{job_id}` shows a server_id."
        )
    return server_id


def _server_id_from_job(job_id: str) -> str:
    """Resolve a job id to the server_id its instance landed on (`chutes connect/ssh --job`)."""
    return _server_id_from_job_data(job_id, _job_data(job_id))


def _discover_instance(instance: str) -> dict:
    """A confidential instance's connection info and provisioning token from the chutes API (the
    user's authenticated session)."""
    import asyncio

    from chutes.config import get_config
    from chutes.util.auth import sign_request

    paired = active_discovery("server", instance)
    if paired is not None:
        return paired

    async def _go() -> dict:
        config = get_config()
        headers, _ = sign_request(purpose="tee")
        async with api_session(config) as session:
            async with session.get(
                f"/servers/cpu/{instance}/connection", headers=headers
            ) as resp:
                if resp.status != 200:
                    raise ApiLookupError(
                        f"chutes API lookup failed ({resp.status}): {await resp.text()}"
                    )
                return await resp.json()

    return asyncio.run(_go())


def _standalone() -> None:
    """Run the confidential-instance commands directly (without the full chutes CLI):
    `python -m chutes.entrypoint.confidential ssh|connect ...`."""
    standalone = typer.Typer(no_args_is_help=True, add_completion=False)
    standalone.command(name="ssh", epilog=ATTEST_EPILOG)(instance_ssh)
    standalone.command(name="connect", epilog=ATTEST_EPILOG)(instance_connect)
    standalone()


if __name__ == "__main__":
    _standalone()
