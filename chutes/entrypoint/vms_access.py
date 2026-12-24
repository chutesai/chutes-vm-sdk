"""``vms exec``, ``vms cp``, ``vms logs`` and ``vms container ssh``: a running container, reached
over the client's own verified tunnel, without root.

Each command reads the container from the vms API, then uses a verified session
(``vms_session``): the client verifies the machine against the trust file saved when the container
was made (the same checks as ``vms verify``), or for a container on a GPU machine, which has no trust
file, against the reference Chutes publishes for the machine's image (the same checks as ``vms
connect``: the signed catalog's manifest, fresh hardware evidence, NVIDIA's verdict on the GPUs and
the attested placement). It then adds this client's SSH key over the machine's attested
channel when the machine holds none, and asks the machine, over that channel, for a tunnel peer and
its WireGuard and SSH host keys. ssh then runs through ``vms-tunnel`` (``vms_tunnel``: WireGuard in
user space) to the machine's SSH, pinned to the attested host keys. The session serves the next
commands for up to 10 minutes; any change (``vms_session``) verifies again.

``--via gateway`` uses Easy connect instead: Chutes' SSH gateway checks the machine and passes the
session through (the container must have been launched with Easy connect).

Exit codes: ``vms exec`` exits with the remote command's status. When the command did not start it
exits 125, whatever the reason (verification, the tunnel, the key, the container's state); the
error object (``--json``) names the reason and its usual exit code in ``details.exit_code``. With
``--timeout`` it exits 124 once the command has run that long (``timed_out``). The others use the
command line's codes (``cli_contract``).
"""

from __future__ import annotations

import contextlib
import io
import os
import posixpath
import re
import selectors
import shlex
import shutil
import subprocess  # nosec B404 - the user's own ssh client, fixed argv
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import List, Optional

import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_containers, vms_session, vms_tunnel
from chutes.entrypoint.container_unlock import container_app
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile, with_connection_profile

EXIT_NOT_STARTED = 125
# `vms exec --timeout`: the command ran that long (as timeout(1) exits).
EXIT_TIMED_OUT = 124
# How long the output of a command ended by --timeout is still read once ssh is stopped (what was
# already on its way); its pipes are closed then.
DRAIN_SECONDS = 0.5
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
GATEWAY = "ssh.chutes.ai"
GATEWAY_USER = "gw"
# Chutes' SSH gateway's host key, as vms.chutes.ai names it (Easy connect, GET /api/compute/easy-connect).
GATEWAY_KNOWN_HOSTS = "ssh.chutes.ai ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGOqXn3J0Fg5TA4MZMsDdQh2OqqtImzctEHtYVe1Dylv"
LOG_DIRECTORY = "/run/chutes-native-logs"
# --via gateway: the Easy connect states while the gateway's route comes up (Chutes saves the
# review's trust file, then checks the machine), asked again every few seconds for up to
# GATEWAY_WAIT_SECONDS (vms exec: its --timeout when given).
GATEWAY_COMING_UP = frozenset({"saving_trust", "waiting"})
GATEWAY_POLL_SECONDS = 10
GATEWAY_WAIT_SECONDS = 300
# Exit statuses of the remote scripts below.
REMOTE_MISSING = 3
REMOTE_FAILED = 4
MAX_CAPTURE = cli_contract.MAX_CAPTURE_BYTES
CHUNK = 64 * 1024

VIA_HELP = "client: this client's own verified tunnel (default); gateway: Easy connect through Chutes' SSH gateway."
IDENTITY_HELP = (
    "The SSH private key the container accepts (default: this client's own key, which the first "
    "connection adds when the container holds none; with --via gateway, the key you chose for "
    "Easy connect)."
)
FRESH_HELP = "Verify the machine again now, even when a verified session is cached."

# Upload: a tar of one file or directory (named $2) on standard input, into $1 as `docker cp` does.
UPLOAD_SCRIPT = r"""set -e
dst=$1; name=$2
if [ -d "$dst" ]; then exec tar -x -f - -C "$dst"; fi
parent=$(dirname -- "$dst")
if [ ! -d "$parent" ]; then echo "vms cp: $parent is not a directory in the container" >&2; exit 3; fi
tmp=$(mktemp -d "$parent/.vms-cp.XXXXXX") || exit 4
trap 'rm -rf -- "$tmp"' EXIT
tar -x -f - -C "$tmp"
mv -f -- "$tmp/$name" "$dst"
"""
# Download: one file or directory ($1) as a tar on standard output, its one top entry ./NAME. A
# link named as the source is followed when it names a file (tar -h, which has nothing else to
# follow then); a link to a directory is refused (name the directory itself).
DOWNLOAD_SCRIPT = r"""set -e
src=$1
if [ ! -e "$src" ]; then echo "vms cp: no such file or directory in the container: $src" >&2; exit 3; fi
b=$(basename -- "$src")
cd -- "$(dirname -- "$src")"
if [ -L "./$b" ]; then
  if [ -d "./$b" ]; then echo "vms cp: $src is a link to a directory in the container: copy the directory it names" >&2; exit 3; fi
  exec tar -c -h -f - "./$b"
fi
exec tar -c -f - "./$b"
"""
# Logs: the container's output as the machine keeps it for the container (a ring of segments,
# oldest first), optionally its last $2 lines, then with $3=1 what follows. $1 is the directory.
LOGS_SCRIPT = r"""d=$1; tail_lines=$2; follow=$3
cur=$d/_chute.log
if [ ! -r "$cur" ]; then echo "vms logs: the container has no log at $cur" >&2; exit 3; fi
size=$(wc -c < "$cur")
emit() {
  for n in $(ls "$d" | sed -n 's/^_chute\.log\.\([0-9][0-9]*\)$/\1/p' | sort -rn); do cat "$d/_chute.log.$n"; done
  head -c "$size" "$cur"
}
if [ "$tail_lines" = all ]; then emit; else emit | tail -n "$tail_lines"; fi
if [ "$follow" = 1 ]; then exec tail -c "+$((size + 1))" -F "$cur" 2>/dev/null; fi
"""
# Exec with --workdir or --env: the NAME=VALUE words before `--` exported, in directory $1 when it
# is not empty, then the command after `--`, run as given.
EXEC_SCRIPT = r"""d=$1; shift
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do export "$1" || exit 126; shift; done
[ "$#" -gt 0 ] && shift
if [ -n "$d" ]; then cd -- "$d" || exit 126; fi
exec "$@"
"""


def _echo(text) -> None:
    typer.echo(_inert(text), err=True)


def _remote(script: str, *arguments) -> str:
    """``sh -c SCRIPT`` with its arguments, quoted for the remote shell."""
    return shlex.join(["sh", "-c", script, "vms", *[str(value) for value in arguments]])


# --- the verified session -------------------------------------------------------------------------


@with_connection_profile("job")
def establish(
    job: str,
    profile: Optional[str] = None,
    trust_file: Optional[str] = None,
    identity: Optional[str] = None,
    details: bool = False,
    manifest: Optional[str] = None,
    manifest_signature: Optional[str] = None,
    manifest_key: Optional[str] = None,
    gcp_identity: Optional[str] = None,
    attest_port: int = 8443,
    provision_port: int = 8444,
    ssh_port: int = 2202,
    timeout: float = 30.0,
    nonce: Optional[str] = None,
    allow_advisories: bool = False,
    login_user: Optional[str] = None,
    server_id: Optional[str] = None,
) -> dict:
    """Verify job ``job`` against ``trust_file`` (as ``vms verify``), add the SSH identity when the
    machine holds no key, and ask the machine for a tunnel peer over its attested channel. Returns
    the session's machine facts; every refusal prints its reason and exits (10 for a verification
    failure).

    Without a trust file the job must be on a GPU machine, verified against the site's signed
    catalog (``website_auth.connection_references``); any other machine is refused before any
    contact with it. ``login_user`` is the SSH user then: no runtime statement names it.
    ``server_id`` is the server the website listed for the container: a connection to another one is
    refused before any contact with it, too."""
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint.website_auth import _presentation, profile_ssh_identity

    _, _, pinned_ssl_context, _, _ = c._require_verifier()
    instance = c._lookup_or_exit(c._server_id_from_job, job)
    if server_id is not None and instance != server_id:
        c.err_console.print(
            "[red]the website lists this container on another machine than it connects to: nothing "
            "was sent. Try again.[/red]"
        )
        raise c._verification_failed()
    target = c._lookup_or_exit(
        c._resolve_target, instance, None, attest_port, provision_port, ssh_port, None, manifest, None,
        receipt_mode=False,
    )
    if trust_file is None and (
        target.get("compute_type") != "gpu" or target.get("placement_binding") is None
    ):
        c.err_console.print(
            "[red]this container is not on a GPU machine: verifying it needs the trust file saved "
            "when it was made[/red]"
        )
        raise c._refused("trust_file_required")
    port = c._overlay_ssh_port(target)
    if port is None:
        c.err_console.print("[red]this container exposes no SSH listener[/red]")
        raise c._refused("ssh_unavailable")
    inputs = c._connection_inputs(
        target, direct_host=False, receipt_mode=False, evidence_url=None, no_serving_tls=False,
        serving_port_option=None,
    )
    statement_inputs = c._statement_inputs(target, job, nonce, False)
    result = c._verify_or_exit(
        target["host"], target["attest_port"], target["manifest_path"], nonce, allow_advisories,
        timeout, manifest_signature, manifest_key, None, None, None,
        expected_gpu_binding=target.get("placement_binding"),
        require_gpu=target.get("compute_type") == "gpu",
        evidence_url=inputs["evidence_url"],
        expected_gcp_identity=c._load_gcp_identity(gcp_identity),
        serving_port=c._serving_port_to_check(None, inputs["serving_port"]),
        owner_token=target["token"],
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"],
        discovered_placement=inputs["discovered_placement"],
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=statement_inputs,
    )
    verified_identity = (statement_inputs or {}).get("verified_identity")
    if identity is None:
        public, identity_path = profile_ssh_identity(profile)
    else:
        public, identity_path = c._read_user_pubkey(identity)
        if not identity_path:
            raise cli_contract.CliError(
                "identity_invalid", f"The private key of {identity} is not on this computer.",
                exit_code=cli_contract.EXIT_USAGE,
            )
    token = target["token"]
    pinned_ctx = pinned_ssl_context(result.pinned_cert_pem)
    volume_check = c._machine_volume_check(profile, job, statement_inputs, token)
    try:
        host_keys = c._provision_and_get_host_keys(
            pinned_ctx, target["host"], target["provision_port"], token, public,
            verified_identity=verified_identity, announce=False,
            **({"status_check": volume_check} if volume_check is not None else {}),
        )
        tunnel = c._establish_wg_tunnel(
            target["host"], target["provision_port"], token, pinned_ctx, target.get("wg_port"),
            "vms", False, timeout, verified_identity=verified_identity, userspace=True,
        )
    except c.PlacementMismatch as exc:
        c.err_console.print(f"[red]{c._console_text(exc)}[/red]")
        raise c._verification_failed() from None
    except c.MachineVolumeStop as exc:
        c._stop_for_volume(exc)
    except c.ProvisionRefused as exc:
        c.err_console.print(f"[red]{c._console_text(exc)}[/red]")
        raise c._refused("ssh_key_refused") from None
    except (cli_contract.CliError, typer.Exit):
        raise
    except Exception as exc:  # noqa: BLE001 - the refusal of a connection, before any ssh
        c.err_console.print(
            f"[red]could not set up the tunnel over the attested channel:[/red] {c._console_text(exc)}"
        )
        raise c._refused("tunnel_unavailable") from None
    tunnel_file = tunnel.get("tunnel_file")
    if tunnel_file:
        # The session keeps the tunnel's facts itself (its own file, written when it is saved).
        with contextlib.suppress(OSError):
            os.unlink(tunnel_file)
    keys = host_keys or tunnel.get("host_keys") or []
    presentation = _presentation.get() or {}
    tee = (getattr(result, "tee_type", None) or "").lower()
    return {
        "job_id": job,
        "server_id": target.get("server_id"),
        "instance_id": target.get("instance_id"),
        "token_exp": c._owner_token_unverified_exp(token) if token else None,
        "wg": {
            "private_key": tunnel["private_key"],
            "server_pubkey": tunnel["server_pub"],
            "endpoint_host": target["host"],
            "endpoint_port": tunnel["listen_port"],
            "overlay_client_ip": tunnel["overlay_client_ip"],
            "overlay_server_ip": tunnel["overlay_server_ip"],
            "overlay_cidr": tunnel["overlay_cidr"],
        },
        "ssh": {
            "port": port,
            "user": login_user or c._default_login_user(statement_inputs),
            "host_keys": [
                key.get("public_key") for key in keys
                if isinstance(key, dict) and isinstance(key.get("public_key"), str)
            ],
            "identity": identity_path,
        },
        "verification": {
            "verified": True,
            "tee": "sev-snp" if tee in ("sev-snp", "snp", "amd-snp") else "tdx" if tee else None,
            "trust": presentation.get("policy"),
            "runtime_statement": statement_inputs is not None,
            "attested_tls_spki_sha256": getattr(result, "pinned_cert_pubkey_sha256", None),
        },
    }


def _client_version() -> str:
    import importlib.metadata

    try:
        return importlib.metadata.version("chutes")
    except importlib.metadata.PackageNotFoundError:
        from chutes import _version

        return _version.version


def _identity_public(profile: str, identity: Optional[str]) -> str:
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint.website_auth import profile_ssh_identity

    if identity is None:
        return profile_ssh_identity(profile)[0]
    return c._read_user_pubkey(identity)[0]


class Target:
    """A running container and the verified session that reaches it."""

    def __init__(self, resource: dict, session: dict, paths: vms_tunnel.Paths, cached: bool):
        self.resource, self.session, self.paths, self.cached = resource, session, paths, cached

    @property
    def summary(self) -> dict:
        return {
            "verified": True,
            "session": "cached" if self.cached else "new",
            "verified_at": self.session.get("created_at"),
            **{key: value for key, value in (self.session.get("verification") or {}).items() if key != "verified"},
        }


def running_container(profile: str, container_id: str) -> dict:
    """The container ``container_id``, running, as the vms API names it: its id must be the one
    asked for and, on bare metal, its job id that id (a bare-metal job is its own container)."""
    resource = vms_containers.read(profile, container_id)
    wanted = vms_containers.canonical(container_id)
    job_id = vms_containers.canonical(resource.get("job_id"))
    if (
        resource.get("id") != wanted
        or job_id is None
        or job_id != resource.get("job_id")
        or (resource.get("runtime") != "gcp" and job_id != wanted)
    ):
        raise cli_contract.CliError(
            "verification_failed",
            f"The website names another container or job for {wanted}.",
            exit_code=cli_contract.EXIT_VERIFICATION,
        )
    if resource["phase"] != "running":
        # Its verified session, if any, ends with it.
        with contextlib.suppress(Exception):
            vms_session.remove(profile, job_id)
        raise cli_contract.CliError(
            "not_running", f"Container {resource['id']} is {resource['phase']}, not running.",
            exit_code=cli_contract.EXIT_CONFLICT, details={"resource": resource},
        )
    return resource


def _bound_to_trust_file(resource: dict, trust_file: str, owner: str) -> None:
    """The trust file names this container's job, for this account; on Traditional Cloud the
    container id is the one its review gives (``uuid5(review, "gcp-deploy:" + owner)``)."""
    from chutes.entrypoint import owner_trust

    trust = owner_trust.load(trust_file)
    if trust.owner_vm or trust.job_id != resource["job_id"] or trust.owner != owner:
        raise cli_contract.CliError(
            "verification_failed",
            f"The trust file {trust_file} is not this account's file for job {resource['job_id']}.",
            exit_code=cli_contract.EXIT_VERIFICATION,
        )
    if resource.get("runtime") == "gcp":
        deployment, job = vms_containers.deployment_ids(owner, trust.review_id, "cloud")
        if deployment != resource["id"] or job != resource["job_id"]:
            raise cli_contract.CliError(
                "verification_failed",
                f"Container {resource['id']} is not the one the trust file's review launched.",
                exit_code=cli_contract.EXIT_VERIFICATION,
            )


def connect(profile: str, container_id: str, *, identity: Optional[str] = None, fresh: bool = False,
            details: bool = False) -> Target:
    """The verified session of a running container: the cached one when it may be used, else a
    new verification. Its ssh master is running when this returns."""
    vms_tunnel.helper_path()
    vms_tunnel.ssh_path()
    resource = running_container(profile, container_id)
    job_id, trust_file = resource.get("job_id"), resource.get("trust_file") or None
    if trust_file is None and resource.get("gpu") is None:
        raise cli_contract.CliError(
            "trust_file_required",
            f"No trust file for job {job_id} on this computer: it was saved where the container was made.",
            exit_code=cli_contract.EXIT_USAGE,
        )
    credential = vms_api.require(profile)
    owner, _ = vms_api.owner_of(credential)
    if trust_file is not None:
        _bound_to_trust_file(resource, trust_file, owner)
    expected = vms_session.binding(
        profile=profile, owner_id=owner, key_id=credential.cache_id, job_id=job_id, trust_file=trust_file,
        identity_public=_identity_public(profile, identity), client_version=_client_version(),
    )
    paths = vms_session.paths(profile, job_id)
    with vms_tunnel.locked(paths):
        session = None if fresh else vms_session.load(
            profile, job_id, expected, server_id=resource.get("server_id")
        )
        if session is not None:
            try:
                vms_tunnel.write_files(session, paths)
                if not vms_tunnel.master_alive(session, paths):
                    vms_tunnel.start_master(session, paths, int(session["expires_at"] - time.time()))
                return Target(resource, session, paths, cached=True)
            except cli_contract.CliError:
                # The cached session no longer reaches the machine: verify again.
                vms_session.remove(profile, job_id, session)
        else:
            vms_session.remove(profile, job_id)
        # Everything the verification prints is for people: standard error, never the command's
        # own output.
        with contextlib.redirect_stdout(sys.stderr):
            facts = establish(
                job=job_id, profile=profile, trust_file=trust_file, identity=identity, details=details,
                server_id=resource.get("server_id"),
                **({"login_user": "root"} if trust_file is None and resource.get("container_root") else {}),
            )
        now = time.time()
        session = {
            **facts,
            "profile": profile,
            "container_id": resource["id"],
            "binding": expected,
            "created_at": now,
            "expires_at": vms_session.expiry(now, facts.get("token_exp")),
        }
        vms_tunnel.write_files(session, paths)
        vms_tunnel.start_master(session, paths, max(1, int(session["expires_at"] - now)))
        if session["expires_at"] - now >= vms_session.MIN_REMAINING and vms_session.ttl() > 0:
            vms_session.save(profile, job_id, session)
        return Target(resource, session, paths, cached=False)


def _tunnel_lost(target: Target) -> bool:
    """After ssh's 255: whether the session's master is gone (the tunnel failed, not the command)."""
    try:
        return not vms_tunnel.master_alive(target.session, target.paths)
    except (OSError, cli_contract.CliError):
        return True


def _drop(target: Target) -> None:
    vms_session.remove(target.session["profile"], target.session["job_id"], target.session)


def _done_with(target: Target) -> None:
    """A session that is not cached (``CHUTES_VMS_SESSION_TTL=0``, or a token too near its end)
    ends with its command."""
    if vms_session.ttl() <= 0 or not target.cached and target.session["expires_at"] - time.time() < vms_session.MIN_REMAINING:
        _drop(target)


# --- Easy connect -----------------------------------------------------------------------------------


def gateway_target(profile: str, container_id: str, *, wait: float = 0) -> dict:
    """The Easy connect block of a running container: its host, user and the machine's host keys as
    Chutes read them. For up to ``wait`` seconds it asks again while Chutes is still saving the
    review's trust file or checking the machine (``saving_trust``, ``waiting``): the gateway's
    route comes up a minute or two after the container runs."""
    deadline = time.monotonic() + max(0.0, wait)
    told = False
    while True:
        resource = running_container(profile, container_id)
        raw = vms_api.request(profile, "GET", f"/containers/{resource['job_id']}", params={"runtime": "job"})
        block = raw.get("easy_connect") if isinstance(raw, dict) else None
        if not isinstance(block, dict):
            raise cli_contract.CliError(
                "easy_connect_off",
                f"Container {resource['id']} was not launched with Easy connect: connect with this client "
                "(without --via gateway).",
                exit_code=cli_contract.EXIT_CONFLICT,
            )
        ready = block.get("state") == "verified" and block.get("known_hosts")
        coming = block.get("state") in GATEWAY_COMING_UP or (block.get("state") == "verified" and not ready)
        if ready or not coming or time.monotonic() + GATEWAY_POLL_SECONDS > deadline:
            break
        if not told:
            _echo(
                f"Easy connect for container {resource['id']} is {_inert(block.get('state'))}: asking again "
                f"every {GATEWAY_POLL_SECONDS} s for up to {int(deadline - time.monotonic())} s."
            )
            told = True
        time.sleep(GATEWAY_POLL_SECONDS)
    if not ready:
        raise cli_contract.CliError(
            "easy_connect_not_ready",
            f"Easy connect for container {resource['id']} is {_inert(block.get('state'))}"
            + (f": {_inert(block['message'])}" if block.get("message") else "."),
            exit_code=cli_contract.EXIT_CONFLICT,
        )
    host = block.get("host")
    expected = f"{vms_containers.canonical(resource['job_id'])}.{GATEWAY}"
    if host != expected:
        raise cli_contract.CliError(
            "easy_connect_invalid", "The website names another Easy connect host for this container.",
        )
    lines = []
    for line in block["known_hosts"]:
        parts = str(line).split()
        if len(parts) >= 3 and parts[0] == host:
            lines += vms_tunnel.host_key_lines(host, 22, [" ".join(parts[1:3])])
    user = block.get("ssh_user")
    if (
        not lines
        or not isinstance(user, str)
        or re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) is None
    ):
        raise cli_contract.CliError("easy_connect_invalid", "The website's Easy connect block is not usable.")
    return {"resource": resource, "host": host, "user": user, "known_hosts": lines}


@contextlib.contextmanager
def gateway_argv(profile: str, container_id: str, remote: Optional[str], *, identity: Optional[str],
                 tty: bool, stdin: bool, wait: float = GATEWAY_WAIT_SECONDS):
    """The ssh command line through Chutes' SSH gateway (Easy connect), with a known_hosts file of
    the gateway's key and the machine's keys as Chutes read them, removed afterwards; the gateway's
    route is waited for up to ``wait`` seconds (:func:`gateway_target`)."""
    found = gateway_target(profile, container_id, wait=wait)
    ssh = vms_tunnel.ssh_path()
    folder = Path(tempfile.mkdtemp(prefix="vms-gateway-"))
    try:
        known = folder / "known_hosts"
        vms_tunnel.write_private(known, "\n".join([GATEWAY_KNOWN_HOSTS, *found["known_hosts"]]) + "\n")
        keys = ["-o", "IdentitiesOnly=yes", "-i", str(Path(identity).expanduser())] if identity else []
        common = [
            "-F", "/dev/null", "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "LogLevel=ERROR", *keys,
        ]
        hop = shlex.join([ssh, *common, "-T", "--", f"{GATEWAY_USER}@{GATEWAY}", found["host"]]).replace("%", "%%")
        argv = [ssh, *common, "-o", f"ProxyCommand={hop}", "-tt" if tty else "-T"]
        if not stdin:
            argv.append("-n")
        argv += ["--", f"{found['user']}@{found['host']}"]
        if remote is not None:
            argv.append(remote)
        yield argv, found
    finally:
        shutil.rmtree(folder, ignore_errors=True)


# --- running a remote command -------------------------------------------------------------------------


def _capture(process, limit: int = MAX_CAPTURE, timeout: Optional[float] = None,
             relay: Optional[tuple] = None) -> tuple:
    """Read a process's standard output and error (pipes) to their ends, in this thread:
    ``((stdout, cut), (stderr, cut), timed_out)``, each kept up to ``limit`` bytes; with ``relay``
    (two binary streams) each is written on to its stream as it arrives instead, and nothing is
    kept.

    With ``timeout`` the process is killed once it has run that long. What reached this computer
    by then, or within :data:`DRAIN_SECONDS` after, is kept, and the pipes are closed then: the
    session's ssh master, which ssh hands them to, holds them open while the remote command runs
    on. The master itself is left as it is."""
    names = ("stdout", "stderr")
    kept = {name: [] for name in names}
    totals = dict.fromkeys(names, 0)
    streams = {name: getattr(process, name) for name in names}
    outputs = dict(zip(names, relay)) if relay is not None else None
    selector = selectors.DefaultSelector()

    def read(until: Optional[float]) -> None:
        """Read until both pipes end, or until the monotonic time ``until``."""
        while selector.get_map():
            wait = None if until is None else until - time.monotonic()
            if wait is not None and wait <= 0:
                return
            for key, _ in selector.select(wait):
                name, chunk = key.data, os.read(key.fd, CHUNK)
                if not chunk:
                    selector.unregister(key.fileobj)
                elif outputs is None:
                    if totals[name] < limit:
                        kept[name].append(chunk[: limit - totals[name]])
                    totals[name] += len(chunk)
                else:
                    try:
                        outputs[name].write(chunk)
                        outputs[name].flush()
                    except (OSError, ValueError):
                        # Nothing reads that output any more: it is no longer passed on.
                        selector.unregister(key.fileobj)

    timed_out = False
    try:
        for name in names:
            selector.register(streams[name], selectors.EVENT_READ, name)
        deadline = None if timeout is None else time.monotonic() + timeout
        read(deadline)
        if deadline is None:
            process.wait()
        else:
            try:
                process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                with contextlib.suppress(OSError):
                    process.kill()
                process.wait()
                read(time.monotonic() + DRAIN_SECONDS)
    except BaseException:
        with contextlib.suppress(OSError):
            process.kill()
        raise
    finally:
        selector.close()
        for stream in streams.values():
            stream.close()
    return (
        *((b"".join(kept[name]), totals[name] > limit) for name in names),
        timed_out,
    )


def _exec_remote(command: List[str], workdir: Optional[str], env: Optional[List[str]]) -> str:
    """The remote command line of ``vms exec``: the arguments as given, or with ``--workdir`` or
    ``--env`` through ``sh`` in the container (:data:`EXEC_SCRIPT`)."""
    if workdir is None and not env:
        return shlex.join(command)
    if workdir is not None and (not workdir or "\0" in workdir):
        raise cli_contract.InputError("--workdir names a directory in the container.")
    assignments = []
    for item in env or ():
        name, separator, value = item.partition("=")
        if not separator or ENV_NAME.fullmatch(name) is None or "\0" in value:
            raise cli_contract.InputError(
                "--env takes NAME=VALUE: a name of letters, digits and _ (not starting with a digit)."
            )
        assignments.append(f"{name}={value}")
    return _remote(EXEC_SCRIPT, workdir or "", *assignments, "--", *command)


def _not_started(exc: BaseException) -> cli_contract.CliError:
    """``vms exec``'s refusal before the command ran: exit 125, the reason's own code kept."""
    error = cli_contract.classify(exc)
    details = dict(error.details or {})
    details["exit_code"] = error.exit_code
    error.details = details
    error.exit_code = EXIT_NOT_STARTED
    return error


@container_app.command("exec")
def exec_command(
    container_id: str = typer.Argument(..., metavar="ID"),
    command: Optional[List[str]] = typer.Argument(None, metavar="[--] COMMAND [ARG]..."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Pass standard input to the command."),
    tty: bool = typer.Option(False, "--tty", "-t", help="Run it in a terminal (with -i for an interactive program)."),
    via: str = typer.Option("client", "--via", help=VIA_HELP),
    identity: Optional[str] = typer.Option(None, "--identity", help=IDENTITY_HELP),
    fresh: bool = typer.Option(False, "--fresh", help=FRESH_HELP),
    details: bool = typer.Option(False, "--details", help="Show the verification's checks when it runs."),
    workdir: Optional[str] = typer.Option(
        None, "--workdir", "-w", help="Run it in this directory in the container (needs sh there)."
    ),
    env: Optional[List[str]] = typer.Option(
        None, "--env", "-e", metavar="NAME=VALUE",
        help="Set an environment variable for it (repeat; needs sh in the container).",
    ),
    timeout: Optional[str] = typer.Option(
        None, "--timeout",
        help="Stop waiting after this long (seconds, or 90s, 10m, 1h): ssh is stopped, the exit is 124 and "
        "the command may still run in the container.",
    ),
):
    """Run a command in a running container and exit with its status (alias: vms exec). Its
    output passes through unchanged; with --json the result holds exit_code, stdout, stderr,
    duration_ms and timed_out. The arguments run as given (no shell: use sh -c '...' for one).
    Exit 125: the command did not start (the error says why); 124: --timeout ended the wait."""
    json_mode = cli_contract.json_mode()
    try:
        if via not in ("client", "gateway"):
            raise cli_contract.InputError("--via takes client or gateway.")
        if json_mode and (tty or interactive):
            raise cli_contract.InputError("--json captures the output: it does not take -t or -i.")
        if not command:
            raise cli_contract.InputError("Name the command: vms exec ID -- COMMAND [ARG]...")
        seconds = None if timeout is None else vms_containers.duration(timeout)
        site = required_profile(profile)
        remote = _exec_remote(command, workdir, env)
        stack = contextlib.ExitStack()
        with stack:
            if via == "gateway":
                # The wait for the gateway's route counts toward --timeout; the command has the rest.
                began = time.monotonic()
                argv, found = stack.enter_context(
                    gateway_argv(site, container_id, remote, identity=identity, tty=tty, stdin=interactive,
                                 wait=GATEWAY_WAIT_SECONDS if seconds is None else seconds)
                )
                if seconds is not None:
                    seconds = max(1, seconds - int(time.monotonic() - began))
                target, summary = None, {"verified": True, "verified_by": "chutes", "via": "gateway"}
            else:
                target = connect(site, container_id, identity=identity, fresh=fresh, details=details)
                argv = vms_tunnel.ssh_argv(target.session, target.paths, remote, tty=tty, stdin=interactive)
                summary = {**target.summary, "via": "client"}
            started = time.monotonic()
            timed_out = False
            if json_mode:
                process = vms_tunnel.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                (out, out_cut), (err, err_cut), timed_out = _capture(process, timeout=seconds)
                code = process.returncode
            else:
                options = {} if interactive else {"stdin": subprocess.DEVNULL}
                if seconds is None:
                    code = vms_tunnel.run(argv, **options).returncode
                else:
                    # Through pipes of this command's own, passed on as the output arrives: the
                    # session's ssh master would hold this command's standard output and error
                    # open while the remote command runs on after the timeout.
                    process = vms_tunnel.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
                    *_, timed_out = _capture(process, timeout=seconds, relay=(sys.stdout.buffer, sys.stderr.buffer))
                    code = process.returncode
                out = err = None
            duration = int((time.monotonic() - started) * 1000)
            if timed_out:
                code = EXIT_TIMED_OUT
                _echo(
                    f"vms exec: the command ran for {seconds}s: ssh was stopped (exit {EXIT_TIMED_OUT}); "
                    "it may still run in the container."
                )
            elif code == 255 and (target is None or _tunnel_lost(target)):
                if target is not None:
                    _drop(target)
                raise vms_tunnel.unavailable(
                    "ssh lost the connection to the machine"
                    + (" through Chutes' SSH gateway." if target is None else "; the next command verifies again.")
                )
            if target is not None:
                _done_with(target)
    except (cli_contract.CliExit, typer.Exit) as exc:
        error = getattr(exc, "error", None)
        if error is not None:
            cli_contract.fail(_not_started(error), printed=True)
        raise
    except (*vms_containers.ERRORS, cli_contract.InputError) as exc:
        cli_contract.fail(_not_started(exc))
    result = {
        "exit_code": code,
        "duration_ms": duration,
        "timed_out": timed_out,
        "container": container_id,
        **summary,
    }
    if json_mode:
        result.update(
            stdout=out.decode("utf-8", "replace"), stderr=err.decode("utf-8", "replace"),
            stdout_truncated=out_cut, stderr_truncated=err_cut,
        )
    cli_contract.result("exec", vms_containers.canonical(container_id), **result)
    raise typer.Exit(code=code)


@container_app.command("ssh")
def ssh_command(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    via: str = typer.Option("client", "--via", help=VIA_HELP),
    identity: Optional[str] = typer.Option(None, "--identity", help=IDENTITY_HELP),
    fresh: bool = typer.Option(False, "--fresh", help=FRESH_HELP),
    details: bool = typer.Option(False, "--details", help="Show the verification's checks when it runs."),
):
    """Open a shell in a running container, over this client's verified tunnel (no root), or with
    --via gateway over Easy connect."""
    if cli_contract.json_mode():
        cli_contract.fail(cli_contract.InputError("A shell has no result object: use vms exec --json."))
    try:
        site = required_profile(profile)
        if via not in ("client", "gateway"):
            raise cli_contract.InputError("--via takes client or gateway.")
        stack = contextlib.ExitStack()
        with stack:
            if via == "gateway":
                argv, _found = stack.enter_context(
                    gateway_argv(site, container_id, None, identity=identity, tty=True, stdin=True)
                )
            else:
                target = connect(site, container_id, identity=identity, fresh=fresh, details=details)
                argv = vms_tunnel.ssh_argv(target.session, target.paths, None, tty=True, stdin=True, batch=False)
            code = vms_tunnel.run(argv).returncode
    except vms_containers.ERRORS as exc:
        cli_contract.fail(exc)
    raise typer.Exit(code=code)


# --- cp -------------------------------------------------------------------------------------------


def location(text: str) -> tuple:
    """``(container id, path)`` of ``ID:PATH``, or ``(None, path)`` for a local path."""
    head, separator, rest = text.partition(":")
    if separator and vms_containers.canonical(head) is not None and len(head) >= 32:
        if not rest:
            raise cli_contract.InputError("Name the path in the container: ID:/path.")
        return vms_containers.canonical(head), rest
    return None, text


def _top_name(path: str) -> str:
    name = posixpath.basename(path.rstrip("/"))
    if name in ("", ".", ".."):
        raise cli_contract.InputError(f"Name a file or directory, not {path}.")
    return name


def _upload_filter(info: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
    """What an uploaded tar holds of a local entry: files, directories and links only, owned by
    root in the archive (the container's user owns what it writes)."""
    if not (info.isfile() or info.isdir() or info.issym() or info.islnk()):
        return None
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _download_filter(top: str, skipped: list):
    """The extraction filter of a downloaded tar, on top of tarfile's ``data`` filter (no absolute
    paths, no ``..``, no link out of the new directory, no device files, no set-id bits), with
    rules of its own that do not depend on that filter's fixes:

    - only the one entry asked for and what is under it, each name once;
    - no entry under or in place of a symbolic link the archive made: nothing is written through
      a link;
    - a symbolic link only below the top entry and only to a relative path without ``..`` (it
      points down, inside its own directory), a hard link only to a file the archive made before;
      another link is skipped and named in ``skipped``."""
    links, files, seen = set(), set(), set()

    def accept(member: tarfile.TarInfo, destination: str) -> Optional[tarfile.TarInfo]:
        name = member.name
        while name.startswith("./"):
            name = name[2:]
        name = name.rstrip("/")
        parts = name.split("/")
        if (name != top and not name.startswith(top + "/")) or any(part in ("", ".", "..") for part in parts):
            raise tarfile.FilterError(f"the container sent {name!r}, which is not under {top!r}")
        if name in seen:
            raise tarfile.FilterError(f"the container sent {name!r} twice")
        if any("/".join(parts[:index]) in links for index in range(1, len(parts) + 1)):
            raise tarfile.FilterError(f"the container sent {name!r} through a link it made")
        seen.add(name)
        if member.issym():
            target = member.linkname
            # The top entry lands in the destination's directory: a link there would point beside it.
            if name == top or not target or target.startswith("/") or ".." in target.split("/"):
                skipped.append(f"{name} -> {target}")
                return None
            links.add(name)
        elif member.islnk():
            target = member.linkname
            while target.startswith("./"):
                target = target[2:]
            if target not in files:
                skipped.append(f"{name} (hard link to {target})")
                return None
            member = member.replace(linkname=target, deep=False)
        elif member.isfile():
            files.add(name)
        return tarfile.data_filter(member.replace(name=name, deep=False), destination)

    return accept


def upload(target_argv, local: str, remote_path: str) -> int:
    """Send the local file or directory ``local`` to ``remote_path``; the number of bytes sent."""
    source = Path(local)
    if not source.exists() and not source.is_symlink():
        raise cli_contract.CliError("not_found", f"No such file or directory: {local}", exit_code=cli_contract.EXIT_NOT_FOUND)
    name = _top_name(str(source.resolve()) if local in (".", "./") else local)
    argv = target_argv(_remote(UPLOAD_SCRIPT, remote_path, name), stdin=True)
    process = vms_tunnel.popen(argv, stdin=subprocess.PIPE)
    counter = _Counter(process.stdin)
    try:
        with tarfile.open(fileobj=counter, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            archive.add(str(source), arcname=name, recursive=True, filter=_upload_filter)
    except BrokenPipeError:
        pass
    finally:
        with contextlib.suppress(OSError):
            process.stdin.close()
    process.wait()
    _copy_status(process.returncode, "upload")
    return counter.count


def download(target_argv, remote_path: str, local: str, skipped: Optional[list] = None) -> int:
    """Fetch ``remote_path`` into ``local`` (``-``: the tar on standard output); bytes received.
    Links the filter skips are named in ``skipped``."""
    top = _top_name(remote_path)
    skipped = [] if skipped is None else skipped
    argv = target_argv(_remote(DOWNLOAD_SCRIPT, remote_path), stdin=False)
    if local == "-":
        if cli_contract.json_mode():
            raise cli_contract.InputError("--json prints a result on standard output: give a path, not -.")
        process = vms_tunnel.popen(argv, stdout=subprocess.PIPE)
        out = sys.stdout.buffer
        count = 0
        while True:
            chunk = process.stdout.read(CHUNK)
            if not chunk:
                break
            out.write(chunk)
            count += len(chunk)
        out.flush()
        process.wait()
        _copy_status(process.returncode, "download")
        return count
    destination = Path(local)
    final = destination / top if destination.is_dir() else destination
    if not final.parent.is_dir():
        raise cli_contract.CliError(
            "not_found", f"{final.parent} is not a directory on this computer.", exit_code=cli_contract.EXIT_NOT_FOUND
        )
    if final.is_dir() and not final.is_symlink():
        raise cli_contract.CliError(
            "destination_exists",
            f"{final} is a directory already: remove it, or copy into another place.",
            exit_code=cli_contract.EXIT_CONFLICT,
        )
    staging = Path(tempfile.mkdtemp(prefix=".vms-cp-", dir=final.parent))
    try:
        process = vms_tunnel.popen(argv, stdout=subprocess.PIPE)
        counter = _Counter(process.stdout)
        failure = None
        try:
            with tarfile.open(fileobj=counter, mode="r|") as archive:
                archive.extractall(staging, filter=_download_filter(top, skipped))
        except (tarfile.TarError, OSError) as exc:
            failure = exc
            with contextlib.suppress(OSError):
                process.kill()
        process.wait()
        _copy_status(process.returncode, "download")
        if failure is not None:
            raise cli_contract.CliError("copy_refused", f"The copy was refused: {_inert(failure)}")
        received = staging / top
        if not received.exists() and not received.is_symlink():
            raise cli_contract.CliError(
                "copy_refused",
                "The container sent nothing to copy" + (f" (skipped: {_inert(', '.join(skipped))})." if skipped else "."),
            )
        os.replace(received, final)
        return counter.count
    finally:
        shutil.rmtree(staging, ignore_errors=True)


class _Counter(io.RawIOBase):
    """A stream that counts the bytes read from or written to the stream it wraps."""

    def __init__(self, stream):
        self.stream, self.count = stream, 0

    def readable(self):
        return True

    def writable(self):
        return True

    def read(self, size=-1):
        data = self.stream.read(size)
        self.count += len(data or b"")
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def write(self, data):
        self.stream.write(data)
        self.count += len(data)
        return len(data)


def _copy_status(code: int, direction: str) -> None:
    if code == 0:
        return
    if code == REMOTE_MISSING:
        raise cli_contract.CliError(
            "not_found", "No such file or directory in the container (see above).", exit_code=cli_contract.EXIT_NOT_FOUND
        )
    if code == 255:
        raise vms_tunnel.unavailable("ssh lost the connection to the machine during the copy.")
    raise cli_contract.CliError(
        "copy_failed", f"The {direction} failed in the container (status {code}; see above).",
    )


@container_app.command("cp")
def cp_command(
    source: str = typer.Argument(..., metavar="SRC"),
    destination: str = typer.Argument(..., metavar="DST"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    via: str = typer.Option("client", "--via", help=VIA_HELP),
    identity: Optional[str] = typer.Option(None, "--identity", help=IDENTITY_HELP),
    fresh: bool = typer.Option(False, "--fresh", help=FRESH_HELP),
):
    """Copy a file or directory into or out of a running container (alias: vms cp): one side is
    ID:PATH. As docker cp: into an existing directory it lands inside it, else it takes the name
    given. DST - writes the tar to standard output. Needs tar and sh in the container."""
    try:
        site = required_profile(profile)
        if via not in ("client", "gateway"):
            raise cli_contract.InputError("--via takes client or gateway.")
        (source_id, source_path), (destination_id, destination_path) = location(source), location(destination)
        if (source_id is None) == (destination_id is None):
            raise cli_contract.InputError("One side is ID:PATH in a container, the other a path here.")
        container_id = source_id or destination_id
        skipped: list = []
        stack = contextlib.ExitStack()
        with stack:
            if via == "gateway":
                def target_argv(remote, stdin):
                    argv, _found = stack.enter_context(
                        gateway_argv(site, container_id, remote, identity=identity, tty=False, stdin=stdin)
                    )
                    return argv

                summary, target = {"verified": True, "verified_by": "chutes", "via": "gateway"}, None
            else:
                target = connect(site, container_id, identity=identity, fresh=fresh)

                def target_argv(remote, stdin):
                    return vms_tunnel.ssh_argv(target.session, target.paths, remote, stdin=stdin)

                summary = {**target.summary, "via": "client"}
            try:
                if destination_id is not None:
                    count = upload(target_argv, source_path, destination_path)
                    direction = "upload"
                else:
                    count = download(target_argv, source_path, destination_path, skipped)
                    direction = "download"
            except cli_contract.CliError as exc:
                if exc.code == "tunnel_unavailable" and target is not None:
                    _drop(target)
                raise
            if target is not None:
                _done_with(target)
    except vms_containers.ERRORS as exc:
        cli_contract.fail(exc)
    for entry in skipped:
        _echo(f"Skipped a link that points up or out of the copy: {entry}")
    _echo(f"Copied {count} bytes ({direction}).")
    cli_contract.result(
        "copy", container_id, direction=direction, source=source, destination=destination, bytes=count,
        skipped_links=skipped, **summary,
    )


# --- logs ------------------------------------------------------------------------------------------


@container_app.command("logs")
def logs_command(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    follow: bool = typer.Option(False, "--follow", "-f", help="Keep printing what the container writes."),
    tail: Optional[int] = typer.Option(None, "--tail", "-n", min=0, max=1_000_000, help="Only the last N lines."),
    via: str = typer.Option("client", "--via", help=VIA_HELP),
    identity: Optional[str] = typer.Option(None, "--identity", help=IDENTITY_HELP),
    fresh: bool = typer.Option(False, "--fresh", help=FRESH_HELP),
):
    """A running container's output, as its machine keeps it for you (alias: vms logs), read over
    the verified tunnel: nothing new leaves the machine. --follow keeps printing until you stop it."""
    json_mode = cli_contract.json_mode()
    try:
        site = required_profile(profile)
        if via not in ("client", "gateway"):
            raise cli_contract.InputError("--via takes client or gateway.")
        if json_mode and follow:
            raise cli_contract.InputError("--json reads the log once: --follow streams it as text.")
        remote = _remote(LOGS_SCRIPT, LOG_DIRECTORY, "all" if tail is None else tail, "1" if follow else "0")
        stack = contextlib.ExitStack()
        with stack:
            if via == "gateway":
                argv, _found = stack.enter_context(
                    gateway_argv(site, container_id, remote, identity=identity, tty=False, stdin=False)
                )
                summary, target = {"verified": True, "verified_by": "chutes", "via": "gateway"}, None
            else:
                target = connect(site, container_id, identity=identity, fresh=fresh)
                argv = vms_tunnel.ssh_argv(target.session, target.paths, remote)
                summary = {**target.summary, "via": "client"}
            text = None
            if json_mode:
                process = vms_tunnel.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
                out, cut = _capture_one(process)
                code = process.returncode
                text = out.decode("utf-8", "replace")
            else:
                try:
                    code = vms_tunnel.run(argv, stdin=subprocess.DEVNULL).returncode
                except KeyboardInterrupt:
                    code = 0
                cut = False
            if code == REMOTE_MISSING:
                raise cli_contract.CliError(
                    "log_unavailable", "The container has no log to read (see above).",
                    exit_code=cli_contract.EXIT_NOT_FOUND,
                )
            if code == 255 and (target is None or _tunnel_lost(target)):
                if target is not None:
                    _drop(target)
                raise vms_tunnel.unavailable("ssh lost the connection to the machine.")
            if code not in (0, 130) and not (follow and code in (143, -2, -15)):
                raise cli_contract.CliError("logs_failed", f"Reading the log failed in the container (status {code}).")
            if target is not None:
                _done_with(target)
    except vms_containers.ERRORS as exc:
        cli_contract.fail(exc)
    if json_mode:
        cli_contract.result("container_logs", vms_containers.canonical(container_id), text=text, truncated=cut, **summary)


def _capture_one(process) -> tuple:
    kept, total = [], 0
    while True:
        chunk = process.stdout.read(CHUNK)
        if not chunk:
            break
        if total < MAX_CAPTURE:
            kept.append(chunk[: MAX_CAPTURE - total])
        total += len(chunk)
    process.wait()
    return b"".join(kept), total > MAX_CAPTURE

