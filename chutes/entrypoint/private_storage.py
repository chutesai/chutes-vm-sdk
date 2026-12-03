"""Private filesystem ownership and launch declarations. Volume keys are sealed to the owner's
custody authority; this module sends the Chutes API no plaintext key."""

import asyncio
import secrets
from pathlib import Path
import typer
from chutes.entrypoint.vm import request, _id, _print, read_document
from chutes.util.private_mounts import MountPolicyV1, source_mount_manifest
from chutes.util.chutefs import ChuteFSClient

volumes_app = typer.Typer(no_args_is_help=True)
mounts_app = typer.Typer(no_args_is_help=True)


@volumes_app.command("list")
def list_volumes():
    """List owned volumes across all API pages."""
    _print({"volumes": asyncio.run(ChuteFSClient().list_volumes())})


@volumes_app.command("get")
def get_volume(volume_id: str):
    _print(request("GET", f"/storage/volumes/{_id(volume_id)}"))


@volumes_app.command("delete")
def delete_volume(volume_id: str):
    """Request existing volume deletion; unresolved filesystem custody rejects it."""
    _print(request("DELETE", f"/storage/volumes/{_id(volume_id)}"))


@volumes_app.command("policy")
def get_policy(volume_id: str):
    _print(request("GET", f"/storage/volumes/{_id(volume_id)}/filesystem/policy"))


@volumes_app.command("policy-set")
def set_policy(volume_id: str, policy: Path):
    """Set mount policy after fencing and completed metadata teardown."""
    value = MountPolicyV1.model_validate(read_document(policy))
    _print(
        request(
            "PUT",
            f"/storage/volumes/{_id(volume_id)}/filesystem/policy",
            {"policy": value.model_dump(mode="json")},
        )
    )


@volumes_app.command("create-private")
def create_private(name: str, chain_file: Path, replication_factor: int = 3):
    """Allocate a pending private volume; deposit and activate its key separately."""
    from chutes.entrypoint.custody import policy_client

    policy, _, _ = policy_client(chain_file)
    _print(
        request(
            "POST",
            "/storage/volumes",
            {
                "name": name,
                "mode": "private",
                "replication_factor": replication_factor,
                "custody_policy_id": policy.policy_id,
            },
        )
    )


@volumes_app.command("metadata-key-deposit")
def metadata_key(
    filesystem_id: str, chain_file: Path, key: list[Path] = typer.Option(...)
):
    """Generate a separate metadata WAL key and seal it directly to the authority."""
    from chutes.entrypoint.custody import policy_client, deposit_value, deposit_failure

    try:
        policy, _, client = policy_client(chain_file)
        envelope, _ = asyncio.run(
            deposit_value(
                policy,
                client,
                key,
                subject_kind="metadata_wal_key",
                subject_id=_id(filesystem_id),
            )
        )
    except Exception:
        deposit_failure()
    _print(
        {
            "filesystem_id": filesystem_id,
            "policy_id": policy.policy_id,
            "envelope_id": envelope.envelope_id,
        }
    )


@volumes_app.command("provision-filesystem")
def provision_filesystem(volume_id: str, policy: Path):
    value = MountPolicyV1.model_validate(read_document(policy))
    _print(
        request(
            "POST",
            f"/storage/volumes/{_id(volume_id)}/filesystem/provision",
            {"policy": value.model_dump()},
        )
    )


@volumes_app.command("metadata-reserve")
def reserve_metadata(
    volume_id: str,
    host_id: str,
    profile_id: str,
    chain_file: Path,
    key: list[Path] = typer.Option(...),
):
    """Authorize a fresh private metadata state read with the owner's signing keys."""
    from chutes.entrypoint.custody import policy_client, signed_request
    from chutes.util.custody_crypto import document_value

    policy, _, _ = policy_client(chain_file)
    endpoint = f"/storage/volumes/{_id(volume_id)}/filesystem"
    filesystem_id = _id(request("GET", endpoint)["filesystem_id"])
    proof = signed_request(
        {
            "operation": "state_read",
            "policy_id": policy.policy_id,
            "nonce": secrets.token_hex(32),
            "subjects": [filesystem_id],
        },
        key,
    )
    _print(
        request(
            "POST",
            endpoint + "/reserve",
            {
                "host_id": host_id,
                "profile_id": profile_id,
                "state_request": document_value(proof),
            },
        )
    )


@volumes_app.command("filesystem")
def status(volume_id: str):
    _print(request("GET", f"/storage/volumes/{_id(volume_id)}/filesystem"))


@volumes_app.command("fence-filesystem")
def fence(volume_id: str):
    _print(request("POST", f"/storage/volumes/{_id(volume_id)}/filesystem/fence", {}))


@volumes_app.command("retire-filesystem")
def retire(volume_id: str):
    """Retire after completed metadata teardown; independent key history remains."""
    _print(request("POST", f"/storage/volumes/{_id(volume_id)}/filesystem/retire", {}))


@mounts_app.command("list")
def list_mounts(volume_id: str):
    _print(request("GET", f"/storage/volumes/{_id(volume_id)}/mounts"))


@mounts_app.command("check-source")
def check_source(source: Path, method: str = typer.Option(None)):
    """Read the literal CHUTES_PRIVATE_MOUNTS manifest without importing customer code."""
    raw = source.read_bytes()
    if len(raw) > 150000:
        raise typer.BadParameter("source exceeds 150000 bytes")
    _print({"mounts": source_mount_manifest(raw.decode(), method=method)})


@mounts_app.command("mount")
def customer_mount(
    volume_id: str,
    mountpoint: Path,
    filesystem_id: str = typer.Option(...),
    custody_policy_id: str = typer.Option(...),
    chain: Path = typer.Option(...),
    keyring: Path = typer.Option(...),
    metadata_cert: Path = typer.Option(...),
    client_cert: Path = typer.Option(...),
    client_key: Path = typer.Option(...),
    control_url: str = typer.Option(...),
    control_ca: Path = typer.Option(...),
    helper: Path = typer.Option(...),
    helper_sha256: str = typer.Option(...),
    state_root: Path = typer.Option(...),
    signing_key: list[Path] = typer.Option(...),
    name: str = "customer",
    mode: str = "rw",
    filesystem_uid: int = typer.Option(
        1000, help="Canonical filesystem owner UID to map to your local UID."
    ),
    filesystem_gid: int = typer.Option(
        1000, help="Canonical filesystem owner GID to map to your local GID."
    ),
):
    """Run a customer-only mount in the foreground using local keys and independent pins."""
    from chutes.util.customer_mount import run_mount

    try:
        asyncio.run(
            run_mount(
                volume_id=_id(volume_id),
                filesystem_id=_id(filesystem_id),
                custody_policy_id=custody_policy_id,
                mountpoint=mountpoint.absolute(),
                name=name,
                mode=mode,
                chain_path=chain,
                signing_keys=signing_key,
                keyring_path=keyring,
                metadata_cert_path=metadata_cert,
                client_cert_path=client_cert,
                client_key_path=client_key,
                control_url=control_url,
                control_ca_path=control_ca,
                helper=helper.absolute(),
                helper_sha256=helper_sha256,
                state_root=state_root.absolute(),
                filesystem_uid=filesystem_uid,
                filesystem_gid=filesystem_gid,
            )
        )
    except (ValueError, RuntimeError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None


@mounts_app.command("unmount")
def customer_unmount(state_directory: Path):
    """Ask the owning foreground supervisor to stop and prove mount absence."""
    from chutes.util.customer_mount import unmount

    try:
        asyncio.run(unmount(state_directory.absolute()))
    except (ValueError, RuntimeError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
