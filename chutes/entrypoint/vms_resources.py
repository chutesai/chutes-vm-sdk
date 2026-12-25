"""SSH keys, public image imports and endpoints from the command line, over the vms API
(``/api/v1``) with the vms API key."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_account, vms_containers
from chutes.entrypoint.vms_containers import (
    IDEMPOTENCY_HELP, TIMEOUT_HELP, canonical, duration, import_body, import_image,
)
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

ERRORS = vms_account.ERRORS


def _uuid_argument(value: str, what: str) -> str:
    found = canonical(value)
    if found is None:
        raise cli_contract.InputError(f"{what} is a UUID.")
    return found


# --- SSH keys ---------------------------------------------------------------------------------

ssh_key_app = typer.Typer(no_args_is_help=True, help="The SSH public keys saved for Easy connect and owner VMs.")


def _key_view(item) -> dict:
    item = item if isinstance(item, dict) else {}
    return {
        "kind": "ssh_key",
        "id": item.get("id"),
        "name": item.get("name"),
        "fingerprint": item.get("fingerprint"),
        "algorithm": item.get("algorithm"),
        "created_at": item.get("created_at"),
    }


@ssh_key_app.command("add")
def ssh_key_add(
    name: str = typer.Argument(..., help="A name for the key."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    file: Optional[Path] = typer.Option(None, "--file", help="The public key file (default: this computer's profile key)."),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Save an SSH public key."""
    from chutes.entrypoint.website_auth import profile_ssh_identity

    try:
        site = required_profile(profile)
        if file is not None:
            public = file.read_text().strip()
        else:
            public, _path = profile_ssh_identity(site)
        answer = vms_api.request(
            site, "POST", "/ssh-keys", body={"name": name, "public_key": public},
            idempotency=vms_api.idempotency_key(idempotency_key),
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    item = _key_view(answer.get("key") if isinstance(answer, dict) and isinstance(answer.get("key"), dict) else answer)
    typer.echo(_inert(f"Saved SSH key {item['id']} ({item['name']}) {item['fingerprint'] or ''}"))
    cli_contract.result(**item)


@ssh_key_app.command("list")
def ssh_key_list(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Your saved SSH public keys."""
    try:
        answer = vms_api.request(required_profile(profile), "GET", "/ssh-keys")
    except ERRORS as exc:
        cli_contract.fail(exc)
    items = [_key_view(item) for item in (answer or {}).get("items") or ()]
    for item in items:
        typer.echo(_inert(f"{item['id']}  {item['name']}  {item['fingerprint'] or ''}"))
    if not items:
        typer.echo("No SSH keys.")
    cli_contract.items("ssh_key_list", items)


@ssh_key_app.command("rm")
def ssh_key_rm(
    key_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask (needed without a terminal)."),
):
    """Remove a saved SSH public key."""
    try:
        site = required_profile(profile)
        if not cli_contract.confirm(f"Remove SSH key {key_id}?", yes=yes, what="Removing an SSH key"):
            raise cli_contract.CliError("declined", "Nothing was removed.")
        answer = vms_api.request(site, "DELETE", f"/ssh-keys/{key_id}")
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"Removed SSH key {key_id}."))
    cli_contract.result("ssh_key", key_id, removed=True, answer=answer)


# --- public images -------------------------------------------------------------------------------


def _import_view(item) -> dict:
    item = item if isinstance(item, dict) else {}
    return {
        "kind": "image_import",
        "id": item.get("import_id"),
        "reference": item.get("reference"),
        "image_id": item.get("image_id"),
        "compute_type": "gpu" if item.get("compute_type") == "gpu" else "cpu",
        "state": item.get("state"),
        "created_at": item.get("created_at"),
    }


def image_import(
    reference: str = typer.Argument(..., help="A public image: a Docker Hub, GHCR, Quay, public ECR or registry.k8s.io reference with a tag or digest."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    gpu: bool = typer.Option(False, "--gpu", help="The image is for containers on GPUs (an import is for one kind of machine)."),
    wait: bool = typer.Option(True, "--wait/--no-wait", help="Wait until it is ready (default)."),
    timeout: str = typer.Option("10m", "--timeout", help=TIMEOUT_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Import a public container image for your containers (an earlier import of the same reference
    is reused)."""
    try:
        site = required_profile(profile)
        key = vms_api.idempotency_key(idempotency_key)
        if wait:
            imported = import_image(
                site, reference, key, vms_containers._monotonic() + duration(timeout), **({"gpu": True} if gpu else {})
            )
            item = _import_view({**imported, "state": "ready", "compute_type": "gpu" if gpu else "cpu"})
        else:
            item = _import_view(vms_api.request(
                site, "POST", "/images", body=import_body(reference, gpu),
                idempotency=vms_api.derived_uuid(key, "import"),
            ))
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"Image {item['reference'] or reference}: {item['state']} ({item['image_id'] or 'pending'})"))
    cli_contract.result(**item)


def image_imports(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Your public image imports (encrypted uploads: vms image list)."""
    try:
        answer = vms_api.request(required_profile(profile), "GET", "/images")
    except ERRORS as exc:
        cli_contract.fail(exc)
    items = [_import_view(item) for item in (answer or {}).get("items") or ()]
    for item in items:
        kind = "  for GPUs" if item["compute_type"] == "gpu" else ""
        typer.echo(_inert(f"{item['id']}  {item['reference']}  {item['state']}  image {item['image_id'] or '-'}{kind}"))
    if not items:
        typer.echo("No imports.")
    cli_contract.items("image_import_list", items)


def image_get(
    import_id: str = typer.Argument(..., metavar="IMPORT_ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """One public image import and its state."""
    try:
        site = required_profile(profile)
        item = _import_view(vms_api.request(site, "GET", f"/images/{_uuid_argument(import_id, 'An import id')}"))
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{item['id']}  {item['reference']}  {item['state']}"))
    cli_contract.result(**item)


def image_rm(
    identifier: str = typer.Argument(..., metavar="ID", help="A public import's id, or an encrypted image's id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask (needed without a terminal)."),
):
    """Delete an image (refused while a container definition uses it)."""
    try:
        site = required_profile(profile)
        identifier = _uuid_argument(identifier, "An image id")
        if not cli_contract.confirm(f"Delete image {identifier}?", yes=yes, what="Deleting an image"):
            raise cli_contract.CliError("declined", "Nothing was deleted.")
        answer = vms_api.request(site, "DELETE", f"/images/{identifier}")
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(f"Deleted image {identifier}.")
    cli_contract.result("image", identifier, deleted=True, answer=answer)


# --- endpoints --------------------------------------------------------------------------------------


def _endpoint_view(item) -> dict:
    item = item if isinstance(item, dict) else {}
    return {
        "kind": "endpoint",
        "id": item.get("id") or item.get("endpoint_id"),
        "name": item.get("name"),
        "mode": item.get("mode"),
        "state": item.get("state"),
        "enabled": item.get("enabled"),
        "port": item.get("port"),
        "routes": item.get("routes"),
        "deployment": item.get("deployment"),
        "created_at": item.get("created_at"),
        "detail": item,
    }


def endpoint_list(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Your endpoints."""
    try:
        answer = vms_api.request(required_profile(profile), "GET", "/endpoints")
    except ERRORS as exc:
        cli_contract.fail(exc)
    items = [_endpoint_view(item) for item in (answer or {}).get("items") or ()]
    for item in items:
        typer.echo(_inert(f"{item['id']}  {item['name'] or '-'}  {item['mode'] or '-'}  {item['state'] or '-'}"))
    if not items:
        typer.echo("No endpoints.")
    cli_contract.items("endpoint_list", items)


def endpoint_get(endpoint_id: str = typer.Argument(..., metavar="ID"), profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """One endpoint."""
    try:
        site = required_profile(profile)
        item = _endpoint_view(vms_api.request(site, "GET", f"/endpoints/{_uuid_argument(endpoint_id, 'An endpoint id')}"))
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{item['id']}  {item['name'] or '-'}  {item['mode'] or '-'}  {item['state'] or '-'}"))
    cli_contract.result(**item)


def _endpoint_action(action: str):
    def command(
        endpoint_id: str = typer.Argument(..., metavar="ID"),
        profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
        idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
    ):
        try:
            site = required_profile(profile)
            identifier = _uuid_argument(endpoint_id, "An endpoint id")
            answer = vms_api.request(
                site, "POST", f"/endpoints/{identifier}/{action}",
                idempotency=vms_api.derived_uuid(vms_api.idempotency_key(idempotency_key), f"{action}:{identifier}"),
            )
        except ERRORS as exc:
            cli_contract.fail(exc)
        typer.echo(f"Endpoint {identifier}: {action}d.")
        cli_contract.result("endpoint", identifier, action=action, answer=answer)

    command.__doc__ = f"{action.capitalize()} an endpoint (its callers are {'refused' if action == 'disable' else 'served again'})."
    command.__name__ = f"endpoint_{action}"
    return command


endpoint_disable = _endpoint_action("disable")
endpoint_enable = _endpoint_action("enable")


def endpoint_rm(
    endpoint_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask (needed without a terminal)."),
):
    """Delete an endpoint (its container definition and keys go with it; stop its container first)."""
    try:
        site = required_profile(profile)
        identifier = _uuid_argument(endpoint_id, "An endpoint id")
        if not cli_contract.confirm(f"Delete endpoint {identifier}?", yes=yes, what="Deleting an endpoint"):
            raise cli_contract.CliError("declined", "Nothing was deleted.")
        answer = vms_api.request(site, "DELETE", f"/endpoints/{identifier}")
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(f"Deleted endpoint {identifier}.")
    cli_contract.result("endpoint", identifier, deleted=True, answer=answer)


def endpoint_usage(
    endpoint_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    month: Optional[str] = typer.Option(None, "--month", help="YYYY-MM (default: this month)."),
):
    """An endpoint's metered usage for a month."""
    try:
        site = required_profile(profile)
        identifier = _uuid_argument(endpoint_id, "An endpoint id")
        answer = vms_api.request(
            site, "GET", f"/endpoints/{identifier}/usage", params={"month": month} if month else None
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    answer = answer if isinstance(answer, dict) else {"value": answer}
    cli_contract.result("endpoint_usage", identifier, **{k: v for k, v in answer.items() if k not in ("kind", "id")})


def register(cli_app, endpoint_app, image_app) -> None:
    """The commands of this module on the root command and its endpoint and image groups."""
    cli_app.add_typer(ssh_key_app, name="ssh-key")
    endpoint_app.command("list")(endpoint_list)
    endpoint_app.command("get")(endpoint_get)
    endpoint_app.command("disable")(endpoint_disable)
    endpoint_app.command("enable")(endpoint_enable)
    endpoint_app.command("rm")(endpoint_rm)
    endpoint_app.command("usage")(endpoint_usage)
    image_app.command("import")(image_import)
    image_app.command("imports")(image_imports)
    image_app.command("get")(image_get)
    image_app.command("rm")(image_rm)


__all__: List[str] = ["register"]
