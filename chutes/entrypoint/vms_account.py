"""``vms whoami``, ``vms offers`` and ``vms billing``: the account, what can run now and its price,
and the balance, read from the vms API (``/api/v1``) with the vms API key."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

import requests
import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_gpus
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

# The bare-metal sizes the site offers a container (its Deploy page and docs); a custom size is
# 2 to 7 vCPUs and 1 to 8 GiB.
BARE_METAL_SIZES = ((2, 2048), (2, 4096), (4, 8192))
BARE_METAL_CUSTOM = {"vcpus": [2, 7], "memory_mib": [1024, 8192]}
BARE_METAL_SCRATCH_GB = 10
TEE_NAMES = {"tdx": "Intel TDX", "sev-snp": "AMD SEV-SNP"}
TEE_FLAGS = {"tdx": "tdx", "snp": "sev-snp", "sev-snp": "sev-snp"}
ERRORS = (ValueError, OSError, requests.RequestException, cli_contract.CliError)


def site(profile) -> str:
    return required_profile(profile)


def get(profile: str, path: str, params: Optional[dict] = None):
    return vms_api.request(profile, "GET", path, params=params)


def client_version() -> str:
    try:
        from importlib.metadata import version

        return version("chutes")
    except Exception:  # noqa: BLE001 - not installed as a distribution (a source tree)
        return "unknown"


# --- prices -----------------------------------------------------------------------------------


def zone_region(zone) -> Optional[str]:
    if not isinstance(zone, str) or zone.count("-") < 2:
        return None
    return zone.rsplit("-", 1)[0]


def _number(value) -> Optional[float]:
    return float(value) if type(value) in (int, float) else None


def bare_metal_hourly(pricing, tee, vcpus: int, memory_mib: int, disk_gib) -> Optional[float]:
    """A bare-metal machine's hourly list price, as the site's Deploy page computes it."""
    bare = pricing.get("bare_metal") if isinstance(pricing, dict) else None
    family = bare.get("families", {}).get(tee) if isinstance(bare, dict) else None
    hours = _number((pricing or {}).get("hours_per_month"))
    if not isinstance(family, dict) or not hours:
        return None
    vcpu, memory = _number(family.get("vcpu_hour")), _number(family.get("memory_gib_hour"))
    disk = _number(bare.get("disk_gib_month")) or 0.0
    if vcpu is None or memory is None:
        return None
    return round(vcpus * vcpu + memory_mib / 1024 * memory + (disk_gib or 0) * disk / hours, 6)


def cloud_hourly(pricing, offer: dict) -> Optional[float]:
    """A Traditional Cloud machine's hourly list price in its zone's region (its vCPUs and memory
    at the family's rates, its external IP and its boot disk), as the site computes it."""
    if not isinstance(pricing, dict) or not isinstance(offer, dict):
        return None
    region = zone_region(offer.get("zone"))
    rates = next(
        (item for item in pricing.get("regions") or () if isinstance(item, dict) and item.get("region") == region),
        None,
    )
    family_name = str(offer.get("machine_type") or "").split("-")[0]
    family = rates.get("families", {}).get(family_name) if isinstance(rates, dict) else None
    hours = _number(pricing.get("hours_per_month"))
    if not isinstance(family, dict) or not hours:
        return None
    disk_rate = _number(((rates.get("disk") or {}).get("pd-balanced") or {}).get("gib_month")) or 0.0
    boot = offer.get("boot_disk_gb") or (pricing.get("boot_disk_gb") or {}).get("container") or 0
    vcpu, memory = _number(family.get("vcpu_hour")), _number(family.get("memory_gib_hour"))
    if vcpu is None or memory is None or type(offer.get("vcpus")) is not int:
        return None
    return round(
        offer["vcpus"] * vcpu
        + (offer.get("memory_mib") or 0) / 1024 * memory
        + (_number(pricing.get("external_ip_hour")) or 0.0)
        + boot * disk_rate / hours,
        6,
    )


# --- offers -----------------------------------------------------------------------------------


def _sort(items) -> list:
    return sorted(items, key=lambda item: (item["hourly_usd"] is None, item["hourly_usd"] or 0.0, item["id"] or ""))


def defaults(block) -> dict:
    """What a container starts with at a place when its owner names neither: ``{"root", "egress"}``, as the
    site says it in the place's ``block``. Where it says nothing: internet access, and no root."""
    said = block.get("defaults") if isinstance(block, dict) else None
    said = said if isinstance(said, dict) else {}
    return {"root": said.get("root") is True, "egress": said.get("egress") is not False}


def container_offers(catalog, cloud, pricing) -> tuple:
    """``(items, notes)``: where a container without GPUs can run now, cheapest first: each
    bare-metal pool TEE (and each Intel TDX location) at its smallest size, and each Traditional
    Cloud machine offer."""
    items, notes = [], []
    if isinstance(catalog, dict) and catalog.get("available") and isinstance(catalog.get("pool"), dict):
        pool = catalog["pool"]
        places = [(tee, None) for tee in pool.get("tee_types") or () if tee in TEE_NAMES]
        places += [
            ("tdx", item) for item in pool.get("tdx_families") or ()
            if isinstance(item, dict) and isinstance(item.get("family"), str)
        ]
        for tee, location in places:
            sizes = [
                {
                    "vcpus": vcpus,
                    "memory_mib": memory,
                    "hourly_usd": bare_metal_hourly(pricing, tee, vcpus, memory, BARE_METAL_SCRATCH_GB),
                }
                for vcpus, memory in BARE_METAL_SIZES
            ]
            family = location["family"] if location else None
            items.append(
                {
                    "kind": "offer",
                    "id": f"bare-metal-{tee}" + (f"-{family}" if family else ""),
                    "workload": "container",
                    "where": "bare-metal",
                    "tee": tee,
                    "family": family,
                    "location": location.get("location") if location else None,
                    "zone": None,
                    "region": None,
                    "machine_type": None,
                    "vcpus": sizes[0]["vcpus"],
                    "memory_mib": sizes[0]["memory_mib"],
                    "hourly_usd": sizes[0]["hourly_usd"],
                    "sizes": sizes,
                    "custom": BARE_METAL_CUSTOM,
                    "policy_sha256": None,
                    "pending_timeout_seconds": pool.get("pending_timeout_seconds"),
                    "defaults": defaults(pool),
                }
            )
    elif isinstance(catalog, dict) and catalog.get("reason"):
        notes.append(f"Bare metal: {_inert(catalog['reason'])}")
    if isinstance(cloud, dict) and cloud.get("enabled"):
        for offer in cloud.get("offers") or ():
            if not isinstance(offer, dict) or offer.get("tee_type") not in TEE_NAMES:
                continue
            items.append(
                {
                    "kind": "offer",
                    "id": offer.get("id"),
                    "workload": "container",
                    "where": "cloud",
                    "tee": offer["tee_type"],
                    "family": None,
                    "location": None,
                    "zone": offer.get("zone"),
                    "region": zone_region(offer.get("zone")),
                    "machine_type": offer.get("machine_type"),
                    "vcpus": offer.get("vcpus"),
                    "memory_mib": offer.get("memory_mib"),
                    "hourly_usd": cloud_hourly(pricing, offer),
                    "sizes": None,
                    "custom": None,
                    "policy_sha256": offer.get("policy_sha256"),
                    "image_version": offer.get("image_version"),
                    "defaults": defaults(cloud),
                }
            )
    elif isinstance(cloud, dict) and cloud.get("reason"):
        notes.append(f"Traditional Cloud: {_inert(cloud['reason'])}")
    return _sort(items), notes


def disk_text(volume) -> str:
    """The OS disks a VM size takes, for people; empty when the site doesn't say it."""
    least, most = (volume.get(name) if isinstance(volume, dict) else None for name in ("min", "max"))
    return f"disk {least} to {most} GiB" if type(least) is int and type(most) is int else ""


def vm_offers(catalog, pricing) -> tuple:
    """``(items, notes)``: the owner-VM sizes without GPUs the site offers now, cheapest first."""
    block = catalog.get("owner_vm") if isinstance(catalog, dict) else None
    items, notes = [], []
    if not isinstance(block, dict) or not block.get("enabled"):
        notes.append("Owner VMs are not offered on this site now.")
        return items, notes
    volume = block.get("os_volume_gb") if isinstance(block.get("os_volume_gb"), dict) else {}
    boot = ((pricing or {}).get("boot_disk_gb") or {}).get("owner_vm") or 0
    for where, destination in (block.get("destinations") or {}).items():
        if not isinstance(destination, dict):
            continue
        if not destination.get("available"):
            if destination.get("reason"):
                notes.append(f"{where}: {_inert(destination['reason'])}")
            continue
        for size in destination.get("sizes") or ():
            if not isinstance(size, dict) or not size.get("available", True):
                continue
            where_name = "bare-metal" if where == "bare_metal" else "cloud"
            # A location can take smaller disks than the site does elsewhere: its sizes say so themselves.
            disks = size["os_volume_gb"] if isinstance(size.get("os_volume_gb"), dict) else volume
            disk = boot + (disks.get("default") or 0)
            hourly = (
                bare_metal_hourly(pricing, size.get("tee_type"), size.get("vcpus") or 0, size.get("memory_mib") or 0, disk)
                if where_name == "bare-metal"
                else cloud_hourly(pricing, {**size, "boot_disk_gb": disk})
            )
            items.append(
                {
                    "kind": "offer",
                    "id": size.get("id"),
                    "workload": "vm",
                    "where": where_name,
                    "tee": size.get("tee_type"),
                    "family": size.get("family"),
                    "zone": size.get("zone"),
                    "region": zone_region(size.get("zone")),
                    "machine_type": size.get("machine_type"),
                    "vcpus": size.get("vcpus"),
                    "memory_mib": size.get("memory_mib"),
                    "release": size.get("release"),
                    "os": size.get("os"),
                    "artifact_id": size.get("artifact_id"),
                    "policy_sha256": size.get("policy_sha256"),
                    "data_volumes": size.get("data_volumes"),
                    "os_volume_gb": disks,
                    "hourly_usd": hourly,
                    # How long its first unlock takes; absent where the site doesn't have the field.
                    **({"first_unlock": size["first_unlock"]} if "first_unlock" in size else {}),
                }
            )
    return _sort(items), notes


def filtered(items, *, where=None, tee=None, region=None) -> list:
    return [
        item for item in items
        if (where is None or item["where"] == where)
        and (tee is None or item["tee"] == tee)
        and (region is None or item.get("region") == region)
    ]


def tee_choice(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    if value not in TEE_FLAGS:
        raise cli_contract.InputError("--tee takes tdx or snp.")
    return TEE_FLAGS[value]


def where_choice(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    names = {"cloud": "cloud", "gcp": "cloud", "bare-metal": "bare-metal", "bare_metal": "bare-metal"}
    if value not in names:
        raise cli_contract.InputError("--where takes cloud or bare-metal.")
    return names[value]


def hourly_text(value) -> str:
    return f"${value:.3f}/hr" if isinstance(value, float) else "price not published"


def offers(
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    kind: str = typer.Option("container", "--kind", help="container, vm or gpu."),
    where: Optional[str] = typer.Option(None, "--where", help="cloud (Traditional Cloud) or bare-metal."),
    tee: Optional[str] = typer.Option(None, "--tee", help="tdx or snp."),
    region: Optional[str] = typer.Option(None, "--region", help="A Traditional Cloud region, e.g. us-central1."),
):
    """What can run now and its list price, cheapest first (the site's catalogs and rate card). Sizes
    with GPUs are listed with --kind gpu, for containers and VMs, also while none is free."""
    try:
        name = site(profile)
        if kind not in ("container", "vm", "gpu"):
            raise cli_contract.InputError("--kind takes container, vm or gpu.")
        where, tee = where_choice(where), tee_choice(tee)
        catalog, pricing = get(name, "/offers"), get(name, "/pricing")
        if kind == "container":
            cloud = get(name, "/offers/traditional-cloud") if where != "bare-metal" else None
            items, notes = container_offers(catalog, cloud, pricing)
        elif kind == "vm":
            items, notes = vm_offers(catalog, pricing)
        else:
            items, notes = [], []
        for found in (vms_gpus.container_offers, vms_gpus.vm_offers):
            sizes, said = found(catalog)
            if kind == "gpu":
                items, notes = items + sizes, notes + [note for note in said if note not in notes]
            elif sizes and vms_gpus.LISTED not in notes:
                notes.append(vms_gpus.LISTED)
        if kind == "gpu" and not items:
            notes.append(vms_gpus.NOT_OFFERED)
        items = filtered(items, where=where, tee=tee, region=region)
    except ERRORS as exc:
        cli_contract.fail(exc)
    account = catalog.get("pricing") if isinstance(catalog, dict) else None
    for note in notes:
        typer.echo(note, err=True)
    if not items:
        typer.echo("No offer matches.")
    for item in items:
        if item.get("gpu"):
            typer.echo(vms_gpus.offer_line(item))
            continue
        place = item.get("zone") or item.get("location") or ("chosen at launch" if item["where"] == "bare-metal" else "")
        typer.echo(
            f"{item['id']}  {item['where']}  {TEE_NAMES.get(item['tee'], item['tee'])}  "
            f"{item['vcpus']} vCPU {(item['memory_mib'] or 0) // 1024} GiB  {hourly_text(item['hourly_usd'])}  {place}"
            + (f"  {disks}" if (disks := disk_text(item.get("os_volume_gb"))) else "")
        )
    for line in vms_gpus.terms([item for item in items if item.get("gpu")]):
        typer.echo(line)
    cli_contract.items(
        "offer_list", items, workload=kind, notes=notes, account_pricing=account,
        currency="USD", as_of=pricing.get("as_of") if isinstance(pricing, dict) else None,
    )


# --- whoami -----------------------------------------------------------------------------------


def whoami(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """The account behind the key (or the hotkey that signs): user, key scopes and expiry, access,
    balance and this client."""
    from chutes.entrypoint.website_auth import client_capabilities

    try:
        name = site(profile)
        answer = get(name, "/whoami")
    except ERRORS as exc:
        cli_contract.fail(exc)
    answer = answer if isinstance(answer, dict) else {}
    key = answer.get("key") if isinstance(answer.get("key"), dict) else None
    balance = answer.get("balance") if isinstance(answer.get("balance"), dict) else {}
    access = answer.get("access") if isinstance(answer.get("access"), dict) else {}
    # A hotkey's request (btauth/1): the hotkey that signed, instead of a key.
    gamma = answer.get("gamma") if isinstance(answer.get("gamma"), dict) else None
    typer.echo(f"User: {_inert(answer.get('username'))} ({_inert(answer.get('user_id'))})")
    if key:
        typer.echo(
            f"Key: {_inert(key.get('id'))} ({', '.join(_inert(s) for s in key.get('scopes') or [])}), "
            f"expires {_inert(key.get('expires_at'))}"
        )
        if isinstance(key.get("budget_usd"), (int, float)):
            spent = key.get("spent_usd") if isinstance(key.get("spent_usd"), (int, float)) else 0.0
            typer.echo(f"Budget: ${key['budget_usd']:.2f} (spent ${spent:.2f})")
    if gamma:
        typer.echo(f"Hotkey: {_inert(gamma.get('hotkey'))} (signs each request)")
    typer.echo("Access: " + ", ".join(f"{item}={'yes' if value else 'no'}" for item, value in access.items()))
    if isinstance(balance.get("available_usd"), (int, float)):
        typer.echo(f"Available: ${balance['available_usd']:.2f}")
    cli_contract.result(
        "whoami",
        answer.get("user_id"),
        user_id=answer.get("user_id"),
        username=answer.get("username"),
        credential=answer.get("credential"),
        key=key,
        gamma=gamma,
        access=access,
        balance=balance,
        client={"version": client_version(), "capabilities": list(client_capabilities(name))},
        profile=name,
    )


# --- billing ----------------------------------------------------------------------------------

billing_app = typer.Typer(help="The balance and launch funds; usage and charges by month; prices.")


@billing_app.callback(invoke_without_command=True)
def billing(ctx: typer.Context, profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """The balance, what is available for launches and the charge mode."""
    if ctx.invoked_subcommand is not None:
        ctx.obj = {"profile": profile}
        return
    try:
        answer = get(site(profile), "/billing")
    except ERRORS as exc:
        cli_contract.fail(exc)
    answer = answer if isinstance(answer, dict) else {}
    available = answer.get("available")
    if isinstance(available, (int, float)):
        typer.echo(f"Available: ${available:.2f} (balance ${answer.get('balance') or 0:.2f})")
    if isinstance(answer.get("min_launch_balance"), (int, float)):
        typer.echo(f"Launches need at least ${answer['min_launch_balance']:.2f} available.")
    if answer.get("add_credits_url"):
        typer.echo(f"Add credits: {_inert(answer['add_credits_url'])}")
    cli_contract.result("billing", None, **answer)


def _sub_profile(ctx: typer.Context, profile):
    return profile if profile is not None else (ctx.obj or {}).get("profile")


# What a line of usage is, by the site's ``runtime``.
USAGE_KINDS = {
    "gcp": "Container", "bare-metal": "Container", "owner-vm": "VM", "volume": "Volume", "vm-image": "VM image",
    "container-image": "Encrypted image", "endpoint": "Endpoint traffic", "sandbox": "Sandbox VM time",
}
USAGE_PLACES = {"gcp": "Traditional Cloud", "bare_metal": "bare metal"}
STORED = ("volume", "vm-image", "container-image")


def usage_what(item: dict) -> str:
    """``Container, bare metal, 1 × NVIDIA H200``: what it is, where it ran, and its GPUs or machine."""
    runtime, gpu = item.get("runtime"), item.get("gpu")
    kind = "VM volume" if runtime == "volume" and item.get("volume_kind") == "vm" else USAGE_KINDS.get(runtime, runtime)
    if item.get("unit") is not None:
        return _inert(kind)
    parts = [kind, None if runtime in STORED else USAGE_PLACES.get(item.get("destination"))]
    if isinstance(gpu, dict) and gpu.get("model"):
        parts.append(vms_gpus.gpus_at(gpu, vms_gpus.place_of(gpu.get("place"))))
    elif item.get("cls") == "bare_metal_gpu":
        parts.append("with GPUs")  # a site that doesn't name them
    else:
        parts.append(item.get("machine_type") or TEE_NAMES.get(item.get("tee_type")))
    return _inert(", ".join(str(part) for part in parts if part))


def _usage_time(moment) -> str:
    at = _number(moment)
    return "" if at is None else datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M")


def _usage_row(item: dict) -> tuple:
    quantity, unit = _number(item.get("quantity")) or 0.0, item.get("unit")
    if unit is None:
        amount = f"{_number(item.get('hours')) or 0.0:.2f}"
    else:
        amount = {"byte": f"{quantity / 2**30:.3f} GiB", "second": f"{quantity / 3600:.2f}"}.get(unit, _inert(f"{quantity:g} {unit}"))
    if item.get("ended_at") is not None or unit is not None:
        until = _usage_time(item.get("ended_at"))
    elif item.get("runtime") in STORED:
        until = "stored"
    else:
        until = "running" if item.get("running") else "stopped"
    cost = _number(item.get("cost"))
    return (
        _inert(item.get("name") or item.get("id")), usage_what(item), _usage_time(item.get("started_at")), until, amount,
        "" if cost is None else f"${cost:.4f}",
    )


def usage_lines(answer: dict, *, everything: bool = False) -> list:
    """A month's usage for people: the sum, then a line for each thing that was used, what still runs first."""
    rows = [item for item in answer.get("items") or () if isinstance(item, dict)]
    rows.sort(key=lambda item: item.get("ended_at") is not None)
    total, now, lines = _number(answer.get("month_to_date")), _number(answer.get("hourly_now")), []
    if total is not None:
        lines.append(
            f"{_inert(answer.get('month'))}: ${total:.4f}" + (f", and ${now:.4f} an hour now" if now else "") + "."
        )
    if not rows and not total:
        return [*lines, "Nothing was used in this month."]
    if rows:
        table = [("NAME", "WHAT", "FROM (UTC)", "TO (UTC)", "HOURS", "AMOUNT"), *(_usage_row(item) for item in rows)]
        widths = [max(len(row[column]) for row in table) for column in range(6)]
        lines += [
            "  ".join(cell.rjust(width) if column > 3 else cell.ljust(width) for column, (cell, width) in enumerate(zip(row, widths)))
            for row in table
        ]
    # What each start of rented GPUs cost, or that it came back: in the amounts above.
    lines += [
        f"{_inert(item.get('name') or item.get('id'))}: {_inert(start['text'])}" for item in rows
        for start in item.get("start_charges") or () if isinstance(start, dict) and start.get("text")
    ]
    other = None if total is None else total - sum(_number(item.get("cost")) or 0.0 for item in rows)
    if other is not None and not everything and other > 0.0001 * (len(rows) + 1):
        lines.append(f"The month's sum also has ${other:.4f} for endpoint traffic and sandbox VM time: --all lists them.")
    return lines


@billing_app.command("usage")
def usage(
    ctx: typer.Context,
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    month: Optional[str] = typer.Option(None, "--month", help="YYYY-MM (default: this month)."),
    all_: bool = typer.Option(False, "--all", help="Also list endpoint traffic and sandbox VM time."),
):
    """What you used in a month: what, from when to when, its hours and its amount in that month."""
    try:
        name = site(_sub_profile(ctx, profile))
        if month is not None and not (len(month) == 7 and month[4] == "-" and month.replace("-", "").isdigit()):
            raise cli_contract.InputError("--month takes YYYY-MM.")
        params = {key: value for key, value in (("month", month), ("all", "true" if all_ else None)) if value}
        answer = get(name, "/usage", params or None)
    except ERRORS as exc:
        cli_contract.fail(exc)
    answer = answer if isinstance(answer, dict) else {"value": answer}
    for line in usage_lines(answer, everything=all_):
        typer.echo(line)
    cli_contract.result("usage", None, month=answer.get("month") or month, **{k: v for k, v in answer.items() if k != "month"})


@billing_app.command("pricing")
def pricing(ctx: typer.Context, profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """The rate card the site prices machines with."""
    try:
        answer = get(site(_sub_profile(ctx, profile)), "/pricing")
    except ERRORS as exc:
        cli_contract.fail(exc)
    answer = answer if isinstance(answer, dict) else {}
    typer.echo(f"Prices as of {_inert(answer.get('as_of'))} ({_inert(answer.get('source'))}).")
    cli_contract.result("pricing", None, **answer)


@billing_app.command("add-credits")
def add_credits(ctx: typer.Context, profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Print the page that adds credits to your Chutes balance (no money moves from here)."""
    try:
        answer = get(site(_sub_profile(ctx, profile)), "/billing")
    except ERRORS as exc:
        cli_contract.fail(exc)
    url = answer.get("add_credits_url") if isinstance(answer, dict) else None
    typer.echo(_inert(url or "Add credits on your Chutes account's billing page."))
    cli_contract.result("add_credits", None, url=url)
