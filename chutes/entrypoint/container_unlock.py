"""``chutes container unlock JOB [--watch]``: send a waiting container the key it waits for.

The key is an encrypted image's (``image_unlock``) or an owner-held volume's (``volume_unlock``),
sent only after this client verified the machine; ``chutes image unlock`` is an alias. ``--watch``
repeats it every 30 s for every waiting deployment whose key this computer holds.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint.image_unlock import UnlockRefusal

container_app = typer.Typer(
    no_args_is_help=True,
    help="Containers: create (vms run), list, get, wait, stop, start, rm, verify, and unlock the "
    "image or volume key a container waits for.",
)

PROFILE_HELP = "The website: vms. Default: the site this client was installed for."


def unlock(
    profile: str,
    deployment: Optional[str],
    *,
    watch: bool = False,
    trust_file=None,
    timeout: float = 30.0,
    details: bool = False,
    yes: bool = False,
) -> None:
    from chutes.entrypoint import image_unlock, volume_unlock

    if watch:
        held: dict = {}

        def sleep(seconds):
            import time

            try:
                volume_unlock.watch_once(profile, held, timeout=timeout)
            except Exception as exc:  # noqa: BLE001 - the website did not answer: ask again later
                typer.echo(f"Waiting: {exc}", err=True)
            time.sleep(seconds)

        sleep(0)
        image_unlock.watch(
            profile,
            only=deployment,
            trust_file=trust_file,
            timeout=timeout,
            details=details,
            sleep=sleep,
        )
        return
    if deployment is None:
        raise typer.BadParameter("Name the deployment, or use --watch.")
    from chutes import cli_contract

    images = image_unlock._matching(image_unlock.awaiting(profile), deployment)
    if images:
        outcome = image_unlock.unlock_named(
            profile, deployment, trust_file=trust_file, timeout=timeout, details=details
        )
        cli_contract.result("unlock", deployment, key="image", outcome=outcome)
        return
    outcome = volume_unlock.unlock_named(
        profile, deployment, trust_file=trust_file, timeout=timeout, details=details
    )
    if outcome is not None:
        cli_contract.result("unlock", deployment, key="volume", outcome=outcome)
        return
    approved = approve_named(profile, deployment, yes=yes)
    if approved is not None:
        cli_contract.result("unlock", deployment, key="volume_approval", outcome=approved)
        return
    from chutes.entrypoint.website_auth import _inert

    text = _inert(f"{deployment} is not waiting for an image or volume key.")
    typer.echo(text)
    raise cli_contract.stop(cli_contract.EXIT_CONFLICT, "not_waiting", text)


def approve_named(profile: str, deployment: str, *, yes: bool = False, echo=None) -> Optional[str]:
    """A deployment on a Chutes-managed volume that waits for your approval: show what it waits
    for and offer to approve its image (and SSH key) now. None when it does not wait for one."""
    from chutes.entrypoint import volume_approval, volume_unlock
    from chutes.entrypoint.website_auth import _inert

    echo = echo or typer.echo

    matches = volume_unlock._matching(volume_unlock.approval_waits(profile), deployment)
    if not matches:
        return None
    if len(matches) > 1:
        raise UnlockRefusal("deployment_ambiguous", f"{deployment} names several deployments")
    (item,) = matches
    echo(_inert(volume_approval.wait_line(item)))

    def confirm(lines):
        from chutes import cli_contract

        for line in lines:
            echo(_inert(line))
        return cli_contract.confirm("Approve?", yes=yes, what="Approving the waiting image")

    try:
        return volume_approval.approve_waiting(
            profile, item, confirm=confirm, echo=lambda text: echo(_inert(text))
        )
    except broker.VolumeRefusal as exc:
        raise UnlockRefusal(exc.code or "volume_approval_refused", str(exc)) from None


@container_app.command("unlock")
def unlock_command(
    deployment: Optional[str] = typer.Argument(
        None, help="The job id (or name) of a deployment that waits for its image or volume key."
    ),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    watch: bool = typer.Option(
        False,
        "--watch",
        help="Every 30 s, unlock every deployment that waits for a key this computer holds (keeps "
        "running through refusals; Ctrl-C stops). Keep it running for automatic restarts.",
    ),
    trust_file: Optional[Path] = typer.Option(
        None, help="The job's trust file (default: the one saved on this computer)."
    ),
    timeout: float = typer.Option(30.0, help="Per-request timeout (seconds)."),
    details: bool = typer.Option(False, "--details", help="Show the verification checks."),
    yes: bool = typer.Option(
        False,
        "--yes",
        help="A container waiting for your approval of its volume: approve its image without "
        "asking.",
    ),
):
    """Verify a deployment's machine, then send it the image or volume key it waits for. A
    container on a Chutes-managed volume that waits for your approval: approve its image."""
    from chutes.entrypoint.container_image import run, site_profile

    profile = site_profile(profile)
    run(
        unlock,
        profile,
        deployment,
        watch=watch,
        trust_file=trust_file,
        timeout=timeout,
        details=details,
        yes=yes,
    )
