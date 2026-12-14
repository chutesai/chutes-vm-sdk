"""``chutes volume``: GCP container volumes for Container deployments.

A volume is a persistent disk in one Google Cloud zone. Its key is yours (a recovery phrase this
computer keeps, ``volume_keys``) or a Chutes-managed key the attested key service releases only to
a container running an image you approved (``volume_approval``). It is attached in the website's
Container review and kept across Stop. Every command goes through the website pairing
(``--profile``); ``volume_broker`` defines the requests and answers.
"""

from __future__ import annotations

from typing import Optional

import typer

from chutes import cli_contract
from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint.volume_broker import VolumeRefusal

volume_app = typer.Typer(
    no_args_is_help=True,
    help="GCP container volumes: persistent disks for Container deployments, kept at Stop. You "
    "hold the key, or a Chutes-managed key opens them for the images you approve.",
)


def _profile_option():
    return typer.Option(
        None,
        "--profile",
        help="The website: vms. Default: the site this client was installed for.",
    )


def _site(profile):
    """The command's website: the installation's default when --profile is not given."""
    from chutes.entrypoint.website_auth import required_profile

    return required_profile(profile)


def _echo(text, err: bool = False) -> None:
    from chutes.entrypoint.website_auth import _inert

    typer.echo(_inert(text), err=err)


def _refuse(exc) -> None:
    cli_contract.fail(exc)


def _usage(text) -> None:
    cli_contract.fail(cli_contract.CliError("usage_error", text, exit_code=cli_contract.EXIT_USAGE))


def _volume_view(profile: str, volume: dict) -> dict:
    """A volume as the result object shows it (``--json``)."""
    return {
        "kind": "volume",
        "id": volume["id"],
        "name": volume["name"],
        "state": volume["state"],
        "size_gb": volume["size_gb"],
        "zone": volume["zone"],
        "custody": volume["custody"],
        "attached": volume["attached"],
        "created_at": volume["created_at"],
    }


def _volume_result(profile: str, volume: dict, **fields) -> None:
    view = _volume_view(profile, volume)
    cli_contract.result(view.pop("kind"), view.pop("id"), **view, **fields)


PHRASE_OUT_HELP = (
    "Write the new phrase to this new file (mode 0600) instead of showing it and asking for three "
    "of its words; needed without a terminal."
)
PHRASE_FILE_HELP = "Read the phrase from this file (- for standard input) instead of asking."
PHRASE_FD_HELP = "Read the phrase from this open file descriptor instead of asking."


def _phrase_steps(phrase_out, show, confirm):
    """The ``show`` and ``confirm`` steps of a new phrase: with ``--phrase-out`` the phrase goes to
    that new file and nothing is asked; without it, shown and confirmed on a terminal, and refused
    (``input_required``) without one, before the phrase is made known anywhere."""
    if phrase_out is None:
        def shown(words):
            cli_contract.require_terminal("A new phrase must be written down", "--phrase-out FILE")
            show(words)

        return shown, confirm

    def written(words):
        cli_contract.write_new_file(phrase_out, " ".join(words))
        _echo(
            f"Wrote the phrase to {phrase_out} (mode 0600). It is shown nowhere else, and Chutes "
            "does not keep it: move it somewhere safe."
        )

    return written, lambda words: None


def _holder(attached) -> str:
    if attached is None:
        return "Not attached to a container"
    name = attached["name"] or "a container on Google Cloud"
    job = attached["job_id"]
    return f"Attached to {name} (" + (f"job {job}" if job else "its job is not created yet") + ")"


def _holder_short(attached) -> str:
    if attached is None:
        return "-"
    return attached["job_id"] or attached["name"] or "a container"


def _custody_line(volume: dict) -> str:
    if volume["custody"] == "owner":
        return broker.OWNER_CUSTODY_LINE
    if volume["custody"] == broker.VAULT_CUSTODY:
        return broker.VAULT_CUSTODY_LINE
    return broker.CUSTODY_LINE


def _key_line(profile: str, volume: dict) -> str:
    """The volume's key line: Chutes-managed only from the key service's receipt verified on this
    computer; any other custody as the site states it (``volume_approval.key_line``)."""
    from chutes.entrypoint import volume_approval as va

    return va.key_line(profile, volume)


def _lines(profile: str, volume: dict) -> list:
    return [
        f"Volume {volume['name']} ({volume['id']})",
        f"  State {volume['state']} · {volume['size_gb']} GiB · Google Cloud zone {volume['zone']}",
        f"  {_holder(volume['attached'])}",
        f"  {_key_line(profile, volume)}",
        f"  Created {volume['created_at']}",
    ]


def _attach_hint(volume: dict) -> str:
    return (
        f"Attach it in the website's Container review: choose an existing volume on a machine in "
        f"{volume['zone']}."
    )


def _vault_pinned(profile: str) -> bool:
    from chutes.entrypoint import volume_approval as va

    try:
        va.pinned(profile)
    except VolumeRefusal:
        return False
    return True


def _check_created(profile: str, volume: dict) -> None:
    """A new Chutes-managed volume's creation receipt, checked under the pinned service key for
    this computer's approval key; refused with the delete advice otherwise."""
    from chutes.entrypoint import volume_approval as va

    if volume["key_receipt"] is None:
        raise VolumeRefusal(va.RECEIPT_INVALID, None, "key_vault_receipt_invalid")
    va.verify_creation_receipt(profile, volume)


def _show_approval_words(words) -> None:
    _echo(
        "This is your approval phrase. It makes the key that approves which images and SSH keys "
        "may open your Chutes-managed volumes. Write it down now: it is shown only this once, and "
        "Chutes does not keep it. Lose it and images you already approved keep opening your "
        "volumes, but you cannot approve new ones."
    )
    for row in range(0, 24, 4):
        _echo("  ".join(f"{index + 1:>2}. {words[index]:<9}" for index in range(row, row + 4)))


def _waits(profile: str) -> list:
    """The account's deployments that wait (best effort: none when the website does not say)."""
    try:
        items, _unread = broker.awaiting(profile)
    except (VolumeRefusal, ValueError, OSError):
        return []
    return items


@volume_app.command(
    "create",
    help="Create a volume (a persistent disk). --key chutes (the default where this client pins the site's key service): a Chutes-managed key, held in the attested key service and released only to images you approve; --key owner: only you hold its key.",
)
def create(
    name_argument: Optional[str] = typer.Argument(
        None, metavar="[NAME]", help="The volume's name (or --name)."
    ),
    profile: Optional[str] = _profile_option(),
    name: Optional[str] = typer.Option(
        None,
        "--name",
        help="A name unique among your volumes: 3-63 lowercase letters, digits and hyphens, "
        "starting with a letter.",
    ),
    size: int = typer.Option(
        ..., "--size", help=f"Size in GiB ({broker.MIN_SIZE_GB} to {broker.MAX_SIZE_GB})."
    ),
    zone: str = typer.Option(
        ..., "--zone", help="The Google Cloud zone of the offer you will deploy on, e.g. us-central1-a."
    ),
    key: Optional[str] = typer.Option(
        None,
        "--key",
        help="Who holds the volume's key: chutes (" + broker.VAULT_CUSTODY_LINE + " It opens "
        "only for the exact image digests you approve with chutes volume approve --review REVIEW, "
        "and restarts on its own) or owner (only you; the container waits for your unlock after "
        "every start; also: you). Default: chutes where this client pins the site's key service, "
        "else the website's.",
    ),
    phrase_out: Optional[str] = typer.Option(
        None,
        "--phrase-out",
        help="--key chutes on a computer without an approval key yet: " + PHRASE_OUT_HELP,
    ),
):
    """Create a volume (a persistent disk)."""
    from chutes.entrypoint import volume_approval as va

    if name_argument is not None and name is not None and name_argument != name:
        _usage("Name the volume once: NAME or --name.")
    name = name if name is not None else name_argument
    if name is None:
        _usage("Name the volume: chutes volume create NAME --size SIZE --zone ZONE.")
    try:
        site = _site(profile)
        # The name, size and zone are refused before any request.
        broker.volume_name(name), broker.size_gb(size), broker.zone(zone)
        if key == "owner":
            key = "you"
        if key is None and _vault_pinned(site):
            # The command line's default is a Chutes-managed key: an owner-held key needs an
            # unlock after every start.
            key = "chutes"
        approval_key = None
        if key == "chutes" and _vault_pinned(site):
            # The receipt is checked under the pinned service key: the service must be the
            # published one before any volume is made.
            va.check_catalog(site)
            show, confirm = _phrase_steps(phrase_out, _show_approval_words, _confirm_words)
            record, made = va.ensure_record(site, show=show, confirm=confirm)
            if made:
                _echo(f"This computer keeps your approval key in {va.record_path(site)}.")
            approval_key = record["approval_key"]
        try:
            volume = broker.create(
                site, name=name, size=size, gcp_zone=zone, key=key, approval_key=approval_key
            )
        except VolumeRefusal as exc:
            if exc.code == "approval_key_required" and approval_key is None:
                # The site's key service is on, but this client pins none to check its receipt.
                raise VolumeRefusal(va.NOT_PINNED.format(profile=site), exc.status, exc.code) from None
            raise
        if volume["custody"] == broker.VAULT_CUSTODY:
            _check_created(site, volume)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    _volume_result(site, volume)
    for line in _lines(site, volume):
        _echo(line)
    _echo(_custody_line(volume))
    if volume["custody"] == broker.VAULT_CUSTODY:
        _echo(
            "Key service receipt verified: the volume's key is sealed to your approval key. No "
            "container opens it until you approve the exact digest it runs (the image as Chutes "
            "prepared it, with its runtime layer): chutes trust save --review REVIEW offers it "
            f"at review, or run chutes volume approve {volume['name']} --review REVIEW (add "
            "--ssh-key KEY for shell access)."
        )
    if volume["custody"] == "owner":
        _echo(
            f"Set its key now from this computer: chutes volume key init {volume['name']} (or "
            "connect with ssh at the first start, with Easy connect)."
        )
    _echo(_attach_hint(volume))


@volume_app.command(
    "list",
    help="List your volumes.",
)
def list_volumes(profile: Optional[str] = _profile_option()):
    """List your volumes."""
    from chutes.entrypoint import volume_approval as va

    try:
        site = _site(profile)
        answer = broker.list_volumes(site)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.items(
        "volume_list",
        (_volume_view(site, volume) for volume in sorted(answer["items"], key=lambda item: (item["name"], item["id"]))),
        enabled=answer["enabled"],
        reason=answer["reason"] if not answer["enabled"] else None,
    )
    if not answer["enabled"]:
        _echo(answer["reason"])
        return
    if not answer["items"]:
        _echo("No volumes.")
        return
    for volume in sorted(answer["items"], key=lambda item: (item["name"], item["id"])):
        attached = _holder_short(volume["attached"])
        holder = va.holder_word(site, volume)
        _echo(
            f"{volume['id']}  {volume['name']}  {volume['state']}  {volume['size_gb']} GiB  "
            f"{volume['zone']}  key: {holder}  attached: {attached}"
        )


@volume_app.command(
    "get",
    help="Show one volume.",
)
def get(
    volume_id: str = typer.Argument(..., help="The volume id."),
    profile: Optional[str] = _profile_option(),
):
    """Show one volume (a Chutes-managed one: its approval key, the key service's receipt checked
    on this computer, the latest approval and the containers waiting for one)."""
    from chutes.entrypoint import volume_approval as va

    try:
        site = _site(profile)
        volume = broker.get(site, volume_id)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    _volume_result(site, volume)
    for line in _lines(site, volume):
        _echo(line)
    if volume["custody"] == broker.VAULT_CUSTODY:
        for line in va.state_lines(site, volume, waits=_waits(site)):
            _echo(line)


@volume_app.command(
    "detach",
    help="Detach a stopped container's volume so another container can attach it (a running one is refused).",
)
def detach(
    volume_id: str = typer.Argument(..., help="The volume id."),
    profile: Optional[str] = _profile_option(),
):
    """Detach a volume from a stopped container's settings, so another container can attach it.
    A running container's volume is refused: stop it first."""
    try:
        site = _site(profile)
        volume = broker.detach(site, volume_id)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    _volume_result(site, volume)
    for line in _lines(site, volume):
        _echo(line)
    _echo(_attach_hint(volume))


def _volume_id(profile: str, value: str) -> str:
    """A volume's id as given, or the id of the account's one volume of that name."""
    from chutes.entrypoint import volume_keys

    try:
        return broker.canonical_id(value, "volume")
    except VolumeRefusal:
        pass
    try:
        return volume_keys.find(profile, value)["id"]
    except VolumeRefusal as exc:
        if str(exc).startswith("You have no volume named"):
            raise cli_contract.CliError(
                "volume_not_found", str(exc), exit_code=cli_contract.EXIT_NOT_FOUND,
                hint="vms volume list names your volumes.",
            ) from None
        raise


@volume_app.command(
    "delete",
    help="Delete a volume that is not attached: its key and its disk are erased. This cannot be undone.",
)
def delete(
    volume_id: str = typer.Argument(..., metavar="VOLUME", help="The volume's id or name."),
    profile: Optional[str] = _profile_option(),
    yes: bool = typer.Option(
        False, "--yes", help="Do not ask for the volume's name (needed without a terminal)."
    ),
):
    """Delete a volume that is not attached: its key and its disk are erased. This cannot be
    undone."""
    try:
        profile = _site(profile)
        confirmed = cli_contract.assume_yes(yes)
        if not confirmed:
            cli_contract.require_confirmation("Deleting a volume")
        volume_id = _volume_id(profile, volume_id)
        if not confirmed:
            current = broker.get(profile, volume_id)
            typed = typer.prompt(
                f"Type the volume's name ({current['name']}) to delete it and erase its data"
            )
            if typed != current["name"]:
                raise VolumeRefusal("The name does not match; nothing was deleted.")
        volume = broker.delete(profile, volume_id)
    except (VolumeRefusal, ValueError, OSError, cli_contract.CliError) as exc:
        _refuse(exc)
    _volume_result(profile, volume)
    for line in _lines(profile, volume):
        _echo(line)
    _echo(
        "Deleting: Chutes erases the volume's key and its disk, each confirmed by a read-back; "
        "chutes volume list stops showing it once both are gone."
    )


key_app = typer.Typer(
    no_args_is_help=True,
    help="The recovery phrase of a volume whose key you hold, kept on this computer.",
)
volume_app.add_typer(key_app, name="key")


def _show_words(words) -> None:
    _echo(
        "This is the volume's recovery phrase, its only key. Write it down now: it is shown only "
        "this once, and Chutes does not keep it. Without it the volume cannot be opened."
    )
    for row in range(0, 24, 4):
        _echo("  ".join(f"{index + 1:>2}. {words[index]:<9}" for index in range(row, row + 4)))


def _confirm_words(words) -> None:
    import secrets

    from chutes.entrypoint import owner_phrase

    positions = sorted(secrets.SystemRandom().sample(range(1, owner_phrase.WORD_COUNT + 1), 3))
    for _attempt in range(5):
        typed = [typer.prompt(f"Type word {position}") for position in positions]
        if owner_phrase.matches(words, positions, typed):
            return
        _echo("Those words do not match the phrase above. Check it and try again.", err=True)
    raise VolumeRefusal("The words did not match; nothing was registered. Run the command again.")


@key_app.command("init", help="Make a new recovery phrase for a volume that has no key yet, keep it here and register it.")
def key_init(
    volume: str = typer.Argument(..., help="The volume's name or id."),
    profile: Optional[str] = _profile_option(),
    phrase_out: Optional[str] = typer.Option(None, "--phrase-out", help=PHRASE_OUT_HELP),
):
    """Make a new recovery phrase for a volume you hold the key of, before its first use."""
    from chutes.entrypoint import volume_keys

    try:
        show, confirm = _phrase_steps(phrase_out, _show_words, _confirm_words)
        answer, _phrase, path = volume_keys.init(_site(profile), volume, show=show, confirm=confirm)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result(
        "volume_key", answer["id"], name=answer["name"], phrase_path=str(path),
        phrase_out=phrase_out,
    )
    _echo(f"Volume {answer['name']}: key set. This computer keeps its phrase in {path}.")
    _echo(
        "Unlock its container after every start with chutes container unlock JOB (add --watch on "
        "a computer you keep running)."
    )


@key_app.command("add", help="Keep a recovery phrase you have (set over SSH, or from another computer) on this computer.")
def key_add(
    volume: str = typer.Argument(..., help="The volume's name or id."),
    profile: Optional[str] = _profile_option(),
    phrase_file: Optional[str] = typer.Option(None, "--phrase-file", help=PHRASE_FILE_HELP),
    phrase_fd: Optional[int] = typer.Option(None, "--phrase-fd", help=PHRASE_FD_HELP),
):
    """Keep a volume's recovery phrase on this computer (checked against its key)."""
    from chutes.entrypoint import volume_keys

    try:
        phrase = cli_contract.secret(
            "Recovery phrase", file=phrase_file, fd=phrase_fd,
            flag="--phrase-file", fd_flag="--phrase-fd",
        )
        answer, path = volume_keys.add(_site(profile), volume, phrase)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result("volume_key", answer["id"], name=answer["name"], phrase_path=str(path))
    _echo(f"Volume {answer['name']}: this computer keeps its phrase in {path}.")


@key_app.command("show", help="Print the recovery phrase this computer keeps for a volume.")
def key_show(
    volume: str = typer.Argument(..., help="The volume's name or id."),
    profile: Optional[str] = _profile_option(),
):
    """Print the recovery phrase this computer keeps for a volume: whoever holds it can read the
    volume."""
    from chutes.entrypoint import volume_keys

    try:
        answer, phrase = volume_keys.show(_site(profile), volume)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result("volume_key", answer["id"], name=answer["name"], phrase=phrase)
    _echo(f"Volume {answer['name']}: {phrase}")


# --- Chutes-managed keys: approvals ------------------------------------------------------------


def _prompt_yes(lines, *, yes: bool) -> bool:
    for line in lines:
        _echo(line)
    return cli_contract.confirm("Approve?", yes=yes, what="Signing an approval")


@volume_app.command(
    "approve",
    help="Choose which container images, and which SSH keys, may open a volume with a Chutes-managed key. An approval names the exact digest a container runs, with the Chutes runtime layer (the deploy review shows it). Each approval replaces the volume's whole allowed set; chutes trust save --review and chutes container unlock JOB also offer an approval.",
)
def approve(
    volume: str = typer.Argument(..., help="The volume's name or id."),
    review: Optional[str] = typer.Option(
        None,
        "--review",
        help="The review id of a Google Cloud deployment: approve the exact image digest the "
        "review shows (its trust record's, read as chutes trust save reads it). A review "
        "attaching another volume is refused.",
    ),
    image: list[str] = typer.Option(
        [],
        "--image",
        help="An image to allow: the exact digest (sha256:...) the deploy review or the waiting "
        "container shows, which includes the Chutes runtime layer (an OS template's published "
        "digest is not it), or one of your encrypted images by id or name (its digest as this "
        "computer checked it). Repeatable.",
    ),
    remove_image: list[str] = typer.Option(
        [], "--remove-image", help="An approved image digest to remove. Repeatable."
    ),
    ssh_key: list[str] = typer.Option(
        [],
        "--ssh-key",
        help="An SSH key allowed to open a shell in containers using the volume: a saved key's "
        "name, a .pub file or a key line. Repeatable.",
    ),
    remove_ssh_key: list[str] = typer.Option(
        [], "--remove-ssh-key", help="An approved SSH key to remove (as for --ssh-key, or its SHA256: fingerprint). Repeatable."
    ),
    yes: bool = typer.Option(False, "--yes", help="Do not ask before signing (needed without a terminal)."),
    profile: Optional[str] = _profile_option(),
):
    """Sign the volume's next approval with this computer's approval key and record it with the
    key service (its receipt is verified)."""
    from chutes.entrypoint import volume_approval as va

    try:
        outcome = va.approve(
            _site(profile),
            volume,
            review=review,
            images=image,
            remove_images=remove_image,
            ssh_keys=ssh_key,
            remove_ssh_keys=remove_ssh_key,
            confirm=lambda lines: _prompt_yes(lines, yes=yes),
            echo=_echo,
        )
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result("volume_approval", volume, outcome=outcome)


approval_key_app = typer.Typer(
    no_args_is_help=True,
    help="Your approval key: it signs which images and SSH keys may open your Chutes-managed volumes. It comes from a 24-word approval phrase kept on this computer.",
)
volume_app.add_typer(approval_key_app, name="approval-key")


@approval_key_app.command("init", help="Make a new approval phrase and keep it on this computer (once per account).")
def approval_key_init(
    profile: Optional[str] = _profile_option(),
    phrase_out: Optional[str] = typer.Option(None, "--phrase-out", help=PHRASE_OUT_HELP),
):
    """Make a new approval phrase, show it once and keep it here."""
    from chutes.entrypoint import volume_approval as va

    try:
        site = _site(profile)
        show, confirm = _phrase_steps(phrase_out, _show_approval_words, _confirm_words)
        record, path = va.init(site, show=show, confirm=confirm)
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result(
        "approval_key", record["approval_key"], phrase_path=str(path), phrase_out=phrase_out
    )
    _echo(f"Approval key {record['approval_key']}: this computer keeps its phrase in {path}.")


@approval_key_app.command("add", help="Keep your approval phrase on this computer (from another computer, or after a reinstall).")
def approval_key_add(
    profile: Optional[str] = _profile_option(),
    phrase_file: Optional[str] = typer.Option(None, "--phrase-file", help=PHRASE_FILE_HELP),
    phrase_fd: Optional[int] = typer.Option(None, "--phrase-fd", help=PHRASE_FD_HELP),
):
    """Keep your approval phrase on this computer."""
    from chutes.entrypoint import owner_phrase
    from chutes.entrypoint import volume_approval as va

    try:
        site = _site(profile)
        phrase = cli_contract.secret(
            "Approval phrase", file=phrase_file, fd=phrase_fd,
            flag="--phrase-file", fd_flag="--phrase-fd",
        )
        try:
            record, path = va.store_phrase(site, phrase)
        except owner_phrase.PhraseInvalid as exc:
            raise VolumeRefusal(f"That is not a valid recovery phrase ({exc.detail}).") from None
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result("approval_key", record["approval_key"], phrase_path=str(path))
    _echo(f"Approval key {record['approval_key']}: this computer keeps its phrase in {path}.")


@approval_key_app.command("show", help="Print this computer's approval key, and its phrase with --phrase.")
def approval_key_show(
    phrase: bool = typer.Option(False, "--phrase", help="Also print the phrase: whoever holds it can approve images for your volumes."),
    profile: Optional[str] = _profile_option(),
):
    """Print this computer's approval key (and phrase)."""
    from chutes.entrypoint import volume_approval as va

    try:
        record = va.require_record(_site(profile))
    except (VolumeRefusal, ValueError, OSError) as exc:
        _refuse(exc)
    cli_contract.result(
        "approval_key", record["approval_key"], owner_id=record["owner_id"],
        **({"phrase": record["phrase"]} if phrase else {}),
    )
    _echo(f"Approval key {record['approval_key']}" + (f" (account {record['owner_id']})" if record["owner_id"] else ""))
    if phrase:
        _echo(f"Approval phrase: {record['phrase']}")
