"""Create workload secrets: stored by the API, or sealed locally to the independent custody
authority of a customer-approved policy."""
import asyncio
import os
import sys
from pathlib import Path
from typing import Optional
from urllib.parse import quote
import uuid

import typer

from chutes.config import get_config


def _secret_value(value: Optional[str], value_file: Optional[str]) -> str:
    """The secret from exactly one of ``--value`` and ``--value-file`` (``-``: standard input).

    A file's content is used as is, except that one trailing newline (LF) is dropped."""
    if (value is None) == (value_file is None):
        raise typer.BadParameter("give exactly one of --value and --value-file")
    if value is not None:
        return value
    try:
        if value_file == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(value_file, "rb") as stream:
                raw = stream.read()
        text = raw.decode("utf-8")
    except (OSError, UnicodeError):
        raise typer.BadParameter("--value-file must be a readable file of UTF-8 text") from None
    return text[:-1] if text.endswith("\n") else text


def create_secret(
    purpose: str = typer.Option(..., help="The owned chute UUID or name."),
    key: str = typer.Option(..., help="Secret environment name."),
    value: Optional[str] = typer.Option(None, help="Secret value. Other local users can read it in the process list and it lands in shell history: prefer --value-file."),
    value_file: Optional[str] = typer.Option(None, help="Read the secret value from this file ('-' is standard input) instead of --value. The content is used as is except for one trailing newline, which is dropped."),
    config_path: Optional[str] = typer.Option(None),
    sealed: bool = typer.Option(False, help="Seal locally to the independent authority."),
    policy: Optional[str] = typer.Option(None, help="Customer-approved custody policy ID."),
    policy_chain: Optional[Path] = typer.Option(None, help="Locally approved signed policy chain."),
    signing_key: list[Path] = typer.Option([], help="Customer policy signing key; repeat for threshold."),
):
    from chutes.entrypoint.vm import request
    if config_path:
        os.environ["CHUTES_CONFIG_PATH"] = config_path
    value = _secret_value(value, value_file)
    mode = request("GET", f"/secrets/mode/{quote(purpose, safe='')}")
    # The preflight has no secret bytes. A server-side guard repeats it against races.
    if not sealed:
        if mode["mode"] == "sealed":
            raise typer.BadParameter("this chute requires --sealed and a customer-approved policy")
        result = request("POST", "/secrets/", {"purpose": purpose, "key": key, "value": value})
        typer.echo(f"Created secret {result['secret_id']}")
        return
    if not policy or not policy_chain or not signing_key:
        raise typer.BadParameter("sealed delivery requires --policy, --policy-chain and --signing-key")
    from chutes.entrypoint.custody import policy_client, deposit_value
    approved, _, client = policy_client(policy_chain)
    if (approved.policy_id != policy or approved.owner_id != get_config().auth.user_id
            or mode["mode"] != "sealed" or mode["policy_id"] != policy):
        raise typer.BadParameter("chute and locally approved custody policy differ")
    raw = value.encode("utf-8")
    if not 1 <= len(raw) <= 65536 or b"\x00" in raw:
        raise typer.BadParameter("sealed secret must be 1..65536 UTF-8 bytes without NUL")
    secret_id = str(uuid.uuid4())
    envelope, _ = asyncio.run(deposit_value(approved, client, signing_key,
        subject_kind="secret_dek", subject_id=secret_id, value=raw))
    result = request("POST", "/secrets/sealed", {"chute_id": mode["chute_id"], "name": key,
                     "policy_id": policy, "envelope": envelope.model_dump(mode="json")})
    typer.echo(f"Created sealed secret {result['sealed_secret_id']}")
