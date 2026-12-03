"""`chutes jobs` -- create + inspect one-off jobs (incl. SSH/Jupyter "rental" jobs).

A job runs a chute's ``@chute.job`` method in its own confidential VM; for a rental, `chutes
connect`/`chutes ssh` attest and reach the job's ``server_id`` (from `chutes jobs get`).

  chutes jobs run <chute_id> <method> [--ssh] [-a key=value ...]
  chutes jobs get <job_id>          # poll until scheduled; prints the server_id + connect hints
"""

import asyncio
import json
from typing import List, Optional

import typer
from rich.console import Console
from rich.text import Text

from chutes.config import get_config
from chutes.util.api import api_session
from chutes.util.auth import sign_request

console = Console()
err_console = Console(stderr=True)

jobs_app = typer.Typer(
    no_args_is_help=True, name="jobs", help="Create + inspect jobs (incl. rentals)"
)


def _project_job_status(data: dict) -> str:
    """Project execution and live instance state into one operator-facing status."""
    persisted_status = data.get("status")
    if persisted_status and persisted_status != "pending":
        return persisted_status
    if data.get("finished_at"):
        return "finished"

    instance = data.get("instance") or {}
    if instance.get("active") or data.get("active"):
        return "active"
    if instance.get("verified") or data.get("verified"):
        return "verified"
    return persisted_status or "pending"


def _parse_args(pairs: List[str]) -> dict:
    """Parse repeated --arg key=value into a job_args dict (values kept as strings)."""
    out: dict = {}
    for pair in pairs or []:
        if "=" not in pair:
            err_console.print(f"[red]--arg must be key=value, got:[/red] {pair}")
            raise typer.Exit(code=2)
        key, value = pair.split("=", 1)
        out[key.strip()] = value
    return out


def _print_failure(action: str, status: int, body: str) -> None:
    """An API refusal: the answer's body is printed inert (no markup, emoji or control character
    acts on the terminal), as ``error_detail`` is."""
    from chutes.entrypoint.confidential import _printable

    err_console.print(
        Text.assemble(
            (f"Failed to {action} job ({status}):", "red"), " ", _printable(body)
        ),
        soft_wrap=True,
    )


async def _create_job(chute_id: str, method: str, job_args: dict) -> None:
    config = get_config()
    headers, payload_string = sign_request(payload=job_args)
    async with api_session(config) as session:
        async with session.post(
            f"/jobs/{chute_id}/{method}", data=payload_string, headers=headers
        ) as resp:
            if resp.status != 200:
                _print_failure("create", resp.status, await resp.text())
                raise typer.Exit(code=1)
            data = await resp.json()
    console.print(
        f"[green]Created job[/green] [bold]{data['job_id']}[/bold] ({chute_id}/{method})"
    )
    console.print(
        "Poll until it is scheduled + verified, then connect:\n"
        f"  chutes jobs get {data['job_id']}"
    )


async def _get_job(job_id: str) -> None:
    config = get_config()
    headers, _ = sign_request(purpose="jobs")
    async with api_session(config) as session:
        async with session.get(f"/jobs/{job_id}", headers=headers) as resp:
            if resp.status != 200:
                _print_failure("get", resp.status, await resp.text())
                raise typer.Exit(code=1)
            data = await resp.json()
    state = _project_job_status(data)
    console.print(f"[bold]job {data['job_id']}[/bold]  status={state}")
    console.print(f"  chute={data.get('chute_id')}  method={data.get('method')}")
    if data.get("finished_at"):
        from chutes.entrypoint.confidential import _printable

        # The job's own result, printed inert like error_detail (no markup is interpreted).
        line = f"  finished_at={data['finished_at']}  result={json.dumps(data.get('result'))}"
        console.print(Text(_printable(line)), soft_wrap=True)
    if data.get("error_detail"):
        from chutes.entrypoint.confidential import _printable

        # Why the job ended, printed inert (no markup, emoji or control character acts on the
        # terminal).
        detail = _printable(data["error_detail"], keep_newlines=True).replace(
            "\n", "\n    "
        )
        console.print(Text(f"  error_detail={detail}"), soft_wrap=True)
    server_id = data.get("server_id")
    if server_id:
        console.print(f"  server_id=[bold]{server_id}[/bold]  host={data.get('host')}")
        console.print(
            "Reach it over the attested WireGuard overlay (the host can DoS but never MITM; the "
            "guest's ingress policy rejects SSH and job ports on any other interface):\n"
            f"  chutes connect {server_id}      # then e.g. browse/curl the overlay IP\n"
            f"  chutes ssh {server_id}          # SSH (port 2202) for an ssh=True job"
        )
    else:
        console.print(
            "  [dim]not scheduled onto a server yet -- re-run `chutes jobs get` shortly.[/dim]"
        )


@jobs_app.command(name="run", help="Create a job (use --ssh for an SSH dev box).")
def run_job(
    chute_id: str = typer.Argument(
        ..., help="Chute id (or username/name) that declares the job."
    ),
    method: str = typer.Argument(..., help="The @chute.job method name to run."),
    ssh: bool = typer.Option(
        False, "--ssh", help="Inject your SSH public key (for an ssh=True job)."
    ),
    identity: Optional[str] = typer.Option(
        None,
        "--identity",
        "-i",
        help="Your SSH private key (its .pub is sent). Defaults to ~/.ssh/id_*.",
    ),
    arg: List[str] = typer.Option(
        None,
        "--arg",
        "-a",
        help="Repeatable job argument key=value (passed to the job).",
    ),
):
    job_args = _parse_args(arg)
    if ssh:
        # The confidential client's key resolution: the user's own key; none is generated here.
        from chutes.entrypoint.confidential import _read_user_pubkey

        user_pubkey, _ = _read_user_pubkey(identity)
        job_args["_ssh_public_key"] = user_pubkey
    asyncio.run(_create_job(chute_id, method, job_args))


@jobs_app.command(
    name="get", help="Get a job's status + (once scheduled) its connect info."
)
def get_job(
    job_id: str = typer.Argument(..., help="Job id returned by `chutes jobs run`.")
):
    asyncio.run(_get_job(job_id))
