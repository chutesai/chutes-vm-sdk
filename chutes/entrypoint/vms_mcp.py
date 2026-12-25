"""``vms mcp``: the vms tools for coding agents over the Model Context Protocol, on standard input
and output, on this computer.

Each tool runs the code of the command it names, in this process, with this computer's vms API key
(``CHUTES_VMS_API_KEY``, else the key ``vms auth login`` saved) and trust files, and answers the
document that command prints with ``--json`` (``cli_contract``): ``{"schema": "chutes.cli.v1",
"ok": true, "command": ..., "kind": ..., "id": ..., ...}``, or ``"ok": false`` with the error object
and its ``exit_code``. Verification runs here, as it does for the command. There is no hosted
server: the key and the checks stay on this computer.

- Tools that stop or delete something take ``confirm``: without ``confirm: true`` nothing is sent and
  the answer is ``confirmation_required`` (exit 2).
- ``container_exec``, ``container_logs`` and ``container_cp`` reach a running container over the
  session the client verified (``vms_access``). Their time and output are bounded, and
  ``container_cp`` takes absolute paths only and refuses this client's own files.
- Every tool carries MCP annotations (read-only, destructive, idempotent, open world), which the
  agent's client uses for its approval prompts.
- Key scopes and budgets are the site's: its refusal is the answer (``key_scope_missing``,
  ``key_budget_exceeded``: exit 4).
- No answer carries a secret: the key goes only to the site, and every answer passes
  :func:`redact`.

The server is the official MCP Python SDK (``mcp``, pinned in the bundle; ``chutes[mcp]``), imported
only when ``vms mcp`` runs. It starts without importing the rest of the command line
(:func:`fast_start`, which ``chutes.cli`` checks first), and each tool imports its command's module
when it is first called: a coding agent asks for the tools about a second after it starts the
server (Codex 0.177 offers the model only the tools listed by then), and the whole command tree
takes about that long to import."""

import importlib
import json
import os
import re
import types
from pathlib import Path
from typing import Annotated, Dict, List, Literal, Optional

import typer
from pydantic import Field

from chutes import cli_contract

SERVER_NAME = "vms"
MCP_REQUIREMENT = "mcp==2.3.0"
# website_auth.PROFILE_HELP, without importing that module at startup.
PROFILE_HELP = "The website: vms. Default: the site this client was installed for."

INSTRUCTIONS = """\
Tools for vms.chutes.ai (confidential containers and VMs), run on this computer with its vms API \
key; the client verifies each machine here. Every answer is the vms command's --json document: \
read "ok" first. When "ok" is false, read error.code and error.exit_code: 3 no usable key (the \
user runs `vms auth login` or sets CHUTES_VMS_API_KEY); 4 not permitted (key scope or budget: ask \
the user); 7 the balance is too low (ask the user to add credits); 8 a wait timed out and the \
resource still exists; 9 no capacity for that choice; 10 verification failed: stop and report, \
never retry; 12 a platform error: retry with the same idempotency_key. Pass idempotency_key on \
creates and a ttl, and delete what you create when you are done. Tools that stop or delete take \
confirm: set it to true only after the user agrees. container_exec, container_logs and \
container_cp reach a running container over a session verified here; container_exec answers the \
command's own exit_code (124 when its timeout ended it). GPUs (gpu on container_create and \
vm_create) cost dollars per GPU and hour: take them only when the user asked for GPUs, with a ttl. The \
first call answers confirmation_required with the price and the end, and orders nothing: tell the user, and \
call again with the same values and confirm: true once they agree. vm_start of a VM with GPUs and an end \
moved to later work the same way. The docs tool reads the documentation offline.\
"""

# MCP tool annotations by kind (hints for the agent's client; the site enforces the key's scopes).
KINDS = {
    "read": {"read_only_hint": True, "destructive_hint": False, "idempotent_hint": True, "open_world_hint": True},
    "local": {"read_only_hint": True, "destructive_hint": False, "idempotent_hint": True, "open_world_hint": False},
    "create": {"read_only_hint": False, "destructive_hint": False, "idempotent_hint": False, "open_world_hint": True},
    "change": {"read_only_hint": False, "destructive_hint": False, "idempotent_hint": True, "open_world_hint": True},
    "destroy": {"read_only_hint": False, "destructive_hint": True, "idempotent_hint": True, "open_world_hint": True},
    # A command in a container (it may change anything there) and a copy (it replaces what is there).
    "run": {"read_only_hint": False, "destructive_hint": True, "idempotent_hint": False, "open_world_hint": True},
    "copy": {"read_only_hint": False, "destructive_hint": True, "idempotent_hint": True, "open_world_hint": True},
}

# container_exec and container_logs: their bounds.
MAX_EXEC_SECONDS = 3600
DEFAULT_OUTPUT_BYTES = 32 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
# The client's own directories (keys, sessions, trust files) and ~/.ssh: container_cp copies
# nothing out of or into them. The variables move them.
PRIVATE_DIRECTORY_VARIABLES = (
    "CHUTES_PROFILE_DIR", "CHUTES_TRUST_DIR", "CHUTES_SESSION_DIR", "CHUTES_OWNER_VM_DIR",
    "CHUTES_ENDPOINTS_DIR", "CHUTES_SEALED_SECRETS_DIR",
)

# Secrets no answer may carry: vms API keys, endpoint keys, CLI session tokens, Chutes API keys,
# and PEM private keys.
SECRET = re.compile(
    r"\b(?:cvk|cek|cwc|cpk)_[A-Za-z0-9._-]{16,}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
SECRET_FIELDS = frozenset({
    "api_key", "access_token", "refresh_token", "authorization", "password", "passphrase",
    "phrase", "recovery_phrase", "mnemonic", "private_key", "secret", "client_secret",
})
REDACTED = "[redacted]"


def redact(value):
    """``value`` with every secret replaced by ``[redacted]``: a string field named like a secret,
    and anything shaped like a key or token anywhere."""
    if isinstance(value, dict):
        return {
            key: REDACTED if str(key).lower() in SECRET_FIELDS and isinstance(item, str) and item
            else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return SECRET.sub(REDACTED, value)
    return value


def call_command(function, /, **given):
    """Call a command's function with ``given`` and every other parameter at its command-line
    default (a typer option's own default)."""
    import inspect

    from typer.models import ParameterInfo

    arguments = {}
    parameters = inspect.signature(function).parameters
    unknown = set(given) - set(parameters)
    if unknown:
        raise TypeError(f"{function.__name__} takes no {sorted(unknown)}")
    for name, parameter in parameters.items():
        if name in given:
            arguments[name] = given[name]
            continue
        default = parameter.default
        if isinstance(default, ParameterInfo):
            default = default.default
        if default is inspect.Parameter.empty or default is Ellipsis:
            raise TypeError(f"{function.__name__} needs {name}")
        arguments[name] = default
    return function(**arguments)


def answer_document(command: str, function, /, *args, **kwargs) -> tuple:
    """``(exit code, document)``: what ``vms COMMAND --json`` answers for ``function``, with
    secrets redacted."""
    code, document = cli_contract.capture(command, function, *args, **kwargs)
    return code, redact(document)


def cut(document: dict, field: str, flag: str, limit: int, *, keep_end: bool = False) -> dict:
    """``document`` with its text ``field`` cut to ``limit`` bytes of UTF-8 (its start, or its end
    with ``keep_end``), and ``flag`` true when it was cut."""
    text = document.get(field)
    if isinstance(text, str):
        data = text.encode("utf-8")
        if len(data) > limit:
            kept = data[-limit:] if keep_end else data[:limit]
            document[field] = kept.decode("utf-8", "ignore")
            document[flag] = True
    return document


def private_directories() -> list:
    """The directories :func:`copy_sides` refuses, resolved: ``~/.chutes``, ``~/.ssh`` and those the
    client's variables name."""
    home = Path.home()
    folders = [home / ".chutes", home / ".ssh"]
    folders += [Path(os.environ[name]).expanduser() for name in PRIVATE_DIRECTORY_VARIABLES if os.environ.get(name)]
    return [Path(os.path.realpath(folder)) for folder in folders]


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def _refused_path(path, why: str):
    return cli_contract.CliError(
        "path_refused", f"{cli_contract._inert(path)}: {why}", exit_code=cli_contract.EXIT_USAGE,
        hint="Name another path; vms cp copies any path you choose.",
    )


def copy_sides(container_id: str, direction: str, local_path: str, container_path: str, overwrite: bool) -> tuple:
    """``(SRC, DST)`` of ``vms cp`` for container_cp, refusing what would land somewhere else than
    named: both paths absolute (``~`` is the home directory here) and without ``..`` or control
    characters, local_path not a symbolic link, nothing out of or into :func:`private_directories`,
    and a download replaces an existing local path only with ``overwrite``."""
    identifier = entry("vms_containers").canonical(container_id)
    if identifier is None:
        raise cli_contract.InputError("id is a container id (container_list names them).")
    for name, value in (("local_path", local_path), ("container_path", container_path)):
        if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise cli_contract.InputError(f"{name} is a path without control characters.")
        if ".." in value.replace("\\", "/").split("/"):
            raise cli_contract.InputError(f"{name} may not contain '..': name the path itself.")
    if not container_path.startswith("/"):
        raise cli_contract.InputError("container_path is an absolute path in the container (it starts with /).")
    local = Path(local_path).expanduser()
    if not local.is_absolute():
        raise cli_contract.InputError("local_path is an absolute path on this computer (or starts with ~).")
    if local.is_symlink():
        raise _refused_path(local, "a symbolic link; name the file or directory it points to.")
    private = private_directories()
    remote = f"{identifier}:{container_path}"
    if direction == "upload":
        real = Path(os.path.realpath(local))
        if any(_inside(real, folder) or _inside(folder, real) for folder in private):
            raise _refused_path(local, "this client's own files and ~/.ssh are not copied.")
        return str(local), remote
    top = container_path.rstrip("/").rsplit("/", 1)[-1]
    if top in ("", "."):
        raise cli_contract.InputError("container_path names a file or directory, not /.")
    final = local / top if local.is_dir() else local
    if any(_inside(Path(os.path.realpath(final)), folder) for folder in private):
        raise _refused_path(final, "nothing is written into this client's own files or ~/.ssh.")
    if os.path.lexists(final) and not overwrite:
        raise cli_contract.CliError(
            "destination_exists", f"{cli_contract._inert(final)} exists on this computer.",
            exit_code=cli_contract.EXIT_CONFLICT, hint="Set overwrite to true to replace a file there.",
        )
    return remote, str(local)


def _unconfirmed(what: str):
    raise cli_contract.CliError(
        "confirmation_required",
        f"{what}: nothing was sent. Ask the user, then call again with confirm: true.",
        exit_code=cli_contract.EXIT_USAGE,
        hint="Set confirm to true only after the user agrees.",
    )


def _labels(values: Optional[Dict[str, str]]) -> Optional[list]:
    return [f"{key}={value}" for key, value in values.items()] if values else None


def _path(value: Optional[str]) -> Optional[Path]:
    return Path(value).expanduser() if value else None


# A billing callback's context: no subcommand, no parent options.
_NO_SUBCOMMAND = types.SimpleNamespace(invoked_subcommand=None, obj=None)

# Argument types the tools share.
ContainerId = Annotated[str, Field(description="A container id (container_list names them).")]
Timeout = Annotated[str, Field(description="How long to wait: seconds, or 90s, 10m, 1h.")]
IdempotencyKey = Annotated[
    Optional[str],
    Field(description="Send the same key to retry safely: a replay returns the first result."),
]
Confirm = Annotated[bool, Field(description="true only after the user agreed to this.")]
ConfirmPrice = Annotated[
    bool,
    Field(description="With GPUs: true only after the user agreed to the price and end that this tool answered for the "
                      "same values. Without it the tool answers them and orders nothing."),
]
LabelFilter = Annotated[
    Optional[List[str]], Field(description="Only those with these labels: k=v or k (all must match).")
]
Labels = Annotated[Optional[Dict[str, str]], Field(description="Labels k: v on what this makes (at most 16).")]
Ttl = Annotated[
    Optional[str],
    Field(description="End it after this long: 60s to 90d, e.g. 90m, 2h (the site enforces it): a "
                      "container is stopped and its machine deleted, a VM is stopped and deleted. Required with "
                      "gpu: 1h to 24h from when it runs, and a VM is only stopped then."),
]
Gpu = Annotated[
    Optional[str],
    Field(description="GPUs by the hour, only when the user asked for them: h200 (one) or h200:8 (a whole machine), "
                      "as offers with kind gpu lists them with their price and whether they are free."),
]
Length = Annotated[
    str,
    Field(description="From now: 60s to 90d, e.g. 90m, 2h; with GPUs up to 24h after it started running."),
]
Where = Annotated[
    Optional[Literal["bare-metal", "cloud"]],
    Field(description="bare-metal or cloud (Traditional Cloud); default: the cheapest offered now."),
]
Tee = Annotated[Optional[Literal["tdx", "snp"]], Field(description="tdx or snp; default: any.")]
Region = Annotated[Optional[str], Field(description="A Traditional Cloud region, e.g. us-central1.")]
Month = Annotated[
    Optional[Annotated[str, Field(pattern=r"^\d{4}-\d{2}$")]], Field(description="YYYY-MM (default: this month).")
]


def entry(name: str):
    """``chutes.entrypoint.<name>``, imported on first use."""
    return importlib.import_module(f"chutes.entrypoint.{name}")


def _client_version() -> str:
    try:
        from importlib.metadata import version

        return version("chutes")
    except Exception:  # noqa: BLE001 - not installed as a distribution (a source tree)
        return "unknown"


def build_server(profile: Optional[str] = None):
    """The MCP server with every vms tool, for ``profile`` (default: the installation's site)."""
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp_types import CallToolResult, TextContent, ToolAnnotations
    except ImportError:
        raise cli_contract.CliError(
            "mcp_unavailable",
            f"vms mcp needs the MCP Python SDK ({MCP_REQUIREMENT}), which this installation lacks. "
            "Install the client with https://vms.chutes.ai/install.sh, or pip install 'chutes[mcp]'.",
        ) from None
    server = MCPServer(
        name=SERVER_NAME,
        title="vms.chutes.ai",
        version=_client_version(),
        instructions=INSTRUCTIONS,
        log_level="WARNING",
    )

    def tool(name: str, kind: str, description: str):
        def register(function):
            server.add_tool(
                function, name=name, description=description,
                annotations=ToolAnnotations(**KINDS[kind]), structured_output=False,
            )
            return function

        return register

    def reply(code: int, document: dict):
        text = json.dumps(document, ensure_ascii=False, separators=(",", ":"), default=cli_contract._jsonable)
        return CallToolResult(content=[TextContent(type="text", text=text)], is_error=code != cli_contract.EXIT_OK)

    def answer(command: str, function, /, *args, **kwargs):
        return reply(*answer_document(command, function, *args, **kwargs))

    def site() -> str:
        return entry("website_auth").required_profile(profile)

    prices = {}

    def agreed(tool: str, which: str, length: Optional[str], find, confirm: bool, key: Optional[str] = None) -> None:
        """An order of GPUs, or an end moved to later, goes out only for the price that this server told
        for the same values (``vms_gpus.Quotes``)."""
        quotes = prices.setdefault("quotes", entry("vms_gpus").Quotes())
        quotes.require((tool, which, entry("vms_containers").ttl_seconds(length)), find, confirm, key)

    def send(function, order: Optional[tuple], key: Optional[str], given: dict):
        """Run an order's command. When its answer got lost, the same call may go out again."""
        try:
            return call_command(function, **given)
        except cli_contract.CliExit as exc:
            if order is not None and exc.error.code == "order_unconfirmed":
                prices["quotes"].lost((order[0], order[1], entry("vms_containers").ttl_seconds(order[2])), key)
            raise

    # --- the account ----------------------------------------------------------------------

    @tool("whoami", "read", "The account behind the vms API key: user, key scopes and expiry, access, balance, client.")
    def whoami():
        return answer("whoami", call_command, entry("vms_account").whoami, profile=profile)

    @tool(
        "offers", "read",
        "What can run now and its list price per hour, cheapest first. GPU sizes are listed too (kind gpu: only they, "
        "for containers and VMs), each with available, and availability.text when it is taken.",
    )
    def offers(
        kind: Annotated[Literal["container", "vm", "gpu"], Field(description="container, vm or gpu.")] = "container",
        where: Where = None,
        tee: Tee = None,
        region: Region = None,
    ):
        return answer(
            "offers", call_command, entry("vms_account").offers, profile=profile, kind=kind, where=where, tee=tee,
            region=region,
        )

    @tool("billing", "read", "The balance and launch funds (balance), metered usage for a month (usage), or the rate card (pricing).")
    def billing(
        view: Annotated[Literal["balance", "usage", "pricing"], Field(description="balance, usage or pricing.")] = "balance",
        month: Month = None,
    ):
        if view == "usage":
            return answer("billing usage", call_command, entry("vms_account").usage, ctx=_NO_SUBCOMMAND, profile=profile, month=month)
        if view == "pricing":
            return answer("billing pricing", call_command, entry("vms_account").pricing, ctx=_NO_SUBCOMMAND, profile=profile)
        return answer("billing", call_command, entry("vms_account").billing, ctx=_NO_SUBCOMMAND, profile=profile)

    # --- containers -------------------------------------------------------------------------

    @tool(
        "container_create", "create",
        "Run a confidential container (vms run): review, save its trust file, launch, wait until it runs and "
        "verify it, in one call. It accepts the reviewed price and base-image policy and names both. Billed "
        "from launch until deleted: pass ttl and idempotency_key. A container that does not verify answers exit "
        "10 and is left for inspection. With gpu it runs on GPUs by the hour, billed once it runs; it ends by itself "
        "and everything on it is erased then.",
    )
    def container_create(
        image: Annotated[str, Field(description="An OS (ubuntu-24.04, ubuntu-26.04, debian-13, alpine-3.24, fedora-44), a public image by digest, or an image id. With gpu also pytorch: Ubuntu with PyTorch and CUDA.")],
        where: Where = None,
        tee: Tee = None,
        region: Region = None,
        offer: Annotated[Optional[str], Field(description="An offer id from offers.")] = None,
        gpu: Gpu = None,
        name: Annotated[Optional[str], Field(description="Its name: 1-47 lowercase letters, digits and hyphens.")] = None,
        vcpus: Annotated[Optional[Annotated[int, Field(ge=1, le=64)]], Field(description="Bare metal: vCPUs (default 2; not with gpu).")] = None,
        memory_gib: Annotated[Optional[Annotated[float, Field(ge=0.5, le=1024)]], Field(description="Bare metal: memory in GiB (default 2; not with gpu).")] = None,
        disk_gib: Annotated[Optional[Annotated[int, Field(ge=1, le=1024)]], Field(description="Scratch disk in GiB (default 10; with gpu all of the size's).")] = None,
        command: Annotated[Optional[str], Field(description="Your image's command (split like a shell).")] = None,
        ports: Annotated[Optional[List[int]], Field(description="Application ports to open.")] = None,
        egress: Annotated[bool, Field(description="Allow outbound internet access.")] = False,
        root: Annotated[bool, Field(description="Root inside the container (default: locked down).")] = False,
        volume_id: Annotated[Optional[str], Field(description="Traditional Cloud: VOLUME_ID[:PATH] (default path /data).")] = None,
        volume_phrase_file: Annotated[Optional[str], Field(description="A volume whose key you hold: a file holding its recovery phrase (default: the phrase this computer keeps).")] = None,
        easy_connect: Annotated[Optional[str], Field(description="Easy connect with this saved SSH key (its name or id): plain ssh through Chutes' SSH gateway.")] = None,
        endpoint_mode: Annotated[Optional[Literal["owner", "isolated"]], Field(description="Serve it as an endpoint.")] = None,
        endpoint_port: Annotated[Optional[int], Field(description="The endpoint's port in the container.")] = None,
        routes: Annotated[Optional[List[str]], Field(description="Endpoint routes: PATH or PATH:stream.")] = None,
        callers: Annotated[Optional[List[str]], Field(description="An isolated endpoint's callers (Chutes user ids).")] = None,
        policy_sha256: Annotated[Optional[str], Field(description="Traditional Cloud: only an offer with this exact base-image policy.")] = None,
        ttl: Ttl = None,
        labels: Labels = None,
        confirm: ConfirmPrice = False,
        wait: Annotated[bool, Field(description="Wait until it runs and is verified.")] = True,
        timeout: Annotated[Optional[str], Field(description="How long to wait: seconds, or 90s, 10m, 1h (default 10m; with one GPU 30m, with eight 70m).")] = None,
        idempotency_key: IdempotencyKey = None,
    ):
        def order(**given):
            wanted = entry("vms_gpus").asked(gpu, offer, "offer")
            if wanted is not None:
                if ttl is None:
                    raise entry("vms_gpus").length_required()
                agreed(
                    "container_create", wanted, ttl,
                    lambda: entry("vms_containers").quote_order(site(), gpu, offer, ttl, disk_gib, idempotency_key),
                    confirm, idempotency_key,
                )
            sent = ("container_create", wanted, ttl) if wanted is not None else None
            return send(entry("vms_containers").create, sent, idempotency_key, given)

        return answer(
            "run", order, image=image, profile=profile, name=name, where=where,
            tee=tee, region=region, offer=offer, gpu=gpu, vcpus=vcpus, memory=memory_gib, disk=disk_gib, command=command,
            port=ports, egress=egress, root=root, volume=volume_id, volume_phrase_file=_path(volume_phrase_file),
            volume_phrase_fd=None, easy_connect=easy_connect, endpoint=endpoint_mode,
            endpoint_port=endpoint_port, route=routes, caller=callers, policy_sha256=policy_sha256, ttl=ttl,
            label=_labels(labels), wait=wait, timeout=timeout, idempotency_key=idempotency_key,
        )

    @tool("container_list", "read", "Your containers, newest first: running and starting ones, or every one with all.")
    def container_list(
        all: Annotated[bool, Field(description="Also stopped and failed ones.")] = False,  # noqa: A002
        labels: LabelFilter = None,
    ):
        return answer("ps", call_command, entry("vms_containers").list_containers, profile=profile, all_=all, label=labels)

    @tool("container_get", "read", "One container: its state, job, offer, labels and trust file on this computer.")
    def container_get(id: ContainerId):  # noqa: A002
        return answer("get", call_command, entry("vms_containers").get_container, container_id=id, profile=profile)

    @tool(
        "container_wait", "read",
        "Wait until a container is running (or verified, stopped, deleted). A timeout answers exit 8; the container still exists.",
    )
    def container_wait(
        id: ContainerId,  # noqa: A002
        until: Annotated[Literal["running", "verified", "stopped", "deleted"], Field(description="The state to wait for.")] = "running",
        timeout: Timeout = "10m",
    ):
        return answer(
            "wait", call_command, entry("vms_containers").wait_container, container_id=id, profile=profile, for_=until,
            timeout=timeout,
        )

    @tool("container_verify", "read", "Verify a running container again now, against the trust file saved when it was made (on GPUs without one, against Chutes' published reference). Exit 10 if it does not verify.")
    def container_verify(
        id: ContainerId,  # noqa: A002
        details: Annotated[bool, Field(description="Every check and measurement.")] = False,
    ):
        return answer("verify", call_command, entry("vms_containers").verify, container_id=id, profile=profile, details=details)

    @tool("container_stop", "destroy", "Stop a container: its machine and scratch disk are deleted (volumes stay). Needs confirm.")
    def container_stop(
        id: ContainerId,  # noqa: A002
        confirm: Confirm = False,
        wait: Annotated[bool, Field(description="Wait until it has stopped.")] = False,
        timeout: Timeout = "10m",
        idempotency_key: IdempotencyKey = None,
    ):
        if not confirm:
            return answer("stop", _unconfirmed, f"Stopping container {id}")
        return answer(
            "stop", call_command, entry("vms_containers").stop, container_id=id, profile=profile, wait=wait, timeout=timeout,
            idempotency_key=idempotency_key,
        )

    @tool("container_start", "change", "Start a stopped container again, where the site offers it (a container whose machine was deleted at stop answers exit 6).")
    def container_start(id: ContainerId, idempotency_key: IdempotencyKey = None):  # noqa: A002
        return answer("start", call_command, entry("vms_containers").start, container_id=id, profile=profile, idempotency_key=idempotency_key)

    @tool(
        "container_ttl", "change",
        "Move a container's end: it ends this long from now, instead of when it would. With GPUs a later end costs more: "
        "it answers the price first, and moves the end with confirm.",
    )
    def container_ttl(id: ContainerId, length: Length, confirm: ConfirmPrice = False):  # noqa: A002
        def move(**given):
            agreed("container_ttl", id, length, lambda: entry("vms_containers").quote_end(site(), id, length), confirm)
            return call_command(entry("vms_containers").ttl_container, **given)

        return answer("container ttl", move, container_id=id, length=length, profile=profile)

    @tool(
        "container_delete", "destroy",
        "Remove containers (vms rm): stop each, then delete its definition, so nothing bills. Name ids, or labels to "
        "remove every match. Volumes stay. Needs confirm.",
    )
    def container_delete(
        ids: Annotated[Optional[List[str]], Field(description="Container ids.")] = None,
        labels: LabelFilter = None,
        confirm: Confirm = False,
        timeout: Timeout = "10m",
        idempotency_key: IdempotencyKey = None,
    ):
        if not confirm:
            return answer("rm", _unconfirmed, "Removing containers")
        return answer(
            "rm", call_command, entry("vms_containers").rm, container_ids=ids, profile=profile, label=labels, yes=True,
            timeout=timeout, idempotency_key=idempotency_key,
        )

    # --- in a running container -------------------------------------------------------------

    @tool(
        "container_exec", "run",
        "Run a command in a running container (vms exec --json) over a session verified on this computer. argv "
        "runs as given, without a shell (use [\"sh\", \"-c\", \"...\"] for one), with standard input closed. "
        "Answers exit_code (the command's status: ok is false unless it is 0), stdout and stderr (the start of "
        "each, at most max_output_bytes; stdout_truncated or stderr_truncated when cut) and timed_out. When "
        "timeout passes it answers exit 124 and the command may still run in the container. Exit 125: it did not "
        "start (error.details.exit_code says why: 10 a failed verification, 6 not running).",
    )
    def container_exec(
        id: ContainerId,  # noqa: A002
        argv: Annotated[List[str], Field(description='The command and its arguments, e.g. ["uname", "-a"].')],
        cwd: Annotated[Optional[str], Field(description="The directory to run it in, in the container (needs sh there).")] = None,
        env: Annotated[
            Optional[Dict[str, str]],
            Field(description="Environment variables for it, NAME: value (needs sh in the container). Not for secrets: the values are part of this conversation."),
        ] = None,
        timeout: Annotated[str, Field(description="Stop waiting after this long: seconds, or 90s, 10m, 1h (at most 1h).")] = "5m",
        max_output_bytes: Annotated[
            int, Field(ge=1024, le=MAX_OUTPUT_BYTES, description="At most this many bytes of stdout and of stderr each.")
        ] = DEFAULT_OUTPUT_BYTES,
    ):
        def run():
            access = entry("vms_access")
            try:
                seconds = entry("vms_containers").duration(timeout)
                if seconds > MAX_EXEC_SECONDS:
                    raise cli_contract.InputError("timeout is at most 1h.")
            except cli_contract.InputError as exc:
                raise access._not_started(exc) from None
            return call_command(
                access.exec_command, container_id=id, command=list(argv), profile=profile, workdir=cwd,
                env=[f"{name}={value}" for name, value in env.items()] if env else None, timeout=str(seconds),
            )

        code, document = answer_document("exec", run)
        cut(document, "stdout", "stdout_truncated", max_output_bytes)
        return reply(code, cut(document, "stderr", "stderr_truncated", max_output_bytes))

    @tool(
        "container_logs", "read",
        "A running container's output as its machine keeps it (vms logs --json), read once over a session "
        "verified on this computer: its last tail lines, at most max_bytes bytes (the end; truncated when cut).",
    )
    def container_logs(
        id: ContainerId,  # noqa: A002
        tail: Annotated[int, Field(ge=1, le=10000, description="The last N lines.")] = 200,
        max_bytes: Annotated[
            int, Field(ge=1024, le=MAX_OUTPUT_BYTES, description="At most this many bytes, the last ones.")
        ] = DEFAULT_OUTPUT_BYTES,
    ):
        code, document = answer_document(
            "logs", call_command, entry("vms_access").logs_command, container_id=id, profile=profile, tail=tail,
        )
        return reply(code, cut(document, "text", "truncated", max_bytes, keep_end=True))

    @tool(
        "container_cp", "copy",
        "Copy a file or directory between this computer and a running container (vms cp --json) over a session "
        "verified on this computer, as docker cp does: into an existing directory it lands inside it, else it "
        "takes the name given. upload: local_path into container_path (what is there is replaced); download: "
        "container_path to local_path (an existing local path only with overwrite). Both paths absolute, "
        "without '..'; local_path is not a symbolic link, nor in this client's own files (~/.chutes) or ~/.ssh. "
        "Needs sh and tar in the container.",
    )
    def container_cp(
        id: ContainerId,  # noqa: A002
        direction: Annotated[
            Literal["upload", "download"],
            Field(description="upload: from this computer into the container; download: from the container to this computer."),
        ],
        local_path: Annotated[str, Field(description="An absolute path on this computer (~ for the home directory).")],
        container_path: Annotated[str, Field(description="An absolute path in the container.")],
        overwrite: Annotated[bool, Field(description="download: replace what is at local_path on this computer.")] = False,
    ):
        def copy():
            source, destination = copy_sides(id, direction, local_path, container_path, overwrite)
            return call_command(entry("vms_access").cp_command, source=source, destination=destination, profile=profile)

        return answer("cp", copy)

    # --- owner VMs ---------------------------------------------------------------------------

    @tool(
        "vm_create", "create",
        "Create an owner VM and unlock it: review, save its trust file (its keys are made on this computer), write "
        "the key backup into backup_dir, launch, wait and unlock. The backup passphrase is read from a file. Billed "
        "until deleted: pass ttl and idempotency_key. With gpu it has GPUs by the hour, billed from when its new disk "
        "is ready to its stop; the disk is erased a while after a stop (vm_get: rental.disk.erased_at).",
    )
    def vm_create(
        backup_dir: Annotated[str, Field(description="An existing directory for the key backups.")],
        passphrase_file: Annotated[str, Field(description="A file holding the backups' passphrase.")],
        name: Annotated[Optional[str], Field(description="Its name: 3-64 lowercase letters, digits and hyphens.")] = None,
        where: Where = None,
        tee: Tee = None,
        size: Annotated[Optional[str], Field(description="A size id from offers with kind vm.")] = None,
        gpu: Gpu = None,
        os: Annotated[Optional[str], Field(description="The seed OS, e.g. ubuntu-26.04 (default: the size's).")] = None,
        image: Annotated[Optional[str], Field(description="Your own VM image id instead of the seed OS.")] = None,
        os_volume_gib: Annotated[Optional[Annotated[int, Field(ge=20, le=4096)]], Field(description="The OS disk in GiB: 20-512, with one GPU up to 1024, with eight up to 4096 (default: the smallest; with GPUs 100).")] = None,
        ssh_public_key: Annotated[Optional[str], Field(description="Root's SSH public key file (default: this computer's profile key).")] = None,
        policy_sha256: Annotated[Optional[str], Field(description="Traditional Cloud: only an offer with this exact policy.")] = None,
        ttl: Ttl = None,
        labels: Labels = None,
        confirm: ConfirmPrice = False,
        wait: Annotated[bool, Field(description="Wait until the VM waits for its unlock.")] = True,
        unlock: Annotated[bool, Field(description="Unlock it once it waits.")] = True,
        timeout: Annotated[Optional[str], Field(description="How long to wait: seconds, or 90s, 10m, 1h (default 30m; with eight GPUs 70m, longer for a large disk).")] = None,
        idempotency_key: IdempotencyKey = None,
    ):
        def order(**given):
            wanted = entry("vms_gpus").asked(gpu, size, "size")
            if wanted is not None:
                if ttl is None:
                    raise entry("vms_gpus").length_required()
                agreed(
                    "vm_create", wanted, ttl,
                    lambda: entry("vms_vms").quote_order(site(), gpu, size, ttl, os_volume_gib, idempotency_key),
                    confirm, idempotency_key,
                )
            sent = ("vm_create", wanted, ttl) if wanted is not None else None
            return send(entry("vms_vms").create, sent, idempotency_key, given)

        return answer(
            "vm create", order, profile=profile, name=name, where=where, tee=tee, size=size,
            gpu=gpu, os_name=os, image=image, os_volume=os_volume_gib, ssh_public_key=_path(ssh_public_key),
            backup_dir=_path(backup_dir), passphrase_file=_path(passphrase_file), policy_sha256=policy_sha256,
            ttl=ttl, label=_labels(labels), wait=wait, unlock=unlock, timeout=timeout,
            idempotency_key=idempotency_key,
        )

    @tool("vm_list", "read", "Your owner VMs.")
    def vm_list(labels: LabelFilter = None):
        return answer("vm list", call_command, entry("vms_vms").list_vms, profile=profile, labels=labels)

    @tool("vm_get", "read", "One owner VM.")
    def vm_get(id: Annotated[str, Field(description="A VM id.")]):  # noqa: A002
        return answer("vm get", call_command, entry("vms_vms").get, vm_id=id, profile=profile)

    @tool("vm_wait", "read", "Wait until a VM is running (or waiting for its unlock, stopped, deleted). A timeout answers exit 8.")
    def vm_wait(
        id: Annotated[str, Field(description="A VM id.")],  # noqa: A002
        until: Annotated[Literal["running", "locked", "stopped", "deleted"], Field(description="The state to wait for.")] = "running",
        timeout: Timeout = "30m",
    ):
        return answer("vm wait", call_command, entry("vms_vms").wait, vm_id=id, profile=profile, for_=until, timeout=timeout)

    @tool(
        "vm_start", "change",
        "Start a stopped owner VM made on this computer. It then waits for its unlock: vm_wait until locked, then "
        "vm_unlock. One with GPUs starts only while a GPU is free, is billed from when it waits, and stops after ttl.",
    )
    def vm_start(
        id: Annotated[str, Field(description="A VM id.")],  # noqa: A002
        ttl: Annotated[Optional[str], Field(description="With GPUs, and required then: stop it this long after its charge starts, 1h to 24h.")] = None,
        confirm: ConfirmPrice = False,
    ):
        def begin():
            agreed("vm_start", id, ttl, lambda: entry("vms_vms").quote_start(site(), id, ttl), confirm)
            return call_command(entry("vm").start, vm_id=id, profile=site(), ttl=ttl)

        return answer("vm start", begin)

    @tool("vm_unlock", "change", "Verify an owner VM made on this computer that waits for its unlock, then send it its keys from here.")
    def vm_unlock(id: Annotated[str, Field(description="A VM id.")]):  # noqa: A002
        return answer("vm unlock", lambda: call_command(entry("vm").unlock, vm_id=id, profile=site()))

    @tool(
        "vm_ttl", "change",
        "Move an owner VM's end: it ends this long from now, instead of when it would. With GPUs a later end costs more: "
        "it answers the price first, and moves the end with confirm.",
    )
    def vm_ttl(id: Annotated[str, Field(description="A VM id.")], length: Length, confirm: ConfirmPrice = False):  # noqa: A002
        def move(**given):
            agreed("vm_ttl", id, length, lambda: entry("vms_vms").quote_end(site(), id, length), confirm)
            return call_command(entry("vms_vms").ttl, **given)

        return answer("vm ttl", move, vm_id=id, length=length, profile=profile)

    @tool("vm_stop", "destroy", "Stop an owner VM made on this computer: it keeps its OS volume and waits for its unlock after a start. Needs confirm.")
    def vm_stop(id: Annotated[str, Field(description="A VM id.")], confirm: Confirm = False):  # noqa: A002
        if not confirm:
            return answer("vm stop", _unconfirmed, f"Stopping VM {id}")
        return answer("vm stop", lambda: call_command(entry("vm").stop, vm_id=id, profile=site()))

    @tool("vm_delete", "destroy", "Delete a stopped owner VM made on this computer (vm_stop first): its OS volume is erased, for good. Needs confirm.")
    def vm_delete(
        id: Annotated[str, Field(description="A VM id.")],  # noqa: A002
        confirm: Confirm = False,
        forget_keys: Annotated[bool, Field(description="If its host is unreachable: forget its keys on this computer now (default: keep them).")] = False,
    ):
        if not confirm:
            return answer("vm delete", _unconfirmed, f"Deleting VM {id}")
        return answer(
            "vm delete", lambda: call_command(entry("vm").delete, vm_id=id, profile=site(), yes=True, forget_keys=forget_keys)
        )

    # --- volumes ------------------------------------------------------------------------------

    @tool("volume_list", "read", "Your container volumes (Traditional Cloud persistent disks).")
    def volume_list():
        return answer("volume list", call_command, entry("volume").list_volumes, profile=profile)

    @tool("volume_get", "read", "One container volume.")
    def volume_get(id: Annotated[str, Field(description="A volume id.")]):  # noqa: A002
        return answer("volume get", call_command, entry("volume").get, volume_id=id, profile=profile)

    @tool(
        "volume_create", "create",
        "Create a container volume in a Traditional Cloud zone. key chutes (the default where this client pins the "
        "site's key service): a Chutes-managed key released only to images you approve; owner: only you hold it. "
        "A first chutes volume on this computer writes its approval phrase to phrase_out. Billed until deleted.",
    )
    def volume_create(
        name: Annotated[str, Field(description="3-63 lowercase letters, digits and hyphens, starting with a letter.")],
        size_gib: Annotated[int, Field(description="Size in GiB.")],
        zone: Annotated[str, Field(description="The Google Cloud zone of the offer you will deploy on, e.g. us-central1-a.")],
        key: Annotated[Optional[Literal["chutes", "owner"]], Field(description="Who holds its key.")] = None,
        phrase_out: Annotated[Optional[str], Field(description="A new file (mode 0600) for a new approval phrase.")] = None,
    ):
        return answer(
            "volume create", call_command, entry("volume").create, profile=profile, name=name, size=size_gib, zone=zone,
            key=key, phrase_out=phrase_out,
        )

    @tool("volume_delete", "destroy", "Delete a container volume that is not attached: its key and its disk are erased, for good. Needs confirm.")
    def volume_delete(id: Annotated[str, Field(description="A volume id.")], confirm: Confirm = False):  # noqa: A002
        if not confirm:
            return answer("volume delete", _unconfirmed, f"Deleting volume {id}")
        return answer("volume delete", call_command, entry("volume").delete, volume_id=id, profile=profile, yes=True)

    # --- images -------------------------------------------------------------------------------

    @tool("image_list", "read", "Your container images: public imports (imports) or encrypted uploads (encrypted).")
    def image_list(
        source: Annotated[Literal["imports", "encrypted"], Field(description="imports or encrypted.")] = "imports",
    ):
        if source == "encrypted":
            return answer("image list", call_command, entry("container_image").list_command, profile=profile)
        return answer("image imports", call_command, entry("vms_resources").image_imports, profile=profile)

    @tool("image_import", "change", "Import a public container image (Docker Hub, GHCR, Quay, public ECR, registry.k8s.io) for your containers; an earlier import of the same reference is reused.")
    def image_import(
        reference: Annotated[str, Field(description="A public image reference with a tag or digest.")],
        gpu: Annotated[bool, Field(description="For containers on GPUs (an import is for one kind of machine).")] = False,
        wait: Annotated[bool, Field(description="Wait until it is ready.")] = True,
        timeout: Timeout = "10m",
        idempotency_key: IdempotencyKey = None,
    ):
        return answer(
            "image import", call_command, entry("vms_resources").image_import, reference=reference, profile=profile, gpu=gpu, wait=wait,
            timeout=timeout, idempotency_key=idempotency_key,
        )

    @tool("image_delete", "destroy", "Delete an image (a public import or an encrypted upload); refused while a container uses it. Needs confirm.")
    def image_delete(id: Annotated[str, Field(description="An image or import id.")], confirm: Confirm = False):  # noqa: A002
        if not confirm:
            return answer("image rm", _unconfirmed, f"Deleting image {id}")
        return answer("image rm", call_command, entry("vms_resources").image_rm, identifier=id, profile=profile, yes=True)

    # --- endpoints ----------------------------------------------------------------------------

    @tool("endpoint_list", "read", "Your endpoints.")
    def endpoint_list():
        return answer("endpoint list", call_command, entry("vms_resources").endpoint_list, profile=profile)

    @tool("endpoint_get", "read", "One endpoint.")
    def endpoint_get(id: Annotated[str, Field(description="An endpoint id.")]):  # noqa: A002
        return answer("endpoint get", call_command, entry("vms_resources").endpoint_get, endpoint_id=id, profile=profile)

    @tool("endpoint_usage", "read", "An endpoint's metered usage for a month.")
    def endpoint_usage(id: Annotated[str, Field(description="An endpoint id.")], month: Month = None):  # noqa: A002
        return answer("endpoint usage", call_command, entry("vms_resources").endpoint_usage, endpoint_id=id, profile=profile, month=month)

    @tool(
        "endpoint_call", "create",
        "Call an endpoint route with a JSON object. End-to-end encrypted by default: the instance is verified against "
        "the endpoint's trust file on this computer first. The endpoint key is read from key_file (or CHUTES_ENDPOINT_KEY).",
    )
    def endpoint_call(
        id: Annotated[str, Field(description="An endpoint id.")],  # noqa: A002
        path: Annotated[str, Field(description="A declared route path, e.g. /v1/generate.")],
        data: Annotated[Dict[str, object], Field(description="The JSON object to send.")],
        key_file: Annotated[Optional[str], Field(description="A file (mode 0600) holding the endpoint key.")] = None,
        trust_file: Annotated[Optional[str], Field(description="The endpoint trust file (default ~/.chutes/endpoints/<id>.json).")] = None,
        plain: Annotated[bool, Field(description="Owner mode only: the plaintext relay (no end-to-end encryption).")] = False,
    ):
        return answer(
            "endpoint call", call_command, entry("endpoint").call, endpoint=id, path=path, data=json.dumps(data), plain=plain,
            key_file=_path(key_file), trust_file=_path(trust_file), profile=profile,
        )

    @tool("endpoint_delete", "destroy", "Delete an endpoint (its container definition and keys go with it; stop its container first). Needs confirm.")
    def endpoint_delete(id: Annotated[str, Field(description="An endpoint id.")], confirm: Confirm = False):  # noqa: A002
        if not confirm:
            return answer("endpoint rm", _unconfirmed, f"Deleting endpoint {id}")
        return answer("endpoint rm", call_command, entry("vms_resources").endpoint_rm, endpoint_id=id, profile=profile, yes=True)

    # --- docs -----------------------------------------------------------------------------------

    @tool("docs", "local", "The documentation as Markdown, from this client: without topic, the topics; with one, its page.")
    def docs(topic: Annotated[Optional[str], Field(description="A topic id (without one: the list).")] = None):
        return answer("docs", call_command, entry("vms_docs").docs, topic=topic)

    return server


def serve(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Serve the vms tools to a coding agent over MCP (Model Context Protocol) on standard input
    and output: claude mcp add vms -- vms mcp, or codex mcp add vms -- vms mcp. Each tool runs on
    this computer with its vms API key and trust files and answers what the command's --json
    prints. Tools that stop or delete need confirm: true."""
    # Standard output is the protocol's, even with --json or CHUTES_VMS_OUTPUT=json.
    cli_contract.protocol_stdout()
    try:
        if profile is not None:
            from chutes.entrypoint.website_auth import required_profile

            required_profile(profile)
        server = build_server(profile)
    except (ValueError, cli_contract.CliError) as exc:
        cli_contract.fail(exc)
    _run(server)


def _run(server) -> None:
    if cli_contract.interactive():
        typer.echo(
            "vms mcp answers MCP on standard input and output; a coding agent starts it "
            "(claude mcp add vms -- vms mcp). Ctrl-D ends it.",
            err=True,
        )
    try:
        server.run("stdio")
    except KeyboardInterrupt:
        pass


# The names the command runs under: the launchers' (vms, chutes) and python -m chutes.cli's.
COMMAND_NAMES = frozenset({"vms", "chutes", "cli.py"})


def fast_start(argv: list) -> Optional[dict]:
    """``{"profile": ...}`` when ``argv`` (the process's, with the command's name first) is a plain
    ``vms mcp`` or ``vms mcp --profile NAME``, which then starts without the rest of the command
    line; None for anything else (help, --json, another command), which the command line runs."""
    if len(argv) < 2 or os.path.basename(argv[0]) not in COMMAND_NAMES or argv[1] != "mcp":
        return None
    rest = argv[2:]
    if not rest:
        return {"profile": None}
    if len(rest) == 2 and rest[0] == "--profile" and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", rest[1]):
        return {"profile": rest[1]}
    if len(rest) == 1 and re.fullmatch(r"--profile=[a-z][a-z0-9-]{0,31}", rest[0]):
        return {"profile": rest[0].split("=", 1)[1]}
    return None


def run_fast(start: dict) -> int:
    """Serve as :func:`serve` does, for :func:`fast_start`'s ``start``; the exit code. A profile is
    checked when a tool first uses it."""
    try:
        server = build_server(start["profile"])
    except cli_contract.CliError as exc:
        typer.echo(cli_contract._inert(exc.message), err=True)
        return exc.exit_code
    _run(server)
    return cli_contract.EXIT_OK
