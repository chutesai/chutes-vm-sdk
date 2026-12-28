#!/usr/bin/env python

import copy
import sys
import warnings


def quiet_known_warnings() -> None:
    """On Google Cloud, an AMD SEV-SNP report's certificate table (the signing key's certificate,
    the ASK and the ARK, which the verifier checks up to the pinned AMD root) holds a certificate
    whose serial number is not positive. cryptography loads it and the chain is checked as any
    other, but warns on standard error at each load (CryptographyDeprecationWarning, a UserWarning):
    that one warning is not shown."""
    warnings.filterwarnings(
        "ignore",
        message=r"Parsed a (negative serial number|serial number which wasn't positive)",
        category=UserWarning,
    )


quiet_known_warnings()

from chutes.entrypoint import vms_mcp  # noqa: E402

# vms mcp starts without importing the rest of the command tree: a coding agent asks for the tools
# about a second after it starts the server, about as long as that import takes.
_MCP_START = vms_mcp.fast_start(sys.argv)
if _MCP_START is not None:
    sys.exit(vms_mcp.run_fast(_MCP_START))

import typer  # noqa: E402
from typer.core import TyperGroup
from chutes import cli_contract
from chutes.entrypoint.api_key import create_api_key
from chutes.entrypoint.deploy import deploy_chute
from chutes.entrypoint.register import register
from chutes.entrypoint.login import login
from chutes.entrypoint.website_auth import auth_app
from chutes.entrypoint.owner_trust import trust_app
from chutes.entrypoint.endpoint import endpoint_app
from chutes.entrypoint.export import export_deployment
from chutes.entrypoint.build import build_image
from chutes.entrypoint.report import report_invocation
from chutes.entrypoint.run import run_chute
from chutes.entrypoint.fingerprint import change_fingerprint
from chutes.entrypoint.share import share_chute
from chutes.entrypoint.warmup import warmup_chute
from chutes.entrypoint.secret import create_secret
from chutes.entrypoint.startup_logs import fetch_startup_logs
from chutes.entrypoint.transfer_balance import transfer_balance
from chutes.entrypoint.confidential import ATTEST_EPILOG, instance_ssh, instance_connect
from chutes.entrypoint import vms_access
from chutes.entrypoint.jobs import jobs_app
from chutes.entrypoint.vm import vm_app
from chutes.entrypoint import vm as vm_module
from chutes.entrypoint.custody import custody_app
from chutes.entrypoint.private_storage import volumes_app, mounts_app
from chutes.entrypoint.volume import volume_app
from chutes.entrypoint.container_image import image_app
from chutes.entrypoint.doctor import client_version, doctor
from chutes.entrypoint import vms_account, vms_containers, vms_resources, vms_vms
from chutes.entrypoint import vms_docs, vms_skill
from chutes.crud import chutes_app, images_app, api_keys_app, secrets_app

# The commands a site's program client lists. Where the installation's site marker makes the site
# its default profile, every other command and the ``--profile`` option are hidden from help (they
# still work); without the marker everything is listed.
SITE_COMMANDS = {
    "vms": (
        "mcp", "skill", "docs",
        "auth", "trust", "endpoint", "ssh", "connect", "vm", "volume", "image", "container",
        "doctor", "whoami", "offers", "billing", "run", "ps", "get", "wait", "stop", "start", "rm",
        "verify", "ssh-key", "exec", "cp", "logs",
    )
}


def _site_profile():
    """The installation's default site (its site marker), or None, never raising."""
    from chutes.entrypoint import website_auth

    try:
        return website_auth.default_profile()
    except ValueError:
        return None


def _hide_profile_options(command) -> None:
    for param in getattr(command, "params", ()):
        if param.name == "profile":
            param.hidden = True
    for sub in getattr(command, "commands", {}).values():
        _hide_profile_options(sub)


def site_view(group, site) -> None:
    """Hide, in ``group`` (the root command), what a client installed for ``site`` does not use."""
    listed = SITE_COMMANDS.get(site)
    if listed is None:
        return
    for name, command in group.commands.items():
        if name not in listed:
            command.hidden = True
    _hide_profile_options(group)


class SiteGroup(TyperGroup):
    """The root command group: on a site's program client, only that site's commands are listed.
    Every command takes ``--json`` and exits with the agent contract's codes (``cli_contract``)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        site = _site_profile()
        site_view(self, site)
        if site in SITE_COMMANDS and "container" in self.commands:
            # A site's client: `run` is `container create` (the Chutes SDK's own `run` serves a
            # chute locally, which a site's client does not offer).
            run = copy.copy(self.commands["container"].commands["create"])
            run.name = "run"
            self.commands["run"] = run
        cli_contract.add_json_option(self)

    def main(self, args=None, prog_name=None, complete_var=None, standalone_mode=True, **extra):
        def invoke(arguments):
            return super(SiteGroup, self).main(
                arguments, prog_name, complete_var, standalone_mode=False, **extra
            )

        return cli_contract.run(invoke, args, standalone_mode, group=self)


# Never print local variables in a traceback: the owner-VM and volume states in a frame hold keys.
# Some typer releases the setup.py floor allows default to showing them.
app = typer.Typer(no_args_is_help=True, pretty_exceptions_show_locals=False, cls=SiteGroup)


def _show_version(asked: bool) -> None:
    if asked:
        version = client_version()
        cli_contract.result("client", None, name="chutes", version=version)
        typer.echo(f"chutes {version}")
        raise typer.Exit()


# No docstring: it would become the help's text.
@app.callback()
def _root(
    version: bool = typer.Option(False, "--version", help="Show this client's version and exit.", callback=_show_version, is_eager=True),
):
    pass


app.add_typer(auth_app, name="auth")
app.command(
    name="doctor",
    help="Check this computer for the client: Python, platform, tools, sign-in and the site.",
)(doctor)
app.add_typer(trust_app, name="trust")
app.add_typer(endpoint_app, name="endpoint")
app.command(name="export")(export_deployment)

app.command(name="register", help="Create an account with the chutes run platform!")(register)
app.command(name="login", help="Login to the chutes platform via browser-based authentication.")(
    login
)
app.command(help="Change your fingerprint!", no_args_is_help=True, name="refinger")(
    change_fingerprint
)
app.command(help="Report an invocation!", no_args_is_help=True, name="report")(report_invocation)
app.command(help="Run a chute!", no_args_is_help=True, name="run")(run_chute)
app.command(help="Deploy a chute!", no_args_is_help=True, name="deploy")(deploy_chute)
app.command(help="Build an image!", no_args_is_help=True, name="build")(build_image)
app.command(help="Share a chute!", no_args_is_help=True, name="share")(share_chute)
app.command(help="Warm up a chute!", no_args_is_help=True, name="warmup")(warmup_chute)
app.command(
    help="Fetch encrypted startup logs for a private chute.",
    no_args_is_help=True,
    name="startup-logs",
)(fetch_startup_logs)
app.command(
    help="Transfer balance to another user.", no_args_is_help=True, name="transfer-balance"
)(transfer_balance)
app.command(
    help="Verify a confidential instance using customer-approved trust inputs, then SSH into it.",
    epilog=ATTEST_EPILOG,
    no_args_is_help=False,
    name="ssh",
)(instance_ssh)
app.command(
    help="Check a container's machine and open a WireGuard tunnel to it.",
    epilog=ATTEST_EPILOG,
    no_args_is_help=False,
    name="connect",
)(instance_connect)
# A running container over this client's verified tunnel in user space (no root): container exec,
# cp and logs (vms_access), also as top-level commands.
app.command(name="exec", help="Run a command in a running container (container exec).")(
    vms_access.exec_command
)
app.command(name="cp", help="Copy files into or out of a running container (container cp).")(vms_access.cp_command)
app.command(name="logs", help="A running container's output (container logs).")(vms_access.logs_command)

# Jobs (one-off jobs + SSH/Jupyter rentals)
app.add_typer(jobs_app, name="jobs")
app.add_typer(
    vm_app, name="vm", help="Owner VMs: unlock, key backups, Stop, Start, images and data volumes."
)
app.add_typer(custody_app, name="custody")
# Container volumes on Google Cloud. ChuteFS storage volumes are `chutes chutefs-volumes`, with no
# `volumes` alias, so the two are never confused.
app.add_typer(volume_app, name="volume")
app.add_typer(
    volumes_app,
    name="chutefs-volumes",
    help="ChuteFS storage volumes, where the Chutes API enables them; container volumes are "
    "`chutes volume`.",
)
app.add_typer(mounts_app, name="mounts")
# Encrypted container images: upload, list, delete, keys, unlock.
app.add_typer(image_app, name="image")
# Container deployments: unlock the image or volume key a container waits for (owner-held keys).
from chutes.entrypoint.container_unlock import container_app  # noqa: E402

app.add_typer(container_app, name="container")

# vms.chutes.ai over its public API (/api/v1) with a vms API key: the account, offers, billing,
# containers (run, ps, get, wait, stop, start, rm, verify), owner VMs, SSH keys, images, endpoints.
app.command(name="whoami", help="The account behind the vms API key: user, scopes, access, balance.")(
    vms_account.whoami
)
app.command(name="offers", help="What can run now and its list price, cheapest first.")(vms_account.offers)
app.add_typer(vms_account.billing_app, name="billing")
app.command(name="ps", help="Your containers (container list).")(vms_containers.list_containers)
app.command(name="get", help="One container (container get).")(vms_containers.get_container)
app.command(name="wait", help="Wait until a container runs, verifies, stops or is deleted.")(
    vms_containers.wait_container
)
app.command(name="stop", help="Stop a container (container stop).")(vms_containers.stop)
app.command(name="start", help="Start a stopped container again (container start).")(vms_containers.start)
app.command(name="rm", help="Stop and remove containers (container rm).")(vms_containers.rm)
app.command(name="verify", help="Verify a running container again (container verify).")(vms_containers.verify)
vm_app.command("create")(vms_vms.create)
vm_app.command("get")(vms_vms.get)
vm_app.command("wait")(vms_vms.wait)
vm_app.command("ttl")(vms_vms.ttl)
vm_app.command("rm", help="Delete an owner VM (vm delete).")(vm_module.delete)
vms_resources.register(app, endpoint_app, image_app)
# For coding agents: the MCP server (stdio), the skill (SKILL.md) and the docs, offline.
app.command(name="mcp", help="Serve the vms tools to a coding agent over MCP on standard input and output.")(
    vms_mcp.serve
)
app.add_typer(vms_skill.skill_app, name="skill")
app.command(name="docs", help="Print the documentation as Markdown, from this client (no network).")(vms_docs.docs)

# Chutes
app.add_typer(chutes_app, name="chutes")

# Images
app.add_typer(images_app, name="images")

# API Keys
api_keys_app.command(
    help="Create an API key for the chutes run platform!",
    no_args_is_help=True,
    name="create",
)(create_api_key)
app.add_typer(api_keys_app)

# Secrets
secrets_app.command(
    help="Create a secret!",
    no_args_is_help=True,
    name="create",
)(create_secret)
app.add_typer(secrets_app)

if __name__ == "__main__":
    app()
