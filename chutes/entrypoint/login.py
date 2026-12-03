"""
Login to the chutes website via hotkey signature.
"""

import asyncio
import glob
import json
import os
import re
import sys
import webbrowser
from pathlib import Path
from urllib.parse import urlencode

import aiohttp
import typer
from loguru import logger
from rich import print as rprint
from bittensor_wallet import Keypair

from chutes.config import get_config, get_generic_config
from chutes.exception import NotConfigured, AuthenticationRequired
from chutes.util.api import api_session

# The validator's login nonce is ``str(uuid.uuid4())``. Nothing else this client signs with the
# hotkey has this shape: every request signature is a ``:``-separated message (chutes.util.auth).
_LOGIN_NONCE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _is_login_nonce(nonce) -> bool:
    """Whether ``nonce`` is a canonical lower-case UUID string: ``chutes login`` signs nothing
    else, so whoever answers for the server does not choose what the hotkey signs."""
    return isinstance(nonce, str) and _LOGIN_NONCE.fullmatch(nonce) is not None


def login(
    wallets_path: str = typer.Option(
        os.path.join(Path.home(), ".bittensor", "wallets"),
        help="path to the bittensor wallets directory (only used with --wallet)",
    ),
    wallet: str | None = typer.Option(
        None, help="name of the wallet to use (overrides chutes config)"
    ),
    hotkey: str | None = typer.Option(
        None, help="hotkey to use for signing (overrides chutes config)"
    ),
    browser: bool = typer.Option(
        True, help="automatically open the login URL in your default browser"
    ),
):
    """Log in with the hotkey of your chutes config, or of another wallet (--wallet, --hotkey)."""

    async def _login():
        nonlocal wallet, hotkey
        ss58 = None
        keypair = None
        base_url = None
        api_config = None

        # API routing/TLS always comes from the Chutes config when available. An explicit wallet
        # overrides only the signing identity, not the configured validator or private CA.
        try:
            config = get_config()
            api_config = config
            base_url = config.generic.api_base_url.rstrip("/")
            if wallet is None:
                if config.auth.hotkey_seed and config.auth.hotkey_ss58address:
                    ss58 = config.auth.hotkey_ss58address
                    keypair = Keypair.create_from_seed(config.auth.hotkey_seed)
                    rprint(f"[dim]Using hotkey from chutes config: {ss58}[/dim]")
        except (NotConfigured, AuthenticationRequired):
            pass

        if base_url is None:
            api_config = get_generic_config()
            base_url = api_config.api_base_url.rstrip("/")

        if keypair is None:
            if not wallet:
                available_wallets = sorted(
                    [
                        os.path.basename(item)
                        for item in glob.glob(os.path.join(wallets_path, "*"))
                        if os.path.isdir(item)
                    ]
                )
                if len(available_wallets) == 0:
                    logger.error("No wallets found in the wallets path!")
                    sys.exit(1)
                rprint("Wallets available:")
                for idx in range(len(available_wallets)):
                    rprint(f"[{idx:2d}] {available_wallets[idx]}")
                choice = input("Enter your choice (number, not name): ")
                if not choice.isdigit() or not 0 <= int(choice) < len(available_wallets):
                    logger.error("Bad choice!")
                    sys.exit(1)
                wallet = available_wallets[int(choice)]
            else:
                if not os.path.isdir(wallet_path := os.path.join(wallets_path, wallet)):
                    logger.error(f"No wallet found: {wallet_path}")
                    sys.exit(1)

            if not hotkey:
                available_hotkeys = sorted(
                    [
                        os.path.basename(item)
                        for item in glob.glob(os.path.join(wallets_path, wallet, "hotkeys", "*"))
                        if os.path.isfile(item)
                    ]
                )
                rprint(f"Hotkeys available for {wallet}:")
                for idx in range(len(available_hotkeys)):
                    rprint(f"[{idx:2d}] {available_hotkeys[idx]}")
                choice = input("Enter your choice (number, not name): ")
                if not choice.isdigit() or not 0 <= int(choice) < len(available_hotkeys):
                    logger.error("Bad choice!")
                    sys.exit(1)
                hotkey = available_hotkeys[int(choice)]

            hotkey_path = os.path.join(wallets_path, wallet, "hotkeys", hotkey)
            if not os.path.isfile(hotkey_path):
                logger.error(f"No hotkey found: {hotkey_path}")
                sys.exit(1)

            with open(hotkey_path) as infile:
                hotkey_data = json.load(infile)
            ss58 = hotkey_data["ss58Address"]
            secret_seed = hotkey_data["secretSeed"].replace("0x", "")
            keypair = Keypair.create_from_seed(secret_seed)

        rprint("\n[bold]Fetching login nonce...[/bold]")
        try:
            async with api_session(
                api_config,
                base_url=base_url,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as session:
                async with session.get("/idp/cli_login/nonce") as response:
                    response.raise_for_status()
                    data = await response.json()
                    nonce = data["nonce"]
        except aiohttp.ClientError as e:
            logger.error(f"Failed to get nonce from IDP: {e}")
            sys.exit(1)

        if not _is_login_nonce(nonce):
            logger.error(
                "The server's login nonce is not a lower-case UUID; refusing to sign it with "
                "the hotkey."
            )
            sys.exit(1)
        signature = keypair.sign(nonce.encode()).hex()

        params = urlencode(
            {
                "hotkey": ss58,
                "signature": signature,
                "nonce": nonce,
            }
        )
        login_url = f"{base_url}/idp/cli_login?{params}"

        if browser:
            rprint("\n[bold green]Opening browser for login...[/bold green]")
            webbrowser.open(login_url)
            rprint("[dim]If the browser didn't open, use the URL below:[/dim]")

        rprint("\n[bold]Login URL:[/bold]")
        rprint(f"[cyan]{login_url}[/cyan]\n")

    asyncio.run(_login())
