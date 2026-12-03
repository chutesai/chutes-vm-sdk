"""
Register on the chutes run platform.
"""

import asyncio
import os
import sys
import json
import glob
import time
import aiohttp
from loguru import logger
from pathlib import Path
from bittensor_wallet import Keypair
import typer
from chutes.config import get_generic_config
from rich import print as rprint
from chutes.constants import HOTKEY_HEADER, NONCE_HEADER, SIGNATURE_HEADER
from chutes.util.api import api_session
from chutes.util.auth import get_signing_message
from chutes.util.user import validate_the_username
from chutes.config import CONFIG_PATH


async def _ping_api(generic_config):
    base_url = generic_config.api_base_url
    logger.info(f"Pinging API at {base_url}")
    try:
        async with api_session(
            generic_config,
            timeout=aiohttp.ClientTimeout(total=12),
        ) as session:
            async with session.get("/ping") as response:
                response.raise_for_status()
                return response.status == 200
    except Exception as e:
        logger.error(
            f"Failed to connect to the API at url {base_url}: {e}. Env var 'CHUTES_API_URL' is {os.getenv('CHUTES_API_URL')}."
        )
        return False


def _save_config(path: str, text: str) -> None:
    """Write config.ini, which holds the hotkey seed, 0600 in a 0700 directory whatever the umask.

    An existing file is narrowed to 0600 before the seed is written; a system without POSIX modes
    (no ``os.fchmod``, or a refusal) does not stop the save.
    """
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as outfile:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(descriptor, 0o600)
            except OSError as exc:
                logger.warning(
                    f"Could not restrict {path} to its owner ({exc}); it holds your hotkey seed."
                )
        outfile.write(text)


def register(
    config_path: str = typer.Option(
        None, help="Custom path to the chutes config (credentials, API URL, etc.)"
    ),
    username: str = typer.Option(None, help="username"),
    wallets_path: str = typer.Option(
        os.path.join(Path.home(), ".bittensor", "wallets"),
        help="path to the bittensor wallets directory",
    ),
    wallet: str | None = typer.Option(None, help="name of the wallet to use"),
    hotkey: str | None = typer.Option(None, help="hotkey to register with"),
):

    async def _register():
        nonlocal username, wallet, hotkey
        if config_path:
            os.environ["CHUTES_CONFIG_PATH"] = config_path
        os.environ["CHUTES_ALLOW_MISSING"] = "true"
        generic_config = get_generic_config()

        if not await _ping_api(generic_config):
            sys.exit(1)

        if not username:
            username = input("Enter desired username: ").strip()
            if not validate_the_username(username):
                logger.error("Bad choice!")
                sys.exit(1)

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
        if not os.path.isfile(hotkey_path := os.path.join(wallets_path, wallet, "hotkeys", hotkey)):
            logger.error(f"No hotkey found: {hotkey_path}")
            sys.exit(1)

        token = "replaceme"
        registration_url = generic_config.api_base_url.rstrip("/") + "/users/register"
        if generic_config.api_base_url.startswith("https://api.chutes.ai"):
            registration_url = "https://rtok.chutes.ai/users/register"
            token_url = "https://rtok.chutes.ai/users/registration_token"
            rprint("\n" + "=" * 80)
            rprint("[bold yellow]Registration Token Required[/bold yellow]")
            rprint("Please visit the following URL to get your registration token:")
            rprint(f"[bold cyan]{token_url}[/bold cyan]")
            rprint("=" * 80 + "\n")
            token = input("Paste your registration token here: ").strip()
            if not token:
                logger.error("No token provided. Registration cancelled.")
                sys.exit(1)

        rprint(
            f"\nAttempting to register the user {username} with the wallet located at {os.path.join(wallets_path, wallet, 'hotkeys', hotkey)}.\n"
        )

        with open(hotkey_path) as infile:
            hotkey_data = json.load(infile)
        with open(os.path.join(wallets_path, wallet, "coldkeypub.txt")) as infile:
            coldkey_pub_data = json.load(infile)
        ss58 = hotkey_data["ss58Address"]
        secret_seed = hotkey_data["secretSeed"].replace("0x", "")
        coldkey_ss58 = coldkey_pub_data["ss58Address"]
        payload = json.dumps(
            {
                "username": username,
                "coldkey": coldkey_ss58,
            }
        )
        keypair = Keypair.create_from_seed(secret_seed)
        headers = {
            "Content-Type": "application/json",
            HOTKEY_HEADER: ss58,
            NONCE_HEADER: str(int(time.time())),
        }
        sig_str = get_signing_message(ss58, headers[NONCE_HEADER], payload)
        headers[SIGNATURE_HEADER] = keypair.sign(sig_str.encode()).hex()
        logger.debug(
            f"Sending payload: {payload} with headers: {headers}. Signing message was: {sig_str}"
        )
        session_kwargs = {}
        if registration_url.startswith("https://rtok.chutes.ai/"):
            session_kwargs["ssl_context"] = None
        async with api_session(
            generic_config,
            base_url=None,
            connector_kwargs={
                "family": 0,
                "happy_eyeballs_delay": 0.750,
                "interleave": 1,
                "ttl_dns_cache": 300,
                "keepalive_timeout": 30,
                "force_close": False,
            },
            **session_kwargs,
        ) as session:
            async with session.post(
                f"{registration_url}?token={token}",
                data=payload,
                headers=headers,
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    logger.success(
                        f"User created successfully: user_id={data['user_id']}, updated config.ini:"
                    )
                    updated_config = "\n".join(
                        [
                            "[api]",
                            f"base_url = {generic_config.api_base_url}",
                            "",
                            "[auth]",
                            f"username = {username}",
                            f"user_id = {data['user_id']}",
                            f"hotkey_seed = {secret_seed}",
                            f"hotkey_name = {hotkey}",
                            f"hotkey_ss58address = {ss58}",
                            "",
                            "[payment]",
                            f"address = {data['payment_address']}",
                        ]
                    )
                    print(updated_config + "\n\n")
                    save = input(f"Save to {CONFIG_PATH} (y/n): ")
                    if save.strip().lower() == "y":
                        _save_config(CONFIG_PATH, updated_config + "\n")

                    logger.success(
                        "\n".join(
                            [
                                "\n",
                                "*" * 80,
                                f"Successfully registered username={data['username']}, with fingerprint {data['fingerprint']}",
                                "Keep the fingerprint safe as this is account login credentials - do not lose or share it!",
                                f"  To add balance for your account, send tao to: {data['payment_address']}",
                                "*" * 80,
                            ]
                        )
                    )
                else:
                    logger.error(await response.json())

    asyncio.run(_register())
