import os
import asyncio
import aiohttp
import sys
from loguru import logger
import typer
from typing import Any, Optional
from chutes.chute.base import Chute
from chutes.config import get_config
from chutes.entrypoint._shared import load_chute, upload_logo
from chutes.image import ComputeType, Image
from chutes.util.api import api_session
from chutes.util.auth import sign_request
from chutes.chute import ChutePack
from chutes._version import version as current_version
from chutes.deployment import serialize_deployment


async def _deploy(
    ref_str: str,
    module: Any,
    chute: Chute,
    public: bool = False,
    logo_id: str = None,
    accept_fee: bool = False,
    isolated_netuid: Optional[int] = None,
):
    """Deploy the chute. With ``isolated_netuid`` it is isolated for that subnet (permanent); a
    non-200 answer, or a 200 that does not echo the netuid, exits 1."""
    isolation = (
        f" ISOLATED for subnet netuid {isolated_netuid} (permanent: never changed or removed,"
        " also not by deleting and re-creating the chute)"
        if isolated_netuid is not None
        else ""
    )
    confirm = input(
        f"\033[1m\033[4mYou are about to upload {module.__file__} and deploy {chute.name}{isolation}, confirm? (y/n) \033[0m"
    )
    if confirm.lower().strip() != "y":
        logger.error("Aborting!")
        sys.exit(1)

    with open(module.__file__, "r") as infile:
        code = infile.read()
    config = get_config()
    request_body = serialize_deployment(
        chute, code=code, filename=os.path.basename(module.__file__),
        ref_str=ref_str, public=public, logo_id=logo_id,
    )
    if isolated_netuid is not None:
        request_body["isolated_netuid"] = isolated_netuid

    headers, request_string = sign_request(request_body)
    headers["X-Chutes-Version"] = current_version
    async with api_session(config) as session:
        async with session.post(
            "/chutes/",
            data=request_string,
            headers=headers,
            params={"accept_fee": str(accept_fee or False).lower()},
            timeout=aiohttp.ClientTimeout(total=None),
        ) as response:
            data = await response.json()
            if isolated_netuid is not None and response.status != 200:
                detail = data.get("detail") if isinstance(data, dict) else None
                logger.error(f"{detail or await response.text()}")
                sys.exit(1)
            if response.status in (409, 401, 402):
                logger.error(f"{data['detail']}")
            elif response.status != 200:
                logger.error(f"Unexpected error deploying chute: {await response.text()}")
            else:
                if isolated_netuid is not None and data.get("isolated_netuid") != isolated_netuid:
                    logger.error(
                        f"The API did not record this chute's isolation: chute {chute.name} is NOT "
                        f"isolated (requested netuid {isolated_netuid}, recorded "
                        f"{data.get('isolated_netuid')!r}). Do not use it as an isolated chute."
                    )
                    sys.exit(1)
                chute_id = data["chute_id"]
                logger.success(
                    f"Successfully deployed chute {chute.name} {chute_id=} version={data['version']}; it takes invocations once an instance is running."
                )


async def _image_available(
    image: str | Image, public: bool, compute_type: ComputeType = "gpu"
) -> bool:
    """
    Check if an image exists and is built/published in the registry.
    """
    config = get_config()
    image_id = image if isinstance(image, str) else image.uid_for(compute_type)
    logger.debug(f"Checking if image_id={image_id} is available...")
    headers, _ = sign_request(purpose="images")
    async with api_session(config) as session:
        async with session.get(
            f"/images/{image_id}",
            headers=headers,
        ) as response:
            if response.status == 200:
                data = await response.json()
                if data.get("status") == "built and pushed":
                    if public and not data.get("public"):
                        logger.error("Unable to create public chutes from non-public images")
                        return False
                    return True
    return False


async def _can_deploy_public() -> bool:
    config = get_config()
    logger.debug("Checking if user can deploy public chutes...")
    headers, _ = sign_request(purpose="me")
    async with api_session(config) as session:
        async with session.get(
            "/users/me",
            headers=headers,
        ) as response:
            response.raise_for_status()
            raw_data = await response.json()
            permissions_bitmask = raw_data.get("permissions_bitmask", 0)
            if permissions_bitmask & (
                1 << 11
            ) == 1 << 11 or "Allow deploying models publicly." in raw_data.get("permissions", []):
                return True
    return False


def deploy_chute(
    chute_ref_str: str = typer.Argument(
        ...,
        help="The chute to deploy, as MODULE:NAME.",
    ),
    config_path: str = typer.Option(
        None, help="Custom path to the chutes config (credentials, API URL, etc.)"
    ),
    logo: str = typer.Option(
        None,
        help="Optional path to a logo to use for the chute",
    ),
    debug: bool = typer.Option(False, help="enable debug logging"),
    public: bool = typer.Option(False, help="mark an image as public/available to anyone"),
    accept_fee: bool = typer.Option(
        False,
        help="flag indicating you acknowledge the deployment fee and accept being charged accordingly upon deployment",
    ),
    isolated_netuid: Optional[int] = typer.Option(
        None,
        min=1,
        max=65535,
        help="isolate the chute for this integrated subnet's netuid: only that subnet's role holders may invoke it, use its e2e path or create jobs on it; permanent (also across deletion), private and without external egress",
    ),
):

    async def _deploy_chute():
        nonlocal config_path, debug, public, chute_ref_str, logo, accept_fee
        module, chute = load_chute(chute_ref_str, config_path=config_path, debug=debug)

        chute = chute.chute if isinstance(chute, ChutePack) else chute

        # The image must be built and pushed before a chute can use it.
        compute_type = chute.node_selector.compute_type
        if not await _image_available(chute.image, public, compute_type):
            image_id = (
                chute.image
                if isinstance(chute.image, str)
                else chute.image.uid_for(compute_type)
            )
            logger.error(f"Image '{image_id}' is not available: it must exist and be built and pushed.")
            sys.exit(1)

        if public and not await _can_deploy_public():
            logger.error(
                "Public chutes require the permission to deploy publicly; create the chute as private and use the `chutes share ...` command to share it with others."
            )
            sys.exit(1)

        logo_id = None
        if logo:
            logo_id = await upload_logo(logo)

        return await _deploy(
            chute_ref_str,
            module,
            chute,
            public=public,
            logo_id=logo_id,
            accept_fee=accept_fee,
            isolated_netuid=isolated_netuid,
        )

    return asyncio.run(_deploy_chute())
