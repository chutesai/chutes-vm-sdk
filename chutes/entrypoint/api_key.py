import asyncio
from enum import Enum
import os
import sys
import json
import typer
from rich import print_json
from loguru import logger
from chutes.util.auth import sign_request
from chutes.util.api import api_session
from chutes.config import get_config


class Action(Enum):
    read = "read"
    write = "write"
    delete = "delete"
    invoke = "invoke"


def _build_scopes(
    *,
    images: bool,
    chutes: bool,
    storage: bool,
    image_ids: list[str] | None,
    chute_ids: list[str] | None,
    storage_volume_ids: list[str] | None,
    action: Action | None,
) -> list[dict]:
    scopes = []
    selected_action = action.value if action else None
    for object_type, ids, full_access in (
        ("images", image_ids, images),
        ("chutes", chute_ids, chutes),
        ("storage", storage_volume_ids, storage),
    ):
        if full_access:
            scopes.append({"object_type": object_type, "action": selected_action})
        elif ids:
            scopes.extend(
                {
                    "object_type": object_type,
                    "object_id": object_id,
                    "action": selected_action,
                }
                for object_id in ids
            )
    if action == Action.invoke and not chutes and not chute_ids:
        scopes.append({"action": action.value, "object_type": "chutes"})
    return scopes


def create_api_key(
    name: str = typer.Option(..., help="Name to assign to the API key"),
    config_path: str = typer.Option(
        None, help="Custom path to the chutes config (credentials, API URL, etc.)"
    ),
    admin: bool = typer.Option(False, help="Allow any action for this API key"),
    images: bool = typer.Option(False, help="Allow full access to images"),
    chutes: bool = typer.Option(False, help="Allow full access to chutes"),
    storage: bool = typer.Option(False, help="Allow access to all ChuteFS volumes"),
    image_ids: list[str] = typer.Option(
        None, help="Allow access to one or more specific images"
    ),
    chute_ids: list[str] = typer.Option(
        None, help="Allow access to one or more specific chutes"
    ),
    storage_volume_ids: list[str] = typer.Option(
        None, help="Allow access to one or more specific ChuteFS volume IDs"
    ),
    action: Action = typer.Option(
        default=None,
        help="Specify the verb to apply to all scopes",
        prompt=False,
        case_sensitive=False,
        show_choices=True,
    ),
    json_input: str = typer.Option(
        None, help="Provide a raw scopes document as JSON, for more advanced usage"
    ),
):
    async def _create_api_key():
        config = get_config()
        if config_path:
            os.environ["CHUTES_CONFIG_PATH"] = config_path

        payload = {
            "name": name,
            "admin": admin,
        }
        if not admin:
            payload["scopes"] = []
            if json_input:
                try:
                    payload["scopes"] = json.loads(json_input)["scopes"]
                except json.JSONDecodeError:
                    logger.error("Invalid scopes JSON provided!")
                    sys.exit(1)
            else:
                payload["scopes"] = _build_scopes(
                    images=images,
                    chutes=chutes,
                    storage=storage,
                    image_ids=image_ids,
                    chute_ids=chute_ids,
                    storage_volume_ids=storage_volume_ids,
                    action=action,
                )


        headers, payload_string = sign_request(payload)

        logger.debug(
            f"Sending payload: {payload_string} with headers: {headers}. Signing "
        )

        async def send_request():
            async with api_session(config) as session:
                async with session.post(
                    "/api_keys/",
                    data=payload_string,
                    headers=headers,
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        logger.success("API key created successfully")
                        print_json(data=data)
                        print(
                            f'\nTo use the key, add "Authorization: Basic {data["secret_key"]}" to your headers!\n'
                        )
                    else:
                        error_message = await response.text()
                        logger.error(f"Failed to create API key: {error_message}")

        await send_request()

    asyncio.run(_create_api_key())
