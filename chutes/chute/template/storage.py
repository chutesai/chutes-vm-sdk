"""Storage chute templates that front a ChuteFS confidential volume.

The put/get/list/delete cords use the ChuteFS client (chutes.util.chutefs.ChuteFSClient). Object
bytes go directly to the attested storage trust domains (TDs) over TLS pinned to the attested
certificates the validator vouches for; the validator coordinates placement, replicas, byte
accounting and key custody.

Cord paths are fixed literals (the cord PATH_RE forbids `{}` parameters), so the object key or
prefix is always carried in the POST body. Storage is a CPU workload, so these chutes run
without GPUs.
"""

import base64
import binascii
import os
import tempfile
from typing import Callable, Optional, Union

from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from chutes.chute import Chute, ChutePack, NodeSelector
from chutes.image import Image

MAX_INLINE_PUT_BYTES = 16 * 1024 * 1024
MAX_INLINE_PUT_B64_CHARS = ((MAX_INLINE_PUT_BYTES + 2) // 3) * 4


class PutInput(BaseModel):
    key: str = Field(..., min_length=1, max_length=1024)
    data_b64: str = Field(
        ...,
        max_length=MAX_INLINE_PUT_B64_CHARS,
        description=(
            "Base64-encoded object bytes. Inline storage cords are capped at 16 MiB; "
            "use ChuteFSClient.put_file for larger objects."
        ),
    )


class KeyInput(BaseModel):
    key: str = Field(..., min_length=1, max_length=1024)


class ListInput(BaseModel):
    prefix: Optional[str] = Field(None, max_length=1024)


class StorageChute(ChutePack):
    put: Callable
    get: Callable
    list_objects: Callable
    delete: Callable


def build_storage_chute(
    username: str,
    name: str,
    volume_id: str,
    image: Union[str, Image],
    node_selector: Optional[NodeSelector] = None,
    tagline: str = "",
    readme: str = "",
    concurrency: int = 8,
    version: Optional[str] = None,
    max_instances: int = 1,
    shutdown_after_seconds: int = 300,
    tee: bool = True,
):
    """Build a chute that fronts a ChuteFS confidential volume with put/get/list/delete cords."""
    chute = Chute(
        username=username,
        name=name,
        tagline=tagline,
        readme=readme,
        image=image,
        # Storage front-end is a CPU (GPU-less) workload; a CPU node selector forces gpu_count=0.
        node_selector=node_selector
        or NodeSelector(compute_type="cpu", cpu_cores=2, ram_gb=4),
        standard_template="storage",
        concurrency=concurrency,
        shutdown_after_seconds=shutdown_after_seconds,
        max_instances=max_instances,
        tee=tee,
        # The storage front-end must reach the attested storage TDs (placement/locate peers) + the
        # validator, so it needs outbound egress (default-denied otherwise).
        allow_external_egress=True,
    )

    @chute.on_startup()
    async def _init_client(self):
        import os

        from chutes.util.chutefs import ChuteFSClient

        # A deployed chute has no ~/.chutes hotkey seed, so it authenticates to the validator with a
        # scoped Chutes API key injected into the chute env (CHUTES_API_KEY). Fail fast with an
        # actionable message rather than letting every storage call fail with 401 later.
        if not os.environ.get("CHUTES_API_KEY"):
            raise RuntimeError(
                "ChuteFS storage chute requires CHUTES_API_KEY in the chute environment "
                "(a scoped Chutes API key with storage access)."
            )
        self.chutefs = ChuteFSClient()
        self.volume_id = volume_id

    @chute.cord(
        public_api_path="/put", method="POST", input_schema=PutInput, pass_chute=True
    )
    async def put(self, params: PutInput) -> dict:
        try:
            data = base64.b64decode(params.data_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("data_b64 is not valid base64") from exc
        if len(data) > MAX_INLINE_PUT_BYTES:
            raise ValueError("inline storage put exceeds 16 MiB")
        return await self.chutefs.put(self.volume_id, params.key, data)

    @chute.cord(
        public_api_path="/get", method="POST", input_schema=KeyInput, pass_chute=True
    )
    async def get(self, params: KeyInput) -> FileResponse:
        file_descriptor, path = tempfile.mkstemp(prefix="chutefs-get-", dir="/tmp")
        os.close(file_descriptor)
        try:
            await self.chutefs.get_to_file(self.volume_id, params.key, path)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return FileResponse(
            path,
            media_type="application/octet-stream",
            background=BackgroundTask(os.unlink, path),
        )

    @chute.cord(
        public_api_path="/list", method="POST", input_schema=ListInput, pass_chute=True
    )
    async def list_objects(self, params: ListInput) -> dict:
        return {
            "objects": await self.chutefs.list(self.volume_id, prefix=params.prefix)
        }

    @chute.cord(
        public_api_path="/delete", method="POST", input_schema=KeyInput, pass_chute=True
    )
    async def delete(self, params: KeyInput) -> dict:
        return await self.chutefs.delete(self.volume_id, params.key)

    return StorageChute(
        chute=chute,
        put=put,
        get=get,
        list_objects=list_objects,
        delete=delete,
    )


def build_default_storage_chute(
    username: str,
    name: str,
    image: Union[str, Image],
    node_selector: Optional[NodeSelector] = None,
    tagline: str = "",
    readme: str = "",
    concurrency: int = 8,
    version: Optional[str] = None,
    max_instances: int = 1,
    shutdown_after_seconds: int = 300,
    tee: bool = True,
):
    """Build a storage chute using only its verified launch-bound default volume."""
    chute = Chute(
        username=username,
        name=name,
        tagline=tagline,
        readme=readme,
        image=image,
        node_selector=node_selector
        or NodeSelector(compute_type="cpu", cpu_cores=2, ram_gb=4),
        standard_template="storage",
        concurrency=concurrency,
        shutdown_after_seconds=shutdown_after_seconds,
        max_instances=max_instances,
        tee=tee,
        allow_external_egress=True,
    )

    @chute.on_startup()
    async def _init_client(self):
        from chutes.util.chutefs import ChuteFSClient

        self.chutefs = ChuteFSClient.from_launch()
        self.default_volume = await self.chutefs.default_volume()

    @chute.cord(
        public_api_path="/put", method="POST", input_schema=PutInput, pass_chute=True
    )
    async def put(self, params: PutInput) -> dict:
        try:
            data = base64.b64decode(params.data_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("data_b64 is not valid base64") from exc
        if len(data) > MAX_INLINE_PUT_BYTES:
            raise ValueError("inline storage put exceeds 16 MiB")
        return await self.default_volume.put(params.key, data)

    @chute.cord(
        public_api_path="/get", method="POST", input_schema=KeyInput, pass_chute=True
    )
    async def get(self, params: KeyInput) -> FileResponse:
        file_descriptor, path = tempfile.mkstemp(
            prefix="chutefs-get-", dir=tempfile.gettempdir()
        )
        os.close(file_descriptor)
        try:
            await self.default_volume.get_to_file(params.key, path)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return FileResponse(
            path,
            media_type="application/octet-stream",
            background=BackgroundTask(os.unlink, path),
        )

    @chute.cord(
        public_api_path="/list", method="POST", input_schema=ListInput, pass_chute=True
    )
    async def list_objects(self, params: ListInput) -> dict:
        return {"objects": await self.default_volume.list(prefix=params.prefix)}

    @chute.cord(
        public_api_path="/delete", method="POST", input_schema=KeyInput, pass_chute=True
    )
    async def delete(self, params: KeyInput) -> dict:
        return await self.default_volume.delete(params.key)

    return StorageChute(
        chute=chute,
        put=put,
        get=get,
        list_objects=list_objects,
        delete=delete,
    )
