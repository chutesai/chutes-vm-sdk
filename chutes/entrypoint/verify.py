from abc import abstractmethod
import asyncio
import base64
from contextlib import asynccontextmanager
import os
import re
import threading
from urllib.parse import urljoin, urlparse

from loguru import logger

from chutes.entrypoint._shared import (
    encrypt_response,
    get_launch_token,
    get_launch_token_data,
    is_cpu_tee_env,
    is_td_native_env,
    is_tee_env,
    miner,
    validator_session,
)


# The claim's single-use INSTANCE_VERIFICATION nonce, held for one fetch_symmetric_key request: an
# anti-replay value the validator binds into no evidence (claim freshness is the server attestation
# window plus live workload-leaf possession).
_evidence_nonce: str | None = None
_evidence_nonce_lock = asyncio.Lock()


@asynccontextmanager
async def _use_evidence_nonce(validator_url: str):
    """Fetch a validator nonce, hold it for the block, then clear it."""
    global _evidence_nonce

    async with _evidence_nonce_lock:
        url = urljoin(validator_url, "/instances/nonce")
        async with validator_session(raise_for_status=True) as http_session:
            async with http_session.get(url) as resp:
                logger.success(
                    f"Successfully initiated attestation with validator {validator_url}."
                )
                nonce = await resp.json()

        _evidence_nonce = nonce
        try:
            yield nonce
        finally:
            _evidence_nonce = None


class GpuVerifier:
    def __init__(self, body: dict):
        self._token = get_launch_token()
        token_data = get_launch_token_data()
        self._url = token_data.get("url")
        self._symmetric_key: bytes | None = None
        self._body = body

    @classmethod
    def create(cls, body: dict) -> "GpuVerifier":
        if not (is_cpu_tee_env() or is_td_native_env()):
            raise RuntimeError("This SDK runs a chute only in a managed TEE launch")
        return TeeGpuVerifier(body)

    async def verify(self):
        await self.fetch_symmetric_key()
        return await self.finalize_verification()

    @abstractmethod
    async def fetch_symmetric_key(self) -> bytes: ...

    @abstractmethod
    async def finalize_verification(self) -> dict: ...


class TeeGpuVerifier(GpuVerifier):
    @property
    def validator_url(self) -> str:
        parsed = urlparse(self._url)
        return f"{parsed.scheme}://{parsed.netloc}"

    @property
    def deployment_id(self) -> str:
        # Before verification there is no installed launch context. This is only
        # the config identity already authenticated by the one-use launch token.
        config_id = get_launch_token_data().get("sub")
        if not isinstance(config_id, str) or not config_id:
            raise RuntimeError("TEE launch config identity is missing")
        return config_id

    async def fetch_symmetric_key(self):
        """
        Obtain a validator nonce and claim this launch with the delegated credential.
        The validator checks current guest attestation and the exact GPU lease, then
        returns the symmetric key. Finalization completes the same launch claim.
        """
        token = self._token

        gpus = await self.gather_gpus()
        # A trailing "/" before urljoin appends /tee instead of replacing the path (RFC 3986).
        url = urljoin(self._url + "/", "tee")

        async with _use_evidence_nonce(self.validator_url) as _nonce:
            async with validator_session(raise_for_status=True) as session:
                headers = {"Authorization": token, "X-Chutes-Nonce": _nonce}
                _body = self._body.copy()
                _body["deployment_id"] = self.deployment_id
                _body["gpus"] = gpus
                logger.info(f"Requesting verification from validator: {url}")
                async with session.post(url, headers=headers, json=_body) as resp:
                    data = await resp.json()
                    self._symmetric_key = bytes.fromhex(data["symmetric_key"])
                    self._validator_pubkey = (
                        data["validator_pubkey"] if "validator_pubkey" in data else None
                    )
                    logger.success("Successfully received symmetric key from validator")

    async def finalize_verification(self):
        """
        Complete the launch claim and return the validator's answer, with its public key when
        the claim returned one.
        """
        if not self._symmetric_key:
            raise RuntimeError("Symmetric key must be fetched before finalizing verification.")

        token = self._token
        url = urljoin(self._url + "/", "tee")

        async with validator_session(raise_for_status=False) as session:
            logger.info("Sending final verification request.")

            async with session.put(
                url,
                headers={"Authorization": token},
                json={},
                raise_for_status=False,
            ) as resp:
                if resp.ok:
                    logger.success("Successfully completed final verification!")
                    response = await resp.json()
                    if self._validator_pubkey:
                        response["validator_pubkey"] = self._validator_pubkey
                    return response
                else:
                    detail = await resp.text(encoding="utf-8", errors="replace")
                    logger.error(
                        f"Final verification failed: {resp.reason} ({resp.status}) {detail}"
                    )
                    resp.raise_for_status()

    async def gather_gpus(self):
        gpu_ids = os.environ.get("CHUTES_NVIDIA_DEVICES")
        if not gpu_ids:
            # A CPU TEE launch has no GPUs to enumerate.
            logger.info("No GPUs assigned to this instance; skipping GPU enumeration.")
            return []
        if not is_td_native_env():
            raise RuntimeError("GPU launch requires a managed TEE launch identity")
        # The guest agent sets exactly this launch's CDI GPU UUIDs (at most 64); they are claims,
        # not evidence: the validator still checks the attested lease.
        if len(gpu_ids) > 64 * 41 - 1:
            raise RuntimeError("Invalid assigned GPU UUID list")
        devices = gpu_ids.split(",")
        if (
            len(devices) > 64
            or len(devices) != len(set(devices))
            or any(
                re.fullmatch(
                    r"GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    device,
                ) is None
                for device in devices
            )
        ):
            raise RuntimeError("Invalid assigned GPU UUID list")
        return [{"uuid": device} for device in devices]

