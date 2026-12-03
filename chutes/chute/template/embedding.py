import asyncio
import os
import json
import sys
import uuid
import shlex
import aiohttp
import subprocess
from loguru import logger
from pydantic import BaseModel
from typing import Dict, Callable, List, Optional, Literal
from chutes.image import Image
from chutes.image.standard.vllm import VLLM
from chutes.chute import Chute, ChutePack, NodeSelector
from chutes.chute.template.helpers import (
    set_default_cache_dirs,
    set_nccl_flags,
    monitor_engine,
    generate_mtls_certs,
    build_client_ssl_context,
    build_wrong_client_ssl_context,
    validate_mtls,
    force_exit,
    mtls_enabled,
    set_encrypted_env_var,
    parse_engine_args,
    engine_option_present,
)

os.environ["VLLM_WORKER_MULTIPROC_METHOD"] = "spawn"


def get_optimal_pooling_type(model_name: str) -> str:
    model_lower = model_name.lower()
    if "e5-" in model_lower or "multilingual-e5" in model_lower:
        return "MEAN"
    elif "bge-" in model_lower:
        return "CLS"
    elif "gte-" in model_lower:
        return "LAST"
    elif "sentence-t5" in model_lower or "st5" in model_lower:
        return "MEAN"
    elif "jina-embeddings" in model_lower:
        return "MEAN"
    elif "qwen" in model_lower and "embedding" in model_lower:
        return "LAST"
    else:
        return "MEAN"


class EmbeddingUsage(BaseModel):
    prompt_tokens: int
    total_tokens: int
    completion_tokens: Optional[int] = 0
    prompt_tokens_details: Optional[Dict] = None


class EmbeddingData(BaseModel):
    index: int
    object: str = "embedding"
    embedding: List[float]


class EmbeddingRequest(BaseModel):
    model: str
    input: str | List[str]
    encoding_format: Optional[Literal["float", "base64"]] = "float"
    dimensions: Optional[int] = None
    user: Optional[str] = None
    truncate_prompt_tokens: Optional[int] = None


class EmbeddingResponse(BaseModel):
    id: str
    object: str = "list"
    data: List[EmbeddingData]
    model: str
    usage: EmbeddingUsage


class MinifiedEmbeddingRequest(BaseModel):
    input: str | List[str]
    model: Optional[str] = None


class EmbeddingChutePack(ChutePack):
    embed: Callable


def build_embedding_chute(
    username: str,
    model_name: str,
    node_selector: NodeSelector,
    image: str | Image = VLLM,
    tagline: str = "",
    readme: str = "",
    concurrency: int = 32,
    engine_args: str = None,
    revision: str = None,
    max_instances: int = 1,
    scaling_threshold: float = 0.75,
    shutdown_after_seconds: int = 300,
    pooling_type: str = "auto",
    max_embed_len: int = 3072000,
    enable_chunked_processing: bool = True,
    allow_external_egress: bool = False,
    tee: bool = True,
):
    parsed_engine_args = parse_engine_args(engine_args)
    if engine_option_present(parsed_engine_args, "--revision"):
        raise ValueError(
            "Revision is a top-level argument to build_embedding_chute, not an engine argument."
        )

    if not revision:
        from chutes.chute.template.helpers import get_current_hf_commit

        suggested_commit = None
        try:
            suggested_commit = get_current_hf_commit(model_name)
        except Exception:
            pass
        suggestion = (
            "Unable to fetch the current refs/heads/main commit from HF, please check the model name."
            if not suggested_commit
            else f"The current refs/heads/main commit is: {suggested_commit}"
        )
        raise ValueError(
            f"You must specify revision= to properly lock a model to a given huggingface revision. {suggestion}"
        )

    if pooling_type == "auto":
        pooling_type = get_optimal_pooling_type(model_name)
        logger.info(
            f"🔍 Auto-detected pooling type: {pooling_type} for model {model_name}"
        )

    chute = Chute(
        username=username,
        name=model_name,
        tagline=tagline,
        readme=readme,
        image=image,
        node_selector=node_selector,
        concurrency=concurrency,
        standard_template="embedding",
        revision=revision,
        shutdown_after_seconds=shutdown_after_seconds,
        max_instances=max_instances,
        scaling_threshold=scaling_threshold,
        allow_external_egress=allow_external_egress,
        tee=tee,
    )

    @chute.on_startup()
    async def initialize_vllm_embedding(self):
        import torch
        import multiprocessing
        from chutes.util.hf import verified_model_download

        if enable_chunked_processing:
            os.environ["VLLM_ENABLE_CHUNKED_PROCESSING"] = "true"

        download_path = await verified_model_download(
            model_name,
            self.revision,
        )
        verified_commit = os.path.basename(os.path.normpath(download_path))

        set_default_cache_dirs(download_path)

        torch.cuda.empty_cache()
        torch.cuda.init()
        torch.cuda.set_device(0)
        multiprocessing.set_start_method("spawn", force=True)

        gpu_count = int(os.getenv("CUDA_DEVICE_COUNT", str(torch.cuda.device_count())))
        gpu_model = torch.cuda.get_device_name(0)
        set_nccl_flags(gpu_count, gpu_model)

        pooler_config = {
            "pooling_type": pooling_type,
        }
        if enable_chunked_processing:
            pooler_config["enable_chunked_processing"] = True
            pooler_config["max_embed_len"] = max_embed_len

        logger.info("📋 Embedding Configuration:")
        logger.info(f"   - Model: {model_name}")
        logger.info(f"   - GPU Count: {gpu_count}")
        logger.info(f"   - Pooling Type: {pooling_type}")
        logger.info(f"   - Chunked Processing: {enable_chunked_processing}")
        if enable_chunked_processing:
            logger.info(f"   - Max Embed Length: {max_embed_len} tokens")

        api_key = str(uuid.uuid4())
        runtime_engine_args = list(parsed_engine_args)
        if not engine_option_present(
            runtime_engine_args, "--tensor-parallel-size", "--tp"
        ):
            runtime_engine_args += ["--tensor-parallel-size", str(gpu_count)]

        if (
            sum(
                token.split("=", 1)[0] in {"--tensor-parallel-size", "--tp"}
                for token in runtime_engine_args
            )
            > 1
        ):
            raise ValueError(
                "Please use only --tensor-parallel-size (or omit and let gpu_count set it automatically)"
            )
        if engine_option_present(runtime_engine_args, "--served-model-name"):
            raise ValueError("You may not override served model name!")
        if engine_option_present(runtime_engine_args, "--api-key"):
            raise ValueError("You may not override api key!")

        use_mtls = mtls_enabled()
        ssl_ctx = None
        wrong_ssl_ctx = None

        if use_mtls:
            # Generate ephemeral mTLS certificates.
            certs = generate_mtls_certs()
            ssl_ctx = build_client_ssl_context(
                certs["ca_cert_file"],
                certs["client_cert_file"],
                certs["client_key_file"],
                certs["password"],
            )
            wrong_ssl_ctx = build_wrong_client_ssl_context(
                certs["ca_cert_file"],
                certs["wrong_client_cert_file"],
                certs["wrong_client_key_file"],
                certs["password"],
            )
            self.passthrough_ssl_context = ssl_ctx
            self._wrong_ssl_context = wrong_ssl_ctx
            logger.info("mTLS enabled for vLLM embedding engine communication")
        else:
            logger.warning("mTLS disabled (LLM_ENGINE_MTLS_ENABLE not set)")

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HF_HUB_OFFLINE"] = "1"
        env["TRANSFORMERS_OFFLINE"] = "1"
        if enable_chunked_processing:
            env["VLLM_ENABLE_CHUNKED_PROCESSING"] = "true"

        env["SGL_MODEL_NAME"] = self.name
        env["SGL_REVISION"] = verified_commit
        if use_mtls:
            env["VLLM_SSL_KEYFILE_PEM"] = certs["server_key_pem"].decode()
            env["VLLM_SSL_CERTFILE_PEM"] = certs["server_cert_pem"].decode()
            env["VLLM_SSL_CA_CERTS_PEM"] = certs["ca_cert_pem"].decode()
            set_encrypted_env_var(env, "VLLM_SSL_KEYFILE_PASSWORD", certs["password"])

        parts = [
            sys.executable,
            "-m",
            "vllm.entrypoints.openai.api_server",
            "--model",
            download_path,
            "--served-model-name",
            self.name,
            "--pooler-config",
            json.dumps(pooler_config),
            "--port",
            "10101",
            "--host",
            "127.0.0.1",
            "--api-key",
            api_key,
        ]
        if use_mtls:
            parts += ["--ssl-cert-reqs", "2"]
        parts += runtime_engine_args
        display_cmd = shlex.join(
            ["*" * len(api_key) if token == api_key else token for token in parts]
        )

        logger.info(f"Launching vllm embedding server with command: {display_cmd}")

        self._vllm_process = subprocess.Popen(
            parts, text=True, stderr=subprocess.STDOUT, env=env
        )

        server_ready = asyncio.Event()
        self._monitor_task = asyncio.create_task(
            monitor_engine(
                self._vllm_process,
                api_key,
                server_ready,
                model_name=self.name,
                ssl_context=ssl_ctx,
                wrong_ssl_context=wrong_ssl_ctx,
            )
        )

        def _on_monitor_done(t):
            if t.cancelled():
                return
            exc = t.exception()
            if exc:
                logger.error("Embedding vLLM monitor task failed, terminating: {}", exc)
                force_exit(1)

        self._monitor_task.add_done_callback(_on_monitor_done)

        base_url = "https://127.0.0.1:10101" if use_mtls else "http://127.0.0.1:10101"
        while True:
            if self._vllm_process.poll() is not None:
                raise RuntimeError(
                    "Embedding vLLM subprocess exited before readiness check "
                    f"(exit={self._vllm_process.returncode})"
                )
            try:
                connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx else None
                async with aiohttp.ClientSession(connector=connector) as session:
                    async with session.get(
                        f"{base_url}/v1/models",
                        headers={"Authorization": f"Bearer {api_key}"},
                    ) as resp:
                        if resp.status == 200:
                            logger.success(
                                "vllm engine /v1/models endpoint ping success!"
                            )
                            break
            except Exception:
                pass
            await asyncio.sleep(1)

        self.passthrough_headers["Authorization"] = f"Bearer {api_key}"
        if use_mtls:
            await validate_mtls(self.name, api_key, ssl_ctx, wrong_ssl_ctx)
        server_ready.set()
        logger.info("Embedding server initialized successfully!")

    @chute.cord(
        passthrough_path="/v1/embeddings",
        passthrough_port=10101,
        public_api_path="/v1/embeddings",
        method="POST",
        passthrough=True,
        input_schema=EmbeddingRequest,
        minimal_input_schema=MinifiedEmbeddingRequest,
    )
    async def embed(data) -> EmbeddingResponse:
        return data

    @chute.cord(
        passthrough_path="/v1/models",
        passthrough_port=10101,
        public_api_path="/v1/models",
        public_api_method="GET",
        method="GET",
        passthrough=True,
    )
    async def get_models(data):
        return data

    return EmbeddingChutePack(
        chute=chute,
        embed=embed,
    )
