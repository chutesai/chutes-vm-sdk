import asyncio
import json
import os
import shlex
import sys
import uuid
import aiohttp
import subprocess
from loguru import logger
from enum import Enum
from pydantic import BaseModel, Field
from typing import Dict, Callable, Literal, Optional, Union, List
from chutes.image import Image
from chutes.image.standard.vllm import VLLM
from chutes.chute import Chute, ChutePack, NodeSelector
from chutes.chute.template.helpers import (
    set_default_cache_dirs,
    set_nccl_flags,
    warmup_model,
    validate_auth,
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


class DefaultRole(Enum):
    user = "user"
    assistant = "assistant"
    developer = "developer"


class ChatMessage(BaseModel):
    role: str
    content: str


class Logprob(BaseModel):
    logprob: float
    rank: Optional[int] = None
    decoded_token: Optional[str] = None


class ResponseFormat(BaseModel):
    type: Literal["text", "json_object", "json_schema"]
    json_schema: Optional[Dict] = None


class BaseRequest(BaseModel):
    model: str
    frequency_penalty: Optional[float] = 0.0
    logit_bias: Optional[Dict[str, float]] = None
    logprobs: Optional[bool] = False
    top_logprobs: Optional[int] = 0
    max_tokens: Optional[int] = None
    presence_penalty: Optional[float] = 0.0
    response_format: Optional[ResponseFormat] = None
    seed: Optional[int] = Field(None, ge=0, le=9223372036854775807)
    stop: Optional[Union[str, List[str]]] = Field(default_factory=list)
    stream: Optional[bool] = False
    temperature: Optional[float] = 0.7
    top_p: Optional[float] = 1.0
    best_of: Optional[int] = None
    use_beam_search: bool = False
    top_k: int = -1
    min_p: float = 0.0
    repetition_penalty: float = 1.0
    length_penalty: float = 1.0
    stop_token_ids: Optional[List[int]] = Field(default_factory=list)
    include_stop_str_in_output: bool = False
    ignore_eos: bool = False
    min_tokens: int = 0
    skip_special_tokens: bool = True
    spaces_between_special_tokens: bool = True
    prompt_logprobs: Optional[int] = None


class UsageInfo(BaseModel):
    prompt_tokens: int = 0
    total_tokens: int = 0
    completion_tokens: Optional[int] = 0


class TokenizeRequest(BaseModel):
    model: str
    prompt: str
    add_special_tokens: bool


class DetokenizeRequest(BaseModel):
    model: str
    tokens: List[int]


class ChatCompletionRequest(BaseRequest):
    messages: List[ChatMessage]


class CompletionRequest(BaseRequest):
    prompt: str


class ChatCompletionLogProb(BaseModel):
    token: str
    logprob: float = -9999.0
    bytes: Optional[List[int]] = None


class ChatCompletionLogProbsContent(ChatCompletionLogProb):
    top_logprobs: List[ChatCompletionLogProb] = Field(default_factory=list)


class ChatCompletionLogProbs(BaseModel):
    content: Optional[List[ChatCompletionLogProbsContent]] = None


class ChatCompletionResponseChoice(BaseModel):
    index: int
    message: ChatMessage
    logprobs: Optional[ChatCompletionLogProbs] = None
    finish_reason: Optional[str] = "stop"
    stop_reason: Optional[Union[int, str]] = None


class ChatCompletionResponse(BaseModel):
    id: str
    object: Literal["chat.completion"] = "chat.completion"
    created: int
    model: str
    choices: List[ChatCompletionResponseChoice]
    usage: UsageInfo
    prompt_logprobs: Optional[List[Optional[Dict[int, Logprob]]]] = None


class TokenizeResponse(BaseModel):
    count: int
    max_model_len: int
    tokens: List[int]


class DetokenizeResponse(BaseModel):
    prompt: str


class DeltaMessage(BaseModel):
    role: Optional[str] = None
    content: Optional[str] = None


class ChatCompletionResponseStreamChoice(BaseModel):
    index: int
    delta: DeltaMessage
    logprobs: Optional[ChatCompletionLogProbs] = None
    finish_reason: Optional[str] = None
    stop_reason: Optional[Union[int, str]] = None


class ChatCompletionStreamResponse(BaseModel):
    id: str
    object: Literal["chat.completion.chunk"] = "chat.completion.chunk"
    created: int
    model: str
    choices: List[ChatCompletionResponseStreamChoice]
    usage: Optional[UsageInfo] = Field(default=None)


class CompletionLogProbs(BaseModel):
    text_offset: List[int] = Field(default_factory=list)
    token_logprobs: List[Optional[float]] = Field(default_factory=list)
    tokens: List[str] = Field(default_factory=list)
    top_logprobs: List[Optional[Dict[str, float]]] = Field(default_factory=list)


class CompletionResponseChoice(BaseModel):
    index: int
    text: str
    logprobs: Optional[CompletionLogProbs] = None
    finish_reason: Optional[str] = None
    stop_reason: Optional[Union[int, str]] = Field(
        default=None,
        description=(
            "The stop string or token id that caused the completion "
            "to stop, None if the completion finished for some other reason "
            "including encountering the EOS token"
        ),
    )
    prompt_logprobs: Optional[List[Optional[Dict[int, Logprob]]]] = None


class CompletionResponse(BaseModel):
    id: str
    object: str = "text_completion"
    created: int
    model: str
    choices: List[CompletionResponseChoice]
    usage: UsageInfo


class CompletionResponseStreamChoice(BaseModel):
    index: int
    text: str
    logprobs: Optional[CompletionLogProbs] = None
    finish_reason: Optional[str] = None
    stop_reason: Optional[Union[int, str]] = Field(
        default=None,
        description=(
            "The stop string or token id that caused the completion "
            "to stop, None if the completion finished for some other reason "
            "including encountering the EOS token"
        ),
    )


class CompletionStreamResponse(BaseModel):
    id: str
    object: str
    created: int
    model: str
    choices: List[CompletionResponseStreamChoice]
    usage: Optional[UsageInfo] = Field(default=None)


class VLLMChute(ChutePack):
    chat: Callable
    completion: Callable
    chat_stream: Callable
    completion_stream: Callable
    models: Callable


def build_vllm_chute(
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
    allow_external_egress: bool = False,
    tee: bool = True,
):
    parsed_engine_args = parse_engine_args(engine_args)
    if engine_option_present(parsed_engine_args, "--revision"):
        raise ValueError("Pass the revision as build_vllm_chute(revision=...), not in engine_args.")

    if not revision:
        from chutes.chute.template.helpers import get_current_hf_commit

        suggested_commit = None
        try:
            suggested_commit = get_current_hf_commit(model_name)
        except Exception:
            ...
        suggestion = (
            "Unable to fetch the current refs/heads/main commit from HF, please check the model name."
            if not suggested_commit
            else f"The current refs/heads/main commit is: {suggested_commit}"
        )
        raise ValueError(
            f"You must specify revision= to properly lock a model to a given huggingface revision. {suggestion}"
        )

    chute = Chute(
        username=username,
        name=model_name,
        tagline=tagline,
        readme=readme,
        image=image,
        node_selector=node_selector,
        concurrency=concurrency,
        standard_template="vllm",
        revision=revision,
        shutdown_after_seconds=shutdown_after_seconds,
        max_instances=max_instances,
        scaling_threshold=scaling_threshold,
        allow_external_egress=allow_external_egress,
        tee=tee,
    )

    class MinifiedMessage(BaseModel):
        role: DefaultRole = DefaultRole.user
        content: str = Field("")

    class MinifiedStreamChatCompletion(BaseModel):
        messages: List[MinifiedMessage] = [MinifiedMessage()]
        temperature: float = Field(0.7)
        seed: int = Field(42)
        stream: bool = Field(True)
        max_tokens: int = Field(1024)
        model: str = Field(model_name)

    class MinifiedChatCompletion(MinifiedStreamChatCompletion):
        stream: bool = Field(False)

    class MinifiedStreamCompletion(BaseModel):
        prompt: str
        temperature: float = Field(0.7)
        seed: int = Field(42)
        stream: bool = Field(True)
        max_tokens: int = Field(1024)
        model: str = Field(model_name)

    class MinifiedCompletion(MinifiedStreamCompletion):
        stream: bool = Field(False)

    @chute.on_startup()
    async def initialize_vllm(self):
        import torch
        import multiprocessing
        from chutes.util.hf import verified_model_download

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

        api_key = str(uuid.uuid4())
        runtime_engine_args = list(parsed_engine_args)
        if not engine_option_present(
            runtime_engine_args, "--tensor-parallel-size", "--tp"
        ):
            runtime_engine_args += ["--tensor-parallel-size", str(gpu_count)]
        if not engine_option_present(
            runtime_engine_args, "--enable-prompt-tokens-details"
        ):
            runtime_engine_args.append("--enable-prompt-tokens-details")
        if engine_option_present(runtime_engine_args, "--served-model-name"):
            raise ValueError("You may not override served model name!")
        if (
            not engine_option_present(
                runtime_engine_args, "--enable-return-hidden-states"
            )
            and "affine" in self.name.lower()
        ):
            runtime_engine_args.append("--enable-return-hidden-states")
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
        # Broadcast is disabled in TDX+PPCIE mode, so custom all-reduce is turned off.
        if not engine_option_present(
            runtime_engine_args, "--disable-custom-all-reduce"
        ):
            runtime_engine_args.append("--disable-custom-all-reduce")
        if engine_option_present(runtime_engine_args, "--api-key"):
            raise ValueError("You may not override api key!")

        # Request logging is off by default; turn it off explicitly anyway.
        if not engine_option_present(
            runtime_engine_args, "--enable-log-requests"
        ) and not engine_option_present(
            runtime_engine_args, "--no-enable-log-requests"
        ):
            runtime_engine_args.append("--no-enable-log-requests")
        if not engine_option_present(
            runtime_engine_args, "--enable-log-outputs"
        ) and not engine_option_present(runtime_engine_args, "--no-enable-log-outputs"):
            runtime_engine_args.append("--no-enable-log-outputs")
        if not engine_option_present(
            runtime_engine_args, "--enable-log-deltas"
        ) and not engine_option_present(runtime_engine_args, "--no-enable-log-deltas"):
            runtime_engine_args.append("--no-enable-log-deltas")

        use_mtls = mtls_enabled()
        ssl_ctx = None
        wrong_ssl_ctx = None

        if use_mtls:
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
            logger.info("mTLS enabled for vLLM engine communication")
        else:
            logger.warning("mTLS disabled (LLM_ENGINE_MTLS_ENABLE not set)")

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["SGL_MODEL_NAME"] = self.name
        env["SGL_REVISION"] = verified_commit
        env["HF_HUB_OFFLINE"] = "1"
        env["TRANSFORMERS_OFFLINE"] = "1"
        env["VLLM_NO_USAGE_STATS"] = "1"
        env["VLLM_DO_NOT_TRACK"] = "1"
        env["DO_NOT_TRACK"] = "1"
        if use_mtls:
            env["VLLM_SSL_KEYFILE_PEM"] = certs["server_key_pem"].decode()
            env["VLLM_SSL_CERTFILE_PEM"] = certs["server_cert_pem"].decode()
            env["VLLM_SSL_CA_CERTS_PEM"] = certs["ca_cert_pem"].decode()
            set_encrypted_env_var(env, "VLLM_SSL_KEYFILE_PASSWORD", certs["password"])

        # Set every vLLM logging variable explicitly, including those that are off by default.
        for key in [
            "VLLM_LOGGING_PREFIX",
            "VLLM_LOGGING_CONFIG_PATH",
            "VLLM_DEBUG_DUMP_PATH",
            "VLLM_PATTERN_MATCH_DEBUG",
            "VLLM_GC_DEBUG",
            "VLLM_LOGGING_STREAM",
            "VLLM_DEBUG_LOG_API_SERVER_RESPONSE",
        ]:
            env.pop(key, None)
        env.update(
            dict(
                VLLM_LOGGING_COLOR="0",
                VLLM_LOG_STATS_INTERVAL="10",
                VLLM_LOG_BATCHSIZE_INTERVAL="-1",
                VLLM_DEBUG_WORKSPACE="0",
                VLLM_LOG_MODEL_INSPECTION="0",
                VLLM_DEBUG_MFU_METRICS="0",
                VLLM_DISABLE_LOG_LOGO="0",
                VLLM_LOGGING_LEVEL="INFO",
                VLLM_TRACE_FUNCTION="0",
                VLLM_SERVER_DEV_MODE="0",
            )
        )

        parts = [
            sys.executable,
            "-m",
            "vllm.entrypoints.openai.api_server",
            "--model",
            download_path,
            "--served-model-name",
            self.name,
            "--api-key",
            api_key,
            "--port",
            "10101",
            "--host",
            "127.0.0.1",
        ]
        if use_mtls:
            parts += ["--ssl-cert-reqs", "2"]
        parts += runtime_engine_args
        display_cmd = shlex.join(
            ["*" * len(api_key) if token == api_key else token for token in parts]
        )
        logger.info(f"Launching vllm with command: {display_cmd}")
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
                logger.error("vLLM monitor task failed, terminating: {}", exc)
                force_exit(1)

        self._monitor_task.add_done_callback(_on_monitor_done)

        base_url = "https://127.0.0.1:10101" if use_mtls else "http://127.0.0.1:10101"
        while True:
            if self._vllm_process.poll() is not None:
                raise RuntimeError(
                    f"vLLM subprocess exited before readiness check (exit={self._vllm_process.returncode})"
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
        await warmup_model(
            self, base_url=base_url, api_key=api_key, ssl_context=ssl_ctx
        )
        await validate_auth(
            self, base_url=base_url, api_key=api_key, ssl_context=ssl_ctx
        )
        if use_mtls:
            await validate_mtls(self.name, api_key, ssl_ctx, wrong_ssl_ctx)
        server_ready.set()
        logger.info("vLLM server warmed up and ready to roll!")

    def _parse_stream_chunk(encoded_chunk):
        chunk = (
            encoded_chunk if isinstance(encoded_chunk, str) else encoded_chunk.decode()
        )
        if "data: {" in chunk:
            return json.loads(chunk[6:])
        return None

    @chute.cord(
        passthrough_path="/v1/chat/completions",
        passthrough_port=10101,
        public_api_path="/v1/chat/completions",
        method="POST",
        passthrough=True,
        stream=True,
        input_schema=ChatCompletionRequest,
        minimal_input_schema=MinifiedStreamChatCompletion,
    )
    async def chat_stream(encoded_chunk) -> ChatCompletionStreamResponse:
        return _parse_stream_chunk(encoded_chunk)

    @chute.cord(
        passthrough_path="/v1/completions",
        passthrough_port=10101,
        public_api_path="/v1/completions",
        method="POST",
        passthrough=True,
        stream=True,
        input_schema=CompletionRequest,
        minimal_input_schema=MinifiedStreamCompletion,
    )
    async def completion_stream(encoded_chunk) -> CompletionStreamResponse:
        return _parse_stream_chunk(encoded_chunk)

    @chute.cord(
        passthrough_path="/v1/chat/completions",
        passthrough_port=10101,
        public_api_path="/v1/chat/completions",
        method="POST",
        passthrough=True,
        input_schema=ChatCompletionRequest,
        minimal_input_schema=MinifiedChatCompletion,
    )
    async def chat(data) -> ChatCompletionResponse:
        return data

    @chute.cord(
        path="/do_tokenize",
        passthrough_path="/tokenize",
        passthrough_port=10101,
        public_api_path="/tokenize",
        method="POST",
        passthrough=True,
        input_schema=TokenizeRequest,
        minimal_input_schema=TokenizeRequest,
    )
    async def do_tokenize(data) -> TokenizeResponse:
        return data

    @chute.cord(
        path="/do_detokenize",
        passthrough_path="/detokenize",
        passthrough_port=10101,
        public_api_path="/detokenize",
        method="POST",
        passthrough=True,
        input_schema=DetokenizeRequest,
        minimal_input_schema=DetokenizeRequest,
    )
    async def do_detokenize(data) -> DetokenizeResponse:
        return data

    @chute.cord(
        passthrough_path="/v1/completions",
        passthrough_port=10101,
        public_api_path="/v1/completions",
        method="POST",
        passthrough=True,
        input_schema=CompletionRequest,
        minimal_input_schema=MinifiedCompletion,
    )
    async def completion(data) -> CompletionResponse:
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

    return VLLMChute(
        chute=chute,
        chat=chat,
        chat_stream=chat_stream,
        completion=completion,
        completion_stream=completion_stream,
        models=get_models,
    )
