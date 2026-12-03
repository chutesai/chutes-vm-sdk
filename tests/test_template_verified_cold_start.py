import asyncio
import multiprocessing
import subprocess
import sys
import types

import pytest

from chutes.chute import NodeSelector
from chutes.chute.template import diffusion, embedding, sglang, vllm
from chutes.util import hf

COMMIT = "c" * 40
MODEL = "org/model"
VERIFIED_PATH = f"/cache/hub/models--org--model/snapshots/{COMMIT}"


class ColdStartCommandCaptured(RuntimeError):
    pass


def _install_runtime_fakes(monkeypatch):
    torch = types.ModuleType("torch")
    torch.float16 = object()
    torch.cuda = types.SimpleNamespace(
        empty_cache=lambda: None,
        init=lambda: None,
        set_device=lambda _device: None,
        device_count=lambda: 1,
        get_device_name=lambda _device: "Test GPU",
    )
    monkeypatch.setitem(sys.modules, "torch", torch)
    monkeypatch.setattr(
        multiprocessing, "set_start_method", lambda *_args, **_kwargs: None
    )

    async def verified_download(_repo_id, _revision, **_kwargs):
        return VERIFIED_PATH

    monkeypatch.setattr(hf, "verified_model_download", verified_download)
    for module in (vllm, embedding, sglang):
        monkeypatch.setattr(module, "set_default_cache_dirs", lambda *_args: None)
        monkeypatch.setattr(module, "set_nccl_flags", lambda *_args: None)
        monkeypatch.setattr(module, "mtls_enabled", lambda: False)


@pytest.mark.parametrize(
    ("builder", "model_flag"),
    [
        (vllm.build_vllm_chute, "--model"),
        (sglang.build_sglang_chute, "--model-path"),
        (embedding.build_embedding_chute, "--model"),
    ],
)
def test_all_engine_template_cold_starts_launch_the_verified_snapshot(
    monkeypatch, builder, model_flag
):
    _install_runtime_fakes(monkeypatch)
    captured = {}

    def capture_popen(command, **_kwargs):
        captured["command"] = command
        raise ColdStartCommandCaptured

    monkeypatch.setattr(subprocess, "Popen", capture_popen)
    pack = builder(
        username="unit",
        model_name=MODEL,
        node_selector=NodeSelector(),
        revision=COMMIT,
        engine_args="--dtype float16",
    )
    startup = pack.chute._startup_hooks[0][1]

    with pytest.raises(ColdStartCommandCaptured):
        asyncio.run(startup())

    command = captured["command"]
    assert command.count(model_flag) == 1
    assert command[command.index(model_flag) + 1] == VERIFIED_PATH
    assert "--revision" not in command
    assert command[command.index("--dtype") + 1] == "float16"


@pytest.mark.parametrize(
    "builder",
    [
        vllm.build_vllm_chute,
        embedding.build_embedding_chute,
        sglang.build_sglang_chute,
    ],
)
@pytest.mark.parametrize("option", ["--model", "--model-path"])
@pytest.mark.parametrize("spelling", ["separate", "equals", "equals-empty"])
@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_user_engine_args_cannot_override_verified_model_path(
    builder, option, spelling, position
):
    if spelling == "separate":
        override = f"{option} /tmp/unverified"
    elif spelling == "equals":
        override = f"{option}=/tmp/unverified"
    else:
        override = f"{option}="
    pieces = {
        "first": [override, "--dtype float16", "--max-model-len 1024"],
        "middle": ["--dtype float16", override, "--max-model-len 1024"],
        "last": ["--dtype float16", "--max-model-len 1024", override],
    }[position]

    with pytest.raises(ValueError, match="content-verified snapshot"):
        builder(
            username="unit",
            model_name=MODEL,
            node_selector=NodeSelector(),
            revision=COMMIT,
            engine_args=" ".join(pieces),
        )


def test_diffusion_cold_start_loads_verified_snapshot_and_preserves_metadata(
    monkeypatch,
):
    _install_runtime_fakes(monkeypatch)
    calls = []

    class Pipeline:
        @classmethod
        def from_pretrained(cls, model_path, **kwargs):
            calls.append((model_path, kwargs))
            return cls()

        def to(self, _device):
            return self

    fake_diffusers = types.ModuleType("diffusers")
    fake_diffusers.StableDiffusionPipeline = Pipeline
    fake_diffusers.StableDiffusionXLPipeline = Pipeline
    monkeypatch.setitem(sys.modules, "diffusers", fake_diffusers)

    pack = diffusion.build_diffusion_chute(
        username="unit",
        name="diffusion-model",
        model_name_or_url=MODEL,
        node_selector=NodeSelector(),
        revision=COMMIT,
        pipeline_args={"variant": "fp16", "revision": "main"},
    )
    startup = pack.chute._startup_hooks[0][1]

    asyncio.run(startup())

    assert calls == [
        (
            VERIFIED_PATH,
            {
                "torch_dtype": sys.modules["torch"].float16,
                "variant": "fp16",
            },
        )
    ]
    assert pack.chute.revision == COMMIT


@pytest.mark.parametrize(
    "option", ["--speculative-draft-model-path", "--speculative-draft-model"]
)
@pytest.mark.parametrize("equals", [False, True])
@pytest.mark.parametrize("draft_revision", [None, "d" * 40])
def test_sglang_cold_start_verifies_draft_before_offline_engine_launch(
    monkeypatch, option, equals, draft_revision
):
    _install_runtime_fakes(monkeypatch)
    draft_repo = "org/draft"
    draft_path = "/cache/hub/models--org--draft/snapshots/" + "d" * 40
    calls = []
    captured = {}

    async def verified_download(repo_id, revision):
        calls.append((repo_id, revision))
        return VERIFIED_PATH if repo_id == MODEL else draft_path

    def capture_popen(command, **kwargs):
        captured.update(command=command, env=kwargs["env"])
        raise ColdStartCommandCaptured

    monkeypatch.setattr(hf, "verified_model_download", verified_download)
    monkeypatch.setattr(subprocess, "Popen", capture_popen)
    separator = "=" if equals else " "
    engine_args = f"--speculative-algorithm DFLASH {option}{separator}{draft_repo}"
    if draft_revision:
        engine_args += f" --speculative-draft-model-revision{separator}{draft_revision}"
    pack = sglang.build_sglang_chute(
        username="unit",
        model_name=MODEL,
        node_selector=NodeSelector(),
        revision=COMMIT,
        engine_args=engine_args,
    )

    with pytest.raises(ColdStartCommandCaptured):
        asyncio.run(pack.chute._startup_hooks[0][1]())

    assert calls == [(MODEL, COMMIT), (draft_repo, draft_revision or "main")]
    command = captured["command"]
    if equals:
        assert f"{option}={draft_path}" in command
    else:
        assert command[command.index(option) + 1] == draft_path
    if draft_revision:
        if equals:
            assert f"--speculative-draft-model-revision={draft_revision}" in command
        else:
            assert (
                command[command.index("--speculative-draft-model-revision") + 1]
                == draft_revision
            )
    assert command[command.index("--speculative-algorithm") + 1] == "DFLASH"
    assert command[command.index("--model-path") + 1] == VERIFIED_PATH
    assert captured["env"]["HF_HUB_OFFLINE"] == "1"
    assert captured["env"]["TRANSFORMERS_OFFLINE"] == "1"


def test_sglang_draft_verification_failure_does_not_start_engine(monkeypatch):
    _install_runtime_fakes(monkeypatch)

    async def verified_download(repo_id, revision):
        if repo_id == "org/draft":
            raise RuntimeError("draft verification failed")
        return VERIFIED_PATH

    def unexpected_popen(*_args, **_kwargs):
        pytest.fail("engine started before its draft model was verified")

    monkeypatch.setattr(hf, "verified_model_download", verified_download)
    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    pack = sglang.build_sglang_chute(
        username="unit",
        model_name=MODEL,
        node_selector=NodeSelector(),
        revision=COMMIT,
        engine_args="--speculative-draft-model-path org/draft",
    )

    with pytest.raises(RuntimeError, match="draft verification failed"):
        asyncio.run(pack.chute._startup_hooks[0][1]())


def test_sglang_preserves_existing_local_draft_model(monkeypatch, tmp_path):
    _install_runtime_fakes(monkeypatch)
    calls = []
    captured = {}

    async def verified_download(repo_id, revision):
        calls.append((repo_id, revision))
        return VERIFIED_PATH

    def capture_popen(command, **_kwargs):
        captured["command"] = command
        raise ColdStartCommandCaptured

    monkeypatch.setattr(hf, "verified_model_download", verified_download)
    monkeypatch.setattr(subprocess, "Popen", capture_popen)
    pack = sglang.build_sglang_chute(
        username="unit",
        model_name=MODEL,
        node_selector=NodeSelector(),
        revision=COMMIT,
        engine_args=f"--speculative-draft-model-path {tmp_path}",
    )

    with pytest.raises(ColdStartCommandCaptured):
        asyncio.run(pack.chute._startup_hooks[0][1]())

    assert calls == [(MODEL, COMMIT)]
    command = captured["command"]
    assert command[command.index("--speculative-draft-model-path") + 1] == str(tmp_path)


@pytest.mark.parametrize(
    "engine_args",
    [
        "--speculative-draft-model-path",
        "--speculative-draft-model-path=",
        "--speculative-draft-model-path --speculative-algorithm DFLASH",
        "--speculative-draft-model-path org/draft --speculative-draft-model org/other",
        "--speculative-draft-model-revision=main --speculative-draft-model-revision=other",
    ],
)
def test_sglang_rejects_ambiguous_draft_arguments(engine_args):
    with pytest.raises(ValueError, match="requires a value|Duplicate SGLang draft"):
        sglang.build_sglang_chute(
            username="unit",
            model_name=MODEL,
            node_selector=NodeSelector(),
            revision=COMMIT,
            engine_args=engine_args,
        )
