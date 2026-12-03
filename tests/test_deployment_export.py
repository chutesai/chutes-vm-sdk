import inspect
from types import SimpleNamespace

from pydantic import BaseModel, Field
import pytest

from chutes.chute import Chute, NodeSelector
from chutes.chute.job import Port
from chutes.deployment import (
    job_input_schema,
    serialize_deployment,
    serialize_image_build,
)
from chutes.image import Image


class Parameters(BaseModel):
    count: int = Field(ge=1, le=10)


def test_job_serializer_preserves_kwargs_schema_defaults_and_nested_models():
    chute = Chute(
        username="owner",
        name="batch",
        image="image-id",
        node_selector=NodeSelector(compute_type="cpu", cpu_cores=2, ram_gb=4),
        tee=True,
    )

    @chute.job(
        ssh=True,
        ports=[{"name": "web", "port": 8080, "target_port": 3000, "proto": "http"}],
    )
    async def run(app, text: str, parameters: Parameters, count: int = 2):
        raise AssertionError("Export must not run the job")

    result = serialize_deployment(
        chute, code="fixture source", filename="batch.py", ref_str="batch:chute"
    )
    assert result["filename"] == "batch.py" and result["ref_str"] == "batch:chute"
    assert result["public"] is False and result["tee"] is True
    assert result["node_selector"]["compute_type"] == "cpu"
    job = result["jobs"][0]
    schema = job["input_schema"]
    assert schema["required"] == ["text", "parameters"]
    assert schema["properties"]["count"]["default"] == 2
    assert schema["$defs"]["Parameters"]["properties"]["count"]["minimum"] == 1
    assert "app" not in schema["properties"] and schema["additionalProperties"] is False
    assert job["ports"] == [
        {"name": "web", "port": 8080, "target_port": 3000, "proto": "http"},
        {"name": "ssh", "port": 2202, "proto": "tcp"},
    ]
    assert serialize_image_build(chute) is None


def test_schema_keeps_unknown_and_dynamic_kwargs_explicit():
    def generic(app, value, **extra):
        pass

    schema = job_input_schema(SimpleNamespace(_func=generic))
    assert "type" not in schema["properties"]["value"]
    assert schema["additionalProperties"] is True

    def unresolved(app, value):
        pass

    # A forward reference that names nothing (set after definition, so linters see no name).
    unresolved.__annotations__["value"] = "MissingType"
    assert job_input_schema(SimpleNamespace(_func=unresolved)) is None


def test_image_build_export_does_not_touch_build_context(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "missing-file"
    source.write_text("build input")
    image = Image(username="owner", name="application", tag="v1").add(
        "missing-file", "/app/missing-file"
    )
    source.unlink()
    chute = Chute(
        username="owner",
        name="batch",
        image=image,
        node_selector=NodeSelector(compute_type="cpu", cpu_cores=1, ram_gb=2),
    )
    value = serialize_image_build(chute)
    assert value["image_id"] == image.uid_for("cpu")
    assert value["context_paths"] == ["missing-file"]
    assert value["dockerfile"] == str(image)


def test_chutes_and_templates_default_to_tee():
    from chutes.chute.template import diffusion, embedding, sglang, vllm

    for function in (
        Chute.__init__,
        vllm.build_vllm_chute,
        sglang.build_sglang_chute,
        embedding.build_embedding_chute,
        diffusion.build_diffusion_chute,
    ):
        assert inspect.signature(function).parameters["tee"].default is True, function.__qualname__
    chute = Chute(
        username="owner",
        name="plain",
        image="image-id",
        node_selector=NodeSelector(compute_type="cpu", cpu_cores=1, ram_gb=2),
    )
    assert chute.tee is True
    result = serialize_deployment(chute, code="source", filename="plain.py", ref_str="plain:chute")
    assert result["tee"] is True


@pytest.mark.parametrize("port", [0, 2202, 8001, 8002, 65536])
def test_reserved_or_invalid_container_targets_fail(port):
    with pytest.raises(ValueError):
        Port(name="web", port=8080, target_port=port)
