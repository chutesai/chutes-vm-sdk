import inspect
import uuid

import orjson as json
import pytest
import typer
from loguru import logger

from chutes.entrypoint.build import (
    DEFAULT_RUNTIME_TRUST,
    RUNTIME_TRUSTS,
    _build_metadata,
    _build_remote,
    _build_response_data,
    _install_local_sdk,
    _local_sdk_requirement,
    build_image,
)
from chutes.image import Image, image_id_for


def test_image_identity_matches_validator_compute_type_contract():
    image = Image(username="Alice", name="model", tag="V1")
    expected_cpu = str(uuid.uuid5(uuid.NAMESPACE_OID, "alice/model:v1:cpu"))
    expected_gpu = str(uuid.uuid5(uuid.NAMESPACE_OID, "alice/model:v1:gpu"))

    assert image.uid_for("cpu") == expected_cpu
    assert image.uid_for("gpu") == expected_gpu
    assert image.uid == expected_gpu
    assert image_id_for("ALICE", "model", "V1", "CPU") == expected_cpu
    assert expected_cpu != expected_gpu


def test_image_identity_rejects_unknown_compute_type():
    with pytest.raises(ValueError, match="compute_type"):
        image_id_for("alice", "model", "v1", "tpu")


@pytest.mark.parametrize(
    ("compute_type", "runtime_trust", "expected"),
    [
        ("cpu", "td_native", "chutes"),
        # Any posture but td_native is refused before an install line is written.
        ("gpu", "legacy", "chutes[gpu]"),
    ],
)
def test_local_build_installs_compute_specific_sdk_extra(compute_type, runtime_trust, expected):
    image = Image(username="alice", name="model", tag="v1")
    if runtime_trust == "legacy":
        with pytest.raises(ValueError, match="td_native"):
            _local_sdk_requirement(compute_type, runtime_trust)
        return
    requirement = _local_sdk_requirement(compute_type, runtime_trust)
    _install_local_sdk(image, compute_type, runtime_trust)

    assert requirement.startswith(f"{expected}==")
    assert f"pip install '{requirement}'" in str(image)


@pytest.mark.parametrize("compute_type", ["cpu", "gpu"])
def test_remote_build_metadata_uses_exact_compute_type_field(compute_type):
    metadata = _build_metadata(
        Image(username="alice", name="model", tag="v1"),
        public=False,
        logo_id=None,
        compute_type=compute_type,
    )

    assert metadata["compute_type"] == compute_type
    assert "cpu" not in metadata


# --- ordinary supported GPU builds request native execution -----------------------------------


@pytest.mark.parametrize("compute_type", ["cpu", "gpu"])
def test_remote_build_metadata_requests_td_native_by_default(compute_type):
    metadata = _build_metadata(
        Image(username="alice", name="model", tag="v1"),
        public=False,
        logo_id=None,
        compute_type=compute_type,
    )

    assert metadata["runtime_trust"] == "td_native"
    assert set(metadata) == {
        "username",
        "name",
        "tag",
        "readme",
        "dockerfile",
        "public",
        "compute_type",
        "runtime_trust",
        "logo_id",
        "wait",
        "image",
    }


def test_remote_build_metadata_carries_explicit_legacy_opt_in():
    metadata = _build_metadata(
        Image(username="alice", name="model", tag="v1"),
        public=False,
        logo_id=None,
        compute_type="gpu",
        runtime_trust="legacy",
    )

    assert metadata["runtime_trust"] == "legacy"
    assert metadata["compute_type"] == "gpu"


@pytest.mark.parametrize(
    ("compute_type", "runtime_trust", "expected"),
    [
        ("gpu", "td_native", "chutes=="),
        ("gpu", "legacy", "chutes[gpu]=="),
        ("cpu", "td_native", "chutes=="),
        ("cpu", "legacy", "chutes=="),
    ],
)
def test_local_build_installs_the_sdk_only_under_td_native(
    compute_type, runtime_trust, expected
):
    image = Image(username="alice", name="model", tag="v1")
    if runtime_trust == "legacy":
        with pytest.raises(ValueError, match="td_native"):
            _local_sdk_requirement(compute_type, runtime_trust)
        return
    requirement = _local_sdk_requirement(compute_type, runtime_trust)
    _install_local_sdk(image, compute_type, runtime_trust)

    assert requirement.startswith(expected)
    assert f"pip install '{requirement}'" in str(image)
    # The default posture (td_native) installs no graval extra for either compute type.
    assert DEFAULT_RUNTIME_TRUST == "td_native"
    assert _local_sdk_requirement(compute_type).startswith("chutes==")


def test_image_identity_ignores_runtime_trust():
    """Posture is not identity: the validator's image_id_for() formula is unchanged."""
    image = Image(username="alice", name="model", tag="v1")
    gpu = str(uuid.uuid5(uuid.NAMESPACE_OID, "alice/model:v1:gpu"))
    assert image.uid_for("gpu") == gpu
    assert image_id_for("alice", "model", "v1", "gpu") == gpu
    assert "runtime_trust" not in inspect.signature(image_id_for).parameters
    assert "runtime_trust" not in inspect.signature(Image.uid_for).parameters


def test_build_command_exposes_runtime_trust_option_with_td_native_default():
    parameter = inspect.signature(build_image).parameters["runtime_trust"]
    option = parameter.default
    assert isinstance(option, typer.models.OptionInfo)
    assert option.default == "td_native" == DEFAULT_RUNTIME_TRUST
    assert "managed confidential guests" in option.help and "fresh tag" in option.help
    assert RUNTIME_TRUSTS == ("td_native",)
    # An unknown posture is refused by the CLI before any build work.
    with pytest.raises(SystemExit):
        build_image("module:chute", runtime_trust="aegis")


class _Response:
    def __init__(self, status: int, body: str):
        self.status = status
        self._body = body

    async def text(self) -> str:
        return self._body

    async def json(self):
        return json.loads(self._body)


@pytest.fixture
def captured_logs():
    messages: list[str] = []
    handle = logger.add(lambda message: messages.append(message.record["message"]), level="DEBUG")
    try:
        yield messages
    finally:
        logger.remove(handle)


API_DETAILS = (
    "TD-native GPU images require the gpu_per_workload_td_v1 capability "
    "(GPU_PER_WORKLOAD_TD_V1_ENABLED) on this validator.",
    "TD-native GPU images require an image builder SDK >= 0.6.13 (this validator builds chutes "
    "0.4.46); the image would be unverifiable and unplaceable.",
    "Image model:v1 was previously built and pushed under this account; GPU image identity is "
    "never changed in place, rebuild under a fresh tag.",
)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 409])
@pytest.mark.parametrize("detail", API_DETAILS)
async def test_build_remote_prints_api_detail_on_400_and_409(captured_logs, status, detail):
    response = _Response(status, json.dumps({"detail": detail}).decode())
    assert await _build_response_data(response) is None
    assert captured_logs == [f"Build request refused ({status}): {detail}"]


@pytest.mark.asyncio
async def test_build_remote_refusal_falls_back_to_the_raw_body(captured_logs):
    assert await _build_response_data(_Response(409, "<html>gateway</html>")) is None
    assert captured_logs == ["Build request refused (409): <html>gateway</html>"]
    captured_logs.clear()
    # A JSON body without a detail key is printed verbatim too.
    assert await _build_response_data(_Response(400, '{"error": "x"}')) is None
    assert captured_logs == ['Build request refused (400): {"error": "x"}']


@pytest.mark.asyncio
async def test_build_remote_keeps_the_401_and_generic_branches_and_accepts_202(captured_logs):
    assert await _build_response_data(_Response(401, "")) is None
    assert captured_logs == ["Authorization error, please check your credentials."]
    captured_logs.clear()
    assert await _build_response_data(_Response(500, "boom")) is None
    assert captured_logs == ["Unexpected error uploading image data: boom"]
    captured_logs.clear()
    accepted = await _build_response_data(_Response(202, '{"image_id": "img-1"}'))
    assert accepted == {"image_id": "img-1"}
    assert captured_logs == []
    # _build_remote routes every response through this helper and forwards the posture.
    source = inspect.getsource(_build_remote)
    assert "data = await _build_response_data(response)" in source
    assert "runtime_trust=runtime_trust" in source
    assert "already exists!" not in source
