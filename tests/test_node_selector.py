import pytest
from pydantic import ValidationError
from chutes.chute import NodeSelector


# --- GPU path (the default) ---


def test_defaults_are_gpu():
    ns = NodeSelector()
    assert ns.compute_type == "gpu"
    assert ns.gpu_count == 1
    assert ns.min_vram_gb_per_gpu == 16
    assert ns.max_hourly_price_per_gpu is None
    assert ns.include is None
    assert ns.exclude is None
    assert ns.dynamic is False


def test_compute_type_absent_defaults_to_gpu():
    ns = NodeSelector(gpu_count=2, min_vram_gb_per_gpu=80)
    assert ns.compute_type == "gpu"
    assert ns.gpu_count == 2
    assert ns.min_vram_gb_per_gpu == 80


def test_gpu_explicit_values():
    ns = NodeSelector(
        compute_type="gpu",
        gpu_count=8,
        min_vram_gb_per_gpu=140,
        max_hourly_price_per_gpu=9.99,
        include=["a100", "h100"],
        exclude=["a6000"],
    )
    assert ns.gpu_count == 8
    assert ns.min_vram_gb_per_gpu == 140
    assert ns.max_hourly_price_per_gpu == 9.99
    assert ns.include == ["a100", "h100"]
    assert ns.exclude == ["a6000"]


@pytest.mark.parametrize("gpu_count", [0, 9, 100])
def test_gpu_count_out_of_range_rejected(gpu_count):
    with pytest.raises(ValidationError):
        NodeSelector(gpu_count=gpu_count)


@pytest.mark.parametrize("min_vram", [15, 141])
def test_min_vram_out_of_range_rejected(min_vram):
    with pytest.raises(ValidationError):
        NodeSelector(min_vram_gb_per_gpu=min_vram)


@pytest.mark.parametrize("price", [0, 10, 25.0])
def test_max_hourly_price_out_of_range_rejected(price):
    with pytest.raises(ValidationError):
        NodeSelector(max_hourly_price_per_gpu=price)


# --- CPU path ---


def test_cpu_basic():
    ns = NodeSelector(compute_type="cpu", cpu_cores=4, ram_gb=8)
    assert ns.compute_type == "cpu"
    # gpu_count is always treated as 0 for CPU chutes.
    assert ns.gpu_count == 0
    assert ns.cpu_cores == 4
    assert ns.ram_gb == 8
    assert ns.min_benchmark_score is None


def test_cpu_defaults():
    ns = NodeSelector(compute_type="cpu")
    assert ns.gpu_count == 0
    assert ns.cpu_cores == 1
    assert ns.ram_gb == 1


def test_cpu_min_benchmark_score():
    ns = NodeSelector(compute_type="cpu", cpu_cores=16, ram_gb=32, min_benchmark_score=123.5)
    assert ns.min_benchmark_score == 123.5


def test_cpu_does_not_validate_gpu_fields():
    # GPU fields are ignored for CPU chutes: even a gpu_count that would be
    # invalid for a GPU chute is accepted and normalized to 0.
    ns = NodeSelector(compute_type="cpu", cpu_cores=4, ram_gb=8, gpu_count=99)
    assert ns.gpu_count == 0


@pytest.mark.parametrize("cpu_cores", [0, 257])
def test_cpu_cores_out_of_range_rejected(cpu_cores):
    with pytest.raises(ValidationError):
        NodeSelector(compute_type="cpu", cpu_cores=cpu_cores)


@pytest.mark.parametrize("ram_gb", [0, 2049])
def test_ram_gb_out_of_range_rejected(ram_gb):
    with pytest.raises(ValidationError):
        NodeSelector(compute_type="cpu", ram_gb=ram_gb)


def test_invalid_compute_type_rejected():
    with pytest.raises(ValidationError):
        NodeSelector(compute_type="tpu")


def test_dynamic_selector_round_trips_and_unknown_fields_are_rejected():
    selector = NodeSelector(dynamic=True)
    assert selector.model_dump()["dynamic"] is True
    assert NodeSelector(**selector.model_dump()).dynamic is True
    with pytest.raises(ValidationError):
        NodeSelector(unknown_selector_field=True)


# --- Serialization (the deploy payload's node_selector.model_dump()) ---


EXPECTED_KEYS = {
    "compute_type",
    "gpu_count",
    "min_vram_gb_per_gpu",
    "max_hourly_price_per_gpu",
    "include",
    "exclude",
    "dynamic",
    "cpu_cores",
    "ram_gb",
    "min_benchmark_score",
}


def test_gpu_serialization_includes_every_field():
    data = NodeSelector().model_dump()
    assert set(data) == EXPECTED_KEYS
    assert data["compute_type"] == "gpu"
    assert data["gpu_count"] == 1
    assert data["dynamic"] is False
    assert data["cpu_cores"] == 1
    assert data["ram_gb"] == 1
    assert data["min_benchmark_score"] is None


def test_cpu_serialization():
    ns = NodeSelector(compute_type="cpu", cpu_cores=4, ram_gb=8, min_benchmark_score=10.0)
    data = ns.model_dump()
    assert set(data) == EXPECTED_KEYS
    assert data["compute_type"] == "cpu"
    assert data["gpu_count"] == 0
    assert data["cpu_cores"] == 4
    assert data["ram_gb"] == 8
    assert data["min_benchmark_score"] == 10.0


def test_cpu_serialization_round_trip():
    ns = NodeSelector(compute_type="cpu", cpu_cores=4, ram_gb=8)
    # The serialized payload (gpu_count=0) must parse back into an equivalent model.
    rebuilt = NodeSelector(**ns.model_dump())
    assert rebuilt.model_dump() == ns.model_dump()
    assert rebuilt.compute_type == "cpu"
    assert rebuilt.gpu_count == 0
