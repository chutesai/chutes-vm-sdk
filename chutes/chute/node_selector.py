"""
Node selection filtering.
"""

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from typing import List, Optional


class NodeSelector(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Type of compute the chute requires: "gpu" (default) or "cpu".
    compute_type: str = "gpu"

    # GPU selection criteria. Used only when compute_type == "gpu". The bounds mirror the
    # Chutes validator's NodeSelector model, so the SDK and validator accept the same values.
    gpu_count: Optional[int] = Field(1, ge=1, le=8)
    min_vram_gb_per_gpu: Optional[int] = Field(16, ge=16, le=140)
    max_hourly_price_per_gpu: Optional[float] = Field(None, gt=0, lt=10)
    exclude: Optional[List[str]] = None
    include: Optional[List[str]] = None
    dynamic: Optional[bool] = False

    # CPU selection criteria. Used only when compute_type == "cpu".
    cpu_cores: int = Field(1, ge=1, le=256)
    ram_gb: int = Field(1, ge=1, le=2048)
    min_benchmark_score: Optional[float] = None

    @model_validator(mode="before")
    @classmethod
    def _drop_gpu_count_for_cpu(cls, data):
        """
        For CPU node selectors there are no GPUs. Drop any supplied gpu_count before field
        validation (it is forced to 0 afterwards) so the GPU-only ge=1 constraint never
        rejects a CPU selector, and so a serialized CPU selector (gpu_count=0) round-trips.
        """
        if isinstance(data, dict):
            compute_type = str(data.get("compute_type") or "gpu").lower()
            if compute_type == "cpu" and "gpu_count" in data:
                data = {k: v for k, v in data.items() if k != "gpu_count"}
        return data

    @field_validator("compute_type")
    def validate_compute_type(cls, value):
        """Only "gpu" (default) and "cpu" compute types are supported."""
        normalized = str(value or "gpu").lower()
        if normalized not in ("gpu", "cpu"):
            raise ValueError(f"Invalid compute_type: {value!r} (must be 'gpu' or 'cpu')")
        return normalized

    @model_validator(mode="after")
    def _force_cpu_gpu_count(self) -> "NodeSelector":
        """CPU node selectors never consume GPUs: gpu_count is always treated as 0."""
        if self.compute_type == "cpu":
            self.gpu_count = 0
        return self
