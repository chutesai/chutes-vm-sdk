"""
Minimal CPU-only (GPU-less) TEE chute.

This shows how to author a chute that runs entirely on CPU inside the TEE, with
no GPU/CUDA assumptions whatsoever. The key differences from a GPU chute are:

  * The node selector requests CPU compute via ``compute_type="cpu"`` and sizes
    the instance with ``cpu_cores`` and ``ram_gb`` instead of GPUs.
  * Nothing imports ``torch``/CUDA (at module load or anywhere else), and the
    cord performs ordinary CPU work.

TEE is still mandatory, hence ``tee=True``.
"""

import os
import hashlib
from pydantic import BaseModel, Field
from chutes.image import Image
from chutes.chute import Chute, NodeSelector

# A plain python base image is all a CPU chute needs - no CUDA packages required.
image = Image(
    username="test",
    name="cpu-test",
    tag="0.0.2",
    readme="## Minimal CPU-only chute (no CUDA)",
).from_base("parachutes/base-python:3.12.7")

chute = Chute(
    username="test",
    name="cpu-test",
    tagline="A tiny CPU-only TEE chute",
    readme="## CPU Example\n\nRuns trivial CPU work (iterated hashing) with no GPU.",
    image=image,
    # CPU-only node selector: no GPUs are requested. ``compute_type="cpu"`` tells
    # the platform to schedule this on CPU-only TEE hardware, sized by cpu_cores/ram_gb.
    node_selector=NodeSelector(
        compute_type="cpu",
        cpu_cores=4,
        ram_gb=8,
    ),
    # TEE is mandatory on chutes.
    tee=True,
    concurrency=4,
)


class HashArgs(BaseModel):
    text: str = Field(..., max_length=10_000)
    rounds: int = Field(1, ge=1, le=1_000_000)


class HashResult(BaseModel):
    algorithm: str
    rounds: int
    digest: str
    cpu_cores: int


@chute.cord(public_api_path="/hash", method="POST")
async def iterated_hash(self, args: HashArgs) -> HashResult:
    """
    Pure-CPU work: iteratively SHA-256 the input ``rounds`` times. No torch/CUDA.
    """
    digest = args.text.encode()
    for _ in range(args.rounds):
        digest = hashlib.sha256(digest).digest()
    return HashResult(
        algorithm="sha256",
        rounds=args.rounds,
        digest=digest.hex(),
        cpu_cores=os.cpu_count() or 1,
    )
