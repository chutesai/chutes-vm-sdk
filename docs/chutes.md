# Defining chutes

This package defines chutes in Python: the container image, the application and its functions,
and the hardware it needs. `chutes build` and `chutes deploy` send them to the Chutes API your
configuration names: `[api] base_url` in `~/.chutes/config.ini`, else `$CHUTES_API_URL`, else
https://api.chutes.ai. Accounts, API keys, sharing, pricing and billing on api.chutes.ai are
described in the [chutesai/chutes](https://github.com/chutesai/chutes) guide.

`chutes run`, the runtime of this package, serves a chute only in a confidential (TEE) launch
from the Chutes validator; `--dev` runs it without one for local testing
([Run locally](#run-locally)). `Chute` and the templates default to `tee=True`; the API refuses a
chute with `tee=False`.

## Terms

- **Image**: the container image a chute runs on, described with `chutes.image.Image`.
- **Chute**: `chutes.chute.Chute`, a FastAPI application with its deployment settings.
- **Cord**: one function of a chute that callers invoke, comparable to one FastAPI route.
- **Node selector**: `chutes.chute.NodeSelector`, the hardware the chute needs.

## Images

`Image(username, name, tag, readme="")` starts from `parachutes/python:3.12`; `from_base`
replaces the base. Each other method adds a directive in order: `run_command`, `apt_install`,
`apt_remove`, `with_env`, `add`, `set_user`, `set_workdir`, `with_python` (builds CPython from
source), `with_entrypoint` and `with_maintainer`.

The image builder installs the SDK into the image as the user `chutes` with `pip`, so the image
needs that user and a Python with `pip` first on `PATH`; a GPU image also needs CUDA.
`parachutes/python:3.12` has all of these.
[`examples/docker_image_chute.py`](../examples/docker_image_chute.py) prepares a stock Docker Hub
image.

## Chutes and cords

```python
from typing import Optional
from pydantic import BaseModel, Field
from chutes.chute import Chute, NodeSelector
from chutes.image import Image

image = (
    Image(username="myuser", name="example", tag="0.1")
    .from_base("parachutes/python:3.12")
    .run_command("pip install numpy")
)

chute = Chute(
    username="myuser",
    name="example",
    readme="## Example chute",
    image=image,
    node_selector=NodeSelector(gpu_count=1),
    concurrency=4,
    tee=True,
)


class EchoArgs(BaseModel):
    text: str = Field(..., max_length=100)
    repeat: int = Field(1, ge=1, le=10)


class EchoOutput(BaseModel):
    text: str
    length: int


@chute.on_startup()
async def initialize(self):
    self.prefix = "echo: "


@chute.cord(public_api_path="/echo", public_api_method="POST")
async def echo(self, args: EchoArgs) -> EchoOutput:
    text = self.prefix + " ".join([args.text] * args.repeat)
    return EchoOutput(text=text, length=len(text))
```

- `@chute.on_startup()` functions run when the chute starts on its instance, before it serves
  requests (`priority`, default 50, orders them; lower runs first). `@chute.on_shutdown()` is the
  counterpart.
- `@chute.cord()` functions run inside the chute, never in your local client. The SDK derives
  each cord's input and output JSON schema from its type hints and sends them with the
  deployment, so give every cord type hints. `minimal_input_schema` names a smaller model with
  only the fields a caller must send.
- `public_api_path` and `public_api_method` set the route callers use for the cord. Set
  `output_content_type` when the cord returns anything other than `application/json`.
- A passthrough cord (`passthrough=True`, `passthrough_path`, `passthrough_port`) forwards the
  request to a server the chute starts itself, for example one written in another language. The
  vLLM template, [`chutes/chute/template/vllm.py`](../chutes/chute/template/vllm.py), uses
  passthrough cords.
- `@chute.job()` defines a long-running job instead of a cord;
  [`examples/ssh_dev_chute.py`](../examples/ssh_dev_chute.py) and
  [`examples/jupyter_chute.py`](../examples/jupyter_chute.py) are jobs.

These `Chute` arguments control scaling:

- `concurrency` (default 1): the most requests one instance handles at once. It can be high
  where the server batches requests (vLLM and SGLang, based on their maximum sequences); leave it
  at 1 where requests contend for the same resources.
- `max_instances` (default 1): the most instances at a time.
- `scaling_threshold` (default 0.75): the average share of `concurrency` in flight per instance
  at which another instance starts, while there are fewer than `max_instances`.
- `shutdown_after_seconds` (default 300): how long an instance stays up after its last request.

## Hardware

### Node selector

```python
node_selector=NodeSelector(
    gpu_count=1,
    # All options:
    # compute_type: str = "gpu"                         # "gpu" (default) or "cpu"
    # gpu_count: int = 1                                # 1-8 (gpu only; always 0 for cpu)
    # min_vram_gb_per_gpu: int = 16                     # 16-140 (gpu only)
    # max_hourly_price_per_gpu: Optional[float] = None  # 0 < x < 10 (gpu only)
    # include: Optional[List[str]] = None
    # exclude: Optional[List[str]] = None
    # dynamic: Optional[bool] = False                   # sent to the API as given
    # cpu_cores: int = 1                                # 1-256 (cpu only)
    # ram_gb: int = 1                                   # 1-2048 (cpu only)
    # min_benchmark_score: Optional[float] = None       # cpu only
),
```

`include` and `exclude` take the short identifiers of GPU models, such as `"a6000"` or `"h100"`;
https://api.chutes.ai/pricing lists them. `max_hourly_price_per_gpu=1.50` excludes every GPU type
that costs more than $1.50 an hour. The selector refuses unknown fields and values outside these
ranges.

### CPU-only chutes

For a chute without GPUs (still inside a TEE), set `compute_type="cpu"` and size the instance with
`cpu_cores` and `ram_gb`:

```python
from chutes.chute import Chute, NodeSelector
from chutes.image import Image

image = Image(
    username="myuser", name="cpu-example", tag="0.0.1"
).from_base("parachutes/base-python:3.12.7")

chute = Chute(
    username="myuser",
    name="cpu-example",
    image=image,
    node_selector=NodeSelector(
        compute_type="cpu",
        cpu_cores=4,
        ram_gb=8,
    ),
    tee=True,
)
```

With `compute_type="cpu"` the GPU fields are ignored (`gpu_count` always serializes as `0`), and no
GPU or CUDA is needed at runtime. [`examples/cpu_chute.py`](../examples/cpu_chute.py) is a complete
example.

## Templates

`chutes.chute.template` builds whole chutes for common servers: `build_vllm_chute`,
`build_sglang_chute`, `build_embedding_chute` and `build_diffusion_chute`. Each returns a
`ChutePack` whose `chute` attribute is the chute, and `chutes build` and `chutes deploy` accept
either.

```python
from chutes.chute import NodeSelector
from chutes.chute.template.vllm import build_vllm_chute

chute = build_vllm_chute(
    username="myuser",
    readme="## Meta Llama 3.2 1B Instruct",
    model_name="unsloth/Llama-3.2-1B-Instruct",
    revision="MODEL_COMMIT",  # the Hugging Face commit to serve; required
    node_selector=NodeSelector(gpu_count=1),
    tee=True,
)
```

Without `image=`, a template uses its standard image (`chutes.image.standard`), which needs no
build. `examples/` holds more chutes built on templates.

## External egress

`allow_external_egress` decides whether outbound network connections are blocked once the chute
has run all its `on_startup` hooks (which usually need the network, for example to download model
weights). Local connections are always allowed, so a chute can proxy to a server it runs itself
(SGLang, ComfyUI and so on). The default is `False`: a `Chute(..)` without the argument and the
vLLM, SGLang and embedding templates block external egress once the chute is activated (the
storage templates pass `True`). A vision language model served with SGLang or vLLM that fetches
`image_url` inputs needs `allow_external_egress=True`.

## Build, deploy and run

### Build

Images are built remotely by the Chutes image builder. With the example above in `example.py`:

```bash
chutes build example:chute --wait
```

- `--wait` streams the build logs; without it, the command returns and the image becomes
  available when the build finishes.
- `--public` makes the image available to every user.
- `--include-cwd` adds the whole current directory to the image at `/app`.
- `--debug` adds debug logging.

A chute whose image is a name (a template's standard image, for example) needs no build.

### Deploy

```bash
chutes deploy example:chute --accept-fee
```

The image must be built first. When the API charges a deployment fee, the deploy is refused with
the fee in its error until you pass `--accept-fee`.

### Isolated chutes

`chutes deploy example:chute --isolated-netuid N --accept-fee` deploys a chute isolated for the
integrated subnet with netuid N (1-65535). Only that subnet's role holders may invoke it, use its
end-to-end encrypted path or create jobs on it: not the public, and not you or the users you share
it with unless you hold the role yourself. You still own its metadata, source and evidence, and can
delete it.

- An unlimited developer, a subnet admin of N or a miner registered on N may deploy it. The chute
  must not allow external egress and cannot be public, and a chute whose name matches an
  integrated subnet must name that subnet.
- The isolation is fixed at creation. A redeploy cannot add, change or remove it, and
  deleting and re-creating the chute under the same name keeps it; deploy under a new name
  instead.
- The CLI checks that the API recorded the isolation and exits 1 otherwise ("NOT isolated"). With
  the option, every refusal exits 1 with the API's reason.
- Each placement's runtime statement names N (`workload.isolated_netuid`), and
  `chutes-attest verify --require-isolated N` (or an intent pinning `"isolated_netuid"`) checks
  it per instance. Invoke and verify an isolated chute by its `chute_id`, never by its name (a name
  resolves across users), and pin `chute_id` and `owner`.

### Run locally

`chutes run --dev` serves a chute without a TEE launch, transport encryption or validator
authentication, for testing. Run it where the chute's module and dependencies are installed (in
its image, for example), with `CHUTES_EXECUTION_CONTEXT=REMOTE` so startup hooks and cords run:

```bash
CHUTES_EXECUTION_CONTEXT=REMOTE chutes run example:chute --dev --port 8000
```

In dev mode each cord is served on its `public_api_path` and `public_api_method` and takes a plain
JSON body:

```bash
curl -XPOST http://127.0.0.1:8000/echo -H 'content-type: application/json' \
  -d '{"text": "hello", "repeat": 2}'
```
