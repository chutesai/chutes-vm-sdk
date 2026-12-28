# chutes-vm-sdk

`chutes` is the Python package for vms.chutes.ai, and `vms` its command: sign in, save trust files,
and verify and connect to your confidential containers and VMs. Built into the
[runtime bundle](#runtime-bundle), the package is also the runtime inside every Container-kind image Chutes
runs (imported by digest, built from a Dockerfile or uploaded with `vms image upload`); chute
images ([docs/chutes.md](docs/chutes.md)) run it from their own Python.

It is a fork of the MIT-licensed [chutesai/chutes](https://github.com/chutesai/chutes) SDK (see
[NOTICE](NOTICE)). The `chutes` package on PyPI is that upstream SDK, not this client.

## Install

The usual way is the program client: the CLI bundle vms.chutes.ai serves on your Account page,
with the verifier. It pins every dependency by hash.
[chutesai/chutes-vm-client](https://github.com/chutesai/chutes-vm-client) rebuilds that bundle
from public sources and explains how to install it and compare it with the download.

To install from a checkout instead, with CPython 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/pip install .
```

The client runs on Linux x86-64 and arm64 (glibc 2.34 or later) and on macOS arm64, the platforms of
chutesai/chutes-vm-client's self-contained archives. A client installed this way has no default website, so website
commands need `--profile vms` (the bundle's client uses `vms` by default). Verification needs
[chutes-attest](https://github.com/chutesai/chutes-attest), which is not on PyPI;
`vms connect --help` prints the command that installs the pinned version. `exec`, `cp`, `logs`
and `ssh` run OpenSSH's `ssh` through `vms-tunnel`, the client's WireGuard tunnel in user space
(`tunnel/`, Go; `go build` there, or take it from the self-contained client), and need no root;
without `vms-tunnel`, `vms ssh` brings the tunnel up with `wg-quick` as before.
`vms connect` (a tunnel interface) runs `wg-quick` through `sudo` and needs `wireguard-tools`,
`wireguard-go`, `iproute2`, `openresolv` and `sudo` (Debian and Ubuntu package names).

## Use

```sh
export CHUTES_VMS_API_KEY=cvk_...         # Account → API keys on vms.chutes.ai, or: vms auth login
vms whoami
vms run ubuntu-24.04 --json               # review, trust save, launch, wait and verify
vms offers --kind gpu                     # GPUs by the hour: sizes, prices, what is free
vms run pytorch --gpu h200 --ttl 3h       # a container on one GPU (h200:8: all eight of a machine)
vms ps
vms exec CONTAINER_ID -- uname -a         # over the verified tunnel, no root
vms cp ./app CONTAINER_ID:/tmp/app
vms logs CONTAINER_ID --follow
vms rm CONTAINER_ID --yes
```

A vms API key is scoped (compute, connect, read, sandbox) and expires (1 to 90 days). The client
takes it from `CHUTES_VMS_API_KEY`, else from the file `vms auth login` saves
(`~/.chutes/profiles/vms.api-key.json`, mode 0600); `auth login` prints a short code and the site's
approval page, and you approve it there while signed in. The key goes only to vms.chutes.ai, as a
bearer credential to its public API (`/api/v1`), and is never printed.

`vms run IMAGE|OS` does in one command what the site's Deploy page and `trust save` do together:
it reviews the configuration, saves the review's trust file (checked against the keys built into
the client, written once to `~/.chutes/trust/<job id>.json`), launches, waits until the container
runs and verifies it once (the machine's hardware evidence, its base image and the signed runtime
statement). It never asks: it accepts the reviewed price and base-image policy and names both in
its result; `--policy-sha256` pins a Traditional Cloud offer's policy. By default it runs on the
cheapest offer (a bare-metal host at its smallest size); `--where`, `--tee`, `--region` and
`--offer` choose another (`vms offers` lists them). `ps`, `get`, `wait`, `stop`, `start`, `rm`
and `verify` manage containers; `vm create` makes an owner VM and unlocks it, with its key
backups written to `--backup-dir`; `volume`, `endpoint`, `image`, `ssh-key` and `billing` cover
the rest. `exec`, `cp`, `logs`, `ssh` and `connect` verify the machine against the trust file
before they reach it; `exec`, `cp` and `logs` keep a verified session for up to 10 minutes
([docs/agents.md](docs/agents.md#exec-cp-and-logs)).

`vms doctor` checks this computer first: Python, the platform, the verifier, the tunnel tools,
the key or CLI session and whether the site answers. A connection-only pairing
(`auth login --pairing`) still works for `trust save`, `connect` and `ssh`.

### Scripts and agents

Every command takes `--json`: standard output then carries one JSON result document, and a
failure's error object (`code`, `message`, `retryable`, `http_status`, `exit_code`, `request_id`,
`details`) is the last line of standard error. Exit codes name the kind of failure (3 no usable
key, 4 not permitted, 5 not found, 6 conflict, 7 funds, 8 wait timed out, 9 no capacity, 10
verification failed, 11 rate limited, 12 platform error). No prompt waits when a flag gives its
answer: `--yes` (or `CHUTES_VMS_YES=1`), `--passphrase-file`, `--phrase-file`, `--phrase-out`;
without a terminal and without the flag, a command exits 2 at once. Creates and changes take
`--idempotency-key` (a new one is made otherwise and named in the result), so a retry with the same
key returns the first result. [docs/agents.md](docs/agents.md) describes the contract, every code
and the retries.

```sh
vms doctor --json
vms run alpine-3.24 --idempotency-key "$RUN_ID" --json | jq -r .id
vms ps --json | jq -r '.items[].id'
vms rm "$ID" --yes --json
```

`scripts/live_smoke.py` runs the commands against vms.chutes.ai with a key from a file
(`CHUTES_VMS_LIVE_SMOKE=1 python3 scripts/live_smoke.py --key-file PATH`): it creates, verifies and
removes the cheapest container.

### Coding agents

`vms mcp` serves the client's tools to a coding agent over MCP on standard input and output
(`claude mcp add vms -- vms mcp`, `codex mcp add vms -- vms mcp`): each tool runs here, with this
computer's key and trust files, and answers what the command's `--json` prints; tools that stop or
delete need `confirm: true`. `vms skill install` writes the vms skill (`SKILL.md`) for Claude Code
and Codex, and `vms docs` prints the documentation offline. [docs/mcp.md](docs/mcp.md) describes
all three.

[docs/chutes.md](docs/chutes.md) covers defining chutes (images, cords, node selectors) with this
package.

## Verification

Before `vms connect` or `vms ssh` sends a key or opens a tunnel, the client verifies the
machine with chutes-attest: fresh Intel TDX or AMD SEV-SNP evidence bound to the instance's
attested TLS key, checked against the reference values of the signed base image named in your
trust file. On Google Cloud Intel TDX it also checks Google's provenance of the instance; on bare
metal, the release receipt, under the receipt anchors built into the client. It then requires a
fresh runtime statement, signed by the attested agent key, to name the owner, job, placement,
container image digest and code hash the trust file records. Any failure stops the connection.

A pass relies on the site keys built into the client, on the launch record and base image the
website named at review (fixed in the trust file from then on), and on the attestation roots of
the hardware vendors (and, on Google Cloud, of Google).
[docs/release-receipt-verification.md](docs/release-receipt-verification.md),
[docs/vm.md](docs/vm.md) and [docs/endpoints.md](docs/endpoints.md) describe the receipt, owner-VM
and endpoint paths.

## Runtime bundle

The runtime bundle is a self-contained `/chutes` directory: CPython, this package and its
dependencies, OpenSSH and a launcher, built to run on any linux/amd64 image without using the
image's own libraries. The Chutes validator adds it to Container-kind images as one layer, and the
client pins that layer in `chutes/entrypoint/runtime_bundle_pins.json`: `vms image upload`
and `vms image unlock` refuse an image whose final manifest or configuration adds anything
else.

Build the bundle (twice, the two builds must be identical) and print its layer pin:

```sh
make runtime-bundle BUILDER=buildah   # or podman, docker
make -s runtime-pin
```

The pin must equal the `vms` entry of the table the client carries:

```sh
diff <(make -s runtime-pin | jq -S .) \
  <(jq -S .profiles.vms chutes/entrypoint/runtime_bundle_pins.json) && echo equal
```

The bundle tar is built inside the digest-pinned Debian image and does not depend on the host.
The wheels and the pin's `layer_digest` and `layer_size` are zlib output of the host Python: build
them with stock zlib 1.3.x (zlib-ng, as on Fedora 40 and later, gives other bytes).

[runtime-bundle/README.md](runtime-bundle/README.md) describes the bundle, its inputs and the
layer.

## Development

```sh
make test
```

`make test` builds a virtual environment from the hash-locked `requirements-test.txt` (CPython
3.12), downloads the pinned cosign for the receipt tests and runs the suite; a skipped test fails
the run, and `PYTEST_ARGS` passes extra pytest arguments. It needs network access to PyPI and
GitHub (cosign and chutes-attest). CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs
`make test` on Ubuntu 24.04.

`make wheel` builds the client wheel reproducibly into `out/wheel/`, and `make lock` re-resolves
`requirements-test.txt` (it needs uv). `make wheel` and `make runtime-wheel` run with
`PATH=/usr/bin:/bin`, so they need `/usr/bin/python3.12` or `PYTHON=/path/to/python3.12`; the
bytes depend on zlib as [Runtime bundle](#runtime-bundle) describes.

## Layout

| Path | Contents |
|---|---|
| `chutes/` | The package: the CLI (`cli.py`, its contract for scripts in `cli_contract.py`), chute and image definitions (`chute/`, `image/`), commands and runtime (`entrypoint/`), the endpoint client (`endpoint/`) |
| `chutes/entrypoint/runtime_bundle_pins.json` | The runtime bundle layer pin the client checks |
| `docs/` | Guides: scripts and agents, chutes, endpoints, owner VMs, release receipts |
| `examples/` | Example chutes |
| `runtime-bundle/` | The runtime bundle recipe and its lock |
| `tunnel/` | `vms-tunnel`, the client's WireGuard tunnel in user space (Go: wireguard-go with its gVisor network stack; `go.sum` pins every module) |
| `scripts/` | The reproducible wheel build and the no-skip check of the test run |
| `tests/` | The test suite |
| `Makefile` | `test`, `wheel`, `runtime-wheel`, `runtime-bundle`, `runtime-pin`, `lock`, `tunnel-test` |
| `.github/workflows/ci.yml` | Runs `make test` and `make tunnel-test` |

## Licence

[PolyForm Shield 1.0.0](https://polyformproject.org/licenses/shield/1.0.0) ([LICENSE](LICENSE)):
any use, including commercial, except providing a product that competes with Chutes. The code
from chutesai/chutes at commit 08d79872 stays available under the MIT License; see
[NOTICE](NOTICE).
