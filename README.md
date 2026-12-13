# chutes-vm-sdk

`chutes` is the Python package and command for vms.chutes.ai: sign in, save trust files, and verify
and connect to your confidential containers and VMs. The command is also installed as `vms`. Built into the
[runtime bundle](#runtime-bundle), it is also the runtime inside every Container-kind image Chutes
runs (imported by digest, built from a Dockerfile or uploaded with `chutes image upload`); chute
images ([docs/chutes.md](docs/chutes.md)) run it from their own Python.

It is a fork of the MIT-licensed [chutesai/chutes](https://github.com/chutesai/chutes) SDK (see
[NOTICE](NOTICE)). The `chutes` package on PyPI is that upstream SDK, not this client.

## Install

The usual way is the program client: the `chutes` CLI bundle vms.chutes.ai serves on your Account
page, with the verifier. It pins every dependency by hash.
[chutesai/chutes-vm-client](https://github.com/chutesai/chutes-vm-client) rebuilds that bundle
from public sources and explains how to install it and compare it with the download.

To install from a checkout instead, with CPython 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/pip install .
```

The client runs on Linux x86-64. A client installed this way has no default website, so website
commands need `--profile vms` (the bundle's client uses `vms` by default). Verification needs
[chutes-attest](https://github.com/chutesai/chutes-attest), which is not on PyPI;
`chutes connect --help` prints the command that installs the pinned version. Tunnels run
`wg-quick` through `sudo` and need `wireguard-tools`, `wireguard-go`, `iproute2`, `openresolv`,
`openssh-client` and `sudo` (Debian and Ubuntu package names).

## Use

```sh
chutes auth login --profile vms
chutes trust save --profile vms --review REVIEW_ID
chutes connect --profile vms --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
chutes ssh --profile vms --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
chutes connect --iface chutes0 --down
```

`chutes doctor` checks this computer first: Python, the platform, the verifier, the tunnel tools,
the CLI session and whether the site answers. `auth login` prints a short code and the site's
approval page; approve the code there while signed in to vms.chutes.ai. Run `trust save` when you review a deployment on the site, before you
deploy it (the review shows its id): it checks what the site shows against the keys built into the
client and writes the trust file `~/.chutes/trust/<job id>.json` once. `connect` verifies the
machine against that file and brings up a WireGuard tunnel to the job; `ssh` does the same and
opens a shell; `connect --down` removes the tunnel.

### Scripts and agents

Every command takes `--json`: standard output then carries one JSON result document, and a
failure's error object (`code`, `message`, `retryable`, `http_status`, `exit_code`) is the last
line of standard error. Exit codes name the kind of failure (3 not signed in, 5 not found, 10
verification failed, 11 rate limited, 12 platform error, and more). No prompt waits when a flag
gives its answer: `--yes` (or `CHUTES_VMS_YES=1`), `--passphrase-file`, `--phrase-file`,
`--phrase-out`; without a terminal and without the flag, a command exits 2 at once. A rate-limited
read is sent again after the site's `Retry-After`. [docs/agents.md](docs/agents.md) describes the
contract, every code and the retries.

```sh
chutes doctor --json
chutes volume list --json | jq -r '.items[].id'
chutes volume delete VOLUME_ID --yes --json
```

[docs/chutes.md](docs/chutes.md) covers defining chutes (images, cords, node selectors) with this
package.

## Verification

Before `chutes connect` or `chutes ssh` sends a key or opens a tunnel, the client verifies the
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
client pins that layer in `chutes/entrypoint/runtime_bundle_pins.json`: `chutes image upload`
and `chutes image unlock` refuse an image whose final manifest or configuration adds anything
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
| `scripts/` | The reproducible wheel build and the no-skip check of the test run |
| `tests/` | The test suite |
| `Makefile` | `test`, `wheel`, `runtime-wheel`, `runtime-bundle`, `runtime-pin`, `lock` |
| `.github/workflows/ci.yml` | Runs `make test` |

## Licence

[PolyForm Shield 1.0.0](https://polyformproject.org/licenses/shield/1.0.0) ([LICENSE](LICENSE)):
any use, including commercial, except providing a product that competes with Chutes. The code
from chutesai/chutes at commit 08d79872 stays available under the MIT License; see
[NOTICE](NOTICE).
