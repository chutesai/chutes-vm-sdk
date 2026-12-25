# Endpoints

An endpoint is a vms.chutes.ai container deployment (or your own TDX VM image, see
[TDX VM endpoints](#tdx-vm-endpoints)) that also serves declared HTTP routes through the site
validator. Its id is the deployment's chute id. `vms endpoint` calls one as a caller
(isolated mode) or as its owner (owner mode).

Pair the CLI with the site first: `vms auth login`. The program client (the CLI bundle
vms.chutes.ai serves, with the verifier) uses the `vms` profile by default; a client
installed from a checkout of this repository needs `--profile vms` on every website command.

## Save the trust file

Save the endpoint's trust file once. It holds the site's signed base image (Google Cloud) or the
release receipt (bare metal), checked against the keys built into this client, plus the endpoint's
owner, routes and the image digests and code hashes you accept:

```bash
vms endpoint trust save <endpoint id> [--image-digest sha256:...] [--code-sha256 <hex>] [--callers <user id>]
```

Each option takes one value and can be repeated. Without `--image-digest` or `--code-sha256`, the
file pins the digest and hash the site's launch record names. The file is
`~/.chutes/endpoints/<endpoint id>.json` (mode 0600), and it is never rewritten.

The file also keeps the endpoint's callers, the accounts allowed to call it, and `trust save`
prints them. With `--callers`, the save refuses unless the set is exactly the one you name.

Every listed caller is trusted as much as the owner's code. The owner chooses the set, and the
endpoint's code can answer any caller with whatever it received, so a caller the owner controls
can receive everything the endpoint receives.

Before it verifies an instance, `vms endpoint call` reads the endpoint's current view through
the website with your paired session; a trust file always uses the website it was saved from. The
call is refused if the callers, owner, mode or routes differ from the trust file. An endpoint key
alone cannot read the view.

## Keys

Create a key. It is shown once; `--out` writes it to a new mode-0600 file instead:

```bash
vms endpoint keys create <endpoint id> --name my-caller --out ~/.chutes/my-endpoint.key
vms endpoint keys list <endpoint id>
vms endpoint keys revoke <endpoint id> <key id>
```

## Call a route

The key comes from `--key-file` or `$CHUTES_ENDPOINT_KEY`, never from the command line:

```bash
vms endpoint call <endpoint id> /v1/generate --data '{"text": "..."}' --key-file ~/.chutes/my-endpoint.key [--details]
vms endpoint call <endpoint id> /v1/stream --data @body.json --stream --key-file ~/.chutes/my-endpoint.key
```

Before anything is encrypted, the client verifies the instance's runtime statement, which it
fetches through the endpoint's evidence route with a fresh nonce. It applies the checks
`vms connect` applies to a job:

- the hardware quote;
- on Google Cloud, the signed base image (including its firmware floor) and the instance's
  identity: on Intel TDX the validator's signed identity statement for the instance and Google's
  provenance of it, on AMD SEV-SNP that the Google key signing its vTPM quote is that instance's;
- on bare metal, the release receipt;
- the statement's signature and freshness;
- debug off and no development flag;
- the statement names the endpoint's owner, the endpoint's chute and a job, a pinned image digest
  and code hash, and the listed instance, end-to-end encryption key and serving key;
- isolation: an isolated endpoint's statement states the machine's isolation for exactly the trust
  file's callers ([Isolated endpoints](#isolated-endpoints)); an owner-mode endpoint's states none.

Only then is the request encrypted to the instance's attested ML-KEM-768 key. The site validator
relays ciphertext, and the answer is decrypted on your computer. A verdict is reused for at most
15 minutes, and only for the instance key it verified. For an endpoint on a GPU machine, NVIDIA
verifies as many GPUs as the trust file's reference names, and their NVSwitches, so your computer
has to reach `nras.attestation.nvidia.com`. While the machine is busy with the checks of other
callers, the client asks again after the time the answer names, at most 5 times and within
`CHUTES_VMS_RETRY_WAIT` (300 seconds). Any failure refuses the call, and nothing
is sent. `--details` prints every check.

## Python

```python
from chutes.endpoint import EndpointClient, website_view
from chutes.endpoint.trust import VALIDATOR_ORIGINS

client = EndpointClient(
    VALIDATOR_ORIGINS["vms"], endpoint_id, key, "~/.chutes/endpoints/<endpoint id>.json",
    view=website_view(),
)
answer = client.call("/v1/generate", {"text": "..."})
for chunk in client.call("/v1/stream", {"text": "..."}, stream=True):
    ...
```

Pass a view source: `view=website_view()` (after `vms auth login`; `website_view("vms")` names
the site). Without one, the client refuses with `endpoint_callers_unchecked`.

## What the encryption covers

Calls use E2E v2 (ML-KEM-768, HKDF-SHA256 and ChaCha20-Poly1305). Inside the encryption:

- a request names the endpoint, the instance it was encrypted for, the route path, whether it
  streams, a fresh nonce and your computer's clock. The instance's runtime compares each with its
  own identity and the routes it serves, and refuses a nonce it has accepted before or a time
  outside its window (2 minutes behind its clock, 1 minute ahead);
- an answer's HTTP status and body are sealed together and bound to the request. The client takes
  the status from the sealed answer only, refuses an answer whose presented status differs, and
  treats an unsealed answer as a failure;
- a stream's chunks are numbered, and the stream ends with a sealed end marker, so a gap, a
  reordering or a cut stream is refused. Chunks are returned as they arrive; a stream is complete
  only when its iterator ends without an error.

The encryption does not stop a call from being refused, delayed or dropped on the way, or a stream
from being cut; each is a failure here. The site sees who called, the instance, the route path,
sizes, timing and status. The site, not the encryption, checks the caller's endpoint key.

Streaming routes: the runtime serves the route the encryption binds and requires the body's
`"stream"` to agree, so the client adds `"stream": true` for `stream=True` and refuses a body that
says otherwise. The runtime also adds
`stream_options: {"include_usage": true, "continuous_usage_stats": true}` to the body your
application receives.

Owner mode: `--plain` (`call_plain`) sends the request and its answer through the relay
unencrypted. The client refuses it for an isolated endpoint and a TDX VM endpoint.

## Isolated endpoints

In isolated mode the owner has no access to the running container. The machine enforces this (no
shell, tunnel, logs, output files, ports, volume, root or outbound access) and, once the placement
is sealed at activation, states it in its signed runtime statement (`workload.endpoint_isolation`)
with the digest of the endpoint's caller set. The client's `isolation` check refuses a statement
without it (`endpoint_isolation_unattested`), with another caller set
(`endpoint_isolation_callers_mismatch`) or with a restriction missing
(`endpoint_isolation_unenforced`), and refuses an owner-mode trust file whose statement states
isolation (`endpoint_isolation_mode_mismatch`).

Who may call is the Chutes validator's decision: it signs the launch's isolation claim, and the
digest shows that the launch names exactly the trust file's callers.

## TDX VM endpoints

An endpoint can also run your own Intel TDX VM image on Google Cloud. `vms endpoint vm` uploads
the image, adds the boot measurements you sign for it, deploys it and sets its replicas
(`vms endpoint vm --help`). Save its trust file with
`vms endpoint trust save <endpoint id> --measurement-key-sha256 <hex>`, the SHA-256 of the
owner's measurement key, confirmed with the owner outside the website. Before every call to a new
VM, and at least every 15 minutes, the client checks the VM's quote with Intel's collateral,
Google's record of the instance, the boot measurements the owner signed for the image, and that
the quote binds the key it encrypts to.
