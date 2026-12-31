# Start here

A sandbox runs your container image in a confidential VM (Intel TDX or AMD SEV-SNP), attested before anything runs in it. Get a token, install the client and run your first one. What it costs follows, then what the attestation rests on, and the limits.

## Get a token

Create a personal token on [Token and client](https://vms.chutes.ai/sandboxes/token/). The page shows both lines below with your token filled in: run them in every shell you use. Leave `/v1` off `CHUTES_SANDBOX_URL`; the client adds it.

Set the URL and token:

```
export CHUTES_SANDBOX_URL='https://vms.chutes.ai/api/sandbox'
export CHUTES_SANDBOX_TOKEN='<your personal sandbox token>'
```

Check both:

Check the token:

```
printf 'Authorization: Bearer %s\n' "$CHUTES_SANDBOX_TOKEN" | curl -fsS -H @- "$CHUTES_SANDBOX_URL/v1/auth/whoami"
```

A token lasts 30 days and works only on this site’s sandbox routes. It ends sooner if you revoke it on [Token and client](https://vms.chutes.ai/sandboxes/token/), the site’s token key is rotated or your account’s access ends. A revoked token gets HTTP 401 `token_revoked`: make a new one and set `CHUTES_SANDBOX_TOKEN` again.

## Install the client

Download `chutes_sandboxes-0.8.14-py3-none-any.whl` from [Token and client](https://vms.chutes.ai/sandboxes/token/) and install it with Python 3.12, in the folder you saved it to:

Install:

```
python3.12 -m venv .venv && . .venv/bin/activate
python -m pip install ./chutes_sandboxes-0.8.14-py3-none-any.whl
```

The wheel installs neither Harbor nor verifiers. If you use one, install it into the same environment: `harbor==0.25.0` or `verifiers==0.4.0`.

Client 0.8.14 has this site’s public keys built in, so it checks the signed task list and verifies this site’s exports without key files.

Source: [github.com/chutesai/chutes-sandboxes](https://github.com/chutesai/chutes-sandboxes/tree/c593b15e0644ac0812e366d92ddc519c9535f6cb), commit `c593b15e0644ac0812e366d92ddc519c9535f6cb`.

## Your first sandbox

Save this as `first.py`:

first.py:

```
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim") as sandbox:
    print(sandbox.run("python -c 'print(6 * 7)'").stdout)
```

Run it in the shell where you set the two variables:

Run it:

```
python first.py
```

It prints `42`. Nothing runs in the sandbox before its attestation is verified. At the end the program deletes the sandbox and checks its final transcript and attestation. A check that fails raises an exception: do not use what that sandbox gave you.

It starts in a few seconds when a machine is ready. Otherwise it waits for one, which takes about 2.5 to 3.5 minutes; after ten minutes without one it raises `ChutesPlatformFault`.

- `run(command, timeout=None)` takes a string, which a shell runs, or a list of arguments. The result has `exit_code`, `stdout` and `stderr`. A non-zero exit code is a result, not an exception.
- `write(path, data)` and `read(path)` move files.
- `close()` deletes and checks the sandbox where a `with` block does not fit. A sandbox ends by itself two hours after its start.

Your sandboxes are listed in [Sandboxes](https://vms.chutes.ai/sandboxes/), where you can also start one without writing code.

## Allow the network

That sandbox reaches no host. Name the ones it may reach in `allow`, here PyPI’s two:

Allow PyPI:

```
from chutes_sandboxes import Sandbox

with Sandbox("python:3.12-slim", allow=["pypi.org", "files.pythonhosted.org"]) as sandbox:
    sandbox.run("pip install six")
    print(sandbox.run("python -c 'import six; print(six.__name__)'").stdout)
```

`allow` takes host names, reached on ports 80 and 443. `*.example.org` covers `example.org` and every subdomain of it. [Egress](https://vms.chutes.ai/sandboxes/docs.md#egress) has the full rules.

## Your own image

Import a public image from Docker Hub or GHCR once in [Images](https://vms.chutes.ai/sandboxes/images/), or upload one you built, then use its reference in place of `python:3.12-slim`. The image is private to your account. The [upload commands and size limits](https://vms.chutes.ai/sandboxes/docs.md#images) are further down.

## Run a benchmark

1. Open [Hosted runs](https://vms.chutes.ai/sandboxes/runs/) and choose a set, such as `swebench-verified`. The form starts with one task.
2. Choose an agent and a model. The first run on a Chutes model asks you to continue to Chutes and allow the charge; your choices are back when you return.
3. Read the estimate and press Start. You can close the page: the run goes on, and its page has the score and every command.

[Harbor](https://vms.chutes.ai/sandboxes/docs/harbor.md) runs a benchmark on your own machine and each task in a sandbox.

For a model there, use an agent that calls it from your machine, such as Terminus 2. An installed agent, such as `claude-code`, runs inside the sandbox and would take your model key with it: such a trial is refused before its sandbox exists, unless you let the key in by naming its variable in `CHUTES_SANDBOX_ENV_ALLOW`.

## What it costs

- Each sandbox’s VM, from when it starts until it ends, by the second at its machine’s hourly price.
- A hosted run’s VMs in the same way: the one that runs the agent’s loop, and those its tasks run and are graded in.
- A hosted run’s calls to a Chutes model, at that model’s price per token.

All of it is charged to your Chutes balance. [Usage](https://vms.chutes.ai/sandboxes/usage/) shows each machine’s hourly price, and a hosted run shows its estimate before you start it. [Charging](https://vms.chutes.ai/docs/limits.md#charging) says how much balance a start needs and what happens when it runs out.

## Trust boundary

Chutes sandboxes run Harbor tasks and verifiers rollouts, attested end to end: by default each sandbox in its own confidential VM (Intel TDX or AMD SEV-SNP), checked against this site’s signed pins before anything runs in it.

- Isolated VM, the default: the sandbox is a confidential VM of its own, used once and attested before anything runs in it. Its session and transcript are signed inside the VM, and its egress allowlist is enforced inside it, with the allowed and denied connections recorded.
- Shared VM: the sandbox is one container of a larger confidential VM, of the same TEE and image, that only one of your trust domains uses. The VM is never wiped between its sandboxes and never serves another domain. Each container has its own session, transcript and egress allowlist, signed and enforced inside the VM; the checks of the VM’s quote are made once for the VM.

Every sandbox in a Shared VM keeps its image, writable layer and pull staging on the VM’s scratch disk, a host-provided data disk formatted at each boot under a new key held only in the VM’s memory. Images below states what that disk protects and what it does not.

> Shared VM: only for code you trust as one domain — your own graders, helpers and samples. If one container escapes, it can reach every container in the domain. Never use it for agents you are evaluating or code from others.

A Shared VM’s attestation shows what booted, not that no escape happened.

To use a Shared VM, choose it in [Sandboxes](https://vms.chutes.ai/sandboxes/), in a new or existing trust domain, with a slot class. A hosted run can share a VM per trial for a set that transfers its patch to a grader; a model run also needs the box “Let the grader share a VM with the agent” ticked. Its results are labelled “Grader shared a VM with the agent” and not counted for leaderboard claims.

## gVisor

gVisor (runsc) is a user-space kernel. A container under gVisor makes its system calls to gVisor's kernel, which makes a narrower set of calls to the VM's kernel. Choosing gVisor for a trust domain runs every container in the domain's VMs under it; you choose it when you create the domain, and it does not change afterwards. Hosted runs use runc.

With gVisor, a container escape needs a flaw in gVisor or in the calls it makes to the VM's kernel. A Shared VM still holds only code you trust as one domain, and network connections still go through the sandbox's egress allowlist.

## Check a model first

Check a Chutes model before a run: a wrong name, a missing or refused key or a rate limit shows in seconds, not as an agent timeout minutes later. For a Chutes TEE model (its id ends in `-TEE`, or Chutes’ model list marks it confidential compute), `--e2ee` checks its instances as a hosted run’s runner VM does and sends one encrypted one-token call to an instance that passed; the last line says `attested: yes` or `attested: no`. It needs the client’s `e2ee` extra and reads your Chutes API key only from the `--key-file` file, never from its arguments. `--no-call` skips the call.

Check a Chutes TEE model:

```
python -m chutes_sandboxes.models check Qwen/Qwen4-35B-A3B-TEE --e2ee --key-file chutes-key
```

Without `--e2ee`, a Chutes TEE model, a model Chutes does not list, or any model when the list cannot be read is refused without a call. Any other listed model gets one plain call to https://llm.chutes.ai/v1 with `CHUTES_API_KEY` (else `OPENAI_API_KEY`), marked “not attested”.

## Read the outcome types first

- `ChutesPlatformFault`: the candidate never started (the agent sandbox’s `candidate_started` is known false). The sample may be retried.
- `ChutesScoredFailure`, or any other exception once the candidate may have started: count a failed sample and never retry it, or an agent could turn a failure into a free retry.
- This holds for the whole session, setup to close. At the close the client waits up to 120 s for a complete transcript and a verified attestation, and raises without them.

## Choosing a TEE

A sandbox runs in a confidential VM on Traditional Cloud (Google Cloud): Intel TDX (`tdx`, c3-standard-4) or AMD SEV-SNP (`sev-snp`, n2d-standard-4, AMD Milan), with the same software, egress rules and limits on both. Set `tee` to `tdx`, `sev-snp` or `any` (the default: whichever has a machine ready) with `ChutesConfig(tee=...)`, Harbor’s `--ek tee=...` or `CHUTES_SANDBOX_TEE`. In a Shared VM, a sandbox is a container of a larger machine of its TEE: c3-standard-8 on Intel TDX, n2d-standard-32 on AMD SEV-SNP.

What Intel TDX’s attestation rests on:

- The CPU signs the quote (Intel's attestation chain).
- The quote measures the sandbox's image and Google's firmware, which is checked against Google's signed list of endorsed firmware.
- The instance's identity is its MROWNER, a value the host sets and the quote carries, checked against the one bound at the instance's first enrollment.

What AMD SEV-SNP’s attestation rests on:

- The CPU signs the report with its AMD key (VCEK, ASK, ARK, none revoked), and the report measures Google's firmware, checked against Google's signed list of endorsed firmware for the VM's vCPU count.
- The image's measurements come from the VM's virtual TPM, which Google provides, and Google's attestation key signs them. The AMD report proves the confidential VM and its firmware, not the image.
- The instance's identity is Google's attestation key certificate for that instance (project, zone and instance id), the one recorded at its first enrollment.
- On N2D (AMD Milan) the times in its records come from the VM’s own clock. Sequence numbers and the hash chain prove their order.

## OpenShell variant

A sandbox created with `sandbox_variant: "openshell"` runs its workload under OpenShell v0.1.10, NVIDIA’s agent sandbox, inside an Isolated VM on Intel TDX of image 1.25.6-os1, behind this site’s egress fence. Its signed records carry OpenShell’s binary digests, its network policy with every live revision, and OpenShell’s allow, deny and audit decisions. Make, seal and check one with the client and its `verify` extra:

Create an OpenShell variant sandbox:

```
python -m chutes_sandboxes.openshell create --policy POLICY.yaml --provider github=PROFILE.json
```

POLICY.yaml:

```
version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /lib64, /bin, /sbin, /etc, /proc, /opt, /dev/urandom, /dev/zero]
  read_write: [/dev/null, /dev/tty, /tmp]
landlock:
  compatibility: hard_requirement
process:
  run_as_user: "1000"
  run_as_group: "1000"
network_policies:
  pypi:
    name: pypi-ro
    endpoints:
      - {host: pypi.org, port: 443, protocol: rest, enforcement: enforce, access: read-only}
    binaries: [{path: /usr/local/bin/python3.12}]
```

PROFILE.json:

```
{
  "id": "github",
  "display_name": "GitHub",
  "description": "read-only GitHub API with a token",
  "category": "other",
  "binaries": ["/usr/bin/curl"],
  "credentials": [{"name": "token", "description": "a GitHub token", "env_vars": ["GITHUB_TOKEN"], "auth_style": "bearer", "header_name": "authorization", "required": true}],
  "endpoints": [{"host": "api.github.com", "port": 443, "protocol": "rest", "access": "read-only", "enforcement": "enforce"}]
}
```

OpenShell refuses any field it does not know; the full schema is OpenShell v0.1.10’s.

A provider credential’s `env_vars` may use only names of uppercase words (letters and digits, each starting with a letter) joined by underscores, at most 64 characters, ending in `_API_KEY`, `_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_ACCESS_KEY`, `_SECRET_KEY`, `_ACCESS_TOKEN`, `_AUTH_TOKEN`, `_KEY_ID`, `_ACCESS_KEY_ID` or `_PAT`, as provider names such as `GITHUB_TOKEN`, `OPENAI_API_KEY` and `AWS_SECRET_ACCESS_KEY` do. A name starting with `LD_`, `GCONV`, `GLIBC_`, `MALLOC_`, `OPENSHELL_`, `SSL_`, `XDG_`, `PYTHON`, `NODE_` or `RUST` is refused even in that form. A refused name gets `openshell_policy_invalid`, reason `credential_env_name_not_allowed`.

It is an Isolated VM on Intel TDX only (`tee` `tdx` or `any`): a Shared VM is refused with `variant_isolated_only`, AMD SEV-SNP with `variant_not_offered`. The workload runs as the policy’s `process` identity (`run_as_user` and `run_as_group`, never root), so a create names no `user`; a policy naming the `sandbox` user or group is refused (`openshell_policy_invalid`, reason `identity_reserved`). The sandbox’s page shows that identity as `uid:gid`. Commands run with exec: a background process is refused (`invalid_request`, reason `not_offered`). The client compiles the policy before anything is sent, with the same code the service and the VM run; a refusal is `openshell_policy_invalid`, with its `reason` and `path`.

File operations on an OpenShell sandbox (reading and writing files, the directory download `GET /tar` and the upload `PUT /tar`) run alongside its processes: nothing is paused. Paths resolve inside the sandbox, as the workload sees them: a link into `/sandbox` reaches `/sandbox`, an absolute link starts at the sandbox’s root, and `..` stops there. `/.openshell` is refused by its path and through any link to it (`reserved_path`), left out of every directory download, and refused as a member of an upload. An upload member whose path passes through an existing link is refused (`link_in_path`); links in an archive are made, never followed. A path through more than 40 links is refused (`link_loop`), and so is a path on another file system, such as `/proc` or `/sys` (`not_workload_files`; in a directory download such a mount is an empty directory). Each refusal is `invalid_request` with its `reason`. A read stops at 120 s, and a directory download of more than 65,536 entries is refused rather than sent incomplete, each with `payload_too_large` and a message naming the limit.

The outer fence is derived from the policy’s endpoints and the providers’ profile endpoints, one egress rule per host, fixed at the create and never widened. A live revision of the network policy (`python -m chutes_sandboxes.openshell policy`) may add, narrow or remove endpoints inside it; the filesystem, Landlock and process sections cannot change. Audit endpoints are allowed and labelled “Audit, not enforced” in every record, view and export.

Provider credentials are sealed to the VM by the client, never through this site: no browser verifies an attestation. Before it seals, the client checks the running sandbox’s attestation itself against its own pin table, not the service’s pins: it seals to the variant’s members of images 1.25.3-os1 and 1.25.6-os1, each on the Google Cloud Intel TDX firmware builds that the client’s table lists for it. Values come from named environment variables (`--from-env`) or an inherited file descriptor (`--from-fd`), never from the command line. The workload sees placeholders only; OpenShell substitutes a value only on the endpoints, binaries and placements its profile binds it to.

Seal a provider credential to the VM:

```
python -m chutes_sandboxes.openshell seal --sandbox ID --policy POLICY.yaml \
    --provider github=PROFILE.json --seal github --from-env GITHUB_TOKEN
```

## Images

A sandbox runs only an image this site admits, pinned by digest: a build listed in `GET /v1/sets`, a shared image, or one of your own in [Images](https://vms.chutes.ai/sandboxes/images/); any other is refused. To bring your own, import a public Docker Hub or GHCR image there, or upload an OCI archive with the client:

Build, save and upload your image:

```
docker build --platform linux/amd64 -t my-tools .
docker save -o my-tools.tar my-tools  # Docker 25 or later; or: docker buildx build --platform linux/amd64 --output type=oci,dest=my-tools.tar .
python -m chutes_sandboxes.images upload my-tools.tar  # prints the reference: sandbox/<repository>@sha256:<digest>
```

Your images are private to your account. linux/amd64 only; at most 4 GiB compressed and 8 GiB uncompressed per image; 2 imports or uploads at a time and 20 images per account. No Dockerfile builds, private registries or sharing; your images are never added to hosted scored sets.

In an Isolated VM, a sandbox whose image unpacks to more than 4 GiB keeps its image, writable layer and pull staging on the VM’s scratch disk, a partition of the host-provided boot disk; a smaller one keeps them in the VM’s memory; in a hosted run a task can name the disk instead (`storage_class` in the signed task list), and then the size doesn’t matter. The signed session says which, and names the VM’s image version. Each boot formats the scratch disk under a new key held only in the VM’s memory, so the host can neither read it nor write content of its own, and nothing on it outlives a reboot. A replayed, moved or unwritten block is refused: the VM keeps a SHA-256 tag for every 4 KiB block in its own memory, and such a block reads as an error, never as data. Availability is not claimed on any image: the host can still make reads fail or lose writes. A failed read of filesystem data makes the VM's scratch filesystem read-only and fails every sandbox on that VM; a failed read of file content returns `EIO` to that process, and a program that takes it for a missing file can produce a different result. No record, transcript or export notes such an error.

## Egress

Egress is limited to an allowlist of host names (or `*.suffix`) and ports, per phase, enforced inside the VM by measured code; its digest is in the VM-signed session. Raw IP destinations are always refused, and `*` (any public host) still never reaches a platform endpoint. `ChutesConfig` has no default: pass `allow=[]` for none, or the hosts. Harbor’s own default, `public`, gives public egress on ports 80 and 443; `--ek egress_allow=...` or `CHUTES_SANDBOX_EGRESS` narrows it.

Each connection is checked once, when it opens, by the host name it sends: its TLS server name (SNI) or HTTP `Host`, which must be the name the sandbox resolved. Later requests on the connection and anything inside its TLS are not read, so on a shared upstream, such as a CDN, an allowed name allows anything that upstream serves: allow names that serve only what the sandbox needs. A client using Encrypted Client Hello is checked by its outer server name; its inner name is never seen.

A connection’s `egress_end` is recorded up to 120 s after its last byte, once buffered data is delivered; a side that does not read it in that time is reset and the end recorded as `error`.

## Capacity and limits

- Sandboxes start on demand, up to the stack’s maximum (`capacity.sandbox_role_max` in `GET /v1/auth/whoami`); `capacity.sandbox_role_free` is the warm sandboxes free now. A create past them waits for a new sandbox, which takes about 2.5 to 3.5 minutes to boot.
- A create refused for capacity (`capacity_unavailable`) is retried every 10 s until the capacity wait runs out (600 s by default; `CHUTES_SANDBOX_CAPACITY_WAIT`, 0 to 3600); then the start raises a retryable `ChutesPlatformFault`.
- Each request through this site carries at most 30 MiB (31,457,280 B); the client keeps every upload within it. A single file write (`ChutesRuntime.write`, Harbor’s `upload_file`) carries up to 30 MiB − 1,536 B of file data plain, more if it gzips within 30 MiB, and is otherwise refused with `payload_too_large` before any request. Harbor’s `upload_dir` sends a directory over 30 MiB as tar parts. A single file over 30 MiB compressed is refused with `payload_too_large`, and an archive over 30 MiB that holds a sparse file with `invalid_request`: send such a file as a regular member. Image uploads go in parts of at most 30 MiB.
- A directory download (`GET /tar`, Harbor’s `download_dir`) holds up to 65,536 entries. In an Isolated VM that is up to 16 MiB of entry names in all, two downloads at a time per sandbox: a third at once gets 429 `too_many_operations`. In a Shared VM it is about 6,600 entries of typical 40-byte names (4 MiB as counted). Past a limit the download fails with 413 `payload_too_large`, its message naming the limit.
- Requests are rate limited per account; a refusal says `rate_limited` with its `Retry-After`, and the client waits it out.
- A sandbox create's `env` (a verifiers runtime's `env`, Harbor's startup environment) holds at most 256 variables, each name `[A-Za-z_][A-Za-z0-9_]*` of at most 128 bytes, each value at most 32 KiB, and all names and values together at most 256 KiB, values counted in UTF-8 bytes. A create past a bound is refused with 400 `invalid_request` naming `env`. An exec's or a process's `env` has the count and name rules but no byte bounds.
- Core dumps: `RLIMIT_CORE` is soft 0 and hard unlimited, so `ulimit -c unlimited` succeeds. No core file is ever written, at any limit, and `ptrace` is denied, so neither a core file nor gdb is available for crash analysis.
- A Shared VM sandbox starts in a VM its trust domain already holds when one has a free slot of its class; otherwise the domain claims a new VM, which boots first. A domain holds at most its `max_members` VMs: past them a create is refused with `trust_domain_full` (retryable) until a slot frees.
