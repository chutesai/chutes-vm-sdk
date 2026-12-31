# Evidence

What a hosted run’s evidence proves, what it does not, and how to check an export on your own machine.

## What is checked before a sandbox runs anything

The service checks nine things for every sandbox, with labels per TEE, and a tenth for a sandbox in a Shared VM. On Intel TDX:

- The sandbox service's TLS certificate is issued by this TD's boot key
- The boot key is the one registered for this machine
- The session document is signed by the boot key
- The session matches the launch request
- The TDX quote signature verifies (Intel DCAP)
- The quote binds this session and this boot key
- RTMR1–3 equal the pinned values
- MRTD and RTMR0 are checked against Google's endorsed firmware under the pin's firmware policy
- MRCONFIGID and MROWNERCONFIG are zero; MROWNER equals the value bound at this machine's first enrollment

On AMD SEV-SNP:

- The sandbox service's TLS certificate is issued by this VM's boot key
- The boot key is the one registered for this machine
- The session document is signed by the boot key
- The session matches the launch request
- The SEV-SNP report is signed by this chip's AMD key (VCEK, ASK, ARK), none of them revoked
- The report and the vTPM quote bind this session and this boot key
- The Google-signed vTPM quote's PCR4, 7, 8 and 9 equal the pinned values, and policy, VMPL and TCB meet the pin
- The launch measurement is Google-endorsed firmware for this vCPU count under the pin's firmware policy, and PCR0 states its version
- The vTPM key is Google's attestation key for this instance, the one bound at its first enrollment

A sandbox in a Shared VM adds `member_binding`, with one label on both TEEs: “The VM's ledger, signed by the key its attested member session names, opened this sandbox's slot in its trust domain”. The checks of its VM’s quote are made once for the VM, and its page marks them “(checked once for its VM at \<time>)”.

Each sandbox’s page in [Sandboxes](https://vms.chutes.ai/sandboxes/) shows these checks as Chutes’ API ran them. This site does not verify attestation in the browser.

## What a hosted run proves

- The runner code: one fresh runner VM per run, checked like every sandbox. Its signed session names the run, the digest of the run’s specification (tasks, images, model, budgets, the TEE and your nonce), the runner image and its build record, and the one API endpoint it may reach.
- The model calls: every request the loop sent, retries included, and every response it received, failed ones included, are in the runner VM’s signed, hash-chained records, written before the request left the VM, with the exact bodies stored by digest.
- The sandbox operations: each is recorded by the runner VM before it is sent and by the sandbox VM before it takes effect, and the two must match one for one. An operation anyone added, changed or reordered on the way, Chutes’ own API included, shows as a mismatch and fails the trial.
- The results: each result’s digest is in the runner VM’s signed record. Harbor scores are re-derived from the verdict bytes.
- For a Chutes TEE model, that every model call went encrypted end to end to a Chutes instance the runner VM checked itself first (next section).

## Attested model calls

A hosted run of a Chutes TEE model (its id ends in `-TEE`, or Chutes’ model list marks it confidential compute) calls the model only encrypted end to end to a Chutes instance its runner VM checked itself. The runner VM fetches everything it checks directly from Chutes’ inference API, Intel and NVIDIA over its own TLS; this site’s sandbox service supplies none of it. Before it encrypts a byte to an instance it checks:

- the instance and its key are in Chutes’ instance listing for the chute that the runner VM’s own read of Chutes’ model list names;
- its evidence was asked for under a nonce derived from the run, and its quote binds the instance’s key to that nonce;
- a genuine Intel TDX VM, by Intel’s DCAP over the collateral the runner VM fetched from Intel: debug off, its TCB status shown;
- the evidence is signed by the key the quote names;
- its measurement is in Chutes’ list of its TEE measurements as the runner VM fetched it for the run; the exact bytes are kept;
- NVIDIA’s verdict on each of its GPUs, under the rule for their architecture; any other architecture, or a mix, is refused (the rules follow);
- and after each call, that the reply decrypted inside the runner VM and was a chat completion naming the run’s model.

With Chutes VM image 1.6.0 and later, the quote also binds the pod’s chute, launch config and image digest and its GPU evidence. The runner VM checks the chute, and the launch config when the listing names one, and records the image digest. It refuses an instance whose evidence names an NVSwitch, because it has no check for one.

A streamed reply arrives in chunks that the instance sealed one by one. The runner VM refuses a changed, added or repeated chunk and a reply that ends early; which chunks arrive, and in what order, rests on the route that relays them.

The GPU rules, each with the sentence a run’s page gives:

- Hopper GPUs (rule `ppcie-per-gpu`): “NVIDIA's verdict on each of its GPUs. The GPUs run in NVIDIA's Protected-PCIe multi-GPU mode; the NVSwitches and the Protected-PCIe setup between the GPUs were not checked.”
- Blackwell GPUs (rule `nvle`): “NVIDIA's verdict on each of its GPUs. The GPUs are Blackwell GPUs whose signed reports name NVIDIA's multi-GPU passthrough mode (MPT), exactly the matched measurement's GPU count, each with its own device certificate; the NVLink encryption between the GPUs, the NVSwitches and the host's NVLink fabric management were not checked.”
- A pod on one GPU of a TDX VM that other chutes’ pods share, its Blackwell GPU signing single-GPU passthrough mode, SPT (rule `nvle`, its one-GPU form; a run’s page labels such an instance with the GPUs attested, 1 of the measurement’s N): “This instance runs as a pod on 1 of its TDX VM's GPUs. The VM (Intel TDX, measured image) and this pod's GPU (NVIDIA's verdict, SPT) are attested. The VM's other GPUs and the other chutes' pods that share the VM are not checked.”

It fails closed: when no instance passes, the run stops before any trial (`model_attestation_failed` or `model_attestation_unavailable`), and nothing is ever sent to such a model in plaintext. Chutes chose which deployment answered, and the model name is the one it reports. The weights are not attested. OpenRouter models and Chutes models without confidential compute are called without these checks and marked “Not attested”.

> Chutes caches its measurement list for an hour, so an instance on a new measurement can be refused for up to an hour.

## What it does not prove

- Which weights answered: the weights are not attested. For a Chutes TEE model the calls went encrypted end to end to an instance the runner VM checked, and the model name is the one that instance reports; an OpenRouter model and a Chutes model without confidential compute are not attested at all.
- That no other run was made: each run is shown to be genuine, not unique. Compare its specification and nonce with the request you kept.
- Availability: the evidence records how each run ended, not that every run completes.
- The order of operations across VMs beyond the patch digest, that a VM with no transcript never started, or that the API created no VM beyond those it lists.
- Key custody: Chutes’ API holds the model keys and seals them only to verified runner VMs.
- Direct use: when your own machine runs the loop, only the sandbox VMs are attested.

## The export

Download a run’s evidence from its page in [Hosted runs](https://vms.chutes.ai/sandboxes/runs/) (`GET /v1/runs/{id}/evidence`), or a closed sandbox’s from its page in [Sandboxes](https://vms.chutes.ai/sandboxes/) (`GET /v1/sandboxes/{id}/evidence`; before it is closed the answer is `409 evidence_not_final`). It is an uncompressed tar: every signed record, the sessions, the quotes or reports with their collateral, the pins and their signed provenance, the release statement, the signed catalog statement and the model bodies, each member listed by digest in `bundle.json`. It holds no keys, credentials or cookies; bytes no check needs are listed by digest only.

## Check it on your machine

`python -m chutes_sandboxes.verify <export.tar>` checks an export offline and prints one line, `verified: ...` or `not verified: ...`. Its default trust environment, `vms`, holds this site’s public keys (release provenance, release statements and catalog), so an export from another stack is not verified.

Usage:

```
python -m chutes_sandboxes.verify EXPORT [--environment vms]
    [--provenance-key PEM]... [--catalog-key PEM]... [--receipt-key PEM]...
    [--client-nonce <nonce>] [--runner-digest sha256:<hex>]... [--min-release-sequence <n>]
    [--at <RFC 3339 time>] [--expect-cotenants FILE] [--allow-incomplete] [--details | --json]
    [--online-measurements] [--online-gpu]
```

- Pass `--client-nonce <nonce>` for a run you started, so an authentic export of another run cannot stand in for yours.
- Pass `--runner-digest sha256:<hex>` (repeatable) with the runner image manifest digests you accept; a run’s export on any other runner image is not verified.
- Pass `--min-release-sequence <n>` to fail a TD whose release statement has a sequence below `<n>`.
- For each VM it checks the session’s signature, that the TEE evidence binds the session, the hardware signature, the TEE policy, Google’s endorsement of the firmware, the image against the pinned values, and that the pins are the ones the release provenance signs and the release statement names. For a run, also the runner chain, the one-for-one match, the signed catalog, and that the run ran on the TEE it asked for.
- For a task in a security profile it holds the agent sandbox’s capabilities and seccomp filter to exactly that profile’s. In `traceme-v1` it also requires that the reward was read after the sandbox’s last command, and that this command ended with an exit code. Its line names the profile and its tasks.
- For a Chutes TEE model run, client 0.8.14 also re-checks every instance the runner VM passed and every encrypted call: Intel’s DCAP over the collateral rebuilt from the recorded Intel answers, NVIDIA’s recorded answer under its recorded key set and the rule for the GPUs’ architecture, the key binding, the measurement against the list as recorded and each reply, at the recorded times. Its line then says `model calls: E2EE · attested TEE instance (...)`.
- A trial cut by Harbor’s agent timeout during a model call is decided by its verifier’s reward, which the check re-derives from the runner’s signed records.
- `--online-measurements` reports whether each matched measurement is still in Chutes’ list today, and `--online-gpu` asks NVIDIA again. Both report today’s state, not proof for the run’s time, and never change the verdict or the exit status.
- Exit status: 0 verified, 1 not verified, 2 a usage or input error.
- An OpenShell variant sandbox’s export adds the OpenShell checks OS1 to OS7 to those every sandbox takes: OpenShell’s pinned release and binaries, its policy, compile and fence, every revision and decision, the credential records, the workload’s confinement and the captured decision log. `--openshell` prints them, audit endpoints marked “Audit, not enforced”. They show that OpenShell ran inside the attested variant VM with these binaries: code identity, not behaviour. The bound that does not depend on OpenShell is the fence.
- The line names each sandbox’s boundary (“Isolated VM”, or “Shared VM (trust domain `<name>`)” with how many other sandboxes ran in its VM) and a run’s boundary, with “grader shared a VM with the agent, not for leaderboard claims” where that applies.
- Pass `--expect-cotenants FILE`, a JSON list of your own sandbox ids, and every sandbox that ran in a Shared VM before or during a sandbox’s life must be in it, else the check fails. Without it, that they are your account’s rests on the service’s word, except in a run’s export, whose own trust domains the check covers.

The values for this site’s stack, `--environment vms`:

- Runner image manifest digest for `--runner-digest` (`sandbox/runner/harbor`): `sha256:5bc91309608da5f91978d675999b13274c834934c7bc7e4c74a5dac4f5c6dbfd` from 2026-12-28 (23:31 UTC).
- The release sequence for `--min-release-sequence`: 16 from 2026-12-26 (19:06 UTC). The sequence 16 releases are `e2568514-327b-4424-9712-bb62d6c36038` (Intel TDX), `1983a512-f98c-4f07-a79d-6cdfb3c4e2e7` (AMD SEV-SNP) and `8a12d9f8-e76d-4d46-93b2-0dd885110d43` (Intel TDX, the OpenShell variant).
- The signed task list in force is catalog sequence 20 from 2026-12-30 (07:00 UTC), valid until 2027-03-30 (06:38 UTC): statement sha256 `353c8f67d420d5097edd2b988796f0e04ea8909db676d9f11e2abc82b9e4cde2`, task list sha256 `e50c372bac1e2d286f93364befc142344607653b6fd05a75ea009f63ac4ba40b`. It lists 2,606 of 2,743 tasks: swebench-verified 494, terminal-bench-2 82, swebench-pro-v2 638, terminal-bench-2-1 88, terminal-bench-3 54, terminal-bench-4 47, terminal-bench-4-1 45, swebench-multilingual 294, nl2repo-bench 77, automationbench-public 600, cwe-bench-2 78 and deepswe-1-1 109, and the QA set gpqa (gpqa-diamond).

The TEE checks need the client’s `verify` extra with chutes-attest 0.8.5. chutes-attest is not on PyPI: download `chutes_attest-0.8.5-py3-none-any.whl` from [Token and client](https://vms.chutes.ai/sandboxes/token/) and install both wheels with one command in Python 3.12 (not 3.13):

Install with the verify extra:

```
python -m pip install ./chutes_attest-0.8.5-py3-none-any.whl './chutes_sandboxes-0.8.14-py3-none-any.whl[verify]'
```

Source: [github.com/chutesai/chutes-attest](https://github.com/chutesai/chutes-attest/tree/68b8c85979fdb11b3ae6ed6123fee9a864116ed2), the commit tagged v0.8.5.

> Without chutes-attest the command refuses an export that carries TEE evidence (exit 2) and says what to install.
