# Harbor

Run Harbor tasks with every trial’s environment in a sandbox, graded in its own clean sandbox where the task has a separate verifier.

## Install

Give Harbor its own Python 3.12 environment, then install the client wheel from [Token and client](https://vms.chutes.ai/sandboxes/token/) into it and set the URL and token ([Start](https://vms.chutes.ai/sandboxes/docs.md)).

Harbor and the client:

```
python3.12 -m venv harbor-venv && . harbor-venv/bin/activate
python -m pip install harbor==0.25.0
python -m pip install ./chutes_attest-0.8.5-py3-none-any.whl './chutes_sandboxes-0.8.14-py3-none-any.whl[e2ee]'
```

The `e2ee` extra, with the chutes-attest wheel served beside the client, is what a Chutes TEE model needs; a run with the reference solution (`-a oracle`) needs only `python -m pip install ./chutes_sandboxes-0.8.14-py3-none-any.whl`. Check the model before a model run: `python -m chutes_sandboxes.models check <model> --e2ee --key-file <file>` ([Start](https://vms.chutes.ai/sandboxes/docs.md)).

## Run with the Chutes environment

- Load it with `-e chutes_sandboxes.harbor:ChutesEnvironment`.
- Images: `--ek catalog_set=<set_id>` takes each trial’s image from that set in the signed task list; a task the set does not list is refused (`task_not_listed`). Otherwise `--ek build_ref=<record sha>`, `--ek image=<repository@digest>`, or the task’s own `docker_image` as an import.
- Egress: `--ek egress_allow=...` narrows Harbor’s `public` default for every sandbox of the trial, graders included; it never widens it.
- The TEE: `--ek tee=tdx`, `--ek tee=sev-snp` or `--ek tee=any` (the default), for every sandbox the trial creates.

For example, one Terminal-Bench 2 task with its reference solution and no model; it should end with one trial and a mean of 1.000:

Oracle run:

```
harbor run -d terminal-bench@2.0 -i regex-log --ek catalog_set=terminal-bench-2 -a oracle \
  -e chutes_sandboxes.harbor:ChutesEnvironment \
  --environment-build-timeout-multiplier 3 --verifier-timeout-multiplier 2 \
  -n 1 -o harbor-jobs --job-name "oracle-$(date -u +%Y%m%d-%H%M%S)"
```

The same task with a real model, Terminus 2 calling Qwen/Qwen4-35B-A3B-TEE on Chutes, billed to your Chutes API key. The client’s `ChutesE2EEPlugin` runs a local gateway that checks the model’s instances before the first trial (the job does not start if none passes) and encrypts every call end to end. Put your Chutes API key, not the sandbox token, in a file only you can read (`chutes-key` here); Harbor also needs it in `CHUTES_API_KEY`, which the agent sends only to the local gateway. Thinking is off because Harbor does not stream model output, so a long thinking response looks like an idle agent.

Model run:

```
export CHUTES_API_KEY='<your Chutes API key>'
harbor run -d terminal-bench@2.0 -i regex-log --ek catalog_set=terminal-bench-2 \
  -a terminus-2 -m chutes/Qwen/Qwen4-35B-A3B-TEE \
  --plugin chutes_sandboxes.harbor:ChutesE2EEPlugin --plugin-kwarg key_file=chutes-key \
  --ak llm_call_kwargs='{"extra_body":{"chat_template_kwargs":{"enable_thinking":false}}}' \
  -e chutes_sandboxes.harbor:ChutesEnvironment \
  --environment-build-timeout-multiplier 3 --verifier-timeout-multiplier 2 \
  -n 1 -o harbor-jobs --job-name "terminus-$(date -u +%Y%m%d-%H%M%S)"
```

Without the plugin, the environment refuses a trial whose agent would reach a Chutes TEE model any other way (`model_e2ee_required`), before any sandbox exists; `CHUTES_SANDBOX_MODEL_E2EE=off` runs it anyway, in plaintext, labelled “not attested”. A Chutes model without confidential compute is called as configured, labelled “not attested”. Installed agents are refused for a Chutes TEE model: they call the model from inside the sandbox, where the gateway on your machine cannot be reached.

## Trust boundary

Every sandbox a trial creates is an Isolated VM unless the job asks for a Shared VM. Then the trial’s sandboxes, its agent’s and its separate verifier’s, are containers in Shared VMs of the trial’s own trust domain, which closes at the trial’s end; a retry never joins an earlier attempt’s VM. For a model agent:

Per trial, for a model agent:

```
--ek boundary=shared_vm --ek share=trial --ek agent_grader=opt_in
```

- `--ek boundary=shared_vm` asks for a Shared VM; `--ek share=trial`, the default, gives each trial its own trust domain.
- `--ek agent_grader=opt_in` is required for any agent other than `oracle`: without it the trial is refused before any sandbox exists (`agent_grader_needs_opt_in`). Its trial is labelled “Grader shared a VM with the agent” and not counted for leaderboard claims.
- `--ek share=job` puts every trial of the job in one trust domain, and `--ek trust_domain=<name>` names one of yours instead. Both span trials, so both are for the reference solution (`-a oracle`) only; any other agent is refused (`share_job_needs_oracle`).
- `--ek slot_class=small|medium|large` sets each sandbox’s slot; medium is the default.
- A hosted run takes its boundary from the run, never from these settings.

> Shared VM: only for code you trust as one domain — your own graders, helpers and samples. If one container escapes, it can reach every container in the domain. Never use it for agents you are evaluating or code from others.

## Timeouts and retries

Finalization runs on top of the benchmark’s grading budget. Raise Harbor’s verifier budget by at least 600 s, pass `--ek grading_exec_timeout_sec=<the task’s verifier timeout>`, and give the environment start at least 1,800 s (a 600 s capacity wait, up to 960 s of start wait, and the task’s setup). Otherwise a run that ends near its limit can lose a pass it earned.

Retry only `ChutesPlatformFault`, and exclude `ChutesScoredFailure` (Harbor checks exclusions first):

Job settings:

```
environment:
  import_path: chutes_sandboxes.harbor:ChutesEnvironment
  kwargs:
    grading_exec_timeout_sec: 3000
    lifetime_seconds: 9660
verifier:
  override_timeout_sec: 3600
retry:
  max_retries: 1
  include_exceptions: [ChutesPlatformFault]
  exclude_exceptions: [ChutesScoredFailure, AgentTimeoutError, VerifierTimeoutError]
```

## What runs

- Supported: single-step tasks with a shared verifier, and single- or multi-step tasks with a separate verifier, Harbor 0.25’s default for new tasks. A task of more than one step must set `multi_step_reward_strategy = "final"`.
- Refused: a multi-step task with a shared verifier on any step; a task of more than one step under `mean`; compose; IP or CIDR allowlist entries; a separate verifier whose image needs a build.
- Installed agents, such as `claude-code`, run inside the sandbox. One that would call a Chutes TEE model is refused, and so is one that would take a key of your shell along (`secret_env_refused`): `CHUTES_SANDBOX_ENV_ALLOW=<variable>` lets that key into the sandbox.
- Hosted runs take no multi-step tasks. They take sets graded by the task’s own verifier image in a separate grader sandbox ([Grading](https://vms.chutes.ai/sandboxes/docs/grading.md)).

## Grading and the finalization barrier

A reward is returned only after the sandbox is deleted and its transcript is complete, with a verified attestation; the adapter waits up to 120 s for that. With a separate verifier, the grader is a new sandbox that receives only the task’s declared artifacts, the tests and, when the verifier runs on it, the task’s environment directory; the tests never enter the agent’s sandbox. [Grading](https://vms.chutes.ai/sandboxes/docs/grading.md) says what each mode claims.

`harbor run ... --plugin chutes_sandboxes.harbor:ChutesEvidencePlugin` writes `artifacts/chutes-evidence.json` in each trial: each sandbox with its role, egress plan digest, attestation state, session digest and transcript head, and the reward bindings. It holds references; the evidence itself is each sandbox’s export.

## Hosted runs

A hosted run runs the agent loop in an attested runner VM instead of on your machine. Start one from [Hosted runs](https://vms.chutes.ai/sandboxes/runs/) or with `POST /v1/runs`, then download its evidence and check it offline ([Evidence](https://vms.chutes.ai/sandboxes/docs/evidence.md)). Send a `client_nonce` and keep it; the run’s signed specification binds it. While all runners are busy, a new run is refused with `409 runner_busy`.

A hosted run lasts at most 24 hours. Before it starts, the longest it could take is worked out: the time limits of its tasks, shared among the trials that run at once, plus those of its longest task once more, with time for waits and a failed start. [Hosted runs](https://vms.chutes.ai/sandboxes/runs/) splits a larger selection into several runs. A run that could take longer than 24 hours is refused (`400 invalid_request`, reason `worst_case_exceeds_lifetime`).

For a set marked “in progress”, every listed task passed its check (the reference solution, or the benchmark’s own self-check where there is none). The set has not finished its admission.

A call to a Chutes TEE model whose answer was lost is sent again; it can be processed and billed more than once.

Some tasks need one system call that a sandbox normally refuses. Their entry in the signed task list names the security profile their agent’s sandbox runs in, and why (`security_profile`): with `chroot-v1` a process can change its root directory to one inside the sandbox; with `traceme-v1` it can ask its own parent to trace it. The sandbox signs the profile it ran in.

Such a task runs on Intel TDX, in the standard sandbox and an Isolated VM of its own; with `any`, the run takes Intel TDX. Another TEE or another kind of sandbox is refused before the run starts (`400 invalid_request`, reason `security_profile_scope`), and the answer names the tasks to leave out.

## Terminal-Bench 3.0 to 4.1 and DeepSWE v1.1

Every listed task first passed a hosted run of its reference solution. Each task runs in the standard sandbox, whatever its own file asks for: 3 vCPUs, 10 GiB of memory, and 8 GiB for the image and everything written. Its time limits are the benchmark’s own, unless the run sets its own agent time.

Tasks in each set:

| Set | Listed here | Ask for 4 or 8 CPUs | Ask for 12 or 16 GiB of memory |
| --- | --- | --- | --- |
| Terminal-Bench 4.1 (`terminal-bench-4-1`) | 45 of 66 | 11 | 2 |
| Terminal-Bench 4.0 (`terminal-bench-4`) | 47 of 66 | 12 | 3 |
| Terminal-Bench 3.0 (`terminal-bench-3`) | 54 of 74 | 6 | 1 |
| DeepSWE v1.1 (`deepswe-1-1`) | 109 of 113 | None | None |

The other tasks are left out because of what they need. Where no version is named, a task is left out of all three Terminal-Bench sets.

- Several containers, where a sandbox is one: `ctr-optimization`, `cumulative-layout-shift`, `freight-dispatch-shift`, `heat-pump-warranty`, `intrastat-meldung`, `kv-live-surgery`, `legacy-utility-triage`, `live-database-cutover`, `medical-claims-processing`, `nextjs-performance`, `payments-pipeline-fix`; in 3.0 also `erp-procurement-planning`.
- A GPU: `fp8-rmsnorm-gemm`, `jax-speedrun-gpu`, `math-eval-grader`; in 3.0 also `exam-pdf-eval`.
- More than 8 GiB for the image and everything written: `takens-embedding-lean`; in DeepSWE `boa-hierarchical-evaluation-cancellation`, `goreleaser-retry-publish-auditing`, `kgateway-consistent-hash-policy`, `prometheus-transactional-reload-status`.
- More than 24 hours, worked out as under [Hosted runs](https://vms.chutes.ai/sandboxes/docs/harbor.md#hosted): in 4.1 and 4.0 `data-anonymization`, `formal-crypto`.
- An image that is not registered here: `protein-autointerp-disulfide`; in 3.0 also `vpp-loss-divergence`.
- A file of 187 MB for the grader, more than a sandbox hands over: `mp-checkpoint-consolidation`.
- A grader that changes a system file, read-only in a sandbox: in 4.1 `distributed-dedup`.
- A grader that uses a user id above 65,535, the highest in a sandbox: in 4.1 `vba-userform-port`.
