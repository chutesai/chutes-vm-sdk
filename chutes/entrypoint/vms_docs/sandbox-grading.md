# Grading

Where a result was graded, and exactly what that claims.

## What each grading mode claims

- Shared verifier: “graded in the agent’s sandbox”, and no more.
- Patch transfer (SWE tasks): “patch graded in a clean grader TD by the benchmark’s own evaluation”. Only the candidate’s patch crosses into a clean grader VM; the candidate’s processes, files outside the diff and session state cannot affect grading. The verdict is exactly as strong as the official benchmark’s evaluation of that patch: a patch can still game weak tests.
- Separate verifier (Harbor’s separate verifier environment), in a run from your own machine: “graded in a clean grader sandbox that received only the task’s declared artifacts”, and no more. The benchmark’s own tests grade whatever the candidate left in those artifacts.
- Separate verifier, in a hosted run: “artifacts graded in a separate grader TD from the benchmark’s own verifier image”, and no more. The grader VM starts from the task’s verifier image after the agent’s VM is deleted. From the candidate it receives only the artifacts downloaded from the agent’s VM, and it reaches the run’s allowlist, hosts the agent already had. The benchmark’s own tests grade whatever the candidate left in those artifacts.

## Where the grader ran

Each trial of a hosted run names where its grader ran:

- “Verifier in the agent's sandbox”: the set’s verifier runs in the agent’s own sandbox (a shared verifier).
- “Isolated grader”: the candidate’s patch, or its artifacts where the set has a separate verifier, goes to a grader in a VM of its own.
- “Grader shared a VM with the agent”: the patch goes to a grader in a Shared VM where its agent ran, in the trial’s or the run’s trust domain. The grader starts in a clean container, and only the container boundary stands between it and the agent. It always comes with “not counted for leaderboard claims”, and such a trial carries `leaderboard_eligible: false`.

A model run’s grader shares a VM with its agent only per trial, and only when you tick “Let the grader share a VM with the agent”. A reference-solution (`oracle`) run may share a VM per trial or per run without it.

## Online grading

A patch-transfer task whose own tests call third-party hosts while they grade is labelled “online grading: \<host:ports, ...>”; the hosts and the reason come from its entry in the signed task list (`grading_network`), never from the run. Its grader, and the patch’s own code while it is graded, can reach those hosts and no others. What it fetches from them is not in the exported diff, so its grade can depend on what they answer at grading time. Every other patch-transfer grader reaches no host.

For a patch-transfer task, a run’s allowlist applies to the agent, not the grader. All tasks of one run must have the same grader hosts, or the run is refused (`400 invalid_request`, reason `grading_network_mixed`).

Some hosts can serve a task project’s own later source, so a grader that reaches one while it runs the agent’s patch could fetch the fix. [The client’s list](https://github.com/chutesai/chutes-sandboxes/blob/c593b15e0644ac0812e366d92ddc519c9535f6cb/src/chutes_sandboxes/plans.py#L461), `plans.SOURCE_SERVING_HOSTS`, names them as whole domains: each name stands for every host below it too. A task that grades against any of them still runs, but its label reads “online grading, not leaderboard-eligible (a grading host can serve the project’s own later source): \<host:ports, ...>” instead. Grading against other hosts only does not change a trial’s eligibility.

The offline check names the label in its line and in `--json` (`grading_network`), and fails a trial whose grader plan is not the one the signed list gives its task (`grader_plan_mismatch`).

Some tests need a connection that times out. A patch-transfer task whose entry names such an address (`grading_unanswered`) is graded offline, and its grader’s firewall drops everything sent to that address and port. Each of its trials needs a grader VM of its own: a run that puts agent and grader in one VM is refused (`400 invalid_request`, reason `grading_unanswered_scope`), and the answer names the tasks to leave out.
