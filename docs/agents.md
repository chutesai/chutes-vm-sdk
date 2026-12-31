# Scripts and agents

The `vms` command has one contract for scripts and AI agents:
`--json` on every command, exit codes that say what kind of failure happened, one error object,
and no prompt when a flag gives the answer. Verification stays on: `run`, `verify`, `exec`, `cp`,
`logs`, `connect`, `ssh`, `container unlock` and `endpoint call` check the machine (`exec`, `cp`
and `logs` through a verified session, below), with or without `--json`.

## The key

Commands authenticate with a vms API key (`cvk_…`), scoped and expiring:

| Scope | Grants |
|---|---|
| `compute` | create and manage containers, VMs, volumes, endpoints, images and SSH keys (includes `connect` and `read`) |
| `connect` | verify and connect only |
| `read` | lists, offers, usage and billing |
| `sandbox` | the sandbox API |

- **From the environment:** `CHUTES_VMS_API_KEY=cvk_…` (Account → API keys on vms.chutes.ai). It
  is used before any saved key, and it names the vms site, so `--profile` is not needed.
- **Device login:** `vms auth login [--scope compute] [--expires-days 30] [--label NAME]` prints a
  code and the approval page; approve it in a signed-in browser. Without a terminal (or with
  `--json`) the code is one JSON object on standard error, `{"verification_uri", "user_code",
  "expires_in"}`, while the command waits. The key is saved in `~/.chutes/profiles/vms.api-key.json`
  (mode 0600) and printed nowhere; the result names its id, scopes and expiry.
- `vms auth status` names the key in use; `vms auth logout` revokes the saved key and removes it
  (a key in the environment is not revoked).
- `vms auth login --pairing` makes the earlier connection-only session instead; `trust save`,
  `connect` and `ssh` still take it.

The key goes only to vms.chutes.ai's public API (`/api/v1`) as `Authorization: Bearer`.

### A Bittensor hotkey instead of a key (gamma)

A hotkey whose Chutes account is funded with gamma (https://api.chutes.ai/gamma/services.json)
signs every request (btauth/1) and acts as that account, with every scope above:

- `vms auth gamma --wallet WALLET --hotkey HOTKEY [--wallet-path DIR]` checks the hotkey file
  (unencrypted sr25519; the default directory is `~/.bittensor/wallets`), reads the site's receiver
  (`GET /api/v1/gamma`) and makes a signed `whoami`. Then it saves where the hotkey is (never the
  key) in `~/.chutes/profiles/vms.gamma.json` (mode 0600). `vms auth logout` forgets it; the
  wallet is never touched.
- `CHUTES_VMS_GAMMA_WALLET`, `CHUTES_VMS_GAMMA_HOTKEY` and `CHUTES_VMS_GAMMA_WALLET_PATH` name a
  hotkey for one run. Order: `CHUTES_VMS_API_KEY`, then a hotkey (environment, then saved), then
  the saved key.
- Each request carries `X-Bittensor-Version`, `-Hotkey`, `-Receiver`, `-Nonce` and `-Signature`
  over its method, path and query, and body exactly as sent; every attempt is signed again.
- A hotkey cannot make, list or revoke vms API keys (a signed-in browser session does that), and
  its sandbox runs cannot bill Chutes models.

## Output

Add `--json` to any command, before or after its arguments, or set `CHUTES_VMS_OUTPUT=json`.
Then:

- standard output carries exactly one JSON document, written when the command ends;
- everything printed for people goes to standard error;
- a failure prints nothing on standard output, and its error object is the last line of standard
  error.

### The result object

```json
{"schema": "chutes.cli.v1", "ok": true, "command": "volume get", "kind": "volume",
 "id": "5f1c2d3e-4b5a-4c6d-8e7f-901234567890", "name": "data-1", "state": "available",
 "size_gb": 20, "zone": "us-central1-a", "custody": "owner", "attached": null,
 "created_at": "2026-10-21T22:00:00Z"}
```

Every result has `schema`, `ok`, `command`, `kind` and `id` (`null` when the result names no single
resource). A list puts its entries in `items`, each with its own `kind` and `id`:

```json
{"schema": "chutes.cli.v1", "ok": true, "command": "volume list", "kind": "volume_list",
 "id": null, "items": [{"kind": "volume", "id": "5f1c…", "name": "data-1", "state": "available"}],
 "enabled": true, "reason": null}
```

A command that runs something remote reports its exit status in the result, and the process exits
with that status: `exec`, `ssh --command` and `vm connect -- COMMAND` give `exit_code`, `stdout`
and `stderr` (`exec` also `duration_ms`). `doctor` reports `passed` and its checks. Such a result with a non-zero status has
`"ok": false` and `exit_code`.

### The error object

```json
{"schema": "chutes.cli.v1", "ok": false, "command": "volume get",
 "error": {"code": "volume_not_found", "message": "…", "retryable": false, "http_status": 404,
           "exit_code": 5, "retry_after": null, "hint": null, "request_id": "v1-…", "details": null}}
```

| Field | Meaning |
|---|---|
| `code` | The website's machine code (`X-Compute-Problem`) when it gave one, else this client's (below) |
| `message` | The text a person sees |
| `retryable` | `true` when running the same command again later can succeed |
| `http_status` | The website's HTTP status, or `null` for a local failure |
| `exit_code` | The process exit code |
| `retry_after` | Seconds the website asked to wait (a rate limit), or `null` |
| `hint` | What to do next, or `null` |
| `request_id` | The site's request id (`X-Request-Id`), or `null` |
| `details` | What the failure names besides its text, or `null`: `resource` (what was ordered, or the last state of what a wait gave up on), `idempotency_key` (the key to retry with), `validation` (the API's field errors), `quote` (the price before an order over MCP) |

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success | |
| 1 | Other error | Read `error.code` |
| 2 | Usage: a bad flag or value, or input a prompt would ask for is missing without a terminal | Fix the command (add `--yes`, a file) |
| 3 | No usable key: missing, invalid, expired or revoked (or the CLI session ended) | Set `CHUTES_VMS_API_KEY` or run `vms auth login` |
| 4 | Not permitted for this account | Ask the account's owner |
| 5 | Not found | |
| 6 | Conflict: the resource is in another state, or changed | Read its state, then decide |
| 7 | The balance is below what the action needs | Add credits |
| 8 | A wait timed out; the resource still exists | Wait again, or delete it |
| 9 | No capacity or offer for this choice | Choose another region or machine |
| 10 | Verification failed | Stop; do not retry blindly |
| 11 | Rate limited, after the client's own retries | Wait, then run it again |
| 12 | Platform or network error | Run it again; it is safe to retry |

`vms run` and `vms vm create` exit 130 (Ctrl+C) or 143 (SIGTERM, as a shell with a time limit sends it) when
they are stopped after they ordered: `interrupted`, with what exists in `details.resource`, what goes on with
it and what ends it in the message.

Without `--json` the exit codes are the same and the message goes to standard error.

`vms exec` exits with the remote command's own status (0 to 255), as `docker exec` does. When the
command did not start it exits 125, whatever the reason; the error object's `code` names it and
`details.exit_code` holds the code above it would have had (10 for a failed verification, 3 for a
missing key, 6 for a stopped container). 126 and 127 come from the container's shell (not
executable or a `--workdir` it cannot enter, not found). With `--timeout` it exits 124 once the
command has run that long (`"timed_out": true`).

## Error codes

The website's codes pass through as they are: the vms API's error code (`error.code`, also
`X-Compute-Problem`), such as `key_invalid`, `key_expired`, `key_revoked` (3), `key_scope_missing`
(4), `chutes_balance_required` (7), `idempotency_key_reused` (6), `capacity_unavailable` (9).
A hotkey's refusals: `gamma_signature_invalid`, `gamma_stale`, `gamma_replayed`,
`gamma_receiver`, `gamma_protected`, `gamma_malformed`, `gamma_credential_mixed`,
`gamma_not_enabled` (3), `gamma_rate_limited` (11), `gamma_unavailable` (12) and
`insufficient_balance` (7: no gamma behind the hotkey).
This client adds:

| Code | Exit | When |
|---|---|---|
| `not_signed_in` | 3 | No CLI session on this computer, or it ended |
| `usage_error` | 2 | A bad flag or value, an unknown profile |
| `confirmation_required` | 2 | A destructive command without `--yes` and without a terminal |
| `input_required` | 2 | A passphrase or phrase without its flag and without a terminal |
| `input_invalid` | 2 | A passphrase or phrase file that is empty, too large or not UTF-8 |
| `file_not_found` | 2 | A file named on the command line does not exist |
| `declined` | 1 | You answered no at a prompt |
| `verification_failed` | 10 | The machine, its runtime statement or the endpoint did not verify |
| `verifier_unavailable` | 1 | chutes-attest is missing or too old (`vms doctor` says which) |
| `verifier_unsupported` | 1 | The installed verifier cannot read what this machine states |
| `connection_refused` | 1 | Connect or ssh stopped before reaching the machine |
| `network_error`, `site_unreachable`, `broker_unavailable`, `stage0_unreachable` | 12 | No answer from the website, an owner VM's boot stage or the machine |
| `not_waiting` | 6 | The deployment is not waiting for an image or volume key |
| `pairing_expired`, `login_expired` | 8 | `auth login` was not approved in time |
| `gamma_wallet_not_found`, `gamma_hotkey_unsupported`, `gamma_config_invalid` | 3 | The hotkey file is missing, encrypted or not sr25519, or the saved hotkey config is not usable |
| `access_denied` | 4 | The device login was denied in the browser |
| `wait_timeout` | 8 | A wait's deadline passed; `details.resource` is the last state |
| `vm_stopped` | 1 | A VM with GPUs was stopped, or its time ended, while a command waited for it to run |
| `deployment_failed` (or the site's failure code) | 1 (9 for capacity) | The container ended before it ran |
| `order_unconfirmed` | 12 | The answer to an order got lost; what it names may exist. Within 15 minutes the same command goes on with that order |
| `order_unfinished` | 6 | GPUs that an earlier run of the same command ordered are still there; nothing was ordered now |
| `interrupted` | 130, 143 | The command was stopped after it ordered; the message says what goes on with it |
| `policy_mismatch` | 6 | The saved trust file names another policy than the one chosen; nothing was launched |
| `not_restartable` | 6 | `start` of a container whose machine was deleted at Stop |
| `gpu_machine_taken` | 9 | GPUs of this size can't be had now; the message says why, and until about when if the site knows it |
| `gpu_machine_freeing` | 9 | The last rental has ended, and the machine is being made ready; `retryable` |
| `gpu_size_unavailable` | 9 | The site doesn't offer this size now; the message says why, or names the sizes it offers with their price |
| `gpu_place_unknown` | 9 | The site doesn't rent this size at the place that was named; nothing was ordered |
| `gpu_place_required`, `vm_gpu_place_changed` | 6 | The offer for these GPUs changed after it was shown; nothing was started |
| `gpu_place_mismatch` | 6 | The site's review names another place than the order; nothing was launched |
| `gpu_rental_open`, `gpu_rental_wait` | 6 | Your account has as many GPUs as it can have, or ended its last ones before they ran |
| `gpu_price_changed` | 6 | The price changed after it was shown; nothing was started |
| `gpu_start_on_its_way` | 6 | An earlier start of the same GPUs is still on its way, so this one started nothing more |
| `gpu_start_stopped` | 6 | This start was sent before; the message says what became of it |
| `gpu_start_charge_changed` | 6 | A start costs something else than the command named; nothing was started |
| `gpu_start_charge_unconfirmed` | 6 | Chutes didn't confirm the start charge, so nothing was started. If it was taken, you get it back. You can try again: that is a new start charge |
| `gpu_start_charge_waiting` | 6 | Earlier start charges are still unconfirmed, so nothing was started |
| `gpu_start_charge_not_taken` | 6 | Chutes refused the start charge: nothing was started, and nothing was taken |
| `gpu_start_charge_missing` | 9 | The site can't say what a start costs, so these GPUs can't be rented now |
| `gpu_rental_too_long` | 2 | A `--ttl` outside 1 to 24 hours with GPUs |
| `gpu_length_required` | 2 | An order of GPUs over MCP without `ttl` |
| `gpu_count_mismatch` | 6 | The site's review names another number of GPUs than you ordered; nothing was launched |
| `gpu_mismatch` | 6 | The site's review, or the VM's trust file, is for another GPU than you ordered; nothing was launched |
| `gpu_availability_unknown` | 12 | The site can't tell right now whether GPUs are free |
| `location_disk_no_room` | 2, 6 | The location of the VM or container has no room for a disk of this size; the message says how large it can be there, or to try again later |
| `http_<status>` | by status | A website refusal without a code |
| `internal_error` | 1 | An unexpected failure in this client |

## No prompts

A command given its input never asks:

- **Confirmations.** Every command that deletes, revokes or approves takes `--yes`;
  `CHUTES_VMS_YES=1` answers yes for all of them. On a terminal without `--yes` they ask. Without a
  terminal and without `--yes` they exit 2 (`confirmation_required`) before anything is sent.
  Commands with `--yes`: `vm delete`, `vm revoke`, `vm image delete`, `vm volume delete`,
  `vm volume forget`, `vm unlock` and `vm connect` (`--accept-reinitialise`,
  `--accept-reinitialise-volume`),
  `vm boot-update`, `volume delete`, `volume approve`, `image delete`, `container unlock`,
  `trust save` (a reviewed volume's approval), `endpoint keys revoke`, `endpoint vm delete`,
  `endpoint vm image delete`. `vm delete` of an owner VM whose host is unreachable also asks
  whether to forget its keys on this computer: `--forget-keys` or `--keep-keys` answers; without a
  terminal it keeps them.
- **Passphrases** (key backups and keyrings): `--passphrase-file FILE` (`-` reads standard
  input) or `--passphrase-fd N`, on `vm key-backup`, `vm key-restore`, `vm volume key-backup`,
  `vm volume key-restore`, `vm volume delete --new-backup`, and `vm unlock`/`vm connect` with
  `--backup-dir`. One trailing newline is not part of the passphrase.
- **Phrases you already have:** `--phrase-file FILE` or `--phrase-fd N` on `volume key add` and
  `volume approval-key add`.
- **New phrases:** `--phrase-out FILE` on `volume key init`, `volume approval-key init` and
  `volume create --key chutes` writes the new phrase to a new file (mode 0600) instead of showing
  it and asking for three of its words.

Without a terminal and without the flag, a command that needs a passphrase or phrase exits 2
(`input_required`) and names the flag. Secrets never go on the command line.

No command asks whether to create something: `trust save` accepts what the review shows, and its
result names the policy (`policy_sha256`), offer and base image it pinned.

## Create, wait and verify

`vms run IMAGE|OS` (`vms container create`) reviews the configuration, saves the review's trust
file, launches, waits until the container runs and verifies it once, in one command:

```sh
vms run alpine-3.24 --json
```

```json
{"schema": "chutes.cli.v1", "ok": true, "command": "run", "kind": "container",
 "id": "0d2b8f8b-…", "name": "alpine-3-24-…", "runtime": "job", "where": "bare-metal", "tee": "tdx",
 "job_id": "0d2b8f8b-…", "review_id": "3be83998-…", "operation_id": "3be83998-…",
 "idempotency_key": "…", "price": {"account": {…}, "hourly_usd": 0.0436, "currency": "USD"},
 "policy": {"accepted": true, "offer_id": null, "policy_sha256": null,
            "trust_mode": "bare-metal-receipt-statement", "base_image": {…}},
 "trust_file": "~/.chutes/trust/0d2b8f8b-….json", "phase": "running", "verified": true,
 "verification": {"verified": true, "tee": "tdx", "runtime_statement": true, "checks": […]}}
```

- **Where:** the cheapest offer now (a bare-metal host, 2 vCPU and 2 GiB); `--where cloud|bare-metal`,
  `--tee tdx|snp`, `--region`, `--offer ID` (from `vms offers`), `--vcpus`, `--memory`.
- **What:** an OS card (`ubuntu-24.04`, `ubuntu-26.04`, `debian-13`, `alpine-3.24`, `fedora-44`), a
  public image (imported first, or reused), or an image id; `--command`, `--port`, `--no-egress`,
  `--root`, `--volume ID[:PATH]` (Traditional Cloud, not with `--no-egress`; for a volume with a
  Chutes-managed key it also signs the volume's approval of this image and this client's SSH key),
  `--endpoint owner|isolated` with `--endpoint-port` and `--route`.
- **Internet access and root** are on by default; root where the site says so (`defaults` in
  `vms offers --json`). A script that relies on a container without them has to pass `--no-egress` or
  `--no-root`; `--egress` and `--root` say the same as the default. An isolated endpoint has neither. The command prints both
  before it orders, on standard error also with `--json`, and the result has them (`container_root`, `egress`).
  Neither can be changed later.
- **A volume whose key you hold** (`volume create --key owner`): once the machine is verified,
  `vms run` sends it the volume's key itself (as `vms container unlock` does), from the recovery
  phrase this computer keeps, or from `--volume-phrase-file FILE` (`-` for standard input) or
  `--volume-phrase-fd N` for this launch only; it never asks. The phrase is checked against the
  volume's key before anything is launched: a volume with no key yet is exit 6
  (`volume_key_unset`), no phrase here is exit 2 (`volume_key_not_held`). With `--no-wait`, or with
  Easy connect, it launches without one and the container waits for its key.
- **Easy connect:** `--easy-connect SSH_KEY` (a saved key's name or id, `vms ssh-key list`), as the
  site's Deploy page offers it: the container accepts that key, and plain `ssh` reaches it through
  Chutes' SSH gateway, which checks the machine. The launch waits for Chutes to save the review's
  trust file; `vms run` still saves and verifies with its own. The result's `easy_connect` names
  the host (`JOB_ID.ssh.chutes.ai`); `vms exec ID --via gateway` uses it.
- **No prompts:** it accepts the reviewed price and base-image policy and names both in the result
  (`price`, `policy`); `--policy-sha256` launches only on a Traditional Cloud offer with that exact
  policy, and a saved trust file naming another policy stops before the launch (exit 6).
- **Wait:** `--wait` (default) up to `--timeout` (default 10m); `--no-wait` returns after the launch.
  A timeout exits 8 and the container still exists.
- **Verify:** always. A container that does not verify exits 10 and is left for you to inspect or
  remove; it is never retried. `vms verify ID` checks it again; `vms wait ID --for verified` waits
  and verifies.
- **Again and again:** each run of the same command makes a container of its own, as a script expects,
  whether the one before still runs or not. Two cases differ:
  - **A lost answer:** when the site's answer to an order doesn't arrive, the command sends the same order
    again by itself. If none comes at all, it exits 12 (`order_unconfirmed`) and names what may exist
    (`details.resource`). For 15 minutes the same command goes on with that order instead of making a second
    one. It says so, and its result has `earlier_order`, the time of that order.
  - **GPUs of a run that didn't finish** (it was stopped, timed out, or its check failed): while they are
    there, the same command orders nothing and exits 6 (`order_unfinished`). The message names them, their
    price, the command that goes on with them and the one that ends them.

  Give each run a `--label`, a `--name` or an `--idempotency-key` of its own, and it is an order of its own
  in every case. The orders are kept in `~/.chutes/profiles/orders`. `vms vm create` does the same.
- **Idempotency:** `--idempotency-key K` (or `CHUTES_VMS_IDEMPOTENCY_KEY`); without one a new key is
  made and named in the result and in a failure's `details`. The same command with the same key
  returns the same container; another command with it is exit 6 (`idempotency_key_reused`).

`vms ps [--all]`, `vms get ID`, `vms wait ID --for running|verified|stopped|deleted`, `vms stop ID
[--wait]`, `vms start ID` and `vms rm ID… --yes` (stop, then delete its definition) manage
containers. A starting container that waits for something of yours says so: `waiting` in `--json`
(`{"for": "volume_key"|"volume_approval"|"image_key", "text", "since", "deadline"}`, else null),
and "waiting for volume key" on its `ps` and `get` line.

A TTL's end stops a container and deletes its machine; its definition stays until it is removed.
`vms ps --label` lists running and starting containers; `vms ps --all --label` and
`vms rm --label K=V --yes` also take the ended ones with that label, so the clean-up step removes
them too. `vms vm create --backup-dir DIR --passphrase-file FILE` reviews an owner VM, saves its
trust file (its keys are made on this computer), writes and verifies the key backup into `DIR`,
launches, waits and unlocks it (the backup the first unlock asks for goes into `DIR` too). The first
unlock prepares the whole new disk, which takes minutes and grows with its size. The command says how
long the site expects it to take, and once a minute that it goes on: don't stop the VM meanwhile. The
site says whether that time is charged, and the command passes it on, before the order and while it waits.
`vms volume create` uses a Chutes-managed key by default (`--key owner` to hold it yourself).

`vms container ttl ID 2h` and `vms vm ttl ID 2h` move the end: from now, instead of when it would.

## GPUs by the hour

`vms offers --kind gpu` lists the GPU sizes for containers and VMs, with the price per hour, the machine, and
whether they are free:

```sh
vms offers --kind gpu --json | jq -c '.items[] | {workload, id, place, hourly_usd, start_charge, available, reason}'
vms run pytorch --gpu h200:8 --ttl 3h --root --egress --json # a container on all eight GPUs of a machine
vms vm create --gpu h200:8 --os-volume 300 --ttl 8h --backup-dir vm-keys --passphrase-file pass.txt --json
```

A VM can have GPUs only while the list has a size with `"workload": "vm"`. Without one, `vms vm create --gpu`
exits 9 and orders nothing.

- **The size:** `--gpu` takes a size that the list has: `h200:8` is all eight GPUs of a machine, `h200` one GPU (`h200:1` in the list), `pro_6000` one RTX PRO 6000. A GPU that isn't in the list can't be rented now.
  The order of a size that the site doesn't offer exits 9 and names the sizes it offers with their price; the command never takes another size
  than you name. If the user wants fewer GPUs than the smallest size, say so and name its price before you order. Without `--gpu` no order takes a machine
  with GPUs, and the other lists don't name them; `vms vm start` takes a stopped VM's GPUs again. The size names the vCPUs, the memory, the region and the TEE, so `--vcpus`, `--memory`, `--region`,
  `--volume` and the like are refused with it.
- **The place:** `place` on a size (`{"id", "label"}`) is where its GPUs are; null means that there is no place to choose. A size at
  several places is listed once for each, the cheapest first, because each place has a price of its own. `--place ID` orders at that one:
  `vms run pytorch --gpu h200:8 --place ID --ttl 3h`. Without it, an order is for the cheapest place of the size. If nothing is free there, the command
  exits 9 and orders nothing; the message names the places where the size is free, with their price. An agent asks its user before it orders
  there. A stopped VM starts at its own place, where its disk is, so `vms vm start` takes no `--place`.
- **A notice:** `notice` on a size is what the site wants you to know before you order it, else null: also what a start
  costs and from when you pay, where a start costs something. The commands print it before the order, and the result has it too. An
  agent tells its user.
- **The price** is `hourly_usd` for the whole size, with the vCPUs, memory and disk in it. Where a start costs something too,
  `start_charge` names it (`amount_usd`), and after how many paid hours of the same rental you get it back (`back_hours`); else it is
  null. To start, the balance has to cover `balance_needed_usd`; below it the
  command exits 7. Before it orders, the command says the most the chosen time can cost, on standard
  error; the result names it too (`price.at_most_usd`). A VM's disk costs on its own after the stop. Exit 6 with
  `gpu_price_changed`: nothing was started, and the next run of the command names the new price first.
- **The time:** `--ttl` is 1h to 24h, counted from when the hourly price begins, and 24h without it. It ends by
  itself then. `vms container ttl` and `vms vm ttl` move the end while it runs, up to 24 hours after
  the hourly price began. You pay until you stop it.
- **A container** takes a few minutes to start with one GPU and longer with eight (`start_seconds` in the
  list). Before it orders, and in `vms get ID`, the command says from when you pay. When it ends, everything on it is erased: copy the
  results out before (`vms cp`). If you end it before it runs, `rental.early_end_wait_seconds` says how long you can't rent GPUs again:
  0 when you don't have to wait.
- **The image** is `pytorch`: Ubuntu with PyTorch and CUDA. NVIDIA's driver comes with the machine. The
  rental ends when the image's command ends: `--command "sleep infinity"` keeps it up. `--disk` is all of
  the size's disk unless you name less.
- **Root and internet access** are as for every container: installing system packages needs root, downloading
  models needs internet access. Over MCP the price that you confirm names both.
- **A VM** starts, waits for its first unlock and prepares its new disk; `vms vm create` does all of that. Before it orders, the
  command says how long the disk takes and from when you pay. `vms vm get ID` says it too, and whether you are charged now
  (`rental.run.charged_from`, `charged_now`). When you start it again
  (`vms vm start ID --ttl 4h`, then `vms vm unlock ID`), unlock it as soon as it waits. Let the command that unlocks
  run until it ends, also while `rental.run.phase` is `preparing_disk` or `unlocked`. If it was interrupted, run it again on the same computer;
  otherwise the VM stops after an hour, and that hour is charged.
  If nobody unlocks it within an hour, it stops, and that hour is charged. `disk_keep_hours` after a stop, the VM and everything
  on its disk are deleted for good; `vms vm get ID` names the time (`rental.disk.erased_at`). Until then the disk
  costs `disk_day_usd` a day. Starting it before that keeps both, but needs a free GPU.
- **All eight** can be ordered only while nobody uses a GPU of the machine. Starting takes longer than with one, and
  the machine restarts after each run. `start_seconds` in the list says how long a start takes. When a VM with eight GPUs
  restarts from inside, the whole machine restarts, which takes longer than with one.
- **A restart from inside a VM** keeps its disk. Then the VM has its GPUs back and waits for your unlock. `vms vm get ID` says
  whether you are charged meanwhile. Its end stays, so that time is missing from the rental unless you move the end. At the sixth restart within an hour the VM is stopped.
- **When a size isn't free** the command exits 9, and the message is the site's reason: pass it on as it is. If it says when
  GPUs are free again, run the same command again then, not before. Otherwise only when `retryable` is true, in a few minutes.
- **When the machine fails** before a container runs (`rental.end_reason` is `machine_not_ready`), the message says what you pay. Once
  the list says that the size is free, order it again: with a new idempotency key if you named one, else with the same command (`retryable` is true then).
- **The wait:** without `--timeout` the commands wait 30 minutes with one GPU and longer with eight (a VM's disk adds to it). Exit 8 means that it is still starting: wait again. The hint says what that costs.
- **After a failure** (exit 10, or a command that was stopped) what was ordered goes on costing until you end
  it: `vms rm ID --yes`, or `vms vm stop ID`. `vms wait ID --for verified` goes on with a container, and
  `vms vm unlock ID --backup-dir DIR --passphrase-file FILE` with a new VM.
- **What becomes of a start charge:** `start_charge` in a container's `rental` and in a VM's `rental.run`, null where the start cost
  nothing: `amount_usd`, `returned`, `back_at` (when you get it back if it runs until then), `has_machine` (stopped before that, you get
  it back). `message` says it once the rental has ended.
- **Results:** `gpu` (`count`, `model`), `place`, `price` (`hourly_usd`, `start_charge`, `at_most_usd`) and `rental`: a
  container's `running_at`, `ends_at` (an estimate while `ends_at_estimated`) and, once it ended,
  `end_reason` with `message`; a VM's `run` (`phase`, `charged_from`, `ends_at`, `wait_until`, and once it
  ended `end_reason` with `message`) and `disk`. `vms vm wait ID` exits 1 when that run ends first.

## Rate limits

When the website answers HTTP 429, the client waits and sends the request again:

- a read (a list, a get, a status, the runtime statement for a check) is always sent again;
- a request with an `Idempotency-Key` (its replay is safe);
- any other request only when the website says it did nothing: `X-Compute-Submitted: false`, or
  one of its own rate-limit codes (`account_rate_limited`, `address_rate_limited`,
  `owner_vm_rate_limited`, `container_image_rate_limited`, `api_key_rate_limited`), which it
  answers before acting.

A create sent again while the first request with the same key still runs
(`idempotency_in_progress`) is asked again after its `Retry-After`, within the same budget.

It waits for the answer's `Retry-After`, or 2, 4, 8, 16 seconds without one, sends at most 5
times, and waits no more than 300 seconds in all (`CHUTES_VMS_RETRY_WAIT` sets the budget; `0`
turns retries off). A wait that would pass the budget is not started. The command then exits 11
with the website's code and its `retry_after`. Each wait prints one line on standard error.

## exec, cp and logs

`vms exec ID -- COMMAND [ARG]...`, `vms cp SRC DST` (one side `ID:PATH`) and
`vms logs ID [--follow] [--tail N]` (also `vms container exec|cp|logs`, and `vms container ssh ID`
for a shell) reach a running container without root and without anything leaving the machine that
did not before:

- The client verifies the machine against the trust file saved when the container was made (as
  `vms verify`), adds its own SSH key over the machine's attested channel when the machine holds
  none, and asks the machine, over that channel, for a WireGuard peer and its SSH host keys.
- On another computer the commands exit with `trust_file_required`, and make the folder `~/.chutes/trust` there: copy
  `~/.chutes/trust/JOB_ID.json` into it from the computer where the container was made. A container keeps the first
  SSH key it is given: if you connected before, copy `~/.chutes/profiles/vms.ssh-ed25519` too (mode 0600), and name
  the copy with `--identity`. With Easy connect, `--via gateway --identity KEY` with the SSH key you gave the
  container needs no trust file.
- A container with a public image on a GPU machine has no trust file. The client verifies its machine against the
  reference Chutes signs and publishes for the machine's image, with fresh evidence from the
  processor and from NVIDIA for the GPUs, before it adds its SSH key or runs a command. The
  reference has to name as many GPUs as you ordered. Which machine runs the container comes from
  the website, and the evidence does not name the container's image.
- NVIDIA's check needs HTTPS from your computer to `nras.attestation.nvidia.com`. Without an answer
  from there the command exits 12 (`verifier_no_answer`), and you can run it again.
- ssh then runs through `vms-tunnel`, the client's WireGuard tunnel in user space (no tun device,
  no root), to the machine's SSH, pinned to the attested host keys; no system or user ssh
  configuration applies.
- The verified session serves the commands that follow for up to 10 minutes and never past the
  machine's peer (`CHUTES_VMS_SESSION_TTL` lowers it; 0 turns it off). Any change (the client
  version, the key, the trust file, the SSH identity, the server the site names) verifies again,
  and so does `--fresh`. A command that still runs when its session ends goes on to its own end. Sessions
  are kept in `~/.chutes/sessions` (`CHUTES_SESSION_DIR`), files mode 0600 in directories mode 0700.
- `exec` runs the arguments as given (no shell; use `sh -c '...'`), with standard input closed
  unless `-i`, and `-t` for a terminal. `--workdir DIR` and `--env NAME=VALUE` (repeated) run it
  through `sh` in the container. `--timeout` (seconds, or `90s`, `10m`, `1h`) stops ssh once the
  command has run that long: the exit is 124, `--json` keeps the output so far, and the command may
  still run in the container. `cp` copies as `docker cp` does (into an existing
  directory, else under the name given; never merging into an existing directory on this
  computer, and taking only the entry asked for); `DST` `-` writes the tar to standard output. It
  needs `sh` and `tar` in the container. `logs` reads the container's output from the log files
  the machine keeps for it.
- `--via gateway` uses Easy connect instead (the container must have been launched with it):
  Chutes' SSH gateway checks the machine, and the result says `"verified_by": "chutes"`. While
  Chutes is still saving the review's trust file or checking the machine (a minute or two after
  the container runs), it asks again every 10 seconds, for up to `--timeout` (default 300 seconds),
  then exits 125 with `easy_connect_not_ready`. The gateway's own sshd prints "Could not chdir to
  home directory /nonexistent" at the start of each session, on standard error (in `--json`, the
  start of `stderr`): its user has no home directory, and the session goes on unchanged.

They need OpenSSH's `ssh` client and `vms-tunnel` (the self-contained client ships it). `vms ssh`,
`vms connect` and `vms vm connect` use `vms-tunnel` too, so none of them needs root:

- `vms connect` verifies the machine, writes the tunnel's file (`~/.config/chutes/wg/IFACE.tunnel.json`,
  mode 0600) and the pinned known_hosts, and prints an `ssh` line that runs `vms-tunnel` as its
  `ProxyCommand`; `vms connect --iface IFACE --down` removes them. A job's application ports are
  at the overlay address, which only a tunnel interface routes.
- Several `vms vm connect` run at once, also beside the user's open shell: all of one computer share one connection
  to the VM. It stays for 10 minutes after the last one; one that has died ends within about a minute (exit 255).
  A shell that can't be shared (of a version before 0.7.1-vms.16, or with `--wg-quick`) is `vm_connection_open`
  (exit 6): ask the user to close it. A VM too busy to answer is `vm_connection_busy` (exit 8): try later.
  `--take-over` ends either with everything that runs in it: only when the user says so. It doesn't end the interface
  that `--wg-quick` leaves up (the error names the command, which needs root), or a connection of another computer that
  shares the home folder. A connection from a second computer with the same VM's keys ends the first computer's.
- Root's SSH key is found by itself: the one that `vms vm create` gave the VM, or the one in `~/.ssh` or the ssh
  agent whose public key the VM has. `--identity FILE` names another. A refused key is `ssh_key_refused`; the
  error names the key that the VM takes. The same command again gives the same answer.
- `vms vm connect ID [-- COMMAND]` unlocks the VM if it waits, then runs ssh as root through
  `vms-tunnel`, pinned to the host key its boot stage reported; `--tunnel-only` prints that `ssh`
  line instead.
- `--wg-quick` on each (or a client installed without `vms-tunnel`) brings the tunnel up as a
  network interface with `wg-quick` instead, which needs root for the tun device.

## Check the computer first

`vms doctor` checks, without changing anything: the client and Python version, the platform,
the verifier (chutes-attest), `vms-tunnel` (it runs), `ssh`, the tunnel interface tools for
`--wg-quick` (`wg`, `wg-quick`, `wireguard-go`, `ip`, `sudo`), the site this client uses, the CLI session on this computer (present and not expired;
nothing is sent with it) and whether the site answers (`GET /api/health`). Each check is `ok`,
`warn` or `fail`, with what to do. It exits 1 when a check fails. `vms --version` prints the client's version.

## Examples

```sh
vms doctor --json
vms whoami --json
vms offers --kind container --json | jq -r '.items[0].id'
vms offers --kind gpu --json | jq -r '.items[] | select(.available) | "\(.workload) \(.id) \(.hourly_usd)"'
ID=$(vms run alpine-3.24 --idempotency-key "$RUN_ID" --json | jq -r .id)
vms verify "$ID" --json
vms exec "$ID" --json -- uname -a | jq -r .stdout
vms cp ./src "$ID":/tmp/src --json
vms cp "$ID":/tmp/out ./out --json
vms logs "$ID" --tail 100 --json | jq -r .text
vms rm "$ID" --yes --json
vms volume list --json | jq -r '.items[].id'
vms trust save --review "$REVIEW_ID" --json | jq -r .path
vms ssh --job "$JOB_ID" --trust-file ~/.chutes/trust/"$JOB_ID".json --command 'uname -a' --json
vms vm key-backup "$VM_ID" --out vm-keys.bak --passphrase-file pass.txt --json
printf '%s' "$PASSPHRASE" | vms vm key-restore vm-keys.bak --passphrase-file - --json
vms volume delete "$VOLUME_ID" --yes --json
```

A script reads the exit code first: 0 for the result on standard output, otherwise the last line
of standard error.

## MCP server, skill and offline docs

- `vms mcp` serves these commands to a coding agent as MCP tools, on standard input and output:
  `claude mcp add vms -- vms mcp`, or `codex mcp add vms -- vms mcp`. Each tool answers the
  document its command prints with `--json`, with the same exit codes in `error.exit_code`. Tools
  that stop or delete send nothing without `confirm: true`.
- `vms skill install` writes the vms skill (`SKILL.md`) into `~/.claude/skills/vms` and
  `~/.agents/skills/vms`; `vms skill uninstall` removes it.
- `vms docs --list` and `vms docs TOPIC` print the documentation as Markdown, without a network.

[mcp.md](mcp.md) describes the tools and their setup.
