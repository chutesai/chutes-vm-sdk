# Scripts and agents

The `chutes` command (also installed as `vms`) has one contract for scripts and AI agents:
`--json` on every command, exit codes that say what kind of failure happened, one error object,
and no prompt when a flag gives the answer. Verification stays on: `connect`, `ssh`,
`container unlock` and `endpoint call` check the machine on every run, with or without `--json`.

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
with that status: `ssh --command` and `vm connect -- COMMAND` give `exit_code`, `stdout` and
`stderr`. `doctor` reports `passed` and its checks. Such a result with a non-zero status has
`"ok": false` and `exit_code`.

### The error object

```json
{"schema": "chutes.cli.v1", "ok": false, "command": "volume get",
 "error": {"code": "volume_not_found", "message": "…", "retryable": false, "http_status": 404,
           "exit_code": 5, "retry_after": null, "hint": null}}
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

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success | |
| 1 | Other error | Read `error.code` |
| 2 | Usage: a bad flag or value, or input a prompt would ask for is missing without a terminal | Fix the command (add `--yes`, a file) |
| 3 | Not signed in, or the CLI session ended | Run `chutes auth login` |
| 4 | Not permitted for this account | Ask the account's owner |
| 5 | Not found | |
| 6 | Conflict: the resource is in another state, or changed | Read its state, then decide |
| 7 | The balance is below what the action needs | Add credits |
| 8 | A wait timed out; the resource still exists | Wait again, or delete it |
| 9 | No capacity or offer for this choice | Choose another region or machine |
| 10 | Verification failed | Stop; do not retry blindly |
| 11 | Rate limited, after the client's own retries | Wait, then run it again |
| 12 | Platform or network error | Run it again; it is safe to retry |

Without `--json` the exit codes are the same and the message goes to standard error.

## Error codes

The website's codes pass through as they are. This client adds:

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
| `verifier_unavailable` | 1 | chutes-attest is missing or too old (`chutes doctor` says which) |
| `verifier_unsupported` | 1 | The installed verifier cannot read what this machine states |
| `connection_refused` | 1 | Connect or ssh stopped before reaching the machine |
| `network_error`, `site_unreachable`, `broker_unavailable`, `stage0_unreachable` | 12 | No answer from the website, an owner VM's boot stage or the machine |
| `not_waiting` | 6 | The deployment is not waiting for an image or volume key |
| `pairing_expired` | 8 | `auth login` was not approved in time |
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

## Rate limits

When the website answers HTTP 429, the client waits and sends the request again:

- a read (a list, a get, a status, the runtime statement for a check) is always sent again;
- any other request only when the website says it did nothing: `X-Compute-Submitted: false`, or
  one of its own rate-limit codes (`account_rate_limited`, `address_rate_limited`,
  `owner_vm_rate_limited`, `container_image_rate_limited`), which it answers before acting.

It waits for the answer's `Retry-After`, or 2, 4, 8, 16 seconds without one, sends at most 5
times, and waits no more than 300 seconds in all (`CHUTES_VMS_RETRY_WAIT` sets the budget; `0`
turns retries off). A wait that would pass the budget is not started. The command then exits 11
with the website's code and its `retry_after`. Each wait prints one line on standard error.

## Check the computer first

`chutes doctor` checks, without changing anything: the client and Python version, the platform,
the verifier (chutes-attest), the tunnel tools (`wg`, `wg-quick`, `wireguard-go`, `ip`, `ssh`,
`sudo`), the site this client uses, the CLI session on this computer (present and not expired;
nothing is sent with it) and whether the site answers (`GET /api/health`). Each check is `ok`,
`warn` or `fail`, with what to do. It exits 1 when a check fails.

## Examples

```sh
chutes doctor --json
chutes volume list --json | jq -r '.items[].id'
chutes trust save --review "$REVIEW_ID" --json | jq -r .path
chutes ssh --job "$JOB_ID" --trust-file ~/.chutes/trust/"$JOB_ID".json --command 'uname -a' --json
chutes vm key-backup "$VM_ID" --out vm-keys.bak --passphrase-file pass.txt --json
printf '%s' "$PASSPHRASE" | chutes vm key-restore vm-keys.bak --passphrase-file - --json
chutes volume delete "$VOLUME_ID" --yes --json
```

A script reads the exit code first: 0 for the result on standard output, otherwise the last line
of standard error.
