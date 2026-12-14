---
name: vms
description: Run, verify and clean up confidential containers and VMs on vms.chutes.ai with the vms command or its MCP server (vms mcp). Use when asked to rent or run a container or VM on vms.chutes.ai (Chutes confidential compute), check or verify one, list what runs, read the balance or usage, or delete what was made.
---

# vms.chutes.ai with the `vms` command

`vms` runs containers and VMs in confidential machines (Intel TDX or AMD SEV-SNP) on
vms.chutes.ai and verifies each machine from this computer. What runs is charged to the user's
Chutes balance until it is deleted.

## Before anything

1. Run `vms doctor --json`. If `vms` is missing, install it:
   `curl -fsSL https://vms.chutes.ai/install.sh | sh` (Linux x86-64 or arm64 with glibc 2.34 or
   later, macOS on Apple silicon; no sudo).
2. The key is `CHUTES_VMS_API_KEY` in the environment, or the key `vms auth login` saved (a person
   approves its code in a signed-in browser). Never print the key, write it to a file or put it on
   a command line. A Bittensor hotkey can sign instead (see "Sign with a hotkey" below).
3. Run `vms whoami --json`: the key's scopes and expiry, the account's access and its balance.

## Rules

- Add `--json` to every command and read the exit code first. On 0, standard output holds one
  JSON document. Otherwise the last line of standard error is `{"ok": false, "error": {...}}` with
  `error.code`, `error.message` and `error.hint`.
- Exit codes:

  | Code | Meaning | Do |
  |---|---|---|
  | 0 | success | |
  | 1 | other error | read `error.code` |
  | 2 | usage, or `--yes` or a file missing | fix the command |
  | 3 | no usable key | ask the user to run `vms auth login` or set `CHUTES_VMS_API_KEY` |
  | 4 | not permitted: key scope, key budget or access | ask the user |
  | 5 | not found | |
  | 6 | conflict: another state, or an idempotency key reused | read the state, then decide |
  | 7 | the balance is below what the action needs | ask the user to add credits |
  | 8 | a wait timed out; the resource still exists | wait again, or delete it |
  | 9 | no capacity or offer for this choice | choose another `--where`, `--tee` or `--region` |
  | 10 | verification failed | stop and report; never retry |
  | 11 | rate limited after the client's own retries | wait, then run it again |
  | 12 | platform or network error | run it again with the same idempotency key |

- Creates: pass `--idempotency-key K`, one key per resource you mean to make. After a lost answer
  or exit 12, run the same command with the same key: it returns the first result.
- Clean up: give what you make `--ttl` (after that long the site stops it and deletes its machine)
  and a label such as `--label run=$RUN_ID`. In a final step, also after a failure, run
  `vms rm --label run=$RUN_ID --yes --json` (it also removes containers whose TTL ended).
- Commands that delete (`vms rm`, `vms vm rm`, `vms volume delete`, `vms image rm`,
  `vms endpoint rm`) need `--yes`. Pass it for what you made in this task, or once the user agrees.
- Exit 4 and exit 7: ask the user. Do not work around a key's scope or budget.

## Run a container

```sh
vms offers --kind container --json      # what can run now, cheapest first, with its price per hour
vms run alpine-3.24 --ttl 2h --label run="$RUN_ID" --idempotency-key "$RUN_ID-1" --json
vms verify ID --json                    # verify it again now (exit 10 if it does not verify)
vms ps --json                           # running and starting containers (--all: every one)
vms rm ID --yes --json                  # stop it and delete its definition
```

- `vms run IMAGE|OS` reviews the configuration, saves the trust file, launches, waits until the
  container runs and verifies it, in one command. Its result has `id`, `price.hourly_usd`,
  `policy`, `trust_file` and `"verified": true`.
- What: an OS (`ubuntu-24.04`, `ubuntu-26.04`, `debian-13`, `alpine-3.24`, `fedora-44`), a public
  image by digest, or an image id. Where: the cheapest offer now; `--where cloud|bare-metal`,
  `--tee tdx|snp`, `--region`, `--offer ID`, `--vcpus`, `--memory`.
- `--no-wait` returns after the launch; then `vms wait ID --for verified --json`.
- `vms ps --label run=$RUN_ID --json` lists what one run made.
- `--volume ID` on a volume whose key the user holds: `vms run` sends the key itself once the
  machine verifies (the phrase kept on this computer, or `--volume-phrase-file FILE`). A container
  that waits for a key shows `waiting` in `vms get --json` and `vms ps --json`.
- `--easy-connect SSH_KEY` (a saved key's name, `vms ssh-key list`): plain `ssh` through Chutes' SSH
  gateway; `vms exec ID --via gateway -- COMMAND` waits for its route, up to `--timeout`.

## A VM

```sh
vms offers --kind vm --json
mkdir -p vm-keys                        # an existing directory for the key backups
vms vm create --backup-dir vm-keys --passphrase-file pass.txt --ttl 8h --idempotency-key "$RUN_ID-vm" --json
vms vm get ID --json
vms vm rm ID --yes --json
```

The VM's keys are made on this computer and backed up into the backup directory (the passphrase is
read from the file). Run the VM commands on the computer that created it.
`vms vm connect ID --json -- COMMAND` runs a command as root in the VM (no root needed here).

## The account

```sh
vms billing --json          # the balance and what launches need
vms billing usage --json    # this month's metered usage
```

## Sign with a hotkey (gamma)

A Bittensor hotkey whose Chutes account is funded with gamma (see
https://api.chutes.ai/gamma/services.json) can sign every request instead of a key:

```sh
vms auth gamma --wallet WALLET --hotkey HOTKEY --json   # checks it, then a signed whoami
vms whoami --json                                         # "credential": "gamma"
```

- Or set `CHUTES_VMS_GAMMA_WALLET` and `CHUTES_VMS_GAMMA_HOTKEY` (and
  `CHUTES_VMS_GAMMA_WALLET_PATH`, default `~/.bittensor/wallets`) for one run.
  `CHUTES_VMS_API_KEY`, when set, is used before the hotkey.
- The hotkey file must be an unencrypted sr25519 hotkey. Only where it is gets saved, never the
  key; never print or copy the wallet's files.
- The hotkey acts as its Chutes account. Making or revoking vms API keys still needs a signed-in
  browser session. An account with no gamma behind it is exit 7 (`insufficient_balance`).
- Each signed request also carries the hotkey's signed `GET https://api.chutes.ai/users/me`, which
  the site passes on once to learn the account (it can't be used for anything else). Clients before
  0.7.1-vms.8 don't send it (`gamma_whoami_required`): update the client.

## MCP

When the `vms` MCP server is connected (`claude mcp add vms -- vms mcp`, or
`codex mcp add vms -- vms mcp`), its tools (`offers`, `container_create`, `container_list`,
`container_verify`, `container_delete`, ...) answer the same JSON as `--json`. Tools that stop or
delete take `confirm: true`: set it only for what you made in this task, or once the user agrees.
In a running container, `container_exec` runs a command (`argv`, no shell; it answers `exit_code`,
`stdout`, `stderr`), `container_logs` reads its output and `container_cp` copies files to or from
it (absolute paths), as `vms exec`, `vms logs` and `vms cp` do.

## More

- `vms docs --list` names the documentation topics; `vms docs TOPIC` prints one offline
  (`vms docs agents` is the whole contract).
- https://vms.chutes.ai/llms.txt indexes the docs pages as Markdown.
