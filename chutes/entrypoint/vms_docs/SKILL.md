---
name: vms
description: Run, verify and clean up confidential containers, with or without GPUs, and VMs on vms.chutes.ai with the vms command or its MCP server (vms mcp). Use when asked to rent or run a container, a VM or a GPU (NVIDIA H200, RTX PRO 6000) on vms.chutes.ai (Chutes confidential compute), check or verify one, list what runs, read the balance or usage, or delete what was made.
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
  | 9 | no capacity or offer for this choice | choose another `--where`, `--tee` or `--region`; with `--gpu` pass on the message, which is the site's reason, and try again only when `retryable` is true |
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
- `--root`: root inside the container, for installing system packages. It is on where `defaults` in
  `vms offers --json` says so; `--no-root` turns it off. A container without root has a user without sudo
  (UID 1000).
- Internet access is on, since 0.7.1-vms.15. **A script that relies on a container without root or without
  internet access has to pass `--no-root` or `--no-egress`.** With root, plain ssh logs in as `root`, without
  it as `chutes`. An isolated endpoint has neither root nor internet access. The command prints both before it
  orders, the result has them (`container_root`, `egress`), and neither can be changed later.
- `--no-wait` returns after the launch; then `vms wait ID --for verified --json`.
- `vms ps --label run=$RUN_ID --json` lists what one run made.
- `--volume ID` needs internet access, so it doesn't go with `--no-egress`. On a volume whose key the user holds, `vms run` sends the key itself once the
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
The first unlock prepares the whole new disk, which takes minutes and grows with its size. The command says how
long, whether the site charges for that time, and once a minute that it goes on: don't stop the VM or the command
meanwhile.
`vms vm connect ID --json -- COMMAND` runs a command as root in the VM (no root needed here).
Several run at once, also beside the user's open shell, since 0.7.1-vms.16; one from a second computer ends the
first computer's. `vm_connection_open` (exit 6) is a shell that an older version still has open: ask the user to
close it. `vm_connection_busy` (exit 8): the VM is too busy to answer, try later. `--take-over` ends either with
everything that runs in it: only when the user says so. If the VM refuses the SSH key (`ssh_key_refused`), the error
names the key it takes: ask the user for that private key's file and add `--identity FILE`. Don't try it again
without.

## GPUs by the hour

GPUs cost dollars per GPU and hour. Take them only when the user asked for GPUs, and name the price
and the length first (`hourly_usd` times the hours). When the size in `vms offers --kind gpu --json` has a
`notice`, tell the user that too, in full, before you order. When it has a `start_charge`, each start costs
its `amount_usd` at once, and that comes back once the same rental has had `back_hours` paid hours: name it too.
To save it, run the next test in the rental that is already running.

```sh
vms offers --kind gpu --json            # sizes: workload (container or vm), place, hourly_usd, available, reason
vms run pytorch --gpu h200:8 --ttl 3h --root --egress --label run="$RUN_ID" --idempotency-key "$RUN_ID-gpu" --json
vms exec ID --json -- nvidia-smi
vms cp ID:/tmp/results ./results        # before it ends: everything on it is erased then
vms rm ID --yes --json                  # done: this ends the charge
```

- `--gpu` takes a size that the list has: `h200:8` is all eight GPUs of a machine, `h200` one GPU, `pro_6000` one RTX PRO 6000.
  A GPU that isn't in the list can't be rented now. If the user wants fewer GPUs than the smallest size there, say so and name
  its price before you order. Another GPU has another price: ask the user before you order it instead.
  Without `--gpu` no order takes GPUs; `vms vm start` takes a stopped VM's GPUs
  again. `--vcpus`, `--memory`, `--region` and `--volume` don't go with it.
- A size can be at several places, each with its own price: the list has one line for each, with its `place`. `--place ID` orders
  at that one. Without it, an order is for the cheapest, and exits 9 when nothing is free there. The message names the places
  where the size is free: tell the user the price there before you order with `--place`.
- Always pass `--ttl`, 1h to 24h: without it, it runs and bills for 24 hours. `vms container ttl ID 2h`
  (`vms vm ttl ID 2h`) moves the end, up to 24 hours after it started running.
- The image is `pytorch`: Ubuntu with PyTorch and CUDA. The rental ends when its command ends:
  `--command "sleep infinity"` keeps it up. With `--no-egress` it can't download models or packages, and
  a container without root can't install system packages.
- Starting takes a few minutes with one GPU and longer with eight (`start_seconds` in the list).
  Give the command 30 minutes, 70 with eight, or use `--no-wait` and then
  `vms wait ID --for verified --json`. Exit 8: it is still starting, so wait again. Don't remove it: ending
  it before it runs costs the start charge, or without one you may have to wait before the next rental.
- With a `start_charge` the hourly price begins when the machine is up, so the image's download counts too, and the
  rental ends when the balance is used up. Without one it begins when the container runs.
- An error after the order names the container or VM in `error.details.resource`: it goes on costing. Look
  at it, and end it with `vms rm ID --yes` or `vms vm stop ID`.
- `order_unconfirmed` (exit 12): run the very same command again within 15 minutes. It goes on with that
  order and makes no second one.
- Your shell stopped the command: go on with `vms wait ID --for verified --json`, or for a new VM with `vms vm
  wait ID --for locked` and `vms vm unlock ID --backup-dir vm-keys --passphrase-file pass.txt`. Without the id,
  run the same command again: with its `--idempotency-key` it goes on with that order, without one it orders nothing, exits
  6 (`order_unfinished`) and names it.
- Exit 9: no GPU is free; the message says until about when. Exit 7: the balance is below what a start needs
  (`balance_needed_usd` of the size).
- A VM can have GPUs only while `vms offers --kind gpu --json` lists a size with `"workload": "vm"`. Without one, the
  order ends with exit 9 and nothing is made. With one: `vms vm create --gpu h200:8 --os-volume 300 --ttl 8h
  --backup-dir vm-keys --passphrase-file pass.txt --json`. With a `start_charge`, the hourly price begins when the machine
  is up: unlock the VM at once, because its wait for you and preparing its new disk are charged. Without one, it begins when
  the new disk is ready. It ends when you stop the VM (`vms vm stop ID`), and the next start costs the `start_charge` again. A day after the stop the
  VM and everything on its disk are deleted for good (`rental.disk.erased_at` in `vms vm get`); starting it before that needs a free GPU.
  After `vms vm start ID --ttl 4h`, unlock it at once (`vms vm wait ID --for locked`, then
  `vms vm unlock ID`): the wait for an unlock is charged.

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
`codex mcp add vms -- vms mcp`), its tools (`offers`, `container_create` with `gpu` for GPUs, `container_list`,
`container_verify`, `container_delete`, ...) answer the same JSON as `--json`. Tools that stop or
delete take `confirm: true`: set it only for what you made in this task, or once the user agrees. With
`gpu`, the first call answers the price and the end and orders nothing; tell the user, and call again with the
same values and `confirm: true` once they agree. `container_create` takes `root: true` and `egress: true` for
`--root` and `--egress`, and `false` for `--no-root` and `--no-egress`. The first answer names both.
In a running container, `container_exec` runs a command (`argv`, no shell; it answers `exit_code`,
`stdout`, `stderr`), `container_logs` reads its output and `container_cp` copies files to or from
it (absolute paths), as `vms exec`, `vms logs` and `vms cp` do.

## More

- `vms docs --list` names the documentation topics; `vms docs TOPIC` prints one offline
  (`vms docs agents` is the whole contract).
- https://vms.chutes.ai/llms.txt indexes the docs pages as Markdown.
