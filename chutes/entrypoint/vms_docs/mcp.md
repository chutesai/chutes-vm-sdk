# MCP server, skill and offline docs

Three commands help coding agents use vms.chutes.ai: `vms mcp` serves the client's tools over the
Model Context Protocol, `vms skill install` writes a skill that teaches an agent the command
line's contract, and `vms docs` prints the documentation without a browser or network.

## The MCP server

`vms mcp` is an MCP server on standard input and output, started by the agent on your computer.
Each tool runs the code of the command it names, in that process, with this computer's vms API key
and trust files, and answers the document the command prints with `--json` (see
[agents.md](agents.md)). Machines are verified on your computer, as the commands verify them.
There is no hosted server: the key and the checks stay on your computer.

### The key

The server uses the same key as the commands: `CHUTES_VMS_API_KEY` in its environment, else the
key `vms auth login` saved. Make a key for the agent first, with the scopes and budget it needs:

```sh
vms auth login --scope compute --expires-days 7 --budget 20
```

Do not put the key in the agent's configuration: `vms auth login` keeps it in
`~/.chutes/profiles/vms.api-key.json` (mode 0600), and the server reads it there. `vms auth
logout` revokes it.

### Claude Code

```sh
claude mcp add vms -- vms mcp                  # this project
claude mcp add --scope user vms -- vms mcp     # every project
claude mcp list
```

The tools are `mcp__vms__<tool>` in permission rules, for example
`claude -p "..." --allowedTools mcp__vms__whoami,mcp__vms__offers`.

### Codex

```sh
codex mcp add vms -- vms mcp
codex mcp list
```

`container_create` waits until the container runs and is verified (up to its `timeout`, 10
minutes by default), longer than Codex's default tool timeout of 60 seconds. Raise it in
`~/.codex/config.toml`:

```toml
[mcp_servers.vms]
command = "vms"
args = ["mcp"]
tool_timeout_sec = 900
```

With GPUs the start takes longer: set `tool_timeout_sec` to 2400, or have the agent pass
`wait: false` and call `container_wait` with `until: "verified"` until it answers.

`default_tools_approval_mode = "writes"` in that table makes Codex ask before every tool that is not
read-only.

Codex sends an MCP server's tools to its model as one namespace. responses.chutes.ai, the endpoint
for Codex with Chutes models, does not pass namespaced tools to the model, so with Chutes models
Codex cannot call these tools; Claude Code with Chutes models can.

Tested with Claude Code 2.1.341 and Codex 0.177.0. The server is the official MCP Python SDK
(`mcp` 2.3.0), which the client's archives and bundle carry.

### Tools

| Tool | Command | Kind |
|---|---|---|
| `whoami` | `vms whoami` | read |
| `offers` | `vms offers` | read |
| `billing` | `vms billing`, `billing usage`, `billing pricing` | read |
| `container_create` | `vms run` | creates (billed) |
| `container_list` | `vms ps` | read |
| `container_get` | `vms get` | read |
| `container_wait` | `vms wait` | read |
| `container_verify` | `vms verify` | read |
| `container_stop` | `vms stop` | destructive, needs `confirm` |
| `container_start` | `vms start` | changes |
| `container_ttl` | `vms container ttl` | changes |
| `container_delete` | `vms rm` | destructive, needs `confirm` |
| `container_exec` | `vms exec` | runs a command (destructive) |
| `container_logs` | `vms logs` (without `--follow`) | read |
| `container_cp` | `vms cp` | copies (destructive) |
| `vm_create` | `vms vm create` | creates (billed) |
| `vm_list`, `vm_get`, `vm_wait` | `vms vm list`, `vm get`, `vm wait` | read |
| `vm_start`, `vm_unlock`, `vm_ttl` | `vms vm start`, `vm unlock`, `vm ttl` | changes |
| `vm_stop` | `vms vm stop` | destructive, needs `confirm` |
| `vm_delete` | `vms vm rm` | destructive, needs `confirm` |
| `volume_list`, `volume_get` | `vms volume list`, `volume get` | read |
| `volume_create` | `vms volume create` | creates (billed) |
| `volume_delete` | `vms volume delete` | destructive, needs `confirm` |
| `image_list` | `vms image imports`, `image list` | read |
| `image_import` | `vms image import` | changes |
| `image_delete` | `vms image rm` | destructive, needs `confirm` |
| `endpoint_list`, `endpoint_get`, `endpoint_usage` | `vms endpoint list`, `get`, `usage` | read |
| `endpoint_call` | `vms endpoint call` | calls |
| `endpoint_delete` | `vms endpoint rm` | destructive, needs `confirm` |
| `docs` | `vms docs` | read, offline |

- **Answers:** `{"schema": "chutes.cli.v1", "ok": true, ...}` as the command prints it, or
  `"ok": false` with `error.code`, `error.exit_code` and `error.hint`. The exit codes are the
  command line's ([agents.md](agents.md#exit-codes)).
- **Confirmation:** a tool that stops or deletes sends nothing without `confirm: true`; it answers
  `confirmation_required` (exit 2) instead. So does an order of GPUs, with its price (below).
- **Annotations:** every tool is marked read-only, destructive or neither, idempotent or not, and
  whether it reaches the site, for the agent's approval prompts.
- **Scopes and budgets:** the site enforces the key's. A refusal is the site's own code:
  `key_scope_missing` or `key_budget_exceeded` (exit 4).
- **Secrets:** the key goes only to vms.chutes.ai. No answer carries a key, token, passphrase or
  private key: any such field or string is replaced by `[redacted]`.
- **Passphrases** (`vm_create`) and endpoint keys (`endpoint_call`) are read from files named in
  the arguments, never passed as values.

### GPUs

`offers` with `kind: "gpu"` lists the GPU sizes, their price per hour, what a start costs (`start_charge`) and whether they are free.
`container_create` and `vm_create` take one with `gpu: "h200:8"` (all eight of a machine; `h200` is one GPU, `pro_6000` one RTX PRO 6000), and
only then: no tool chooses GPUs by itself. A VM can have GPUs only while the list has a size with `workload: "vm"`. `ttl` is required with
them: without it nothing is ordered (`gpu_length_required`). `container_create` gives a container
internet access unless `egress` is false, and root as the site says for these GPUs (`defaults` in `offers`)
unless `root` is set. The answer that you confirm names both.

`place` says where, by the id of a place that `offers` names for the size. Each place has its own price. Without `place`, the order
is for the cheapest one, and it is refused when nothing is free there: no tool goes to a dearer place by itself.

An order takes two calls. The first answers `confirmation_required` with the price for the time and for the start, the most
it can cost, the end and the site's `notice` if there is one (`error.details.quote`); nothing is ordered or
reserved. The agent tells you, and
calls again with the same values and `confirm: true` once you agree. The second call orders only what the
first one named: another size, place or length, or a price or notice that has changed, is answered with its price first. A
price counts for one order and for an hour, and names what the account has on GPUs already. `vm_start` of a
VM with GPUs works the same way, and so do `container_ttl` and `vm_ttl` when they move the end to later: it
moves to the time that was named. After a lost answer a confirmed call goes on with that order.

The server's instructions tell the agent to take GPUs only when you asked for them. A key's budget
(`vms auth login --budget 50`) refuses an order whose whole time doesn't fit it.
[agents.md](agents.md#gpus-by-the-hour) describes the time, the charge and what is erased when.

### Commands, logs and files in a container

`container_exec`, `container_logs` and `container_cp` reach a running container as `vms exec`,
`vms logs` and `vms cp` do: over the client's own tunnel, after the machine is verified on your
computer against the container's trust file (on a GPU machine, against Chutes' published
reference), with one verified session serving the calls that
follow for up to 10 minutes ([agents.md](agents.md#exec-cp-and-logs)). They need no `confirm`: an
agent runs commands in its own containers freely. Their annotations mark `container_exec` and
`container_cp` destructive, for the agent's approval prompts.

- **`container_exec`** runs `argv` as given, without a shell (`["sh", "-c", "..."]` for one), with
  standard input closed. `cwd` and `env` run it through `sh` in the container, as `vms exec
  --workdir` and `--env` do; `env` is not for secrets, since its values are part of the
  conversation. It answers `exit_code`, `stdout`, `stderr` and `timed_out`. `ok` is false unless
  the command exits 0.
- **Time:** `timeout` (default 5 minutes, at most 1 hour) stops the wait: the answer is exit 124
  with `"timed_out": true` and the output so far, and the command may still run in the container.
  Exit 125 means it did not start; `error.details.exit_code` says why (10 for a failed
  verification, 6 for a container that is not running).
- **Output:** `stdout` and `stderr` keep their first `max_output_bytes` each (default 32 KiB, at
  most 1 MiB), with `stdout_truncated` or `stderr_truncated` when cut. `container_logs` reads the
  log once (never `--follow`): the last `tail` lines (default 200, at most 10,000), at most
  `max_bytes` (default 32 KiB, the end kept, `truncated` when cut).
- **Paths:** `container_cp` copies between `local_path` on this computer and `container_path` in
  the container (`direction` `upload` or `download`), as `docker cp` does. Both paths are absolute
  (`~` is your home directory) and contain no `..`. `local_path` is not a symbolic link, and the
  client's own directory (`~/.chutes`) and `~/.ssh` are neither copied nor written. A download
  never replaces an existing local file without `overwrite: true`, and never merges into an
  existing directory. An upload replaces what is at `container_path`.

## The skill

```sh
vms skill install                      # ~/.claude/skills/vms and ~/.agents/skills/vms
vms skill install --target claude      # Claude Code only (codex: Codex only)
vms skill install --project .          # this repository's .claude/skills/vms and .agents/skills/vms
vms skill install --dry-run            # print what would be written
vms skill uninstall
```

It writes `SKILL.md`, the file vms.chutes.ai serves at https://vms.chutes.ai/SKILL.md and `vms docs
skill` prints, and `.vms-skill.json`, the SHA-256 of what it wrote. Running it again updates the
skill. A `vms` skill directory it did not write is left alone unless `--force`. `uninstall`
removes only the files it wrote, and only while they are unchanged (`--force` removes changed
ones too).

## Offline docs

```sh
vms docs --list            # the topics
vms docs agents            # one topic, as Markdown
vms docs --full            # every topic
```

The topics are the vms.chutes.ai docs pages, as the site served them when this client was
released, and this repository's [agents.md](agents.md), this page, [vm.md](vm.md),
[endpoints.md](endpoints.md) and the skill. With `--json` the Markdown is in the result's
`markdown` field.
