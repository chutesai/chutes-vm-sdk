# The command-line client.

The program client checks a machine before it connects, saves trust files at review, and unlocks VMs, volumes and encrypted images. Its command is `vms`, and its commands reach this site without a flag.

## Install

Install the client:

```
curl -fsSL https://vms.chutes.ai/install.sh | sh
```

This installs the `vms` command, the program client with its own Python, on Linux on x86-64 or arm64 (glibc 2.34 or later) and on macOS on Apple silicon. It needs no system packages and no sudo, and it checks the download’s SHA-256 before anything in it runs.

- The script downloads this platform’s archive from the client’s GitHub release, [github.com/chutesai/chutes-vm-client](https://github.com/chutesai/chutes-vm-client), checks its SHA-256 against the value the script pins, and only then unpacks it into `~/.chutes-vms`.
- It links `vms` in `~/.local/bin`, and `chutes` to the same client for older scripts where no other program has that name. It adds that directory to PATH in your shell’s startup file when it is missing, and runs `vms doctor`. It never replaces another program’s `vms` or `chutes`.
- Run the same line again to repair the install, or to update it when this site names a new release.
- Ubuntu 22.04, Debian 12, Fedora 36, RHEL 9 and later have glibc 2.34 or later.

Uninstall:

```
curl -fsSL https://vms.chutes.ai/install.sh | sh -s -- --uninstall
```

Uninstalling keeps `~/.chutes`: your trust files, keys and the client’s pairing.

## Install from the bundle

On Linux on x86-64 with Python 3.12, you can instead install the program bundle into a Python environment. Download it from [Account](https://vms.chutes.ai/account/#cli) while signed in, and check its SHA-256 against the versions record linked there. Then run these as your regular user:

Install the program client:

```
sudo apt-get update
sudo apt-get install python3.12 python3.12-venv ca-certificates unzip \
  wireguard-tools wireguard-go iproute2 openresolv openssh-client sudo
unzip chutes-vms-program-cli.zip -d chutes-vms-program-cli
cd chutes-vms-program-cli
sha256sum --check SHA256SUMS
python3.12 -m venv "$HOME/.venvs/chutes-vms-program"
"$HOME/.venvs/chutes-vms-program/bin/python" -m pip install --require-hashes --only-binary=:all: \
  --no-deps -r requirements.txt
```

pip installs only what `requirements.txt` lists, each checked against its SHA-256, and downloads the dependencies from PyPI. Use the pip that comes with Python 3.12. The bundle carries this site’s keys: get it, and each update, only from this site.

Pair the client from its environment:

```
. "$HOME/.venvs/chutes-vms-program/bin/activate"
vms auth login
```

In each new terminal, activate the environment first, so that `vms` runs the client installed there.

## Pair it with this site

Pair the client:

```
vms auth login
```

- The client prints a code and opens this site’s approval page. Check that the code matches your terminal, then approve it. Add `--no-browser` on a computer without a browser.
- The pairing runs the client’s commands, such as connections, volumes, images and endpoint keys, and ends with the browser session that approved it. It is kept in `~/.chutes/profiles/vms.json`.
- Revoke a terminal in [Account](https://vms.chutes.ai/account/#cli) under Paired terminals, or run `vms auth logout` on it.
- Run the client as your regular user, never with sudo. `vms exec`, `vms cp`, `vms logs`, `vms ssh`, `vms connect` and `vms vm connect` need no root: they reach the machine through the client’s own tunnel in user space. With `--wg-quick`, the tunnel comes up as a network interface for your other tools instead: the client runs sudo itself for WireGuard, which may ask for your password. Use one such interface at a time.

## Sign with a Bittensor hotkey

A Bittensor hotkey with a Chutes gamma account can use the client, `vms mcp` and this site’s API without a browser or an API key: the client signs each request with the hotkey (btauth/1). The hotkey’s account is the one its own gamma spends opened at Chutes, or the Chutes account it is linked to. Fund it with gamma at Chutes first: the services document at https://api.chutes.ai/gamma/services.json says how.

Sign in with a hotkey:

```
vms auth gamma --wallet my-wallet --hotkey default
```

- It reads the hotkey file in `~/.bittensor/wallets` (`--wallet-path` for another directory) and saves only which wallet and hotkey to use, never the key. The hotkey must be an sr25519 hotkey stored without a password.
- For an agent, set the wallet and hotkey in its environment instead: `export CHUTES_VMS_GAMMA_WALLET=my-wallet CHUTES_VMS_GAMMA_HOTKEY=default`. A vms API key in `CHUTES_VMS_API_KEY` is used before a hotkey.
- A signed request acts as the account with every scope: containers, VMs, volumes, endpoints, images and sandboxes, charged to the account’s Chutes balance as any request is. It never carries staff access, never starts hosted runs on Chutes models, and never makes or revokes API keys: those stay with a signed-in browser session.
- A hotkey without a Chutes account gets HTTP 402 `insufficient_balance`. Requests to this site are signed for its own receiver, published at `https://vms.chutes.ai/api/v1/gamma`, so a signature made for this site is not accepted by api.chutes.ai, and one made for api.chutes.ai is not accepted here.
- Each signed request also carries the hotkey’s signed read of its own account at api.chutes.ai (`GET /users/me`). This site passes it to api.chutes.ai once to learn which account the hotkey acts as; it can’t be used for anything else. Clients before 0.7.1-vms.8 don’t send it and get `gamma_whoami_required`: update the client.
- A hotkey’s access is listed in [Account](https://vms.chutes.ai/account/) under API keys, where you can end it: that also stops work it started from launching. Its next signed request signs it in again while it is linked to the account at Chutes, so unlink it there to stop it for good. `vms auth logout` forgets the hotkey on your computer.

## Trust files

Save and show a trust file:

```
vms trust save --review REVIEW_ID
vms trust show ~/.chutes/trust/JOB_ID.json
```

- Run `vms trust save` when a review shows it, before you deploy. It writes the file once, in `~/.chutes/trust/`, named by the job’s id.
- A trust file saved from this site works only for this site.
- For a VM, the same command also creates the VM’s keys on that computer. Unlock the VM from there.
- `vms trust show` prints a trust file’s pins, job id, SHA-256 and recorded provenance.

## Containers

Run a container:

```
vms run ubuntu-24.04 --root --egress --ttl 8h
```

`vms run` reviews the configuration, saves the trust file, launches, waits until the container runs and checks its machine, in one command. You have root in the container, and can install system packages, unless you add `--no-root`. It has outbound internet access unless you add `--no-egress`. Neither can be changed later.

`--ttl 8h` stops it after 8 hours and erases everything on it that isn’t on a volume. `vms container ttl CONTAINER_ID 2h` sets a new end, 2 hours from then. Without `--ttl` it runs, and is charged, until you stop it.

Run commands, copy files and read the output:

```
vms exec CONTAINER_ID -- uname -a
vms cp ./app CONTAINER_ID:/tmp/app
vms cp CONTAINER_ID:/tmp/out ./out
vms logs CONTAINER_ID --follow
```

`vms exec`, `vms cp` and `vms logs` check the machine against the trust file saved when the container was made, then reach it through the client’s own tunnel in user space, with no root. One check serves the commands that follow for up to 10 minutes. `vms exec` exits with the command’s status; `vms logs` reads the container’s output from the machine, so nothing new leaves it. Add `--json` for a result object, and `--via gateway` to go through Easy connect instead.

Connect to a container:

```
vms ssh --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
vms connect --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
ssh -i ~/.chutes/profiles/vms.ssh-ed25519 -o IdentitiesOnly=yes -p 2202 chutes@TUNNEL_IP
vms connect --iface chutes0 --down
```

`vms ssh` opens a shell through the same tunnel in user space. `vms connect` checks the machine and prints an `ssh` line that goes through that tunnel. `vms connect --wg-quick` brings the tunnel up as a network interface (with sudo) instead: while it is up, plain `ssh` and your other tools reach the address it printed. Plain `ssh` logs in as `root`, or as `chutes` in a container without root. `--details` prints the verification checks and measurements.

## VMs

VM commands:

```
vms vm key-backup VM_ID --out BACKUP_FILE
vms vm key-backup VM_ID --status
vms vm connect VM_ID
vms vm connect VM_ID --identity KEY_FILE
vms vm connect VM_ID --backup-dir BACKUP_DIR
vms vm unlock VM_ID --watch
vms vm unlock VM_ID --rescue
vms vm stop VM_ID
vms vm start VM_ID
vms vm boot-update VM_ID
vms vm delete VM_ID
vms vm key-restore BACKUP_FILE
```

> Run the VM commands on the computer that saved the VM’s trust file: its keys and state are there.

See [VMs](https://vms.chutes.ai/docs/vms.md) for when to run each.

## Endpoints

Endpoint commands:

```
vms endpoint trust save ENDPOINT_ID
vms endpoint keys create ENDPOINT_ID --name my-key --out ~/.chutes/endpoints/ENDPOINT_ID.key
vms endpoint call ENDPOINT_ID /v1/example --data '{"text": "hello"}' --key-file ~/.chutes/endpoints/ENDPOINT_ID.key
vms endpoint call ENDPOINT_ID /v1/example --data '{"stream": true, "text": "hello"}' --stream --key-file ~/.chutes/endpoints/ENDPOINT_ID.key
```

See [Endpoints](https://vms.chutes.ai/docs/endpoints.md).

## Container volumes

Container volumes:

```
vms volume create --name my-data --size 20 --zone us-central1-a
vms volume key init my-data
vms volume list
vms volume get VOLUME_ID
vms volume delete VOLUME_ID
vms container unlock JOB_ID
```

A volume’s recovery phrase:

```
vms volume key add my-data
vms volume key show my-data
vms container unlock --watch
```

Volumes with a Chutes-managed key:

```
vms volume create --name shared-data --key chutes --size 20 --zone us-central1-a
vms volume approve shared-data --review REVIEW_ID
vms volume approval-key show --phrase
vms volume approval-key add
```

See [Volumes](https://vms.chutes.ai/docs/volumes.md).

## VM data volumes

VM data volumes:

```
vms vm volume create my-data --size 20 --zone us-central1-a
vms vm volume list
vms vm volume get VOLUME
vms vm volume attach VM_ID VOLUME --path /data
vms vm volume detach VM_ID VOLUME
vms vm volume key-backup --out KEYRING_FILE
vms vm volume delete VOLUME --new-backup NEW_KEYRING_FILE
vms vm volume list --prune
vms vm volume forget VOLUME
vms vm volume key-restore KEYRING_FILE
```

Unlock options for data volumes:

```
vms vm connect VM_ID --accept-volume VOLUME
vms vm unlock VM_ID --without-volumes
```

> The unlock options go on `vms vm connect` or `vms vm unlock`, on the computer that holds the VM’s keys.

See [Volumes](https://vms.chutes.ai/docs/volumes.md#vm-volumes).

## Encrypted images

Encrypted images:

```
vms image upload app.tar
vms image list
vms image unlock <job id>
vms image unlock --watch
vms image delete IMAGE_ID
```

`vms image upload` encrypts the image with a key that stays on that computer. `vms image unlock <job id>` checks the machine and sends it the key, and `--watch` does so at every start.

## Coding agents

`vms mcp` serves the client’s tools to a coding agent over MCP (Model Context Protocol), on standard input and output. Each tool runs on your computer with its vms API key and trust files, checks machines there as the commands do, and answers what the command prints with `--json`. A tool that stops or deletes something sends nothing unless the agent passes `confirm: true`. There is no hosted MCP server.

Make the agent its own key:

```
vms auth login --scope compute --expires-days 7 --budget 20
```

The key’s scopes and budget limit what the agent can do and spend. The client keeps the key in `~/.chutes/profiles/vms.api-key.json`, so it stays out of the agent’s configuration.

Add the tools to Claude Code:

```
claude mcp add vms -- vms mcp
```

Add the tools to Codex:

```
codex mcp add vms -- vms mcp
```

The `container_create` tool waits until the container runs and is verified, up to 10 minutes, longer than Codex’s default tool timeout of 60 seconds. Raise it in Codex’s configuration file.

In ~/.codex/config.toml:

```
[mcp_servers.vms]
command = "vms"
args = ["mcp"]
tool_timeout_sec = 900
```

Codex sends an MCP server’s tools to its model as one namespace. responses.chutes.ai, the endpoint for Codex with Chutes models, does not pass namespaced tools to the model, so with Chutes models Codex cannot call these tools; Claude Code with Chutes models can.

Install the vms skill for Claude Code and Codex:

```
vms skill install
```

It writes `SKILL.md`, the command line’s rules and recipes for agents, into `~/.claude/skills/vms` and `~/.agents/skills/vms`; this site serves it too, at `https://vms.chutes.ai/SKILL.md`. `--project DIR` installs it into a repository instead, and `vms skill uninstall` removes it.

Read these docs offline:

```
vms docs --list
vms docs agents
```
