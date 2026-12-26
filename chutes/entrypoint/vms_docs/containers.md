# Containers.

A container runs one image in a confidential machine: a dedicated Traditional Cloud machine, or a Chutes bare-metal host chosen at launch. You reach it over SSH, with your own client or Easy connect.

## What runs

- An operating system: Ubuntu 24.04 or 26.04, Debian 13, Alpine 3.24 or Fedora 44, each the official image, pinned by digest, kept running for SSH.
- Your own images: a public image you import in [Images](https://vms.chutes.ai/images/) from docker.io, ghcr.io, quay.io, public.ecr.aws or registry.k8s.io, or an encrypted image you upload with the program client (below). Any linux/amd64 image works, and SSH needs a shell in it. Chutes adds its runtime at `/chutes`.

Import by digest, without a tag, such as `docker.io/library/python@sha256:` followed by the 64-character digest. To find the digest:

Find an image’s digest:

```
docker buildx imagetools inspect python:3.12-slim-bookworm
```

The site does not build images: import a public image or upload an encrypted one. An import needs at least $5 available in your Chutes balance.

## Encrypted images

The program client encrypts every layer of your image with a key that stays on your computer, and sends the key only to a machine it has checked. It adds one unencrypted layer with the image’s accounts (/etc/passwd and /etc/group).

1. Save the image as an archive, with Docker 25 or later, or as an OCI archive with buildx.
2. Upload it with the program client. Once it is ready, it appears in [Images](https://vms.chutes.ai/images/).
3. Deploy it like your other images, on Traditional Cloud or bare metal. Save the review’s trust file on the computer that holds the key.
4. At every start the machine waits for the key. Run `vms image unlock <job id>` on that computer, or keep `vms image unlock --watch` running there to send it at every start.

Save and upload an encrypted image:

```
docker save -o app.tar app
docker buildx build --output type=oci,dest=app.tar .
vms image upload app.tar
```

Send the key:

```
vms image unlock <job id>
vms image unlock --watch
```

- Chutes adds its runtime layer and a fixed configuration change, which your client checks against the runtime version pinned in it before it sends the key. That runtime code runs with your decrypted files.
- If no key arrives within 30 minutes of a start, the deployment stops before anything is pulled. A Traditional Cloud machine is charged while it waits.
- The key stays on the computer that uploaded the image. `vms image key export` makes a copy, and `vms image key import` adds it on another computer. If every copy is lost, upload the image again: Chutes cannot recover it.
- Chutes does not scan encrypted images: it holds only their ciphertext.
- Delete one in [Images](https://vms.chutes.ai/images/), or with `vms image delete`, once no container definition uses it. Delete those first, under Container definitions, once their deployments have stopped. Its layers stay in Chutes’ registry until a maintenance cleanup.
- An image name and tag are used once, even after the image is deleted: to upload an image again, give it a new tag with `--tag`.

## Where it runs

Container destinations:

| Where | Sizes | Root | Volume | Price |
| --- | --- | --- | --- | --- |
| Traditional Cloud · AMD SEV-SNP | n2d-standard-4 (4 vCPU, 16 GiB) or n2d-standard-8 (8 vCPU, 32 GiB) | Root or locked down | Yes | List price |
| Traditional Cloud · Intel TDX | c3-standard-4 (4 vCPU, 16 GiB) or c3-standard-8 (8 vCPU, 32 GiB) | Root or locked down | Yes | List price |
| Bare metal · AMD SEV-SNP | 2 vCPU · 2 GiB, 2 vCPU · 4 GiB, 4 vCPU · 8 GiB, or a custom 2–7 vCPU and 1–8 GiB | Root or locked down | No | Half the list price; disk a quarter |
| Bare metal · Intel TDX | 2 vCPU · 2 GiB, 2 vCPU · 4 GiB, 4 vCPU · 8 GiB, or a custom 2–7 vCPU and 1–8 GiB | Root or locked down | No | Half the list price; disk a quarter |

- A Traditional Cloud machine runs your job alone and is never reused or replaced. The job gets the whole machine, with 10 GiB of temporary storage.
- If the cloud provider has no machine for it, the deployment fails and says why.
- On bare metal, a job waits until a host has room, and fails if no host can run it.
- On Traditional Cloud you accept the exact base image policy of the size you choose. On Intel TDX, a machine with a volume has its own policy: adding or removing a volume asks you to accept again.

## Root or locked down

- Root inside the container: you log in as root and can install packages with apt, apk or dnf. Root holds only inside the container, not on the machine.
- Locked down: you log in without root, as UID 1000 (login name `chutes`). Nothing can be installed after the container starts, so put system packages in the image.

From the command line, `vms run` starts a container with outbound internet access, too: `--no-egress` turns it off. `--root` gives you root, and `--no-root` locks the container down. The command prints both before it orders. Neither can be changed later.

Run Ubuntu with root and internet access:

```
vms run ubuntu-24.04 --root --egress --ttl 8h
```

`--ttl 8h` stops it after 8 hours and erases everything on it that isn’t on a volume. `vms container ttl CONTAINER_ID 2h` sets a new end, 2 hours from then. Without `--ttl` it runs, and is charged, until you stop it.

To restart a service in a root container, use the program’s own commands. `service NAME restart` and `service NAME stop` can fail there, and a restart that fails leaves the program stopped. `service NAME start` starts it again.

- nginx: `nginx -s reload` reads a changed configuration. To restart it, run `nginx -s quit`, then `nginx`.
- Redis: `redis-cli shutdown`, then `service redis-server start`.

## Deploy

1. What: Container, then an operating system card or one of your images.
2. Where and Size: a destination and a size, with its price. On Traditional Cloud, tick the base image policy.
3. Options: a name, Root (chosen at first) or Locked down, a volume on Traditional Cloud (see [Volumes](https://vms.chutes.ai/docs/volumes.md)), outbound internet access (on unless you turn it off, and always on with a volume), application ports and, under Advanced, the temporary storage (erased when it stops) and a startup command for one of your images. Root and internet access can’t be changed after the start.
4. Access: you connect with the program client, or with Easy connect (below) and one of your saved SSH keys.
5. Review: run the `vms trust save` command it shows on the computer you will connect from, then Deploy. With Easy connect, Chutes saves the trust file for you. A review expires at the time it shows.

Save the trust file:

```
vms trust save --review REVIEW_ID
```

One of your images runs its own command unless you set a startup command, and a command that exits ends the job. To keep it up for SSH, set a startup command such as `sleep infinity`.

## Connect over SSH

Run these with the program client (see [CLI](https://vms.chutes.ai/docs/cli.md)). The instance’s page shows them with its job id.

Open a shell:

```
vms ssh --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
```

`vms ssh` checks the machine against your trust file, opens the tunnel and a shell, and installs the client’s key `~/.chutes/profiles/vms.ssh-ed25519` in the container. A job keeps the first key it is given: to use your own key, pass `--identity /path/to/private-key` (its .pub beside it) on the first connection.

After that, plain SSH works over the tunnel at the address the client printed, as root in a root container and as chutes otherwise:

Plain SSH:

```
ssh -i ~/.chutes/profiles/vms.ssh-ed25519 -o IdentitiesOnly=yes -p 2202 chutes@TUNNEL_IP
```

For other tools, open the tunnel alone with the same checks, and take it down when you are done:

Tunnel only:

```
vms connect --job JOB_ID --trust-file ~/.chutes/trust/JOB_ID.json
vms connect --iface chutes0 --down
```

Application ports: up to eight TCP ports from 8003 to 65535, except 8443 to 8445. Each is reachable on the same port number, only through the tunnel. SSH stays on 2202.

## What the internet can reach

Your application ports and SSH are not open to the internet: inside the machine, a measured firewall accepts them only from the tunnel. The machine itself is reachable on these ports:

- On Traditional Cloud, the machine has a public IP address. TCP 8443 and 8444 are open to anyone: the attested channel your client uses to check the machine and set up the tunnel. UDP 51820, the WireGuard tunnel, is open to anyone too. Ports 8000 to 8002 accept only this site’s validator, which runs and checks the job through them. The cloud firewall blocks every other port.
- On bare metal, the host forwards the same channel and tunnel ports, and the ports the validator uses (8000 to 8002), from its own public address, on port numbers it assigns to the job.

With outbound internet access on, a program in your container can publish anything itself, such as through cloudflared or ngrok. Attestation does not cover what you publish that way.

To serve an API to others, publish an [endpoint](https://vms.chutes.ai/docs/endpoints.md): callers reach it only through Chutes, with a key, and their client can check the machine and encrypt to it first.

## Easy connect

Easy connect lets you reach a container with plain `ssh` through Chutes’ SSH gateway, ssh.chutes.ai, without the program client. Chutes checks the machine for you. Choose it per container at Deploy, under Access, with one of your saved SSH keys. For a VM it is [Unlock over SSH](https://vms.chutes.ai/docs/vms.md#ssh-unlock).

- At review, Chutes saves the review’s trust file for you.
- At the start of every connection it checks the machine against that file, as your client would, then passes your `ssh` session to the container’s SSH. The site’s validator keeps checking the machine while it runs, and stops it if a check fails.
- The container accepts only the SSH key you chose, and your private key stays on your computer. Your session is end to end with that key, against the host keys Chutes gives you.
- Add the `~/.ssh/known_hosts` lines and the `~/.ssh/config` stanza the instance’s page shows once Chutes has checked the machine, a few minutes after it starts, then run `ssh chutes@JOB_ID.ssh.chutes.ai`, or `root@` in a root container.
- In the stanza, replace `YOUR_KEY_FILE` with the private key file of the key you chose: the gateway allows three key tries, so ssh must offer only that key. Keep a key with a passphrase in ssh-agent: the gateway gives a login 15 seconds.
- The gateway reaches only the container’s SSH (port 2202), not its application ports: reach those with your own client.
- Not for encrypted images: their key comes from your client.
- Turn it off on the instance’s page: open sessions end within 5 minutes. Deleting the key from your saved keys stops it too. To also connect with your own client, save the review’s trust file yourself before you deploy, and name the key you chose with `--identity`.

An instance’s stanza for ~/.ssh/config:

```
Host JOB_ID.ssh.chutes.ai
  IdentityFile YOUR_KEY_FILE
  IdentitiesOnly yes
  ProxyCommand ssh -T -i YOUR_KEY_FILE -o IdentitiesOnly=yes gw@ssh.chutes.ai JOB_ID.ssh.chutes.ai
```

## Stop and Delete

- On Traditional Cloud, Stop deletes the job’s machine and its disk, even while it is still starting. Everything outside a volume is erased, and a volume is kept.
- On bare metal, Stop ends the job and discards its temporary storage.
- A stopped container does not start again. Deploy a new one.
- Once a container has stopped (on Traditional Cloud, once its machine is gone), Delete on its page removes it with its container definition and its endpoint, and erases any storage it kept. Its usage is kept. [Images](https://vms.chutes.ai/images/) lists your container definitions and deletes one with no deployment.

## If Connect refuses

- Keep the trust file on the computer you connect from. Without it, your client refuses to connect to the job or open a shell in it.
- If your client refuses the machine’s firmware (Google has not endorsed it at or above the floor of its base image), stop it and deploy again: the new machine is placed afresh. It is charged until you stop it.
