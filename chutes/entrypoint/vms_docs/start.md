# Getting started.

vms.chutes.ai runs your containers and VMs in confidential machines, AMD SEV-SNP or Intel TDX, on Traditional Cloud and on Chutes bare metal. Your own client checks each machine before it connects, or you choose Easy connect and Chutes checks it for you.

## Quickstart

Install the client:

```
curl -fsSL https://vms.chutes.ai/install.sh | sh
```

This installs the `vms` command, the program client with its own Python, on Linux on x86-64 or arm64 (glibc 2.34 or later) and on macOS on Apple silicon. It needs no system packages and no sudo, and it checks the download’s SHA-256 before anything in it runs. `chutes` is the same command under its earlier name, which these pages use.

Check this computer and pair the client:

```
vms doctor
vms auth login
```

`vms auth login` prints a code and opens this site’s approval page: check that the code matches your terminal, then approve it, signed in. Then deploy your first container, as below. Every command takes `--json`, for scripts and agents. [CLI](https://vms.chutes.ai/docs/cli.md) has the rest.

## Sign in

Sign in with your Chutes account. There is no separate password.

The site is in private beta: it lets in Chutes staff and the people they give beta access.

## Beta access

1. Without access, signing in shows your Chutes user ID.
2. Choose Request access there, or Request beta access on the sign-in page, with a short note on what you would use the site for if you like. You can withdraw the request.
3. Or send your Chutes user ID to the Chutes admin or support member who is giving you access.
4. Once your ID is granted, sign in within 7 days, or the grant expires. Chutes doesn’t email you: try Sign in with Chutes.

If staff revoke your access, you are signed out, and your deployments, VMs with their disks, volumes, images and keys on this site are deleted.

## For staff

Administrators and support staff manage beta access in [Account](https://vms.chutes.ai/account/): grant a Chutes user ID, review the beta list, and revoke a grant. Revoking a used grant signs that person out and deletes what they have on this site. It cannot be undone.

## What you can run

Destinations on this site:

| Where | Containers | VMs |
| --- | --- | --- |
| Traditional Cloud · AMD SEV-SNP | n2d-standard-4 or n2d-standard-8 | 4 or 8 vCPU |
| Traditional Cloud · Intel TDX | c3-standard-4 or c3-standard-8 | 4 or 8 vCPU |
| Bare metal · AMD SEV-SNP | 2–7 vCPU and 1–8 GiB | 4 vCPU |
| Bare metal · Intel TDX | 2–7 vCPU and 1–8 GiB | 4 or 8 vCPU |

A Traditional Cloud machine is a dedicated machine from a cloud provider: on this site, Google Cloud, in regions across the US, Europe and Asia. On bare metal, Chutes chooses the host at launch, and Intel TDX also offers Singapore (Asia). [Deploy](https://vms.chutes.ai/deploy/) shows only what can run now, with its price.

## Your first container

1. Install the client and pair it with this site: see [Quickstart](https://vms.chutes.ai/docs.md#quickstart).
2. In [Deploy](https://vms.chutes.ai/deploy/), choose Container, then an operating system card (Ubuntu 24.04 or 26.04, Debian 13, Alpine 3.24 or Fedora 44) or one of your images, where it runs and its size. On Traditional Cloud, accept the machine’s base image policy.
3. Review shows a `chutes trust save` command. Run it on the computer you will connect from, then Deploy.
4. Once it runs, its page in [Instances](https://vms.chutes.ai/instances/) shows `chutes ssh` with its job id and trust file.

Save the trust file at review:

```
chutes trust save --review REVIEW_ID
```

## In these docs

- [Containers](https://vms.chutes.ai/docs/containers.md): what runs where, your own images (public or encrypted), root or locked down, SSH and Stop.
- [Endpoints](https://vms.chutes.ai/docs/endpoints.md): serve a container’s API to callers through Chutes, in owner or isolated mode.
- [VMs](https://vms.chutes.ai/docs/vms.md): create one from Ubuntu 26.04 or your own VM image, unlock, back up the keys, Stop and Start, boot updates and Delete.
- [Volumes](https://vms.chutes.ai/docs/volumes.md): container volumes and VM disks, and who holds their keys.
- [CLI](https://vms.chutes.ai/docs/cli.md): install, pair, trust files and the commands.
- [What’s verified](https://vms.chutes.ai/docs/verified.md): what your client checks, and what it does not.
- [Limits and billing](https://vms.chutes.ai/docs/limits.md): prices, metering and limits.
