# Limits and billing

Usage is charged to your Chutes balance every 5 minutes, at the prices in Billing.

## Prices

- Traditional Cloud is priced at our list prices in each machine’s region: its vCPUs and memory, its disks, and an external IP while it runs. [Billing](https://vms.chutes.ai/billing/) shows the rate card by region.
- Bare metal costs half the Traditional Cloud rate for the same TEE, per vCPU and per GiB of memory, and its disks a quarter of the disk rate. It has no external IP charge.
- Outbound traffic has no charge at the moment, from Traditional Cloud and from bare metal.
- Volumes and machine disks are charged at the pd-balanced disk rate, and stored images at $0.02 per GiB-month.
- Endpoint traffic costs $0.12 per GiB, requests and answers together.
- Deploy shows each size’s price per hour and per month before you choose.

## Charging

- Usage is charged to the Chutes balance of the account that runs it, every 5 minutes. The same balance pays for Chutes models.
- Launching or starting anything, a container, a VM, an endpoint, a sandbox, a volume or an image, needs at least $5 available, plus one hour of what your account already runs and one hour of what you launch. Available is your balance less the usage still being charged. Otherwise the launch is refused, and nothing is created.
- Importing a public image needs at least $5 available too.
- Add credits on chutes.ai, under Settings, Billing. [Billing](https://vms.chutes.ai/billing/) shows your balance, your charges per day and a line per instance.
- From about a day before your balance is used up, every page says until when it lasts.
- We also email you: about a day before your balance is used up, when it is used up, and when something was stopped because of it. The emails go to the verified address of your Chutes account. An account made with Google or GitHub has none until you add an email and password in your [profile](https://chutes.ai/account/profile/) and confirm the address.
- When your balance runs out, new launches are refused at once, and running containers, VMs, endpoints and sandboxes stop one hour later unless credits arrive. On an account whose balance has never paid a charge, they stop ten minutes later. A container’s own disk is deleted when it stops. Volumes, VM disks and images are kept and still charged.
- A container or VM with GPUs can end as soon as your balance is used up, without that hour. What is on such a container is erased then. When your balance gets low, its page says which applies.

## What is charged

- A container on Traditional Cloud: its machine, from when the machine is created until it is deleted. A deployment refused or stopped before it has a machine costs nothing.
- A container on bare metal: its vCPUs, memory and scratch volume, from its start until it ends.
- A VM: its machine, its external IP on Traditional Cloud and its disks while it runs or waits for your unlock, and only its disks while it is stopped. Without GPUs and where Deploy says so, the first preparation of its new disk costs nothing.
- A container volume or a VM data volume: its size, from creation until deletion, attached or not.
- An endpoint’s traffic: the bytes of each request and answer, at $0.12 per GiB, besides the container it runs on.
- An encrypted container image or an imported VM image: its stored size at $0.02 per GiB-month, from when it is ready until it is deleted.
- Sandbox VM time: each sandbox’s VM, from when it starts until it ends, at its machine’s rate.
- On Traditional Cloud, a container’s machine waiting for a key or an approval is charged as a running one.

## Limits

Each account has its own limits; staff accounts have the site’s.

Limits per account:

| What | Your account | Staff account |
| --- | --- | --- |
| Containers on Traditional Cloud | 10 dedicated machines at a time | 25 dedicated machines at a time |
| Containers on bare metal | 8 running at a time | The pool’s free capacity |
| VMs | 10, all of which can run at once | 64, all of which can run at once; at most 10 on bare metal |
| Sandboxes | 16 live at a time, hosted runs’ sandboxes not counted; up to 4 Shared VMs across your trust domains | The sandbox stack’s capacity |
| Storage | One total for VM disks, VM volumes, container volumes, VM images and encrypted images; public imports are not counted | 4096 GB of VM disk |

Every account is also held to the platform’s own per-account limits, such as 100 jobs a day.

Limits on this site:

| What | Limit |
| --- | --- |
| Container machine | n2d-standard-4 or -8, c3-standard-4 or -8, with 10 GiB of temporary storage |
| Container on bare metal | 2–7 vCPU and 1–8 GiB |
| Application ports | Up to 8 TCP ports from 8003 to 65535, except 8443 to 8445; SSH on 2202 |
| Container volume | 10–1024 GiB, in one zone |
| Endpoints per account | 10 live ones; a stopped endpoint doesn’t count |
| Endpoint traffic | 500 GiB a month per owner, requests and answers together (UTC month); each endpoint has its own share, 50 GiB |
| Endpoint calls | 600 a minute per key, 1,200 a minute per endpoint; 8 at a time per key, 32 per endpoint |
| Isolated endpoint callers | 1–8; each has its endpoint’s calls a minute and monthly traffic divided by the number of callers |
| Endpoint request and answer | A JSON body of up to 8 MiB; an answer of up to 16 MiB; a stream of up to 1 GiB |
| Endpoint call time | 10 minutes for a call; 30 minutes for a stream |
| Encrypted images | 5 per account, each at most 4 GiB uploaded and 8 GiB unpacked |
| VM size | 4 vCPU · 16 GiB or 8 vCPU · 32 GiB |
| VM OS disk | 20–512 GiB, fixed at launch; less on bare metal, as Deploy shows |
| VM data volume | 10–1024 GiB, fixed at create; one per VM; 10 per account, 2048 GB in total |
| VM restarts | Up to 5 an hour; more stop the VM |
| Regions | Across the US, Europe and Asia; Deploy shows what each offers, and the review names the provider and region |

- A launch, Start or volume beyond your limit is refused, and the refusal names the limit. Stop or delete something, then try again: Stop and Delete always work.
- A launch your balance can’t cover is refused with a link to add credits.
- VMs and volumes still being deleted count until they are gone. A container that ended or was stopped counts nowhere.
- When all your dedicated machines are in use, stop a deployment and wait for its machine to go.
