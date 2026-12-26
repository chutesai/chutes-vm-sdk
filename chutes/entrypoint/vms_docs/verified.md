# What’s verified.

Your own client checks the machine before it sends a key or opens a tunnel, unless you choose Easy connect. This site relays the records your client checks and verifies nothing in the browser.

## The trust file

At review, `vms trust save` reads the review’s launch record and this site’s signed catalog. It checks the catalog under this site’s publisher key, built into the client (environment `vms`, audience https://vms.chutes.ai, current, valid for at most seven days, not revoked). It takes the one signed base-image reference for the machine offer and checks its signature, and it requires the record to name your paired account and the job id your client computes from your account and the review id. Only then does it write the trust file, once.

Connect checks against that file only. Later catalog publications do not change it, and Connect refuses when the website’s record no longer matches it. The file also records the offer’s name and policy hash, which Connect does not compare.

## Containers on Traditional Cloud

On this site Traditional Cloud machines are Google Cloud’s, so the checks that rest on the provider’s evidence name Google.

Before it opens WireGuard, your client checks:

- the signature of the trust file’s base-image reference;
- the machine’s firmware: Google must have endorsed it, at or above the firmware floor in that reference, raised by this site’s current signed catalog; the reference values for that firmware must then match (on AMD SEV-SNP the firmware measurement and PCR0, on Intel TDX MRTD and RTMR0);
- fresh hardware evidence bound to the attested TLS key the website’s connection names;
- on AMD SEV-SNP: a genuine AMD confidential VM, and Google’s virtual TPM (not AMD hardware) attesting that it booted that base image, signed by Google’s key for the instance Chutes names (project, zone and instance id);
- on Intel TDX: a genuine Intel confidential VM running that base image, on a host that Google’s host registry lists in the instance’s region, whose MR_OWNER, set by Google’s host, is the one Google gives the instance Chutes names (project number, zone and instance id); and the validator’s signed identity statement for it, bound to the attested key;
- a fresh runtime statement signed by the attested key, whose account, job, placement, container image digest and code hash must equal your trust file. It must report no development flag and debug off.

Any failure refuses before a key is sent. The client does not check the event log for a container.

## Containers on bare metal

A bare-metal job’s trust file also holds the release receipt of this site’s bare-metal pool. Your client checks it when you save the file, against this site’s keys built into the client: the validator’s receipt key, its provenance key and its L0 publisher key.

- The receipt must meet this site’s policy: recorded in the receipt log, measurements captured on the hardware rather than predicted, the image built twice by Chutes, on two machines, with the same result, and no development build.
- The receipt log is one hash chain over every receipt the site’s validator issues. The site serves the chain from its first entry to your receipt’s; your client checks it against the receipt’s signed checkpoint and keeps the checkpoint in the trust file. The log is kept by Chutes’ validator, not by a third party.
- At Connect your client checks the machine, its release receipt and its runtime statement against the trust file. The host is chosen at launch and is not pinned.

## Encrypted images

For an encrypted image, the trust file also pins the image’s encryption: its scheme, the digest of its configuration and the hash of the key your client made for it. Before it sends the key, your client checks the machine as Connect does, and a fresh runtime statement that names your account, the job, the image and that encryption, and says the machine is waiting for the key. Only then does it send the key, over the TLS connection it checked. Connect afterwards requires the statement to say the key was applied.

The machine pulls the image only with the key. It refuses a layer that does not match the image’s configuration, and it requires the image it pulled to be the one the trust file names, so what runs is what you uploaded.

What it rests on, beyond the checks above:

- This site’s catalog signing key: your client sends an image’s key only to a base image signed with it.
- Chutes adds its runtime layer and a fixed configuration change, which your client checks against the runtime version pinned in it before it sends the key. That runtime code runs with your decrypted files.
- The job code your review pinned, which Chutes writes, runs inside your container too.
- On AMD SEV-SNP on Traditional Cloud, Google’s virtual TPM vouches for the boot image.

## VMs

Before every unlock your client checks that the machine is a genuine AMD or Intel confidential VM running the Chutes boot stage you approved, and that no one else claimed it. On Traditional Cloud it also checks the provider’s evidence, Google-endorsed firmware: on AMD SEV-SNP as measured by Google’s virtual TPM, and on Intel TDX on a Google Cloud host, as the machine Google created for this VM. Only then does it send the disk key, to that boot stage, and the key of each data volume your client pinned to that VM and mount path.

After your system starts, nothing proves what software it runs: that is yours to manage.

## Endpoints

A caller’s program client saves the endpoint’s trust file with `vms endpoint trust save`. Before it encrypts a request to one of the endpoint’s machines, it checks:

- fresh hardware evidence that the machine is a genuine AMD SEV-SNP or Intel TDX confidential machine;
- that it runs this site’s measured guest: on Traditional Cloud the base image of the signed base-image reference in this site’s catalog, on bare metal the release receipt and the receipt log, as for containers above;
- a fresh runtime statement signed by the attested key, which must name the endpoint’s owner and id from the trust file and a job, report debug off and no development flag and, when the trust file pins them, the container image digest and code hash;
- for an encrypted image, that the statement says the machine applied the image’s key (`key_state: "applied"`): an endpoint still waiting for its key is never called;
- for an isolated endpoint, that the statement names isolated mode, exactly the callers in the trust file and every restriction the machine enforces: no owner access, logs, outputs, ports, volume, root or outbound access;
- that the statement binds the encryption key and TLS key the site lists for that machine.

Any failure refuses before anything is sent. The client keeps a machine’s result for at most 15 minutes. The private key the request is encrypted to is made inside the container’s runtime.

Each request is bound to the endpoint, that machine, its route and a single-use nonce, and the machine refuses any other. The answer’s status and every part of a stream are inside the encryption. See [Endpoints](https://vms.chutes.ai/docs/endpoints.md).

## Two ways to connect

Two ways to connect:

|  | Your client verifies (the default) | Easy connect (a container’s choice) |
| --- | --- | --- |
| Who checks the machine | Your own client, on your computer | Chutes, for you |
| Against what | The trust file you saved at review | The trust file Chutes saved at review |
| When | At every Connect, before a key is sent or the tunnel opens | At the start of every connection, before the tunnel opens; the site’s validator keeps checking the machine while it runs |
| What you trust | What the list below names | All of that, and Chutes’ SSH gateway, which reaches only the job’s SSH. |
| Your session | Through the tunnel your client opens | End to end with your SSH key, through Chutes’ gateway, against the host keys Chutes gives you |

A VM’s Easy connect is Unlock over SSH: you unlock its disk with a recovery phrase over plain `ssh` (see [VMs](https://vms.chutes.ai/docs/vms.md#ssh-unlock)).

## What you trust

- AMD or Intel for the hardware.
- On Traditional Cloud, Google: on AMD SEV-SNP its virtual TPM vouches for the boot image and the instance. On Intel TDX its host vouches for the instance (it sets MR_OWNER), and its host registry, served over HTTPS without a signature, lists its hosts.
- For a VM, also Canonical for Ubuntu and Chutes as the publisher of the boot stage.
- This site’s keys, which come with the client. A website serving another bundle when you install it could replace them.
- The website at review: it chooses the launch record and which signed base-image reference it names. It cannot forge a reference, and after you save the file Connect refuses any other.
- This site’s catalog signing key, which signs every base-image reference. References are not recorded in a transparency log.
- Chutes decides who may join a job’s tunnel. An isolated endpoint’s machine admits no one.
- Chutes’ validator names the key a new container volume is first formatted with: the check of the key you set, or the encrypted copy of a Chutes-managed key that it presents to the key service.
- For an endpoint, Chutes chooses which machine runs the job and checks callers’ keys: its validator decides which requests reach the machine. An isolated endpoint’s machine states the callers it was launched for, but it cannot tell who sent a request.
- With Easy connect, Chutes: it saves the trust file, runs the checks and gives you the machine’s host keys. Its gateway reaches only the job’s SSH.

## What is not verified

- Your arguments or environment.
- How Chutes made the job code and runtime it recorded at your review: Chutes signs and launches them.
- The machine’s history before your job.
- Availability: whether a machine starts, keeps running and stays reachable.
- For a VM, some rollbacks. Your client refuses a disk image restored as a whole from before your last unlock; Unlock over SSH does not. Neither detects a rollback that keeps your newest boot record, a restore to the state at your last unlock, or old parts of the disk replayed.
- What an endpoint’s code returns.
- For an isolated endpoint, who calls it: Chutes’ validator checks the callers’ keys, and the machine cannot tell one caller from another.

## Check it yourself

`vms trust show` prints a trust file’s pins and provenance. `--details` on `vms connect`, `vms ssh`, `vms vm connect` and `vms endpoint call` prints the checks and measurements. See [CLI](https://vms.chutes.ai/docs/cli.md).

The checks of the hardware evidence come from chutes-attest, Chutes’ verifier. To install chutes-attest 0.13.0 on its own, with Python 3.10 to 3.12:

Install the verifier:

```
pip install git+https://github.com/chutesai/chutes-attest@deed6720e8ecb544d855cff14b1bb5fe17974a00
```

Source: [github.com/chutesai/chutes-attest](https://github.com/chutesai/chutes-attest/tree/deed6720e8ecb544d855cff14b1bb5fe17974a00), the commit tagged v0.13.0.

The sources of other parts these checks rest on:

- The firmware of bare-metal machines, OVMF for Intel TDX and AMD SEV-SNP, and the kernel of containers there, Ubuntu’s with Chutes’ patches, with the scripts that rebuild both byte for byte. Source: [github.com/chutesai/chutes-guest-boot](https://github.com/chutesai/chutes-guest-boot). The newest kernel isn’t there yet; it will be added. VMs on bare metal run Ubuntu’s own kernel, without Chutes’ patches.
- The key service that holds Chutes-managed volume keys. Source: [github.com/chutesai/chutes-key-vault](https://github.com/chutesai/chutes-key-vault). [Volumes](https://vms.chutes.ai/docs/volumes.md) names the commit it runs and how to rebuild it.
