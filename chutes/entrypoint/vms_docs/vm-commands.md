# Owner VM commands

`vms vm` manages two kinds of VM:

- owner-administered VMs, which you deploy on vms.chutes.ai on Google Cloud or on the site's
  bare-metal hosts. Your client holds their keys and releases them to the verified VM;
- owner-built VMs (BYOVM): CPU VMs on bare-metal Intel TDX and AMD SEV-SNP hosts, and GPU VMs on
  supported bare-metal TDX profiles, from an image you build, measure, sign and register through
  the configured owner account and API endpoint.

`vms vm connect`, `stop` and `delete` act on an owner-administered VM when this computer holds
its owner state, and on an owner-built VM otherwise.

## Owner-administered VMs

`vms trust save --profile vms --review REVIEW_ID` at review writes the VM's owner state
(`~/.chutes/owner-vm/<vm id>.json`). The VM's boot stage (stage 0) then waits until your client has
verified it and released the disk keys; until then the VM does not boot your OS.

| Command | What it does |
|---|---|
| `vms vm unlock VM_ID` | Verifies the boot stage and releases the VM's keys to it. `--watch` checks every 15 seconds and unlocks after every cold boot; `--rescue` unlocks into a root shell in the boot stage, outside your OS, to repair it. |
| `vms vm connect VM_ID [-- COMMAND]` | Unlocks if needed, then runs SSH as root (the command, or a shell) through the client's WireGuard tunnel in user space (`vms-tunnel`: no root), pinned to the host key the boot stage reported. `--tunnel-only` prints that `ssh` line instead. `--wg-quick` brings the tunnel up as a network interface with `wg-quick` (root for the tun device), as a client without `vms-tunnel` does. Root's key is found by itself, or named with `--identity FILE`. Several shells and commands of one computer run at once, over one connection. `--take-over` ends the others first, with what runs in them. |
| `vms vm ttl VM_ID DURATION` | Ends the VM this long from now, instead of when it would. |
| `vms vm start VM_ID` | Starts a stopped VM, which then waits for your unlock. `vms vm stop` keeps the OS volume; `vms vm delete` deletes a stopped VM with its OS volume, then this computer's state for it. |
| `vms vm key-backup VM_ID --out FILE` | Writes the offline key backup (scrypt and AES-256-GCM) and verifies it by decrypting it once. The first unlock is refused until a backup is verified; after it, make the backup again (it then holds the volume's pins) or `connect` refuses. `--status` reports whether the backup restores access. |
| `vms vm key-restore FILE` | Restores or merges an owner VM's state from its key backup. |
| `vms vm boot-update VM_ID` | Approves a new boot-stage release, or another platform variant, while the VM is stopped; it applies at the next start. `--cancel` drops a pending update until the platform starts applying it. |
| `vms vm firmware-index refresh` | Fetches Google's launch endorsements for the given `--measurement` (SEV-SNP) or `--mrtd` (TDX) values and verifies them under Google's root, with no Chutes input. |
| `vms vm image import DISK` | Converts a disk image, checks its root filesystem, encrypts it with a new image key that stays on this computer and uploads it. `vms vm image list` and `delete` manage the stored images. It needs `qemu-img` and e2fsprogs 1.47 or newer. |
| `vms vm volume create NAME --size GB --zone ZONE` | Creates a data volume for owner VMs on Google Cloud. Your client makes and holds its key at its first unlock. `list`, `get`, `attach`, `detach`, `delete`, `forget`, `key-backup` and `key-restore` manage volumes and their keyring backup. |

`unlock` and `connect` take `--backup-dir DIR` to write the key backups the unlock needs into that
directory (new files, one passphrase) instead of refusing until you make them.

For a VM with GPUs, `unlock` and `connect` also have NVIDIA verify every GPU and NVSwitch of the VM,
with fresh evidence for this VM and this launch, before they send a key. If one does not verify, no key
is sent. Your trust file names the GPUs you ordered: a release for other GPUs is refused, when you save
the file and at a boot update. The check asks NVIDIA's attestation service, so your computer has to
reach `nras.attestation.nvidia.com`. `vms vm get VM_ID` says why such a VM ended when you did not
stop it.

`vms vm create --gpu h200:8` orders a VM with all eight GPUs of a machine by the hour, while `vms offers --kind gpu` lists that size
for a VM. `--gpu h200` and `--gpu pro_6000` order one H200 or one RTX PRO 6000 in the same way:

| Command | What it does with GPUs |
|---|---|
| `vms vm create --gpu h200:8 --ttl 8h --backup-dir DIR --passphrase-file FILE` | Orders it, unlocks it and prepares its disk (`--os-volume`, 100 GiB without it). It stops 8 hours after its hourly price began; `--ttl` is 1h to 24h, 24h without it. |
| `vms vm create --gpu h200:8 --place ID …` | Orders it at that place. The list names the places of a size, if it has a choice of them. Without `--place` it is the cheapest one. |
| `vms vm ttl VM_ID 3h` | Moves the end: 3 hours from now, at most 24 hours after the hourly price began. |
| `vms vm stop VM_ID` | Ends the charge. A day later the VM and everything on its disk are deleted for good; `vms vm get VM_ID` says when. |
| `vms vm start VM_ID --ttl 4h` | Starts it for a new time of its own, when a GPU is free. Then `vms vm unlock VM_ID`, as soon as it waits for it: it stops after an hour without one, and that hour is charged. |

[agents.md](agents.md#gpus-by-the-hour) has the price, the charge and the limits.

Every passphrase these commands ask for can come from `--passphrase-file FILE` (`-` reads standard
input) or `--passphrase-fd N` instead; `delete` (of a VM, an image or a volume) asks before it
acts, and `--yes` answers. Without a terminal and without the flag, a command stops with exit 2.
[agents.md](agents.md) describes `--json`, the exit codes and the rest of the contract for scripts.
`vms vm ssh-unlock` (hidden from the help) runs the same check of the boot stage for the Chutes
SSH gateway, for a VM reviewed with "Unlock over SSH"; it involves none of your keys.

`vms vm image import` uploads to Google Cloud Storage through signed URLs under public
certificate authorities and needs no CA file or variable. A rate-limited request (429) is retried
after its `Retry-After`, for at most 10 minutes in all.

## Owner-built VMs

Registering, uploading and publishing VM artifacts is limited to accounts the API lists; others get
403 `vm_artifact_registration_restricted`. Every account can instead run its own image as an
owner-administered VM: import it with `vms vm image import DISK [--name NAME]` (a client
installed from a checkout adds `--profile vms`), then on vms.chutes.ai choose Deploy, VM and the
image.

The image recipe, the measurement helper `vm-artifact-measure.py` and the guide to building a VM
image (`docs/cpu-byovm.md`) are in
[chutesai/chutes-vm-images](https://github.com/chutesai/chutes-vm-images); the helper is in its
`guest-tools/scripts` directory.

### Platform contracts and measurement

Discover a platform contract:

```bash
vms vm platform-contracts --channel stable
vms vm platform-contracts --channel stable --compute-type gpu
```

A channel answers 404 `vm_platform_receipt_not_public` until the validator enables public
receipts and has published every receipt of the channel; the contract is served all or nothing.
The command prints the served JSON as received; it is unverified until `vms vm measure`
verifies it.

Save the selected contract from the discovery response as `platform-contract.json` and measure
the artifact against it:

```bash
vms vm measure ./artifact ./platform-contract.json tdx 4:8192 \
  --receipt-key ./receipt-signer.pub \
  --tools-dir /path/to/chutes-vm-images/guest-tools/scripts
```

Use `sev-snp` instead of `tdx` for an SNP artifact, and select a shape the contract supports. With
`--execute`, measurement runs the installed predictors; without it, the helper prints their
commands. The SDK does not install the helper; without `--tools-dir` it runs the one on `PATH`.

A GPU artifact (TDX only) also names an exact profile and shape of the GPU platform contract:

```bash
vms vm measure ./gpu-artifact ./gpu-platform-contract.json tdx 14:114688 \
  --receipt-key ./receipt-signer.pub \
  --compute-type gpu --gpu-profile-id PROFILE --gpu-shape-id SHAPE \
  --tools-dir /path/to/chutes-vm-images/guest-tools/scripts
```

Replace `PROFILE`, `SHAPE` and the example CPU and RAM values with an exact supported shape from
the platform contract after `vms vm measure` has verified it. GPU artifacts bind the physical
profile, PCI layout, scratch and MMIO resources as well as CPU and RAM. They cannot use an SNP
contract or infer a GPU layout from a CPU shape.

`--allow-development-platform` (off by default, on both commands) requests a development contract
and passes the same choice to the measurement helper. It does not change the reported
qualification or waive signature or artifact checks, and the API must also admit the platform.

### Verify the platform contract

`vms vm measure` requires `--receipt-key`, the validator's Ed25519 release-receipt public key
(PEM). Obtain it out of band; it never comes from the API. Before it plans anything, the
measurement helper checks the contract's receipt envelope (envelope version 2 only) under that key,
the receipt digest, that the signed receipt names the contract's channel, release, TEE and compute
type, and every served pin against the signed `expected_measurements`. A contract without a
verifiable envelope, with an altered receipt, pin or signature, or carrying the receipt of another
channel or release, is refused.

A hardware-qualified receipt also needs full receipt verification with your own trust inputs:

- `--provenance-key`: the platform provenance public key;
- `--l0-publisher-keys`: a `chutes.l0-publisher-keys` registry you approved separately. Every
  receipt names its L0 publication; the L0 is the host image that launches guest VMs, signed by
  its publisher;
- in chain mode, `--transparency-checkpoint` (a receipt-log checkpoint you saved earlier) and/or
  `--transparency-entries` (the combined pages of `GET /releases/receipts/log`).

`--cosign` names the cosign binary the helper runs offline. A receipt in transparency mode `none`
passes full verification only with `--allow-receipt-without-transparency`. A receipt with a posture
flag set (such as debug or `dev-static`), or a run without `--provenance-key`, gets only the
envelope, digest and signed-pin checks, and only under `--allow-development-platform`. The SDK
passes these options to the helper unchanged.

The SDK runs the helper with its own Python interpreter, which provides `cryptography`. Full
verification also needs chutes-attest 0.2.0 or newer with its dependencies in that interpreter
(install 0.13.0 with
`pip install git+https://github.com/chutesai/chutes-attest@deed6720e8ecb544d855cff14b1bb5fe17974a00`)
and `cosign`. A missing requirement is refused before any plan runs.

### Publication and lifecycle

Prepare the image files and measurement inputs that
[docs/cpu-byovm.md](https://github.com/chutesai/chutes-vm-images/blob/main/docs/cpu-byovm.md)
describes. Run the measurement, sign the `provenance.json` it writes, register it, upload the four
artifact files (`root.qcow2`, `kernel`, `initrd`, `cmdline`) and publish:

```bash
vms vm sign ./artifact/provenance.json ./owner.key ./artifact/provenance.sig
vms vm register NAME VERSION ./artifact/provenance.json \
  ./artifact/provenance.sig ./owner.pub
vms vm upload ARTIFACT_UUID ./artifact --resume-state ./upload-state.json
vms vm publish ARTIFACT_UUID
```

Use the artifact UUID registration returns; after an interrupted upload, run the same `upload`
command again. Registration, publication and launch all check that the platform contract is still
admitted.

Launch CPU workloads with `vms vm launch ARTIFACT_UUID NAME tdx 2 8192`, or select `sev-snp`
and a shape it supports. Use `--mounts` for the signed mount declarations. A GPU launch also needs
`--compute-type gpu`, `--gpu-profile-id`, `--gpu-shape-id` and the selected shape's `--scratch-gb`,
and the requested CPU and RAM values must match that shape.

`vms vm stop VM_UUID` stops a VM. After it stops, `vms vm relaunch VM_UUID` starts a new
generation and guest identity on the host holding its persistent disks. Owner-encrypted
persistent data is kept; scratch is disposable. Update the owner intent and reconnect to the new
attested identity. This is a stop and relaunch, not a reboot of the same guest.

`vms vm delete VM_UUID` requests durable teardown. Resource reuse waits for matching teardown
evidence and a later inventory that shows the VM gone.

### SSH

For an owner-encrypted persistent disk, deliver its mount keys and your SSH public key together
before connecting. Guest provisioning happens once; without the SSH key here, that generation has
no authorized SSH key:

```bash
vms vm provision-keys VM_UUID mount-keys.json \
  --manifest manifest.json --manifest-signature manifest.sig \
  --manifest-key owner.pub --intent intent.json \
  --ssh-public-key ~/.ssh/id_ed25519.pub
```

Both keys travel directly to the verified guest through its pinned TLS connection. Use the same
command after a stop and relaunch, with the new generation's intent.

The validator mints the provisioning token (signed with its launch key). The guest accepts only its
first provisioning (re-provisioning is an image build option, off by default), so provision right
after the VM is ready. A later attempt fails: `vms vm provision-keys` reports HTTP 409 and
`vms vm ssh` prints "instance already provisioned" (`vms vm connect` does not report it). If
you did not provision the VM, stop it: whoever did holds a shell as its application account
(`chutes-vm-app` in the reference image), with your running workload and its scratch. The WireGuard
overlay is not an authentication boundary (the guest accepts every packet on it): authenticate every
service your VM serves there.

The reference VM image uses the `chutes-vm-app` account, which is the default for `vms vm ssh`.
A custom image can select another account with `--ssh-user`:

```bash
vms vm ssh VM_UUID \
  --manifest manifest.json --manifest-signature manifest.sig \
  --manifest-key owner.pub --intent intent.json \
  --identity ~/.ssh/id_ed25519
```

The client verifies the owner-approved measurements and placement intent before provisioning the
owner's public key. It uses the guest's advertised SSH port and pins the host keys returned over
the attested channel before connecting through WireGuard. Missing host keys are an error; there is
no unpinned SSH fallback. Images without an SSH endpoint can use `vms vm connect`.
