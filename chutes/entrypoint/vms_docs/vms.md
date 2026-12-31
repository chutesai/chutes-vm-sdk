# VMs

A VM is a confidential machine you administer as root, with a persistent encrypted disk. You unlock the disk after every start, with your client or over SSH. Chutes doesn’t keep the key.

## What you get

- Chutes’ Ubuntu 26.04, copied onto your encrypted disk at the first unlock. You update it yourself with apt.
- Or [your own VM image](https://vms.chutes.ai/docs/vms.md#own-image) in its place.
- A dedicated Traditional Cloud machine in one of the regions Deploy offers, across the US, Europe and Asia: AMD SEV-SNP (n2d-standard-4 or n2d-standard-8) or Intel TDX (c3-standard-4 or c3-standard-8), with 4 vCPU and 16 GiB or 8 vCPU and 32 GiB.
- Or a Chutes bare-metal host, chosen at launch: Intel TDX or AMD SEV-SNP, with 4 vCPU and 16 GiB or 8 vCPU and 32 GiB. Bare metal costs half the Traditional Cloud rate per vCPU and per GiB of memory, and a quarter of the disk rate. The disk lives on that host, and Start runs the VM there again.
- An OS disk of 20 to 512 GiB (64 by default), encrypted with your keys and fixed at launch. Our bare-metal hosts have room for less: Deploy shows the most each one takes. The first unlock prepares the whole disk: on bare metal 1 to 2 minutes for 20 GiB, 2 to 6 minutes for 100 GiB; on Traditional Cloud about 3 minutes for 20 GiB and about 10 minutes for 100 GiB, and it grows with the size. Later unlocks don’t need it.
- Root over SSH with your own public key.
- On Traditional Cloud, one data volume as well, where Deploy offers one: a separate disk, encrypted with a key only your client holds. See [Volumes](https://vms.chutes.ai/docs/volumes.md#vm-volumes).

## Your own VM image

Every account can run a VM from its own disk image instead of Ubuntu 26.04, on Traditional Cloud and on bare-metal Intel TDX. The image is an x86_64 system with systemd, systemd-networkd and OpenSSH, such as Ubuntu’s minimal cloud image. The client converts and checks it on your computer with qemu-img and e2fsprogs 1.47 or later.

1. Import it with the program client. The client encrypts it with a key that stays on your computer and uploads only the encrypted image.
2. It is listed under VM images in [Images](https://vms.chutes.ai/images/), with Deploy once it is ready.
3. In [Deploy](https://vms.chutes.ai/deploy/), choose VM, then the image under My VM images. Under Options, choose an OS disk at least as large as the image.
4. Save the review’s trust file on the computer that imported the image: it holds the image’s key.

Import a VM image:

```
vms vm image import ./disk.img --name my-image
```

List or delete your VM images:

```
vms vm image list
vms vm image delete <image id>
```

- Your client unlocks such a VM. Unlock over SSH starts from Ubuntu 26.04.
- A stored image costs $0.02 per GiB-month and counts toward your account’s storage limit. See [Limits and billing](https://vms.chutes.ai/docs/limits.md).

## Create a VM

1. In [Deploy](https://vms.chutes.ai/deploy/), choose VM, then Ubuntu 26.04 or one of your VM images.
2. Where and Size: a destination and a size. On Traditional Cloud, accept the machine’s offer and policy.
3. Options: a name, the OS disk size and, on Traditional Cloud, a data volume (none, a new one, or one of yours in the machine’s zone) with its mount path.
4. Access: a saved key from [SSH keys](https://vms.chutes.ai/ssh-keys/), or paste one (Ed25519, ECDSA, or RSA of at least 3072 bits), and how you unlock: with your client (the default) or over SSH with a saved key.
5. Review: run the trust file command on the computer that will unlock the VM. It saves the trust file and creates the VM’s keys there, and Launch waits for it. With Unlock over SSH, Chutes saves the trust file for you.

Trust file and keys:

```
vms trust save --review REVIEW_ID
```

## Back up the keys, then unlock

Back up the keys to a file you keep offline. You choose a passphrase, and the client checks the backup by decrypting it once. The first unlock refuses until a backup is verified.

Key backup:

```
vms vm key-backup VM_ID --out BACKUP_FILE
```

Then unlock and connect. Your client checks the VM and the boot stage you approved, sends the key only to it, then opens a root shell through its own WireGuard tunnel, which needs no sudo.

Unlock and connect:

```
vms vm connect VM_ID
```

You can open several connections to the same VM from the same computer. A connection from another computer ends them. With a program older than 0.7.1-vms.16, a second one always ends the first and what runs in it: close the open shells, then update. If a terminal hangs, press Enter, then type `~.` and it closes. Then you can connect again.

Run anything longer in tmux: `apt update && apt install -y tmux`. It goes on when your network drops, and `tmux attach` brings it back.

If your SSH private key isn’t in one of ssh’s usual files, such as `~/.ssh/id_ed25519`, name its file.

Connect with your key file:

```
vms vm connect VM_ID --identity KEY_FILE
```

After the first unlock, Connect stops until you make a new backup, with a new file name. Then run `vms vm connect VM_ID` again. `--status` says whether your backup restores access.

Check the backup:

```
vms vm key-backup VM_ID --status
```

Or let the unlock make the backups as it goes: with `--backup-dir`, your client asks for one passphrase and writes and checks each backup it needs as a new file in that directory. The directory must exist and be outside the client’s own files. Keep it offline, on removable media for example.

Unlock with backups as it goes:

```
vms vm connect VM_ID --backup-dir BACKUP_DIR
```

If the computer that holds the VM’s keys is lost, restore them on another computer from the backup:

Restore from the backup:

```
vms vm key-restore BACKUP_FILE
```

> If you lose both your client’s keys and your backup, nobody can recover the data.

## Unlock over SSH

Unlock over SSH is a VM’s Easy connect: you unlock its disk with a recovery phrase over plain `ssh`. Chutes verifies this VM. Choose it per VM at Deploy, under Access, with one of your saved SSH keys. Unlocking with your client stays the default. Such a VM starts from Ubuntu 26.04 and takes no data volume.

- Chutes saves the review’s trust file for you, and before every unlock checks the VM’s boot stage against it, as your client would.
- While the VM is locked, `ssh VM_ID.ssh.chutes.ai` reaches the boot stage’s unlock prompt, not a shell. On the first start the VM makes its disk key and shows it once as a 24-word recovery phrase, then asks for three of the words. On every later start it asks for the phrase.
- Once the disk opens, the same command continues into your shell as root. Use the `~/.ssh/config` stanza the VM’s page shows (OpenSSH 8.5 or later). On Windows, run `ssh unlock.VM_ID.ssh.chutes.ai`, then `ssh VM_ID.ssh.chutes.ai`.
- Chutes doesn’t keep the key or the phrase. Lose the phrase and nobody can open the disk. To unlock with your own client, choose Your client unlocks.
- A wrong phrase never wipes or stops the VM. You get five tries per connection, and after ten wrong phrases in one start each try waits 30 seconds.
- The unlock does not detect a disk restored as a whole from an earlier state. Your client’s unlock refuses one from before your last unlock.
- After the unlock, the gateway stays a WireGuard peer of your VM. It passes only SSH (port 22), but it can reach any port you open in your OS.

## After every start

A VM waits locked after every start, restart and reboot. Unlock it with `vms vm connect`, or keep this running on your computer to unlock it after every start:

Unlock on every restart:

```
vms vm unlock VM_ID --watch
```

- A reboot inside the VM keeps your disk and system, not memory or login keys. The VM restarts by itself, up to 5 times an hour, and waits for your unlock. More restarts in an hour stop it.
- `poweroff` inside the VM stops it, as Stop does.
- On Traditional Cloud, on host maintenance or failure your disk is kept. The cloud provider restarts the machine, which then waits for your unlock.
- On bare metal, your disk stays on its host. If the host restarts or fails while your OS runs, the VM starts again on that host once the host is back, and waits for your unlock. If the host is away for 24 hours or more, the VM is stopped once the host is back: Start it again.
- A locked VM is charged while it waits for your unlock, and while the first unlock prepares its disk, unless Deploy says otherwise.
- Without GPUs and where Deploy says so, you pay nothing from when a VM waits for its first unlock until its new disk is ready, for up to an hour. For one account that adds up to five hours within 24 hours at most, all its VMs together. After five starts in 24 hours whose disk was never ready, the wait is charged.
- If the boot stage refused an unlock on Traditional Cloud, Stop the VM, then Start it and unlock.

If your system no longer boots or its network breaks, this gives you a root shell in the boot stage, outside your OS, with your disk unlocked. Reboot from it to return to a normal unlock.

Rescue shell:

```
vms vm unlock VM_ID --rescue
```

## Stop and Start

- Stop shuts the VM down gracefully and keeps its OS disk with everything on it. Memory and this boot’s login keys are not kept, and on Traditional Cloud the external IP address may change.
- On Traditional Cloud, Start boots the same disk in the same zone, may wait for capacity, and then waits for your unlock.
- On bare metal, Start boots the same disk on the same host. It waits until that host is online and has room, then waits for your unlock.
- A stopped VM pays only for its disks.

Use Stop and Start on the VM’s page in [Instances](https://vms.chutes.ai/instances/), or these on the computer that holds the VM’s keys:

Stop and Start:

```
vms vm stop VM_ID
vms vm start VM_ID
```

## Boot updates

When Chutes publishes a boot stage whose measurements differ from the ones you approved, the VM shows Platform update required. While it is stopped, approve the update: your client shows what changed and records your approval. Then Start it.

Approve a boot update:

```
vms vm boot-update VM_ID
```

For a VM you unlock over SSH, only Chutes’ gateway has the file that this needs. Press Start on the VM’s page: the gateway checks the new boot stage’s signature and that it replaces the one your VM has, and approves it, in about a minute. The page then starts the VM, or you do later. It lists every approval with the time and both measurements.

`--cancel` drops a pending boot update until the platform starts applying it. On Traditional Cloud, a new firmware build Google endorses needs no approval.

## Delete

Stop the VM, then Delete on its page removes the machine and the encrypted OS disk. It cannot be undone. A data volume is kept: delete it in [Volumes](https://vms.chutes.ai/volumes/).

On the computer that holds the VM’s keys, `vms vm delete VM_ID` deletes the VM, if the page has not, and removes those keys. Destroy your backup too: the data is unreadable once every copy of the key is gone.

Delete the VM and its keys:

```
vms vm delete VM_ID
```

## What the internet can reach

On Traditional Cloud, a VM has a public IP address. The cloud firewall opens three ports on it to the whole internet and blocks every other inbound port:

- TCP 8443 and 8444: the boot stage’s attested channel. After every start, your client checks the VM there and sends the keys to it. Once your OS runs, the boot stage is gone, and nothing listens on these ports unless you run something there.
- UDP 51820: the VM’s WireGuard tunnel. It stays up in your OS and accepts only your client’s keys. SSH runs through it.

On bare metal, the host forwards the same three ports to the VM from its own public address, open to anyone, on port numbers it assigns at each start: two TCP ports to 8443 and 8444, and one UDP port to 51820. Your client reads the current ones when it connects. Nothing else on the VM is reachable from the internet.

Your OS has no firewall. Anything you run on TCP 8443 or 8444, or on UDP 51820, is reachable from anywhere. Other ports are reachable only through the tunnel, unless you publish them yourself.

On Traditional Cloud, outbound connections are open, except to private address ranges and to the mail ports 25, 465, 587 and 2525. On bare metal, they leave from the host’s public address, and private and reserved address ranges, the host itself and the mail ports 25, 465, 587 and 2525 are blocked. A program in your VM can publish anything itself, such as through cloudflared or ngrok.

> If you add a firewall in your OS, keep UDP 51820 open, or your client cannot connect.

## On Traditional Cloud

- Do not install or enable Google’s guest agent: it adds SSH keys from the project’s metadata to your VM.
- Kernel packages you install are not used.

See [Limits and billing](https://vms.chutes.ai/docs/limits.md) for how many VMs an account can have.
