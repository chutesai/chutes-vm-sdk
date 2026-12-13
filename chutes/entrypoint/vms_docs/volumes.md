# Volumes.

A container volume keeps files on Traditional Cloud for the containers you attach it to. You hold its key as a recovery phrase, or choose a Chutes-managed key, held in an attested key service. A VM data volume keeps files for your VMs under a key only your client holds, and a VM also keeps files on its own OS disk.

## Container volumes and VM data volumes

Container volumes and VM data volumes:

|  | Container volume | VM data volume |
| --- | --- | --- |
| Holds | Files at one mount path in a container | Files at one mount path in a VM |
| Key | You hold it (a 24-word recovery phrase), or a Chutes-managed key held in an attested key service, as you choose when you create it | Your client makes it at the first unlock after you attach it, and keeps it |
| Readable by | You hold the key: you and your container. Chutes-managed key: containers running images you approve, and the SSH keys you approve | Only a VM your client unlocked with it |
| Lives | In one Traditional Cloud zone, until you delete it | In one Traditional Cloud zone, until you delete it or your access to this site ends |
| Size | 10–1024 GiB | 10–1024 GiB, fixed at create |

A VM’s OS disk is separate: 20–512 GiB, fixed at launch, and deleted with its VM.

## Who can read a container volume

A container volume is a disk at the cloud provider, encrypted at rest. You choose who holds its key when you create it:

Who can read a container volume:

| Key | Who can read the volume |
| --- | --- |
| You hold the key (the default) | You, and anyone you give the phrase to. Chutes does not keep the key. Lose the phrase and the data is gone. |
| Chutes-managed key | Containers running images you approve, and the SSH keys you approve. Approved images open the volume on their own, so the container restarts on its own. |

To open a shell with your own client, approve your SSH key too, after `chutes trust save` and before you deploy: `chutes volume approve NAME --review REVIEW_ID --ssh-key ~/.ssh/id_ed25519.pub`. Then connect with `chutes ssh … --identity ~/.ssh/id_ed25519`. A running container keeps the approvals it started with.

Either way, your container’s code and SSH users can read it while it runs, and it is not a backup.

> With Easy connect, Chutes checks the machine for you. To check the machine yourself, unlock with your own client.

## Container volumes whose key you hold: unlock after every start

The container starts only after you unlock its volume, after every start, restart or move. If nobody unlocks it within 30 minutes, it stops, and the machine is charged while it waits. Then deploy it again.

- With Easy connect, run `ssh JOB_ID.ssh.chutes.ai` with the instance’s stanza. At the first start it shows the volume’s new recovery phrase once and asks for three of its words. Later it asks for the phrase, then continues into the container’s shell.
- With your client: set the volume’s key before its first use with `chutes volume key init NAME` (it shows the phrase once and keeps it on that computer), then run `chutes container unlock JOB_ID` after each start. Your client checks the machine before it sends the key.
- For automatic restarts, keep `chutes container unlock --watch` running on a computer that keeps the phrase, or use a volume with a Chutes-managed key.
- Keep a phrase you set over ssh on a computer with `chutes volume key add NAME`. `chutes volume key show NAME` prints it.

## Container volumes: create and attach

- In [Deploy](https://vms.chutes.ai/deploy/), for a container on Traditional Cloud, choose New volume or Existing volume, and a mount path such as `/data`, outside `/app`, `/chutes` and the system directories.
- A new volume made in Deploy is one whose key you hold: turn on Easy connect to set its recovery phrase over ssh at the first start. Review creates it at once, and it stays in [Volumes](https://vms.chutes.ai/volumes/) until you delete it.
- Or create one first and choose it as an existing volume. Create one whose key you hold in [Volumes](https://vms.chutes.ai/volumes/) or with the client, and set its key with `chutes volume key init NAME`. Create one with a Chutes-managed key with the client: `chutes volume create NAME --key chutes --size SIZE --zone ZONE`.
- To open a shell with your own client, approve your SSH key too, after `chutes trust save` and before you deploy: `chutes volume approve NAME --review REVIEW_ID --ssh-key ~/.ssh/id_ed25519.pub`. Then connect with `chutes ssh … --identity ~/.ssh/id_ed25519`. A running container keeps the approvals it started with.
- A volume is in one zone and attaches to a machine in that zone that is offered with a volume, AMD SEV-SNP or Intel TDX. On Intel TDX, adding or removing a volume changes the machine’s base image policy, so you accept it again.
- Bare-metal containers take no volume.

## Container volumes: stop and delete

- Stop ends the container and keeps its volume. Deleting a container never deletes its volume.
- Delete erases a volume and its files for good. Stop the container it is attached to first, then type the volume’s name to confirm.

Container volumes with the CLI:

```
chutes volume create --name my-data --size 20 --zone us-central1-a
chutes volume key init my-data
chutes volume list
chutes volume get VOLUME_ID
chutes volume delete VOLUME_ID
chutes container unlock JOB_ID
```

`--zone` is the zone of the machine you will deploy on, and `--key chutes` makes a Chutes-managed key instead of one you hold. `delete` asks you to type the volume’s name, and `--yes` skips that. Attaching happens in Deploy.

## VM data volumes

- A VM on Traditional Cloud takes one data volume, in its zone, where Deploy offers one.
- In [Deploy](https://vms.chutes.ai/deploy/), for such a VM, choose a data volume under Options: a new one, or one of yours in the machine’s zone that is not attached, and its mount path (`/data` by default). Review creates a new one at once.
- You can also create one in [Volumes](https://vms.chutes.ai/volumes/) (For VMs) or with the CLI, and attach it to a stopped VM in its zone, on the VM’s page or with the CLI.
- Attach and detach it while the VM is stopped. It is kept when you stop or delete the VM.

> Root on any VM that has mounted a volume can read its encryption key. Attach it only to VMs you trust with everything on it.

## The first unlock, and the keyring backup

The next unlock after you attach a volume is its first use. Your client asks you to confirm the volume and its mount path (`--accept-volume` skips the prompt) and makes the volume’s key on your computer. It needs a keyring backup first: the keys of your VM data volumes in a file you keep offline, under a passphrase you choose. Without one the unlock stops and names the command.

Keyring backup:

```
chutes vm volume key-backup --out KEYRING_FILE
```

The first unlock then formats the volume, about 10 to 15 minutes per 100 GiB. From then on it is mounted at its path at every unlock.

After the first use, and after a key restore, make the keyring backup again: Connect refuses while it is out of date.

Or let the unlock make these backups as it goes, in one directory with one passphrase:

Unlock with backups as it goes:

```
chutes vm connect VM_ID --backup-dir BACKUP_DIR
```

The keyring backup is separate from the VM’s own key backup. If the computer that holds the keys is lost, restore both on another computer:

Restore the volume keys:

```
chutes vm volume key-restore KEYRING_FILE
```

## Move a VM data volume to another VM

1. Stop the VM, then detach the volume on its page in [Instances](https://vms.chutes.ai/instances/) or with the CLI.
2. Attach it to another stopped VM in the same zone, on that VM’s page or with the CLI, then Start that VM.
3. At its next unlock your client asks you to confirm the volume for that VM and its mount path. `--accept-volume` confirms it without the prompt. Nothing is formatted: the files are the ones the volume held.

Detach, attach and confirm:

```
chutes vm volume detach VM_ID VOLUME
chutes vm volume attach VM_ID VOLUME --path /data
chutes vm connect VM_ID --accept-volume VOLUME
```

To unlock a VM without its data volume, so that no volume key is sent and the volume stays closed:

Unlock without the volume:

```
chutes vm unlock VM_ID --without-volumes
```

## Rescue and repair

- In rescue, a clean data volume is mounted under `/mnt/volumes/VOLUME_ID`, not at its own mount path.
- If your client reports that a volume needs a repair, repair it in the VM’s own system or in rescue with `e2fsck -f` on the volume’s `/dev/mapper/…-data` device. The VM’s page names the device.

## Delete a VM data volume

- Delete it in [Volumes](https://vms.chutes.ai/volumes/), or with the CLI, once it is detached. It erases the volume’s disk, which shows as Erasing until it is gone; its files cannot be recovered.
- Once the volume is gone from [Volumes](https://vms.chutes.ai/volumes/), run `chutes vm volume list --prune` on your computer, make a new keyring backup and destroy the old ones, which still hold its key.
- With the CLI, `--new-backup` writes and checks the new keyring backup at once.
- When your access to this site ends, your VM data volumes are deleted with your VMs. `forget` removes such a volume’s key from your computer.

Delete and prune:

```
chutes vm volume delete VOLUME --new-backup NEW_KEYRING_FILE
chutes vm volume list --prune
chutes vm volume forget VOLUME
```

## VM data volumes with the CLI

VM data volumes:

```
chutes vm volume create my-data --size 20 --zone us-central1-a
chutes vm volume list
chutes vm volume get VOLUME
chutes vm volume attach VM_ID VOLUME --path /data
chutes vm volume detach VM_ID VOLUME
chutes vm volume key-backup --out KEYRING_FILE
chutes vm volume delete VOLUME --new-backup NEW_KEYRING_FILE
chutes vm volume list --prune
chutes vm volume forget VOLUME
chutes vm volume key-restore KEYRING_FILE
```

VOLUME is a volume’s id, or its name on this computer. `--size` is in GiB, 10 to 1024, and fixed at create.

## Billing

A volume, a container’s or a VM’s, is charged at the pd-balanced disk rate from creation until deletion, attached or not. See [Limits and billing](https://vms.chutes.ai/docs/limits.md).
