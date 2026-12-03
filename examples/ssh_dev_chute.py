"""
SSH "dev box" chute on a plain **ubuntu:24.04** base — a confidential (CPU TEE) instance you
SSH into to install packages and work interactively, like renting a private server in a TEE.

Uses a stock `ubuntu:24.04` image (no chutes/parachutes base). The chutes-specific prep is just
what the Chutes image build needs to install the SDK: a `chutes` user and a working `pip`/`python`.
We give it a venv at /opt/venv (first on PATH) so chutes installs cleanly, isolated from
debian's system python packages (avoids PEP-668 + "can't uninstall debian PyJWT" conflicts).
ubuntu runs as root by default, so apt works without a user switch.

Build + deploy:
    chutes build ssh_dev_chute:chute --public --wait
    chutes deploy ssh_dev_chute:chute

Start an SSH dev-box job (the CLI injects YOUR public key as the job's _ssh_public_key):
    chutes jobs run <chute-id> dev --ssh

Find where it landed (poll until it shows a server_id), then attest + SSH in over the attested
WireGuard overlay (sshd is on port 2202; the host sees only encrypted traffic):
    chutes jobs get <job-id>
    chutes ssh <server-id>          # or: chutes ssh --job <job-id>
"""

import asyncio

from chutes.chute import Chute, NodeSelector
from chutes.image import Image

image = (
    Image(
        username="test",
        name="ssh-dev",
        tag="0.0.5",
        readme="## SSH dev box image (ubuntu:24.04)",
    )
    .from_base("ubuntu:24.04")
    # ubuntu:24.04 is root by default, so apt needs no user switch.
    .run_command("apt-get update")
    .apt_install(
        [
            "python3",
            "python3-venv",
            "openssh-server",
            "sudo",
            "build-essential",
            "git",
            "curl",
            "wget",
            "vim",
            "tmux",
            "htop",
            "ca-certificates",
        ]
    )
    # The Chutes image build installs the SDK as user `chutes` with pip. Give it a chutes-owned
    # venv first on PATH so that pip/python resolve to a clean, isolated environment.
    .run_command("useradd -m -s /bin/bash chutes")
    .run_command(
        "echo 'chutes ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/chutes "
        "&& chmod 0440 /etc/sudoers.d/chutes"
    )
    .run_command("python3 -m venv /opt/venv && chown -R chutes:chutes /opt/venv")
    .with_env(
        "PATH",
        "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    )
    # sshd refuses to start without its privilege-separation directory.
    .run_command("mkdir -p /run/sshd")
)

chute = Chute(
    username="test",
    name="ssh-dev",
    tagline="Confidential SSH dev box (CPU TEE, ubuntu:24.04)",
    readme=(
        "## SSH dev box\n\n"
        "A CPU-only confidential instance you can SSH into to install packages, build, and "
        "run code. Nothing you do inside is visible to the host — it's all inside the TEE."
    ),
    image=image,
    node_selector=NodeSelector(
        compute_type="cpu",
        cpu_cores=4,
        ram_gb=8,
    ),
    tee=True,
    allow_external_egress=True,
)


@chute.job(ssh=True, timeout=8 * 60 * 60)
async def dev(self, **job_data):
    """
    Interactive SSH dev session (up to 8 hours).

    SSH access is configured by the harness from the public key you pass when starting the
    job (`--ssh`); this body simply keeps the instance up so you can log in on port 2202 over the
    attested WireGuard overlay (`chutes ssh <server-id>` / `chutes ssh --job <job-id>`).
    """
    print("SSH dev box is up. Reach it via `chutes ssh <server-id>` (port 2202) over WireGuard.")
    print("You have passwordless sudo and full apt/pip access inside the TEE.")
    await asyncio.Event().wait()
