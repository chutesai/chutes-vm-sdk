"""
JupyterLab "dev box" chute — a confidential (CPU TEE) instance that runs an arbitrary server
(JupyterLab on :8888) you reach with `chutes connect` (attested WireGuard), with NO chutes SDK
cord involved. This is the "wrap any server / rent a private box in a TEE" pattern, the same idea
as ssh_dev_chute.py but for an interactive web app instead of SSH.

How it works:
  * The job declares the port(s) it serves (`Port(name="jupyter", port=8888, proto="http")`); they
    are opened on the confidential VM.
  * The job body just launches JupyterLab and stays up — no `@chute.cord`, no invocation protocol.
  * You reach it with `chutes connect <server-id>` (or `--job <job-id>`), which verifies the TEE
    quote itself, brings up a userspace WireGuard tunnel to the attested instance, and then you
    open `http://<overlay-ip>:8888` in your browser. All traffic rides the attested overlay (there
    is no per-port forwarding), so the host sees only encrypted traffic.

Build + deploy:
    chutes build jupyter_chute:chute --public --wait
    chutes deploy jupyter_chute:chute

Start the job (launches a confidential VM running JupyterLab; ssh=True also gives you SSH on 2202):
    chutes jobs run <chute-id> notebook

Find where it landed (poll until it shows a server_id):
    chutes jobs get <job-id>

Tunnel in over the attested WireGuard overlay and open it (the host routes only encrypted packets):
    chutes connect <server-id>              # attests the TEE, then brings up the WireGuard tunnel
    chutes connect --job <job-id>           # equivalent: resolves the server from the job
    # then browse to http://<overlay-ip>:8888   (overlay IP is printed by `chutes connect`)
"""

import asyncio
import secrets

from chutes.chute import Chute, NodeSelector
from chutes.chute.job import Port
from chutes.image import Image

try:
    from chutes.entrypoint.owner_secrets import publish_owner_secret
except ImportError:  # the image's SDK has no owner_secrets module
    publish_owner_secret = None

image = (
    Image(
        username="test",
        name="jupyter-dev",
        tag="0.0.2",
        readme="## JupyterLab dev box (ubuntu:24.04, CPU TEE)",
    )
    .from_base("ubuntu:24.04")
    # ubuntu:24.04 is root by default, so apt needs no user switch.
    .run_command("apt-get update")
    .apt_install(
        [
            "python3",
            "python3-venv",
            "openssh-server",
            "curl",
            "ca-certificates",
            "build-essential",
            "git",
        ]
    )
    # The Chutes image build installs the SDK as user `chutes` into the first venv on PATH. Keep
    # JupyterLab in its own venv (/opt/jupyter) so its dependencies never collide with the SDK's.
    .run_command("useradd -m -s /bin/bash chutes")
    .run_command("python3 -m venv /opt/venv && chown -R chutes:chutes /opt/venv")
    .with_env(
        "PATH",
        "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    )
    .run_command(
        "python3 -m venv /opt/jupyter && /opt/jupyter/bin/pip install --no-cache-dir jupyterlab"
    )
    # sshd refuses to start without its privilege-separation directory (ssh=True fallback access).
    .run_command("mkdir -p /run/sshd")
)

chute = Chute(
    username="test",
    name="jupyter-dev",
    tagline="Confidential JupyterLab dev box (CPU TEE)",
    readme=(
        "## JupyterLab in a TEE\n\n"
        "Runs JupyterLab on :8888 inside a CPU-only confidential VM. Reach it over `chutes "
        "connect` (attested WireGuard) and browse to the overlay IP — the host sees only encrypted "
        "traffic. No SDK cord is involved; the job just opens a port."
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


@chute.job(
    ports=[Port(name="jupyter", port=8888, proto="http")],
    ssh=True,
    timeout=8 * 60 * 60,
)
async def notebook(self, **job_data):
    """
    Launch JupyterLab (up to 8h) on :8888. Reach it with `chutes connect`.

    The tunnel gates reachability; the per-launch token gates the notebook. `chutes connect`
    verifies the TEE quote before it brings up the tunnel, and the host sees only encrypted
    traffic. `chutes connect` prints the token it fetched over the attested channel; when that
    channel is unavailable, the job prints the token to its log instead.
    ssh=True also runs SSH on 2202 (reach it via `chutes ssh <server-id>`).
    """
    token = secrets.token_urlsafe(32)
    proc = await asyncio.create_subprocess_exec(
        "/opt/jupyter/bin/jupyter",
        "lab",
        "--ip=0.0.0.0",
        "--port=8888",
        "--no-browser",
        "--allow-root",
        f"--ServerApp.token={token}",
        "--ServerApp.password=",
        "--ServerApp.allow_origin=*",
        "--ServerApp.allow_remote_access=True",
    )
    if publish_owner_secret is None or not publish_owner_secret("jupyter_token", token):
        print(
            "WARNING: owner-secrets channel unavailable; "
            f"read the JupyterLab token from these job logs: {token}"
        )
    print(
        "JupyterLab is up on :8888 — reach it via `chutes connect <id>` then "
        "http://<overlay-ip>:8888/?token=<jupyter_token printed by chutes connect>"
    )
    await proc.wait()
