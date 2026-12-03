"""
"Wrap an arbitrary Docker image" chute — here we take the stock public `nginx` image
(nothing chutes-specific about it), add just enough for the chute harness to run, start nginx
as-is, and expose it through a passthrough cord. The same recipe works for any third-party
server image (ollama, a Go/Rust/Node service, your own app image, ...): build FROM it, give the
Chutes image build a `chutes` user + a python venv to install the SDK into, launch the server in
on_startup, and proxy to it with passthrough cords.

Build + deploy:
    chutes build docker_image_chute:chute --wait
    chutes deploy docker_image_chute:chute

Then call it (subdomain/public API):
    curl https://<chute-subdomain>/hello
"""

import asyncio
import shlex
import socket
import subprocess

from chutes.chute import Chute, NodeSelector
from chutes.image import Image

# The chute runtime serves :8000 (API) and :8001 (logging) and reserves :8002, so the wrapped
# service must use a distinct internal port.
UPSTREAM_PORT = 8080
NGINX_CONF = (
    f"server {{ listen {UPSTREAM_PORT}; "
    "location /hello { default_type application/json; "
    'return 200 \'{"message":"hello from stock nginx, proxied by a chute passthrough '
    "inside a TEE\"}'; } }"
)

image = (
    # A completely standard, public, non-chutes Docker Hub image (debian-based, root by default).
    Image(
        username="test",
        name="nginx-passthrough",
        tag="0.0.11",
        readme="## nginx passthrough image (stock nginx:1.27)",
    )
    .from_base("nginx:1.27-bookworm")
    # The Chutes image build installs the SDK as user `chutes` with pip, so the base just needs a
    # `chutes` user and a clean python venv (first on PATH) for it to install into.
    .run_command("apt-get update")
    .apt_install(["python3", "python3-venv", "procps", "curl"])
    .run_command("useradd -m -s /bin/bash chutes")
    .run_command("python3 -m venv /opt/venv && chown -R chutes:chutes /opt/venv")
    .run_command("chown -R chutes:chutes /var/cache/nginx /var/log/nginx")
    .run_command(
        "sed -i 's#^pid[[:space:]]*/run/nginx.pid;#pid /tmp/nginx.pid;#' "
        "/etc/nginx/nginx.conf"
    )
    .with_env(
        "PATH",
        "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    )
    # Point nginx at our upstream port instead of :80.
    .run_command(
        f"printf '%s\\n' {shlex.quote(NGINX_CONF)} > /etc/nginx/conf.d/default.conf"
    )
)

chute = Chute(
    username="test",
    name="nginx-passthrough",
    tagline="Stock nginx wrapped as a confidential chute",
    readme=(
        "## nginx passthrough\n\n"
        "Demonstrates running an unmodified third-party Docker image (nginx) as a chute: the "
        "harness starts nginx and proxies requests to it via a passthrough cord, all inside a "
        "CPU TEE."
    ),
    image=image,
    node_selector=NodeSelector(
        compute_type="cpu",
        cpu_cores=1,
        ram_gb=2,
    ),
    tee=True,
)


@chute.on_startup()
async def start_nginx(self):
    """Launch the wrapped server (nginx) and wait until it accepts connections."""
    self._nginx = subprocess.Popen(["nginx", "-g", "daemon off;"])
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", UPSTREAM_PORT), timeout=1):
                print(f"nginx is up on :{UPSTREAM_PORT}")
                return
        except OSError:
            await asyncio.sleep(0.5)
    raise RuntimeError(f"nginx did not start listening on :{UPSTREAM_PORT}")


@chute.cord(
    passthrough=True,
    passthrough_port=UPSTREAM_PORT,
    passthrough_path="/hello",
    public_api_path="/hello",
    public_api_method="POST",
    method="POST",
)
async def hello(data):
    # Passthrough cords proxy the request to the upstream server; this body only runs
    # client-side for optional post-processing, so we just return what nginx sent back.
    return data
