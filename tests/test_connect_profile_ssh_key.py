"""`chutes connect --job J --profile vms --trust-file F` adds the profile's own SSH key to the
job's SSH listener, as `chutes ssh --profile` does, and its SSH line names that key (its path only,
never key material). End to end with the website, the hardware verifier and the guest stubbed."""

import json
import os
import shlex

import httpx
import pytest

from chutes.entrypoint import confidential as c
from chutes.entrypoint import vms_tunnel
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    JOB_A,
    Site,
    attest_fixture,
)

ROOTED = pytest.mark.skipif(
    "not __import__('chutes.entrypoint.runtime_statement_check', fromlist=['x'])"
    ".attest_reads_container_root()",
    reason="needs chutes-attest with workload.container_root; a skip is no evidence",
)
STATUS = ("GET", "/provision/status")
PUSH = ("POST", "/provision")
PEER = ("POST", "/wg/peer")
REFUSAL = {"detail": "provisioning write failed: custody policy pins the owner access key"}


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


class Guest:
    """The job's chutes-provision: one-shot, provisioned only once a key is pushed (a job with no
    deployment key), unless ``provisioned``; ``refuse`` answers /provision with a 500."""

    def __init__(self, site, *, provisioned=False, refuse=False, host_keys=True):
        self.site, self.provisioned = site, provisioned
        self.refuse, self.host_keys = refuse, host_keys
        self.pushed, self.authorizations = [], []
        site.guest = self

    def status(self):
        body = self.site.status_body(provisioned=self.provisioned)
        if not self.host_keys:
            body["ssh_host_keys"] = []
        return body

    def __call__(self, request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=self.status())
        if request.url.path == "/provision":
            self.pushed.append(json.loads(request.content))
            self.authorizations.append(request.headers.get("authorization"))
            if self.refuse:
                return httpx.Response(500, json=REFUSAL)
            self.provisioned = True
            return httpx.Response(200, json=self.status())
        return self.site.default_guest(request)


def _rooted(site):
    site.trust["workload"]["container_root"] = True
    site.expectations["container_root"] = True
    site.evidence_options = {"mutate": lambda value: value["workload"].update(container_root=True)}


def _profile_key(site):
    """The profile's key, as `chutes ssh --profile` reads it (created on first use)."""
    return site.auth.profile_ssh_identity("vms")


def _ssh_line(outcome):
    (line,) = [line for line in outcome.output.splitlines() if line.startswith("SSH: ")]
    return line[len("SSH: "):]


def _no_key_material(site, outcome):
    public, path = _profile_key(site)
    with open(path, "rb") as stream:
        private = stream.read().decode()
    body = public.split()[1]
    assert body not in outcome.output and body not in outcome.stderr
    assert "PRIVATE KEY" not in outcome.output
    assert not any(line in outcome.output for line in private.splitlines()[1:-1])


@pytest.mark.parametrize(
    "login", ["chutes", pytest.param("root", marks=ROOTED)], ids=["locked-down", "container-root"]
)
def test_connect_adds_the_profile_key_and_the_ssh_line_names_it(site, tmp_path, login):
    """A job with no deployment key: the guest is not provisioned until Connect pushes."""
    if login == "root":
        _rooted(site)
    guest = Guest(site)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    public, key_path = _profile_key(site)
    assert key_path == str(site.home / ".chutes" / "profiles" / "vms.ssh-ed25519")
    # The same push as `chutes ssh`: the profile's public key under the discovery's token.
    assert guest.pushed == [{"ssh_authorized_key": public}]
    assert guest.authorizations == [f"Bearer {site.discovery['provision_token']}"]
    # The key push (its status read first) comes before the tunnel, whose placement-checked status
    # read still precedes /wg/peer.
    assert site.requests[:4] == [STATUS, PUSH, STATUS, PEER]
    known_hosts = tmp_path / "chutes0.known_hosts"
    assert known_hosts.read_text() == "[10.66.0.1]:2202 ssh-ed25519 AAAAPinned\n"
    # Through the client's tunnel in user space: ssh runs vms-tunnel with the connection's file.
    proxy = vms_tunnel.proxy_command(os.environ[vms_tunnel.HELPER_ENV], tmp_path / "chutes0.tunnel.json", "10.66.0.1", 2202)
    assert shlex.split(_ssh_line(outcome)) == [
        "ssh", "-i", key_path, "-o", "IdentitiesOnly=yes", "-p", "2202",
        "-o", f"UserKnownHostsFile={known_hosts}", "-o", "StrictHostKeyChecking=yes",
        "-o", f"ProxyCommand={proxy}", "-o", "ControlPath=none",
        f"{login}@10.66.0.1",
    ]
    assert (check.ROOT_LINE in outcome.output.splitlines()) is (login == "root")
    assert "already provisioned" not in outcome.output
    _no_key_material(site, outcome)


def test_connect_and_ssh_add_the_same_profile_key(site, monkeypatch):
    argvs = []

    def run(argv, *args, **kwargs):
        argvs.append(list(argv))
        return type("Completed", (), {"returncode": 0})()

    monkeypatch.setattr(site.c.subprocess, "run", run)
    connected = Guest(site)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    hinted = shlex.split(_ssh_line(outcome))
    sshed = Guest(site)  # a second job like the first
    outcome = site.run("ssh")
    assert outcome.exit_code == 0, outcome.output
    assert connected.pushed == sshed.pushed == [{"ssh_authorized_key": _profile_key(site)[0]}]
    (argv,) = argvs
    assert argv[argv.index("-i") + 1] == hinted[hinted.index("-i") + 1] == _profile_key(site)[1]
    assert "IdentitiesOnly=yes" in argv and "IdentitiesOnly=yes" in hinted


@pytest.mark.parametrize("details", [False, True])
def test_a_job_that_already_holds_a_key_keeps_it(site, details):
    """One-shot: a job provisioned before (by this profile's earlier connect or ssh, or a
    deployment key) gets no push; only --details repeats `chutes ssh`'s note about it."""
    guest = Guest(site, provisioned=True)
    outcome = site.run("connect", *(["--details"] if details else []))
    assert outcome.exit_code == 0, outcome.output
    assert guest.pushed == []
    assert site.requests[:3] == [STATUS, STATUS, PEER]
    assert ("already provisioned (one-shot)" in outcome.output) is details
    hint = shlex.split(_ssh_line(outcome))
    assert hint[:5] == ["ssh", "-i", _profile_key(site)[1], "-o", "IdentitiesOnly=yes"]


def test_a_refused_key_keeps_the_tunnel_and_the_ssh_line_says_why(site, tmp_path):
    guest = Guest(site, refuse=True)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert guest.pushed == [{"ssh_authorized_key": _profile_key(site)[0]}]
    assert "Verified and connected." in outcome.output and PEER in site.requests
    # The custody pin's own sentence, naming the key this client pushed by fingerprint.
    from chutes.entrypoint import volume_approval as va

    key = va.fingerprint(va.canonical_ssh_key(_profile_key(site)[0])[0])
    assert _ssh_line(outcome) == (
        "(the job did not accept this profile's SSH key: "
        + c.CUSTODY_PINNED_TEXT.format(key=key)
        + ")"
    )
    assert not (tmp_path / "chutes0.known_hosts").exists()
    _no_key_material(site, outcome)


@pytest.mark.parametrize("where", ["status", "provision-answer"])
def test_a_placement_mismatch_at_the_key_push_refuses_before_the_tunnel(site, where):
    """As for `chutes ssh`, the push's tokened status read and the /provision answer must name the
    verified statement's placement: another placement exits 1 before any key (status) or before
    the tunnel (answer)."""
    other = site.a.sibling("B", config_id="cfg-B")
    guest = Guest(site)
    if where == "status":
        site.status = other
    else:
        guest.status = lambda: site.status_body(other) if guest.pushed else site.status_body(
            provisioned=False
        )
    outcome = site.run("connect")
    assert outcome.exit_code == 10, outcome.output
    assert site.c.PLACEMENT_MISMATCH in " ".join(outcome.output.split())
    assert site.requests == ([STATUS] if where == "status" else [STATUS, PUSH])
    assert "Verified and connected." not in outcome.output and "SSH: " not in outcome.output


def test_a_job_without_an_ssh_listener_gets_no_key(site):
    site.discovery["ssh_port"] = None
    guest = Guest(site)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert guest.pushed == [] and site.requests[:2] == [STATUS, PEER]
    assert _ssh_line(outcome) == "(no SSH listener is exposed by this workload; use its job ports)"
    assert not (site.home / ".chutes" / "profiles" / "vms.ssh-ed25519").exists()


def test_host_keys_not_ready_names_the_exact_chutes_ssh_command(site):
    guest = Guest(site, host_keys=False)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert guest.pushed == [{"ssh_authorized_key": _profile_key(site)[0]}]
    command = shlex.join(
        ["chutes", "ssh", "--job", JOB_A, "--profile", "vms",
         "--trust-file", str(site.trust_path)]
    )
    assert _ssh_line(outcome) == (
        f"(SSH host keys are not ready; rerun {command} after the job listener starts)"
    )


def test_a_provision_refusal_other_than_the_custody_pin_is_relayed():
    assert c.provision_refusal_text(500, '{"detail":"disk full"}', "ssh-ed25519 AAAA x") == (
        'provisioning failed (500): {"detail":"disk full"}'
    )
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from chutes.entrypoint import volume_approval as va

    line = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    pinned = json.dumps(REFUSAL)
    text = c.provision_refusal_text(500, pinned, line + " comment")
    assert text == (
        "This container's volume opens a shell only for SSH keys you approved before it started. "
        "Deploy again after chutes volume approve VOLUME --review REVIEW_ID --ssh-key "
        + va.fingerprint(line) + "."
    )
    assert line.split()[1] not in text
    assert c.provision_refusal_text(500, pinned, None).endswith("--ssh-key YOUR_KEY.pub.")
