"""``chutes connect --no-key-push`` (for Chutes' SSH gateway): it reads the attested host keys,
never posts ``/provision``, and refuses before the tunnel a job that holds no key. End to end with
the website, verifier and guest stubbed."""

import shlex

import pytest

from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    Site,
    attest_fixture,
)
from test_connect_profile_ssh_key import PEER, PUSH, STATUS, Guest, _ssh_line

OWNER_SECRETS = ("GET", "/provision/owner-secrets")


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


def test_a_job_holding_a_key_connects_and_no_key_is_pushed(site, tmp_path):
    guest = Guest(site, provisioned=True)
    outcome = site.run("connect", "--no-key-push")
    assert outcome.exit_code == 0, outcome.output
    assert guest.pushed == [] and PUSH not in site.requests
    assert site.requests[:3] == [STATUS, STATUS, PEER]
    # The attested host keys are pinned; no profile key is made or named.
    assert (tmp_path / "chutes0.known_hosts").read_text() == "[10.66.0.1]:2202 ssh-ed25519 AAAAPinned\n"
    assert not (site.home / ".chutes" / "profiles" / "vms.ssh-ed25519").exists()
    assert "-i" not in shlex.split(_ssh_line(outcome))


def test_a_job_holding_no_key_is_refused_before_the_tunnel(site, tmp_path):
    guest = Guest(site, provisioned=False)
    outcome = site.run("connect", "--no-key-push")
    assert outcome.exit_code == 1, outcome.output
    assert "This job holds no SSH key" in " ".join(outcome.output.split())
    assert guest.pushed == [] and PUSH not in site.requests and PEER not in site.requests
    assert not (tmp_path / "chutes0.known_hosts").exists()


def test_without_the_flag_connect_still_pushes_the_profile_key(site):
    guest = Guest(site, provisioned=False)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert len(guest.pushed) == 1 and PUSH in site.requests


def test_no_key_push_never_reads_the_owners_secrets(site):
    """The gateway connects for the owner and needs none of the workload's owner secrets:
    ``/provision/owner-secrets`` is not asked under ``--no-key-push``."""
    Guest(site, provisioned=True)
    outcome = site.run("connect", "--no-key-push")
    assert outcome.exit_code == 0, outcome.output
    assert OWNER_SECRETS not in site.requests


def test_without_the_flag_connect_still_reads_the_owners_secrets(site):
    Guest(site, provisioned=True)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert OWNER_SECRETS in site.requests
