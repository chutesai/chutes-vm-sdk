"""A site's program bundle names its website once (a marker distribution in
``website_auth.DEFAULT_PROFILE_GROUP``), so its commands need no ``--profile``; without a marker,
website commands need ``--profile``. Saved state stays bound to the profile it was saved under, and
a ``--profile`` naming another is refused before any request.
"""

from __future__ import annotations

import importlib
import json
import shlex
import time

import httpx
import pytest
import typer
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_trust
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import website_auth as auth
from owner_vm_support import OWNER as VM_OWNER
from owner_vm_support import VM_ID, World
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    JOB_A,
    OWNER,
    REVIEW_A,
    Site,
    attest_fixture,
)
from test_owner_vm_cli import Site as OwnerVmSite

OTHER_ORIGIN = "https://other.example"


@pytest.fixture(autouse=True)
def other_profile(monkeypatch):
    """A second built-in website profile, ``other``, beside the harness's ``vms``: the tests of a
    default that differs from a file's, a state's or a keyring's profile need two."""
    monkeypatch.setitem(auth.SITES, "other", OTHER_ORIGIN)
    monkeypatch.setitem(auth.PUBLISHERS, "other", auth.PUBLISHERS["vms"])



@pytest.fixture
def installed(monkeypatch):
    """``installed("other")``: this environment's site markers name these profiles."""

    def install(*names):
        monkeypatch.setattr(auth, "_installed_profiles", lambda: set(names))

    install()
    return install


def run(*args, **kwargs):
    return CliRunner().invoke(app, list(args), **kwargs)


# --- the default ---------------------------------------------------------------------------------


def test_without_a_marker_there_is_no_default(installed):
    assert auth.default_profile() is None
    assert auth.resolve_profile(None) is None
    assert auth.resolve_profile("other") == "other"
    with pytest.raises(ValueError, match="has no default website"):
        auth.required_profile(None)
    # Every printed command names its profile.
    assert auth.profile_flag("other") == " --profile other"
    assert auth.profile_flag("vms") == " --profile vms"


def test_the_marker_names_the_default_and_printed_commands_omit_only_it(installed):
    installed("other")
    assert auth.default_profile() == "other"
    assert auth.resolve_profile(None) == auth.required_profile(None) == "other"
    # --profile still chooses another built-in profile, and only a built-in one.
    assert auth.resolve_profile("vms") == "vms"
    with pytest.raises(ValueError, match="Unknown profile"):
        auth.resolve_profile("production")
    assert auth.profile_flag("other") == ""
    assert auth.profile_flag("vms") == " --profile vms"
    claim = owner_trust.SAVE_CLAIM.format(
        job_id=JOB_A, profile_flag=owner_trust._flag("other"), path="/t/j.json"
    )
    assert claim.endswith(f"Connect with: chutes connect --job {JOB_A} --trust-file /t/j.json")


@pytest.mark.parametrize("names", [("other", "vms"), ("production",)])
def test_two_markers_or_an_unknown_one_refuse(installed, names):
    installed(*names)
    with pytest.raises(ValueError, match="more than one default website, or an unknown one"):
        auth.default_profile()
    # A command refuses (exit 2) before any request; an explicit --profile still works.
    assert auth.resolve_profile("other") == "other"
    outcome = run("auth", "login", "--pairing", "--no-browser")
    assert outcome.exit_code == 2 and "Install the program client again" in outcome.output
    # The printed commands then name every profile.
    assert auth.profile_flag("other") == " --profile other"


def test_the_marker_is_an_installed_distributions_entry_point(tmp_path, monkeypatch):
    """What the site bundle installs: a distribution with only metadata and one entry point in the
    group, named for the profile. importlib.metadata finds it on the environment's path."""
    info = tmp_path / "chutes_site_vms-1.0.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: chutes-site-vms\nVersion: 1.0.0\n")
    (info / "entry_points.txt").write_text(
        f"[{auth.DEFAULT_PROFILE_GROUP}]\nvms = chutes.entrypoint.website_auth\n"
    )
    assert auth._installed_profiles() == set()
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    assert auth._installed_profiles() == {"vms"}
    assert auth.default_profile() == "vms"


# --- pairing and trust save ------------------------------------------------------------------------


def _pairing(monkeypatch, origin):
    calls, saved = [], []
    responses = [
        {
            "user_code": "ABCD-EFGH",
            "device_code": "d" * 43,
            "verification_uri": origin + "/compute/connect/approve/?code=ABCD-EFGH",
            "expires_in": 60,
        },
        {
            "status": "approved",
            "scope": "connect:owned-compute",
            "access_token": "cwc_" + "t" * 43,
            "expires_at": time.time() + 60,
            "username": "owner",
            "owner_id": "owner",
        },
    ]
    monkeypatch.setattr(auth, "_request", lambda *args: (calls.append(args), responses.pop(0))[1])
    monkeypatch.setattr(auth, "_save", lambda *args: saved.append(args))
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)
    return calls, saved


def test_login_without_profile_pairs_the_installations_site(installed, monkeypatch):
    installed("other")
    calls, saved = _pairing(monkeypatch, OTHER_ORIGIN)
    outcome = run("auth", "login", "--pairing", "--no-browser")
    assert outcome.exit_code == 0, outcome.output
    assert [call[0] for call in calls] == ["other", "other"]
    assert saved[0][0] == "other" and saved[0][1]["profile"] == "other"
    assert f"{OTHER_ORIGIN}/compute/connect/approve/?code=ABCD-EFGH" in outcome.output


def test_login_with_profile_overrides_the_default(installed, monkeypatch):
    installed("other")
    calls, saved = _pairing(monkeypatch, auth.SITES["vms"])
    outcome = run("auth", "login", "--pairing", "--profile", "vms", "--no-browser")
    assert outcome.exit_code == 0, outcome.output
    assert [call[0] for call in calls] == ["vms", "vms"]
    assert saved[0][0] == "vms"


def test_login_without_a_default_names_the_choice_and_asks_nothing(installed, monkeypatch):
    calls, saved = _pairing(monkeypatch, OTHER_ORIGIN)
    outcome = run("auth", "login", "--pairing", "--no-browser")
    assert outcome.exit_code == 2
    assert auth.NO_PROFILE in " ".join(outcome.output.split())
    assert calls == [] and saved == []


def test_logout_without_profile_revokes_the_defaults_pairing(installed, monkeypatch, tmp_path):
    installed("other")
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    for name in ("other", "vms"):
        auth._save(
            name,
            {"profile": name, "access_token": "cwc_" + "t" * 43, "expires_at": time.time() + 600,
             "username": "owner", "owner_id": "owner"},
        )
    calls = []
    monkeypatch.setattr(auth, "_request", lambda *args: calls.append(args[:2]) or {})
    outcome = run("auth", "logout")
    assert outcome.exit_code == 0, outcome.output
    assert calls == [("other", "logout")]
    assert not auth._profile_path("other").exists() and auth._profile_path("vms").exists()


def test_an_ended_session_names_login_without_the_default_profile(installed, monkeypatch, tmp_path):
    installed("other")
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    with pytest.raises(auth.SessionMissing, match=r"Run vms auth login\.$"):
        auth._load("other")
    path = auth._profile_path("other")
    path.write_text('{"profile": "other"}')
    path.chmod(0o600)
    with pytest.raises(ValueError, match=r"Run vms auth login\.$"):
        auth._load("other")
    path.rename(auth._profile_path("vms"))
    with pytest.raises(ValueError, match="Run vms auth login --profile vms"):
        auth._load("vms")


@pytest.mark.parametrize(
    "marker,arguments,expected",
    [
        (("other",), [], "other"),
        (("other",), ["--profile", "vms"], "vms"),
        ((), ["--profile", "other"], "other"),
    ],
)
def test_trust_save_uses_the_default_or_the_named_profile(
    installed, monkeypatch, marker, arguments, expected
):
    installed(*marker)
    saved = []
    monkeypatch.setattr(
        owner_trust, "ensure_saved", lambda *args, **kwargs: saved.append(args) or (None, False)
    )
    monkeypatch.setattr(owner_trust, "saved_result", lambda trust, existed: {"kind": "trust_file"})
    outcome = run("trust", "save", "--review", REVIEW_A, *arguments)
    assert outcome.exit_code == 0, outcome.output
    assert saved == [(expected, REVIEW_A)]


def test_trust_save_without_a_default_names_the_choice(installed, monkeypatch):
    saved = []
    monkeypatch.setattr(owner_trust, "ensure_saved", lambda *args: saved.append(args))
    outcome = run("trust", "save", "--review", REVIEW_A)
    assert outcome.exit_code == 2 and auth.NO_PROFILE in " ".join(outcome.output.split())
    assert saved == []


# --- the volume and image commands ---------------------------------------------------------------


def test_container_volume_commands_use_the_default(installed, monkeypatch):
    from chutes.entrypoint import volume_broker

    seen = []
    monkeypatch.setattr(
        volume_broker, "list_volumes", lambda profile: seen.append(profile) or {"enabled": True, "items": []}
    )
    outcome = run("volume", "list")
    assert outcome.exit_code == 2 and auth.NO_PROFILE in " ".join(outcome.output.split())
    installed("other")
    assert run("volume", "list").exit_code == 0
    assert run("volume", "list", "--profile", "vms").exit_code == 0
    assert seen == ["other", "vms"]


def test_vm_volume_commands_use_the_default(installed, monkeypatch, tmp_path):
    from chutes.entrypoint import owner_vm_volume_broker

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    seen = []
    monkeypatch.setattr(
        owner_vm_volume_broker,
        "list_volumes",
        lambda profile: seen.append(profile) or {"enabled": True, "items": []},
    )
    outcome = run("vm", "volume", "list")
    assert outcome.exit_code == 2 and auth.NO_PROFILE in " ".join(outcome.output.split())
    installed("other")
    outcome = run("vm", "volume", "list")
    assert outcome.exit_code == 0, outcome.output
    assert seen == ["other"]


def test_vm_image_commands_use_the_default_and_the_chutes_api_without_one(installed, monkeypatch):
    from chutes.entrypoint import owner_vm_image

    seen = []
    monkeypatch.setattr(owner_vm_image, "list_images", lambda profile: seen.append(profile) or [])
    assert run("vm", "image", "list").exit_code == 0
    installed("other")
    assert run("vm", "image", "list").exit_code == 0
    assert run("vm", "image", "list", "--profile", "vms").exit_code == 0
    assert seen == [None, "other", "vms"]


def test_a_keyring_of_another_profile_is_refused_before_anything_is_written(monkeypatch):
    from chutes.entrypoint import owner_vm_volumes as vol

    content = {"owner": OWNER, "volumes": [{"volume_id": "v", "origin": OTHER_ORIGIN}]}
    monkeypatch.setattr(vol, "decrypt_keyring", lambda raw, passphrase: content)

    def written():
        raise AssertionError("nothing is written for a keyring of another profile")

    monkeypatch.setattr(vol, "ensure_volume_dir", written)
    with pytest.raises(vol.VolumeRefusal) as refused:
        vol.key_restore(b"raw", "passphrase", profile="vms")
    assert refused.value.code == "backup_other_profile"
    assert "of --profile other, not --profile vms" in refused.value.text


# --- chutes connect and chutes ssh -----------------------------------------------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


def _connect(site, command, *extra):
    site.write_trust()
    return CliRunner().invoke(
        site.app, [command, "--job", JOB_A, "--trust-file", str(site.trust_path), *extra]
    )


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_connect_and_ssh_without_profile_use_the_default_end_to_end(installed, site, command):
    """The harness's website is vms: with its marker the commands need no --profile and run
    the whole website path (the trust file's checks, the statement check, the key push)."""
    installed("vms")
    outcome = _connect(site, command)
    assert outcome.exit_code == 0, outcome.output
    assert "Environment: vms" in outcome.output
    assert "Verified and connected." in outcome.output
    assert site.operations()[0] == "connect"


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_trust_file_of_another_profile_is_refused_under_the_default(installed, site, command):
    """An installation defaulting to ``other``, with a vms trust file: refused before any
    request, and the refusal names the file's own profile."""
    installed("other")
    outcome = _connect(site, command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith("Trust file refused (trust_file_other_profile): ")
    assert "Connect with --profile vms" in " ".join(outcome.output.split())
    assert site.operations() == [] and site.requests == []


def test_the_rerun_hint_omits_only_the_default_profile(installed, site):
    installed("vms")
    site.guest = lambda request: (
        httpx.Response(200, json={**site.status_body(), "ssh_host_keys": []})
        if request.url.path in ("/provision/status", "/provision")
        else site.default_guest(request)
    )
    outcome = _connect(site, "connect")
    assert outcome.exit_code == 0, outcome.output
    command = shlex.join(["chutes", "ssh", "--job", JOB_A, "--trust-file", str(site.trust_path)])
    assert f"rerun {command} after the job listener starts" in " ".join(outcome.output.split())


def _without_website(monkeypatch):
    """The first step without a website (the Chutes API or ``--host``), stubbed (exit 7); the
    website is never asked."""
    from chutes.entrypoint import confidential

    def first_step():
        raise typer.Exit(7)

    monkeypatch.setattr(confidential, "_require_verifier", first_step)

    def website(*args, **kwargs):
        raise AssertionError("a connection without a website never asks the website")

    monkeypatch.setattr(auth, "_request", website)


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_without_a_marker_connect_and_ssh_use_the_chutes_api(installed, monkeypatch, command):
    _without_website(monkeypatch)
    assert run(command, "--job", JOB_A).exit_code == 7


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize(
    "override",
    [["--host", "203.0.113.10", "--provision-token", "t"], ["server-1"]],
    ids=["host", "instance"],
)
def test_a_host_or_instance_argument_skips_the_default_website(
    installed, monkeypatch, command, override
):
    installed("other")
    _without_website(monkeypatch)
    assert run(command, *override).exit_code == 7


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_with_a_marker_a_job_goes_through_the_default_website(
    installed, monkeypatch, tmp_path, command
):
    installed("other")
    _without_website(monkeypatch)
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "trust"))
    outcome = run(command, "--job", JOB_A)
    # Through the website: the other profile's pairing is read first (none here).
    assert outcome.exit_code == 3, outcome.output
    assert "No such file" in outcome.output or "session ended" in outcome.output


# --- owner VMs: the state names the profile ----------------------------------------------------------


@pytest.fixture
def owner_vm(tmp_path, monkeypatch):
    """An owner VM whose state on this computer was saved under vms (``World``)."""
    world = World(tmp_path / "w", monkeypatch, backend="bare-metal", tee="tdx")
    site = OwnerVmSite(world, monkeypatch, tmp_path / "s")
    yield site
    world.close()


OWNER_VERBS = [
    ["vm", "stop", VM_ID],
    ["vm", "start", VM_ID],
    ["vm", "delete", VM_ID],
    ["vm", "unlock", VM_ID],
    ["vm", "connect", VM_ID],
    ["vm", "key-backup", VM_ID, "--status"],
    ["vm", "boot-update", VM_ID, "--yes"],
]


@pytest.mark.parametrize("verb", OWNER_VERBS, ids=lambda verb: verb[1])
def test_an_owner_verb_refuses_a_profile_other_than_its_states(installed, owner_vm, verb):
    installed("other")
    assert st.load(VM_ID)["profile"] == "vms"
    outcome = run(*verb, "--profile", "other")
    assert outcome.exit_code == 2, outcome.output
    text = " ".join(outcome.output.split())
    assert "Owner VM state refused (state_other_profile)" in text
    assert "saved under --profile vms, not --profile other" in text
    assert owner_vm.requests == [] and st.exists(VM_ID)


@pytest.mark.parametrize("arguments", [[], ["--profile", "vms"]], ids=["state", "same"])
def test_owner_stop_and_start_follow_the_state_whatever_the_default(installed, owner_vm, arguments):
    installed("other")
    assert run("vm", "stop", VM_ID, *arguments).exit_code == 0
    assert run("vm", "start", VM_ID, *arguments).exit_code == 0
    assert [body for _, body in owner_vm.requests] == [
        {"op": "stop", "vm_id": VM_ID},
        {"op": "start", "vm_id": VM_ID},
    ]


def test_a_vm_verb_without_owner_state_and_a_profile_acts_on_that_website(monkeypatch, tmp_path):
    """Without owner state a --profile names the website of the VM: vm stop and rm act through it,
    never through the Chutes API."""
    from chutes.entrypoint import owner_vm as ovm
    from chutes.entrypoint import vm

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    calls, website = [], []
    monkeypatch.setattr(vm, "request", lambda *args, **kwargs: calls.append(args) or {})
    monkeypatch.setattr(
        auth,
        "owner_vm_request",
        lambda profile, op, body: website.append((profile, op))
        or {"schema": ovm.VM_SCHEMA, "vm_id": body["vm_id"], "state": "deleting"},
    )
    other = "12345678-1234-4234-8234-123456789abc"
    for arguments in (["stop"], ["delete", "--yes"]):
        outcome = run("vm", *arguments, other, "--profile", "other")
        assert outcome.exit_code == 0, outcome.output
    assert calls == [] and website == [("other", "stop"), ("other", "delete"), ("other", "status")]


def test_a_key_backup_of_another_profile_is_refused_before_anything_is_written(
    owner_vm, tmp_path, monkeypatch
):
    from chutes.entrypoint import owner_vm as ovm

    st.update(VM_ID, lambda value: value.update(backup={
        "exported_at": None, "verified_at": None, "file_sha256": None, "header_sha256": None,
        "generation_floor": None, "launch_generation": None}))
    out = tmp_path / "vm.backup"
    passphrase = "a long passphrase\n"
    outcome = run("vm", "key-backup", VM_ID, "--out", str(out), input=passphrase * 2)
    assert outcome.exit_code == 0, outcome.output
    before = st.load(VM_ID)

    def merged(*args, **kwargs):
        raise AssertionError("nothing is merged for a backup of another profile")

    monkeypatch.setattr(ovm.st, "restore_merge", merged)
    outcome = run("vm", "key-restore", str(out), "--profile", "other", input=passphrase)
    assert outcome.exit_code == 2, outcome.output
    assert "state_other_profile" in outcome.output
    assert st.load(VM_ID) == before and owner_vm.requests == []


def test_owner_verbs_accept_profile_in_their_help():
    for verb in ("unlock", "start", "stop", "delete", "key-backup", "key-restore", "boot-update"):
        outcome = run("vm", verb, "--help")
        assert outcome.exit_code == 0 and "--profile" in outcome.output, verb
    outcome = run("vm", "volume", "key-restore", "--help")
    assert outcome.exit_code == 0 and "--profile" in outcome.output


def test_the_owner_vm_support_owner_is_the_states(owner_vm):
    """The owner-VM harness saved its state under vms for its own owner (a guard on the
    fixtures the refusals above rely on)."""
    state = st.load(VM_ID)
    assert (state["profile"], state["owner"]) == ("vms", VM_OWNER)


# --- chutes vm inspect: an owner VM is read through its state's website ---------------------------


def test_inspect_reads_an_owner_vm_through_its_states_website(installed, owner_vm, monkeypatch):
    from chutes.entrypoint import vm

    installed("other")
    monkeypatch.setattr(vm, "request", lambda *args, **kwargs: pytest.fail("no Chutes API read"))
    outcome = run("vm", "inspect", VM_ID)
    assert outcome.exit_code == 0, outcome.output
    assert owner_vm.requests == [("owner-vm", {"op": "status", "vm_id": VM_ID})]
    assert '"state": "running"' in outcome.output
    outcome = run("vm", "inspect", VM_ID, "--profile", "other")
    assert outcome.exit_code == 2 and "state_other_profile" in outcome.output
    assert len(owner_vm.requests) == 1


def test_stop_start_and_delete_without_owner_state_use_the_default_website(installed, monkeypatch, tmp_path):
    """A VM that unlocks over SSH (or whose keys another computer holds) has no owner state here:
    its Stop, Start and Delete are the website's, never the Chutes API's."""
    from chutes.entrypoint import owner_vm as ovm
    from chutes.entrypoint import vm

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    other = "12345678-1234-4234-8234-123456789abc"
    states = {"stop": "stopping", "start": "starting", "delete": "deleting", "status": "deleting"}
    website = []
    monkeypatch.setattr(
        auth,
        "owner_vm_request",
        lambda profile, op, body: website.append((profile, op, body))
        or {"schema": ovm.VM_SCHEMA, "vm_id": body["vm_id"], "state": states[op]},
    )
    monkeypatch.setattr(vm, "request", lambda *args, **kwargs: pytest.fail("no Chutes API call"))
    installed("other")
    outcome = run("vm", "stop", other, "--json")
    assert outcome.exit_code == 0, outcome.output
    assert json.loads(outcome.stdout)["state"] == "stopping"
    assert run("vm", "start", other).exit_code == 0
    outcome = run("vm", "delete", other, "--json")
    assert outcome.exit_code != 0 and website[-1][1] == "start"  # Delete asks for --yes first
    outcome = run("vm", "rm", other, "--yes", "--json")
    assert outcome.exit_code == 0, outcome.output
    assert json.loads(outcome.stdout)["state"] == "deleting"
    assert [op for _, op, _ in website] == ["stop", "start", "delete", "status"]
    assert all(profile == "other" and body == {"vm_id": other} for profile, _, body in website)
    outcome = run("vm", "stop", "not-a-uuid", "--json")
    assert outcome.exit_code != 0 and "vm_id_invalid" in outcome.output


def test_inspect_without_owner_state_uses_the_default_website_else_the_chutes_api(
    installed, monkeypatch, tmp_path
):
    from chutes.entrypoint import owner_vm as ovm
    from chutes.entrypoint import vm

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    other = "12345678-1234-4234-8234-123456789abc"
    website, api = [], []
    monkeypatch.setattr(
        auth,
        "owner_vm_request",
        lambda profile, op, body: website.append((profile, op, body))
        or {"schema": ovm.VM_SCHEMA, "vm_id": body["vm_id"], "state": "stopped"},
    )
    monkeypatch.setattr(vm, "request", lambda method, path, payload=None: api.append(path) or {})
    assert run("vm", "inspect", other).exit_code == 0
    assert api == [f"/vm/workloads/{other}"] and website == []
    installed("other")
    outcome = run("vm", "inspect", other)
    assert outcome.exit_code == 0, outcome.output
    assert website == [("other", "status", {"vm_id": other})] and '"state": "stopped"' in outcome.output
    assert api == [f"/vm/workloads/{other}"]
