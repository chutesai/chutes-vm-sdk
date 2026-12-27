"""``chutes trust save`` for an owner-VM review and the ``chutes vm`` owner verbs, with the
website's operations faked behind the client's real website requests; ``connect``, ``stop`` and
``delete`` act as BYOVM verbs for VMs without owner state."""

from __future__ import annotations

import copy
import hashlib
import json
import time
import uuid

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_trust
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_shared
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import website_auth as auth
from owner_vm_support import OWNER, REVIEW, SSH_KEY, TOKEN, VM_ID, FakeMaster, FakeSsh, World
from runtime_statement_support import FakeResponse, fake_session
from test_owner_vm_gpu import gpus


class Site:
    """The website's trust, trust-saved and owner-vm operations."""

    def __init__(self, world, monkeypatch, tmp_path):
        self.world = world
        monkeypatch.setenv("CHUTES_TRUST_DIR", str(tmp_path / "trust"))
        auth._save("vms", {"profile": "vms", "access_token": TOKEN,
                                   "expires_at": time.time() + 600, "username": "owner", "owner_id": OWNER})
        self.record = {
            "schema": ovm.TRUST_RECORD_SCHEMA, "review_id": REVIEW, "vm_id": VM_ID,
            "reviewed_at": 1792250000.0, "expires_at": 1792250600.0, "owner": OWNER,
            "backend": world.backend, "tee_type": world.tee, "selector": dict(world.selector),
            "release": "s0-2604.1", "os_volume_gb": 64, "source": {"type": "seed"},
            "ssh_public_key": SSH_KEY + " owner@laptop",
            "zone": "us-central1-a" if world.backend == "gcp" else None,
        }
        self.requests = []
        self.vm_state = "running"
        self.status_after_delete = "deleting"
        self.boot_update_answer = None  # a FakeResponse or exception for op boot-update, else 200
        self.next_boot_at_boot_update = []  # the saved next_boot release as each boot-update arrives
        monkeypatch.setattr(auth.requests, "Session", fake_session(self.handle))

    def handle(self, url, body):
        operation = url.rsplit("/", 1)[1]
        self.requests.append((operation, copy.deepcopy(body)))
        if operation == "trust":
            return FakeResponse(200, {"schema": ovm.TRUST_ANSWER_SCHEMA, "review_id": body["review_id"],
                                      "record": copy.deepcopy(self.record),
                                      "trust_catalog": self.world.publisher.envelope(self.world.catalog_entries)})
        if operation == "trust-saved":
            return FakeResponse(200, {"schema": ovm.TRUST_SAVED_SCHEMA, "review_id": body["review_id"]})
        assert operation == "owner-vm", operation
        if body["op"] == "connection":
            answer = self.world.connection_answer()
            answer["state"] = self.vm_state
            return FakeResponse(200, answer)
        if body["op"] == "delete":
            self.vm_state = self.status_after_delete
        if body["op"] == "stop":
            self.vm_state = "stopped"
        if body["op"] == "start":
            self.vm_state = "starting"
        if body["op"] == "boot-update":
            pending = st.load(body["vm_id"])["stage0"]["next_boot"]
            self.next_boot_at_boot_update.append(pending and pending["entry"]["owner_vm"]["release"])
            if self.boot_update_answer is not None:
                return self.boot_update_answer
        return FakeResponse(200, {"schema": ovm.VM_SCHEMA, "vm_id": body["vm_id"], "state": self.vm_state})

    def ops(self):
        return [(op, body.get("op")) for op, body in self.requests]


@pytest.fixture
def make_site(tmp_path, monkeypatch):
    worlds = []

    def make(backend="bare-metal", tee="tdx", *, saved=False, **entry):
        world = World(tmp_path / f"w{len(worlds)}", monkeypatch, backend=backend, tee=tee, **entry)
        worlds.append(world)
        if not saved:
            st.delete(VM_ID)  # trust save creates the state itself
        return Site(world, monkeypatch, tmp_path / f"s{len(worlds)}")

    yield make
    for world in worlds:
        world.close()


def run(*args, **kwargs):
    return CliRunner().invoke(app, list(args), **kwargs)


def save():
    return run("trust", "save", "--profile", "vms", "--review", REVIEW)


# --- trust save ------------------------------------------------------------------------------------


def test_trust_save_writes_the_file_creates_the_state_and_confirms_the_key_set(make_site):
    site = make_site()
    outcome = save()
    assert outcome.exit_code == 0, outcome.output
    path = owner_trust.trust_dir() / f"{VM_ID}.json"
    trust = owner_trust.load(path)
    assert trust.mode == "owner-vm-stage0" and trust.job_id == VM_ID and trust.owner_vm
    state = st.load(VM_ID)
    assert st.state_path(VM_ID).stat().st_mode & 0o777 == 0o600
    assert state["trust_file_sha256"] == trust.sha256
    assert state["ssh"]["authorized_keys"]["root"] == [SSH_KEY]
    assert state["stage0"]["approved"][0]["entry"] == site.world.entry_dict
    assert state["backup"]["verified_at"] is None
    saved = [body for op, body in site.requests if op == "trust-saved"][0]
    assert saved == {"review_id": REVIEW, "trust_file_sha256": trust.sha256,
                     "claim_key_set_sha256": st.claim_key_set_sha256(state["keys"]["claim_key_set"])}
    assert "vms vm key-backup" in outcome.output and "vms vm connect" in outcome.output
    # The keys never reach the website.
    assert state["keys"]["claim_key"] not in json.dumps(site.requests)
    assert state["keys"]["volume_key"] not in json.dumps(site.requests)
    # A second run only re-confirms the same file and key set.
    outcome = save()
    assert outcome.exit_code == 0, outcome.output
    assert [op for op, _ in site.requests].count("trust") == 1
    assert [body for op, body in site.requests if op == "trust-saved"][-1] == saved


@pytest.mark.parametrize("count, disk_gb", [(1, 1024), (8, 4096)])
def test_trust_save_keeps_the_ordered_gpus(make_site, count, disk_gb):
    site = make_site(gpu=gpus(count))
    ordered = {"identifier": "h200", "count": count}
    site.record.update(gpu=ordered, os_volume_gb=disk_gb)
    outcome = save()
    assert outcome.exit_code == 0, outcome.output
    trust = owner_trust.load(owner_trust.trust_dir() / f"{VM_ID}.json")
    assert trust.value["workload"]["gpu"] == ordered
    assert f"{count} × H200, {disk_gb} GiB OS volume" in " ".join(outcome.output.split())
    # The file itself is checked in the same way.
    changed = copy.deepcopy(trust.value)
    changed["workload"]["gpu"]["count"] = 2
    with pytest.raises(owner_trust.TrustFileRefusal, match="you ordered a VM with 2 × H200"):
        owner_trust.validate(changed)
    del changed["workload"]["gpu"]
    with pytest.raises(owner_trust.TrustFileRefusal, match="the website names no GPUs in your order"):
        owner_trust.validate(changed)


@pytest.mark.parametrize(
    "signed, ordered, text",
    [
        (None, 8, "you ordered a VM with 8 × H200, but the signed release that the website names for it has no GPUs"),
        (1, 8, "you ordered a VM with 8 × H200, but the signed release that the website names for it is for one with 1 × H200"),
        (8, None, "the website names no GPUs in your order, but the signed release that it names is for a VM with 8 × H200"),
    ],
)
def test_trust_save_refuses_a_release_for_other_gpus(make_site, signed, ordered, text):
    site = make_site(**({"gpu": gpus(signed)} if signed else {}))
    if ordered:
        site.record["gpu"] = {"identifier": "h200", "count": ordered}
    outcome = save()
    assert outcome.exit_code != 0 and text in " ".join(outcome.output.split())
    assert not (owner_trust.trust_dir() / f"{VM_ID}.json").exists() and not st.exists(VM_ID)


@pytest.mark.parametrize("count, disk_gb", [(0, 513), (1, 1025), (8, 4097)])
def test_a_disk_larger_than_the_gpus_allow_is_refused(make_site, count, disk_gb):
    site = make_site(**({"gpu": gpus(count)} if count else {}))
    site.record["os_volume_gb"] = disk_gb
    if count:
        site.record["gpu"] = {"identifier": "h200", "count": count}
    outcome = save()
    assert outcome.exit_code != 0 and f"must be 20 to {disk_gb - 1}" in " ".join(outcome.output.split())


def test_trust_save_for_gcp_pins_the_signed_project_and_zones(make_site):
    make_site(backend="gcp", tee="sev-snp")
    assert save().exit_code == 0
    trust = owner_trust.load(owner_trust.trust_dir() / f"{VM_ID}.json")
    assert trust.value["instance_policy"] == {
        "provider": "gcp", "tee_type": "sev-snp", "project_id": "example-project",
        "zones": ["us-central1-a", "us-central1-b"], "zone": "us-central1-a",
    }
    state = st.load(VM_ID)
    assert state["instance"] == {"project_id": "example-project", "zone": "us-central1-a", "instance_id": None}


def test_trust_save_for_gcp_tdx_pins_the_signed_project_zones_and_the_tdx_entry(make_site):
    """A GCP TDX review saves like a GCP SEV-SNP one; the entry signs the PZID's project number."""
    site = make_site(backend="gcp", tee="tdx")
    outcome = save()
    assert outcome.exit_code == 0, outcome.output
    trust = owner_trust.load(owner_trust.trust_dir() / f"{VM_ID}.json")
    assert trust.value["instance_policy"] == {
        "provider": "gcp", "tee_type": "tdx", "project_id": "example-project",
        "zones": ["us-central1-a", "us-central1-b"], "zone": "us-central1-a",
    }
    assert trust.value["platform"]["ownership_binding"] == "rtmr3"
    state = st.load(VM_ID)
    assert (state["backend"], state["tee_type"]) == ("gcp", "tdx")
    assert state["instance"] == {"project_id": "example-project", "zone": "us-central1-a", "instance_id": None}
    approved = state["stage0"]["approved"][0]
    assert approved["entry"]["owner_vm"]["gcp"]["project_number"] == site.world.entry_dict["owner_vm"]["gcp"]["project_number"]
    assert "rtmr0_template" in approved["variants"][0] and "mrtd" not in approved["variants"][0]


@pytest.mark.parametrize(
    "change,text",
    [
        (lambda r: r.update(owner="55555555-5555-4555-8555-555555555555"), "another owner"),
        (lambda r: r.update(release="s0-other"), "release"),
        (lambda r: r.update(selector={**r["selector"], "vcpus": 8}), "no valid entry"),
        (lambda r: r.update(source={"type": "image", "image_id": "77777777-7777-4777-8777-777777777777"}), "image"),
    ],
)
def test_an_inconsistent_review_writes_nothing(make_site, change, text):
    site = make_site()
    change(site.record)
    outcome = save()
    assert outcome.exit_code == 2 and "trust_record_inconsistent" in outcome.output and text in outcome.output
    assert not st.exists(VM_ID)
    assert not (owner_trust.trust_dir() / f"{VM_ID}.json").exists()


def test_a_gcp_zone_outside_the_signed_zones_is_refused(make_site):
    site = make_site(backend="gcp", tee="sev-snp")
    site.record["zone"] = "europe-west4-a"
    outcome = save()
    assert outcome.exit_code == 2 and "zone" in outcome.output and not st.exists(VM_ID)


def test_trust_show_prints_an_owner_vm_file_and_a_tampered_entry_is_invalid(make_site):
    make_site()
    save()
    path = owner_trust.trust_dir() / f"{VM_ID}.json"
    outcome = run("trust", "show", str(path))
    assert outcome.exit_code == 0 and "stage-0 release s0-2604.1" in outcome.output
    value = json.loads(path.read_bytes())
    value["manifest"]["entry"]["owner_vm"]["release"] = "s0-forged"
    path.write_bytes(owner_trust.canonical_bytes(value))
    outcome = run("trust", "show", str(path))
    assert outcome.exit_code == 2 and "trust_file_invalid" in outcome.output


def test_a_job_connect_refuses_an_owner_vm_trust_file(make_site):
    make_site()
    save()
    path = owner_trust.trust_dir() / f"{VM_ID}.json"
    outcome = run("connect", "--job", VM_ID, "--profile", "vms", "--trust-file", str(path))
    assert outcome.exit_code == 2 and "trust_file_other_platform" in outcome.output
    assert "vms vm connect" in outcome.output


# --- the BYOVM verbs without owner state ---------------------------------------------------------------


def test_byovm_stop_and_delete_keep_the_api_path(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    from chutes.entrypoint import vm

    calls = []
    monkeypatch.setattr(vm, "request", lambda method, path, payload=None: calls.append((method, path)) or {})
    other = "12345678-1234-4234-8234-123456789abc"
    assert run("vm", "stop", other).exit_code == 0
    assert run("vm", "delete", other, "--yes").exit_code == 0
    assert calls == [("POST", f"/vm/workloads/{other}/stop"), ("DELETE", f"/vm/workloads/{other}")]


def test_byovm_connect_refuses_owner_only_arguments(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    other = "12345678-1234-4234-8234-123456789abc"
    outcome = run("vm", "connect", other, "--tunnel-only")
    assert outcome.exit_code == 2 and "owner-administered" in outcome.output
    outcome = run("vm", "connect", other, "--", "id -u")
    assert outcome.exit_code == 2 and "owner-administered" in outcome.output


def test_start_is_only_for_owner_vms(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    outcome = run("vm", "start", "12345678-1234-4234-8234-123456789abc")
    assert outcome.exit_code == 2 and "relaunch" in outcome.output


# --- owner verbs through the website -----------------------------------------------------------------


def test_owner_stop_and_start_go_through_the_paired_session(make_site):
    site = make_site(saved=True)
    assert run("vm", "stop", VM_ID).exit_code == 0
    assert run("vm", "start", VM_ID).exit_code == 0
    assert [body for op, body in site.requests] == [{"op": "stop", "vm_id": VM_ID}, {"op": "start", "vm_id": VM_ID}]


def test_owner_delete_removes_the_state_only_after_the_read_back(make_site):
    site = make_site(saved=True)
    site.status_after_delete = "running"
    outcome = run("vm", "delete", VM_ID, "--yes")
    assert outcome.exit_code == 1 and "delete_not_confirmed" in outcome.output and st.exists(VM_ID)
    site.status_after_delete = "deleting"
    outcome = run("vm", "delete", VM_ID, "--yes")
    assert outcome.exit_code == 0 and not st.exists(VM_ID)
    assert "still holds this VM's keys: destroy every copy of it" in outcome.output
    assert [body["op"] for _, body in site.requests][-2:] == ["delete", "status"]


def test_key_backup_cli_verifies_and_records(make_site, tmp_path):
    make_site(saved=True)
    st.update(VM_ID, lambda value: value.update(backup={"exported_at": None, "verified_at": None, "file_sha256": None,
                                                           "header_sha256": None, "generation_floor": None,
                                                           "launch_generation": None}))
    out = tmp_path / "vm.backup"
    outcome = run("vm", "key-backup", VM_ID, "--out", str(out), input="a long passphrase\na long passphrase\n")
    assert outcome.exit_code == 0, outcome.output
    assert "backup verified" in outcome.output
    assert st.load(VM_ID)["backup"]["file_sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()


def test_boot_update_cli_needs_a_stopped_vm_then_applies_the_plan(make_site):
    site = make_site(saved=True)
    world = site.world
    newer = world.publisher.entry("bare-metal", "tdx", release="s0-2604.2", supersedes=["s0-2604.1"],
                                  hw_tdx={**world.hw_tdx, "mrtd": "0a" * 48})
    world.catalog_entries = [world.entry_dict, newer]
    site.vm_state = "running"
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    assert outcome.exit_code == 1 and "boot_update_needs_stopped" in outcome.output
    site.vm_state = "stopped"
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert "Release: s0-2604.1 -> s0-2604.2" in outcome.output
    assert st.load(VM_ID)["stage0"]["next_boot"]["entry"]["owner_vm"]["release"] == "s0-2604.2"
    action = site.requests[-1][1]
    assert action == {"op": "boot-update", "vm_id": VM_ID, "release": "s0-2604.2",
                      "artifact_id": newer["selector"]["artifact_id"], "approval_only": False}


def test_owner_connect_unlocks_then_tunnels_and_runs_ssh(make_site, monkeypatch):
    make_site(saved=True)
    seen = {}

    def fake_run(self, rescue=False, accept_reinitialise=False):
        state = st.load(VM_ID)
        state["boot"] = {"boot_id": "b", "launch_generation": 1, "rescue": False,
                         "server_public_key": st.b64(b"s" * 32), "listen_port": 51820,
                         "overlay_server_ip": "10.66.0.1", "client_address": "10.66.0.2/32",
                         "result_sha256": "a" * 64}
        return ovm.Outcome("unlocked", state, {"endpoint": {"host": "h", "wg_port": 6}})

    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(ovm, "tunnel_up", lambda state, conn, use_sudo=True: seen.update(tunnel=conn))
    monkeypatch.setattr(
        ovm, "ssh_run",
        lambda state, command=None, identity=None, notice=None: seen.update(
            command=command, notice=notice
        ) or 7,
    )
    outcome = run("vm", "connect", VM_ID, "--wg-quick", "--", "id -u;", "echo ok")
    assert outcome.exit_code == 7, outcome.output
    assert seen["command"] == "id -u; echo ok"
    assert callable(seen["notice"])  # the wait for the VM's sshd is announced on stderr
    assert "Unlocked" in outcome.output and "chutesovm0 -> 10.66.0.1" in outcome.output
    # Standard output is the command's own: the unlock and tunnel lines are on stderr.
    assert "Unlocked" in outcome.stderr and "chutesovm0 -> 10.66.0.1" in outcome.stderr
    assert "Unlocked" not in outcome.stdout and "Tunnel" not in outcome.stdout


def test_owner_connect_runs_the_command_once_when_the_session_drops(make_site, monkeypatch):
    """The command ran, the session dropped and ssh exited 255; the client
    waited only for the VM's sshd (two starts without a login) and never ran the command again."""
    make_site(saved=True)

    def fake_run(self, rescue=False, accept_reinitialise=False):
        state = st.load(VM_ID)
        state["boot"] = {"boot_id": "b", "launch_generation": 1, "rescue": False,
                         "server_public_key": st.b64(b"s" * 32), "listen_port": 51820,
                         "overlay_server_ip": "10.66.0.1", "client_address": "10.66.0.2/32",
                         "result_sha256": "a" * 64}
        state["ssh"]["host_key"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey"
        return ovm.Outcome("unlocked", state, {"endpoint": {"host": "h", "wg_port": 6}})

    ssh, sleeps = FakeSsh("silent", "silent", (255, FakeSsh.IN)), []
    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(ovm, "tunnel_up", lambda state, conn, use_sudo=True: None)
    monkeypatch.setattr(ovm.time, "sleep", sleeps.append)
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    outcome = run("vm", "connect", VM_ID, "--wg-quick", "--", "docker", "run", "--name", "web", "nginx")
    assert outcome.exit_code == 255, outcome.output
    assert ssh.events == [("ssh", "docker run --name web nginx")] * 3
    assert sleeps == [ovm.SSH_RETRY_SECONDS] * 2
    assert "Waiting for the VM's SSH server at 10.66.0.1:22…" in outcome.stderr


def test_unlock_watch_waits_through_transient_states_and_stops_on_a_refusal(make_site, monkeypatch):
    make_site(saved=True)
    state = st.load(VM_ID)
    answers = iter([
        ovm.OwnerVmRefusal("vm_not_running", "stopped"),
        ovm.Outcome("unlocked", state, {}),
        ovm.Outcome("already_unlocked", state, {}),
        ovm.OwnerVmRefusal("stage0_revoked", "revoked"),
    ])

    def fake_run(self, rescue=False, accept_reinitialise=False):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    from chutes.entrypoint import vm

    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(vm.time, "sleep", lambda seconds: None)
    outcome = run("vm", "unlock", VM_ID, "--watch")
    assert outcome.exit_code == 1
    assert "Waiting: vm_not_running" in outcome.output and "Unlocked" in outcome.output
    assert "stage0_revoked" in outcome.output


def test_a_vm_without_state_on_this_computer_is_named(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    outcome = run("vm", "unlock", VM_ID)
    assert outcome.exit_code == 5 and "state_missing" in outcome.output


@pytest.mark.parametrize("command", [(), ("--", "uptime")])
def test_connect_from_a_computer_without_the_vms_keys_says_so(monkeypatch, tmp_path, command):
    """Not "sign in again". The website knows the VM as this account's; one that it doesn't know is for the other ways to connect."""
    from chutes import vms_api

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    known, asked = {VM_ID}, []

    def request(profile, method, path, **more):
        asked.append((profile, method, path))
        if path.removeprefix("/vms/") not in known:
            raise vms_api.ApiError("vm_not_found", "No such VM.", exit_code=5, http_status=404)
        return {"vm": {"vm_id": VM_ID}}

    monkeypatch.setattr(vms_api, "request", request)
    outcome = run("vm", "connect", VM_ID, "--profile", "vms", *command)
    text = " ".join(outcome.output.split())
    assert outcome.exit_code == 5 and "This computer doesn't have that VM's keys." in text and "vms vm key-restore" in text
    assert asked == [("vms", "GET", f"/vms/{VM_ID}")]
    known.clear()
    outcome = run("vm", "connect", VM_ID, "--profile", "vms", *command)
    assert outcome.exit_code != 0 and "doesn't have that VM's keys" not in " ".join(outcome.output.split())


def test_the_websites_connection_answer_is_validated(make_site):
    site = make_site(saved=True)
    original = site.world.connection_answer
    site.world.connection_answer = lambda: {**original(), "owner_id": "55555555-5555-4555-8555-555555555555"}
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ovm.BrokerPlatform("vms").connection(st.load(VM_ID))
    assert caught.value.code == "discovery_invalid"


def test_firmware_index_refresh_cli(make_site, monkeypatch):
    import datetime as dt

    from chutes.entrypoint import owner_vm_firmware as fw
    from owner_vm_support import endorsement, gce_pki

    make_site(saved=True)
    blob, uefi = endorsement({4: "bb" * 48}, endorsed_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc))
    monkeypatch.setattr(fw, "GCE_CC_TCB_ROOT_DER", gce_pki()["root_der"])
    monkeypatch.setattr(fw, "_download", lambda url, limit: blob)
    outcome = run("vm", "firmware-index", "refresh", "--measurement", "bb" * 48)
    assert outcome.exit_code == 0, outcome.output
    assert f"Google firmware {uefi}, endorsed 2026-05-01, SVN 2, vCPUs 4" in outcome.output


def test_declining_a_boot_update_exits_1_and_changes_nothing(make_site):
    site = make_site(saved=True)
    world = site.world
    newer = world.publisher.entry("bare-metal", "tdx", release="s0-2604.2", supersedes=["s0-2604.1"],
                                  hw_tdx={**world.hw_tdx, "mrtd": "0b" * 48})
    world.catalog_entries = [world.entry_dict, newer]
    site.vm_state = "stopped"
    before = st.load(VM_ID)["stage0"]
    outcome = run("vm", "boot-update", VM_ID, input="n\n")
    assert outcome.exit_code == 1, outcome.output
    assert st.load(VM_ID)["stage0"] == before
    assert all(body.get("op") != "boot-update" for _, body in site.requests)


# --- boot-update changes the owner state only after the platform's answer ---------------------------

IN_PROGRESS = ovm.BOOT_UPDATE_IN_PROGRESS


def _refusal(status, code=None):
    return FakeResponse(status, {"detail": "refused"}, headers={"X-Compute-Problem": code} if code else None)


# Refusals other than a 409 boot_update_in_progress to a cancel: each is printed as it is.
OTHER_REFUSALS = [
    pytest.param(lambda: _refusal(409, "operator_cloud_owner_vm_not_stopped"), id="409-other-code"),
    pytest.param(lambda: _refusal(500), id="500-no-code"),
    pytest.param(lambda: _refusal(502, IN_PROGRESS), id="502-in-progress-code"),
    pytest.param(lambda: FakeResponse(200, {"schema": "another"}), id="invalid-answer"),
    pytest.param(lambda: auth.requests.ConnectionError("down"), id="no-answer"),
]


def _stopped_with_a_newer_release(make_site):
    site = make_site(saved=True)
    world = site.world
    newer = world.publisher.entry("bare-metal", "tdx", release="s0-2604.2", supersedes=["s0-2604.1"],
                                  hw_tdx={**world.hw_tdx, "mrtd": "0c" * 48})
    world.catalog_entries = [world.entry_dict, newer]
    site.vm_state = "stopped"
    return site, newer


def _approved(make_site):
    """A stopped VM whose approval of s0-2604.2 the platform accepted (``next_boot`` pending)."""
    site, _ = _stopped_with_a_newer_release(make_site)
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert st.load(VM_ID)["stage0"]["next_boot"]["entry"]["owner_vm"]["release"] == "s0-2604.2"
    return site


def test_an_accepted_approval_is_recorded_only_after_the_platform_answered(make_site):
    site, newer = _stopped_with_a_newer_release(make_site)
    before = st.load(VM_ID)
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert site.next_boot_at_boot_update == [None]  # nothing was saved when the platform was asked
    after = st.load(VM_ID)
    assert after["stage0"]["next_boot"]["entry"] == newer and after["revision"] == before["revision"] + 1
    assert after["stage0"]["approved"] == before["stage0"]["approved"]
    assert "boot-update: the VM is stopped; it boots the approved stage 0 at the next Start." in outcome.output


@pytest.mark.parametrize("answer", OTHER_REFUSALS + [
    pytest.param(lambda: _refusal(409, IN_PROGRESS), id="409-in-progress"),
])
def test_an_approval_the_platform_refuses_keeps_the_old_state(make_site, answer, request):
    site, _ = _stopped_with_a_newer_release(make_site)
    before = st.load(VM_ID)
    site.boot_update_answer = answer()
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    expected = {"409-other-code": 6, "500-no-code": 12, "502-in-progress-code": 12,
                "invalid-answer": 1, "no-answer": 12, "409-in-progress": 6}
    assert outcome.exit_code == expected[request.node.callspec.id], outcome.output
    assert st.load(VM_ID) == before  # no next_boot, same revision
    assert "boot_update_in_progress" not in outcome.output.replace(IN_PROGRESS, "")
    assert "boot-update: the VM is" not in outcome.output
    assert site.requests[-1][1]["release"] == "s0-2604.2"


def test_an_accepted_cancel_drops_the_pending_release(make_site):
    site = _approved(make_site)
    before = st.load(VM_ID)
    outcome = run("vm", "boot-update", VM_ID, "--cancel", "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert site.next_boot_at_boot_update[-1] == "s0-2604.2"  # still pending when the platform was asked
    after = st.load(VM_ID)
    assert after["stage0"]["next_boot"] is None and after["revision"] == before["revision"] + 1
    assert after["stage0"]["approved"] == before["stage0"]["approved"]
    assert "Cancel the pending release s0-2604.2 (possible only until the platform starts applying it" in outcome.output
    assert outcome.output.index("Cancel the pending") < outcome.output.index("Cancelled the pending release s0-2604.2.")
    assert site.requests[-1][1] == {"op": "boot-update", "vm_id": VM_ID, "release": "s0-2604.1",
                                    "artifact_id": site.world.entry_dict["selector"]["artifact_id"],
                                    "approval_only": False}


def test_a_cancel_after_the_swap_began_keeps_the_pending_release_and_says_so(make_site):
    """The controller starts the boot-disk swap ~10 s after an approval (the VM stopped);
    a cancel after that is refused 409 boot_update_in_progress and the update stays pending here."""
    site = _approved(make_site)
    before = st.load(VM_ID)
    site.boot_update_answer = _refusal(409, IN_PROGRESS)
    outcome = run("vm", "boot-update", VM_ID, "--cancel", "--yes")
    assert outcome.exit_code == 1, outcome.output
    assert (
        "Owner VM refused (boot_update_in_progress): the boot update to s0-2604.2 has already started and "
        "can no longer be cancelled; it stays approved on this computer and the VM boots s0-2604.2 at the "
        "next Start"
    ) in outcome.output
    assert "Cancelled" not in outcome.output and IN_PROGRESS not in outcome.output
    assert st.load(VM_ID) == before  # next_boot kept, same revision
    # A second cancel is asked again (not boot_update_nothing_pending) and gets the same answer.
    outcome = run("vm", "boot-update", VM_ID, "--cancel", "--yes")
    assert outcome.exit_code == 1 and "boot_update_in_progress" in outcome.output
    assert "boot_update_nothing_pending" not in outcome.output and st.load(VM_ID) == before


@pytest.mark.parametrize("answer", OTHER_REFUSALS)
def test_a_cancel_the_platform_refuses_otherwise_keeps_the_pending_release(make_site, answer, request):
    site = _approved(make_site)
    before = st.load(VM_ID)
    site.boot_update_answer = answer()
    outcome = run("vm", "boot-update", VM_ID, "--cancel", "--yes")
    expected = {"409-other-code": 6, "500-no-code": 12, "502-in-progress-code": 12,
                "invalid-answer": 1, "no-answer": 12}
    assert outcome.exit_code == expected[request.node.callspec.id], outcome.output
    assert st.load(VM_ID) == before
    assert "Cancelled" not in outcome.output and "boot_update_in_progress" not in outcome.output.replace(IN_PROGRESS, "")


def test_a_failed_write_after_an_accepted_approval_leaves_the_previous_state_whole(make_site, monkeypatch):
    """The state is replaced atomically (owner_vm_state.update): a failed rename keeps the old
    file byte for byte and leaves no temp file."""
    _stopped_with_a_newer_release(make_site)
    path = st.state_path(VM_ID)
    previous = path.read_bytes()

    def refuse(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(st, "_replace", refuse)
    outcome = run("vm", "boot-update", VM_ID, "--yes")
    assert outcome.exit_code == 1 and "No space left on device" in outcome.output
    assert path.read_bytes() == previous
    assert not [entry.name for entry in path.parent.iterdir() if entry.name.endswith(".tmp")]


@pytest.mark.parametrize("pending", ["lost", "delete_waiting_host"])
def test_owner_delete_with_the_erase_pending_until_the_host_returns(make_site, pending):
    """A Delete whose Stop cannot complete is recorded (validator: lost; website:
    delete_waiting_host) and erases when the host returns: accepted, then forgotten only after one
    explicit confirmation."""
    site = make_site(saved=True)
    site.status_after_delete = pending
    outcome = run("vm", "delete", VM_ID, "--yes", input="n\n")
    assert outcome.exit_code == 0, outcome.output
    assert "its disk is erased when the host returns" in outcome.output
    assert "Kept this computer's keys" in outcome.output and st.exists(VM_ID)
    outcome = run("vm", "delete", VM_ID, "--yes", input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert not st.exists(VM_ID)
    assert "still holds this VM's keys: destroy every copy of it" in outcome.output


@pytest.mark.parametrize("flag,kept", [("--keep-keys", True), ("--forget-keys", False), (None, True)])
def test_owner_delete_with_a_pending_erase_never_asks_without_a_terminal(
    make_site, monkeypatch, flag, kept
):
    """Without a terminal, --forget-keys or --keep-keys answers the keys question; with neither,
    the keys are kept and nothing waits."""
    from chutes import cli_contract

    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    site = make_site(saved=True)
    site.status_after_delete = "lost"
    outcome = run("vm", "delete", VM_ID, "--yes", *([flag] if flag else []))
    assert outcome.exit_code == 0, outcome.output
    assert "Forget this VM's keys" not in outcome.output
    assert st.exists(VM_ID) is kept


def test_owner_delete_needs_yes_without_a_terminal(make_site, monkeypatch):
    from chutes import cli_contract

    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    site = make_site(saved=True)
    outcome = run("vm", "delete", VM_ID)
    assert outcome.exit_code == 2 and "--yes" in outcome.output
    assert not site.requests and st.exists(VM_ID)


def test_owner_delete_without_a_pending_erase_asks_nothing(make_site):
    site = make_site(saved=True)
    site.status_after_delete = "deleted"
    outcome = run("vm", "delete", VM_ID, "--yes")
    assert outcome.exit_code == 0 and "Forget this VM's keys" not in outcome.output and not st.exists(VM_ID)


# --- vm connect through the tunnel in user space ---------------------------------------------------


def _unlocked(monkeypatch, wg_private=None):
    def fake_run(self, rescue=False, accept_reinitialise=False):
        state = st.load(VM_ID)
        state["boot"] = {"boot_id": "b", "launch_generation": 1, "rescue": False,
                         "server_public_key": st.b64(b"s" * 32), "listen_port": 51820,
                         "overlay_server_ip": "10.66.0.1", "client_address": "10.66.0.2/32",
                         "result_sha256": "a" * 64}
        state["ssh"]["host_key"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey"
        return ovm.Outcome("unlocked", state, {"endpoint": {"host": "203.0.113.7", "wg_port": 40123}})

    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)


@pytest.fixture
def wg_dir(monkeypatch, tmp_path):
    from chutes.entrypoint import confidential

    home = tmp_path / "home"
    monkeypatch.setattr(ovm.Path, "home", classmethod(lambda cls: home))
    directory = home / ".config" / "chutes" / "wg"
    monkeypatch.setattr(confidential, "_wg_conf_dir", lambda: directory.mkdir(0o700, parents=True, exist_ok=True) or directory)
    # Each test has a folder of its own for the shared connection's socket.
    place = ovm.Path("/tmp") / f"vms-test-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(owner_vm_shared, "folder", lambda: owner_vm_shared.vms_tunnel.private_directory(place))
    monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0.3)
    yield directory
    for path in place.glob("*"):
        path.unlink()
    if place.exists():
        place.rmdir()


def test_owner_connect_runs_ssh_through_the_user_space_tunnel_without_root(make_site, monkeypatch, wg_dir):
    from chutes.entrypoint import confidential

    make_site(saved=True)
    _unlocked(monkeypatch)
    wgquick, seen = [], {}
    monkeypatch.setattr(confidential, "_wgquick", lambda *args: wgquick.append(args) or 0)
    monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
    ssh = FakeMaster(sessions=[3])
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    outcome = run("vm", "connect", VM_ID, "--", "uname", "-a")
    seen.update(argv=ssh.masters[0], command=ssh.argvs[1][-1], env=ssh.environments[0])
    assert outcome.exit_code == 3, outcome.output
    assert wgquick == [] and not (wg_dir / f"{ovm.WG_IFACE}.conf").exists()
    tunnel, known_hosts = ovm.userspace_tunnel_paths(VM_ID, wg_dir)
    config = json.loads(tunnel.read_text())
    state = st.load(VM_ID)
    assert config["private_key"] == state["keys"]["wireguard_private_key"]
    assert config["peer_public_key"] == st.b64(b"s" * 32) and config["endpoint"] == "203.0.113.7:40123"
    assert config["address"] == "10.66.0.2" and config["allowed_ips"] == "10.66.0.0/30"
    assert oct(tunnel.stat().st_mode & 0o777) == "0o600"
    assert known_hosts.read_text() == "10.66.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey\n"
    assert any(value.startswith("ProxyCommand=") and str(tunnel) in value for value in seen["argv"])
    assert seen["command"] == "uname -a" and seen["env"]["SHELL"] == "/bin/sh"
    assert "Tunnel: in user space -> 10.66.0.1" in outcome.stderr and "Tunnel" not in outcome.stdout
    # The VM's delete forgets its tunnel files with the rest.
    removed = ovm.forget(st.load(VM_ID))
    assert tunnel in removed and known_hosts in removed and not tunnel.exists()


def test_owner_connect_tunnel_only_prints_the_ssh_line_through_vms_tunnel(make_site, monkeypatch, wg_dir):
    import shlex

    make_site(saved=True)
    _unlocked(monkeypatch)
    outcome = run("vm", "connect", VM_ID, "--tunnel-only", "--json")
    assert outcome.exit_code == 0, outcome.output
    result = json.loads(outcome.stdout.splitlines()[-1])
    tunnel, known_hosts = ovm.userspace_tunnel_paths(VM_ID, wg_dir)
    assert result["mode"] == "userspace" and result["interface"] is None and result["tunnel_file"] == str(tunnel)
    words = shlex.split(result["ssh"])
    assert words[0] == "ssh" and words[-1] == "root@10.66.0.1" and f"UserKnownHostsFile={known_hosts}" in words
    proxy = shlex.split(next(w for w in words if w.startswith("ProxyCommand=")).removeprefix("ProxyCommand="))
    assert proxy[-7:] == ["proxy", "--config", str(tunnel), "--target", "10.66.0.1:22", "--timeout", "20"]
    # It joins this computer's one connection to the VM, or becomes it, and holds the tunnel's lock.
    assert "ControlMaster=auto" in words and any(w.startswith("ControlPath=/tmp/vms-") for w in words) and "--lock" in proxy


def test_owner_connect_wg_quick_keeps_the_interface(make_site, monkeypatch, wg_dir):
    make_site(saved=True)
    _unlocked(monkeypatch)
    tunnels = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda state, conn, use_sudo=True: tunnels.append(use_sudo))
    monkeypatch.setattr(ovm, "ssh_run", lambda state, command=None, identity=None, notice=None: 0)
    outcome = run("vm", "connect", VM_ID, "--wg-quick", "--no-sudo", "--", "id")
    assert outcome.exit_code == 0, outcome.output
    assert tunnels == [False] and "Tunnel: chutesovm0 -> 10.66.0.1" in outcome.stderr
    assert not ovm.userspace_tunnel_paths(VM_ID, wg_dir)[0].exists()


def test_owner_connect_without_vms_tunnel_brings_up_the_interface(make_site, monkeypatch, wg_dir):
    from chutes.entrypoint import vms_tunnel

    make_site(saved=True)
    _unlocked(monkeypatch)
    monkeypatch.delenv(vms_tunnel.HELPER_ENV)
    monkeypatch.setattr(vms_tunnel.shutil, "which", lambda name: None)
    monkeypatch.setattr(vms_tunnel.sys, "executable", "/nonexistent/python/bin/python3.12")
    tunnels = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda state, conn, use_sudo=True: tunnels.append(conn))
    monkeypatch.setattr(ovm, "ssh_run", lambda state, command=None, identity=None, notice=None: 0)
    outcome = run("vm", "connect", VM_ID, "--", "id")
    assert outcome.exit_code == 0, outcome.output
    assert len(tunnels) == 1 and "vms-tunnel is not installed" in outcome.stderr


def test_owner_connect_offers_this_computers_profile_key_when_it_is_roots(make_site, monkeypatch, wg_dir):
    """vms vm create gives root this computer's profile key unless told another: connect offers
    it alone. Another root key leaves ssh's own choice (--identity names one)."""
    make_site(saved=True)
    _unlocked(monkeypatch)
    real = ovm.OwnerVmClient.run
    monkeypatch.setattr(ovm.OwnerVmClient, "run", lambda self, **given: _saved_boot(real(self, **given)))
    ssh = FakeMaster()
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    assert run("vm", "connect", VM_ID, "--", "id").exit_code == 0
    # No matching key on this computer: ssh gets the VM's public key to look for in its agent, and offers no other.
    assert [key.split() for key in ssh.keys] == [SSH_KEY.split()[:2]]
    public, private = auth.profile_ssh_identity("vms")

    def root_key(value):
        value["ssh"]["authorized_keys"]["root"] = [public]

    st.update(VM_ID, root_key)
    ssh = FakeMaster()
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    outcome = run("vm", "connect", VM_ID, "--take-over", "--", "id")
    assert outcome.exit_code == 0, outcome.output
    argv = ssh.masters[0]
    assert argv[argv.index("-i") + 1] == private and "IdentitiesOnly=yes" in argv


@pytest.mark.parametrize("kind, looks", [("already_unlocked", True), ("rescue_running", True), ("unlocked", False)])
def test_connect_goes_on_with_a_vm_that_restarted(make_site, monkeypatch, wg_dir, kind, looks):
    """A reboot from inside: the client knew the old boot as unlocked and waits for its SSH server. The
    new boot is unlocked as soon as it waits, gets its own tunnel, and the command runs once."""
    make_site(saved=True)
    boots = iter([(kind, "1", b"o"), ("already_unlocked", "1", b"o"), ("unlocked", "2", b"n")])

    def fake_run(self, rescue=False, accept_reinitialise=False):
        outcome, boot_id, server = next(boots)
        state = st.load(VM_ID)
        state["boot"] = {"boot_id": boot_id, "launch_generation": 1, "rescue": False,
                         "server_public_key": st.b64(server * 32), "listen_port": 51820,
                         "overlay_server_ip": "10.66.0.1", "client_address": "10.66.0.2/32", "result_sha256": "a" * 64}
        state["ssh"]["host_key"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey"
        return ovm.Outcome(outcome, state, {"endpoint": {"host": "203.0.113.7", "wg_port": 40123}})

    class Ssh(FakeMaster):
        def run(self, argv, **options):
            new = json.loads(ovm.userspace_tunnel_paths(VM_ID, wg_dir)[0].read_text())["peer_public_key"] == st.b64(b"n" * 32)
            self.starts = ["ok" if new else "silent"]
            return super().run(argv, **options)

    ssh = Ssh()
    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(ovm.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    outcome = run("vm", "connect", VM_ID, "--", "uptime")
    if looks:
        assert outcome.exit_code == 0, outcome.output
        assert ssh.events == [("master", "quiet")] * 3 + [("session", "uptime")] and outcome.stdout == ""
        assert outcome.stderr.count("The VM had restarted and waited for its unlock.") == 1
    else:
        # A boot that this very command unlocked is only waited for.
        assert outcome.exit_code != 0 and "ssh_unreachable" in outcome.output
        assert ssh.events == [("master", "quiet")] * ovm.SSH_ATTEMPTS


def _saved_boot(outcome):
    """The boot that an unlock keeps in the owner state."""
    st.update(VM_ID, lambda value: value.update(boot=outcome.state["boot"], ssh=outcome.state["ssh"]))
    return outcome


@pytest.fixture
def connected(make_site, monkeypatch, wg_dir):
    """An unlocked VM with the shared connection's ssh faked: ``(ssh, the unlocks)``."""
    make_site(saved=True)
    _unlocked(monkeypatch)
    ssh, unlocks, real = FakeMaster(), [], ovm.OwnerVmClient.run
    monkeypatch.setattr(ovm.OwnerVmClient, "run", lambda self, **given: unlocks.append(1) or _saved_boot(real(self, **given)))
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    return ssh, unlocks


def test_a_second_command_uses_the_open_connection_and_asks_nobody(connected, wg_dir):
    """The site and the VM's boot stage are asked once: afterwards the open connection is enough, unless the command names
    a choice for an unlock or its backups."""
    ssh, unlocks = connected
    for command in ("one", "two", "three"):
        outcome = run("vm", "connect", VM_ID, "--", command)
        assert outcome.exit_code == 0 and outcome.stdout == "", outcome.output
    assert unlocks == [1] and "Through this computer's open connection to the VM." in outcome.stderr
    assert ssh.events == [("master", "quiet"), ("session", "one"), ("session", "two"), ("session", "three")]
    outcome = run("vm", "connect", VM_ID, "--identity", "/x/another", "--", "four")
    assert outcome.exit_code == 0 and "made with its first key: --identity counts for a new connection" in outcome.stderr
    assert run("vm", "connect", VM_ID, "--without-volumes", "--", "five").exit_code == 0 and unlocks == [1, 1]
    assert [event for event in ssh.events if event[0] == "master"] == [("master", "quiet")]
    ovm.forget(st.load(VM_ID))  # its delete ends it
    assert ssh.events[-1] == "exit" and not list(wg_dir.glob(f"ovm-{VM_ID}*"))


def test_a_connection_lost_before_the_command_is_made_again_once_more(connected):
    ssh, _ = connected
    ssh.sessions = ["lost", 5]
    assert run("vm", "connect", VM_ID, "--", "id").exit_code == 5
    assert ssh.events == [("master", "quiet"), ("session", "id")] * 2
    ssh.sessions = ["lost"] * 3
    outcome = run("vm", "connect", VM_ID, "--", "id")
    assert outcome.exit_code == 1 and "lost three times before the command began; nothing was run" in outcome.output


def test_json_and_take_over(connected):
    ssh, unlocks = connected
    outcome = run("vm", "connect", VM_ID, "--json", "--", "id")
    assert outcome.exit_code == 0, outcome.output
    said = json.loads(outcome.stdout)
    assert said["exit_code"] == 0 and said["mode"] == "userspace" and said["outcome"] == "unlocked"
    said = json.loads(run("vm", "connect", VM_ID, "--json", "--", "id").stdout)
    assert said["outcome"] == "already_unlocked" and unlocks == [1]
    assert run("vm", "connect", VM_ID, "--take-over", "--", "id").exit_code == 0
    assert ssh.events[-3:] == ["exit", ("master", "quiet"), ("session", "id")] and unlocks == [1, 1]


def test_wg_quick_does_not_cut_off_another_connection(connected, monkeypatch):
    """A connection of its own is refused beside another one, and the other way round."""
    ssh, unlocks = connected
    up = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda *args, **options: up.append(1))
    monkeypatch.setattr(ovm, "vm_tunnels", lambda vm_id: [4711])
    monkeypatch.setattr(ovm, "GOODBYE_SECONDS", 0)
    outcome = run("vm", "connect", VM_ID, "--wg-quick", "--json", "--", "id")
    error = json.loads(outcome.stderr.splitlines()[-1])["error"]
    assert outcome.exit_code == 6 and error["code"] == "vm_connection_open" and error["retryable"] is False and error["hint"] is None
    assert "(process 4711)" in error["message"] and up == unlocks == ssh.events == []
    monkeypatch.setattr(ovm, "vm_tunnels", lambda vm_id: [])
    with ovm.only_connection(VM_ID):
        assert run("vm", "connect", VM_ID, "--", "id").exit_code == 6 and ssh.events == []
        assert run("vm", "unlock", VM_ID).exit_code == 0  # looking after the VM goes on


def test_beside_the_interface_of_wg_quick_nothing_is_made(connected, monkeypatch):
    """It stays after its command, holds no lock, and would take the VM's answers away from another tunnel."""
    ssh, unlocks = connected
    monkeypatch.setattr(ovm, "interface_up", lambda state: state["vm_id"] == VM_ID)
    for words in (("--", "id"), ("--take-over", "--", "id"), ("--tunnel-only",)):
        outcome = run("vm", "connect", VM_ID, *words)
        assert outcome.exit_code == 6 and "vms connect --iface chutesovm0 --down" in " ".join(outcome.output.split()) and ssh.events == unlocks == []
    up = []
    monkeypatch.setattr(ovm, "tunnel_up", lambda *args, **options: up.append(1))
    monkeypatch.setattr(ovm, "ssh_run", lambda *args, **options: 4)
    monkeypatch.setattr("chutes.entrypoint.confidential.wgquick_look", lambda *args: True)
    for words in ((), ("--take-over",)):  # over the interface, which it makes anew
        assert run("vm", "connect", VM_ID, "--wg-quick", *words, "--", "id").exit_code == 4
    assert up == [1, 1]


def test_without_a_place_for_it_the_connection_is_the_command_s_own(connected, monkeypatch):
    from chutes.entrypoint import owner_vm_shared

    monkeypatch.setattr(owner_vm_shared, "folder", lambda: (_ for _ in ()).throw(ValueError("another user made it")))
    ssh = FakeSsh((3, FakeSsh.IN))
    monkeypatch.setattr(ovm.subprocess, "run", ssh.run)
    assert run("vm", "connect", VM_ID, "--", "id").exit_code == 3 and ssh.events == [("ssh", "id")]


def test_a_command_waits_while_an_unlock_runs(make_site, monkeypatch, wg_dir):
    make_site(saved=True)
    _unlocked(monkeypatch)
    real, busy = ovm.OwnerVmClient.run, [1, 1]

    def fake_run(self, **given):
        if busy:
            busy.pop()
            raise ovm.OwnerVmRefusal("unlock_in_progress", "another unlock of this VM is running here")
        return real(self, **given)

    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(ovm.subprocess, "run", FakeSsh().run)
    monkeypatch.setattr(ovm.time, "sleep", lambda seconds: None)
    outcome = run("vm", "connect", VM_ID, "--", "id")
    assert outcome.exit_code == 0 and outcome.stderr.count("An unlock of this VM is running on this computer") == 1
