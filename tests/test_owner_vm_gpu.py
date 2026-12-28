"""An owner VM with GPUs: before any key is sent, chutes-attest's real GPU owner verification runs
against the VM's boot stage over its attested TLS connection. Only the hardware's own answers (the
TDX quote, Intel's verdict, NVIDIA's verdict) are stand-ins."""

import base64
import json
from types import SimpleNamespace

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_ssh_unlock as ssh_unlock
from chutes.entrypoint import owner_vm_state as st
from owner_vm_support import HW_TDX, NEXT_RELEASE, OWNER, RELEASE, REVIEW, SSH_KEY, VM_ID, World

EVIDENCE = ("GET", "/gpu/owner-evidence")
CLAIM = ("POST", "/owner-vm/v1/claim")


def gpus(count):
    """The signed GPU part of a manifest for one H200 or a whole board of eight."""
    return {
        "count": count,
        "identifiers": ["h200"],
        "profile_id": f"h200-{count}gpu",
        "profile_contract_sha256": "9" * 64,
        "shape_id": f"h200-{count}gpu-all",
        "guest_pci_slots": [f"0000:{n + 1:02x}:00.0" for n in range(count)],
        "management_mode": "platform",
        "trust_mode": "td-native",
    }


def b64(text):
    return base64.b64encode(text.encode()).decode()


@pytest.fixture(params=[1, 8], ids=["one GPU", "eight GPUs"])
def vm(request, tmp_path, monkeypatch):
    """A VM that waits for its unlock. ``vm.changes`` alters its evidence, ``vm.answers`` are HTTP
    statuses that come first, ``vm.asked`` is what NVIDIA was asked."""
    from chutes_attest import gpu_verify, tdx_verify, verifier
    from chutes_attest.quote import ParsedQuote

    count = request.param
    world = World(tmp_path, monkeypatch, gpu=gpus(count))
    world.changes, world.answers, world.asked, world.refusal = {}, [], [], None
    seen = {}

    def registers():
        return {**{k: v.upper() for k, v in world.hw_tdx.items()}, "rtmr3": world.stage0.register_hex()}

    async def quote(host, port, nonce, cert_pem, timeout):
        seen["nonce"] = nonce
        return b64("quote")

    def parse(raw):
        return ParsedQuote(
            version=4, att_key_type=2, tee_type=0x81,
            report_data=verifier._public_quote_slot(seen["nonce"]) + world.stage0.spki, **registers(),
        )

    async def intel(raw, **kwargs):
        names = {"mrtd": "mr_td", **{f"rtmr{n}": f"rt_mr{n}" for n in range(4)}}
        td10 = {names[name]: value for name, value in registers().items()}
        return SimpleNamespace(td10=td10, status="UpToDate", advisory_ids=[], fallback=False, checks=[])

    async def nvidia(evidence, nonce, timeout, *, nvswitch_evidence=(), gpu_count=None):
        world.asked.append((len(evidence), len(nvswitch_evidence)))
        if world.refusal:
            raise world.refusal if isinstance(world.refusal, Exception) else ValueError(world.refusal)
        return "protected-pcie" if nvswitch_evidence else "none"

    monkeypatch.setattr(verifier, "_fetch_quote_b64", quote)
    monkeypatch.setattr(verifier, "parse_quote", parse)
    monkeypatch.setattr(tdx_verify, "verify_tdx_quote_bytes", intel)
    monkeypatch.setattr(gpu_verify, "verify_nvidia", nvidia)

    def evidence(nonce):
        if world.answers:
            return world.answers.pop(0), {"detail": "retry"}
        spki = world.stage0.spki
        document = {
            "schema": "chutes.gpu-owner-evidence.v1",
            "nonce": nonce,
            "gpu_nonce": gpu_verify.gpu_nonce(nonce, spki),
            "placement_binding": {
                "schema": "chutes.vm-placement.v2",
                "compute_type": "gpu",
                "server_id": "00000000-0000-4000-8000-0000000000a1",
                "vm_id": VM_ID,
                "artifact_id": world.selector["artifact_id"],
                "launch_generation": world.launch_generation,
                "mount_declarations_sha256": "d" * 64,
                "lease_id": "00000000-0000-4000-8000-0000000000a2",
                "lease_generation": 1,
                "host_boot_generation": 3,
                "process_incarnation": "00000000-0000-4000-8000-0000000000a3",
                "cert_spki_sha256": spki,
                **world.changes.get("placement", {}),
            },
            "gpu": gpus(count),
            "gpu_uuids": [f"GPU-00000000-0000-4000-8000-{n:012d}" for n in range(count)],
            "evidence": [
                {"certificate": b64(f"gpu {n}"), "evidence": b64(f"report {n}"), "arch": "HOPPER"}
                for n in range(count)
            ],
            "nvswitch_evidence": [
                {"certificate": b64(f"switch {n}"), "evidence": b64(f"switch report {n}")}
                for n in range(4 if count == 8 else 0)
            ],
        }
        return 200, {**document, **world.changes.get("document", {})}

    def boot():
        world.stage0.gpu_evidence = evidence

    boot()
    world.boot, world.count = boot, count
    yield world
    world.close()


def test_the_capability_stands_for_all_that_a_vm_with_gpus_needs(vm):
    """The website offers VMs with GPUs to a client that names ``gpu-vms/v1``, and gives it their trust
    record. Whoever takes one of these parts away takes the capability away too."""
    from chutes.entrypoint import website_auth as auth

    assert "gpu-vms/v1" in auth.client_capabilities("vms")
    # The record of the review names the ordered GPUs, with a disk as large as they allow.
    ordered = {"identifier": "h200", "count": vm.count}
    record = {
        "schema": ovm.TRUST_RECORD_SCHEMA, "review_id": REVIEW, "vm_id": VM_ID, "reviewed_at": 1.0,
        "expires_at": 2.0, "owner": OWNER, "backend": "bare-metal", "tee_type": "tdx",
        "selector": dict(vm.selector), "release": RELEASE, "source": {"type": "seed"}, "zone": None,
        "ssh_public_key": SSH_KEY, "gpu": ordered, "os_volume_gb": {1: 1024, 8: 4096}[vm.count],
    }
    assert ovm.validate_trust_record(record) == record
    # The signed release is held to them.
    entry = rel.verify_entry(vm.entry_dict)
    assert rel.signed_gpus_problem(entry, ordered) is None
    assert rel.signed_gpus_problem(entry, {**ordered, "count": 9 - vm.count}) is not None
    assert rel.signed_gpus_problem(entry, None) is not None
    # NVIDIA verifies them before a key is sent.
    vm.refusal = "NVIDIA verdict overall is false"
    with pytest.raises(ovm.OwnerVmRefusal):
        unlock(vm)
    assert vm.asked and sent(vm) == []
    # A VM that ended without its owner's Stop says why, in a sentence.
    for code in ("no_capacity", "unlock_timeout", "not_offered", "release_changed", "launch_failed", "single_rented",
                 "board_rented", "board_restarts", "freeing", "size_closed"):
        for state in ("stopped", "failed"):
            line = ovm.stop_line({"state": state, "failure_code": f"vm_gpu_{code}"})
            assert line and line.endswith(".") and "vm_gpu" not in line
    # One that this program doesn't know is named, unless the answer has a cause that says more. Never text of its own.
    assert ovm.stop_line({"state": "stopped", "failure_code": "vm_host_disk_full"}) == "Stopped: the VM failed (vm_host_disk_full)."
    assert ovm.stop_line({"state": "stopped", "failure_code": "vm_host_disk_full", "stop_cause": "owner"}) == "Stopped by you."
    assert ovm.stop_line({"state": "stopped", "failure_code": "Free text."}) is None
    assert ovm.stop_line({"state": "running", "failure_code": "vm_host_disk_full"}) is None
    assert "end time" in ovm.stop_line({"state": "stopped", "stop_cause": "time_limit"})


def test_a_disk_that_takes_longer_than_the_claim_token_lives(vm):
    """The website's token for the VM ends while the boot stage still prepares the disk: the client gets
    a newer one for the same launch, and sends its claim, keys and commit once."""
    vm.stage0.polls_needed, waits = 6, []

    def sleep(seconds):
        waits.append(seconds)
        if len(waits) in (2, 4):
            vm.claim_token = f"aaaa.bbbb.new{len(waits)}"

    outcome = unlock(vm, sleep=sleep)
    assert outcome.kind == "unlocked" and len(waits) >= 4
    paths = [path for method, path in vm.stage0.requests if method == "POST"]
    assert paths == ["/owner-vm/v1/claim", "/owner-vm/v1/keys", "/owner-vm/v1/commit"]
    assert outcome.connection["claim_token"] == "aaaa.bbbb.new4"


@pytest.mark.parametrize("change", ["another launch", "no answer"])
def test_a_token_of_another_launch_is_not_used(vm, monkeypatch, change):
    vm.stage0.polls_needed, waits, connection = 6, [], vm.platform.connection

    def sleep(seconds):
        waits.append(seconds)
        vm.claim_token = "aaaa.bbbb.dddd"

    def newer(state):
        answer = connection(state)
        if waits and change == "no answer":
            raise ovm.OwnerVmRefusal("broker_unavailable", "the website did not answer")
        if waits:
            answer["bare_metal"]["launch_generation"] += 1
        return answer

    monkeypatch.setattr(vm.platform, "connection", newer)
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm, sleep=sleep)
    assert refused.value.code == "claim_token_invalid" and len(waits) == 1


def unlock(world, **options):
    return world.client(verify=None, **options).run()


def sent(world):
    """What the client sent to the boot stage that only a verified VM may get."""
    return [request for request in world.stage0.requests if request[0] == "POST"]


def test_the_keys_go_out_after_the_gpus_verified(vm):
    client = vm.client(verify=None)
    assert client.run().kind == "unlocked"
    requests = vm.stage0.requests
    assert requests.index(EVIDENCE) < requests.index(CLAIM)
    # NVIDIA verified every GPU and switch once: the TLS key stayed the same through the unlock.
    assert vm.asked == [(vm.count, 4 if vm.count == 8 else 0)]
    assert requests.count(EVIDENCE) == 1
    gpu = "1 GPU" if vm.count == 1 else "8 GPUs"
    assert (f"gpus: NVIDIA verified {gpu} on fresh evidence, bound to this channel (the signed release is for H200)"
            in vm.lines)
    # The next boot has another TLS key, and its GPUs are verified again.
    vm.new_boot()
    vm.boot()
    assert client.run().kind == "unlocked" and len(vm.asked) == 2


@pytest.mark.parametrize(
    "changes, code, text",
    [
        ({"refusal": "NVIDIA verdict overall is false"}, "evidence_failed", "NVIDIA verdict overall is false"),
        ({"document": {"evidence": []}}, "evidence_failed", "signed device count"),
        ({"document": {"gpu_nonce": "0" * 64}}, "evidence_failed", "not bound to this attested TLS key"),
        ({"document": {"gpu": gpus(2)}}, "evidence_failed", "differs from the signed manifest"),
        ({"placement": {"vm_id": "00000000-0000-4000-8000-0000000000ff"}}, "instance_identity_mismatch",
         "not for this VM and this launch"),
        ({"placement": {"launch_generation": 7}}, "instance_identity_mismatch", "not for this VM and this launch"),
    ],
)
def test_nothing_is_sent_to_a_vm_whose_gpus_do_not_verify(vm, changes, code, text):
    vm.refusal, vm.changes = changes.get("refusal"), changes
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm)
    assert refused.value.code == code and text in refused.value.text
    if code == "evidence_failed":
        assert "this VM's GPUs could not be verified, so no key was sent to it" in refused.value.text
        assert "Stop the VM, start it again and unlock it." in refused.value.text
    assert sent(vm) == []


def test_the_token_is_not_presented_for_gpu_evidence_to_an_unverified_machine(vm):
    vm.hw_tdx["rtmr2"] = "66" * 48
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm)
    assert refused.value.code == "evidence_failed" and "rtmr2" in refused.value.text
    assert EVIDENCE not in vm.stage0.requests and vm.asked == [] and sent(vm) == []


def test_evidence_that_is_still_collected_is_asked_for_again(vm):
    vm.answers = [409, 503]
    assert unlock(vm).kind == "unlocked"
    assert vm.stage0.requests.count(EVIDENCE) == 3
    vm.new_boot()
    vm.boot()
    vm.answers = [404]
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm)
    assert refused.value.code == "evidence_failed" and "HTTP 404" in refused.value.text and sent(vm) == []


def test_without_an_answer_from_nvidia_the_unlock_may_be_run_again(vm):
    from chutes import cli_contract
    from chutes_attest.tdx_verify import VerifierUnavailable

    vm.refusal = VerifierUnavailable("no answer within 60 s")
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm)
    error = cli_contract.classify(refused.value)
    assert (error.code, error.exit_code) == ("verifier_no_answer", cli_contract.EXIT_PLATFORM)
    assert error.retryable and refused.value.code in ovm.TRANSIENT and sent(vm) == []


def test_a_verifier_that_says_nothing_about_the_gpus_is_not_enough(vm):
    """An older chutes-attest, or one that skips the GPUs: the machine alone verified."""
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        vm.client().run()  # the stand-in that compares the machine's registers only
    assert refused.value.code == "evidence_failed"
    assert "this VM's GPUs could not be verified" in refused.value.text and sent(vm) == []


def test_an_unlock_over_ssh_checks_the_gpus_too(vm, monkeypatch):
    state = st.load(VM_ID)
    monkeypatch.setattr(ssh_unlock.st, "load", lambda vm_id: {**state, "access": {"document": {}}})
    vm.refusal = "NVIDIA verdict overall is false"
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        ssh_unlock.run(VM_ID, client=vm.client(verify=None))
    assert "this VM's GPUs could not be verified" in refused.value.text and sent(vm) == []


@pytest.mark.parametrize("change", ["no GPUs", "other GPUs"])
def test_a_release_without_the_approved_gpus_is_refused(vm, change):
    """The website names another signed artifact of the same release, with the same registers."""
    other = None if change == "no GPUs" else {**gpus(vm.count), "profile_contract_sha256": "8" * 64}
    entry = vm.publisher.entry("bare-metal", "tdx", gpu=other)
    vm.catalog_entries, vm.selector = [entry], dict(entry["selector"])
    with pytest.raises(ValueError) as refused:
        unlock(vm)
    assert refused.value.code == "stage0_not_approved" and vm.stage0.requests == []


@pytest.mark.parametrize("stated", ["gpu", "cpu"])
def test_a_vm_that_says_it_has_gpus_needs_a_release_that_names_them(tmp_path, monkeypatch, stated):
    """Neither the review nor the signed release names GPUs, but the verified VM does itself."""
    world = World(tmp_path, monkeypatch)
    identity = world.stage0.identity
    monkeypatch.setattr(world.stage0, "identity", lambda: {**identity(), "compute_type": stated})
    try:
        if stated == "cpu":
            assert world.client().run().kind == "unlocked" and sent(world)
            return
        with pytest.raises(ovm.OwnerVmRefusal) as refused:
            world.client().run()
        assert refused.value.code == "evidence_failed" and sent(world) == []
        assert "says that it has GPUs, but its signed release names none" in refused.value.text
    finally:
        world.close()


@pytest.mark.parametrize("change", [{"count": 4}, {"identifiers": ["h100"]}])
def test_a_boot_update_to_other_gpus_is_none_for_this_vm(vm, change):
    """Another number or model under the same names of profile and shape."""
    new = vm.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE],
                             gpu={**gpus(vm.count), **change})
    fresh = catalog(vm, vm.entry_dict, new)
    with pytest.raises(rel.ReleaseRefusal) as refused:
        rel.plan_boot_update(vm.state(), vm.selector, fresh)
    assert refused.value.code == "boot_update_nothing_new"
    with pytest.raises(rel.ReleaseRefusal) as refused:
        rel.plan_boot_update(vm.state(), vm.selector, fresh, release=NEXT_RELEASE)
    assert refused.value.code == "boot_update_target_unavailable"


def test_a_boot_update_names_changed_gpus(vm):
    new = vm.publisher.entry("bare-metal", "tdx", release=NEXT_RELEASE, supersedes=[RELEASE],
                             gpu={**gpus(vm.count), "profile_contract_sha256": "8" * 64})
    old = rel.verify_entry(vm.entry_dict)
    lines = rel._diff_lines(old, rel.verify_entry(new))
    assert any(line.startswith("gpu: ") and "8" * 64 in line for line in lines)
    assert json.loads(old.raw_manifest)["gpu"] == old.gpu


# --- one GPU on either half of a board ----------------------------------------------------------------


def half(publisher, n, **options):
    """The entry of a one-GPU VM on half ``n`` of the board: the same size, other GPU slots and RTMR0."""
    slot = {0: "0000:81:00.0", 1: "0000:a1:00.0"}[n]
    gpu = {**gpus(1), "shape_id": f"h200-1gpu-n{n}", "guest_pci_slots": [slot]}
    return publisher.entry("bare-metal", "tdx", gpu=gpu, vcpus=14, memory_mib=229376,
                           hw_tdx={**HW_TDX, "rtmr0": f"0{n}" * 48}, **options)


@pytest.fixture(params=[0, 1])
def halves(request, tmp_path, monkeypatch):
    """A VM on one half, and a catalog that names both halves of its release."""
    world = World(tmp_path, monkeypatch)
    own, other = half(world.publisher, request.param), half(world.publisher, 1 - request.param)
    st.update(VM_ID, lambda value: value.update(
        stage0={"approved": [rel.approval_for(rel.verify_entry(own))], "next_boot": None}))
    world.selector = dict(own["selector"])
    yield world, request.param, own, other
    world.close()


def catalog(world, *entries):
    return rel.fresh_entries(world.publisher.envelope(list(entries)), profile="vms")


def test_the_other_half_of_the_board_is_no_update(halves):
    world, _n, own, other = halves
    fresh = catalog(world, other, own)
    assert rel.resolve(world.state(), world.selector, fresh).entry.selector == own["selector"]
    assert rel.unapproved_variants(world.state(), world.selector, fresh, RELEASE) == []
    with pytest.raises(rel.ReleaseRefusal) as refused:
        rel.plan_boot_update(world.state(), world.selector, fresh)
    assert refused.value.code == "boot_update_nothing_new"


def test_a_boot_update_stays_on_the_vms_half_of_the_board(halves):
    world, n, own, other = halves
    new = [half(world.publisher, m, release=NEXT_RELEASE, supersedes=[RELEASE]) for m in (0, 1)]
    plan = rel.plan_boot_update(world.state(), world.selector, catalog(world, other, own, *new))
    assert plan.kind == "release" and plan.target.selector == new[n]["selector"]
    assert plan.target.gpu["shape_id"] == f"h200-1gpu-n{n}"


def test_an_expired_claim_token_is_a_refusal_to_try_again(vm):
    claims = base64.urlsafe_b64encode(json.dumps({"exp": 1}).encode()).decode().rstrip("=")
    vm.claim_token = f"aaaa.{claims}.cccc"
    with pytest.raises(ovm.OwnerVmRefusal) as refused:
        unlock(vm)
    assert refused.value.code == "claim_token_expired" and refused.value.code in ovm.TRANSIENT
    assert "run the command again" in refused.value.text and sent(vm) == []
