"""Unlock over SSH, the gateway's side of the client: the state's access document and its hash,
the trust record's access block, the client's checks of stage 0 and the ssh-unlock event log, the
session document, and the strict client's refusal of such a VM."""

import json

import pytest

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_ssh_unlock as ssh
from chutes.entrypoint import owner_vm_state as st
from owner_vm_support import SSH_KEY, VM_ID, World

GATEWAY_WG = "B" * 43 + "="


def access(key=SSH_KEY):
    return {
        "mode": "ssh-phrase/v1",
        "document": {
            "mode": "ssh-phrase/v1",
            "ssh_authorized_keys": [" ".join(key.split()[:2])],
            "gateway_wireguard_key": GATEWAY_WG,
        },
    }


def phrase_world(tmp_path, monkeypatch, **kwargs):
    world = World(tmp_path, monkeypatch, **kwargs)

    def mutate(value):
        value["access"] = access()

    st.update(VM_ID, mutate)
    world.key_set_hash = st.key_set_sha256(world.state())
    return world


@pytest.fixture
def world(tmp_path, monkeypatch):
    value = phrase_world(tmp_path, monkeypatch)
    yield value
    value.close()


def test_the_bound_hash_is_the_documents(world):
    state = world.state()
    document = state["access"]["document"]
    assert st.key_set_sha256(state) == st.document_sha256(document)
    assert st.document_sha256(document) == st.sha256_hex(
        b"chutes-owner-vm/v1/claim-key-set\0" + st.canonical(document)
    )
    assert st.key_set_sha256(state) != st.claim_key_set_sha256(state["keys"]["claim_key_set"])


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.update(mode="other"),
        lambda a: a["document"].update(mode="other"),
        lambda a: a["document"].update(ssh_authorized_keys=[]),
        lambda a: a["document"].update(gateway_wireguard_key="AAAA"),
        lambda a: a.update(extra=1),
    ],
)
def test_a_bad_access_block_is_refused(world, change):
    value = world.state()
    change(value["access"])
    with pytest.raises(st.StateError):
        st.validate(value)


def test_the_session_checks_stage0_and_posts_the_document(world):
    session = ssh.run(VM_ID, client=world.client())
    s0 = world.stage0
    assert session["schema"] == "chutes-owner-vm/v1/ssh-unlock-session"
    assert (session["vm_id"], session["boot_id"], session["state"]) == (VM_ID, s0.boot_id, "new")
    assert session["server_wireguard_key"] == world.wg_server_public
    assert session["unlock_host_key"].startswith("ssh-ed25519 ")
    assert session["owner_host_key"] is None
    assert session["endpoint"] == {"host": "127.0.0.1", "wg_port": 51820, "owner_port": s0.port}
    assert session["stage0_cert_sha256"] == ssh.cert_sha256(s0.cert_pem)
    assert session["claim_token"] == world.claim_token
    assert ("POST", "/owner-vm/v1/ssh-unlock") in s0.requests
    # A later call of the same boot replays this document's event and is accepted.
    assert ssh.run(VM_ID, client=world.client())["state"] == "new"
    assert [label for label, _raw, _digest in s0.events] == [ssh.EVENT]


def test_a_running_vm_has_nothing_to_unlock(world):
    world.platform_state = "running"
    assert ssh.run(VM_ID, client=world.client()) == {
        "schema": "chutes-owner-vm/v1/ssh-unlock-session",
        "vm_id": VM_ID,
        "state": "running",
    }
    assert world.stage0.requests == []


def test_a_foreign_claim_of_the_boot_is_refused(world):
    world.stage0.foreign_claim()
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ssh.run(VM_ID, client=world.client())
    assert caught.value.code == "event_log_foreign"
    assert ("POST", "/owner-vm/v1/ssh-unlock") not in world.stage0.requests


def test_an_event_for_another_document_or_boot_is_refused(world):
    state = world.state()
    good = ovm.Event(ssh.EVENT, {"vm_id": VM_ID, "boot_id": "b", "document_sha256": st.key_set_sha256(state)}, "")
    ssh.check_log([], state, "b")
    ssh.check_log(None, state, "b")
    ssh.check_log([good], state, "b")
    handover = ovm.Event(ovm.HANDOVER_EVENT, {"vm_id": VM_ID, "boot_id": "b", "result_sha256": "0" * 64}, "")
    ssh.check_log([good, handover], state, "b")
    for log in (
        [good],  # another boot
        [ovm.Event(ssh.EVENT, {**good.body, "document_sha256": "0" * 64}, "")],
        [good, handover, handover],
        [good, ovm.Event(ovm.RESCUE_EVENT, handover.body, "")],
    ):
        with pytest.raises(ovm.OwnerVmRefusal):
            ssh.check_log(log, state, "other" if log == [good] else "b")


def test_failed_evidence_is_refused_before_any_post(world):
    world.hw_tdx["mrtd"] = "99" * 48
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ssh.run(VM_ID, client=world.client())
    assert caught.value.code == "evidence_failed"
    assert ("POST", "/owner-vm/v1/ssh-unlock") not in world.stage0.requests


def test_a_strict_state_is_not_unlocked_over_ssh(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    try:
        with pytest.raises(ovm.OwnerVmRefusal) as caught:
            ssh.run(VM_ID, client=world.client())
        assert caught.value.code == "not_ssh_unlock"
    finally:
        world.close()


def test_the_strict_client_refuses_an_ssh_unlock_vm(world):
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        world.client().run()
    assert caught.value.code == "ssh_unlock_vm"


def test_bad_answers_are_refused(world):
    state = world.state()
    good = {
        "schema": ssh.ANSWER_SCHEMA, "vm_id": VM_ID, "boot_id": "b", "state": "locked", "refusal": None,
        "server_wireguard_key": GATEWAY_WG, "listen_port": 51820, "peer_address": "10.66.0.2/32",
        "unlock_host_key": "ssh-ed25519 AAAA", "owner_host_key": None,
    }
    assert ssh.validate_answer(dict(good), state, "b") == good
    for change in (
        {"boot_id": "c"}, {"state": "odd"}, {"peer_address": "10.66.0.3/32"}, {"unlock_host_key": "ssh-rsa AAAA"},
        {"server_wireguard_key": "AAAA"}, {"listen_port": 0}, {"refusal": "Not A Code"}, {"extra": 1},
        {"owner_host_key": "nope"},
    ):
        with pytest.raises(ovm.OwnerVmRefusal):
            ssh.validate_answer({**good, **change}, state, "b")


def test_the_record_names_access_for_its_own_key_and_the_seed_only():
    record = {
        "schema": ovm.TRUST_RECORD_SCHEMA, "review_id": "8b7a6c1e-2f3d-4e5a-9b8c-7d6e5f4a3b2c",
        "vm_id": VM_ID, "reviewed_at": 1.0, "expires_at": 2.0, "owner": "44444444-4444-4444-8444-444444444444",
        "backend": "bare-metal", "tee_type": "tdx",
        "selector": {"runtime": "vm", "tee_type": "tdx", "artifact_id": "a", "vcpus": 4, "memory_mib": 16384},
        "release": "s0-2604.8", "os_volume_gb": 64, "source": {"type": "seed"}, "ssh_public_key": SSH_KEY,
        "zone": None,
    }
    assert ovm.validate_trust_record(dict(record))
    assert ovm.validate_trust_record({**record, "access": access()})
    other = access("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOth")
    with pytest.raises(ValueError):
        ovm.validate_trust_record({**record, "access": other})
    with pytest.raises(ValueError):
        ovm.validate_trust_record(
            {**record, "access": access(), "source": {"type": "image", "image_id": VM_ID}}
        )


def test_the_cli_writes_the_session_file(world, tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from chutes.entrypoint import vm

    client = world.client()
    monkeypatch.setattr(ovm, "OwnerVmClient", lambda vm_id, **kwargs: client)
    out = tmp_path / "session.json"
    result = CliRunner().invoke(vm.vm_app, ["ssh-unlock", VM_ID, "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text())["vm_id"] == VM_ID
    result = CliRunner().invoke(vm.vm_app, ["ssh-unlock", VM_ID, "--out", str(out)])
    assert result.exit_code == 2  # the file is new each run
