"""Unlock over SSH: the SSH gateway's check of an owner VM's stage 0.

The gateway (ssh.chutes.ai) runs ``chutes vm ssh-unlock VM_ID --out FILE`` unprivileged, with the
state and trust file it saved at the review, for an owner VM reviewed with "Unlock over SSH". It
makes ``chutes vm unlock``'s checks of stage 0 and requires the event log to be empty or this boot's
``ssh-unlock-event`` for H(document), optionally followed by the handover. It then posts
``/owner-vm/v1/ssh-unlock`` over the attested channel and writes
``chutes-owner-vm/v1/ssh-unlock-session`` to ``FILE``: the state, the boot's WireGuard server key,
the unlock sshd's host key, their endpoint, the attested certificate's sha256 and the claim token.
No key of the owner's is involved.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Callable, Optional

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_state as st

SESSION_SCHEMA = st.PREFIX + "ssh-unlock-session"
REQUEST_SCHEMA = st.PREFIX + "ssh-unlock"
ANSWER_SCHEMA = st.PREFIX + "ssh-unlock-answer"
EVENT = st.PREFIX + "ssh-unlock-event"
ANSWER_KEYS = frozenset(
    {
        "schema",
        "vm_id",
        "boot_id",
        "state",
        "refusal",
        "server_wireguard_key",
        "listen_port",
        "peer_address",
        "unlock_host_key",
        "owner_host_key",
    }
)
STATES = ("new", "locked", "unlocking", "handing_over", "refused")
_SSH = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,3}")


def check_log(log, state: dict, boot_id: str) -> None:
    """The event log of an unlock-over-SSH boot: nothing yet, this boot's ssh-unlock event for this
    document, then at most this boot's handover. ``log`` None: no register (bare-metal SEV-SNP; its
    binding is the launch's HOST_DATA, which the instance identity check covered)."""
    if not log:
        return
    digest = st.key_set_sha256(state)
    first = log[0]
    if first.label != EVENT or first.body != {
        "vm_id": state["vm_id"],
        "boot_id": boot_id,
        "document_sha256": digest,
    }:
        raise ovm.OwnerVmRefusal(
            "event_log_foreign",
            "stage 0's event log does not begin with this VM's unlock over SSH in this boot",
        )
    rest = log[1:]
    if len(rest) > 1 or (
        rest
        and (
            rest[0].label != ovm.HANDOVER_EVENT
            or rest[0].body.get("vm_id") != state["vm_id"]
            or rest[0].body.get("boot_id") != boot_id
        )
    ):
        raise ovm.OwnerVmRefusal("event_log_foreign", "stage 0's event log holds other events")


def validate_answer(value, state: dict, boot_id: str) -> dict:
    def bad(text):
        return ovm.OwnerVmRefusal("stage0_answer_invalid", f"the ssh-unlock answer is not valid: {text}")

    if not isinstance(value, dict) or set(value) != ANSWER_KEYS or value["schema"] != ANSWER_SCHEMA:
        raise bad("its keys differ")
    if value["vm_id"] != state["vm_id"] or value["boot_id"] != boot_id:
        raise bad("it names another VM or boot")
    if value["state"] not in STATES:
        raise bad("unknown state")
    refusal = value["refusal"]
    if refusal is not None and (not isinstance(refusal, str) or not re.fullmatch(r"[a-z0-9_]{1,64}", refusal)):
        raise bad("the refusal is not a code")
    try:
        st.unb64(value["server_wireguard_key"], "server_wireguard_key", 32)
    except ValueError:
        raise bad("the WireGuard key is not 32 bytes") from None
    if type(value["listen_port"]) is not int or not 1 <= value["listen_port"] <= 65535:
        raise bad("listen_port")
    if value["peer_address"] != "10.66.0.2/32":
        raise bad("the gateway's peer address is not 10.66.0.2/32")
    for name in ("unlock_host_key", "owner_host_key"):
        line = value[name]
        if line is None and name == "owner_host_key":
            continue
        if not isinstance(line, str) or not _SSH.fullmatch(line):
            raise bad(f"{name} is not one ssh-ed25519 key")
    return value


def cert_sha256(cert_pem: str) -> str:
    import ssl

    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_pem)).hexdigest()


def run(vm_id: str, *, client: Optional[ovm.OwnerVmClient] = None, echo: Callable = print) -> dict:
    """The gateway's check and ``ssh-unlock`` call; the session document."""
    client = client or ovm.OwnerVmClient(vm_id, echo=echo)
    state = st.load(vm_id)
    access = state.get("access")
    if access is None:
        raise ovm.OwnerVmRefusal("not_ssh_unlock", "this VM was not reviewed for unlock over SSH")
    connection, resolution, catalog_status = client.discover(state)
    entry = resolution.entry
    if connection["state"] == "running":
        # The owner OS runs (stage 0 handed over): nothing to unlock; the gateway's shell hop follows.
        return {"schema": SESSION_SCHEMA, "vm_id": vm_id, "state": "running"}
    if connection["state"] not in ovm.LIVE_STATES or connection["endpoint"] is None:
        raise ovm.OwnerVmRefusal("vm_not_running", f"the VM is {connection['state']}")
    if connection["claim_token"] is None:
        raise ovm.OwnerVmRefusal("vm_not_running", "the website names no claim token yet")
    gcp = state["backend"] == "gcp"
    gcp_identity = client._gcp_expected(state, connection, entry) if gcp else None
    guest = client.stage0_factory(connection)
    snp_measurement = client._firmware(guest, connection, entry) if gcp and state["tee_type"] == "sev-snp" else None
    tdx_values = client._tdx_firmware(guest, connection, entry) if ovm.gcp_tdx(state) else None
    obs = client._observe(state, connection, entry, guest, snp_measurement, False, gcp_identity,
                          catalog_status, False, tdx_values)
    releaser = client.releaser
    for check in (releaser._evidence, releaser._identity, releaser._status):
        decision = check(obs, state)
        if decision is not None:
            raise ovm.OwnerVmRefusal(decision.code or "refused", decision.text)
    boot_id = obs.status["boot_id"]
    check_log(obs.log, state, boot_id)
    message = {"schema": REQUEST_SCHEMA, "vm_id": vm_id, "document": access["document"]}
    answer = validate_answer(guest.ssh_unlock(obs.context, message), state, boot_id)
    endpoint = connection["endpoint"]
    return {
        "schema": SESSION_SCHEMA,
        "vm_id": vm_id,
        "boot_id": boot_id,
        "state": answer["state"],
        "refusal": answer["refusal"],
        "server_wireguard_key": answer["server_wireguard_key"],
        "unlock_host_key": answer["unlock_host_key"],
        "owner_host_key": answer["owner_host_key"],
        "endpoint": {"host": endpoint["host"], "wg_port": endpoint["wg_port"], "owner_port": endpoint["owner_port"]},
        "stage0_cert_sha256": cert_sha256(obs.evidence.cert_pem),
        "claim_token": connection["claim_token"],
    }


def write(path: Path, document: dict) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(document, stream, sort_keys=True)
