"""Test support for the owner-VM client: ``FakeStage0`` (the ``chutes-owner-vm/v1`` stage-0
protocol over HTTPS, with adversary knobs), ``FakeVerifier`` (chutes-attest ``verify_instance``
on the stage 0's values), ``FakePlatform`` (the website), a test-signed catalog, and GCE
launch-endorsement and GCP TDX test PKIs.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import functools
import hashlib
import http.server
import json
import os
import secrets
import ssl
import struct
import subprocess
import threading
import time
import uuid
from concurrent.futures import Future
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_tdx as tdx
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import website_auth as auth

OWNER = "44444444-4444-4444-8444-444444444444"
REVIEW = "8b7a6c1e-2f3d-4e5a-9b8c-7d6e5f4a3b2c"
VM_ID = str(uuid.uuid5(uuid.UUID(OWNER), REVIEW))
TOKEN = "cwc_" + "t" * 43
CLAIM_TOKEN = "aaaa.bbbb.cccc"
RELEASE = "s0-2604.1"
NEXT_RELEASE = "s0-2604.2"
BASELINE = "AB" * 48
PROJECT = "example-project"
ZONE = "us-central1-a"
INSTANCE_ID = 7351234567890
GCP_FIRMWARE = "5d" * 48
HW_TDX = {"mrtd": "11" * 48, "rtmr0": "22" * 48, "rtmr1": "33" * 48, "rtmr2": "44" * 48}
ZERO_MR = "0" * 96
# GCP TDX: the first PZID vector (synthetic ids, us-central1-a) is the instance.
ASSETS = Path(__file__).resolve().parent / "fixtures" / "owner_vm_gcp_tdx"
PZID_VECTORS = json.loads((ASSETS / "gcp-tdx-pzid-vectors.json").read_text())
PZID_VECTOR = PZID_VECTORS["vectors"][0]
TDX_PROJECT_NUMBER = PZID_VECTOR["project_number"]
TDX_INSTANCE_ID = PZID_VECTOR["instance_id"]
TDX_PPID = PZID_VECTOR["ppid"]
TDX_MRTD = "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5"
TDX_XFAM = "e702060000000000"
TDX_CFV = bytes([0xC5]) * 0x2000
RTMR0_TEMPLATE = {"profile_id": "tdx-c3-standard-4-pd1", "profile_sha256": "ab" * 32,
                  "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "33" * 48, "44" * 48]}
# Two ACPI host variants of that profile: the same events but the ACPI ones (here the second).
ACPI2_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi2-pd1", "profile_sha256": "ac" * 32,
                  "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a2" * 48, "44" * 48]}
ACPI3_TEMPLATE = {"profile_id": "tdx-c3-standard-4-acpi3-pd1", "profile_sha256": "ad" * 32,
                  "before_cfv": "11" * 48, "after_cfv": ["22" * 48, "a3" * 48, "44" * 48]}
HW_SNP = {"measurement": "55" * 48, "policy": 0x30000, "processor_model": "Genoa",
          "min_tcb": {"bootloader": 9, "tee": 0, "snp": 21, "microcode": 72}, "expected_vmpl": 0}
HW_PCRS = {"4": "a4" * 32, "7": "a7" * 32, "8": "a8" * 32, "9": "a9" * 32}
SECURITY_FLAGS = {"2": True, "3": False, "4": True, "5": False}


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


PART = 64 * 1024 * 1024


def store_record(image_id, *, state="ready", name="noble", os_label="ubuntu-24.04", plaintext_bytes=3 * 1024**3,
                 plaintext_sha256="3" * 64, ciphertext_bytes=None, ciphertext_sha256="2" * 64,
                 header_sha256="1" * 64):
    """The image store's record (its describe answer), as the website relays it."""
    sealed = ciphertext_bytes or plaintext_bytes + 21 * -(-plaintext_bytes // (4 * 1024**2)) + 300
    return {
        "image_id": image_id, "name": name, "os": os_label, "state": state,
        "format": "chutes-owner-vm/v1/image", "plaintext_bytes": plaintext_bytes,
        "plaintext_sha256": plaintext_sha256, "ciphertext_bytes": sealed,
        "ciphertext_sha256": ciphertext_sha256, "header_sha256": header_sha256,
        "part_size": PART, "parts": -(-sealed // PART), "created_at": "2026-10-20T03:00:00+00:00",
        "upload_expires_at": "2026-10-27T03:00:00+00:00",
        "completed_at": "2026-10-20T04:00:00+00:00" if state == "ready" else None, "deleted_at": None,
    }


def read_grant(record, vm_id, url="https://objects.example/i?versionId=v1&sig=x"):
    """The website's ``read-grant`` answer for ``record``."""
    return {**record, "schema": "chutes-owner-vm/v1/image-read-grant", "vm_id": vm_id,
            "download_url": url, "download_expires_in": 900, "expires_at": int(time.time()) + 900}


def _pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def ssh_line() -> str:
    key = ed25519.Ed25519PrivateKey.generate()
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")


SSH_KEY = ssh_line()
HOST_KEY = ssh_line()
RESCUE_KEY = ssh_line()


# --- the catalog -----------------------------------------------------------------------------------


def manifest_document(backend, tee, artifact_id, *, hw_tdx=None, hw_snp=None, pcrs=None):
    document = {
        "schema_version": 1,
        "image": artifact_id,
        "image_version": RELEASE,
        "provider": "gcp" if backend == "gcp" else "bare-metal",
        "tee_type": tee,
    }
    if tee == "tdx":
        document["measurements"] = {**(hw_tdx or HW_TDX), "rtmr3": BASELINE}
        if backend == "gcp":
            # Replaced by the endorsed MRTD and the template's RTMR0; MR_OWNER is the client's PZID.
            document["measurements"].update(mrtd="00" * 48, rtmr0="00" * 48, td_identity={"xfam": TDX_XFAM})
    else:
        snp = dict(hw_snp or HW_SNP)
        if backend == "gcp":
            snp["measurement"] = "00" * 48  # replaced by the endorsed firmware value
            snp["vtpm_pcrs"] = dict(pcrs or HW_PCRS)
            snp["vtpm_security_flags"] = dict(SECURITY_FLAGS)
        document["snp"] = snp
    return document


def owner_block(backend, tee, *, release=RELEASE, supersedes=(), status="active", variant=None,
                rtmr0_alternatives=None, data_volumes=False, pd2_template=None, pd2_alternatives=None):
    block = _owner_block(backend, tee, release=release, supersedes=supersedes, status=status, variant=variant,
                         rtmr0_alternatives=rtmr0_alternatives)
    if data_volumes:
        # The v2 block of a release that takes data volumes.
        from owner_vm_volume_support import PD2_TEMPLATE

        block.update(schema=rel.STAGE0_ENTRY_SCHEMA_V2, features=[rel.DATA_VOLUMES_FEATURE],
                     data_volumes={"max_per_vm": 1})
        if backend == "gcp" and tee == "tdx":
            block["gcp"]["data_volume_rtmr0"] = {"1": {"rtmr0_template": copy.deepcopy(pd2_template or PD2_TEMPLATE)}}
            if pd2_alternatives:  # the count's attached-later boot-order variant
                block["gcp"]["data_volume_rtmr0"]["1"]["rtmr0_alternatives"] = copy.deepcopy(pd2_alternatives)
    return block


def _owner_block(backend, tee, *, release, supersedes, status, variant, rtmr0_alternatives):
    binding = rel.BINDINGS[(backend, tee)]
    return {
        "schema": rel.STAGE0_ENTRY_SCHEMA,
        "release": release,
        "variant": variant,
        "backend": backend,
        "kernel_release": "7.0.0-14-generic",
        "seed": {"os": "ubuntu-26.04", "sha256": "5e" * 32},
        "ownership_binding": binding,
        "register_baseline": BASELINE if binding == "rtmr3" else None,
        "gce_image": "chutes-owner-vm-s0-2604-1" if backend == "gcp" else None,
        "gcp": (
            {"project_id": PROJECT, "zones": [ZONE, "us-central1-b"], "min_endorsed_at": "2026-01-01T00:00:00Z",
             **({"project_number": TDX_PROJECT_NUMBER, "rtmr0_template": copy.deepcopy(RTMR0_TEMPLATE)}
                if tee == "tdx" else {}),
             **({"rtmr0_alternatives": copy.deepcopy(rtmr0_alternatives)} if rtmr0_alternatives else {})}
            if backend == "gcp" else None
        ),
        "supersedes": list(supersedes),
        "status": status,
    }


class Publisher:
    """The test catalog publisher and the entries' manifest key."""

    def __init__(self, tmp_path, monkeypatch):
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        path = tmp_path / "publisher.pem"
        path.write_bytes(_pem(self.root))
        original = auth._profile
        monkeypatch.setattr(auth, "_profile", lambda name: {**original(name), "publisher": path})

    def entry(self, backend, tee, *, artifact_id=None, vcpus=4, memory_mib=16384, release=RELEASE,
              supersedes=(), status="active", variant=None, hw_tdx=None, hw_snp=None, pcrs=None,
              rtmr0_alternatives=None, data_volumes=False, pd2_template=None, pd2_alternatives=None,
              gpu=None):
        artifact_id = artifact_id or str(uuid.uuid4())
        document = manifest_document(backend, tee, artifact_id, hw_tdx=hw_tdx, hw_snp=hw_snp, pcrs=pcrs)
        if gpu is not None:
            document["gpu"] = gpu
        document["image_version"] = release
        raw = json.dumps(document, sort_keys=True).encode()
        return {
            "selector": {"runtime": "vm", "tee_type": tee, "artifact_id": artifact_id,
                         "vcpus": vcpus, "memory_mib": memory_mib},
            "manifest": b64(raw),
            "manifest_signature": b64(self.manifest_key.sign(raw)),
            "manifest_key": _pem(self.manifest_key).decode(),
            "owner_vm": owner_block(backend, tee, release=release, supersedes=supersedes,
                                    status=status, variant=variant, rtmr0_alternatives=rtmr0_alternatives,
                                    data_volumes=data_volumes, pd2_template=pd2_template,
                                    pd2_alternatives=pd2_alternatives),
        }

    def envelope(self, entries, **changes):
        now = time.time()
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": entries,
            **changes,
        }
        raw = json.dumps(catalog).encode()
        return {"payload": b64(raw), "signature": b64(self.root.sign(raw))}


# --- the fake disk and stage 0 ---------------------------------------------------------------------


class FakeDisk:
    """The owner volume across boots: None (blank) or the LUKS header and the generation record."""

    def __init__(self):
        self.luks = None

    def header(self):
        return None if self.luks is None else self.luks["header_sha256"]


def _tls_identity(directory: Path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stage0")])
    import ipaddress

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / f"{secrets.token_hex(4)}.crt", directory / f"{secrets.token_hex(4)}.key"
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert_path, key_path, cert_pem.decode(), hashlib.sha256(spki).hexdigest()


class FakeStage0:
    """One boot of stage 0 (honest unless a knob says otherwise)."""

    def __init__(self, world, *, launch_generation=None):
        self.world = world
        self.boot_id = uuid.uuid4().hex
        self.release = world.booted_release
        self.launch_generation = launch_generation
        self.stage = "locked"
        self.refusal = None
        self.events = []  # (label, body bytes, digest hex)
        binding = world.binding
        self.algorithm = {"rtmr3": "sha384", "vtpm-pcr15": "sha256"}.get(binding)
        self.baseline = BASELINE.lower() if binding == "rtmr3" else "00" * 32
        self.register = bytes.fromhex(self.baseline) if self.algorithm else None
        self.claim = self.claim_sha = self.claim_key = None
        self.keys = self.result = self.result_sha = None
        self.committed = None
        self.progress_polls = 0
        self.polls_needed = 1
        self.reachable = True
        self.vanish_after_commit = False
        self.log_lag = 0  # the next N event-log reads omit the newest event (a register race)
        self.extra_log_events = []  # (label, body) shown in the log only (a lying log)
        self.tamper_result = None
        self.after_claim = None  # an adversary acting right after the honest claim
        self.firmware_measurement = GCP_FIRMWARE
        self.lie_source_sha256 = None  # the ownership event binds another source (an adversary)
        self.quote_tamper = None  # (body dict) -> body: the second quote's TD body (adversary)
        self.quotes = 0
        self.gpu_evidence = None  # (nonce) -> (status, document): a stage 0 with GPUs
        self.requests = []
        self.cert_path, self.key_path, self.cert_pem, self.spki = _tls_identity(world.tmp)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert_path, self.key_path)
        handler = functools.partial(_Handler, self)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    # -- the register --

    def extend(self, label, body):
        raw = st.canonical(body)
        digest = ovm.event_digest(label, raw, self.algorithm)
        self.register = hashlib.new(self.algorithm, self.register + bytes.fromhex(digest)).digest()
        self.events.append((label, raw, digest))

    def register_hex(self):
        return self.register.hex().upper() if self.register is not None else None

    def log_document(self):
        events = list(self.events)
        if self.log_lag:
            self.log_lag -= 1
            events = events[:-1]
        listed = [{"label": label, "digest": digest, "body_b64": b64(raw)} for label, raw, digest in events]
        for label, body in self.extra_log_events:
            raw = st.canonical(body)
            listed.append({"label": label, "digest": ovm.event_digest(label, raw, self.algorithm),
                           "body_b64": b64(raw)})
        return {
            "schema": ovm.EVENT_LOG_SCHEMA,
            "register": "rtmr3" if self.algorithm == "sha384" else "pcr15",
            "algorithm": self.algorithm,
            "baseline": self.baseline,
            "events": listed,
        }

    def td_quote(self, nonce):
        """A TDX v4 quote of this boot signed under the world's test PCK chain."""
        world = self.world
        body = {**{k: v.lower() for k, v in world.hw_tdx.items()}, "rtmr3": self.register.hex(),
                "mr_owner": world.mr_owner.lower(), "mr_config_id": ZERO_MR, "mr_owner_config": ZERO_MR,
                "xfam": TDX_XFAM, "td_attributes": "0000001000000000",
                "report_data": tdx.public_quote_slot(nonce) + self.spki}
        self.quotes += 1
        if self.quote_tamper is not None and self.quotes > 1:  # the pre-read stays honest
            body = self.quote_tamper(dict(body))
        return make_td_quote(body, world.pck)

    def foreign_claim(self):
        """A claim of this boot that the owner's client did not make."""
        body = {"vm_id": self.world.vm_id, "stage0_release": RELEASE, "claim_key_set_sha256": "f" * 64,
                "claim_key_spki_sha256": "e" * 64, "boot_id": self.boot_id,
                "stage0_spki_sha256": self.spki, "claim_sha256": "d" * 64, "source_sha256": None}
        if self.algorithm:
            self.extend(ovm.OWNERSHIP_EVENT, body)
        self.claim = {"foreign": True}
        self.stage = "claimed"

    # -- the protocol --

    def status(self):
        return {"stage": self.stage, "boot_id": self.boot_id, "release": self.release,
                "launch_generation": self.launch_generation, "refusal": self.refusal}

    def identity(self):
        return {"schema": "chutes.vm-owner-intent.v1", "vm_id": self.world.identity_vm_id,
                "owner_user_id": OWNER, "launch_generation": self.launch_generation or 1,
                "artifact_id": "ignored-by-owner-vm-clients"}

    def volumes_v2(self):
        """404 on a release without the feature; more data disks than the max answer
        ``volume_data_too_many`` before any header is read (an HTTP answer only)."""
        world = self.world
        if not world.data_feature:
            return 404, {"detail": "no route"}
        disks = sorted(world.data_disks.values(), key=lambda disk: disk.device_name)
        if len(disks) > world.max_data:
            return 409, {"refusal": "volume_data_too_many"}
        os_answer = self.volume()
        os_answer = {"state": "blank", "header_sha256": None, "header_bytes": None, "luks_uuid": None} \
            if os_answer["state"] == "blank" else os_answer
        return 200, {"os": os_answer, "data": [disk.discovery() for disk in disks]}

    def volume(self):
        disk = self.world.disk
        if disk.luks is None:
            return {"state": "blank"}
        return {"state": "luks2", "header_sha256": disk.luks["header_sha256"],
                "header_bytes": disk.luks["header_bytes"], "luks_uuid": disk.luks["uuid"]}

    def handle_claim(self, message):
        if self.claim is not None:
            return 409, {"refusal": "claim_already_made"}
        try:
            key_der = base64.b64decode(message["claim_key"])
            key = serialization.load_der_public_key(key_der)
        except (KeyError, ValueError):
            return 409, {"refusal": "claim_signature_invalid"}
        if message.get("schema") != ovm.CLAIM_SCHEMA or not ovm.verify_signature(message, key):
            return 409, {"refusal": "claim_signature_invalid"}
        key_set = message["claim_key_set"]
        if hashlib.sha256(key_der).hexdigest() not in key_set or st.claim_key_set_sha256(key_set) != self.world.key_set_hash:
            return 409, {"refusal": "claim_key_unexpected"}
        if message["vm_id"] != self.world.vm_id:
            return 409, {"refusal": "vm_id_mismatch"}
        if message["stage0_spki_sha256"] != self.spki:
            return 409, {"refusal": "claim_token_invalid"}
        source_sha256 = message.get("source_sha256", "absent")
        if source_sha256 == "absent" or (source_sha256 is not None and (
                message["mode"] != "first_claim" or len(str(source_sha256)) != 64)):
            return 409, {"refusal": "claim_signature_invalid"}
        disk = self.world.disk
        if message["mode"] not in ("first_claim", "unlock", "recover"):
            return 409, {"refusal": "claim_signature_invalid"}
        if message["mode"] == "first_claim":
            if disk.luks is not None and not message["resume_first_claim"]:
                return 409, {"refusal": "volume_initialised"}
        else:
            # unlock and recover: the disk's header must be the claim's (recover: the header this
            # stage 0 reported in GET volume; the owner's key must then open it).
            if disk.luks is None:
                return 409, {"refusal": "volume_blank"}
            if message["expected_header_sha256"] != disk.luks["header_sha256"]:
                return 409, {"refusal": "header_mismatch"}
        if self.algorithm and self.register.hex() != self.baseline:
            return 409, {"refusal": "register_not_baseline"}
        self.claim, self.claim_key = message, key
        self.claim_sha = ovm.message_sha256(message)
        if self.algorithm:
            self.extend(ovm.OWNERSHIP_EVENT, {
                "vm_id": message["vm_id"], "stage0_release": self.release,
                "claim_key_set_sha256": st.claim_key_set_sha256(key_set),
                "claim_key_spki_sha256": hashlib.sha256(key_der).hexdigest(),
                "boot_id": self.boot_id, "stage0_spki_sha256": self.spki,
                "claim_sha256": self.claim_sha,
                "source_sha256": self.event_source_sha256(message["source_sha256"]),
            })
        self.stage = "claimed"
        if self.after_claim is not None:
            self.after_claim(self)
        return 200, {"stage": "claimed", "boot_id": self.boot_id}

    def handle_ssh_unlock(self, message):
        """Unlock over SSH (``/owner-vm/v1/ssh-unlock``): the document must hash to the bound key set; the
        boot's first call extends the ssh-unlock event; every call answers the same document."""
        if self.claim is not None:
            return 409, {"refusal": "claim_already_made"}
        document = (message or {}).get("document")
        if (message or {}).get("vm_id") != self.world.vm_id:
            return 409, {"refusal": "vm_id_mismatch"}
        if not isinstance(document, dict) or st.document_sha256(document) != self.world.key_set_hash:
            return 409, {"refusal": "claim_key_unexpected"}
        if getattr(self, "ssh_answer", None) is None:
            if self.algorithm:
                self.extend("chutes-owner-vm/v1/ssh-unlock-event", {
                    "vm_id": self.world.vm_id, "boot_id": self.boot_id,
                    "document_sha256": st.document_sha256(document)})
            self.ssh_answer = {
                "schema": "chutes-owner-vm/v1/ssh-unlock-answer", "vm_id": self.world.vm_id,
                "boot_id": self.boot_id, "state": "new" if self.world.disk.luks is None else "locked",
                "refusal": None, "server_wireguard_key": self.world.wg_server_public, "listen_port": 51820,
                "peer_address": "10.66.0.2/32",
                "unlock_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnlockHostKeyUnlockHostKeyUnlockHost00",
                "owner_host_key": None,
            }
        return 200, self.ssh_answer

    def event_source_sha256(self, claimed):
        """The ownership event's ``source_sha256`` (the claim's; a knob lies about it)."""
        return claimed if self.lie_source_sha256 is None else self.lie_source_sha256

    def handle_keys(self, message):
        if self.claim is None or self.keys is not None or self.claim.get("foreign"):
            return 409, {"refusal": "claim_key_mismatch"}
        from owner_vm_volume_support import keys_v2_problem, open_volume, session_refusal

        v2 = message.get("schema") == "chutes-owner-vm/v2/keys"
        schemas = (ovm.KEYS_SCHEMA, "chutes-owner-vm/v2/keys") if self.world.data_feature else (ovm.KEYS_SCHEMA,)
        if (message.get("schema") not in schemas or not ovm.verify_signature(message, self.claim_key)
                or message["boot_id"] != self.boot_id or message["claim_sha256"] != self.claim_sha):
            return 409, {"refusal": "claim_key_mismatch"}
        if v2 and keys_v2_problem(message, self.world.max_data, message.get("volume_key")):
            return 409, {"refusal": "claim_key_mismatch"}
        if v2 and self.claim["rescue"] and any(item["mode"] not in ("open", "recover") for item in message["volumes"]):
            return 409, {"refusal": "claim_key_mismatch"}  # a rescue only opens or recovers
        self.volume_keys = message.get("volumes")
        # The keys' source must hash to the claim's source_sha256 (null: the seed or none).
        source = message["source"]
        sent = ovm.image_source_sha256(source) if source and source.get("type") == "image" else None
        if sent != self.claim["source_sha256"]:
            return 409, {"refusal": "image_source_mismatch"}
        self.keys = message
        disk, claim = self.world.disk, self.claim
        rescue = claim["rescue"]
        if v2:
            refusal = session_refusal(self.world, message["volumes"])  # checked before the OS key or any volume key is used
            if refusal is not None:
                self.stage, self.refusal = "refused", refusal
                return 200, {}
        if claim["mode"] == "first_claim":
            if disk.luks is not None:
                if disk.luks["record"]["vm_id"] != self.world.vm_id or disk.luks["record"]["generation"] != 1:
                    self.stage, self.refusal = "refused", "volume_initialised"
                    return 200, {}
            disk.luks = {"uuid": str(uuid.uuid4()), "header_sha256": secrets.token_hex(32),
                         "header_bytes": 16 * 1024 * 1024, "volume_key": message["volume_key"],
                         "record": {"vm_id": self.world.vm_id, "generation": 0}}
            read = 0
        else:
            if message["volume_key"] != disk.luks["volume_key"]:
                # A wrong key is key_rejected in every mode (the API's heartbeat refusal list).
                self.stage, self.refusal = "refused", "key_rejected"
                return 200, {}
            if disk.luks["record"]["vm_id"] != self.world.vm_id:
                self.stage, self.refusal = "refused", "volume_foreign"
                return 200, {}
            read = disk.luks["record"]["generation"]
            if read < message["generation_floor"]:
                self.stage, self.refusal = "refused", "generation_stale"
                return 200, {}
        disk.luks["record"]["generation"] = read + 1
        source = message["source"]
        result = {
            "schema": ovm.RESULT_SCHEMA, "vm_id": self.world.vm_id, "boot_id": self.boot_id,
            "stage0_release": self.release, "generation_read": read, "generation_written": read + 1,
            "luks_uuid": disk.luks["uuid"], "header_sha256": disk.luks["header_sha256"],
            "header_bytes": disk.luks["header_bytes"], "ssh_host_keys": [HOST_KEY],
            "wireguard": {"server_public_key": self.world.wg_server_public, "listen_port": 51820,
                          "overlay_server_ip": "10.66.0.1",
                          "peers": [{"public_key": peer, "address": "10.66.0.2/32"}
                                    for peer in message["wireguard_peers"]]},
            "image_plaintext_sha256": source["plaintext_sha256"] if source and source["type"] == "image" else None,
            "rescue_host_key": RESCUE_KEY if rescue else None,
            "fs_check": "clean" if rescue else None,
            "fs_counters_ok": True,
        }
        if claim["mode"] == "recover":
            # What stage 0 reports for a recovery (the record it found; this launch, bare metal only).
            result["generation_record"] = {
                "vm_id": disk.luks["record"]["vm_id"], "generation": read, "stage0_release": self.release,
                "written_at": 1792250000, "ext4_kbytes_written": 4096, "jbd2_sequence": 7,
            }
            result["launch_generation"] = self.launch_generation
        if v2:
            outcomes = []
            for item in message["volumes"]:
                data_disk = self.world.data_disks[item["device_name"]]
                outcome = open_volume(item, data_disk, self.release, rescue=rescue)
                data_disk.uses.append((self.boot_id, item["mode"], outcome["status"]))
                outcomes.append(outcome)
            result = {**result, "schema": "chutes-owner-vm/v2/claim-result", "volumes": outcomes}
        if self.tamper_result is not None:
            result = self.tamper_result(copy.deepcopy(result))
        self.result = result
        self.result_sha = ovm.message_sha256(result)
        return 200, {"stage": "claimed"}

    def stage_now(self):
        if self.stage == "claimed" and self.result is not None:
            self.progress_polls += 1
            if self.progress_polls >= self.polls_needed:
                self.stage = "ready_for_commit"
        return self.stage

    def handle_commit(self, message, rescue):
        schema = ovm.RESCUE_COMMIT_SCHEMA if rescue else ovm.COMMIT_SCHEMA
        if self.result is None or message.get("schema") != schema or not ovm.verify_signature(message, self.claim_key):
            return 409, {"refusal": "commit_mismatch"}
        if message["result_sha256"] != self.result_sha or self.claim["rescue"] != rescue:
            return 409, {"refusal": "commit_mismatch"}
        if self.committed is None:
            self.committed = message
            if self.algorithm:
                self.extend(ovm.RESCUE_EVENT if rescue else ovm.HANDOVER_EVENT,
                            {"vm_id": self.world.vm_id, "boot_id": self.boot_id, "result_sha256": self.result_sha})
            self.stage = "rescue" if rescue else "handing_over"
            self.world.sealed = True
            if self.vanish_after_commit:
                self.reachable = False
        return 200, {"stage": self.stage}


class _Handler(http.server.BaseHTTPRequestHandler):
    def __init__(self, stage0, *args, **kwargs):
        self.stage0 = stage0
        super().__init__(*args, **kwargs)

    def log_message(self, *args):
        pass

    def _send(self, status, body):
        raw = st.canonical(body) if not isinstance(body, bytes) else body
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _route(self, method):
        s0 = self.stage0
        path = self.path.split("?", 1)[0]
        s0.requests.append((method, path))
        if not s0.reachable:
            return self._send(503, {"detail": "gone"})
        owner_routes = path.startswith(("/owner-vm/v1/", "/owner-vm/v2/")) and path not in (
            "/owner-vm/v1/event-log", "/owner-vm/v1/status")
        if (owner_routes or path in ("/vm/identity", "/gpu/owner-evidence")) and self.headers.get("Authorization") != f"Bearer {s0.world.claim_token}":
            return self._send(401, {"refusal": "claim_token_invalid"})
        body = None
        if method == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
        if (method, path) == ("GET", "/owner-vm/v1/event-log"):
            if not s0.algorithm:
                return self._send(404, {"detail": "no register"})
            return self._send(200, s0.log_document())
        if (method, path) == ("GET", "/owner-vm/v1/status"):
            s0.stage_now()
            return self._send(200, s0.status())
        if (method, path) == ("GET", "/tdx/quote"):
            if s0.world.tee != "tdx":
                return self._send(404, {"detail": "no route"})
            nonce = self.path.split("nonce=", 1)[1]
            return self._send(200, json.dumps(b64(s0.td_quote(nonce))).encode())
        if (method, path) == ("GET", "/snp/report"):
            report = bytearray(1184)
            struct.pack_into("<I", report, 0, 3)
            report[0x90:0x90 + 48] = bytes.fromhex(s0.firmware_measurement)
            return self._send(200, json.dumps(b64(bytes(report))).encode())
        if (method, path) == ("GET", "/vm/identity"):
            return self._send(200, s0.identity())
        if (method, path) == ("GET", "/gpu/owner-evidence") and s0.gpu_evidence is not None:
            return self._send(*s0.gpu_evidence(self.path.split("nonce=", 1)[1]))
        if (method, path) == ("GET", "/owner-vm/v1/volume"):
            return self._send(200, s0.volume())
        if (method, path) == ("GET", "/owner-vm/v2/volumes"):
            return self._send(*s0.volumes_v2())
        if (method, path) == ("POST", "/owner-vm/v1/claim"):
            return self._send(*s0.handle_claim(body))
        if (method, path) == ("POST", "/owner-vm/v1/keys"):
            return self._send(*s0.handle_keys(body))
        if (method, path) == ("GET", "/owner-vm/v1/progress"):
            # As the real stage 0: "waiting for keys" from the claim until it accepts keys.
            waiting = s0.stage == "claimed" and s0.keys is None
            return self._send(200, {"phase": "waiting for keys" if waiting else "writing the volume"})
        if (method, path) == ("GET", "/owner-vm/v1/result"):
            if s0.stage_now() not in ("ready_for_commit", "handing_over", "rescue") or s0.result is None:
                return self._send(409, {"refusal": "result_not_ready"})
            return self._send(200, s0.result)
        if (method, path) == ("POST", "/owner-vm/v1/commit"):
            return self._send(*s0.handle_commit(body, False))
        if (method, path) == ("POST", "/owner-vm/v1/rescue-commit"):
            return self._send(*s0.handle_commit(body, True))
        if (method, path) == ("POST", "/owner-vm/v1/ssh-unlock"):
            return self._send(*s0.handle_ssh_unlock(body))
        return self._send(404, {"detail": "no route"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


# --- the verifier stand-in ------------------------------------------------------------------------


class FakeVerifier:
    """chutes-attest's comparisons against the fake stage 0's hardware values and register."""

    def __init__(self, world):
        self.world = world
        self.manifests = []

    def __call__(self, connection, manifest, expected_gcp_identity):
        from chutes_attest.verifier import Check, VerificationResult

        world, s0 = self.world, self.world.stage0
        self.manifests.append(manifest)
        checks = [Check("channel_binding", True, "ok"), Check("nonce_freshness", True, "ok")]
        result = VerificationResult(passed=False, checks=checks, tee_type=world.tee,
                                    pinned_cert_pem=s0.cert_pem, pinned_cert_pubkey_sha256=s0.spki)
        if world.tee == "tdx":
            expected = manifest.measurements.as_upper()
            hardware = {**{k: v.upper() for k, v in world.hw_tdx.items()}, "rtmr3": s0.register_hex()}
            for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
                ok = expected[name] == hardware[name]
                if name == "rtmr0":
                    # chutes-attest accepts RTMR0 = rtmr0 or one exact ACPI-variant value.
                    ok = ok or hardware[name] in (getattr(manifest.measurements, "rtmr0_alternatives", None) or [])
                checks.append(Check(name, ok, "compare"))
            if world.backend == "gcp":
                from chutes_attest.quote import ParsedQuote

                assert expected_gcp_identity is None  # GCP TDX has no vTPM identity step
                identity = manifest.measurements.td_identity
                pinned = identity.pinned() if identity is not None else {}
                actual = {"mr_owner": world.mr_owner.upper(), "mr_config_id": ZERO_MR, "mr_owner_config": ZERO_MR}
                checks.append(Check("td_identity", all(actual[k] == pinned.get(k, ZERO_MR) for k in actual), "mr*"))
                checks.append(Check("gcp_identity", True, "unassured", skipped=True))
                result.quote = ParsedQuote(
                    version=4, att_key_type=2, tee_type=0x81, mrtd=hardware["mrtd"], rtmr0=hardware["rtmr0"],
                    rtmr1=hardware["rtmr1"], rtmr2=hardware["rtmr2"], rtmr3=hardware["rtmr3"],
                    report_data="00" * 64, xfam=TDX_XFAM.upper(), mr_config_id=ZERO_MR,
                    mr_owner=world.mr_owner.upper(), mr_owner_config=ZERO_MR, mr_seam="",
                )
        else:
            snp = manifest.snp
            if world.backend == "gcp":
                checks.append(Check("measurement", snp.measurement_upper() == s0.firmware_measurement.upper(), "fw"))
                quoted = {**{k: v.upper() for k, v in world.pcrs.items()}, "15": s0.register_hex()}
                for index, value in snp.vtpm_pcrs.items():
                    checks.append(Check(f"pcr{index}", quoted.get(index) == value.upper(), "pcr"))
                identity = world.gcp_identity
                ok = (
                    expected_gcp_identity is not None
                    and expected_gcp_identity["expected_project_id"] == identity["project_id"]
                    and expected_gcp_identity["expected_zone"] == identity["zone"]
                    and expected_gcp_identity["expected_instance_id"] == identity["instance_id"]
                )
                checks.append(Check("vtpm_quote", ok, "ak identity"))
                result.gcp_instance_identity = dict(identity) if ok else None
            else:
                checks.append(Check("measurement", snp.measurement_upper() == world.hw_snp["measurement"].upper(), "m"))
                from types import SimpleNamespace

                result.snp_report = SimpleNamespace(host_data=world.host_data(s0.launch_generation))
        result.passed = all(check.passed for check in checks)
        return result


# --- the platform -----------------------------------------------------------------------------------


class FakePlatform:
    def __init__(self, world):
        self.world = world
        self.calls = []

    def connection(self, state):
        return ovm.validate_connection(self.world.connection_answer(), state)

    def act(self, state, op, **body):
        self.calls.append((op, body))
        if op == "delete":
            self.world.platform_state = "deleting"
        return {"schema": ovm.VM_SCHEMA, "vm_id": state["vm_id"], "state": self.world.platform_state,
                **getattr(self.world, "stop_fields", {})}

    def volume(self, state, volume_id):
        self.calls.append(("volume-get", {"volume_id": volume_id}))
        view = self.world.api_views.get(volume_id)
        if view is None:
            raise ovm.OwnerVmRefusal("volume_not_found", "This volume was not found for your account (HTTP 404).")
        return copy.deepcopy(view)

    def image(self, state, image_id):
        from chutes.entrypoint import owner_vm_image as img

        self.calls.append(("read-grant", {"vm_id": state["vm_id"], "image_id": image_id}))
        return img.validate_grant(dict(self.world.image_record), state["vm_id"], image_id)


def at_once(question):
    """The program's question beside its wait, answered before it goes on (``OwnerVmClient(beside=...)``)."""
    answer = Future()
    answer.set_result(question())
    return answer


class World:
    """One owner VM end to end: the publisher, the state (made as trust save makes it), the disk,
    the current boot's stage 0, the verifier and the platform."""

    def __init__(self, tmp_path, monkeypatch, *, backend="bare-metal", tee="tdx", backup=True,
                 fresh_catalog=True, **entry_options):
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.tmp = tmp_path
        monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
        monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
        self.backend, self.tee = backend, tee
        self.binding = rel.BINDINGS[(backend, tee)]
        self.publisher = Publisher(tmp_path, monkeypatch)
        self.hw_tdx, self.hw_snp, self.pcrs = dict(HW_TDX), dict(HW_SNP), dict(HW_PCRS)
        self.entry_dict = self.publisher.entry(backend, tee, **entry_options)
        self.catalog_entries = [self.entry_dict]
        self.selector = dict(self.entry_dict["selector"])
        self.fresh_catalog = fresh_catalog
        entry = rel.verify_entry(self.entry_dict)
        self.vm_id = VM_ID
        self.identity_vm_id = VM_ID
        state = ovm.new_state(
            vm_id=VM_ID, owner=OWNER, profile="vms", origin=auth.SITES["vms"], backend=backend,
            tee_type=tee, trust_file_sha256="c" * 64, entry=entry, os_volume_gb=64,
            ssh_public_key=SSH_KEY, source={"type": "seed", "os": "ubuntu-26.04"},
            zone=ZONE if backend == "gcp" else None,
        )
        if backup:
            state["backup"] = {"exported_at": 1.0, "verified_at": 2.0, "file_sha256": "b" * 64,
                               "header_sha256": None, "generation_floor": 0, "launch_generation": 0}
        st.create(state)
        self.key_set_hash = st.claim_key_set_sha256(state["keys"]["claim_key_set"])
        self.wg_server_public = ovm.wireguard_public_key(ovm.new_wireguard_private_key())
        self.claim_token = CLAIM_TOKEN
        self.disk = FakeDisk()
        self.sealed = False
        self.platform_state = "waiting_for_unlock"
        self.launch_generation = 1 if backend == "bare-metal" else None
        self.instance_id = TDX_INSTANCE_ID if (backend, tee) == ("gcp", "tdx") else INSTANCE_ID
        self.gcp_identity = {"project_id": PROJECT, "zone": ZONE, "instance_id": self.instance_id}
        # GCP TDX: Google sets MR_OWNER (the PZID) and the host's PPID is in the registry.
        self.mr_owner = tdx.pzid_mr_owner(TDX_PROJECT_NUMBER, ZONE, self.instance_id)
        self.pck = tdx_pki(TDX_PPID)
        self.registry = {TDX_PPID: (200, json.dumps({"timestamp": "2026-10-23T19:39:42Z", "zone": ZONE}).encode())}
        self.registry_calls = []
        self.image_record = None
        self.booted_release = RELEASE
        self.first_claim_completed = "absent"  # the platform's optional record
        # Data volumes: the release's feature, the disks attached to the instance, the connection
        # answer's ``volumes`` listing and the website's views.
        self.data_feature = bool(entry_options.get("data_volumes"))
        self.max_data = 1
        self.data_disks, self.spare_disks, self.listing, self.api_views = {}, {}, [], {}
        self.stage0 = None
        self.stages = []
        self.new_boot()
        self.verifier = FakeVerifier(self)
        self.platform = FakePlatform(self)
        self.lines = []

    def new_boot(self, *, relaunch=True):
        """A cold boot: bare metal relaunches (a new launch generation), GCP resets in place."""
        if self.stage0 is not None:
            self.stage0.stop()
            if self.backend == "bare-metal" and relaunch:
                self.launch_generation += 1
        self.sealed = False
        self.stage0 = FakeStage0(self, launch_generation=self.launch_generation)
        self.stages.append(self.stage0)
        return self.stage0

    def close(self):
        for stage0 in self.stages:
            try:
                stage0.stop()
            except Exception:  # noqa: BLE001
                pass

    def host_data(self, generation):
        return ovm.snp_host_data(self.key_set_hash, VM_ID, generation)

    def connection_answer(self):
        s0 = self.stage0
        return {
            "schema": ovm.CONNECTION_SCHEMA, "vm_id": VM_ID, "owner_id": OWNER,
            "backend": self.backend, "tee_type": self.tee, "state": self.platform_state,
            "selector": dict(self.selector),
            "endpoint": {"host": "127.0.0.1", "attest_port": s0.port, "owner_port": s0.port, "wg_port": 51820},
            "claim_token": self.claim_token,
            "bare_metal": (
                {"launch_generation": self.launch_generation, "sealed": self.sealed,
                 "stage0_spki_sha256": s0.spki}
                if self.backend == "bare-metal" else None
            ),
            "gcp": (
                {"project_id": PROJECT, "zone": ZONE, "instance_id": self.instance_id}
                if self.backend == "gcp" else None
            ),
            "trust_catalog": self.publisher.envelope(self.catalog_entries) if self.fresh_catalog else None,
            **({} if self.first_claim_completed == "absent" else {"first_claim_completed": self.first_claim_completed}),
            **({"volumes": copy.deepcopy(self.listing)} if self.listing else {}),
        }

    def state(self):
        return st.load(VM_ID)

    def registry_fetch(self, url, max_bytes):
        """Google's host registry (mocked): ``(status, body)`` by PPID, 404 when unknown."""
        assert url.startswith(tdx.REGISTRY_BASE_URL), url
        self.registry_calls.append(url)
        answer = self.registry.get(url[len(tdx.REGISTRY_BASE_URL):], (404, b""))
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def client(self, **kwargs):
        options = dict(
            platform=self.platform, verify=self.verifier, echo=self.lines.append,
            sleep=lambda seconds: None, timeout=5.0,
        )
        if self.tee == "tdx" and self.backend == "gcp":
            options.update(registry_fetch=self.registry_fetch, intel_root_der=self.pck["root_der"],
                           firmware_root_der=gce_pki()["root_der"])
        options.update(kwargs)
        return ovm.OwnerVmClient(VM_ID, **options)


# --- the GCE launch-endorsement test PKI ---------------------------------------------------------


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def field(number: int, wire_type: int, value) -> bytes:
    key = varint((number << 3) | wire_type)
    if wire_type == 0:
        return key + varint(value)
    return key + varint(len(value)) + bytes(value)


PSS32 = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
GCE_FAMILY = bytes.fromhex("f73a6949e8f3473b9553e40e056fa3a2")


@functools.lru_cache(maxsize=1)
def gce_pki():
    """A root and an endorsement signer shaped like Google's (RSA 3072, RSASSA-PSS/SHA-256/32)."""
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-cc-tcb-root")])
    ski = x509.SubjectKeyIdentifier.from_public_key(root_key.public_key())
    root = (
        x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key()).serial_number(1)
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ski, critical=False)
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS32)
    )
    signer = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-uefi-signer")]))
        .issuer_name(root_name).public_key(signer_key.public_key()).serial_number(2)
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS32)
    )
    return {
        "root_der": root.public_bytes(serialization.Encoding.DER),
        "signer_der": signer.public_bytes(serialization.Encoding.DER),
        "signer_key": signer_key,
    }


def endorsement(measurements: dict, *, endorsed_at: dt.datetime, svn: int = 2, uefi: bytes = None,
                family: bytes = GCE_FAMILY, key=None) -> tuple[bytes, str]:
    """A signed ``VMLaunchEndorsement`` listing ``{vcpus: measurement hex}``; returns the blob and
    its UEFI digest."""
    pki = gce_pki()
    uefi = uefi or secrets.token_bytes(48)
    entries = b"".join(
        field(2, 2, field(1, 0, vcpus) + field(2, 2, bytes.fromhex(value)))
        for vcpus, value in sorted(measurements.items())
    )
    snp = field(1, 0, svn) + entries + field(3, 2, family) + field(4, 2, secrets.token_bytes(16)) + field(5, 0, 0x70000)
    golden = (
        field(1, 2, field(1, 0, int(endorsed_at.timestamp())))
        + field(2, 0, 900000000)
        + field(4, 2, pki["signer_der"])
        + field(5, 2, uefi)
        + field(7, 2, snp)
    )
    signature = (key or pki["signer_key"]).sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), uefi.hex()


def install_endorsement(directory: Path, blob: bytes, uefi_hex: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory.parent, 0o700)
    path = directory / f"{uefi_hex}.binarypb"
    path.write_bytes(blob)
    os.chmod(path, 0o600)
    return path


# --- the image store and the website's image calls -----------------------------------------------


class StoreError(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code
        super().__init__(f"{status} {code}")


class FakeStore:
    """The API's ``/vm-images`` (records, the size bound, one session per image keyed by its
    request id, presigned part URLs, completion, a 15-minute GET once ready, delete) and, in
    ``broker``, the website's image calls that relay to it (idempotent registration by
    ``import_id``, refusals with ``X-Compute-Problem``, the read grant). Knobs: ``lose_register``
    (the website made the record but its answer is lost: 502), ``uncertain_once`` (one 503
    ``vm_upload_completion_uncertain`` after completing)."""

    def __init__(self):
        self.images = {}
        self.imports = {}
        self.calls = []
        self.broker_calls = []
        self.uploaded = {}
        self.lose_register = False
        self.uncertain_once = False
        self.grant_vms = {}
        self.sessions = {}

    # -- the API --

    def api(self, method, path, payload=None):
        import re as _re

        self.calls.append((method, path, copy.deepcopy(payload)))
        if path == "/vm-images" and method == "GET":
            return [dict(item) for item in self.images.values() if item["state"] != "deleted"]
        if path == "/vm-images" and method == "POST":
            plain, sealed = payload["plaintext_bytes"], payload["ciphertext_bytes"]
            if sealed <= plain or sealed > plain + 21 * -(-plain // (4 * 1024**2)) + 65540:
                raise StoreError(400, "vm_image_size_invalid")
            image_id = str(uuid.uuid4())
            record = store_record(image_id, state="registered", name=payload["name"], os_label=payload["os"],
                                  plaintext_bytes=plain, plaintext_sha256=payload["plaintext_sha256"],
                                  ciphertext_bytes=sealed, ciphertext_sha256=payload["ciphertext_sha256"],
                                  header_sha256=payload["header_sha256"])
            self.images[image_id] = record
            return dict(record)
        match = _re.fullmatch(r"/vm-images/([0-9a-f-]{36})(?:/multipart-uploads(?:/([0-9a-f-]{36})"
                              r"(?:/(parts|complete))?)?)?", path)
        record = self.images.get(match.group(1)) if match else None
        if record is None:
            raise StoreError(404, "vm_image_not_found")
        image_id, session, action = match.groups()
        sessions = self.sessions

        def describe():
            return {"image_id": image_id, "session_id": sessions.get(image_id),
                    "state": {"ready": "completed"}.get(record["state"], record["state"]),
                    "part_size": PART,
                    "files": {"image": {"size_bytes": record["ciphertext_bytes"], "parts": record["parts"],
                                        "completed": record["state"] == "ready"}}}

        if path.endswith("/multipart-uploads"):
            if payload["sizes"] != {"image": record["ciphertext_bytes"]}:
                raise StoreError(400, "vm_upload_file_set_invalid")
            if sessions.get(image_id) not in (None, payload["request_id"]):
                raise StoreError(409, "vm_upload_already_active")
            sessions[image_id] = payload["request_id"]
            if record["state"] == "registered":
                record["state"] = "uploading"
            return describe()
        if session is not None and session != sessions.get(image_id):
            raise StoreError(404, "vm_upload_session_not_found")
        if action == "parts":
            last = min(record["parts"] + 1, payload["first"] + payload["count"])
            return {"image_id": image_id, "session_id": session, "file": "image", "part_size": PART,
                    "parts": [{"part_number": n, "url": f"https://objects.example/{image_id}?partNumber={n}"}
                              for n in range(payload["first"], last)]}
        if action == "complete":
            if [p["part_number"] for p in payload["parts"]["image"]] != list(range(1, record["parts"] + 1)):
                raise StoreError(400, "vm_upload_part_manifest_invalid")
            record.update(state="ready", completed_at="2026-10-20T04:00:00+00:00")
            if self.uncertain_once:
                self.uncertain_once = False
                raise StoreError(503, "vm_upload_completion_uncertain")
            return describe()
        if session is not None:
            return describe()
        if method == "DELETE":
            record.update(state="deleted", deleted_at="2026-10-20T05:00:00+00:00")
            return dict(record)
        value = dict(record)
        if record["state"] == "ready":
            value.update(download_url=f"https://objects.example/{image_id}?versionId=v1", download_expires_in=900)
        return value

    async def request(self, method, path, payload=None):
        """``vm._request_async`` for the direct Chutes API path."""
        try:
            return self.api(method, path, payload)
        except StoreError as exc:
            raise RuntimeError(f"{method} {path}: HTTP {exc.status}: {exc.code}") from None

    # -- the website's image calls --

    def broker(self, url, body):
        from runtime_statement_support import FakeResponse

        operation = url.rsplit("/", 1)[1]
        assert "/api/compute/cli/owner-vm/images/" in url, url
        self.broker_calls.append((operation, copy.deepcopy(body)))
        try:
            return FakeResponse(200, self._broker(operation, body))
        except StoreError as exc:
            return FakeResponse(exc.status, {"detail": "refused"}, headers={"X-Compute-Problem": exc.code})

    def _broker(self, operation, body):
        if operation == "register":
            fields = {key: value for key, value in body.items() if key != "import_id"}
            known = self.imports.get(body["import_id"])
            if known is not None and known[0] != fields:
                raise StoreError(409, "owner_vm_image_import_conflict")
            if known is None:
                record = self.api("POST", "/vm-images", fields)
                self.imports[body["import_id"]] = (fields, record["image_id"])
                if self.lose_register:
                    self.lose_register = False
                    raise StoreError(502, "owner_vm_image_store_unavailable")
            image_id = self.imports[body["import_id"]][1]
            record = {k: v for k, v in self.api("GET", f"/vm-images/{image_id}").items()
                      if k not in ("download_url", "download_expires_in")}
            return {**record, "import_id": body["import_id"]}
        if operation == "list":
            return {"items": self.api("GET", "/vm-images")}
        base = f"/vm-images/{body['image_id']}"
        if operation in ("get", "delete"):
            value = self.api("GET" if operation == "get" else "DELETE", base)
            return {k: v for k, v in value.items() if k not in ("download_url", "download_expires_in")}
        if operation == "upload-session":
            return self.api("POST", f"{base}/multipart-uploads",
                            {"request_id": body["request_id"], "sizes": body["sizes"]})
        if operation == "parts":
            return self.api("POST", f"{base}/multipart-uploads/{body['session_id']}/parts",
                            {"file": body["file"], "first": body["first"], "count": body.get("count", 64)})
        if operation == "complete":
            return self.api("POST", f"{base}/multipart-uploads/{body['session_id']}/complete",
                            {"parts": body["parts"]})
        if operation == "read-grant":
            if self.grant_vms.get(body["vm_id"]) != body["image_id"]:
                raise StoreError(409, "owner_vm_image_not_this_vm")
            value = self.api("GET", base)
            if value["state"] != "ready":
                raise StoreError(409, "owner_vm_image_not_ready")
            url = value.pop("download_url")
            value.pop("download_expires_in")
            return read_grant(value, body["vm_id"], url)
        raise AssertionError(operation)


def pair(monkeypatch, tmp_path, owner=OWNER, token=TOKEN):
    """A paired ``vms`` profile (the credential the CLI sends to the website) under ``tmp_path``."""
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    auth._save("vms", {"profile": "vms", "access_token": token,
                               "expires_at": time.time() + 600, "username": "owner", "owner_id": owner})


# --- GCP TDX: a test PCK chain, TD quotes, TDX endorsements with a synthetic binary --------------


def _oid_der(text: str) -> bytes:
    parts = [int(part) for part in text.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunk))
    return b"\x06" + bytes([len(out)]) + bytes(out)


def _der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def sgx_extension(ppid_hex: str) -> bytes:
    """The PCK leaf's SGX extension (1.2.840.113741.1.13.1): PPID, then FMSPC."""
    ppid = _der(0x30, _oid_der(tdx.PPID_OID) + _der(0x04, bytes.fromhex(ppid_hex)))
    fmspc = _der(0x30, _oid_der(tdx.SGX_EXTENSION_OID + ".4") + _der(0x04, bytes.fromhex("00806f050000")))
    return _der(0x30, ppid + fmspc)


@functools.lru_cache(maxsize=8)
def tdx_pki(ppid_hex: str, label: str = "test") -> dict:
    """A P-256 chain shaped like Intel's (root CA, PCK platform CA, PCK leaf with the PPID)."""
    now = dt.datetime.now(dt.timezone.utc)

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{label} {text}")])

    root_key, inter_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = (
        x509.CertificateBuilder().subject_name(name("SGX Root CA")).issuer_name(name("SGX Root CA"))
        .public_key(root_key.public_key()).serial_number(1)
        .not_valid_before(now - dt.timedelta(days=30)).not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    inter = (
        x509.CertificateBuilder().subject_name(name("PCK Platform CA")).issuer_name(root.subject)
        .public_key(inter_key.public_key()).serial_number(2)
        .not_valid_before(now - dt.timedelta(days=30)).not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder().subject_name(name("PCK Certificate")).issuer_name(inter.subject)
        .public_key(leaf_key.public_key()).serial_number(3)
        .not_valid_before(now - dt.timedelta(days=10)).not_valid_after(now + dt.timedelta(days=2555))
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(tdx.SGX_EXTENSION_OID),
                                                  sgx_extension(ppid_hex)), critical=False)
        .sign(inter_key, hashes.SHA256())
    )
    return {
        "root_der": root.public_bytes(serialization.Encoding.DER),
        "chain_pem": b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in (leaf, inter, root)),
        "leaf_key": leaf_key,
        "ppid": ppid_hex,
    }


def _rs(key, message: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_td_quote(body: dict, pki: dict) -> bytes:
    """A TDX v4 ECDSA-P256 quote of ``body`` (lower-hex TD fields) with QE report certification
    data wrapping ``pki``'s PCK chain."""
    header = struct.pack("<HHI", 4, 2, 0x81) + bytes(4) + bytes.fromhex("939a7233f79c4ca9940a0db3957f0607") + bytes(20)
    values = {"tee_tcb_svn": "00" * 16, "mr_seam": "00" * 48, "mr_signer_seam": "00" * 48,
              "seam_attributes": "00" * 8, **body}
    td = b"".join(bytes.fromhex(values[name]) for name, size in tdx.BODY_FIELDS)
    assert len(td) == 584
    attestation_key = ec.generate_private_key(ec.SECP256R1())
    numbers = attestation_key.public_key().public_numbers()
    attestation_public = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    auth = secrets.token_bytes(32)
    qe_report = bytearray(384)
    qe_report[320:352] = hashlib.sha256(attestation_public + auth).digest()
    qe_report = bytes(qe_report)
    chain = pki["chain_pem"]
    cert_data = (qe_report + _rs(pki["leaf_key"], qe_report) + struct.pack("<H", len(auth)) + auth
                 + struct.pack("<HI", 5, len(chain)) + chain)
    signature = (_rs(attestation_key, header + td) + attestation_public
                 + struct.pack("<HI", 6, len(cert_data)) + cert_data)
    return header + td + struct.pack("<I", len(signature)) + signature


_TABLE_FOOTER_GUID = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d").bytes_le
_TDX_METADATA_GUID = uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2").bytes_le


def synthetic_tdvf(cfv: bytes, *, size: int = 0x10000, cfv_sections: int = 1) -> bytes:
    """A minimal OVMF image whose TDVF metadata names ``cfv`` (at offset 0) as its CFV section."""
    fw = bytearray(size)
    fw[: len(cfv)] = cfv
    sections = [
        (len(cfv), 0x1000, 0xFFE20000, 0x1000, 0, 1),  # BFV
        *[(0, len(cfv), 0xFFE00000, -(-len(cfv) // 0x1000) * 0x1000, 1, 0)] * cfv_sections,
        (0, 0, 0x809000, 0x2000, 2, 0),  # TD HOB
        (0, 0, 0x800000, 0x6000, 3, 0),  # TEMP_MEM
    ]
    descriptor_offset = size - 0x1000
    descriptor = b"TDVF" + struct.pack("<III", 16 + 32 * len(sections), 1, len(sections))
    for section in sections:
        descriptor += struct.pack("<IIQQII", *section)
    fw[descriptor_offset: descriptor_offset + len(descriptor)] = descriptor
    entry = struct.pack("<I", size - descriptor_offset) + struct.pack("<H", 4 + 18) + _TDX_METADATA_GUID
    footer = struct.pack("<H", len(entry) + 18) + _TABLE_FOOTER_GUID
    table_end = size - 32
    fw[table_end - len(footer) - len(entry): table_end] = entry + footer
    return bytes(fw)


def tdx_endorsement(mrtds, *, endorsed_at: dt.datetime, svn: int = 2, binary: bytes = None,
                    key=None) -> tuple[bytes, bytes, str]:
    """A signed ``VMLaunchEndorsement`` whose ``tdx`` block lists ``[(ram_gib, early_accept,
    mrtd hex)]`` for ``binary`` (a synthetic TDVF image); returns (endorsement, binary, uefi)."""
    pki = gce_pki()
    binary = binary if binary is not None else synthetic_tdvf(secrets.token_bytes(0x2000))
    uefi = hashlib.sha384(binary).digest()
    entries = b"".join(
        field(2, 2, field(1, 0, gib) + field(2, 0, int(early)) + field(3, 2, bytes.fromhex(value)))
        for gib, early, value in mrtds
    )
    tdx_block = field(1, 0, svn) + entries
    golden = (
        field(1, 2, field(1, 0, int(endorsed_at.timestamp())))
        + field(2, 0, 900000000)
        + field(4, 2, pki["signer_der"])
        + field(5, 2, uefi)
        + field(8, 2, tdx_block)
    )
    signature = (key or pki["signer_key"]).sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), binary, uefi.hex()


def install_tdx_build(directory: Path, blob: bytes, binary: bytes, uefi_hex: str, *, with_binary=True) -> None:
    install_endorsement(directory, blob, uefi_hex)
    if with_binary:
        path = directory / f"{uefi_hex}.fd"
        path.write_bytes(binary)
        os.chmod(path, 0o600)


def gcp_tdx_template_rtmr0(cfv: bytes = TDX_CFV, template=None) -> str:
    from chutes.entrypoint import owner_vm_firmware as fw

    return fw.evaluate_rtmr0_template(template or RTMR0_TEMPLATE, hashlib.sha384(cfv).hexdigest())


_RUN = subprocess.run


class FakeSsh:
    """The user's ssh client, as ``vms vm connect`` runs it: its log (``-v -E``) and exit for each start. ``starts``: ok,
    silent, refused, not here, passphrase, other host, locked out, or ``(exit, log)``. The log lines are OpenSSH 9.6's."""

    IN = 'Authenticated to 10.66.0.1 (via proxy) using "publickey".\ndebug1: Entering interactive session.'
    DENIED = "debug1: No more authentication methods to try.\nroot@10.66.0.1: Permission denied (publickey)."

    def __init__(self, *starts):
        self.starts, self.events, self.argvs, self.environments = list(starts), [], [], []

    def log(self, start, key):
        offer = f"debug1: Offering public key: {key} ED25519 SHA256:offered explicit"
        return {
            "ok": (0, self.IN),
            "silent": (255, "Connection timed out during banner exchange\nConnection to UNKNOWN port 65535 timed out"),
            "refused": (255, f"{offer}\ndebug1: Authentications that can continue: publickey\n{self.DENIED}"),
            "not here": (255, f'Load key "{key}": error in libcrypto\n{offer}\ndebug1: Server accepts key: {key} ED25519 SHA256:offered explicit\n{self.DENIED}'),
            "passphrase": (255, f"{offer}\ndebug1: Server accepts key: {key} ED25519 SHA256:offered explicit\ndebug1: read_passphrase: can't open /dev/tty: No such device or address\n{self.DENIED}"),
            "locked out": (255, "debug1: kex_exchange_identification: banner line 0: Not allowed at this time\nkex_exchange_identification: Connection closed by remote host\nConnection closed by UNKNOWN port 65535"),
            "other host": (255, "Host key verification failed."),
            "configuration": (255, "/keys/.ssh/config: line 3: Bad configuration option: controlmastr\n/keys/.ssh/config: terminating, 1 bad configuration options"),
            "no socket": (0, f"ControlSocket /tmp/x.sock already exists, disabling multiplexing\n{self.IN}"),
        }.get(start, start)

    def run(self, argv, check=False, **options):
        from pathlib import Path
        from types import SimpleNamespace

        if argv[0] != "ssh":  # the process list where there is no /proc
            return _RUN(argv, check=check, **options)
        assert check is False
        argv = list(argv)
        code, said = self.log(self.starts.pop(0) if self.starts else "ok", argv[argv.index("-i") + 1] if "-i" in argv else None)
        Path(argv[argv.index("-E") + 1]).write_text("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\ndebug1: Connecting\n" + said + "\n")
        self.known_hosts = Path(next(a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile="))).read_text()
        self.keys = [Path(argv[index + 1]).read_text() if Path(argv[index + 1]).exists() else argv[index + 1] for index, value in enumerate(argv) if value == "-i"]
        self.events.append(("ssh", None if argv[-1].startswith("root@") else argv[-1]))
        self.argvs.append(argv)
        self.environments.append(options.get("env"))
        return SimpleNamespace(returncode=code)


class FakeMaster(FakeSsh):
    """ssh with a shared connection: ``starts`` are the logins of its masters (as :class:`FakeSsh`'s, and "no socket": the
    socket was there already), ``sessions`` the ends of the sessions through one: an exit code, ``(exit, log)``, "full",
    "lost" (the master went before the session began) or "no log" (exit 255, and the log couldn't be written). ``vm``: True; "busy", it doesn't answer; "gone", nor does the
    master's ssh any more; "forced", root's login runs a command of its own."""

    def __init__(self, *starts, sessions=(), vm=True):
        super().__init__(*starts)
        self.sessions, self.vm, self.masters = list(sessions), vm, []

    @staticmethod
    def option(argv, name):
        return next((value.split("=", 1)[1] for value in argv if value.startswith(name + "=")), None)

    def run(self, argv, check=False, **options):
        import socket as sockets
        import subprocess
        from pathlib import Path
        from types import SimpleNamespace

        if argv[0] != "ssh":
            return super().run(argv, check, **options)
        argv = list(argv)
        path = Path(self.option(argv, "ControlPath"))
        if "-O" in argv:
            verb = argv[argv.index("-O") + 1]
            if verb == "exit":
                self.events.append("exit")
                path.unlink(missing_ok=True)
            return SimpleNamespace(returncode=0 if path.is_socket() else 255)
        if "ControlMaster=yes" in argv:
            assert not path.exists()  # beside it, ssh would run without its socket
            quiet = "BatchMode=yes" in argv
            assert quiet == options["start_new_session"] and options["timeout"] > 0
            self.masters.append(argv)
            login = self.starts[0] if self.starts else "ok"
            done = super().run(argv, **options)
            self.events[-1] = ("master", "quiet" if quiet else "asks")
            if login == "no socket":
                return SimpleNamespace(returncode=0)
            if done.returncode == 0:
                with sockets.socket(sockets.AF_UNIX) as server:
                    server.bind(str(path))
            return done
        assert self.option(argv, "ProxyCommand") == "false"  # a session never has a way of its own
        if argv[-1] == "true":
            if self.vm == "busy":
                raise subprocess.TimeoutExpired(argv, options["timeout"])
            if self.vm == "gone":
                path.unlink()
                self.vm = True
                return SimpleNamespace(returncode=255, stderr=b"")
            return SimpleNamespace(returncode=1 if self.vm == "forced" else 0, stderr=b"")
        end = self.sessions.pop(0) if self.sessions else 0
        began = "debug1: mux_client_request_session: master session id: 2"
        if end == "lost":
            path.unlink(missing_ok=True)
            end = (255, f'Control socket connect({path}): No such file or directory\ndebug1: Control socket "{path}" does not exist\nkex_exchange_identification: Connection closed by remote host')
        elif end == "no log":
            end = (255, "")
        elif end == "full":
            end = (255, "mux_client_request_session: session request failed: Session open refused by peer")
        elif isinstance(end, int):
            end = (end, began)
        else:
            end = (end[0], began + "\n" + end[1])
            if "Broken" in end[1]:
                path.unlink()
        Path(argv[argv.index("-E") + 1]).write_text("OpenSSH_9.6p1 Ubuntu\n" + end[1] + "\n")
        self.events.append(("session", None if argv[-1].startswith("root@") else argv[-1]))
        self.argvs.append(argv)
        self.environments.append(options.get("env"))
        return SimpleNamespace(returncode=end[0], stdout=b"", stderr=b"")
