"""Synthetic inputs for the bare-metal pool path (no network, no cosign): :class:`ReceiptKit`
(test keys signing a release receipt in the validator's shape, and its anchors file), catalog
manifests, :class:`PoolPlacement`, the bare-metal ``hardware_checks`` shape (:func:`bm_hardware`),
trust files, pins, the website's pool record and the check context.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
from types import SimpleNamespace
from uuid import UUID, uuid5

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from runtime_statement_support import CHUTE_ID, CHUTE_VERSION, CODE, DEV_FLAG, DIGEST, OWNER, Placement

RELEASE_ID = "fce75337-5d1e-4c55-9a43-2b1f0c3a9d01"
CHANNEL = "test-channel"
VERSION = "1.14.0"
CHUTE_IMAGE = hashlib.sha256(b"synthetic bare-metal chute image 1.14.0").hexdigest()
STORAGE_IMAGE = hashlib.sha256(b"synthetic bare-metal storage image 1.14.0").hexdigest()
POLICY = 196608
MIN_TCB = {"bootloader": 7, "tee": 0, "snp": 23, "microcode": 72}
CHUTE_VCPUS = (2, 4, 8)
REVIEW_P1 = "7a1c0f6e-3b2d-4c5e-8f9a-0b1c2d3e4f51"
REVIEW_P2 = "7a1c0f6e-3b2d-4c5e-8f9a-0b1c2d3e4f52"
JOB_P1 = str(uuid5(UUID(OWNER), REVIEW_P1))
JOB_P2 = str(uuid5(UUID(OWNER), REVIEW_P2))
IMAGE_ID = "2f0643d1-9ce7-572a-bd98-c77b3e07475c"
EXPECTED_PLACEMENT = {"provider": "bare-metal", "tee_type": None}
CREATED_AT = "2026-10-15T03:31:25.938437Z"
L0_KEY_ID = "test-l0-seedless"


def canonical_payload(value) -> str:
    """chutes-attest's ``canonical_bytes`` (sorted compact ASCII JSON and a newline), as text."""
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    )


def sha256(data) -> str:
    return hashlib.sha256(data.encode("ascii") if isinstance(data, str) else data).hexdigest()


def pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def spki(public_key) -> str:
    return hashlib.sha256(
        public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


def measurement_name(vcpus) -> str:
    return f"cpu-baremetal-snp-genoa-1.14.0-{vcpus}vcpu"


STORAGE_NAME = "storage-baremetal-snp-genoa-1.14.0-4vcpu"
NAME_4, NAME_8 = measurement_name(4), measurement_name(8)


def snp_measurement(name) -> str:
    return hashlib.sha384(name.encode()).hexdigest().upper()


def selector(vcpus) -> dict:
    """Owner discovery's hint for a bare-metal job profile."""
    return {
        "runtime": "job",
        "tee_type": "sev-snp",
        "image": f"chutes-cpu-snp-cpu-baremetal-snp-genoa-1.14.0-{vcpus}vcpu",
        "image_version": f"1.14.0-snp-{vcpus}vcpu",
    }


def catalog_manifest(vcpus, **overrides) -> bytes:
    """A bare-metal catalog manifest (the served exact pin of the receipt's chute
    profile ``vcpus``)."""
    name = measurement_name(vcpus)
    chosen = selector(vcpus)
    value = {
        "schema_version": 1,
        "image": chosen["image"],
        "image_version": chosen["image_version"],
        "provider": "bare-metal",
        "tee_type": "sev-snp",
        "image_sha256": CHUTE_IMAGE,
        "measurement_name": name,
        "snp": {
            "measurement": snp_measurement(name),
            "policy": POLICY,
            "processor_model": "Genoa",
            "min_tcb": dict(MIN_TCB),
            "expected_vmpl": 0,
        },
        "config_fingerprint": sha256(f"config {name}"),
        "trust_set_fingerprint": sha256("trust set"),
        "exact_pin": True,
    }
    for key, item in overrides.items():
        if item is None:
            value.pop(key, None)
        else:
            value[key] = item
    return json.dumps(value, sort_keys=True).encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class ReceiptKit:
    """Test keys and a release receipt they sign (module docstring)."""

    def __init__(self, *, reproduction=False, qualification=False, dev_identity=True,
                 release_id=RELEASE_ID):
        self.receipt_key = ed25519.Ed25519PrivateKey.generate()
        self.kprov = ec.generate_private_key(ec.SECP256R1())
        self.l0_key = ed25519.Ed25519PrivateKey.generate()
        self.reproduction, self.qualification = reproduction, qualification
        self.dev_identity, self.release_id = dev_identity, release_id

    # --- keys and anchors ----------------------------------------------------------------------

    @property
    def receipt_pem(self) -> str:
        return pem(self.receipt_key.public_key())

    @property
    def receipt_key_id(self) -> str:
        return spki(self.receipt_key.public_key())

    @property
    def kprov_pem(self) -> str:
        return pem(self.kprov.public_key())

    def registry(self) -> dict:
        raw = self.l0_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {
            "keys": [
                {
                    "enabled": True,
                    "epoch": 1,
                    "key_id": L0_KEY_ID,
                    "not_after": "2036-07-19T02:13:28Z",
                    "not_before": "2026-07-22T02:13:28Z",
                    "public_key": b64(raw),
                }
            ],
            "schema": "chutes.l0-publisher-keys",
            "version": 1,
        }

    def anchors(self, environment="vms", **policy) -> dict:
        """The anchors file (``chutes.receipt-anchors.v1``) of this kit's keys and a policy
        that admits the kit's ``dev_identity`` build (``policy`` overrides)."""
        return {
            "schema": "chutes.receipt-anchors.v1",
            "environment": environment,
            "receipt_public_keys": [{"key_id": self.receipt_key_id, "pem": self.receipt_pem}],
            "provenance_public_key": {
                "spki_sha256": spki(self.kprov.public_key()),
                "pem_sha256": sha256(self.kprov_pem),
                "pem": self.kprov_pem,
            },
            "l0_publisher_registry": self.registry(),
            "policy": {
                "require_transparency": False,
                "require_hardware_qualified": False,
                "require_reproduced": False,
                "require_active_release": False,
                "accepted_advisory_ids": [],
                "min_image_version": None,
                "allow_dev_identity": True,
                **policy,
            },
        }

    def anchors_bytes(self, **kwargs) -> bytes:
        return (json.dumps(self.anchors(**kwargs), indent=2) + "\n").encode("ascii")

    def sign_record(self, payload) -> str:
        """The provenance key's signature over a record payload: canonical standard base64 of the
        DER."""
        data = payload.encode("ascii") if isinstance(payload, str) else payload
        return b64(self.kprov.sign(data, ec.ECDSA(hashes.SHA256())))

    # --- the document --------------------------------------------------------------------------

    def _artifact(self, role, image) -> dict:
        return {
            "url": f"https://storage.invalid/{role}.qcow2",
            "role": role,
            "debug": False,
            "sha256": image,
            "version": VERSION,
            "initrd_sha256": sha256(f"initrd {role}"),
            "kernel_sha256": sha256(f"kernel {role}"),
            "cmdline_sha256": sha256(f"cmdline {role}"),
            "verity_roothash": None,
            "rootfs_manifest_sha256": None,
        }

    def _names(self, role):
        return (
            [measurement_name(vcpus) for vcpus in CHUTE_VCPUS] if role == "chute" else [STORAGE_NAME]
        )

    def _vcpus(self, name):
        return int(name.rsplit("-", 1)[1].removesuffix("vcpu"))

    def provenance_document(self, role, image) -> dict:
        artifact = self._artifact(role, image)
        return {
            "schema_version": 2,
            "role": role,
            "tee_type": "sev-snp",
            "provider": "bare-metal",
            "version": VERSION,
            "image": {"filename": f"{role}.qcow2", "sha256": image},
            "build_flags": {"debug_build": False},
            "build_identity": {"dev_identity": self.dev_identity, "schema": "synthetic"},
            "launch_contract": {
                "policy": POLICY,
                "expected_vmpl": 0,
                "kernel_sha256": artifact["kernel_sha256"],
                "initrd_sha256": artifact["initrd_sha256"],
                "cmdline_sha256": artifact["cmdline_sha256"],
            },
            "measurements": [
                {
                    "name": name,
                    "values": {"measurement": snp_measurement(name)},
                    "vcpus": self._vcpus(name),
                }
                for name in self._names(role)
            ],
            "gpu_count": 0,
            "expected_gpus": [],
        }

    def _reproduction_entry(self, role, image, provenance_payload):
        artifact = self._artifact(role, image)

        def record(builder):
            return {
                "schema": "chutes.build-record.v1",
                "version": 1,
                "builder_id": builder,
                "environment_digest": sha256("environment"),
                "built_at": "2026-10-14T00:00:00Z",
                "dev_overlays_applied": False,
                "source": {"repository": "guest-images", "commit": "0f1e2d3c"},
                "build_inputs": {
                    "toolchain": {
                        "qemu": {"reproduced": False, "binary_sha256": sha256("qemu")},
                        "firmware": {"reproduced": False, "sha256": sha256("firmware")},
                    }
                },
                "binding": {"release": self.release_id},
                "artifacts": {
                    "qcow2": image,
                    "kernel": artifact["kernel_sha256"],
                    "initrd": artifact["initrd_sha256"],
                    "cmdline": artifact["cmdline_sha256"],
                    "rootfs_manifest": sha256("rootfs manifest"),
                    "verity_roothash": sha256("verity"),
                    "provenance": sha256(provenance_payload),
                    "predicted_measurements": sha256("predicted"),
                },
            }

        records = [record("builder-a"), record("builder-b")]
        builders = [
            {
                "builder_id": item["builder_id"],
                "environment_digest": item["environment_digest"],
                "built_at": item["built_at"],
                "record": item,
            }
            for item in records
        ]
        document = {
            "schema": "chutes.build-reproduction.v1",
            "version": 1,
            "dev_overlays_applied": False,
            "builders": builders,
            "compared_artifacts": sorted(records[0]["artifacts"]),
            "matched": True,
            "binding": records[0]["binding"],
        }
        payload = canonical_payload(document)
        entry = {
            "role": role,
            "payload": payload,
            "signature": self.sign_record(payload),
            "record_sha256": sha256(payload),
            "builders": builders,
            "matched": True,
            "compared_artifacts": document["compared_artifacts"],
        }
        return entry, records[0]

    def _qualification_entry(self, role):
        document = {
            "schema": "chutes.qualification-bundle.v1",
            "version": 1,
            "dev_overlays_applied": False,
            "records": [
                {"measurement_name": name, "status": "predicted-only"}
                for name in self._names(role)
            ],
        }
        payload = canonical_payload(document)
        entry = {
            "role": role,
            "payload": payload,
            "signature": self.sign_record(payload),
            "bundle_sha256": sha256(payload),
        }
        return entry, [{"role": role, **row} for row in document["records"]]

    def _l0(self) -> dict:
        manifest = {
            "schema": "chutes.l0-bootstrap",
            "version": 1,
            "tee_type": "sev-snp",
            "channel": CHANNEL,
            "key_id": L0_KEY_ID,
            "key_epoch": 1,
            "generation": 17,
            "l0_version": "l0-1.14.0-sev-snp-test",
            "issued_at": "2026-10-15T03:12:36Z",
            "expires_at": "2026-10-22T03:12:36Z",
            "squashfs": {"sha256": sha256("squashfs"), "size": 1},
            "kernel": {"sha256": sha256("l0 kernel")},
            "initrd": {"sha256": sha256("l0 initrd")},
            "cmdline": {"sha256": sha256("l0 cmdline")},
        }
        encoded = canonical_payload(manifest).rstrip("\n").encode("ascii")
        return {
            "key_id": L0_KEY_ID,
            "key_epoch": 1,
            "generation": 17,
            "version": manifest["l0_version"],
            "squashfs_sha256": manifest["squashfs"]["sha256"],
            "storage_closure_present": False,
            "storage_closure_exempt": False,
            "manifest_digest": sha256(encoded),
            "signed_manifest": {"manifest": manifest, "signature": b64(self.l0_key.sign(encoded))},
        }

    def document(self) -> dict:
        roles = (("chute", CHUTE_IMAGE), ("storage", STORAGE_IMAGE))
        provenance, payloads = [], {}
        for role, image in roles:
            payload = canonical_payload(self.provenance_document(role, image))
            payloads[role] = payload
            provenance.append(
                {
                    "role": role,
                    "payload": payload,
                    "signature": self.sign_record(payload),
                    "payload_sha256": sha256(payload),
                }
            )
        reproduction_records, reproduced, sources, inputs = [], set(), [], []
        if self.reproduction:
            entry, record = self._reproduction_entry("chute", CHUTE_IMAGE, payloads["chute"])
            reproduction_records.append(entry)
            reproduced.add("chute")
            sources.append({"role": "chute", **record["source"]})
            inputs.append({"role": "chute", **record["build_inputs"]})
        bundles, captures = [], []
        if self.qualification:
            entry, captures = self._qualification_entry("chute")
            bundles.append(entry)
        expected, profiles = [], []
        for role, image in roles:
            for name in self._names(role):
                expected.append(
                    {
                        "name": name,
                        "role": role,
                        "image_sha256": image,
                        "tee_type": "sev-snp",
                        "provider": "bare-metal",
                        "measurement": snp_measurement(name),
                        "policy": POLICY,
                        "processor_model": "Genoa",
                        "min_tcb": dict(MIN_TCB),
                        "expected_vmpl": 0,
                        "id_key_digest": None,
                        "vtpm_pcrs": None,
                        "vtpm_security_flags": None,
                        "config_fingerprint": sha256(f"config {name}"),
                        "origin": "predicted-only",
                        "reproduced": role in reproduced,
                    }
                )
                profiles.append(
                    {
                        "role": role,
                        "measurement_name": name,
                        "profile_id": name,
                        "shape_id": None,
                        "gpu_count": 0,
                        "expected_gpus": [],
                        "vcpus": self._vcpus(name),
                        "memory_mib": None,
                        "machine_type": None,
                    }
                )
        return {
            "schema": "chutes.release-receipt.v1",
            "version": 1,
            "release_id": self.release_id,
            "channel": CHANNEL,
            "tee_type": "sev-snp",
            "compute_type": "cpu",
            "supersedes_receipt_id": None,
            "source": {"status": "declared", "records": sources} if sources else {"status": "not-declared"},
            "build_inputs": {"status": "declared", "records": inputs}
            if inputs
            else {"status": "not-declared"},
            "artifacts": [self._artifact(role, image) for role, image in roles],
            "l0": self._l0(),
            "launch_profiles": profiles,
            "expected_measurements": expected,
            "provenance": provenance,
            "reproduction": {"matched": False, "records": reproduction_records},
            "qualification": {
                "status": "predicted-only",
                "bundles": bundles,
                "records": sorted(captures, key=lambda row: (row["role"], row["measurement_name"])),
            },
            "posture": {
                "debug": False,
                "rc": False,
                "dev_overrides_applied": False,
                "unsigned_debug": False,
            },
        }

    def envelope(self, document) -> dict:
        """The receipt envelope v2, as the validator answers it, over ``document``."""
        receipt_id = sha256(canonical_payload(document))
        transparency = {"mode": "none", "entries": []}
        message = (
            receipt_id + CREATED_AT + "\n" + sha256(canonical_payload(transparency))
        ).encode("ascii")
        return {
            "receipt_id": receipt_id,
            "document": document,
            "created_at": CREATED_AT,
            "receipt_signature": {
                "key_id": self.receipt_key_id,
                "algorithm": "ed25519",
                "version": 2,
                "signature": b64(self.receipt_key.sign(message)),
            },
            "transparency": transparency,
        }

    def receipt(self) -> dict:
        """This kit's receipt (built once: ECDSA signatures are randomized), as a copy."""
        if getattr(self, "_receipt", None) is None:
            self._receipt = self.envelope(self.document())
        return copy.deepcopy(self._receipt)


# One kit per test session: key generation and signing are cheap, but the receipt is reused.
_KIT = {}


def kit(**options) -> ReceiptKit:
    key = tuple(sorted(options.items()))
    if key not in _KIT:
        _KIT[key] = ReceiptKit(**options)
    return _KIT[key]


# --- the anchors file the client installs ---------------------------------------------------


def install_anchors(monkeypatch, tmp_path, receipt_kit, **kwargs) -> Path:
    """Point the client's ``vms`` anchors at this kit's anchors file (package data is the
    genuine one; tests sign with test keys)."""
    from chutes.entrypoint import receipt_anchors

    path = tmp_path / "test-receipt-anchors.json"
    path.write_bytes(receipt_kit.anchors_bytes(**kwargs))
    monkeypatch.setattr(receipt_anchors, "anchors_path", lambda profile: _anchors_for(profile, path))
    return path


def _anchors_for(profile, path):
    if profile != "vms":
        raise ValueError(f"This client has no release-receipt anchors for profile {profile!r}.")
    return path


@pytest.fixture(name="no_cosign")
def no_cosign_fixture(monkeypatch):
    """The owner path's environment: no ``cosign`` on PATH (every directory holding one is
    dropped), asserted."""
    kept = [
        entry
        for entry in os.environ.get("PATH", "").split(os.pathsep)
        if entry and not (Path(entry) / "cosign").exists()
    ]
    monkeypatch.setenv("PATH", os.pathsep.join(kept))
    assert shutil.which("cosign") is None
    yield


# --- the pool placement ----------------------------------------------------------------------


class PoolPlacement(Placement):
    """A reservation-backed SEV-SNP placement of the bare-metal pool (``model-b``)."""

    def __init__(self, name, *, server_id="l0-amd-bm-1", config_id=None, instance_id=None,
                 job_id=JOB_P1, **fields):
        super().__init__(
            name,
            server_id=server_id,
            config_id=config_id or f"cfg-{name}",
            instance_id=instance_id or f"inst-{name}",
            job_id=job_id,
            **fields,
        )

    def generation(self):
        return {
            "workload_process_incarnation": f"workload-{self.name}",
            "boot_generation": 1,
            "enrollment_generation": 1,
            "placement_generation": self.placement_generation,
            "process_incarnation": f"proc-{self.name}",
            "attestation_id": None,
            "lease_id": None,
            "lease_generation": None,
            "launch_reservation_id": f"res-{self.name}",
        }

    def identity(self):
        """Owner discovery's published identity (the bare-metal pool's reservation key set)."""
        return {
            "schema": "chutes.cpu-placement.v1",
            "server_id": self.server_id,
            "config_id": self.config_id,
            "instance_id": self.instance_id,
            "deployment_model": "model-b",
            "cert_spki_sha256": self.agent_spki,
            "serving_spki_sha256": self.serving_spki,
            "generation": {
                "launch_reservation_id": f"res-{self.name}",
                "boot_generation": 1,
                "process_incarnation": f"proc-{self.name}",
                "workload_process_incarnation": f"workload-{self.name}",
            },
        }

    def evidence(self, attest, nonce, *, receipt_id=None, release_status="active",
                 superseded_by=None, measurement=NAME_4, machine=NAME_4, mutate=None,
                 deployment_model="model-b", **options):
        """An evidence-v2 bundle of this bare-metal pool placement running profile
        ``machine`` and stating ``measurement`` (its synthetic SNP report carries the launch
        measurement of ``machine``)."""

        def change(value):
            value["platform"].update(
                provider="bare-metal",
                deployment_model=deployment_model,
                release_id=RELEASE_ID,
                measurement_name=measurement,
                image_sha256=CHUTE_IMAGE,
                image_version=VERSION,
                profile_id=measurement,
            )
            value["generation"] = self.generation()
            if deployment_model == "model-a":
                value["generation"].update(enrollment_generation=1, launch_reservation_id=None)
            if mutate is not None:
                mutate(value)

        bundle = super().evidence(attest, nonce, mutate=change, **options)
        platform = bundle["statement"]["platform"]
        bundle.update(
            provider=platform["provider"],
            deployment_model=platform["deployment_model"],
            measurement_name=platform["measurement_name"],
            quote=b64(b"synthetic-snp-report:" + snp_measurement(machine).encode()),
            receipt_id=receipt_id,
            release_status=release_status,
            superseded_by_release_id=superseded_by,
        )
        return bundle


def bm_hardware(monkeypatch, attest, *, calls=None, raises=None, roots=None, extra=()):
    """chutes-attest's ``hardware_checks`` in the bare-metal shape: the AMD chain passes (AMD the
    only root), and the synthetic report's measurement must be the verified manifest's."""
    Check = attest.verifier.Check

    async def hardware_checks(bundle, manifest, **kwargs):
        if calls is not None:
            calls.append({"kwargs": kwargs, "manifest": manifest})
        if raises is not None:
            raise raises
        raw = base64.b64decode(bundle.quote, validate=True)
        prefix = b"synthetic-snp-report:"
        assert raw.startswith(prefix), "a synthetic SNP report"
        measured = raw[len(prefix):].decode()
        return (
            [
                Check("hardware_signature", True, "AMD VCEK chain"),
                Check("not_debug", True),
                Check(
                    "measurement",
                    measured == manifest.snp.measurement_upper(),
                    "launch measurement vs the verified manifest",
                ),
                *extra,
                Check("statement_binding", True),
            ],
            dict(roots) if roots is not None else {"amd": "verified"},
            None,
        )

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)


# --- records, pins, trust files, contexts ----------------------------------------------------


def review_for(job_id) -> str:
    return {JOB_P1: REVIEW_P1, JOB_P2: REVIEW_P2}[job_id]


def workload(created=True) -> dict:
    return {
        "source": "created" if created else "definition",
        "chute_id": None if created else CHUTE_ID,
        "chute_version": None if created else CHUTE_VERSION,
        "image_id": IMAGE_ID,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
    }


def pool_record(receipt, *, review=REVIEW_P1, owner=OWNER, created=True) -> dict:
    """The website's ``chutes.pool-job-trust-record.v1`` of a pool job review."""
    document = receipt["document"]
    chute = next(row for row in document["artifacts"] if row["role"] == "chute")
    return {
        "schema": "chutes.pool-job-trust-record.v1",
        "review_id": review,
        "job_id": str(uuid5(UUID(owner), review)),
        "reviewed_at": 1792250000.25,
        "expires_at": 1792250600.25,
        "artifact_digest": "a" * 64,
        "owner": owner,
        "workload": workload(created),
        "platform": {
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "deployment_model": "model-b",
            "release_id": document["release_id"],
            "image_sha256": chute["sha256"],
        },
        "receipt_ids": [receipt["receipt_id"]],
    }


def pool_expectations(receipt, job_id=JOB_P1, **overrides) -> dict:
    """The website's pool record at Connect (``chutes.pool-job-statement-expectations.v1``; a
    created source names the created chute and its version)."""
    value = {
        "schema": "chutes.pool-job-statement-expectations.v1",
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": CHUTE_ID,
        "chute_version": CHUTE_VERSION,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "platform": {
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "deployment_model": "model-b",
            "release_id": receipt["document"]["release_id"],
            "image_sha256": CHUTE_IMAGE,
        },
        "receipt_ids": [receipt["receipt_id"]],
        "recorded_at": 1792250100.5,
    }
    value.update(overrides)
    return value


def trust_document(receipt_kit, *, job_id=JOB_P1, publisher, vcpus=(4, 8), created=True,
                   receipt=None, anchors_sha256="9" * 64, manifests=None) -> dict:
    """A v2 trust file of mode ``bare-metal-receipt-statement`` for ``job_id``: the catalog
    entries of ``vcpus`` (manifests signed by ``publisher``, an Ed25519 key), the kit's anchors
    and its receipt."""
    receipt = receipt or receipt_kit.receipt()
    anchors = receipt_kit.anchors()
    manifests = manifests or {count: catalog_manifest(count) for count in vcpus}
    review = review_for(job_id)
    return {
        "schema": "chutes.owner-trust.v2",
        "mode": "bare-metal-receipt-statement",
        "saved": {
            "at": 1792250005.0,
            "client": "0.7.1+test.1",
            "profile": "vms",
            "origin": "https://vms.chutes.ai",
        },
        "review": {
            "review_id": review,
            "job_id": job_id,
            "reviewed_at": 1792250000.25,
            "artifact_digest": "a" * 64,
        },
        "owner": OWNER,
        "workload": workload(created),
        "platform": {
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "deployment_model": "model-b",
            "release_id": receipt["document"]["release_id"],
            "image_sha256": CHUTE_IMAGE,
            "measurement_names": [measurement_name(count) for count in vcpus],
        },
        "instance_policy": None,
        "manifest": {
            "entries": [
                {
                    "selector": selector(count),
                    "manifest_b64": b64(manifests[count]),
                    "manifest_signature": b64(publisher.sign(manifests[count])),
                    "manifest_key_pem": pem(publisher.public_key()),
                }
                for count in vcpus
            ],
            "catalog": {
                "payload_sha256": "c" * 64,
                "issued_at": 1792240000,
                "expires_at": 1792840000,
                "publisher_key_sha256": "d" * 64,
            },
        },
        "anchors": {
            "source": {"anchors_sha256": anchors_sha256},
            "receipt_public_keys": anchors["receipt_public_keys"],
            "provenance_public_key": anchors["provenance_public_key"],
            "l0_publisher_registry": anchors["l0_publisher_registry"],
            "transparency_checkpoint": None,
            "policy": anchors["policy"],
            "receipt_ids": [receipt["receipt_id"]],
            "receipts": [copy.deepcopy(receipt)],
        },
    }


def bm_pins(receipt, job_id=JOB_P1, *, created=True, sha256_value="f" * 64, manifest=None,
            vcpus=(4, 8), **overrides) -> dict:
    """The bare-metal file's pins (``chutes.owner-trust-pins.bare-metal.v1``)."""
    value = {
        "schema": "chutes.owner-trust-pins.bare-metal.v1",
        "trust_file_sha256": sha256_value,
        "review_id": review_for(job_id),
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": None if created else CHUTE_ID,
        "chute_version": None if created else CHUTE_VERSION,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "platform": {
            "provider": "bare-metal",
            "tee_type": "sev-snp",
            "deployment_model": "model-b",
            "release_id": receipt["document"]["release_id"],
            "image_sha256": CHUTE_IMAGE,
            "measurement_names": [measurement_name(count) for count in vcpus],
        },
        "manifest_sha256": hashlib.sha256(manifest or catalog_manifest(4)).hexdigest(),
    }
    value.update(overrides)
    return value


def receipt_block(receipt_kit, receipt=None, **policy) -> dict:
    """The context's ``receipt`` block: the kit's anchors without ``source``, policy, ids and
    receipt."""
    receipt = receipt or receipt_kit.receipt()
    anchors = receipt_kit.anchors(**policy)
    return {
        "anchors": {
            "receipt_public_keys": anchors["receipt_public_keys"],
            "provenance_public_key": anchors["provenance_public_key"],
            "l0_publisher_registry": anchors["l0_publisher_registry"],
            "transparency_checkpoint": None,
        },
        "policy": anchors["policy"],
        "receipt_ids": [receipt["receipt_id"]],
        "receipts": [copy.deepcopy(receipt)],
    }


def bm_context(placement, nonce, receipt_kit, *, manifest=None, created=True, receipt=None,
               **overrides) -> dict:
    """The closed context ``chutes.bm-statement-context.v1`` for ``placement``: the file's 4-vCPU
    manifest (or ``manifest``), its pins, the website's matching pool record and the receipt."""
    receipt = receipt or receipt_kit.receipt()
    manifest = manifest or catalog_manifest(4)
    value = {
        "schema": "chutes.bm-statement-context.v1",
        "job_id": placement.job_id,
        "owner": OWNER,
        "cert_spki_sha256": placement.agent_spki,
        "placement_identity": placement.identity(),
        "server_id": placement.server_id,
        "instance_id": placement.instance_id,
        "serving_spki_sha256": placement.serving_spki,
        "token_placement_claims": placement.claims(),
        "expected_placement": dict(EXPECTED_PLACEMENT),
        "manifest_bytes": b64(manifest),
        "nonce": nonce,
        "allowed_dev_flags": [DEV_FLAG],
        "owner_trust": bm_pins(receipt, placement.job_id, created=created, manifest=manifest),
        "website_record": {
            "review_id": review_for(placement.job_id),
            "statement_expectations": pool_expectations(receipt, placement.job_id),
        },
        "receipt": receipt_block(receipt_kit, receipt),
    }
    value.update(overrides)
    return value


def write_file(path, value=None, *, raw=None) -> str:
    """Write a trust file (canonical JSON unless ``raw``), mode 0600 in a mode-0700 directory;
    returns its sha256."""
    data = raw if raw is not None else json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.exists() or path.is_symlink():
        path.unlink()
    path.write_bytes(data)
    path.chmod(0o600)
    return hashlib.sha256(data).hexdigest()


def as_namespace(value):
    return SimpleNamespace(**value)


# --- chutes connect / ssh end to end ----------------------------------------------------------


def pool_site(monkeypatch, tmp_path, attest, receipt_kit=None):
    """``chutes connect``/``chutes ssh --job J --profile vms --trust-file F`` for a bare-metal
    pool job, end to end, with the website, the hardware verifier and the guest stubbed
    (``runtime_statement_support.Site``'s harness, reconfigured); the bare-metal check, the
    receipt verification under the file's anchors (in-process, no cosign) and every placement
    compare run for real. Captures ``gcpx.g4b2-capture.v1``. ``site.identity_hook(identity)`` may
    replace the verified identity the check returns (the provisioning-response tests)."""
    from runtime_statement_support import Site

    site = Site(monkeypatch, tmp_path, attest, tee="sev-snp")
    _configure(site, monkeypatch, attest, receipt_kit or kit())
    return site


def _configure(site, monkeypatch, attest, receipt_kit):
    from chutes.entrypoint import runtime_statement_check as check

    site.kit = receipt_kit
    site.receipt = receipt_kit.receipt()
    site.a = PoolPlacement("A")
    site.statement_placement = site.a
    site.evidence_options = {"receipt_id": site.receipt["receipt_id"]}
    site.discovery = {
        "compute_type": "cpu",
        "server_id": site.a.server_id,
        "host": "203.0.113.20",
        "attest_port": 8443,
        "provision_port": 8444,
        "wg_port": 51820,
        "ssh_port": 2202,
        "provision_token": site.a.token(),
        "placement_binding": None,
        "cert_spki_sha256": site.a.agent_spki,
        "serving_port": 30443,
        "serving_spki_sha256": site.a.serving_spki,
        "instance_id": site.a.instance_id,
        "placement_identity": site.a.identity(),
    }
    site.job = {"job_id": JOB_P1, "server_id": site.a.server_id, "ports": [8003]}
    site.identity = None
    site.expectations = pool_expectations(site.receipt)
    site.review_id = REVIEW_P1
    site.expected_placement = dict(EXPECTED_PLACEMENT)
    site.manifest_bytes = catalog_manifest(4)
    site.selector = selector(4)
    site.trust = trust_document(receipt_kit, publisher=site._publisher)
    site.trust_path = site.home / ".chutes" / "trust" / f"{JOB_P1}.json"
    site.job_argument = JOB_P1
    site.pinned_spki = site.a.agent_spki
    site.status = site.a
    site.identity_hook = None
    bm_hardware(monkeypatch, attest)

    def write_trust():
        site.trust_sha256 = write_file(site.trust_path, site.trust)
        return site.trust_sha256

    site.write_trust = write_trust
    site_answer = site.answer

    def answer():
        # Site's answer, for the pool job (Site's own answer names its Google Cloud job).
        value = site_answer()
        value["workload_id"] = site.job_argument
        return value

    site.answer = answer
    # chutes trust save for the pool review (the website's two trust operations), under the kit's
    # anchors; Site's stub answers every other website call.
    from chutes.entrypoint import website_auth as auth

    install_anchors(monkeypatch, site.home.parent, receipt_kit)
    broker = auth._request

    def pool_broker(profile, operation, body, token=None):
        if operation == "trust":
            site.broker_calls.append((operation, copy.deepcopy(body)))
            return site.trust_answer(body)
        if operation == "trust-saved":
            site.broker_calls.append((operation, copy.deepcopy(body)))
            return {"schema": "chutes.gcp-deploy-trust-saved.v1", "review_id": body["review_id"],
                    "saved_at": 1792250010.0}
        return broker(profile, operation, body, token)

    def trust_answer(body):
        import time

        entries = []
        for count in (4, 8):
            raw = catalog_manifest(count)
            entries.append(
                {
                    "selector": selector(count),
                    "manifest": b64(raw),
                    "manifest_signature": b64(site._publisher.sign(raw)),
                    "manifest_key": pem(site._publisher.public_key()),
                }
            )
        now = time.time()
        catalog = json.dumps(
            {
                "schema": "chutes.connection-trust-catalog.v1",
                "environment": "vms",
                "audience": auth.SITES["vms"],
                "issued_at": now - 1,
                "expires_at": now + 600,
                "entries": entries,
            }
        ).encode()
        return {
            "schema": "chutes.pool-job-trust-answer.v1",
            "review_id": body["review_id"],
            "record": pool_record(site.receipt, review=body["review_id"]),
            "trust_catalog": {"payload": b64(catalog), "signature": b64(site._root.sign(catalog))},
            "receipts": [copy.deepcopy(site.receipt)],
        }

    site.trust_answer = trust_answer
    monkeypatch.setattr(auth, "_request", pool_broker)

    async def verify_instance(**kwargs):
        site.calls.append("verify")
        site.verify_kwargs.append(kwargs)
        return SimpleNamespace(
            passed=True,
            checks=[SimpleNamespace(name="hardware_signature", passed=True, detail="AMD VCEK")],
            quote=None,
            pinned_cert_pem="PINNED-PEM",
            pinned_cert_pubkey_sha256=site.pinned_spki,
            tee_type="sev-snp",
            gcp_instance_identity=None,
            model_a_identity=None,
        )

    manifest_class = attest.manifest.MeasurementManifest

    def pinned_ssl_context(certificate):
        site.calls.append("pin")
        return object()

    from chutes.entrypoint import confidential as c

    monkeypatch.setattr(
        c,
        "_require_verifier",
        lambda: (
            verify_instance,
            manifest_class,
            pinned_ssl_context,
            lambda *args: site.calls.append("cosign"),
            lambda *args: site.calls.append("cosign"),
        ),
    )
    original = site.evaluate

    async def observed(evidence, context, *, now):
        passed, rows, identity = await original(evidence, context, now=now)
        site.captures.append(
            {
                "schema": check.BM_CAPTURE_SCHEMA
                if context.get("schema") == check.BM_CONTEXT_SCHEMA
                else "gcpx.c4-capture.v1",
                "evidence": copy.deepcopy(evidence),
                "context": copy.deepcopy(context),
                "now": now.isoformat(),
                "passed": passed,
                "rows": copy.deepcopy(rows),
            }
        )
        if passed and site.identity_hook is not None:
            identity = site.identity_hook(copy.deepcopy(identity))
        return passed, rows, identity

    monkeypatch.setattr(check, "evaluate", observed)
