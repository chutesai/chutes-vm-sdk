"""Synthetic inputs for a bare-metal TDX pool job, beside ``bare_metal_support``'s SEV-SNP ones
(no network, no cosign): :class:`TdxReceiptKit` (a TDX release receipt chutes-attest's real
``verify_receipt`` verifies), TDX catalog manifests, :class:`TdxPoolPlacement`, the bare-metal TDX
``hardware_checks`` shape and :func:`tdx_pool_site`.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from types import SimpleNamespace

from bare_metal_support import (
    JOB_P1,
    JOB_P2,
    L0_KEY_ID,
    REVIEW_P1,
    REVIEW_P2,
    VERSION,
    PoolPlacement,
    ReceiptKit,
    b64,
    canonical_payload,
    install_anchors,
    pem,
    pool_site,
    receipt_block,
    sha256,
    workload,
)
from runtime_statement_support import CHUTE_ID, CHUTE_VERSION, CODE, DEV_FLAG, DIGEST, OWNER, Placement

TDX_RELEASE_ID = "5b0c3f0e-2d7a-4c41-9a65-0d1f6e7a8b90"
TDX_CHANNEL = "test-channel-tdx"
TDX_CHUTE_IMAGE = hashlib.sha256(b"synthetic bare-metal TDX chute image 1.14.0").hexdigest()
TDX_STORAGE_IMAGE = hashlib.sha256(b"synthetic bare-metal TDX storage image 1.14.0").hexdigest()
TDX_CHUTE_VCPUS = (2, 4, 8)
TDX_EXPECTED_PLACEMENT = {"provider": "bare-metal", "tee_type": "tdx"}
TDX_SERVER = "tdx-host-1"
ZERO96 = "0" * 96


def tdx_name(vcpus) -> str:
    return f"cpu-baremetal-tdx-1.14.0-{vcpus}vcpu"


TDX_STORAGE_NAME = "storage-baremetal-tdx-1.14.0-4vcpu"
TDX_NAME_4, TDX_NAME_8 = tdx_name(4), tdx_name(8)


def _register(label, name) -> str:
    return hashlib.sha384(f"{label} {name}".encode()).hexdigest().upper()


def tdx_registers(name) -> dict:
    """A measured profile's TD registers: MRTD, RTMR0-2, the boot RTMR3 (zero) and the runtime
    RTMR3 the guest extends (the value its quote carries)."""
    return {
        "mrtd": _register("mrtd", name),
        "rtmr0": _register("rtmr0", name),
        "rtmr1": _register("rtmr1", name),
        "rtmr2": _register("rtmr2", name),
        "boot_rtmr3": ZERO96,
        "runtime_rtmr3": _register("rtmr3", name),
    }


def quote_registers(name) -> dict:
    """What a TD running profile ``name`` measures: MRTD and RTMR0-3 (RTMR3 the runtime value)."""
    value = tdx_registers(name)
    return {
        "mrtd": value["mrtd"],
        "rtmr0": value["rtmr0"],
        "rtmr1": value["rtmr1"],
        "rtmr2": value["rtmr2"],
        "rtmr3": value["runtime_rtmr3"],
    }


def tdx_selector(vcpus) -> dict:
    """Owner discovery's hint for a bare-metal TDX job profile."""
    return {
        "runtime": "job",
        "tee_type": "tdx",
        "image": f"chutes-cpu-tdx-cpu-baremetal-tdx-1.14.0-{vcpus}vcpu",
        "image_version": f"1.14.0-tdx-{vcpus}vcpu",
    }


def tdx_catalog_manifest(vcpus, **overrides) -> bytes:
    """A bare-metal TDX catalog manifest (the served exact pin of the receipt's chute profile
    ``vcpus``): ``measurements`` MRTD and RTMR0-3, RTMR3 the runtime value."""
    name = tdx_name(vcpus)
    chosen = tdx_selector(vcpus)
    value = {
        "schema_version": 1,
        "image": chosen["image"],
        "image_version": chosen["image_version"],
        "provider": "bare-metal",
        "tee_type": "tdx",
        "image_sha256": TDX_CHUTE_IMAGE,
        "measurement_name": name,
        "measurements": quote_registers(name),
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


class TdxReceiptKit(ReceiptKit):
    """``ReceiptKit``'s keys signing a bare-metal TDX release receipt (module docstring)."""

    def __init__(self, *, reproduction=False, qualification=False, dev_identity=True,
                 release_id=TDX_RELEASE_ID, pins=None):
        super().__init__(
            reproduction=reproduction,
            qualification=qualification,
            dev_identity=dev_identity,
            release_id=release_id,
        )
        # ``pins``: per measurement name, field overrides of the receipt's TDX pin (the signed
        # provenance carries the same values, so the receipt still verifies).
        self.pin_overrides = pins or {}

    def _names(self, role):
        return (
            [tdx_name(vcpus) for vcpus in TDX_CHUTE_VCPUS] if role == "chute" else [TDX_STORAGE_NAME]
        )

    def registers(self, name) -> dict:
        return {**tdx_registers(name), **dict(self.pin_overrides).get(name, {})}

    def provenance_document(self, role, image) -> dict:
        artifact = self._artifact(role, image)
        measurements = []
        for name in self._names(role):
            values = self.registers(name)
            measurements.append(
                {
                    "name": name,
                    "values": {
                        "mrtd": values["mrtd"],
                        "boot_rtmrs": {
                            "RTMR0": values["rtmr0"],
                            "RTMR1": values["rtmr1"],
                            "RTMR2": values["rtmr2"],
                            "RTMR3": values["boot_rtmr3"],
                        },
                        "runtime_rtmrs": {"RTMR3": values["runtime_rtmr3"]},
                    },
                    "vcpus": self._vcpus(name),
                }
            )
        return {
            "schema_version": 2,
            "role": role,
            "tee_type": "tdx",
            "provider": "bare-metal",
            "version": VERSION,
            "image": {"filename": f"{role}.qcow2", "sha256": image},
            "build_flags": {"debug_build": False},
            "build_identity": {"dev_identity": self.dev_identity, "schema": "synthetic"},
            "launch_contract": {
                "kernel_sha256": artifact["kernel_sha256"],
                "initrd_sha256": artifact["initrd_sha256"],
                "cmdline_sha256": artifact["cmdline_sha256"],
            },
            "measurements": measurements,
            "gpu_count": 0,
            "expected_gpus": [],
        }

    def _l0(self) -> dict:
        manifest = {
            "schema": "chutes.l0-bootstrap",
            "version": 1,
            "tee_type": "tdx",
            "channel": TDX_CHANNEL,
            "key_id": L0_KEY_ID,
            "key_epoch": 1,
            "generation": 17,
            "l0_version": "l0-1.14.0-tdx-test",
            "issued_at": "2026-10-26T20:40:00Z",
            "expires_at": "2026-11-02T20:40:00Z",
            "squashfs": {"sha256": sha256("tdx squashfs"), "size": 1},
            "kernel": {"sha256": sha256("tdx l0 kernel")},
            "initrd": {"sha256": sha256("tdx l0 initrd")},
            "cmdline": {"sha256": sha256("tdx l0 cmdline")},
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
        roles = (("chute", TDX_CHUTE_IMAGE), ("storage", TDX_STORAGE_IMAGE))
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
            entry, record = self._reproduction_entry("chute", TDX_CHUTE_IMAGE, payloads["chute"])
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
                        "tee_type": "tdx",
                        "provider": "bare-metal",
                        **self.registers(name),
                        "measurement": None,
                        "policy": None,
                        "processor_model": None,
                        "min_tcb": None,
                        "expected_vmpl": None,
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
            "channel": TDX_CHANNEL,
            "tee_type": "tdx",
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


_TDX_KIT = {}


def tdx_kit(**options) -> TdxReceiptKit:
    key = tuple(sorted((name, repr(value)) for name, value in options.items()))
    if key not in _TDX_KIT:
        _TDX_KIT[key] = TdxReceiptKit(**options)
    return _TDX_KIT[key]


# --- the TDX pool placement ------------------------------------------------------------------


def _synthetic_bm_tdx_quote(name) -> str:
    return b64(b"synthetic-bm-tdx-quote:" + json.dumps(quote_registers(name), sort_keys=True).encode())


class TdxPoolPlacement(PoolPlacement):
    """A reservation-backed TDX placement of the bare-metal pool (``model-b``)."""

    def __init__(self, name, *, server_id=TDX_SERVER, **fields):
        super().__init__(name, server_id=server_id, tee="tdx", **fields)

    def evidence(self, attest, nonce, *, receipt_id=None, release_status="active",
                 superseded_by=None, measurement=TDX_NAME_4, machine=TDX_NAME_4, mutate=None,
                 deployment_model="model-b", **options):
        """An evidence-v2 bundle of this bare-metal TDX pool placement running profile
        ``machine`` and stating ``measurement`` (its synthetic quote carries ``machine``'s
        registers)."""

        def change(value):
            value["platform"].update(
                provider="bare-metal",
                deployment_model=deployment_model,
                release_id=TDX_RELEASE_ID,
                measurement_name=measurement,
                image_sha256=TDX_CHUTE_IMAGE,
                image_version=VERSION,
                profile_id=measurement,
            )
            value["generation"] = self.generation()
            if deployment_model == "model-a":
                value["generation"].update(enrollment_generation=1, launch_reservation_id=None)
            if mutate is not None:
                mutate(value)

        bundle = Placement.evidence(self, attest, nonce, mutate=change, **options)
        platform = bundle["statement"]["platform"]
        bundle.update(
            provider=platform["provider"],
            deployment_model=platform["deployment_model"],
            measurement_name=platform["measurement_name"],
            quote=_synthetic_bm_tdx_quote(machine),
            receipt_id=receipt_id,
            release_status=release_status,
            superseded_by_release_id=superseded_by,
        )
        return bundle


def bm_tdx_hardware(monkeypatch, attest, *, calls=None, raises=None, roots=None, extra=()):
    """chutes-attest's ``hardware_checks`` in the bare-metal TDX shape: the Intel quote chain
    passes (Intel the only root; no Google root on bare metal), and the synthetic quote's MRTD and
    RTMR0-3 must be the verified manifest's ``measurements``."""
    Check = attest.verifier.Check

    async def hardware_checks(bundle, manifest, **kwargs):
        if calls is not None:
            calls.append({"kwargs": kwargs, "manifest": manifest})
        if raises is not None:
            raise raises
        raw = base64.b64decode(bundle.quote, validate=True)
        prefix = b"synthetic-bm-tdx-quote:"
        assert raw.startswith(prefix), "a synthetic bare-metal TDX quote"
        measured = json.loads(raw[len(prefix):])
        expected = manifest.measurements.as_upper() if manifest.measurements is not None else None
        return (
            [
                Check(
                    "hardware_signature",
                    True,
                    "quote verified against the pinned Intel SGX Root CA; TCB status=UpToDate",
                ),
                Check("tcb_status", True, "UpToDate"),
                Check("quote_consistency", True),
                Check("report_data_consistency", True),
                Check("measurements", measured == expected, "MRTD and RTMR0-3 vs the manifest"),
                Check("rtmr_replay", True, "event log agrees with quote"),
                *extra,
                Check("statement_binding", True),
            ],
            dict(roots) if roots is not None else {"intel": "verified"},
            None,
        )

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)


# --- records, pins, trust files, contexts ----------------------------------------------------


def tdx_review_for(job_id) -> str:
    return {JOB_P1: REVIEW_P1, JOB_P2: REVIEW_P2}[job_id]


def tdx_platform(receipt) -> dict:
    document = receipt["document"]
    chute = next(row for row in document["artifacts"] if row["role"] == "chute")
    return {
        "provider": "bare-metal",
        "tee_type": "tdx",
        "deployment_model": "model-b",
        "release_id": document["release_id"],
        "image_sha256": chute["sha256"],
    }


def tdx_pool_record(receipt, *, review=REVIEW_P1, owner=OWNER, created=True) -> dict:
    """The website's ``chutes.pool-job-trust-record.v1`` of a TDX pool job review."""
    from uuid import UUID, uuid5

    return {
        "schema": "chutes.pool-job-trust-record.v1",
        "review_id": review,
        "job_id": str(uuid5(UUID(owner), review)),
        "reviewed_at": 1792250000.25,
        "expires_at": 1792250600.25,
        "artifact_digest": "a" * 64,
        "owner": owner,
        "workload": workload(created),
        "platform": tdx_platform(receipt),
        "receipt_ids": [receipt["receipt_id"]],
    }


def tdx_pool_expectations(receipt, job_id=JOB_P1, **overrides) -> dict:
    """The website's TDX pool record at Connect."""
    value = {
        "schema": "chutes.pool-job-statement-expectations.v1",
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": CHUTE_ID,
        "chute_version": CHUTE_VERSION,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "platform": tdx_platform(receipt),
        "receipt_ids": [receipt["receipt_id"]],
        "recorded_at": 1792250100.5,
    }
    value.update(overrides)
    return value


def tdx_trust_document(receipt_kit, *, job_id=JOB_P1, publisher, vcpus=(4, 8), created=True,
                       receipt=None, anchors_sha256="9" * 64, manifests=None) -> dict:
    """A v2 trust file of mode ``bare-metal-receipt-statement`` for a TDX pool job."""
    receipt = receipt or receipt_kit.receipt()
    anchors = receipt_kit.anchors()
    manifests = manifests or {count: tdx_catalog_manifest(count) for count in vcpus}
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
            "review_id": tdx_review_for(job_id),
            "job_id": job_id,
            "reviewed_at": 1792250000.25,
            "artifact_digest": "a" * 64,
        },
        "owner": OWNER,
        "workload": workload(created),
        "platform": {
            **tdx_platform(receipt),
            "measurement_names": [tdx_name(count) for count in vcpus],
        },
        "instance_policy": None,
        "manifest": {
            "entries": [
                {
                    "selector": tdx_selector(count),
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


def tdx_bm_pins(receipt, job_id=JOB_P1, *, created=True, sha256_value="f" * 64, manifest=None,
                vcpus=(4, 8), **overrides) -> dict:
    """A TDX file's pins (``chutes.owner-trust-pins.bare-metal.v1``)."""
    value = {
        "schema": "chutes.owner-trust-pins.bare-metal.v1",
        "trust_file_sha256": sha256_value,
        "review_id": tdx_review_for(job_id),
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": None if created else CHUTE_ID,
        "chute_version": None if created else CHUTE_VERSION,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "platform": {
            **tdx_platform(receipt),
            "measurement_names": [tdx_name(count) for count in vcpus],
        },
        "manifest_sha256": hashlib.sha256(manifest or tdx_catalog_manifest(4)).hexdigest(),
    }
    value.update(overrides)
    return value


def tdx_bm_context(placement, nonce, receipt_kit, *, manifest=None, created=True, receipt=None,
                   **overrides) -> dict:
    """The closed context ``chutes.bm-statement-context.v1`` for a TDX ``placement``: the file's
    4-vCPU TDX manifest (or ``manifest``), its pins, the website's TDX pool record (expected
    placement ``bare-metal``/``tdx``, as the website names it) and the receipt."""
    receipt = receipt or receipt_kit.receipt()
    manifest = manifest or tdx_catalog_manifest(4)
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
        "expected_placement": dict(TDX_EXPECTED_PLACEMENT),
        "manifest_bytes": b64(manifest),
        "nonce": nonce,
        "allowed_dev_flags": [DEV_FLAG],
        "owner_trust": tdx_bm_pins(receipt, placement.job_id, created=created, manifest=manifest),
        "website_record": {
            "review_id": tdx_review_for(placement.job_id),
            "statement_expectations": tdx_pool_expectations(receipt, placement.job_id),
        },
        "receipt": receipt_block(receipt_kit, receipt),
    }
    value.update(overrides)
    return value


# --- chutes connect / ssh end to end ----------------------------------------------------------


def tdx_pool_site(monkeypatch, tmp_path, attest, receipt_kit=None):
    """``bare_metal_support.pool_site`` for a bare-metal TDX pool job: the same harness (the
    website, the guest and the hardware verifier stubbed; the bare-metal check, the receipt
    verification and every placement compare real), with the TDX kit's receipt and anchors, the
    TDX placement, the TDX trust file, the website's TDX record (expected placement naming
    ``tdx``) and the bare-metal TDX hardware shape."""
    from chutes.entrypoint import confidential as c

    receipt_kit = receipt_kit or tdx_kit()
    site = pool_site(monkeypatch, tmp_path, attest)
    site.kit = receipt_kit
    site.receipt = receipt_kit.receipt()
    site.a = TdxPoolPlacement("A")
    site.statement_placement = site.a
    site.evidence_options = {"receipt_id": site.receipt["receipt_id"]}
    site.discovery.update(
        server_id=site.a.server_id,
        provision_token=site.a.token(),
        cert_spki_sha256=site.a.agent_spki,
        serving_spki_sha256=site.a.serving_spki,
        instance_id=site.a.instance_id,
        placement_identity=site.a.identity(),
    )
    site.job = {"job_id": JOB_P1, "server_id": site.a.server_id, "ports": [8003]}
    site.expectations = tdx_pool_expectations(site.receipt)
    site.expected_placement = dict(TDX_EXPECTED_PLACEMENT)
    site.manifest_bytes = tdx_catalog_manifest(4)
    site.selector = tdx_selector(4)
    site.trust = tdx_trust_document(receipt_kit, publisher=site._publisher)
    site.pinned_spki = site.a.agent_spki
    site.status = site.a
    bm_tdx_hardware(monkeypatch, attest)
    install_anchors(monkeypatch, site.home.parent, receipt_kit)

    def trust_answer(body):
        import time

        entries = []
        for count in (4, 8):
            raw = tdx_catalog_manifest(count)
            entries.append(
                {
                    "selector": tdx_selector(count),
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
                "audience": site.auth.SITES["vms"],
                "issued_at": now - 1,
                "expires_at": now + 600,
                "entries": entries,
            }
        ).encode()
        return {
            "schema": "chutes.pool-job-trust-answer.v1",
            "review_id": body["review_id"],
            "record": tdx_pool_record(site.receipt, review=body["review_id"]),
            "trust_catalog": {"payload": b64(catalog), "signature": b64(site._root.sign(catalog))},
            "receipts": [copy.deepcopy(site.receipt)],
        }

    site.trust_answer = trust_answer

    async def verify_instance(**kwargs):
        site.calls.append("verify")
        site.verify_kwargs.append(kwargs)
        return SimpleNamespace(
            passed=True,
            checks=[SimpleNamespace(name="hardware_signature", passed=True, detail="Intel quote")],
            quote=None,
            pinned_cert_pem="PINNED-PEM",
            pinned_cert_pubkey_sha256=site.pinned_spki,
            tee_type="tdx",
            gcp_instance_identity=None,
            model_a_identity=None,
        )

    manifest_class = attest.manifest.MeasurementManifest

    def pinned_ssl_context(certificate):
        site.calls.append("pin")
        return object()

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
    return site
