"""Synthetic inputs for the runtime statement check (no network, no real hardware): the
``attest`` fixture (chutes-attest's real statement code, hardware checks stubbed),
:class:`Placement` (a test agent, its signed statements and, on TDX, a synthetic quote and identity
token) and :class:`Site` (``chutes connect``/``chutes ssh`` under the ``vms`` profile, stubbed).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid5

import httpx
import jwt
import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from typer.testing import CliRunner


REAL_CLIENT = httpx.Client
DELEGATION_OID = x509.ObjectIdentifier("2.25.169120463441564571805523706989275744913")
# The owner is a Chutes user id and a Google Cloud job's id is uuid5(owner, review id).
OWNER = "44444444-4444-4444-8444-444444444444"
REVIEW_A = "55555555-5555-4555-8555-555555555551"
REVIEW_B = "55555555-5555-4555-8555-555555555552"
JOB_A = str(uuid5(UUID(OWNER), REVIEW_A))
JOB_B = str(uuid5(UUID(OWNER), REVIEW_B))
CHUTE_ID = "22222222-2222-4222-8222-222222222222"
CHUTE_VERSION = "33333333-3333-4333-8333-333333333333"
DIGEST = "sha256:" + "d" * 64
# The guest's WireGuard public key in /wg/peer answers (base64 of 32 bytes, as the client checks).
WG_SERVER_KEY = base64.b64encode(b"s" * 32).decode()
CODE = "c" * 64
IMAGE_SHA256 = "87ad2bcf9ceb32a6c3ef71d8b54735c31b01b679e0b38fe098bdcbb81d5818ce"
MEASUREMENT_NAME = "cpu-gcp-snp-milan-1.14.0+deploy-4vcpu"
RELEASE_ID = "rel-gcp-snp-1"
DEV_FLAG = "CHUTES_SEND_CLIENT_CERT_HEADER"
IDENTITY = {
    "expected_project_id": "customer-project",
    "expected_zone": "us-central1-a",
    "expected_instance_id": 1618389494578039199,
}
SIGNED_IDENTITY = {
    "project_id": "customer-project",
    "zone": "us-central1-a",
    "instance_id": 1618389494578039199,
}
SELECTOR = {
    "runtime": "job",
    "tee_type": "sev-snp",
    "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0+deploy-4vcpu",
    "image_version": "1.14.0+deploy-snp-4vcpu",
}
MANIFEST = {
    "schema_version": 1,
    "image": SELECTOR["image"],
    "image_version": SELECTOR["image_version"],
    "provider": "gcp",
    "tee_type": "sev-snp",
    "image_sha256": IMAGE_SHA256,
    "measurement_name": MEASUREMENT_NAME,
    "snp": {
        "measurement": "A" * 96,
        "policy": 196608,
        "processor_model": "Milan",
        "min_tcb": {"bootloader": 4, "tee": 0, "snp": 22, "microcode": 213},
        "expected_vmpl": 0,
        "vtpm_pcrs": {"4": "0" * 64, "7": "1" * 64, "8": "2" * 64, "9": "3" * 64},
        "vtpm_security_flags": {"2": True, "3": True, "4": False, "5": False},
    },
}
MANIFEST_BYTES = json.dumps(MANIFEST, sort_keys=True).encode()
TDX_SELECTOR = {
    "runtime": "job",
    "tee_type": "tdx",
    "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0+deploy-4vcpu",
    "image_version": "1.14.0+deploy-tdx-4vcpu",
}
TDX_MANIFEST_BYTES = json.dumps(
    {
        "schema_version": 1,
        "image": TDX_SELECTOR["image"],
        "image_version": TDX_SELECTOR["image_version"],
        "provider": "gcp",
        "tee_type": "tdx",
        "measurements": {name: letter * 96 for name, letter in zip(
            ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"), "ABCDE"
        )},
    },
    sort_keys=True,
).encode()
EXPECTED_PLACEMENT = {"provider": "gcp", "tee_type": "sev-snp"}

def _canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _iso(moment) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _spki(key) -> str:
    return hashlib.sha256(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


# --- GCP TDX -----------------------------------------------------------------------------------
TDX_IMAGE_SHA256 = hashlib.sha256(b"synthetic gcp tdx deploy image").hexdigest()
TDX_MEASUREMENT_NAME = "cpu-gcp-tdx-1.14.0+deploy-8vcpu"
TDX_RELEASE_ID = "rel-gcp-tdx-1"
TDX_SERVER_A = "gcp-4000000000000000001"
TDX_SERVER_B = "gcp-4000000000000000002"
TDX_PROJECT_NUMBER = "100000000001"
TDX_ZONE = "us-central1-a"
ZERO_MR = "0" * 96
TDX_XFAM = "E718060000000000"
# The validator's launch key (synthetic): its key id is what the signed TDX manifest anchors.
LAUNCH_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_LAUNCH_KEY = ec.generate_private_key(ec.SECP256R1())


def launch_key_id(key) -> str:
    return _spki(key)


LAUNCH_KEY_ID = launch_key_id(LAUNCH_KEY)


def tdx_manifest(**overrides) -> dict:
    """The synthetic Google Cloud TDX manifest: MR_OWNER bound to the validator's signed identity
    token for the instance (``td_identity.mr_owner_binding``) and the launch key id anchored in
    ``gcp_tdx.identity_key_ids``."""
    value = {
        "schema_version": 1,
        "image": TDX_SELECTOR["image"],
        "image_version": TDX_SELECTOR["image_version"],
        "provider": "gcp",
        "tee_type": "tdx",
        "image_sha256": TDX_IMAGE_SHA256,
        "measurement_name": TDX_MEASUREMENT_NAME,
        "measurements": {
            **{name: letter * 96 for name, letter in zip(
                ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"), "ABCDE"
            )},
            "td_identity": {"mr_owner_binding": "model-a-identity"},
        },
        "gcp_tdx": {"identity_key_ids": [LAUNCH_KEY_ID]},
    }
    value.update(overrides)
    return value


def manifest_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True).encode()


TDX_DEPLOY_MANIFEST_BYTES = manifest_bytes(tdx_manifest())
TDX_EXPECTED_PLACEMENT = {"provider": "gcp", "tee_type": "tdx"}
PROVIDER_LINE_TDX = (
    "Provider root: Google. This Intel TDX machine's MR_OWNER is the one Google's host sets for "
    "the instance the validator names, and Google's host registry lists its host as a Google host "
    "in that zone's region."
)
# chutes-attest's fixed failing provider_root sub-check for GCP TDX evidence when nothing names an
# instance: the client refuses it; there is no provider-dependent pass.
GCP_TDX_PROVIDER_ROOT_DETAIL = (
    "this evidence does not independently prove Google image/instance identity"
)
# chutes-attest's passing provider_root sub-check (gcp_tdx_provenance.Provenance.detail()).
TDX_PROVENANCE_PPID = "0123456789abcdef0123456789abcdef"
TDX_PROVENANCE_DETAIL = (
    "Google TDX provenance: MR_OWNER is the PZID Google's host sets for project 100000000001, "
    "zone us-central1-a, instance 4000000000000000001; the quote's host (PPID "
    + TDX_PROVENANCE_PPID
    + ") is a Google host in us-central1-a (Google's host registry, entry 2026-11-06T00:00:00Z)"
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_model_a_identity(claims, *, key=None, header=None) -> str:
    """The validator's signed identity token for an instance over ``claims`` (the validator's
    header and ES256 signature, raw r||s), signed by ``key`` (default :data:`LAUNCH_KEY`).
    ``header`` replaces header fields (a refused header)."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = key or LAUNCH_KEY
    numbers = key.public_key().public_numbers()
    value = {
        "alg": "ES256",
        "typ": "chutes-model-a-identity+jwt",
        "kid": launch_key_id(key),
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(numbers.x.to_bytes(32, "big")),
            "y": _b64url(numbers.y.to_bytes(32, "big")),
        },
    }
    value.update(header or {})
    signing_input = (
        _b64url(json.dumps(value, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(claims, separators=(",", ":")).encode())
    )
    r, s = decode_dss_signature(key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    return signing_input + "." + _b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def forged(token: str) -> str:
    """``token`` with one signature character changed (still canonical base64url)."""
    head, signature = token.rsplit(".", 1)
    index = 10
    swapped = "A" if signature[index] != "A" else "B"
    return head + "." + signature[:index] + swapped + signature[index + 1:]
PASS_LINE = (
    "Runtime statement verified: signed by the attested agent key; owner, job, placement, image "
    "digest and code hash match your trust file saved at review."
)


def trust_line(review_id, job_id, sha256):
    return (
        f"Trust file: review {review_id}, job {job_id}, sha256 {sha256}; the website's launch "
        "record matches it."
    )
ALLOWANCE_LINE = (
    "Development allowance: the statement reports CHUTES_SEND_CLIENT_CERT_HEADER (accepted only "
    "on a network whose validator reads the agent certificate from a header)."
)
FAILED_LINE = "Runtime statement check failed; refusing to connect."


@pytest.fixture(name="attest")
def attest_fixture(monkeypatch):
    """chutes-attest's real modules (installed); every chutes_attest module is dropped again
    afterwards, so no other test sees a verifier on the path."""

    def loaded():
        return [name for name in sys.modules if name.split(".")[0] == "chutes_attest"]

    import chutes_attest
    from chutes_attest import manifest, runtime_verifier, statement, verifier

    # A local version label (after "+") is not part of the release number.
    release = chutes_attest.__version__.split("+", 1)[0]
    version = tuple(int(part) for part in release.split(".")[:3])
    assert version >= (0, 3, 0), chutes_attest.__version__
    try:
        yield SimpleNamespace(
            version=chutes_attest.__version__,
            manifest=manifest,
            runtime_verifier=runtime_verifier,
            statement=statement,
            verifier=verifier,
        )
    finally:
        for name in loaded():
            del sys.modules[name]


def _synthetic_tdx_quote(td_identity) -> str:
    return base64.b64encode(b"synthetic-tdx-quote:" + _canonical(td_identity)).decode("ascii")


def tdx_hardware(
    monkeypatch,
    attest,
    *,
    roots=None,
    provider_root=None,
    raises=None,
    calls=None,
    extra=(),
    drop=(),
):
    """Replace chutes-attest's ``hardware_checks`` with the GCP TDX shape: Intel rows that pass,
    ``td_identity`` computed by chutes-attest's real ``td_identity_check`` over a parsed quote
    (chutes-attest's ``ParsedQuote``) carrying the synthetic quote's TD identity registers and the
    given manifest's pin, ``statement_binding``, and chutes-attest's passing
    ``provider_root``, Google's provenance of the instance named in ``gcp_tdx_identity`` (or
    ``provider_root``: a list of ``(passed, detail)``). ``roots`` defaults to Intel and Google
    verified. ``calls`` records each call's keyword arguments and manifest. ``drop`` names
    sub-checks to leave out of the result."""
    Check = attest.verifier.Check
    from chutes_attest.quote import ParsedQuote

    async def hardware_checks(bundle, manifest, **kwargs):
        if calls is not None:
            calls.append({"kwargs": kwargs, "manifest": manifest})
        if raises is not None:
            raise raises
        raw = base64.b64decode(bundle.quote, validate=True)
        prefix = b"synthetic-tdx-quote:"
        assert raw.startswith(prefix), "a synthetic TDX quote"
        registers = json.loads(raw[len(prefix):])
        expected = manifest.measurements.as_upper()
        parsed = ParsedQuote(
            version=4,
            att_key_type=2,
            tee_type=0x81,
            mrtd=expected["mrtd"],
            rtmr0=expected["rtmr0"],
            rtmr1=expected["rtmr1"],
            rtmr2=expected["rtmr2"],
            rtmr3=expected["rtmr3"],
            report_data=bundle.statement.binding.report_data_nonce
            + bundle.statement.keys.agent_spki_sha256,
            **registers,
        )
        checks = [
            Check(
                "hardware_signature",
                True,
                "quote verified against the pinned Intel SGX Root CA; TCB status=UpToDate",
            ),
            Check("tcb_status", True, "UpToDate"),
            Check("quote_consistency", True),
            Check("report_data_consistency", True),
            Check("measurements", True),
            attest.verifier.td_identity_check(parsed, manifest.measurements),
            *extra,
            Check(
                "statement_binding",
                parsed.nonce == bundle.statement.binding.report_data_nonce
                and parsed.cert_hash == bundle.statement.keys.agent_spki_sha256,
            ),
            *(
                Check("provider_root", passed, detail)
                for passed, detail in (
                    provider_root
                    if provider_root is not None
                    else [(True, TDX_PROVENANCE_DETAIL)]
                )
            ),
        ]
        checks = [item for item in checks if item.name not in drop]
        return (
            checks,
            dict(roots) if roots is not None else {"intel": "verified", "google": "verified"},
            parsed,
        )

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)


def pass_hardware(monkeypatch, attest, *, checks=None, roots=None, raises=None, calls=None):
    """Replace chutes-attest's ``hardware_checks`` with rows that pass (or the given ones)."""
    Check = attest.verifier.Check

    async def hardware_checks(bundle, manifest, **kwargs):
        if calls is not None:
            calls.append(kwargs)
        if raises is not None:
            raise raises
        return (
            checks
            if checks is not None
            else [
                Check("hardware_signature", True, "AMD VCEK chain"),
                Check("not_debug", True),
                Check("statement_binding", True),
                Check("provider_root", True, "Google AK"),
                Check("provider_measurements", True),
            ],
            roots if roots is not None else {"amd": "verified", "google": "verified"},
            None,
        )

    monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", hardware_checks)


class Placement:
    """One placement's agent key (self-signed boot certificate) and agent-issued serving leaf.
    On TDX (``tee="tdx"``) also the TD's identity registers (``mr_owner``, the others all-zero unless
    ``registers`` says otherwise), which the synthetic quote carries, and the identity token the
    validator signs for it (:meth:`model_a_token`)."""

    def __init__(
        self,
        name,
        *,
        server_id="gcp-srv-A",
        config_id="cfg-A",
        instance_id="inst-A",
        job_id=JOB_A,
        placement_generation=1,
        agent_key=None,
        agent_cert=None,
        tee="sev-snp",
        mr_owner=None,
        registers=None,
    ):
        self.name = name
        self.tee = tee
        self.mr_owner = mr_owner or hashlib.sha384(f"mrowner-{name}".encode()).hexdigest().upper()
        self.registers = {
            "xfam": TDX_XFAM,
            "mr_config_id": ZERO_MR,
            "mr_owner": self.mr_owner,
            "mr_owner_config": ZERO_MR,
            **(registers or {}),
        }
        self.server_id = server_id
        self.config_id = config_id
        self.instance_id = instance_id
        self.job_id = job_id
        self.placement_generation = placement_generation
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.agent_key = agent_key or ec.generate_private_key(ec.SECP256R1())
        if agent_cert is None:
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"chutes-agent-{name}")])
            agent_cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(self.agent_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(hours=1))
                .not_valid_after(now + timedelta(days=1))
                .sign(self.agent_key, hashes.SHA256())
            )
        self.agent_cert = agent_cert
        self.serving_key = ec.generate_private_key(ec.SECP256R1())
        serial = x509.random_serial_number()
        self.leaf_claims = {
            "schema": "chutes.workload-delegation-claims",
            "version": 1,
            "config_id": config_id,
            "chute_id": CHUTE_ID,
            "user_id": OWNER,
            "job_id": job_id,
            "server_id": server_id,
            "container_repository": "registry.invalid/job",
            "container_manifest_digest": DIGEST,
            "launch_token_sha256": "e" * 64,
            "issuer_spki_sha256": _spki(self.agent_key),
            "delegation_serial": serial,
            "lease_id": None,
            "lease_generation": None,
            "process_incarnation": f"proc-{name}",
            "issued_at": _iso(now - timedelta(minutes=30)),
        }
        self.serving_cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"chute-{config_id}")])
            )
            .issuer_name(self.agent_cert.subject)
            .public_key(self.serving_key.public_key())
            .serial_number(serial)
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(hours=12))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(DELEGATION_OID, _canonical(self.leaf_claims)),
                critical=False,
            )
            .sign(self.agent_key, hashes.SHA256())
        )

    def sibling(self, name, **fields):
        """Another placement under the SAME agent key (another config or generation) on the same
        TD (same TEE and MR_OWNER)."""
        values = dict(
            server_id=self.server_id,
            config_id=self.config_id,
            instance_id=self.instance_id,
            job_id=self.job_id,
            placement_generation=self.placement_generation,
            tee=self.tee,
            mr_owner=self.mr_owner,
        )
        values.update(fields)
        return Placement(name, agent_key=self.agent_key, agent_cert=self.agent_cert, **values)

    @property
    def agent_spki(self):
        return _spki(self.agent_key)

    @property
    def serving_spki(self):
        return _spki(self.serving_key)

    def pem(self, certificate):
        return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")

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
            "launch_reservation_id": None,
        }

    def identity(self):
        """Owner discovery's published identity (``model-a``: the generation key set)."""
        return {
            "schema": "chutes.cpu-placement.v1",
            "server_id": self.server_id,
            "config_id": self.config_id,
            "instance_id": self.instance_id,
            "deployment_model": "model-a",
            "cert_spki_sha256": self.agent_spki,
            "serving_spki_sha256": self.serving_spki,
            "generation": {
                "enrollment_generation": 1,
                "placement_generation": self.placement_generation,
                "boot_generation": 1,
                "workload_process_incarnation": f"workload-{self.name}",
            },
        }

    def token(self, signature=None, **claims):
        body = {
            "scope": "workload_owner",
            "server_id": self.server_id,
            "config_id": self.config_id,
            "enrollment_generation": 1,
            "placement_generation": self.placement_generation,
            **claims,
        }
        token = jwt.encode(body, "synthetic-test-token-key-not-a-secret", algorithm="HS256")
        if signature is not None:
            token = token.rsplit(".", 1)[0] + "." + signature
        return token

    def claims(self):
        return {
            "server_id": self.server_id,
            "config_id": self.config_id,
            "enrollment_generation": 1,
            "placement_generation": self.placement_generation,
        }

    def model_a_claims(self, **overrides):
        """The validator's identity token payload for this TD (the producer's closed claim set,
        chutes-attest ``model_a_identity.PAYLOAD_FIELDS``)."""
        value = {
            "iss": "chutes",
            "purpose": "model-a-identity",
            "aud": "chutes-independent-verifier",
            "iat": 1792160000,
            "server_id": self.server_id,
            "provider": "gcp",
            "deployment_model": "model-a",
            "tee_type": "tdx",
            "assurance": "unassured",
            "project_number": TDX_PROJECT_NUMBER,
            "zone": TDX_ZONE,
            "instance_id": self.server_id.removeprefix("gcp-"),
            "measurement_name": TDX_MEASUREMENT_NAME,
            "release_id": TDX_RELEASE_ID,
            "image_sha256": TDX_IMAGE_SHA256,
            "enrollment_generation": 1,
            "attested_spki_sha256": self.agent_spki,
            "td_mr_owner": self.mr_owner,
        }
        value.update(overrides)
        return value

    def model_a_token(self, *, key=None, header=None, **overrides):
        return mint_model_a_identity(self.model_a_claims(**overrides), key=key, header=header)

    def provenance_summary(self):
        """chutes-attest's ``Provenance.summary()`` for the instance :meth:`model_a_token`
        names (``VerificationResult.gcp_tdx_provenance``)."""
        return {
            "project_number": TDX_PROJECT_NUMBER,
            "zone": TDX_ZONE,
            "instance_id": self.server_id.removeprefix("gcp-"),
            "ppid": TDX_PROVENANCE_PPID,
            "registry_zone": TDX_ZONE,
            "registered_at": "2026-11-06T00:00:00Z",
        }

    def model_a_summary(self):
        """chutes-attest's ``ModelAIdentity.summary()`` of :meth:`model_a_token`."""
        return {
            "server_id": self.server_id,
            "project_number": TDX_PROJECT_NUMBER,
            "zone": TDX_ZONE,
            "instance_id": self.server_id.removeprefix("gcp-"),
            "enrollment_generation": 1,
            "key_id": LAUNCH_KEY_ID,
            "assurance": "unassured",
        }

    def evidence(
        self,
        attest,
        nonce,
        *,
        now=None,
        issued_delta=-5.0,
        lifetime=120.0,
        dev_flags=(DEV_FLAG,),
        relay="validator",
        gpu=False,
        statement_nonce=None,
        mutate=None,
    ):
        """An evidence-v2 bundle whose statement the agent key signs over ``nonce`` (on TDX with
        the synthetic quote of this TD's registers, no vTPM quote and no event log)."""
        module = attest.statement
        now = now or datetime.now(timezone.utc)
        issued = now + timedelta(seconds=issued_delta)
        tdx = self.tee == "tdx"
        measurement_name = TDX_MEASUREMENT_NAME if tdx else MEASUREMENT_NAME
        value = {
            "schema": "chutes.runtime-statement.v1",
            "version": 1,
            "issued_at": _iso(issued),
            "expires_at": _iso(issued + timedelta(seconds=lifetime)),
            "caller_nonce": statement_nonce or nonce,
            "platform": {
                "tee_type": self.tee,
                "provider": "gcp",
                "deployment_model": "model-a",
                "release_id": TDX_RELEASE_ID if tdx else RELEASE_ID,
                "release_target_sha256": None,
                "measurement_name": measurement_name,
                "image_sha256": TDX_IMAGE_SHA256 if tdx else IMAGE_SHA256,
                "image_version": (TDX_SELECTOR if tdx else SELECTOR)["image_version"],
                "profile_id": measurement_name,
            },
            "workload": {
                "kind": "job",
                "config_id": self.config_id,
                "instance_id": self.instance_id,
                "chute_id": CHUTE_ID,
                "job_id": self.job_id,
                "owner": OWNER,
                "container_manifest_digest": DIGEST,
                "descriptor_closure_sha256": None,
                "code_sha256": CODE,
                "validator_ss58": "5TestValidatorSs58",
                "container_repository": "registry.invalid/job",
            },
            "generation": self.generation(),
            "keys": {
                "agent_spki_sha256": self.agent_spki,
                "serving_spki_sha256": self.serving_spki,
                "serving_certificate_sha256": hashlib.sha256(
                    self.serving_cert.public_bytes(serialization.Encoding.DER)
                ).hexdigest(),
                "e2e_pubkey": None,
            },
            "gpu": None,
            "posture": {
                "debug_attribute": False,
                "dev_flags": list(dev_flags),
                "serving_key_is_agent_key": False,
                "statement_key_exported_to_workload": False,
            },
            "binding": {"report_data_nonce": "0" * 64, "report_data_protocol": "runtime-statement"},
        }
        empty = hashlib.sha256(b"[]").hexdigest()
        if gpu:
            value["gpu"] = {
                "gpu_uuids": ["GPU-00000000-0000-0000-0000-000000000001"],
                "assigned_device_certificate_sha256s": ["a" * 64],
                "nvidia_nonce": "0" * 64,
                "nvidia_evidence_sha256": empty,
                "nvswitch_evidence_sha256": empty,
            }
            model = module.RuntimeStatementV1.model_validate(value)
            value["gpu"]["nvidia_nonce"] = module.nvidia_statement_nonce(model)
        if mutate is not None:
            mutate(value)
        model = module.RuntimeStatementV1.model_validate(value)
        value["binding"]["report_data_nonce"] = module.statement_report_data_nonce(model)
        model = module.RuntimeStatementV1.model_validate(value)
        signature = self.agent_key.sign(module.canonical(model), ec.ECDSA(hashes.SHA256()))
        return {
            "schema": "chutes.instance-evidence.v2",
            "version": 2,
            "instance_id": self.instance_id,
            "tee_type": self.tee,
            "provider": "gcp",
            "deployment_model": "model-a",
            "quote": _synthetic_tdx_quote(self.registers)
            if tdx
            else base64.b64encode(b"synthetic-snp-report").decode("ascii"),
            "snp_cert_chain": None,
            "vtpm_quote": None,
            "nvidia_evidence": [],
            "nvswitch_evidence": [],
            "event_log": None,
            "event_log_sha256": None,
            "statement": model.model_dump(mode="json", by_alias=True),
            "statement_signature": base64.b64encode(signature).decode("ascii"),
            "agent_certificate": self.pem(self.agent_cert),
            "serving_certificate": self.pem(self.serving_cert),
            "receipt_id": None,
            "measurement_name": measurement_name,
            "relay": relay,
            "release_status": None,
            "superseded_by_release_id": None,
        }


def tdx_placement(name="A", **fields):
    """A GCP TDX placement: its server is ``gcp-<instance id>`` (the token's grammar)."""
    values = {
        "server_id": TDX_SERVER_A if name == "A" else TDX_SERVER_B,
        "config_id": f"cfg-{name}",
        "instance_id": f"inst-{name}",
        "job_id": JOB_A if name == "A" else JOB_B,
        "tee": "tdx",
        **fields,
    }
    return Placement(name, **values)


def expectations(job_id=JOB_A, *, tee="sev-snp", **overrides):
    tdx = tee == "tdx"
    value = {
        "schema": "chutes.gcp-deploy-statement-expectations.v1",
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": CHUTE_ID,
        "chute_version": CHUTE_VERSION,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "platform": {
            "provider": "gcp",
            "tee_type": tee,
            "deployment_model": "model-a",
            "release_id": TDX_RELEASE_ID if tdx else RELEASE_ID,
            "image_sha256": TDX_IMAGE_SHA256 if tdx else IMAGE_SHA256,
            "measurement_name": TDX_MEASUREMENT_NAME if tdx else MEASUREMENT_NAME,
        },
        "recorded_at": 1792160000.5,
    }
    value.update(overrides)
    return value


ZONE = "us-central1-a"


def review_for(job_id):
    """The review id whose job id (``uuid5(OWNER, review)``) is ``job_id``."""
    return {JOB_A: REVIEW_A, JOB_B: REVIEW_B}[job_id]


def pins(job_id=JOB_A, *, tee="sev-snp", created=False, sha256="f" * 64, manifest_sha256=None,
         **overrides):
    """The trust file's pins (``chutes.owner-trust-pins.v1``) matching :func:`expectations`:
    a definition source (chute pinned), or ``created`` (a definition created after review: no
    chute pinned)."""
    record = expectations(job_id, tee=tee)
    value = {
        "schema": "chutes.owner-trust-pins.v1",
        "trust_file_sha256": sha256,
        "review_id": review_for(job_id),
        "job_id": job_id,
        "owner": OWNER,
        "chute_id": None if created else record["chute_id"],
        "chute_version": None if created else record["chute_version"],
        "container_manifest_digest": record["container_manifest_digest"],
        "code_sha256": record["code_sha256"],
        "platform": dict(record["platform"]),
        "instance_policy": {
            "provider": "gcp",
            "tee_type": tee,
            "zone": ZONE,
            "provider_identity_assurance": "unassured" if tee == "tdx" else "google-ak",
        },
        "manifest_sha256": manifest_sha256
        or hashlib.sha256(TDX_DEPLOY_MANIFEST_BYTES if tee == "tdx" else MANIFEST_BYTES).hexdigest(),
    }
    value.update(overrides)
    return value


def context(placement, nonce, *, created=False, **overrides):
    """The closed context ``chutes.g4-statement-context.v3`` for ``placement``: on TDX the signed
    TDX manifest, no GCE identity and the placement's identity token; on SEV-SNP the
    GCE identity and a null token; the trust file's pins (``owner_trust``) and the website's
    matching launch record (``website_record``)."""
    tdx = placement.tee == "tdx"
    value = {
        "schema": "chutes.g4-statement-context.v3",
        "job_id": placement.job_id,
        "owner": OWNER,
        "cert_spki_sha256": placement.agent_spki,
        "placement_identity": placement.identity(),
        "server_id": placement.server_id,
        "instance_id": placement.instance_id,
        "serving_spki_sha256": placement.serving_spki,
        "token_placement_claims": placement.claims(),
        "expected_gcp_identity": None if tdx else dict(IDENTITY),
        "expected_placement": dict(TDX_EXPECTED_PLACEMENT if tdx else EXPECTED_PLACEMENT),
        "manifest_bytes": base64.b64encode(
            TDX_DEPLOY_MANIFEST_BYTES if tdx else MANIFEST_BYTES
        ).decode("ascii"),
        "nonce": nonce,
        "allowed_dev_flags": [DEV_FLAG],
        "model_a_identity": placement.model_a_token() if tdx else None,
        "owner_trust": pins(placement.job_id, tee=placement.tee, created=created),
        "website_record": {
            "review_id": review_for(placement.job_id),
            "statement_expectations": expectations(placement.job_id, tee=placement.tee),
        },
    }
    value.update(overrides)
    return value


def trust_document(*, job_id=JOB_A, tee="sev-snp", manifest, publisher, selector=None,
                   created=False):
    """A v2 trust file (``chutes.owner-trust.v2``, mode ``gcp-manifest-statement``) for
    ``job_id``, whose signed manifest is ``manifest`` signed by ``publisher`` (an Ed25519 key)."""
    record = expectations(job_id, tee=tee)
    tdx = tee == "tdx"
    selector = selector or dict(TDX_SELECTOR if tdx else SELECTOR)
    return {
        "schema": "chutes.owner-trust.v2",
        "mode": "gcp-manifest-statement",
        "saved": {
            "at": 1792250000.0,
            "client": "0.7.1+test.1",
            "profile": "vms",
            "origin": "https://vms.chutes.ai",
        },
        "review": {
            "review_id": review_for(job_id),
            "job_id": job_id,
            "reviewed_at": 1792249990.5,
            "artifact_digest": "a" * 64,
            "offer_id": "gcp-tdx-8-v2-20261016" if tdx else "gcp-snp-4-v2-20261016",
            "policy_sha256": "b" * 64,
        },
        "owner": OWNER,
        "workload": {
            "source": "created" if created else "definition",
            "chute_id": None if created else record["chute_id"],
            "chute_version": None if created else record["chute_version"],
            "image_id": "66666666-6666-4666-8666-666666666666",
            "container_manifest_digest": record["container_manifest_digest"],
            "code_sha256": record["code_sha256"],
        },
        "platform": dict(record["platform"]),
        "instance_policy": {
            "provider": "gcp",
            "tee_type": tee,
            "zone": ZONE,
            "provider_identity_assurance": "unassured" if tdx else "google-ak",
        },
        "manifest": {
            "selector": selector,
            "manifest_b64": _encoded(manifest),
            "manifest_signature": _encoded(publisher.sign(manifest)),
            "manifest_key_pem": _pem(publisher).decode(),
            "catalog": {
                "payload_sha256": "c" * 64,
                "issued_at": 1792240000,
                "expires_at": 1792840000,
                "publisher_key_sha256": "d" * 64,
            },
        },
        "anchors": None,
    }


def write_trust(path, value=None, *, raw=None):
    """Write a trust file (canonical JSON unless ``raw``), mode 0600, in a mode-0700 directory;
    returns its sha256."""
    data = raw if raw is not None else json.dumps(
        value, sort_keys=True, separators=(",", ":")
    ).encode()
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.exists() or path.is_symlink():
        path.unlink()
    path.write_bytes(data)
    path.chmod(0o600)
    return hashlib.sha256(data).hexdigest()


def failing(rows):
    return {row["row"] for row in rows if row["status"] == "fail"}


def _pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _encoded(value):
    return base64.b64encode(value).decode("ascii")


class FakeResponse:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        self._raw = json.dumps(body if body is not None else {"detail": "refused"}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, size):
        yield self._raw

    def close(self):
        pass


def fake_session(answer):
    """A ``requests.Session`` whose ``post`` returns ``answer(url, body)`` (a FakeResponse or an
    exception to raise)."""

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, **kwargs):
            outcome = answer(url, json)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

    return Session


class Site:
    """``chutes connect``/``chutes ssh --job J --profile vms --trust-file F`` end to end,
    with the website, the hardware verifier and the guest stubbed; the runtime statement check
    and every placement compare run for real. ``tee="tdx"``: a Google Cloud TDX job (the keyed
    TDX manifest, the discovered identity token, TDX expectations, no GCE identity).

    ``trust`` is the job's v2 trust file (:func:`trust_document`), written before each run to
    ``trust_path`` (the trust directory's ``<job>.json``) with its manifest re-signed from
    ``manifest_bytes`` unless ``resign`` is False; ``use_trust_file=False`` writes none and
    passes no ``--trust-file``. ``expectations`` and ``review_id`` are the website's own launch
    record."""

    def __init__(self, monkeypatch, tmp_path, attest, *, tee="sev-snp"):
        from chutes import config
        from chutes.entrypoint import confidential as c
        from chutes.entrypoint import vm
        from chutes.entrypoint import website_auth as auth

        self.c, self.auth, self.attest = c, auth, attest
        self.monkeypatch = monkeypatch
        for name in (
            "CHUTES_ALLOW_MISSING",
            "CHUTES_CONFIG_PATH",
            "CHUTES_API_CA",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CHUTES_PROFILE_DIR",
            "CHUTES_TRUST_DIR",
        ):
            monkeypatch.delenv(name, raising=False)
        home = tmp_path / "home"
        home.mkdir()
        self.home = home
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        monkeypatch.setattr(config, "CONFIG_PATH", str(home / ".chutes/config.ini"))
        monkeypatch.setattr(config, "ALLOW_MISSING", False)
        monkeypatch.setattr(config, "_config", None)

        def native_config_forbidden():
            raise AssertionError("profile connections must not load the Chutes API configuration")

        monkeypatch.setattr(config, "get_config", native_config_forbidden)
        monkeypatch.setattr(vm, "get_config", native_config_forbidden)
        root, publisher = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
        root_path = tmp_path / "publisher.pem"
        root_path.write_bytes(_pem(root))
        original_profile = auth._profile
        monkeypatch.setattr(
            auth, "_profile", lambda name: {**original_profile(name), "publisher": root_path}
        )
        self._root, self._publisher = root, publisher

        self.tee = tee
        tdx = tee == "tdx"
        self.a = tdx_placement("A") if tdx else Placement("A")
        self.statement_placement = self.a
        self.evidence_options = {}
        self.discovery = {
            "compute_type": "cpu",
            "server_id": self.a.server_id,
            "host": "203.0.113.10",
            "attest_port": 8443,
            "provision_port": 8444,
            "wg_port": 51820,
            "ssh_port": 2202,
            "provision_token": self.a.token(),
            "placement_binding": None,
            "cert_spki_sha256": self.a.agent_spki,
            "serving_port": 30443,
            "serving_spki_sha256": self.a.serving_spki,
            "instance_id": self.a.instance_id,
            "placement_identity": self.a.identity(),
        }
        if tdx:
            self.discovery["model_a_identity"] = self.a.model_a_token()
        self.job = {"job_id": JOB_A, "server_id": self.a.server_id, "ports": [8003]}
        self.identity = None if tdx else dict(IDENTITY)
        self.expectations = expectations(tee=tee)
        self.review_id = REVIEW_A
        self.expected_placement = dict(TDX_EXPECTED_PLACEMENT if tdx else EXPECTED_PLACEMENT)
        self.manifest_bytes = TDX_DEPLOY_MANIFEST_BYTES if tdx else MANIFEST_BYTES
        self.selector = dict(TDX_SELECTOR if tdx else SELECTOR)
        # The owner's trust file saved at review (written before each run).
        self.trust = trust_document(tee=tee, manifest=self.manifest_bytes, publisher=publisher)
        self.trust_path = home / ".chutes" / "trust" / f"{JOB_A}.json"
        self.trust_sha256 = None
        self.use_trust_file = True
        self.resign = True
        self.job_argument = JOB_A
        # chutes-attest's verified identity token summary (verify_instance is stubbed).
        self.model_a_summary = self.a.model_a_summary() if tdx else None
        # chutes-attest's Google provenance of the instance the token names.
        self.gcp_tdx_provenance = self.a.provenance_summary() if tdx else None
        self.pinned_spki = self.a.agent_spki
        self.broker_calls = []
        self.evidence_answer = None  # None: mint; else a callable (url, body) for fake_session
        self.connect_answer = None
        self.verify_kwargs = []
        self.calls = []
        self.requests = []
        self.guest = self.default_guest
        self.status = self.a
        self.captures = []
        self.real_request = auth._request

        def broker(profile, operation, body, token=None):
            self.broker_calls.append((operation, copy.deepcopy(body)))
            now = time.time()
            if operation == "device":
                return {
                    "user_code": "ABCD-EFGH",
                    "device_code": "d" * 43,
                    "verification_uri": auth.SITES["vms"] + "/compute/connect/approve/?code=ABCD-EFGH",
                    "expires_in": 60,
                }
            if operation == "token":
                return {
                    "status": "approved",
                    "scope": "connect:owned-compute",
                    "access_token": "cwc_" + "t" * 43,
                    "expires_at": now + 600,
                    "username": "admin",
                    "owner_id": OWNER,
                }
            assert token == "cwc_" + "t" * 43
            if operation == "connect" and self.connect_answer is not None:
                return self._real(profile, operation, body, token, self.connect_answer)
            if operation == "connect":
                return self.answer()
            assert operation == "evidence"
            if self.evidence_answer is not None:
                return self._real(profile, operation, body, token, self.evidence_answer)
            return {
                "runtime": body["runtime"],
                "workload_id": body["workload_id"],
                "nonce": body["nonce"],
                # The vms profile accepts no ``dev_flags``: the statement states none unless a
                # test names one.
                "evidence": self.statement_placement.evidence(
                    attest, body["nonce"], **{"dev_flags": (), **self.evidence_options}
                ),
            }

        monkeypatch.setattr(auth, "_request", broker)
        monkeypatch.setattr(auth.time, "sleep", lambda _: None)

        async def verify_instance(**kwargs):
            self.calls.append("verify")
            self.verify_kwargs.append(kwargs)
            return SimpleNamespace(
                passed=True,
                checks=[SimpleNamespace(name="amd_signature", passed=True, detail="ok")],
                quote=None,
                pinned_cert_pem="PINNED-PEM",
                pinned_cert_pubkey_sha256=self.pinned_spki,
                tee_type=self.tee,
                gcp_instance_identity=SIGNED_IDENTITY if self.tee == "sev-snp" else None,
                model_a_identity=copy.deepcopy(self.model_a_summary),
                gcp_tdx_provenance=copy.deepcopy(self.gcp_tdx_provenance),
            )

        manifest_class = attest.manifest.MeasurementManifest

        def pinned_ssl_context(pem):
            import ssl

            self.calls.append("pin")
            return ssl.create_default_context()  # an SSLContext, as chutes-attest's is

        monkeypatch.setattr(
            c,
            "_require_verifier",
            lambda: (
                verify_instance,
                manifest_class,
                pinned_ssl_context,
                lambda *args: self.calls.append("cosign"),
                lambda *args: self.calls.append("cosign"),
            ),
        )
        monkeypatch.setattr(c, "_wg_genkey", lambda: ("client-priv", "client-pub"))
        monkeypatch.setattr(c, "_wg_conf_dir", lambda: tmp_path)
        monkeypatch.setattr(c, "_wgquick", lambda *args: 0)
        monkeypatch.setattr(c, "wgquick_look", lambda *args: False)
        monkeypatch.setattr(
            c.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=0)
        )

        def guest_client(*args, **kwargs):
            kwargs.pop("verify", None)
            return REAL_CLIENT(transport=httpx.MockTransport(self._handle), **kwargs)

        monkeypatch.setattr(httpx, "Client", guest_client)
        try:
            from chutes.entrypoint import runtime_statement_check as check
        except ImportError:  # a client without the runtime statement check
            check = None
        original = self.evaluate = getattr(check, "evaluate", None)

        async def observed(evidence, context, *, now):
            outcome = await original(evidence, context, now=now)
            self.captures.append(
                {
                    "schema": "gcpx.c4-capture.v1",
                    "evidence": copy.deepcopy(evidence),
                    "context": copy.deepcopy(context),
                    "now": now.isoformat(),
                    "passed": outcome[0],
                    "rows": copy.deepcopy(outcome[1]),
                }
            )
            return outcome

        if check is not None:
            monkeypatch.setattr(check, "evaluate", observed)
        if tdx:
            tdx_hardware(monkeypatch, attest)
        else:
            pass_hardware(monkeypatch, attest)

        from chutes.cli import app

        self.app = app
        login = CliRunner().invoke(
            app, ["auth", "login", "--pairing", "--profile", "vms", "--no-browser"]
        )
        assert login.exit_code == 0, login.output
        self.broker_calls.clear()

    def _real(self, profile, operation, body, token, answer):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(self.auth.requests, "Session", fake_session(answer))
            return self.real_request(profile, operation, body, token)

    def answer(self):
        manifest = self.manifest_bytes
        now = time.time()
        selector = dict(self.selector)
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": self.auth.SITES["vms"],
            "issued_at": now - 1,
            "expires_at": now + 600,
            "entries": [
                {
                    "selector": selector,
                    "manifest": _encoded(manifest),
                    "manifest_signature": _encoded(self._publisher.sign(manifest)),
                    "manifest_key": _pem(self._publisher).decode(),
                }
            ],
        }
        raw = json.dumps(catalog).encode()
        response = {
            "runtime": "job",
            "workload_id": JOB_A,
            "owner_id": OWNER,
            "connection": copy.deepcopy(self.discovery),
            "job": copy.deepcopy(self.job),
            "selector": selector,
            "trust_catalog": {
                "payload": _encoded(raw),
                "signature": _encoded(self._root.sign(raw)),
            },
            "expected_placement": copy.deepcopy(self.expected_placement),
        }
        if self.identity is not None:
            response["expected_gcp_identity"] = copy.deepcopy(self.identity)
        if self.expectations is not None:
            response["statement_expectations"] = copy.deepcopy(self.expectations)
        if self.review_id is not None:
            response["review_id"] = self.review_id
        return response

    def _handle(self, request):
        self.requests.append((request.method, request.url.path))
        return self.guest(request)

    def status_body(self, placement=None, *, provisioned=True):
        placement = placement or self.status
        return {
            "provisioned": provisioned,
            "allow_reprovision": False,
            "server_id": placement.server_id,
            "ssh_host_keys": [{"type": "ssh-ed25519", "public_key": "ssh-ed25519 AAAAPinned"}],
            "wireguard": None,
            "placed_config_id": placement.config_id,
            "enrollment_generation": 1,
            "placement_generation": placement.placement_generation,
            "placement_binding": None,
        }

    def default_guest(self, request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=self.status_body())
        if request.url.path == "/wg/peer":
            return httpx.Response(
                200,
                json={
                    "server_pubkey": WG_SERVER_KEY,
                    "listen_port": 51820,
                    "overlay_server_ip": "10.66.0.1",
                    "overlay_client_ip": "10.66.0.2",
                    "overlay_cidr": "10.66.0.0/24",
                },
            )
        if request.url.path == "/provision":
            return httpx.Response(200, json=self.status_body())
        return httpx.Response(404, json={"detail": "not found"})

    def write_trust(self):
        """Write ``trust`` to ``trust_path`` (re-signing its manifest from ``manifest_bytes``
        unless ``resign`` is False); returns the file's sha256."""
        if self.resign:
            self.trust["manifest"]["manifest_b64"] = _encoded(self.manifest_bytes)
            self.trust["manifest"]["manifest_signature"] = _encoded(
                self._publisher.sign(self.manifest_bytes)
            )
        self.trust_sha256 = write_trust(self.trust_path, self.trust)
        return self.trust_sha256

    def run(self, command="connect", *extra):
        arguments = [command, "--job", self.job_argument, "--profile", "vms"]
        if self.use_trust_file:
            self.write_trust()
            arguments += ["--trust-file", str(self.trust_path)]
        return CliRunner().invoke(self.app, [*arguments, *extra])

    def operations(self):
        return [operation for operation, _ in self.broker_calls]

    def key_pushes(self):
        return [path for _, path in self.requests if path in ("/provision", "/wg/peer")]


# --- encrypted images: the statement of a launch awaiting its image key ----------------------------

AWAITING_PROCESS = "awaiting-image-key"


def awaiting_statement(placement, encryption, extra=None):
    """An ``evidence(mutate=...)`` change giving the awaiting shape: ``instance_id`` is the
    ``config_id``, the process incarnation ``awaiting-image-key``, the serving key and certificate
    the agent's, no E2E key, ``posture.serving_key_is_agent_key`` true and key state
    ``awaiting``; ``extra(value)`` changes it further (a refused shape)."""
    agent_digest = hashlib.sha256(
        placement.agent_cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()

    def mutate(value):
        value["workload"]["instance_id"] = value["workload"]["config_id"]
        value["workload"]["image_encryption"] = {**encryption, "key_state": "awaiting"}
        value["generation"]["workload_process_incarnation"] = AWAITING_PROCESS
        value["keys"]["serving_spki_sha256"] = placement.agent_spki
        value["keys"]["serving_certificate_sha256"] = agent_digest
        value["keys"]["e2e_pubkey"] = None
        value["posture"]["serving_key_is_agent_key"] = True
        if extra is not None:
            extra(value)

    return mutate


def as_awaiting(bundle, placement):
    """The envelope of an awaiting statement: the agent certificate as the serving certificate and
    the bundle's instance the statement's (the config)."""
    bundle["serving_certificate"] = placement.pem(placement.agent_cert)
    bundle["instance_id"] = bundle["statement"]["workload"]["instance_id"]
    return bundle


def awaiting_identity(placement, *, minimal=False):
    """Discovery's placement identity of an awaiting launch: the instance is the config, the
    serving key the agent's; ``minimal``: only the enrollment and placement generations."""
    identity = copy.deepcopy(placement.identity())
    identity["instance_id"] = placement.config_id
    identity["serving_spki_sha256"] = placement.agent_spki
    generation = identity["generation"]
    if minimal:
        identity["generation"] = {
            key: generation[key]
            for key in ("enrollment_generation", "placement_generation")
            if key in generation
        }
    elif "workload_process_incarnation" in generation:
        generation["workload_process_incarnation"] = AWAITING_PROCESS
    return identity
