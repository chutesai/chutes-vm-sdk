import base64
import copy
import hashlib
import json
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import pytest
import requests
import typer
from typer.testing import CliRunner

from chutes.entrypoint import owner_trust
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    JOB_A,
    JOB_B,
    MANIFEST_BYTES,
    OWNER,
    REVIEW_A,
    FakeResponse,
    Site,
    attest_fixture,
    expectations,
    fake_session,
    trust_document,
    write_trust,
)


def encoded(raw):
    return base64.b64encode(raw).decode()


@pytest.fixture
def signed():
    root = ed25519.Ed25519PrivateKey.generate()
    publisher = ed25519.Ed25519PrivateKey.generate()

    def pem(key):
        return key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    selector = {
        "runtime": "job",
        "tee_type": "sev-snp",
        "image": "guest",
        "image_version": "1.0-shape4",
    }
    manifest = json.dumps(
        {"image": "guest", "image_version": "1.0-shape4", "tee_type": "sev-snp"}
    ).encode()
    entry = {
        "selector": selector,
        "manifest": encoded(manifest),
        "manifest_signature": encoded(publisher.sign(manifest)),
        "manifest_key": pem(publisher).decode(),
    }
    catalog = {
        "schema": "chutes.connection-trust-catalog.v1",
        "environment": "vms",
        "audience": auth.SITES["vms"],
        "issued_at": 100,
        "expires_at": 1000,
        "entries": [entry],
    }

    def envelope(value=None):
        raw = json.dumps(value or catalog).encode()
        return {"payload": encoded(raw), "signature": encoded(root.sign(raw))}

    return catalog, envelope, selector, pem(root), manifest


def test_exact_signed_catalog_delegates_manifest_publisher(signed):
    _, envelope, selector, root, manifest = signed
    raw, signature, key = auth.catalog_entry(
        envelope(), selector, profile="vms", public_key=root, now=200
    )
    assert raw == manifest
    auth.verify_signature(raw, auth._decode(signature), key.encode())


@pytest.mark.parametrize("level", ["catalog", "entry"])
@pytest.mark.parametrize(
    "metadata",
    [
        {"revoked": True},
        {"revoked": "false"},
        {"status": "revoked"},
        {"status": "pending"},
        {"revoked_at": 123},
    ],
)
def test_signed_revoked_or_inactive_catalog_entry_fails(signed, level, metadata):
    catalog, envelope, selector, root, _ = signed
    target = catalog if level == "catalog" else catalog["entries"][0]
    target.update(metadata)
    with pytest.raises(ValueError, match="revoked or inactive"):
        auth.catalog_entry(
            envelope(catalog), selector, profile="vms", public_key=root, now=200
        )


def test_explicit_active_catalog_metadata_is_supported(signed):
    catalog, envelope, selector, root, _ = signed
    for target in (catalog, catalog["entries"][0]):
        target.update(revoked=False, status="active", revoked_at=None)
    auth.catalog_entry(envelope(catalog), selector, profile="vms", public_key=root, now=200)


@pytest.mark.parametrize(
    "selector",
    [
        None,
        [],
        {},
        {"runtime": "other"},
        {
            "runtime": "vm",
            "tee_type": "tdx",
            "artifact_id": "id",
            "vcpus": True,
            "memory_mib": 4096,
        },
        {"runtime": "job", "tee_type": "tdx", "image": "guest", "image_version": None},
    ],
)
def test_malformed_selector_fails_cleanly(signed, selector):
    with pytest.raises(ValueError, match="selector"):
        auth.catalog_entry(
            signed[1](), selector, profile="vms", public_key=signed[3], now=200
        )


@pytest.mark.parametrize(
    "change",
    [
        "payload",
        "signature",
        "root",
        "expired",
        "future",
        "long-lifetime",
        "environment",
        "audience",
        "selector",
        "duplicate",
        "manifest",
        "manifest-signature",
        "manifest-key",
    ],
)
def test_signed_catalog_rejects_wrong_or_stale_reference(signed, change):
    catalog, envelope, selector, root, _ = signed
    catalog = copy.deepcopy(catalog)
    if change == "expired":
        catalog["expires_at"] = 199
    if change == "future":
        catalog["issued_at"] = 201
    if change == "long-lifetime":
        catalog["expires_at"] = 100 + 8 * 86400
    if change == "environment":
        catalog["environment"] = "production"
    if change == "audience":
        catalog["audience"] = "https://other.invalid"
    if change == "selector":
        selector = {**selector, "image_version": "other-shape"}
    if change == "duplicate":
        catalog["entries"].append(copy.deepcopy(catalog["entries"][0]))
    if change == "manifest":
        catalog["entries"][0]["manifest"] = encoded(b"{}")
    if change == "manifest-signature":
        catalog["entries"][0]["manifest_signature"] = encoded(b"invalid")
    if change == "manifest-key":
        catalog["entries"][0]["manifest_key"] = root.decode()
    wire = envelope(catalog)
    if change == "payload":
        wire["payload"] = encoded(b"{}")
    if change == "signature":
        wire["signature"] = encoded(b"invalid")
    if change == "root":
        root = (
            ed25519.Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    with pytest.raises(ValueError):
        auth.catalog_entry(wire, selector, profile="vms", public_key=root, now=200)


# The vms.chutes.ai site's public identity.
VMS_PUBLISHER_SHA256 = "58e4b109b5028d32aebe6c827c4b94c21523aad0e2b8922061bfc568a974afbd"
VMS_RECEIPT_KEY_ID = "585bd718ad90eb8b072ab2c1f7328126fff20f586a5ccd59ef1c4b4df9aa7f78"
VMS_PROVENANCE_PEM_SHA256 = "1fb8d56153d8fad2ab5ea63f44536577d8be55241d7244d349e495a9a60f2fc2"


def test_the_vms_profile_is_vms_chutes_ai_with_its_own_publisher():
    vms = auth._profile("vms")
    assert set(auth.SITES) == {"vms"}
    assert vms["origin"] == "https://vms.chutes.ai"
    assert vms["publisher"].name == "vms-publisher.pem"
    assert hashlib.sha256(vms["publisher"].read_bytes()).hexdigest() == VMS_PUBLISHER_SHA256
    with pytest.raises(ValueError, match="--profile vms"):
        auth._profile("production")


def test_the_profile_accepts_only_its_own_signed_catalog(signed):
    catalog, envelope, selector, root, manifest = signed
    raw, _signature, _key = auth.catalog_entry(
        envelope(), selector, profile="vms", public_key=root, now=200
    )
    assert raw == manifest
    # A catalog of another environment, or for another audience, is refused.
    for changed in ({"environment": "other"}, {"audience": "https://other.example"}):
        with pytest.raises(ValueError):
            auth.catalog_entry(
                envelope({**copy.deepcopy(catalog), **changed}), selector, profile="vms",
                public_key=root, now=200,
            )


def test_vms_uses_its_own_networks_anchors_with_no_waiver_or_dev_allowance():
    from chutes.entrypoint import receipt_anchors, runtime_statement_check

    assert receipt_anchors.network("vms") == "vms"
    assert receipt_anchors.network("production") is None
    assert receipt_anchors.anchors_path("vms").name == "vms-receipt-anchors.json"
    anchors = receipt_anchors.load_anchors("vms").value
    assert anchors["environment"] == "vms"
    assert [key["key_id"] for key in anchors["receipt_public_keys"]] == [VMS_RECEIPT_KEY_ID]
    assert anchors["provenance_public_key"]["pem_sha256"] == VMS_PROVENANCE_PEM_SHA256
    assert [key["key_id"] for key in anchors["l0_publisher_registry"]["keys"]] == [
        "vms-site-20261027"
    ]
    assert anchors["policy"] == {
        "require_transparency": True,
        "require_hardware_qualified": True,
        "require_reproduced": True,
        "require_active_release": False,
        "accepted_advisory_ids": [],
        "min_image_version": None,
        "allow_dev_identity": False,
    }
    assert runtime_statement_check.allowed_dev_flags("vms") == []
    assert runtime_statement_check.allowed_dev_flags("production") == []


def test_a_waived_policy_is_refused_under_vms():
    from chutes.entrypoint import receipt_anchors

    value = json.loads(receipt_anchors.anchors_path("vms").read_text())
    for flag, waived in (
        ("require_transparency", False),
        ("require_hardware_qualified", False),
        ("require_reproduced", False),
        ("allow_dev_identity", True),
    ):
        changed = {**value, "policy": {**value["policy"], flag: waived}}
        with pytest.raises(ValueError, match="policy may not carry waivers"):
            receipt_anchors.validate_anchors(changed, "vms")


def test_profile_never_uses_credential_file_origin_and_permissions_are_private(
    tmp_path, monkeypatch
):
    directory = tmp_path / "profiles"
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(directory))
    value = {
        "profile": "vms",
        "access_token": "cwc_" + "x" * 43,
        "expires_at": time.time() + 600,
        "owner_id": "owner",
        "origin": "https://attacker.invalid",
    }
    auth._save("vms", value)
    assert directory.stat().st_mode & 0o777 == 0o700
    assert auth._profile_path("vms").stat().st_mode & 0o777 == 0o600
    assert auth._load("vms") == value
    assert auth._profile("vms")["origin"] == auth.SITES["vms"]
    os.chmod(auth._profile_path("vms"), 0o644)
    with pytest.raises(ValueError, match="0600"):
        auth._load("vms")


def test_profile_rejects_symlink_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    path = auth._profile_path("vms")
    target = tmp_path / "other"
    target.write_text("{}")
    path.symlink_to(target)
    with pytest.raises(OSError):
        auth._load("vms")


def test_supplied_owner_trust_never_falls_back(signed, tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})
    monkeypatch.setattr(
        auth,
        "_request",
        lambda *a: {
            "runtime": "job",
            "workload_id": "job",
            "owner_id": "owner",
            "connection": {"compute_type": "cpu"},
            "trust_catalog": signed[1](),
        },
    )
    broken = tmp_path / "trust.json"
    broken.write_text('{"schema":"chutes.connection-trust.v1"}')
    with pytest.raises(ValueError, match="incomplete"):
        with auth.connection_references("vms", "job", "job", broken):
            pytest.fail("must not yield a default")
    assert auth._active.get() is None


def test_profile_context_requires_exact_workload_owner_and_server(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})
    response = {
        "runtime": "job",
        "workload_id": "job1",
        "owner_id": "owner",
        "connection": {"compute_type": "cpu", "server_id": "server1"},
        "job": {"job_id": "job1"},
    }
    monkeypatch.setattr(auth, "_request", lambda *a: response)
    with auth.connection_references("vms", "job", "job1", explicit=True):
        assert auth.active_discovery("job", "job1")["job_id"] == "job1"
        assert auth.active_discovery("server", "server1")["server_id"] == "server1"
        with pytest.raises(ValueError):
            auth.active_discovery("job", "job2")
        with pytest.raises(ValueError):
            auth.active_discovery("server", "server2")
        with pytest.raises(ValueError):
            auth.active_discovery("vm", "job1")
    assert auth._active.get() is None
    response["owner_id"] = "other-owner"
    with pytest.raises(ValueError, match="different workload"):
        with auth.connection_references("vms", "job", "job1", explicit=True):
            pass


def test_profile_command_retains_signature_and_refuses_target_overrides():
    @auth.with_connection_profile("job")
    def command(job=None, profile=None, trust_file=None, host=None, manifest=None):
        return "unchanged"

    assert command(job="old-hotkey-job") == "unchanged"
    with pytest.raises(typer.BadParameter, match="host/token"):
        command(job="job", profile="vms", host="evil.invalid")
    with pytest.raises(typer.BadParameter, match="not both"):
        command(job="job", trust_file="own.json", manifest="other.json")


@pytest.mark.parametrize(
    "arguments,mode",
    [
        ({}, "published"),
        ({"manifest": "owner.json"}, "owner"),
        ({"trust_file": "owner-trust.json"}, "owner"),
    ],
)
def test_only_explicit_owner_references_select_the_owner_trust_mode(
    monkeypatch, tmp_path, arguments, mode
):
    calls = []
    # --trust-file is classified before any request; this one is a v1 file.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "owner-trust.json").write_text('{"schema":"chutes.connection-trust.v1"}')
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})

    def request(profile, path, body, token):
        calls.append(body)
        return {
            "runtime": "job",
            "workload_id": "job1",
            "owner_id": "owner",
            "connection": {"compute_type": "cpu"},
        }

    monkeypatch.setattr(auth, "_request", request)
    monkeypatch.setattr(auth, "_own_references", lambda *_: {})
    # A GCP published job manifest (a published job manifest of any other provider is refused).
    monkeypatch.setattr(
        auth, "catalog_entry", lambda *a, **k: (b'{"provider": "gcp"}', "signature", "key")
    )

    @auth.with_connection_profile("job")
    def command(
        job=None,
        profile=None,
        trust_file=None,
        manifest=None,
        manifest_signature=None,
        manifest_key=None,
    ):
        return "connected"

    assert command(job="job1", profile="vms", **arguments) == "connected"
    # A job connection also tells the website that this client checks the runtime statement of a
    # Google Cloud job on SEV-SNP and on TDX and of a bare-metal job (the website refuses such a job
    # without the capability it needs), and only against the owner's trust file (owner_trust).
    assert calls == [
        {
            "runtime": "job",
            "workload_id": "job1",
            "trust_mode": mode,
            "statement_check": True,
            "statement_check_tdx": True,
            "owner_trust": True,
            "statement_check_bare_metal": True,
        }
    ]


def test_pairing_cli_validates_destination_and_never_prints_the_token(monkeypatch):
    responses = [
        {
            "user_code": "ABCD-EFGH",
            "device_code": "d" * 43,
            "verification_uri": auth.SITES["vms"] + "/compute/connect/approve/?code=ABCD-EFGH",
            "expires_in": 60,
        },
        {
            "status": "approved",
            "scope": "connect:owned-compute",
            "access_token": "cwc_" + "t" * 43,
            "expires_at": time.time() + 60,
            "username": "test-owner",
            "owner_id": "owner",
        },
    ]
    calls, saved = [], []
    monkeypatch.setattr(auth, "_request", lambda *args: (calls.append(args), responses.pop(0))[1])
    monkeypatch.setattr(auth, "_save", lambda *args: saved.append(args))
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)
    runner = CliRunner()
    result = runner.invoke(auth.auth_app, ["login", "--pairing", "--profile", "vms", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert saved and saved[0][1]["owner_id"] == "owner"
    assert "cwc_" not in result.output
    verifier = calls[1][2]["code_verifier"]
    import hashlib

    assert (
        calls[0][2]["code_challenge"]
        == base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )


def test_vm_connect_and_job_connect_expose_profiles_in_real_cli():
    from chutes.entrypoint.confidential import instance_connect
    from chutes.entrypoint.vm import vm_app

    runner = CliRunner()
    result = runner.invoke(vm_app, ["connect", "--help"])
    assert result.exit_code == 0, result.output
    assert "profile" in result.output and "trust-file" in result.output
    app = typer.Typer()
    app.command()(instance_connect)
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    assert "profile" in result.output and "trust-file" in result.output


# --- the website requests of the runtime statement check ------------------------------------------


def _answering(monkeypatch, answer):
    seen = []

    def recorded(url, body):
        seen.append((url, body))
        return answer(url, body)

    monkeypatch.setattr(auth.requests, "Session", fake_session(recorded))
    return seen


def test_the_website_request_allow_list_adds_evidence_and_the_trust_operations_only(monkeypatch):
    seen = _answering(monkeypatch, lambda url, body: FakeResponse(200, {"ok": True}))
    assert auth._request("vms", "evidence", {"x": 1}, "token") == {"ok": True}
    assert auth._request("vms", "trust", {"x": 2}, "token") == {"ok": True}
    assert auth._request("vms", "trust-saved", {"x": 3}, "token") == {"ok": True}
    assert seen == [
        (auth.SITES["vms"] + "/api/compute/cli/evidence", {"x": 1}),
        (auth.SITES["vms"] + "/api/compute/cli/trust", {"x": 2}),
        (auth.SITES["vms"] + "/api/compute/cli/trust-saved", {"x": 3}),
    ]
    for operation in ("evidence/../connect", "events", "jobs", "", "trust/../connect", "trusts"):
        with pytest.raises(ValueError, match="Unsupported website CLI operation"):
            auth._request("vms", operation, {})


def test_every_cli_request_names_the_clients_owner_vm_protocol(monkeypatch):
    """The client names its capabilities (``CLIENT_CAPABILITIES``, ``owner-vm/v2`` first) on every
    website CLI request, beside its usual headers."""
    sent = []

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None, **kwargs):
            sent.append((url, dict(headers)))
            return FakeResponse(200, {"ok": True})

    monkeypatch.setattr(auth.requests, "Session", Session)
    assert auth.CLIENT_CAPABILITIES == (
        "owner-vm/v2",
        "data-volumes/v1",
        "gcp-firmware-floor/v1",
        "gcp-tdx-provenance/v1",
        "encrypted-images/v1",
        "tdx-vm-endpoint/v1",
        "owner-volume-keys/v1",
        "key-vault-volumes/v1",
        "runtime-events/v1",
        "gpu-vms/v1",
        "rental-notice/v1",
        "vm-connection/v1",
    )
    assert auth.CAPABILITIES_HEADER == "X-Chutes-Client-Capabilities"
    paths = [
        "trust", "trust-saved", "connect", "evidence", "device", auth.OWNER_VM_PATH,
        "owner-vm/images/list", "container-images/awaiting",
    ]
    for path in paths:
        assert auth._request("vms", path, {}, "token") == {"ok": True}
    assert [url for url, _ in sent] == [auth.SITES["vms"] + "/api/compute/cli/" + path for path in paths]
    for _, headers in sent:
        assert headers["X-Chutes-Client-Capabilities"] == (
            "owner-vm/v2, data-volumes/v1, gcp-firmware-floor/v1, gcp-tdx-provenance/v1, "
            "encrypted-images/v1, tdx-vm-endpoint/v1, owner-volume-keys/v1, key-vault-volumes/v1, "
            "runtime-events/v1, gpu-vms/v1, rental-notice/v1, vm-connection/v1, "
            "pool-receipt-log/v1"
        )
        assert headers["Content-Type"] == "application/json"
        assert headers["Authorization"] == "Bearer token"
    sent.clear()
    auth._request("vms", "device", {})
    assert sent[0][1] == {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Chutes-Client-Capabilities": (
            "owner-vm/v2, data-volumes/v1, gcp-firmware-floor/v1, gcp-tdx-provenance/v1, "
            "encrypted-images/v1, tdx-vm-endpoint/v1, owner-volume-keys/v1, key-vault-volumes/v1, "
            "runtime-events/v1, gpu-vms/v1, rental-notice/v1, vm-connection/v1, "
            "pool-receipt-log/v1"
        ),
    }


@pytest.mark.parametrize(
    "path,status,code,text",
    [
        (
            "connect",
            409,
            "statement_check_unavailable",
            "This job's launch record has no runtime statement check. Stop it and deploy again.",
        ),
        (
            "connect",
            409,
            "statement_client_required",
            "The website requires a client that checks the runtime statement. Download the "
            "current program client.",
        ),
        (
            "connect",
            403,
            "PLATFORM_UPGRADE",
            "CLI connect refused (HTTP 403, PLATFORM_UPGRADE). Sign in again if the session ended.",
        ),
        (
            # An isolated endpoint's owner (the validator's code, relayed by the website).
            "connect",
            403,
            "endpoint_isolated_no_owner_access",
            "This deployment serves an isolated endpoint: its owner has no access to the running "
            "container (no shell, tunnel or SSH), and its machine takes an image key only while "
            "it waits for one. Its callers reach it through Chutes.",
        ),
        ("connect", 401, None, "CLI connect refused (HTTP 401). Sign in again if the session ended."),
        (
            "connect",
            409,
            "statement client required",
            "CLI connect refused (HTTP 409). Sign in again if the session ended.",
        ),
        (
            "connect",
            409,
            "x" * 65,
            "CLI connect refused (HTTP 409). Sign in again if the session ended.",
        ),
        (
            "evidence",
            409,
            "NONCE_REPLAYED",
            "The runtime statement is unavailable (HTTP 409, NONCE_REPLAYED); refusing to connect.",
        ),
        (
            "evidence",
            409,
            "EVIDENCE_PLACEMENT_RETIRED",
            (
                "The machine is not running (HTTP 409, EVIDENCE_PLACEMENT_RETIRED): it may still "
                "be starting, or it was stopped or retired. Connect again once the job shows it "
                "is running."
            ),
        ),
        (
            "evidence",
            502,
            "EVIDENCE_LINEAGE_MISMATCH",
            "The runtime statement is unavailable (HTTP 502, EVIDENCE_LINEAGE_MISMATCH); refusing "
            "to connect.",
        ),
        (
            "evidence",
            404,
            None,
            "The runtime statement is unavailable (HTTP 404); refusing to connect.",
        ),
        (
            "evidence",
            409,
            "NONCE_REPLAYED\n",
            "The runtime statement is unavailable (HTTP 409); refusing to connect.",
        ),
        # The trust operations read the code too (fixed text for the known ones).
        (
            "trust",
            409,
            "review_closed",
            "This review was used or expired. Review the configuration again.",
        ),
        (
            "trust",
            404,
            "trust_record_not_found",
            "The website has no trust record for this review. Only Google Cloud and "
            "bare-metal pool job reviews have one. Review the configuration again.",
        ),
        ("trust", 503, None, "CLI trust refused (HTTP 503). Sign in again if the session ended."),
        # An owner-VM review of another protocol's boot stage (owner-vm/v1 against v2).
        (
            "trust",
            409,
            "owner_vm_client_unsupported",
            "This client cannot unlock this review's boot stage: it was released for another "
            "owner-VM protocol. Review the VM again, and save its trust file with the program "
            "client the website serves.",
        ),
        (
            "trust-saved",
            409,
            "review_closed",
            "This review was used or expired. Review the configuration again.",
        ),
        (
            "trust-saved",
            409,
            "OTHER_CODE",
            "CLI trust-saved refused (HTTP 409, OTHER_CODE). Sign in again if the session ended.",
        ),
        (
            "connect",
            409,
            "trust_file_required",
            "Connect to this job needs the trust file you saved when you reviewed it: add "
            "--trust-file to the command shown for this job.",
        ),
        (
            "connect",
            409,
            "trust_file_unavailable",
            "This job's launch record does not use a trust file saved at review. Stop it and "
            "deploy again.",
        ),
        # The other operations keep their fixed text whatever the website names.
        ("device", 429, "RATE_LIMITED", "CLI device refused (HTTP 429). Sign in again if the session ended."),
        ("token", 400, "statement_client_required", "CLI token refused (HTTP 400). Sign in again if the session ended."),
        ("logout", 401, "X", "CLI logout refused (HTTP 401). Sign in again if the session ended."),
    ],
)
def test_refusals_read_a_pattern_checked_problem_code_for_connect_and_evidence(
    monkeypatch, path, status, code, text
):
    _answering(
        monkeypatch,
        lambda url, body: FakeResponse(status, headers={"X-Compute-Problem": code} if code else {}),
    )
    with pytest.raises(ValueError) as refused:
        auth._request("vms", path, {}, "token")
    assert str(refused.value) == text
    assert isinstance(refused.value, auth.RuntimeEvidenceUnavailable) is (path == "evidence")
    trust = path in ("trust", "trust-saved")
    assert isinstance(refused.value, auth.TrustBrokerRefusal) is trust
    if trust:
        assert (refused.value.status, refused.value.code) == (status, code)


def _paired(monkeypatch, answer):
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})
    calls = []

    def request(profile, path, body, token):
        calls.append((path, body))
        return answer(path, body)

    monkeypatch.setattr(auth, "_request", request)
    return calls


def _job_answer(**extra):
    return {
        "runtime": "job",
        "workload_id": "job1",
        "owner_id": "owner",
        "connection": {"compute_type": "cpu", "server_id": "server1"},
        "job": {"job_id": "job1"},
        "expected_placement": {"provider": "gcp", "tee_type": "sev-snp"},
        **extra,
    }


def test_vm_connect_sends_no_statement_capability(monkeypatch):
    calls = _paired(
        monkeypatch,
        lambda path, body: {
            "runtime": "vm",
            "workload_id": "vm1",
            "owner_id": "owner",
            "connection": {"compute_type": "cpu"},
        },
    )
    with auth.connection_references("vms", "vm", "vm1", explicit=True):
        pass
    assert calls == [("connect", {"runtime": "vm", "workload_id": "vm1", "trust_mode": "owner"})]


def _v2_trust(tmp_path, *, job_id=JOB_A, publisher=None):
    publisher = publisher or ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "trust" / f"{job_id}.json"
    write_trust(path, trust_document(job_id=job_id, manifest=MANIFEST_BYTES, publisher=publisher))
    return owner_trust.load(path)


def _owner_answer(**extra):
    return {**_job_answer(**extra), "workload_id": JOB_A, "owner_id": OWNER, "job": {"job_id": JOB_A}}


def test_statement_expectations_are_validated_and_compared_with_the_trust_file(
    monkeypatch, tmp_path
):
    """With a v2 file the check reads the file's pins and the website's own record; without
    one (individual trust flags here) a launch record is refused, never used."""
    record = expectations(job_id=JOB_A)
    _paired(monkeypatch, lambda path, body: _owner_answer(statement_expectations=record,
                                                          review_id=REVIEW_A))
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": OWNER})
    trust = _v2_trust(tmp_path)
    assert auth.statement_expectations() is None
    with auth.connection_references("vms", "job", JOB_A, trust):
        assert auth.statement_expectations() == record
        # Without a website presentation (no profile scope) the check has nothing to read.
        assert auth.statement_check_answer() is None
        presentation = auth._presentation.set(
            {"profile": "vms", "runtime": "job", "identifier": JOB_A,
             "policy": "x", "details": False}
        )
        try:
            assert auth.statement_check_answer() == {
                "profile": "vms",
                "owner": OWNER,
                "expected_placement": {"provider": "gcp", "tee_type": "sev-snp"},
                "owner_trust": owner_trust.pins(trust),
                "website_record": {"review_id": REVIEW_A, "statement_expectations": record},
                # The file's mode; only a bare-metal file carries a receipt block.
                "mode": "gcp-manifest-statement",
                "receipt": None,
            }
        finally:
            auth._presentation.reset(presentation)
    assert auth.statement_expectations() is None and auth._active_trust.get() is None
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        with auth.connection_references("vms", "job", JOB_A, explicit=True):
            pytest.fail("must not yield")
    assert refused.value.code == "trust_file_required"
    assert auth._active.get() is None


def test_a_job_without_expectations_reads_as_none(monkeypatch):
    """A job the website keeps no launch record for: no expectations and no trust file, so no
    statement check."""
    _paired(monkeypatch, lambda path, body: _job_answer())
    with auth.connection_references("vms", "job", "job1", explicit=True):
        assert auth.statement_expectations() is None
        assert auth.statement_check_answer() is None


@pytest.mark.parametrize(
    "record",
    [
        {**expectations(job_id="job1"), "extra": 1},
        {**expectations(job_id="job1"), "code_sha256": "C" * 64},
        {**expectations(job_id="job1"), "platform": {"provider": "gcp"}},
        "not an object",
        [],
    ],
)
def test_malformed_statement_expectations_exit_2_before_any_connection(monkeypatch, record):
    _paired(monkeypatch, lambda path, body: _job_answer(statement_expectations=record))
    with pytest.raises(ValueError, match="invalid statement expectations"):
        with auth.connection_references("vms", "job", "job1", explicit=True):
            pytest.fail("must not yield")
    assert auth._active.get() is None

    @auth.with_connection_profile("job")
    def command(job=None, profile=None, trust_file=None, manifest=None):
        pytest.fail("must not run")

    with pytest.raises(typer.Exit) as exited:
        command(job="job1", profile="vms", manifest="own.json")
    assert exited.value.exit_code == 1


@pytest.fixture
def presented():
    scope = auth._presentation.set(
        {"profile": "vms", "runtime": "job", "identifier": "job1",
         "policy": "x", "details": False}
    )
    yield
    auth._presentation.reset(scope)


@pytest.mark.parametrize(
    "answer,reason",
    [
        (lambda body: {**body, "runtime": "vm", "evidence": {}}, "names another request"),
        (lambda body: {**body, "workload_id": "job2", "evidence": {}}, "names another request"),
        (lambda body: {**body, "nonce": "0" * 64, "evidence": {}}, "names another request"),
        (lambda body: {k: v for k, v in body.items() if k != "nonce"} | {"evidence": {}},
         "names another request"),
        (lambda body: {**body, "evidence": []}, "is invalid"),
        (lambda body: {**body}, "is invalid"),
    ],
)
def test_the_evidence_answer_must_echo_the_request(monkeypatch, presented, answer, reason):
    nonce = "ab" * 32
    calls = _paired(monkeypatch, lambda path, body: answer(body))
    with pytest.raises(auth.RuntimeEvidenceUnavailable, match=reason):
        auth.fetch_runtime_evidence("job1", nonce)
    assert calls == [("evidence", {"runtime": "job", "workload_id": "job1", "nonce": nonce})]


def test_the_evidence_answer_is_returned_verbatim(monkeypatch, presented):
    evidence = {"schema": "chutes.instance-evidence.v2", "anything": [1, 2]}
    _paired(monkeypatch, lambda path, body: {**body, "evidence": evidence})
    assert auth.fetch_runtime_evidence("job1", "ab" * 32) == evidence


@pytest.mark.parametrize(
    "failure,reason",
    [
        (requests.ConnectionError("down"), "the website did not answer"),
        (requests.Timeout("slow"), "the website did not answer"),
        (ValueError("The website's answer exceeds 2 MiB."), "the website's answer is invalid"),
        (json.JSONDecodeError("bad", "x", 0), "the website's answer is invalid"),
    ],
)
def test_fetch_failures_become_one_fixed_refusal(monkeypatch, presented, failure, reason):
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": "owner"})

    def request(*args):
        raise failure

    monkeypatch.setattr(auth, "_request", request)
    with pytest.raises(auth.RuntimeEvidenceUnavailable) as refused:
        auth.fetch_runtime_evidence("job1", "ab" * 32)
    assert str(refused.value) == f"The runtime statement is unavailable ({reason}); refusing to connect."


def test_fetch_needs_a_live_session(monkeypatch, presented):
    def ended(_):
        raise ValueError("The CLI session ended. Run vms auth login --profile vms.")

    monkeypatch.setattr(auth, "_load", ended)
    with pytest.raises(auth.RuntimeEvidenceUnavailable, match="session ended"):
        auth.fetch_runtime_evidence("job1", "ab" * 32)
    auth._presentation.set(None)
    with pytest.raises(auth.RuntimeEvidenceUnavailable, match="no website connection"):
        auth.fetch_runtime_evidence("job1", "ab" * 32)


# --- a v2 trust file's manifest, and the local refusals ------------------------------------------


def test_a_v2_file_s_manifest_is_verified_whatever_catalog_the_website_sends(
    monkeypatch, tmp_path, signed
):
    """The client verifies the file's manifest bytes (in-process, under the file's key); the
    website's catalog and selector, a re-signed catalog, one with a changed entry or garbage, are
    never read."""
    catalog, envelope, selector, _, _ = signed
    changed = copy.deepcopy(catalog)
    changed["entries"][0]["manifest"] = encoded(b'{"image": "other"}')
    resigned = {**copy.deepcopy(catalog), "issued_at": 500, "expires_at": 900}
    publisher = ed25519.Ed25519PrivateKey.generate()
    trust = _v2_trust(tmp_path, publisher=publisher)
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": OWNER})

    def never(*args, **kwargs):
        raise AssertionError("the website's catalog must not be read under a v2 trust file")

    monkeypatch.setattr(auth, "catalog_entry", never)
    for trust_catalog in (envelope(changed), envelope(resigned), {"payload": "x"}, None):
        _paired(
            monkeypatch,
            lambda path, body, trust_catalog=trust_catalog: _owner_answer(
                trust_catalog=trust_catalog, selector=selector,
                statement_expectations=expectations(job_id=JOB_A),
            ),
        )
        monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": OWNER})
        with auth.connection_references("vms", "job", JOB_A, trust) as (paths, _):
            files = (paths["manifest"], paths["manifest_signature"], paths["manifest_key"])
            assert open(files[0], "rb").read() == MANIFEST_BYTES
            assert auth.verify_published_manifest(*files) is True
    # An altered manifest byte in the file fails the signature check (before any parse).
    value = json.loads(trust.raw)
    altered = MANIFEST_BYTES.replace(b'"A', b'"B', 1)
    value["manifest"]["manifest_b64"] = encoded(altered)
    write_trust(trust.path, value)
    altered_trust = owner_trust.load(trust.path)
    with auth.connection_references("vms", "job", JOB_A, altered_trust) as (paths, _):
        with pytest.raises(ValueError, match="signature is invalid"):
            auth.verify_published_manifest(
                paths["manifest"], paths["manifest_signature"], paths["manifest_key"]
            )


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


def _refused_locally(site, outcome, code, *, connected=False):
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output.startswith(f"Trust file refused ({code}): "), outcome.output
    assert site.operations() == (["connect"] if connected else [])
    assert site.calls == [] and site.requests == [] and site.captures == []


def _value(site):
    return copy.deepcopy(site.trust)


def _edit_job_review(site, review):
    from uuid import UUID, uuid5

    value = _value(site)
    value["review"]["review_id"] = review
    value["review"]["job_id"] = str(uuid5(UUID(value["owner"]), review))
    return value


LOCAL_INVALID = {
    "not json": lambda site: b"{not json",
    "a json list": lambda site: b"[]",
    "an extra top-level key": lambda site: {**_value(site), "extra": 1},
    "a missing block": lambda site: {k: v for k, v in _value(site).items() if k != "platform"},
    "an extra workload key": lambda site: _nested(site, "workload", "extra", 1),
    "a typed field": lambda site: _nested(site, "workload", "code_sha256", 7),
    "an offer tee_type key in review": lambda site: _nested(site, "review", "tee_type", "tdx"),
    "a job id not derived from owner and review": lambda site: _nested(
        site, "review", "review_id", "55555555-5555-4555-8555-555555555559"
    ),
    "a non-canonical review id": lambda site: _nested(
        site, "review", "review_id", "{" + REVIEW_A + "}"
    ),
    "anchors in manifest mode": lambda site: {**_value(site), "anchors": {}},
    "a created source with a chute": lambda site: _nested(site, "workload", "source", "created"),
    "a bare-metal provider": lambda site: _nested(site, "platform", "provider", "bare-metal"),
    "a manifest that is not base64": lambda site: _nested(
        site, "manifest", "manifest_b64", "not base64!"
    ),
    "NaN": lambda site: json.dumps(_value(site)).replace("1792250000.0", "NaN").encode(),
}


def _nested(site, block, key, value):
    document = _value(site)
    document[block][key] = value
    return document


@pytest.mark.parametrize("name", sorted(LOCAL_INVALID))
def test_an_invalid_v2_file_is_refused_before_any_request(site, name):
    content = LOCAL_INVALID[name](site)
    site.use_trust_file = False
    path = site.trust_path
    if isinstance(content, bytes):
        write_trust(path, raw=content)
    else:
        write_trust(path, content)
    outcome = site.run("connect", "--trust-file", str(path))
    _refused_locally(site, outcome, "trust_file_invalid")


def test_another_mode_is_unsupported_before_its_blocks_are_read(site):
    site.use_trust_file = False
    value = _value(site)
    # Only the known modes are read; any other mode is refused before its blocks.
    value.update(mode="another-mode", review={"anything": 1}, anchors={"x": 1})
    write_trust(site.trust_path, value)
    outcome = site.run("connect", "--trust-file", str(site.trust_path))
    _refused_locally(site, outcome, "trust_file_mode_unsupported")


@pytest.mark.parametrize("case", ["missing", "symlink", "writable by others", "too large", "a directory"])
def test_an_unreadable_trust_file_is_refused_before_any_request(site, tmp_path, case):
    site.use_trust_file = False
    site.write_trust()
    path = site.trust_path
    if case == "missing":
        path = tmp_path / "missing.json"
    elif case == "symlink":
        link = tmp_path / "link.json"
        link.symlink_to(site.trust_path)
        path = link
    elif case == "writable by others":
        os.chmod(path, 0o666)
    elif case == "too large":
        value = _value(site)
        value["saved"]["client"] = "x"
        raw = json.dumps(value).encode()
        write_trust(path, raw=raw[:-1] + b" " * (300 * 1024) + b"}")
    elif case == "a directory":
        path = tmp_path / "directory.json"
        path.mkdir()
    outcome = site.run("connect", "--trust-file", str(path))
    _refused_locally(site, outcome, "trust_file_unreadable")


def test_a_file_not_owned_by_you_is_unreadable(site, monkeypatch):
    site.write_trust()
    real = os.getuid()
    monkeypatch.setattr(owner_trust.os, "getuid", lambda: real + 1)
    with pytest.raises(owner_trust.TrustFileRefusal, match="not owned by you") as refused:
        owner_trust.load(site.trust_path)
    assert refused.value.code == "trust_file_unreadable"


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v2_file_needs_a_profile_and_a_job(site, command):
    site.write_trust()
    outcome = CliRunner().invoke(
        site.app, [command, "--job", JOB_A, "--trust-file", str(site.trust_path)]
    )
    _refused_locally(site, outcome, "trust_file_needs_profile")
    assert "): A Google Cloud trust file connects a job through the website:" in outcome.output


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v2_file_is_never_a_vm_s(site, command):
    site.write_trust()
    outcome = CliRunner().invoke(
        site.app,
        ["vm", command, "vm1", "--profile", "vms", "--trust-file", str(site.trust_path)],
    )
    _refused_locally(site, outcome, "trust_file_needs_profile")


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v2_file_for_another_job_or_owner_is_refused_before_connect(site, command):
    site.job_argument = JOB_B
    outcome = site.run(command)
    _refused_locally(site, outcome, "trust_file_other_job")
    assert f"This trust file is for job {JOB_A}, not {JOB_B}." in outcome.output
    # Another owner's file (its job id derived from that owner).
    from uuid import UUID, uuid5

    other = "77777777-7777-4777-8777-777777777777"
    value = _value(site)
    value["owner"] = other
    value["review"]["job_id"] = str(uuid5(UUID(other), REVIEW_A))
    site.use_trust_file = False
    write_trust(site.trust_path, value)
    site.job_argument = value["review"]["job_id"]
    outcome = site.run(command, "--trust-file", str(site.trust_path))
    _refused_locally(site, outcome, "trust_file_other_owner")


OTHER_ORIGIN = "https://other.example"


@pytest.mark.parametrize(
    ("profile", "origin"),
    [("other", OTHER_ORIGIN), ("vms", OTHER_ORIGIN)],
    ids=["another-profile", "another-origin"],
)
@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v2_file_saved_under_another_profile_is_refused_before_connect(site, command, profile, origin):
    """A v2 file is used only under the profile it was saved under and
    that profile's website origin (its manifest key and anchors are that website's), before any
    request."""
    site.trust["saved"].update(profile=profile, origin=origin)
    outcome = site.run(command)
    _refused_locally(site, outcome, "trust_file_other_profile")
    assert (
        f"): This trust file was saved under --profile {profile} ({origin}), not --profile vms "
        f"({auth.SITES['vms']}): it holds the references of the website it was saved from. Connect "
        f"with --profile {profile}, or save this job's trust file under --profile vms"
    ) in outcome.output


VMS_ORIGIN = "https://vms.chutes.ai"
# A ``saved`` block as chutes trust save --profile vms writes it.
SAVED = {
    "at": 1793200000.0,
    "client": "0.7.1+test.1",
    "profile": "vms",
    "origin": VMS_ORIGIN,
}


def test_a_file_passes_the_local_checks_under_the_profile_it_was_saved_under(site, monkeypatch):
    """Under its own profile and origin a file passes every local check (profile, job, owner)
    and is returned; ``vms`` is checked here, before the paired session is used."""
    profile = "vms"
    site.trust["saved"] = dict(SAVED)
    site.write_trust()
    sessions = []
    monkeypatch.setattr(auth, "_load", lambda name: sessions.append(name) or {"owner_id": OWNER})
    trust = auth._local_trust_checks("job", profile, str(site.trust_path), JOB_A, {})
    assert trust.job_id == JOB_A and trust.value["saved"]["profile"] == profile
    assert sessions == [profile]
    assert site.calls == [] and site.requests == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v2_file_with_receipt_mode_is_refused_before_connect(site, command):
    outcome = site.run(command, "--require-receipt")
    _refused_locally(site, outcome, "trust_file_receipt_mode")
    assert "): A Google Cloud trust file checks the runtime statement;" in outcome.output
    # A receipt path is an individual trust flag: the existing "not both" refusal.
    outcome = site.run(command, "--receipt", "receipt.json")
    assert outcome.exit_code == 2, outcome.output
    assert "not both" in outcome.output
    assert site.operations() == [] and site.requests == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v1_file_for_a_google_cloud_job_is_refused_after_the_answer(site, tmp_path, command):
    """A v1 file names its references by path; for a job the website names a launch record for
    it is refused (no fallback), before any guest request."""
    site.use_trust_file = False
    (tmp_path / "m.json").write_bytes(MANIFEST_BYTES)
    (tmp_path / "m.sig").write_text("c2ln")
    (tmp_path / "k.pem").write_text("key")
    v1 = tmp_path / "v1.json"
    v1.write_text(json.dumps({
        "schema": "chutes.connection-trust.v1",
        "manifest": "m.json", "manifest_signature": "m.sig", "manifest_key": "k.pem",
    }))
    outcome = site.run(command, "--trust-file", str(v1))
    _refused_locally(site, outcome, "trust_file_v1", connected=True)
    assert site.broker_calls[0][1]["trust_mode"] == "owner"


@pytest.mark.parametrize("extra", [(), ("--require-receipt",)])
@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_v1_file_replaced_by_a_v2_file_during_connect_is_refused(
    site, tmp_path, monkeypatch, command, extra
):
    """A --trust-file classified as v1 before the request keeps that class. If a valid
    v2 file for this job and owner replaces it while /connect is answered, the v2 branch is not
    entered without the pre-request checks: trust_file_invalid, no guest request."""
    site.use_trust_file = False
    (tmp_path / "m.json").write_bytes(MANIFEST_BYTES)
    (tmp_path / "m.sig").write_text("c2ln")
    (tmp_path / "k.pem").write_text("key")
    v1 = tmp_path / "v1.json"
    v1.write_text(json.dumps({
        "schema": "chutes.connection-trust.v1",
        "manifest": "m.json", "manifest_signature": "m.sig", "manifest_key": "k.pem",
    }))
    broker = auth._request

    def swapping(profile, operation, body, token=None):
        answer = broker(profile, operation, body, token)
        if operation == "connect":
            site.trust_path = v1
            site.write_trust()
            assert isinstance(owner_trust.classify(v1), owner_trust.OwnerTrust)
        return answer

    monkeypatch.setattr(auth, "_request", swapping)
    outcome = site.run(command, "--trust-file", str(v1), *extra)
    _refused_locally(site, outcome, "trust_file_invalid", connected=True)
    assert "changed while connecting" in outcome.output


def test_only_a_path_the_caller_classified_as_v1_refuses_a_v2_read(monkeypatch, tmp_path):
    """The refusal follows the caller's classification (``trust_file_v1``, which the
    CLI wrapper sets for a v1 file). A direct caller passing a v2 file's path keeps the
    documented contract (a path or a loaded file): the file's manifest is used."""
    _paired(monkeypatch, lambda path, body: _owner_answer(
        statement_expectations=expectations(job_id=JOB_A), review_id=REVIEW_A))
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": OWNER})
    trust = _v2_trust(tmp_path)
    with auth.connection_references("vms", "job", JOB_A, trust.path) as (paths, _):
        assert open(paths["manifest"], "rb").read() == MANIFEST_BYTES
        assert auth._active_trust.get().sha256 == trust.sha256
    with pytest.raises(owner_trust.TrustFileRefusal, match="changed while connecting") as refused:
        with auth.connection_references(
            "vms", "job", JOB_A, trust.path, trust_file_v1=True
        ):
            pytest.fail("a path classified as v1 must not be read as v2")
    assert refused.value.code == "trust_file_invalid"


def test_a_file_from_a_tdx_selector_without_deploy_passes(monkeypatch, tmp_path, attest):
    """A Deploy offer may use a catalog TDX entry without ``+deploy`` (here the 4-vCPU Google
    Cloud TDX image); a file saved from that selector connects on the synthetic TDX baseline."""
    from runtime_statement_support import manifest_bytes, tdx_manifest, trust_line

    site = Site(monkeypatch, tmp_path, attest, tee="tdx")
    selector = {
        "runtime": "job",
        "tee_type": "tdx",
        "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0-4vcpu",
        "image_version": "1.14.0-tdx-4vcpu",
    }
    site.selector = dict(selector)
    site.manifest_bytes = manifest_bytes(
        tdx_manifest(image=selector["image"], image_version=selector["image_version"])
    )
    site.trust["manifest"]["selector"] = dict(selector)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert "+deploy" not in json.dumps(site.trust["manifest"]["selector"])
    assert trust_line(REVIEW_A, JOB_A, site.trust_sha256) in outcome.output.splitlines()
    assert "Trust policy: Your trust file saved at review" in outcome.output


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_with_the_file_a_dishonest_answer_and_another_guest_fail_the_statement_check(
    site, command
):
    """With the file passed, a website that omits the launch record, names a valid
    non-Deploy selector and relays another guest's statement gets the check anyway: exit 1
    (website_record names no launch record; workload), no /provision, no /wg/peer."""
    from runtime_statement_support import Placement

    site.expectations = None
    site.review_id = None
    site.selector = {
        "runtime": "job",
        "tee_type": "sev-snp",
        "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0-2vcpu",
        "image_version": "1.14.0-snp-2vcpu",
    }
    site.statement_placement = Placement(
        "B", server_id="gcp-srv-B", config_id="cfg-B", instance_id="inst-B", job_id=JOB_B
    )
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert site.key_pushes() == [] and site.requests == []
    ((capture),) = site.captures
    failed = {row["row"] for row in capture["rows"] if row["status"] == "fail"}
    assert {"website_record", "workload"} <= failed
    record = next(row for row in capture["rows"] if row["row"] == "website_record")
    assert record["detail"] == "the website names no launch record for this job"
    assert "Verified" not in outcome.output


# --- bare-metal pool jobs ------------------------------------------------------------------------


def _pool_trust(tmp_path, *, vcpus=(4, 8)):
    from bare_metal_support import JOB_P1, kit, trust_document, write_file

    path = tmp_path / "trust" / f"{JOB_P1}.json"
    write_file(path, trust_document(kit(), publisher=ed25519.Ed25519PrivateKey.generate(), vcpus=vcpus))
    return owner_trust.load(path)


def _pool_answer(**extra):
    from bare_metal_support import JOB_P1, REVIEW_P1, kit, pool_expectations, selector

    return {
        "runtime": "job",
        "workload_id": JOB_P1,
        "owner_id": OWNER,
        "connection": {"compute_type": "cpu", "server_id": "l0-amd-bm-1"},
        "job": {"job_id": JOB_P1},
        "selector": selector(4),
        "expected_placement": {"provider": "bare-metal", "tee_type": None},
        "statement_expectations": pool_expectations(kit().receipt()),
        "review_id": REVIEW_P1,
        **extra,
    }


def _pool_paired(monkeypatch, answer):
    calls = _paired(monkeypatch, answer)
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "opaque", "owner_id": OWNER})
    return calls


@pytest.mark.parametrize("vcpus", [4, 8])
def test_a_bare_metal_file_connects_with_the_entry_the_website_s_selector_names(
    monkeypatch, tmp_path, vcpus
):
    from bare_metal_support import JOB_P1, REVIEW_P1, catalog_manifest, kit, selector

    calls = _pool_paired(monkeypatch, lambda path, body: _pool_answer(selector=selector(vcpus)))
    trust = _pool_trust(tmp_path)
    with auth.connection_references("vms", "job", JOB_P1, trust) as (paths, response):
        assert open(paths["manifest"], "rb").read() == catalog_manifest(vcpus)
        assert auth.verify_published_manifest(
            paths["manifest"], paths["manifest_signature"], paths["manifest_key"]
        )
        presentation = auth._presentation.set(
            {"profile": "vms", "runtime": "job", "identifier": JOB_P1, "policy": "x",
             "details": False}
        )
        try:
            answer = auth.statement_check_answer()
        finally:
            auth._presentation.reset(presentation)
    assert answer["mode"] == "bare-metal-receipt-statement"
    assert answer["owner_trust"] == owner_trust.pins(trust, catalog_manifest(vcpus))
    assert answer["receipt"] == owner_trust.receipt_context(trust)
    assert answer["receipt"]["receipt_ids"] == [kit().receipt()["receipt_id"]]
    assert answer["website_record"]["review_id"] == REVIEW_P1
    assert answer["expected_placement"] == {"provider": "bare-metal", "tee_type": None}
    (body,) = [body for path, body in calls]
    assert body["statement_check_bare_metal"] is True and body["trust_mode"] == "owner"
    assert auth._active_trust.get() is None and auth._active_manifest.get() is None


@pytest.mark.parametrize(
    "case",
    ["a Google Cloud record for a bare-metal file", "no entry for the website's selector",
     "no selector", "a pool record for a GCP file"],
)
def test_trust_file_other_platform_both_ways(monkeypatch, tmp_path, case):
    from bare_metal_support import selector

    if case == "a Google Cloud record for a bare-metal file":
        answer = _pool_answer(statement_expectations=expectations(job_id=_pool_answer()["workload_id"]))
        trust = _pool_trust(tmp_path)
    elif case == "no entry for the website's selector":
        answer, trust = _pool_answer(selector=selector(2)), _pool_trust(tmp_path)
    elif case == "no selector":
        answer, trust = _pool_answer(selector=None), _pool_trust(tmp_path)
    else:
        answer = {**_pool_answer(), "workload_id": JOB_A}
        trust = _v2_trust(tmp_path)
    _pool_paired(monkeypatch, lambda path, body: answer)
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        with auth.connection_references("vms", "job", answer["workload_id"], trust):
            pytest.fail("must not yield")
    assert refused.value.code == "trust_file_other_platform"
    assert str(refused.value).endswith(
        "Connect with the trust file you saved when you reviewed this job."
    )
    assert auth._active.get() is None and auth._active_trust.get() is None


def test_a_pool_record_without_a_v2_file_is_refused(monkeypatch, tmp_path):
    from bare_metal_support import JOB_P1

    _pool_paired(monkeypatch, lambda path, body: _pool_answer())
    for options in ({}, {"explicit": True}):
        with pytest.raises(owner_trust.TrustFileRefusal) as refused:
            with auth.connection_references("vms", "job", JOB_P1, **options):
                pytest.fail("must not yield")
        assert refused.value.code == "trust_file_required"
        assert "bare-metal pool launch record" in str(refused.value)
    v1 = tmp_path / "v1.json"
    for name in ("m.json", "m.sig", "k.pem"):
        (tmp_path / name).write_text("{}")
    v1.write_text(json.dumps({"schema": "chutes.connection-trust.v1", "manifest": "m.json",
                              "manifest_signature": "m.sig", "manifest_key": "k.pem"}))
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        with auth.connection_references("vms", "job", JOB_P1, str(v1), trust_file_v1=True):
            pytest.fail("must not yield")
    assert refused.value.code == "trust_file_v1"
    assert "This is a bare-metal job" in str(refused.value)


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.update(extra=1),
        lambda value: value.update(receipt_ids="e" * 64),
        lambda value: value["platform"].update(measurement_name="x"),
    ],
)
def test_malformed_pool_expectations_exit_before_any_connection(monkeypatch, tmp_path, change):
    from bare_metal_support import JOB_P1

    answer = _pool_answer()
    change(answer["statement_expectations"])
    _pool_paired(monkeypatch, lambda path, body: answer)
    with pytest.raises(ValueError, match="invalid statement expectations"):
        with auth.connection_references("vms", "job", JOB_P1, _pool_trust(tmp_path)):
            pytest.fail("must not yield")


def _published(monkeypatch, tmp_path, document, selector, *, runtime="job", **extra):
    """A website answer naming a published selection whose signed manifest is ``document``."""
    root, publisher = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()

    def pem(key):
        return key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    (tmp_path / "root.pem").write_bytes(pem(root))
    original = auth._profile
    monkeypatch.setattr(auth, "_profile", lambda name: {**original(name), "publisher": tmp_path / "root.pem"})
    manifest = json.dumps(document).encode()
    now = time.time()
    raw = json.dumps({
        "schema": "chutes.connection-trust-catalog.v1",
        "environment": "vms",
        "audience": auth.SITES["vms"],
        "issued_at": now - 1,
        "expires_at": now + 600,
        "entries": [{"selector": selector, "manifest": encoded(manifest),
                     "manifest_signature": encoded(publisher.sign(manifest)),
                     "manifest_key": pem(publisher).decode()}],
    }).encode()
    answer = {
        "runtime": runtime,
        "workload_id": "w1",
        "owner_id": "owner",
        "connection": {"compute_type": "cpu", "server_id": "server1"},
        "selector": selector,
        "trust_catalog": {"payload": encoded(raw), "signature": encoded(root.sign(raw))},
        **extra,
    }
    return _paired(monkeypatch, lambda path, body: answer), manifest


JOB_SELECTOR = {"runtime": "job", "tee_type": "sev-snp", "image": "img", "image_version": "1.14.0-snp-4vcpu"}


@pytest.mark.parametrize("provider", ["bare-metal", "Bare-Metal", "GCP ", "gcp\n", "Gcp", None, 1])
def test_a_published_job_manifest_that_is_not_exactly_gcp_is_refused(monkeypatch, tmp_path, provider):
    document = {"image": "img", "image_version": "1.14.0-snp-4vcpu", "tee_type": "sev-snp"}
    if provider is not None:
        document["provider"] = provider
    calls, _ = _published(monkeypatch, tmp_path, document, JOB_SELECTOR, job={"job_id": "w1"})
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        with auth.connection_references("vms", "job", "w1"):
            pytest.fail("must not yield")
    assert refused.value.code == "trust_file_required"
    assert refused.value.text == auth.NO_PUBLISHED_BARE_METAL
    assert [path for path, _ in calls] == ["connect"]
    assert auth._published_manifest.get() is None and auth._active.get() is None


def test_an_exact_gcp_published_job_manifest_is_used(monkeypatch, tmp_path):
    document = {"image": "img", "image_version": "1.14.0-snp-4vcpu", "tee_type": "sev-snp",
                "provider": "gcp"}
    _, manifest = _published(monkeypatch, tmp_path, document, JOB_SELECTOR, job={"job_id": "w1"})
    with auth.connection_references("vms", "job", "w1") as (paths, _):
        assert open(paths["manifest"], "rb").read() == manifest


def test_a_published_vm_selection_naming_bare_metal_is_used(monkeypatch, tmp_path):
    """VMs run on bare metal: a published VM selection's manifest names bare-metal and is never
    refused by the job rule that a published job manifest names exactly gcp."""
    artifact = "11111111-1111-4111-8111-111111111111"
    selector = {"runtime": "vm", "tee_type": "tdx", "artifact_id": artifact, "vcpus": 4,
                "memory_mib": 8192}
    document = {"image": artifact, "image_version": "1.0.0", "tee_type": "tdx",
                "provider": "bare-metal"}
    intent = {"vm_id": "w1", "artifact_id": artifact, "owner_user_id": "owner",
              "launch_generation": 1, "mount_declarations_sha256": "a" * 64}
    _, manifest = _published(monkeypatch, tmp_path, document, selector, runtime="vm", intent=intent)
    with auth.connection_references("vms", "vm", "w1") as (paths, _):
        assert open(paths["manifest"], "rb").read() == manifest
        assert json.loads(open(paths["intent"]).read()) == intent


def test_verified_catalog_and_entry_manifest_answer_as_catalog_entry(signed):
    """verified_catalog() + entry_manifest() are catalog_entry's own steps: the same answer for
    the exact selector, the same refusal for another."""
    catalog, envelope, selector, root, manifest = signed
    verified = auth.verified_catalog(envelope(), profile="vms", public_key=root, now=200)
    assert verified == catalog
    assert auth.entry_manifest(catalog["entries"][0], selector)[0] == manifest
    assert auth.catalog_entry(envelope(), selector, profile="vms", public_key=root,
                              now=200)[0] == manifest
    with pytest.raises(ValueError, match="expired or for another environment"):
        auth.verified_catalog(envelope(), profile="vms", public_key=root, now=5000)
    with pytest.raises(ValueError, match="differs from its artifact selector"):
        auth.entry_manifest(catalog["entries"][0], {**selector, "image_version": "other"})


# --- GPU TDX: a 1-GPU TD job, verified against its published GPU manifest ------------------

GPU_IMAGE = "chutes-gpu-tee-gpu-baremetal-tdx-1.14.0-rtxpro6000se-8gpu-1gpu-n0-platform"
GPU_SELECTOR = {"runtime": "job", "tee_type": "tdx", "image": GPU_IMAGE, "image_version": "1.14.0"}
GPU_BINDING = {
    "server_id": "gpu-server",
    "config_id": "config-a",
    "lease_id": "lease-a",
    "lease_generation": 1,
    "host_boot_generation": 3,
    "process_incarnation": "process-a",
    "cert_spki_sha256": "c" * 64,
}
GPU_DOCUMENT = {
    "image": GPU_IMAGE,
    "image_version": "1.14.0",
    "provider": "bare-metal",
    "tee_type": "tdx",
    "gpu": {"count": 1, "identifiers": ["rtxpro6000"], "management_mode": "platform"},
}


def _gpu_connection(**changes):
    return {
        "compute_type": "gpu",
        "gpu_count": 1,
        "gpu_identifier": "rtxpro6000",
        "server_id": "gpu-server",
        "placement_binding": dict(GPU_BINDING),
        "provision_token": "a.b.c",
        **changes,
    }


def test_a_gpu_job_connects_with_its_published_gpu_manifest(monkeypatch, tmp_path):
    """GPU TDX: catalog-manifest trust. The published GPU manifest is yielded (exempt from the
    gcp-only job rule), and discovery carries the 7-key placement binding the verifier compares."""
    calls, manifest = _published(
        monkeypatch, tmp_path, GPU_DOCUMENT, GPU_SELECTOR,
        job={"job_id": "w1", "server_id": "gpu-server"}, connection=_gpu_connection(),
        expected_placement={"provider": "bare-metal", "tee_type": "tdx"},
    )
    with auth.connection_references("vms", "job", "w1") as (paths, response):
        assert open(paths["manifest"], "rb").read() == manifest
        assert auth._published_manifest.get()[0] == manifest
        discovered = auth.active_discovery("server", "gpu-server")
        assert discovered["compute_type"] == "gpu"
        assert discovered["placement_binding"] == GPU_BINDING
        assert auth.statement_expectations() is None
    ((path, body),) = calls
    assert path == "connect"
    assert body["trust_mode"] == "published"
    assert auth._published_manifest.get() is None and auth._active.get() is None


GPU_MANIFEST_REFUSALS = {
    "no gpu block": {k: v for k, v in GPU_DOCUMENT.items() if k != "gpu"},
    "a gcp manifest": {**GPU_DOCUMENT, "provider": "gcp"},
    "provider spelling": {**GPU_DOCUMENT, "provider": "Bare-Metal"},
    "no provider": {k: v for k, v in GPU_DOCUMENT.items() if k != "provider"},
    "a gpu block that is no object": {**GPU_DOCUMENT, "gpu": ["rtxpro6000"]},
}


@pytest.mark.parametrize("case", sorted(GPU_MANIFEST_REFUSALS))
def test_a_gpu_connection_needs_a_bare_metal_tdx_gpu_manifest(monkeypatch, tmp_path, case):
    calls, _ = _published(
        monkeypatch, tmp_path, GPU_MANIFEST_REFUSALS[case], GPU_SELECTOR,
        job={"job_id": "w1"}, connection=_gpu_connection(),
    )
    with pytest.raises(ValueError) as refused:
        with auth.connection_references("vms", "job", "w1"):
            pytest.fail("must not yield")
    assert str(refused.value) == auth.NO_PUBLISHED_GPU
    assert not isinstance(refused.value, owner_trust.TrustFileRefusal)
    assert [path for path, _ in calls] == ["connect"]
    assert auth._published_manifest.get() is None and auth._active.get() is None


def test_a_gpu_connection_selecting_a_cpu_manifest_is_refused(monkeypatch, tmp_path):
    selector = {**GPU_SELECTOR, "image": "chutes-cpu-tee-x"}
    document = {**GPU_DOCUMENT, "image": "chutes-cpu-tee-x"}
    _published(
        monkeypatch, tmp_path, document, selector, job={"job_id": "w1"},
        connection=_gpu_connection(),
    )
    with pytest.raises(ValueError, match="not a bare-metal Intel TDX GPU manifest"):
        with auth.connection_references("vms", "job", "w1"):
            pytest.fail("must not yield")


def test_a_gpu_manifest_for_a_cpu_connection_is_still_refused(monkeypatch, tmp_path):
    """The exemption is the GPU connection's only: a CPU job selecting a GPU manifest falls under
    the gcp-only job rule."""
    _published(monkeypatch, tmp_path, GPU_DOCUMENT, GPU_SELECTOR, job={"job_id": "w1"})
    with pytest.raises(owner_trust.TrustFileRefusal) as refused:
        with auth.connection_references("vms", "job", "w1"):
            pytest.fail("must not yield")
    assert refused.value.code == "trust_file_required"
    assert refused.value.text == auth.NO_PUBLISHED_BARE_METAL


@pytest.mark.parametrize(
    "runtime,connection",
    [
        ("job", _gpu_connection(placement_binding=None)),
        ("job", {k: v for k, v in _gpu_connection().items() if k != "placement_binding"}),
        ("job", _gpu_connection(placement_binding=["not", "an", "object"])),
        ("vm", _gpu_connection()),
        ("job", _gpu_connection(compute_type="tpu")),
        ("job", {"server_id": "gpu-server"}),
    ],
)
def test_the_website_answer_names_cpu_or_a_gpu_job_with_its_binding(
    monkeypatch, tmp_path, runtime, connection
):
    calls, _ = _published(
        monkeypatch, tmp_path, GPU_DOCUMENT, GPU_SELECTOR, runtime=runtime,
        job={"job_id": "w1"}, connection=connection,
    )
    with pytest.raises(ValueError, match="different workload identity"):
        with auth.connection_references("vms", runtime, "w1"):
            pytest.fail("must not yield")
    assert [path for path, _ in calls] == ["connect"]
