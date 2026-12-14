"""Profile output changes must not skip verification or hide a failed check."""

from contextlib import contextmanager
import json
import time
from types import SimpleNamespace

import pytest
import typer
from typer.testing import CliRunner

from chutes.entrypoint import confidential as c, vm, website_auth as auth
from chutes.entrypoint import runtime_statement_check as check
from bare_metal_support import no_cosign_fixture  # noqa: F401 - the fixture
from runtime_statement_support import attest_fixture  # noqa: F401 - the fixture


@pytest.fixture
def connection(monkeypatch, tmp_path):
    calls = []
    result = SimpleNamespace(
        passed=True,
        checks=[SimpleNamespace(name="image identity", passed=True, detail="expected digest")],
        quote=None,
        pinned_cert_pem="public certificate",
        # A native CPU target's discovery names the attested SPKI, and the pinned attested key
        # must equal it before VERIFIED.
        pinned_cert_pubkey_sha256="ab" * 32,
        tee_type="sev-snp",
    )

    async def verify_instance(**kwargs):
        calls.append("verify")
        return result

    def signature(*args):
        calls.append("signature")

    monkeypatch.setattr(
        c,
        "_require_verifier",
        lambda: (
            verify_instance,
            SimpleNamespace(load=lambda _: SimpleNamespace(gpu=None)),
            lambda _: "pinned context",
            signature,
            signature,
        ),
    )

    @contextmanager
    def references(*args, **kwargs):
        yield (
            {
                "manifest": "manifest.json",
                "manifest_signature": "manifest.sig",
                "manifest_key": "publisher.pem",
            },
            {},
        )

    monkeypatch.setattr(auth, "connection_references", references)
    # The manifest is read once (bounded) before cosign and the parser see it.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "manifest.json").write_text("{}")
    monkeypatch.setattr(c, "_wg_conf_dir", lambda: tmp_path)
    monkeypatch.setattr(
        c,
        "_job_data",
        lambda _: {
            "ports": [
                {"port": 8003, "target_port": 8080, "proto": "http"},
                {"port": 8004, "target_port": 9000, "proto": "tcp"},
            ]
        },
    )
    monkeypatch.setattr(c, "_server_id_from_job_data", lambda *args: "server1")
    target = dict(
        host="guest.invalid",
        attest_port=8443,
        provision_port=8444,
        token="never-print-this-token",
        wg_port=51820,
        manifest_path="manifest.json",
        ssh_port=None,
        placement_binding=None,
        compute_type="cpu",
        cert_spki_sha256="ab" * 32,
    )
    monkeypatch.setattr(c, "_resolve_target", lambda *a, **kw: target)

    def tunnel(*args, **kwargs):  # receipt mode passes verified_identity
        calls.append("tunnel")
        return dict(
            server_pub="public-wireguard-key",
            overlay_server_ip="10.8.0.1",
            overlay_client_ip="10.8.0.2",
            host_keys=[],
            listen_port=51820,
        )

    monkeypatch.setattr(c, "_establish_wg_tunnel", tunnel)
    # The tunnel interface (wg-quick): the stand-in tunnel above writes no vms-tunnel file.
    monkeypatch.setattr(c, "userspace_tunnel_helper", lambda: None)
    monkeypatch.setattr(c, "_fetch_owner_secrets", lambda *args: None)
    return calls, result, target


# What a connection made without a trust file or the owner's own references
# (the published catalog, trust_mode "published") prints after "Verified and connected.": what was
# verified, what was not, and how to verify the rest. Its workload line then reads
# "Workload (not verified): ...". No other connection prints any of it.
PUBLISHED_LINES = {
    "job": """\
Verified: a genuine confidential VM running a published base image.
Not verified: which workload or launch this machine runs.
To verify the workload too, connect with the trust file chutes trust save wrote at review (--trust-file).
""",
    "vm": """\
Verified: a genuine confidential VM running a published base image.
Not verified: which workload or launch this machine runs.
To verify the launch too, connect with your own trust references (--trust-file).
""",
}


@pytest.mark.parametrize(
    "arguments,verbose,policy",
    [
        ([], True, None),
        (["--profile", "vms"], False, "This site's published trust catalog"),
        (["--profile", "vms", "--details"], True, "This site's published trust catalog"),
        (
            ["--profile", "vms", "--trust-file", "owner.json"],
            False,
            "Owner-supplied trust references",
        ),
    ],
)
@pytest.mark.parametrize("runtime", ["job", "vm"])
def test_profile_summary_preserves_verification_and_native_output(
    monkeypatch, connection, arguments, verbose, policy, runtime, tmp_path
):
    calls, _, target = connection
    if "--trust-file" in arguments:
        # --trust-file is read (and classified) before any request; this one is a v1 file.
        (tmp_path / "owner.json").write_text('{"schema":"chutes.connection-trust.v1"}')
    if runtime == "job":
        app = typer.Typer()
        app.command()(c.instance_connect)
        argv = ["--job", "job1"]
    else:

        def verified(*args):
            c._verify_or_exit(
                "guest.invalid",
                8443,
                "manifest.json",
                None,
                False,
                30,
                "manifest.sig",
                "publisher.pem",
            )
            return target, "pinned context"

        monkeypatch.setattr(vm, "_verified", verified)
        app = vm.vm_app
        argv = ["connect", "vm1"]
    # Native callers still provide their explicit trust material.
    if not arguments:
        argv += [
            "--manifest",
            "manifest.json",
            "--manifest-signature",
            "manifest.sig",
            "--manifest-key",
            "publisher.pem",
        ]
    outcome = CliRunner().invoke(app, argv + arguments)
    assert outcome.exit_code == 0, outcome.output
    assert calls == ["signature", "verify", "tunnel"]
    assert ("Attestation verification" in outcome.output) is verbose
    assert ("expected digest" in outcome.output) is verbose
    assert "never-print-this-token" not in outcome.output
    if policy:
        lines = outcome.output.splitlines()
        first = lines.index("Verified and connected.")
        if policy == "This site's published trust catalog":
            # The published catalog verifies the machine and its base image only, and says so.
            assert lines[first + 1:first + 5] == [
                *PUBLISHED_LINES[runtime].splitlines(),
                f"Workload (not verified): {runtime} {runtime}1",
            ]
            assert f"Workload: {runtime} {runtime}1" not in lines
        else:
            # The owner's own references: the summary is unchanged.
            assert lines[first + 1] == f"Workload: {runtime} {runtime}1"
            assert not set(lines) & {
                line for text in PUBLISHED_LINES.values() for line in text.splitlines()
            }
            assert "not verified" not in outcome.output.lower()
        assert "Environment: vms" in outcome.output
        assert f"Trust policy: {policy}" in outcome.output
        assert "10.8.0.1" in outcome.output
        assert ("Use --details" in outcome.output) is not verbose
        if runtime == "job":
            assert (
                "Application (HTTP): http://10.8.0.1:8003/ (container port 8080)" in outcome.output
            )
            assert "Application (TCP): 10.8.0.1:8004 (container port 9000)" in outcome.output
            assert "http://10.8.0.1:8004" not in outcome.output
    else:
        assert "Environment:" not in outcome.output
    assert auth.connection_details_enabled() is True


def test_application_addresses_never_guess_http_and_validate_metadata():
    assert c._application_address_lines({"ports": [8888]}, "10.8.0.1") == [
        "Application (TCP): 10.8.0.1:8888"
    ]
    assert c._application_address_lines({"ports": [{"port": 80, "proto": "http"}]}, "fd00::1") == [
        "Application (HTTP): http://[fd00::1]:80/"
    ]
    assert (
        c._application_address_lines(
            {
                "ports": [
                    {"port": True},
                    {"port": 0},
                    {"port": 65536},
                    {"port": "80"},
                    {"port": 80, "proto": "unknown"},
                    {"port": 80, "proto": {}},
                ]
            },
            "10.8.0.1",
        )
        == []
    )
    assert c._application_address_lines({"ports": [80]}, "not an address\n") == []


@pytest.mark.parametrize("receipt", [False, True])
def test_profile_failure_keeps_full_diagnostics_and_never_opens_tunnel(
    monkeypatch, connection, receipt
):
    calls, result, target = connection
    result.passed = False
    result.checks[0].passed = False
    if receipt:
        # Receipt mode reads the discovered instance's validator evidence relay.
        target["instance_id"] = "instance1"
        monkeypatch.setattr(c, "_default_relay_url", lambda _: "https://api.invalid/evidence")
        from chutes.entrypoint import receipt_verification

        def verify_receipt(*args, **kwargs):
            calls.append("receipt")
            return result

        monkeypatch.setattr(receipt_verification, "verify_with_receipt", verify_receipt)
    app = typer.Typer()
    app.command()(c.instance_connect)
    arguments = ["--job", "job1", "--profile", "vms"]
    if receipt:
        arguments += ["--receipt", "receipt.json"]
    outcome = CliRunner().invoke(app, arguments)
    assert outcome.exit_code == 10, outcome.output
    assert "Attestation verification" in outcome.output and "FAIL" in outcome.output
    assert "expected digest" in outcome.output and "refusing to connect" in outcome.output
    assert "tunnel" not in calls
    assert "Verified and connected." not in outcome.output
    assert "never-print-this-token" not in outcome.output
    assert auth.connection_details_enabled() is True


def test_profile_summary_shows_checks_when_attested_spki_differs(connection):
    """The attested-SPKI compare still refuses, and a website profile's summary never hides the
    checks of a refused connection."""
    calls, result, target = connection
    target["cert_spki_sha256"] = "cd" * 32
    app = typer.Typer()
    app.command()(c.instance_connect)
    outcome = CliRunner().invoke(app, ["--job", "job1", "--profile", "vms"])
    assert outcome.exit_code == 10, outcome.output
    assert "Attestation verification" in outcome.output
    assert "cert_spki_sha256" in outcome.output and "refusing to connect" in outcome.output
    assert "tunnel" not in calls
    assert "Verified and connected." not in outcome.output
    assert "never-print-this-token" not in outcome.output


def test_profile_summary_prints_served_values_inert(monkeypatch, connection):
    """A guest-chosen overlay address with control characters reaches the summary only as
    backslash escapes."""
    calls, _, _ = connection

    def tunnel(*args, **kwargs):
        calls.append("tunnel")
        return dict(
            server_pub="public-wireguard-key",
            overlay_server_ip="10.8.0.1\x1b]52;c;x\x07",
            overlay_client_ip="10.8.0.2",
            host_keys=[],
            listen_port=51820,
        )

    monkeypatch.setattr(c, "_establish_wg_tunnel", tunnel)
    # The tunnel interface (wg-quick): the stand-in tunnel above writes no vms-tunnel file.
    monkeypatch.setattr(c, "userspace_tunnel_helper", lambda: None)
    app = typer.Typer()
    app.command()(c.instance_connect)
    outcome = CliRunner().invoke(app, ["--job", "job1", "--profile", "vms"])
    assert outcome.exit_code == 0, outcome.output
    assert "\x1b" not in outcome.output and "\x07" not in outcome.output
    assert "10.8.0.1\\x1b]52;c;x\\x07" in outcome.output


def test_profile_refusal_text_is_printed_inert(monkeypatch):
    """A refusal raised inside a profile connection (its text may carry served values) reaches
    the terminal with control characters escaped."""

    @contextmanager
    def references(*args, **kwargs):
        raise ValueError("refused \x1b]52;c;eA==\x07 workload")
        yield

    monkeypatch.setattr(auth, "connection_references", references)
    app = typer.Typer()
    app.command()(c.instance_connect)
    outcome = CliRunner().invoke(app, ["--job", "job1", "--profile", "vms"])
    assert outcome.exit_code == 1, outcome.output
    assert "\x1b" not in outcome.output and "\x07" not in outcome.output
    assert "refused \\x1b]52;c;eA==\\x07 workload" in outcome.output


OSC52 = "\x1b]52;c;eA==\x07"


def test_pairing_success_prints_the_served_username_inert(monkeypatch):
    """The username an approved pairing response serves reaches the terminal with control
    characters escaped."""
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
            "username": "owner" + OSC52,
            "owner_id": "owner",
        },
    ]
    monkeypatch.setattr(auth, "_request", lambda *args: responses.pop(0))
    monkeypatch.setattr(auth, "_save", lambda *args: None)
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)
    outcome = CliRunner().invoke(
        auth.auth_app, ["login", "--pairing", "--profile", "vms", "--no-browser"]
    )
    assert outcome.exit_code == 0, outcome.output
    assert "\x1b" not in outcome.output and "\x07" not in outcome.output
    assert "Paired with owner\\x1b]52;c;eA==\\x07. " in outcome.output


@pytest.mark.parametrize("command", ["login", "logout"])
def test_pairing_and_logout_refusals_are_printed_inert(monkeypatch, command):
    """A website refusal from login or logout reaches the terminal with control characters
    escaped."""

    def refused(*args):
        raise ValueError("refused " + OSC52 + " session")

    monkeypatch.setattr(auth, "_request", refused)
    monkeypatch.setattr(auth, "_load", lambda _: {"access_token": "cwc_" + "t" * 43})
    arguments = [command, "--profile", "vms"]
    if command == "login":
        arguments += ["--pairing", "--no-browser"]
    outcome = CliRunner().invoke(auth.auth_app, arguments)
    assert outcome.exit_code == 1, outcome.output
    assert "\x1b" not in outcome.output and "\x07" not in outcome.output
    assert "refused \\x1b]52;c;eA==\\x07 session" in outcome.output


# --- jobs the website does not statement-check: Connect without a statement (goldens) ---

GOLDEN_TDX_SUMMARY = """\
(GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google provenance: MR_OWNER set by Google's host, a Google host in us-central1-a)
Verified and connected.
Verified: a genuine confidential VM running a published base image.
Not verified: which workload or launch this machine runs.
To verify the workload too, connect with the trust file chutes trust save wrote at review (--trust-file).
Workload (not verified): job job1
Environment: vms
Trust policy: This site's published trust catalog
Tunnel: chutes0 → 10.66.0.1
Disconnect: chutes connect --iface chutes0 --down
Use --details to show verification checks and measurements.
Application (TCP): 10.66.0.1:8003
SSH: (no SSH listener is exposed by this workload; use its job ports)
"""
GOLDEN_CATALOG_SNP_SUMMARY = """\
(GCP: Google-rooted vTPM, instance customer-project/us-central1-a/1618389494578039199)
Verified and connected.
Verified: a genuine confidential VM running a published base image.
Not verified: which workload or launch this machine runs.
To verify the workload too, connect with the trust file chutes trust save wrote at review (--trust-file).
Workload (not verified): job job1
Environment: vms
Trust policy: This site's published trust catalog
Tunnel: chutes0 → 10.66.0.1
Disconnect: chutes connect --iface chutes0 --down
Use --details to show verification checks and measurements.
Application (TCP): 10.66.0.1:8003
SSH: (no SSH listener is exposed by this workload; use its job ports)
"""
GOLDEN_TDX_PANEL = (
    "VERIFIED — genuine Intel TDX TEE, bound to this channel, running the expected image. "
    "(GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google provenance: "
    "MR_OWNER set by Google's host, a Google host in us-central1-a)"
)
IDENTITY_TOKEN = "eyJhbGciOiJFUzI1NiJ9.eyJwdXJwb3NlIjoibW9kZWwtYS1pZGVudGl0eSJ9.c2lnbmF0dXJl"

# --- a Google Cloud TDX job (statement_expectations with tee_type tdx; golden) ---
GOLDEN_DEPLOY_TDX_SUMMARY = """\
Runtime statement verified: signed by the attested agent key; owner, job, placement, image digest and code hash match your trust file saved at review.
Trust file: review {review}, job {job}, sha256 {sha256}; the website's launch record matches it.
Provider root: Google. This Intel TDX machine's MR_OWNER is the one Google's host sets for the instance the validator names, and Google's host registry lists its host as a Google host in that zone's region.
Development allowance: the statement reports CHUTES_SEND_CLIENT_CERT_HEADER (accepted only on a network whose validator reads the agent certificate from a header).
(GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google provenance: MR_OWNER set by Google's host, a Google host in us-central1-a)
Verified and connected.
Workload: job {job}
Environment: vms
Trust policy: Your trust file saved at review
Tunnel: chutes0 → 10.66.0.1
Disconnect: chutes connect --iface chutes0 --down
Use --details to show verification checks and measurements.
Application (TCP): 10.66.0.1:8003
SSH: (no SSH listener is exposed by this workload; use its job ports)
"""
GOLDEN_DEPLOY_TDX_PANEL = (
    "VERIFIED — genuine Intel TDX TEE, bound to this channel, running the expected image. "
    "(GCP TDX: instance 100000000001/us-central1-a/4000000000000000001, Google provenance: "
    "MR_OWNER set by Google's host, a Google host in us-central1-a)"
)
DEPLOY_TDX_LINES = GOLDEN_DEPLOY_TDX_SUMMARY.splitlines()[:4]


@pytest.fixture
def unchecked(monkeypatch, tmp_path):
    """``chutes connect --job job1 --profile vms`` with the website's answer for a job it
    does not statement-check (no ``statement_expectations``)."""
    import base64
    import json
    from pathlib import Path

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from rich.console import Console

    from chutes import config
    from runtime_statement_support import JOB_A, OWNER, trust_document, write_trust

    for name in (
        "CHUTES_API_CA",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CHUTES_PROFILE_DIR",
        "CHUTES_TRUST_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(config, "_config", None)

    def native_config_forbidden():
        raise AssertionError("profile connections must not load native account configuration")

    monkeypatch.setattr(config, "get_config", native_config_forbidden)

    def pem(key):
        return key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def encoded(raw):
        return base64.b64encode(raw).decode("ascii")

    root, publisher = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    (tmp_path / "publisher.pem").write_bytes(pem(root))
    original_profile = auth._profile
    monkeypatch.setattr(
        auth,
        "_profile",
        lambda name: {**original_profile(name), "publisher": tmp_path / "publisher.pem"},
    )
    state = SimpleNamespace(
        tee="tdx", deploy=False, operations=[], bodies=[], tunnels=[], width=None, contexts=[],
        job="job1", trust_path=None, trust_sha256=None, home=home, provider="gcp", verifies=[],
    )
    selectors = {
        "tdx": {
            "runtime": "job",
            "tee_type": "tdx",
            "image": "chutes-cpu-tee-cpu-gcp-tdx-1.14.0-4vcpu",
            "image_version": "1.14.0-tdx-4vcpu",
        },
        "sev-snp": {
            "runtime": "job",
            "tee_type": "sev-snp",
            "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.13.0-4vcpu",
            "image_version": "1.13.0-snp-4vcpu",
        },
    }

    def broker(profile, operation, body, token=None):
        state.operations.append(operation)
        state.bodies.append(body)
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
                "expires_at": time.time() + 600,
                "username": "admin",
                "owner_id": OWNER,
            }
        if operation == "evidence" and state.deploy:
            # The relayed bundle as far as check_or_exit reads it (evaluate is replaced).
            return {
                **body,
                "evidence": {"statement": {"posture": {"dev_flags": [check.DEV_STATEMENT_FLAGS[0]]}}},
            }
        assert operation == "connect", operation
        selector = selectors[state.tee]
        document = {k: v for k, v in selector.items() if k != "runtime"}
        # Every published job manifest names its provider (GCP here; only "gcp" takes the
        # published path; the bare-metal tests set another, or None for none).
        if state.provider is not None:
            document["provider"] = state.provider
        manifest = json.dumps(document).encode()
        now = time.time()
        catalog = json.dumps(
            {
                "schema": "chutes.connection-trust-catalog.v1",
                "environment": "vms",
                "audience": auth.SITES["vms"],
                "issued_at": now - 1,
                "expires_at": now + 600,
                "entries": [
                    {
                        "selector": selector,
                        "manifest": encoded(manifest),
                        "manifest_signature": encoded(publisher.sign(manifest)),
                        "manifest_key": pem(publisher).decode(),
                    }
                ],
            }
        ).encode()
        connection = {
            "compute_type": "cpu",
            "server_id": "server1",
            "host": "203.0.113.10",
            "attest_port": 8443,
            "provision_port": 8444,
            "wg_port": 51820,
            "ssh_port": None,
            "provision_token": "private-capability",
            "cert_spki_sha256": "ab" * 32,
        }
        # The website echoes the job id spelling it was sent (a dishonest one too).
        answer = {
            "runtime": "job",
            "workload_id": body["workload_id"],
            "owner_id": OWNER,
            "connection": connection,
            "job": {"job_id": body["workload_id"], "server_id": "server1", "ports": [8003]},
            "selector": selector,
            "trust_catalog": {"payload": encoded(catalog), "signature": encoded(root.sign(catalog))},
            "expected_placement": {"provider": "gcp", "tee_type": state.tee},
        }
        if state.deploy:
            # A Google Cloud TDX job: the website's launch record and the placement it names.
            from runtime_statement_support import expectations

            answer["statement_expectations"] = expectations(job_id=JOB_A, tee="tdx")
            answer["review_id"] = trust_document(
                job_id=JOB_A, tee="tdx", manifest=b"{}", publisher=publisher
            )["review"]["review_id"]
            connection.update(
                instance_id="inst1",
                serving_spki_sha256="cd" * 32,
                placement_identity={"server_id": "server1", "config_id": "cfg1"},
            )
        if state.tee == "tdx":
            connection["model_a_identity"] = IDENTITY_TOKEN
        else:
            answer["expected_gcp_identity"] = {
                "expected_project_id": "customer-project",
                "expected_zone": "us-central1-a",
                "expected_instance_id": 1618389494578039199,
            }
        return answer

    monkeypatch.setattr(auth, "_request", broker)
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)

    def manifest_load(path):
        if state.tee == "tdx":
            return SimpleNamespace(
                gpu=None,
                tee_type="tdx",
                provider="gcp",
                snp=None,
                gcp_tdx=SimpleNamespace(identity_key_ids=["a" * 64]),
            )
        return SimpleNamespace(
            gpu=None,
            tee_type="sev-snp",
            provider="gcp",
            snp=SimpleNamespace(vtpm_pcrs={"4": "00" * 32, "8": "00" * 32}),
            gcp_tdx=None,
        )

    async def verify_instance(**kwargs):
        tdx = state.tee == "tdx"
        state.verifies.append(kwargs)
        return SimpleNamespace(
            passed=True,
            checks=[SimpleNamespace(name="hardware_signature", passed=True, detail="ok")],
            quote=None,
            pinned_cert_pem="pinned guest",
            pinned_cert_pubkey_sha256="ab" * 32,
            tee_type=state.tee,
            gcp_instance_identity=None
            if tdx
            else {
                "project_id": "customer-project",
                "zone": "us-central1-a",
                "instance_id": 1618389494578039199,
            },
            model_a_identity={
                "server_id": "server1",
                "project_number": "100000000001",
                "zone": "us-central1-a",
                "instance_id": "4000000000000000001",
                "enrollment_generation": 1,
                "key_id": "a" * 64,
                "assurance": "unassured",
            }
            if tdx
            else None,
            # chutes-attest 0.6.0's Google provenance of that instance.
            gcp_tdx_provenance={
                "project_number": "100000000001",
                "zone": "us-central1-a",
                "instance_id": "4000000000000000001",
                "ppid": "0123456789abcdef0123456789abcdef",
                "registry_zone": "us-central1-a",
                "registered_at": "2026-11-06T00:00:00Z",
            }
            if tdx
            else None,
        )

    monkeypatch.setattr(
        c,
        "_require_verifier",
        lambda: (
            verify_instance,
            SimpleNamespace(load=manifest_load),
            lambda certificate: certificate,
            lambda *args: None,
            lambda *args: None,
        ),
    )
    monkeypatch.setattr(c, "_installed_verifier_version", lambda: "0.6.0")

    def tunnel(*args, **kwargs):
        state.tunnels.append(kwargs)
        return {
            "overlay_server_ip": "10.66.0.1",
            "overlay_client_ip": "10.66.0.2",
            "host_keys": [],
            "server_pub": "public-wireguard-key",
            "listen_port": 51820,
        }

    monkeypatch.setattr(c, "_establish_wg_tunnel", tunnel)
    # The tunnel interface (wg-quick): the stand-in tunnel above writes no vms-tunnel file.
    monkeypatch.setattr(c, "userspace_tunnel_helper", lambda: None)
    monkeypatch.setattr(c, "_fetch_owner_secrets", lambda *args: None)

    async def evaluate(evidence, context, *, now):
        # A passing TDX evaluation (every row passes; provider_root is Google's provenance).
        state.contexts.append(context)
        rows = [
            {
                "row": name,
                "status": "pass",
                "detail": "Google TDX provenance: ..." if name == "provider_root" else "ok",
                "checks": [],
            }
            for name in check.ROWS_TDX
        ]
        return True, rows, {"server_id": "server1", "config_id": "cfg1"}

    monkeypatch.setattr(check, "evaluate", evaluate)
    from chutes.cli import app

    login = CliRunner().invoke(app, ["auth", "login", "--pairing", "--profile", "vms", "--no-browser"])
    assert login.exit_code == 0, login.output
    state.operations.clear()
    state.bodies.clear()

    def save_trust():
        """The Google Cloud TDX job's v2 trust file, in the trust directory, whose signed
        manifest is the one the website's catalog would name (the client reads only the file)."""
        selector = selectors["tdx"] if state.tee == "tdx" else selectors["sev-snp"]
        document = {k: v for k, v in selector.items() if k != "runtime"}
        document["provider"] = "gcp"
        value = trust_document(
            job_id=JOB_A,
            tee=state.tee,
            manifest=json.dumps(document).encode(),
            publisher=publisher,
            selector=dict(selector),
        )
        state.trust_path = home / ".chutes" / "trust" / f"{JOB_A}.json"
        state.trust_sha256 = write_trust(state.trust_path, value)
        return state.trust_path

    def connect(*extra, command="connect", profile=True):
        if state.width:
            monkeypatch.setattr(c, "console", Console(emoji=False, width=state.width))
        arguments = [command, "--job", state.job]
        if profile:
            arguments += ["--profile", "vms"]
        if state.deploy:
            arguments += ["--trust-file", str(save_trust())]
        return CliRunner().invoke(app, [*arguments, *extra])

    def deploy():
        state.deploy = True
        state.job = JOB_A

    state.connect = connect
    state.selectors = selectors
    state.save_trust = save_trust
    state.use_deploy = deploy
    return state


@pytest.mark.parametrize(
    "tee,golden", [("tdx", GOLDEN_TDX_SUMMARY), ("sev-snp", GOLDEN_CATALOG_SNP_SUMMARY)]
)
def test_unchecked_jobs_print_the_summary_transcript(unchecked, tee, golden):
    unchecked.tee = tee
    outcome = unchecked.connect()
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output == golden
    assert unchecked.operations == ["connect"]
    ((tunnel),) = unchecked.tunnels
    assert tunnel["verified_identity"] is None


def test_unchecked_tdx_details_mode_prints_the_panel(unchecked):
    unchecked.width = 400
    outcome = unchecked.connect("--details")
    assert outcome.exit_code == 0, outcome.output
    assert GOLDEN_TDX_PANEL in outcome.output
    assert "Verified and connected." in outcome.output
    assert "Runtime statement" not in outcome.output
    assert unchecked.operations == ["connect"]


def test_unchecked_jobs_send_only_the_statement_capability_more(unchecked):
    """The only difference on the wire for a job the website does not check: the connect body
    tells the website this client checks statements on SEV-SNP and on TDX, and against the
    owner's trust file (the website ignores all three for these jobs)."""
    for tee in ("tdx", "sev-snp"):
        unchecked.tee = tee
        unchecked.bodies.clear()
        assert unchecked.connect().exit_code == 0
        assert unchecked.bodies == [
            {
                "runtime": "job",
                "workload_id": "job1",
                "trust_mode": "published",
                "statement_check": True,
                "statement_check_tdx": True,
                "owner_trust": True,
                "statement_check_bare_metal": True,
            }
        ]


def _golden_deploy(unchecked):
    from runtime_statement_support import JOB_A, REVIEW_A

    return GOLDEN_DEPLOY_TDX_SUMMARY.format(
        review=REVIEW_A, job=JOB_A, sha256=unchecked.trust_sha256
    )


def test_deploy_tdx_summary_prints_the_four_lines_then_the_tdx_transcript(unchecked):
    from runtime_statement_support import JOB_A, REVIEW_A

    unchecked.use_deploy()
    outcome = unchecked.connect()
    assert outcome.exit_code == 0, outcome.output
    golden = _golden_deploy(unchecked)
    assert outcome.output == golden
    # The four statement lines in front of the published-catalog TDX golden, whose job and trust
    # policy are the trust file's, without the published path's lines: with the trust file the
    # workload is verified.
    assert golden == "\n".join(golden.splitlines()[:4]) + "\n" + GOLDEN_TDX_SUMMARY.replace(
        PUBLISHED_LINES["job"], ""
    ).replace(
        "Workload (not verified): job job1", f"Workload: job {JOB_A}"
    ).replace(
        "Trust policy: This site's published trust catalog",
        "Trust policy: Your trust file saved at review",
    )
    assert golden.splitlines()[:4] == [
        check.PASS_LINE,
        check.TRUST_LINE.format(review_id=REVIEW_A, job_id=JOB_A, sha256=unchecked.trust_sha256),
        check.PROVIDER_LINE_TDX,
        check.ALLOWANCE_LINE,
    ]
    assert unchecked.operations == ["connect", "evidence"]
    assert unchecked.bodies[0]["trust_mode"] == "owner" and unchecked.bodies[0]["owner_trust"]
    ((context),) = unchecked.contexts
    assert context["model_a_identity"] == IDENTITY_TOKEN
    ((tunnel),) = unchecked.tunnels
    assert tunnel["verified_identity"] == {"server_id": "server1", "config_id": "cfg1"}


def test_deploy_tdx_details_prints_the_four_lines_the_table_then_the_panel(unchecked):
    unchecked.use_deploy()
    unchecked.width = 400
    outcome = unchecked.connect("--details")
    assert outcome.exit_code == 0, outcome.output
    lines = [line.strip() for line in outcome.output.splitlines()]
    expected = _golden_deploy(unchecked).splitlines()[:4]
    first = lines.index(expected[0])
    assert lines[first:first + 4] == expected
    table = next(index for index, line in enumerate(lines) if line == "Runtime statement check")
    panel = next(index for index, line in enumerate(lines) if GOLDEN_DEPLOY_TDX_PANEL in line)
    assert first + 4 <= table < panel < lines.index("Verified and connected.")
    assert GOLDEN_DEPLOY_TDX_PANEL == GOLDEN_TDX_PANEL
    assert "PROVIDER-DEPENDENT" not in outcome.output


# --- the local binding: no job reaches a dishonest website without its v2 file ---

SNP_2VCPU_SELECTOR = {
    "runtime": "job",
    "tee_type": "sev-snp",
    "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0-2vcpu",
    "image_version": "1.14.0-snp-2vcpu",
}


def _spellings(job):
    return {
        "canonical": job,
        "upper": job.upper(),
        "no hyphens": job.replace("-", ""),
        "braces": "{" + job + "}",
        "urn": "urn:uuid:" + job,
    }


@pytest.mark.parametrize("profile", [True, False])
@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
@pytest.mark.parametrize("spelling", ["canonical", "upper", "no hyphens", "braces", "urn"])
def test_a_saved_job_never_connects_without_its_file_whatever_the_spelling(
    unchecked, spelling, tee, command, profile
):
    from runtime_statement_support import JOB_A

    unchecked.tee = tee
    unchecked.selectors["sev-snp"] = dict(SNP_2VCPU_SELECTOR)
    path = unchecked.save_trust()
    unchecked.job = _spellings(JOB_A)[spelling]
    outcome = unchecked.connect(command=command, profile=profile)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output == (
        f"Trust file refused (trust_file_required): This job's trust file is on this computer: "
        f"{path}. Connect with --job {JOB_A} --trust-file {path}.\n"
    )
    # Nothing reached the website (no /connect, no discovery), the guest or the tunnel.
    assert unchecked.operations == [] and unchecked.tunnels == []


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("spelling", ["upper", "no hyphens", "braces", "urn"])
def test_with_the_file_a_non_canonical_spelling_is_refused_before_connect(
    unchecked, spelling, command
):
    from runtime_statement_support import JOB_A

    path = unchecked.save_trust()
    unchecked.job = _spellings(JOB_A)[spelling]
    outcome = unchecked.connect("--trust-file", str(path), command=command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output == (
        "Trust file refused (trust_file_other_job): Use the job id exactly as saved in the trust "
        f"file: {JOB_A}.\n"
    )
    assert unchecked.operations == [] and unchecked.tunnels == []


@pytest.mark.parametrize("spelling", ["canonical", "upper", "urn"])
def test_without_a_saved_file_any_spelling_connects_unchecked(unchecked, spelling):
    """A published-catalog job: no file in the trust directory, so the website's answer for a job
    it does not check connects without the local binding (whatever spelling it accepts)."""
    from runtime_statement_support import JOB_A

    unchecked.job = _spellings(JOB_A)[spelling]
    outcome = unchecked.connect()
    assert outcome.exit_code == 0, outcome.output
    assert unchecked.operations == ["connect"]
    assert unchecked.bodies[0]["workload_id"] == unchecked.job
    assert "Trust policy: This site's published trust catalog" in outcome.output


def test_a_job_that_is_not_a_uuid_and_down_skip_the_local_binding(unchecked):
    from runtime_statement_support import JOB_A

    unchecked.save_trust()
    outcome = unchecked.connect()  # --job job1: names no saved file
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output == GOLDEN_TDX_SUMMARY
    unchecked.job = JOB_A
    unchecked.operations.clear()
    outcome = unchecked.connect("--down")
    assert outcome.exit_code == 0, outcome.output
    assert "no tunnel config" in outcome.output and unchecked.operations == []


# --- no published bare-metal base image for a job (trust_file_required) ---

BARE_METAL_REFUSAL_TEXT = (
    "Trust file refused (trust_file_required): The website selects a bare-metal base image for "
    "this job: Connect to a bare-metal job checks it only against the trust file you saved "
    "when you reviewed it (--trust-file). There is no fallback to the published base image.\n"
)


@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
@pytest.mark.parametrize(
    "provider", ["bare-metal", "Bare-Metal", "GCP ", "gcp ", "Gcp", None],
    ids=["bare-metal", "Bare-Metal", "GCP-space", "gcp-space", "Gcp", "absent"],
)
def test_a_published_job_selection_that_is_not_exactly_gcp_is_refused(
    unchecked, provider, tee, command
):
    unchecked.tee = tee
    unchecked.provider = provider
    outcome = unchecked.connect(command=command)
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output == BARE_METAL_REFUSAL_TEXT
    # The website was asked (/connect), nothing else: no verification, no guest, no tunnel.
    assert unchecked.operations == ["connect"]
    assert unchecked.verifies == [] and unchecked.tunnels == []
    assert unchecked.bodies[0]["trust_mode"] == "published"


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
def test_an_exact_gcp_selection_takes_the_published_path(unchecked, tee):
    unchecked.tee = tee
    outcome = unchecked.connect()
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output == (GOLDEN_TDX_SUMMARY if tee == "tdx" else GOLDEN_CATALOG_SNP_SUMMARY)
    assert len(unchecked.verifies) == 1


def test_a_v1_file_and_individual_flags_stay_the_owner_s_own_policy(unchecked, tmp_path):
    unchecked.provider = "bare-metal"
    for name in ("m.json", "m.sig", "k.pem"):
        (tmp_path / name).write_text("{}")
    v1 = tmp_path / "v1.json"
    v1.write_text(json.dumps({
        "schema": "chutes.connection-trust.v1",
        "manifest": "m.json", "manifest_signature": "m.sig", "manifest_key": "k.pem",
    }))
    outcome = unchecked.connect("--trust-file", str(v1))
    assert outcome.exit_code == 0, outcome.output
    assert "Trust policy: Owner-supplied trust references" in outcome.output
    outcome = unchecked.connect(
        "--manifest", str(tmp_path / "m.json"), "--manifest-signature", str(tmp_path / "m.sig"),
        "--manifest-key", str(tmp_path / "k.pem"),
    )
    assert outcome.exit_code == 0, outcome.output
    assert "Trust policy: Owner-supplied trust references" in outcome.output


def test_the_documented_limit_without_the_file_a_genuine_gcp_selection_takes_the_published_path(
    unchecked,
):
    """The documented limit: on a computer without the pool job's file, a website that
    withholds the pool record, echoes the job id and names a genuine GCP selector without
    ``+deploy`` whose guest passes gets the published path (base image only). With the job's v2
    file in the trust directory the same Connect is refused before any request (the local
    binding)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from bare_metal_support import JOB_P1, kit, trust_document, write_file

    unchecked.tee = "sev-snp"
    unchecked.job = JOB_P1
    outcome = unchecked.connect()
    assert outcome.exit_code == 0, outcome.output
    assert "Trust policy: This site's published trust catalog" in outcome.output
    assert unchecked.operations == ["connect"] and unchecked.bodies[0]["workload_id"] == JOB_P1
    path = unchecked.home / ".chutes" / "trust" / f"{JOB_P1}.json"
    write_file(path, trust_document(kit(), publisher=ed25519.Ed25519PrivateKey.generate()))
    unchecked.operations.clear()
    unchecked.tunnels.clear()
    outcome = unchecked.connect()
    assert outcome.exit_code == 2, outcome.output
    assert outcome.output == (
        f"Trust file refused (trust_file_required): This job's trust file is on this computer: "
        f"{path}. Connect with --job {JOB_P1} --trust-file {path}.\n"
    )
    assert unchecked.operations == [] and unchecked.tunnels == []
