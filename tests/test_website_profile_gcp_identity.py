"""Website-profile GCE identity and the /vtpm/quote retry: the website names the GCE instance of a
GCP SEV-SNP job, the client's own identity rule and verifier decide, and a /vtpm/quote 404 or 503
is retried within a bounded window. The verifier is stubbed (no chutes-attest on the path).
"""

import asyncio
import base64
import json
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import typer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from chutes.entrypoint import confidential as c
from chutes.entrypoint import website_auth as auth

IDENTITY = {
    "expected_project_id": "customer-project",
    "expected_zone": "us-central1-a",
    "expected_instance_id": 1618389494578039199,
    "expected_project_number": 123456789012,
    "expected_instance_name": "job-instance-1",
}
SIGNED_IDENTITY = {
    "project_id": "customer-project",
    "zone": "us-central1-a",
    "instance_id": 1618389494578039199,
}
SELECTORS = {
    "sev-snp": {
        "runtime": "job",
        "tee_type": "sev-snp",
        "image": "chutes-cpu-snp-cpu-gcp-snp-milan-1.13.0-4vcpu",
        "image_version": "1.13.0-snp-4vcpu",
    },
    "tdx": {
        "runtime": "job",
        "tee_type": "tdx",
        "image": "chutes-cpu-tee-cpu-gcp-tdx-1.13.0-4vcpu",
        "image_version": "1.13.0-tdx-4vcpu",
    },
}


def _manifest(tee):
    if tee == "sev-snp":
        return SimpleNamespace(
            gpu=None,
            tee_type="sev-snp",
            provider="gcp",
            snp=SimpleNamespace(vtpm_pcrs={"4": "00" * 32, "8": "00" * 32}),
        )
    return SimpleNamespace(gpu=None, tee_type="tdx", provider="gcp", snp=None)


def _pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _encoded(value):
    return base64.b64encode(value).decode("ascii")


def _vtpm_quote_status_detail(status):
    """chutes-attest's row text for a /vtpm/quote fetch answered ``status`` (verifier.py
    `_verify_gcp_vtpm`: ``f"could not fetch/parse GCE vTPM quote: {exc}"``), through httpx's own
    ``raise_for_status``."""
    request = httpx.Request("GET", "https://203.0.113.10:8443/vtpm/quote?nonce=" + "ab" * 32)
    try:
        httpx.Response(status, request=request).raise_for_status()
    except httpx.HTTPStatusError as exc:
        return f"could not fetch/parse GCE vTPM quote: {exc}"
    raise AssertionError(f"a {status} must raise")


def _vtpm_quote_404_detail():
    return _vtpm_quote_status_detail(404)


def _vtpm_quote_503_detail():
    """The guest's 503 (Retry-After: 5) when its quoter fails; httpx says "Server error"."""
    return _vtpm_quote_status_detail(503)


def _result(passed=True, vtpm_detail=None, tee="sev-snp"):
    checks = [SimpleNamespace(name="amd_signature", passed=True, detail="ok")]
    if vtpm_detail is not None:
        checks.append(SimpleNamespace(name="vtpm_quote", passed=False, detail=vtpm_detail))
    return SimpleNamespace(
        passed=passed and vtpm_detail is None,
        checks=checks,
        quote=None,
        pinned_cert_pem="pinned guest",
        pinned_cert_pubkey_sha256="ab" * 32,
        tee_type=tee,
        gcp_instance_identity=(
            SIGNED_IDENTITY if passed and vtpm_detail is None and tee == "sev-snp" else None
        ),
    )


@pytest.fixture
def website(monkeypatch, tmp_path):
    from chutes import config
    from chutes.entrypoint import vm

    for name in (
        "CHUTES_ALLOW_MISSING",
        "CHUTES_CONFIG_PATH",
        "CHUTES_API_CA",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CHUTES_PROFILE_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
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
    state = SimpleNamespace(
        tee="sev-snp",
        identity=dict(IDENTITY),
        results=[_result()],
        verify_kwargs=[],
        calls=[],
        sleeps=[],
        now=[1000.0],
        ssh_port=None,
    )

    def catalog():
        selector = SELECTORS[state.tee]
        # A GCP published job manifest names its provider (any other is refused).
        manifest = json.dumps(
            {**{k: v for k, v in selector.items() if k != "runtime"}, "provider": "gcp"}
        ).encode()
        now = time.time()
        return selector, {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 1,
            "expires_at": now + 600,
            "entries": [
                {
                    "selector": selector,
                    "manifest": _encoded(manifest),
                    "manifest_signature": _encoded(publisher.sign(manifest)),
                    "manifest_key": _pem(publisher).decode(),
                }
            ],
        }

    def broker(profile, operation, body, token=None):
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
                "owner_id": "owner",
            }
        assert operation == "connect" and token == "cwc_" + "t" * 43
        selector, trust = catalog()
        raw = json.dumps(trust).encode()
        response = {
            "runtime": "job",
            "workload_id": "job1",
            "owner_id": "owner",
            "connection": {
                "compute_type": "cpu",
                "server_id": "server1",
                "host": "203.0.113.10",
                "attest_port": 8443,
                "provision_port": 8444,
                "wg_port": 51820,
                "ssh_port": state.ssh_port,
                "provision_token": "private-capability",
                "cert_spki_sha256": "ab" * 32,
            },
            "job": {"job_id": "job1", "server_id": "server1", "ports": [8003]},
            "selector": selector,
            "trust_catalog": {"payload": _encoded(raw), "signature": _encoded(root.sign(raw))},
        }
        if state.identity is not None:
            response["expected_gcp_identity"] = state.identity
        return response

    monkeypatch.setattr(auth, "_request", broker)
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)

    async def verify_instance(**kwargs):
        state.calls.append("verify")
        state.verify_kwargs.append(kwargs)
        return state.results.pop(0) if len(state.results) > 1 else state.results[0]

    monkeypatch.setattr(
        c,
        "_require_verifier",
        lambda: (
            verify_instance,
            SimpleNamespace(load=lambda _: _manifest(state.tee)),
            lambda certificate: certificate,
            lambda *args: state.calls.append("cosign"),
            lambda *args: state.calls.append("cosign"),
        ),
    )

    def tunnel(*args, **kwargs):
        state.calls.append("tunnel")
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

    # The retry window on a fake clock: each sleep advances it, nothing waits.
    async def sleep(seconds):
        state.sleeps.append(seconds)
        state.now[0] += seconds

    monkeypatch.setattr(auth, "_monotonic", lambda: state.now[0])
    monkeypatch.setattr(auth, "_sleep", sleep)

    from chutes.cli import app

    login = CliRunner().invoke(app, ["auth", "login", "--pairing", "--profile", "vms", "--no-browser"])
    assert login.exit_code == 0, login.output
    state.connect = lambda *extra: CliRunner().invoke(
        app, ["connect", "--job", "job1", "--profile", "vms", *extra]
    )
    return state


def _assert_never_connected(state, outcome):
    assert "tunnel" not in state.calls
    assert "Verified and connected." not in outcome.output
    assert "VERIFIED — genuine" not in outcome.output
    assert "private-capability" not in outcome.output
    assert auth._active.get() is None


def test_identity_from_connection_discovery_reaches_the_verifier(website):
    outcome = website.connect()
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "tunnel"]
    assert website.verify_kwargs[0]["expected_gcp_identity"] == IDENTITY
    assert "Verified and connected." in outcome.output
    assert (
        "GCP: Google-rooted vTPM, instance customer-project/us-central1-a/1618389494578039199"
    ) in outcome.output
    assert website.sleeps == []


def test_absent_identity_is_refused_with_the_sdk_message(website):
    website.identity = None
    outcome = website.connect()
    assert outcome.exit_code == 1, outcome.output
    assert "a GCP SEV-SNP manifest requires --gcp-identity FILE" in outcome.output
    assert website.calls == []
    _assert_never_connected(website, outcome)


def test_gcp_identity_file_overrides_and_must_equal_discovery(website, tmp_path):
    identity_file = tmp_path / "identity.json"
    identity_file.write_text(json.dumps({**IDENTITY, "expected_instance_id": 42}))
    outcome = website.connect("--gcp-identity", str(identity_file))
    assert outcome.exit_code == 1, outcome.output
    assert "--gcp-identity differs from the GCE instance identity" in outcome.output
    assert website.calls == []
    _assert_never_connected(website, outcome)
    # The same identity in the file is accepted (the command verifies with the snapshot compared).
    identity_file.write_text(json.dumps(IDENTITY))
    outcome = website.connect("--gcp-identity", str(identity_file))
    assert outcome.exit_code == 0, outcome.output
    assert website.verify_kwargs[-1]["expected_gcp_identity"] == IDENTITY
    # Without a discovered identity the file alone is used, as without a website profile.
    website.identity = None
    outcome = website.connect("--gcp-identity", str(identity_file))
    assert outcome.exit_code == 0, outcome.output
    assert website.verify_kwargs[-1]["expected_gcp_identity"] == IDENTITY


def test_gcp_identity_file_replaced_after_the_comparison_never_reaches_the_verifier(
    website, monkeypatch, tmp_path
):
    """The named --gcp-identity file is read once, for the comparison with discovery; the command
    verifies with a private copy of that snapshot, so a file replaced after the comparison (here
    after every read) never reaches the verifier."""
    identity_file = tmp_path / "identity.json"
    identity_file.write_text(json.dumps(IDENTITY))
    replacement = json.dumps({**IDENTITY, "expected_instance_id": 42})
    load, reads = c._load_gcp_identity, []

    def read_then_replace(path):
        reads.append(path)
        identity = load(path)
        identity_file.write_text(replacement)
        return identity

    monkeypatch.setattr(c, "_load_gcp_identity", read_then_replace)
    outcome = website.connect("--gcp-identity", str(identity_file))
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "tunnel"]
    assert website.verify_kwargs[-1]["expected_gcp_identity"] == IDENTITY
    # One read of the user's file; the command's own read is of the private copy, now removed.
    assert len(reads) == 2 and reads[0] == str(identity_file) and reads[1] != str(identity_file)
    assert not Path(reads[1]).exists()


def test_tdx_with_an_identity_is_refused(website, monkeypatch):
    website.tee = "tdx"
    website.results = [_result(tee="tdx")]
    outcome = website.connect()
    assert outcome.exit_code == 1, outcome.output
    assert "on GCP TDX the instance is the one the validator's signed identity statement names" in " ".join(
        outcome.output.split()
    )
    assert website.calls == []
    _assert_never_connected(website, outcome)
    website.identity = None
    # The GCP TDX connect path needs chutes-attest >= 0.6.0 (Google's provenance), checked
    # before any connection; pinned to 0.5.0 here, whatever chutes-attest this environment can
    # import.
    monkeypatch.setattr(c, "_installed_verifier_version", lambda: "0.5.0")
    outcome = website.connect("--details")
    assert outcome.exit_code == 1, outcome.output
    assert "below the 0.6.0 floor of the GCP TDX connect path" in " ".join(outcome.output.split())
    assert website.calls == []
    _assert_never_connected(website, outcome)
    # With 0.6.0, a GCP TDX manifest naming no gcp_tdx key ids (as here) names no
    # instance for Google to vouch for: refused before any connection, never "NOT attested".
    monkeypatch.setattr(c, "_installed_verifier_version", lambda: "0.6.0")
    outcome = website.connect("--details")
    assert outcome.exit_code == 1, outcome.output
    assert "names no gcp_tdx.identity_key_ids" in " ".join(outcome.output.split())
    assert website.calls == []
    _assert_never_connected(website, outcome)


def test_vtpm_quote_404_that_clears_within_the_window_connects(website):
    detail = _vtpm_quote_404_detail()
    website.results = [_result(vtpm_detail=detail), _result(vtpm_detail=detail), _result()]
    outcome = website.connect()
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "verify", "verify", "tunnel"]
    assert website.sleeps == [10, 10]
    # Every attempt is a complete verification against the same discovered identity.
    assert all(kwargs["expected_gcp_identity"] == IDENTITY for kwargs in website.verify_kwargs)
    assert "Verified and connected." in outcome.output
    assert "HTTP 404 or 503" in outcome.output


def test_vtpm_quote_404_that_persists_is_refused_and_never_verified(website):
    website.results = [_result(vtpm_detail=_vtpm_quote_404_detail())]
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    # Every 10 s within 120 s of the first start: 12 verifications (t = 0 to 110) and 11 waits; a
    # retry is never started without time left in the window.
    assert website.calls == ["verify"] * 12
    assert website.sleeps == [10] * 11 and website.now[0] - 1000.0 == 110
    assert "404 Not Found" in outcome.output and "refusing to connect" in outcome.output
    _assert_never_connected(website, outcome)


def _slow_verifier(website, monkeypatch, durations):
    """The stubbed verifier, each call taking the next of ``durations`` on the fake clock."""
    verify, *rest = c._require_verifier()

    async def timed(**kwargs):
        website.now[0] += durations.pop(0)
        return await verify(**kwargs)

    monkeypatch.setattr(c, "_require_verifier", lambda: (timed, *rest))


def test_vtpm_quote_retry_never_starts_after_the_window(website, monkeypatch):
    """Six verifications of 10 s each answer 404 with 10 s waits between them; the seventh,
    which would pass, would only start at t = 120, so it is never started and the connection is
    refused."""
    failed = _result(vtpm_detail=_vtpm_quote_404_detail())
    website.results = [failed] * 6 + [_result()]
    _slow_verifier(website, monkeypatch, [10] * 7)
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    assert website.calls == ["verify"] * 6
    assert website.now[0] - 1000.0 == 110
    assert "404 Not Found" in outcome.output and "refusing to connect" in outcome.output
    _assert_never_connected(website, outcome)


def test_vtpm_quote_retry_verdict_after_the_deadline_is_never_used(website, monkeypatch):
    """A retry started within the window whose passing verdict arrives after the deadline
    (t = 125) is discarded: the connection is refused with the in-window 404."""
    website.results = [_result(vtpm_detail=_vtpm_quote_404_detail()), _result()]
    _slow_verifier(website, monkeypatch, [0, 115])
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    assert website.calls == ["verify", "verify"]
    assert website.now[0] - 1000.0 == 125
    assert "closed before a verdict" in outcome.output
    assert "404 Not Found" in outcome.output and "refusing to connect" in outcome.output
    _assert_never_connected(website, outcome)


def test_vtpm_quote_retry_still_running_at_the_deadline_is_cancelled(monkeypatch):
    """A retry that stalls is cancelled when the window closes (real event-loop time), and the
    in-window 404 is returned; no late verdict is ever awaited."""
    first = _result(vtpm_detail=_vtpm_quote_404_detail())
    now, events = [0.0], []

    async def sleep(seconds):
        now[0] += seconds

    async def verify():
        if not events:
            events.append("404")
            # The first verification ends leaving 0.05 s of the window after the 10 s wait.
            now[0] += 109.95
            return first
        events.append("stalled")
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            events.append("cancelled")
            raise
        events.append("late verdict")
        return _result()

    monkeypatch.setattr(auth, "_monotonic", lambda: now[0])
    monkeypatch.setattr(auth, "_sleep", sleep)
    token = auth._active.set({"runtime": "job"})
    try:
        started = time.monotonic()
        result = asyncio.run(auth.verify_with_vtpm_quote_retry(verify, _manifest("sev-snp")))
        waited = time.monotonic() - started
    finally:
        auth._active.reset(token)
    assert result is first and result.passed is False
    assert events == ["404", "stalled", "cancelled"]
    assert waited < 10


def test_vtpm_quote_retry_propagates_a_verifier_error(monkeypatch):
    """An exception from a retried verification propagates exactly as from the first one; the
    window never turns it into a pass or swallows it."""
    now, calls = [0.0], []

    async def sleep(seconds):
        now[0] += seconds

    async def verify():
        calls.append("verify")
        if len(calls) == 1:
            return _result(vtpm_detail=_vtpm_quote_404_detail())
        raise RuntimeError("verifier inputs unavailable")

    monkeypatch.setattr(auth, "_monotonic", lambda: now[0])
    monkeypatch.setattr(auth, "_sleep", sleep)
    token = auth._active.set({"runtime": "job"})
    try:
        with pytest.raises(RuntimeError, match="verifier inputs unavailable"):
            asyncio.run(auth.verify_with_vtpm_quote_retry(verify, _manifest("sev-snp")))
    finally:
        auth._active.reset(token)
    assert calls == ["verify", "verify"]


def test_other_failures_are_never_retried(website):
    request = httpx.Request("GET", "https://203.0.113.10:8443/vtpm/quote")
    try:
        httpx.Response(500, request=request).raise_for_status()
    except httpx.HTTPStatusError as exc:
        server_error = f"could not fetch/parse GCE vTPM quote: {exc}"
    for result in (
        _result(vtpm_detail=server_error),
        _result(vtpm_detail="AK certificate does not name the expected instance"),
    ):
        website.calls.clear()
        website.results = [result]
        outcome = website.connect()
        assert outcome.exit_code == 10, outcome.output
        assert website.calls == ["verify"]
        _assert_never_connected(website, outcome)
    # A 404 beside another failed check is not retried either.
    both = _result(vtpm_detail=_vtpm_quote_404_detail())
    both.checks.append(SimpleNamespace(name="measurement", passed=False, detail="differs"))
    assert auth.vtpm_quote_retryable(both) is False
    assert website.sleeps == []


# The guest's /vtpm/quote 503 is retried as the 404 is.


def test_vtpm_quote_503_detail_is_httpx_server_error_text():
    detail = _vtpm_quote_503_detail()
    assert detail.startswith("could not fetch/parse GCE vTPM quote: Server error '503 ")
    assert auth.vtpm_quote_retryable(_result(vtpm_detail=detail)) is True


def test_vtpm_quote_503_that_clears_within_the_window_connects(website):
    detail = _vtpm_quote_503_detail()
    website.results = [_result(vtpm_detail=detail), _result()]
    outcome = website.connect()
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "verify", "tunnel"]
    assert website.sleeps == [10]
    assert all(kwargs["expected_gcp_identity"] == IDENTITY for kwargs in website.verify_kwargs)
    assert "Verified and connected." in outcome.output
    assert "HTTP 404 or 503" in outcome.output


def test_vtpm_quote_503_that_persists_is_refused_with_the_503_recorded(website):
    website.results = [_result(vtpm_detail=_vtpm_quote_503_detail())]
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    # The same window as the 404: 12 verifications (t = 0 to 110) and 11 waits.
    assert website.calls == ["verify"] * 12
    assert website.sleeps == [10] * 11 and website.now[0] - 1000.0 == 110
    assert "503 Service Unavailable" in outcome.output
    assert "refusing to connect" in outcome.output
    _assert_never_connected(website, outcome)


def test_vtpm_quote_404_then_503_then_pass_connects_in_one_window(website):
    website.results = [
        _result(vtpm_detail=_vtpm_quote_404_detail()),
        _result(vtpm_detail=_vtpm_quote_503_detail()),
        _result(),
    ]
    outcome = website.connect()
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "verify", "verify", "tunnel"]
    assert website.sleeps == [10, 10]
    assert "Verified and connected." in outcome.output


@pytest.mark.parametrize("status", [502, 500])
def test_vtpm_quote_502_and_500_are_never_retried(website, status):
    detail = _vtpm_quote_status_detail(status)
    assert detail.startswith(f"could not fetch/parse GCE vTPM quote: Server error '{status} ")
    website.results = [_result(vtpm_detail=detail), _result()]
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    assert website.calls == ["verify"] and website.sleeps == []
    _assert_never_connected(website, outcome)


def test_vtpm_quote_503_beside_another_failed_check_is_never_retried(website):
    both = _result(vtpm_detail=_vtpm_quote_503_detail())
    both.checks.append(SimpleNamespace(name="measurement", passed=False, detail="differs"))
    assert auth.vtpm_quote_retryable(both) is False
    website.results = [both, _result()]
    outcome = website.connect()
    assert outcome.exit_code == 10, outcome.output
    assert website.calls == ["verify"] and website.sleeps == []
    _assert_never_connected(website, outcome)


def test_retry_runs_only_for_a_website_profile_gcp_snp_connection():
    detail = _vtpm_quote_404_detail()
    calls = []

    async def verify():
        calls.append("verify")
        return _result(vtpm_detail=detail)

    # A connection without a website profile verifies exactly once.
    result = asyncio.run(auth.verify_with_vtpm_quote_retry(verify, _manifest("sev-snp")))
    assert result.passed is False and calls == ["verify"]
    # Inside a website profile, a TDX manifest has no vTPM step and is not retried either.
    token = auth._active.set({"runtime": "job"})
    try:
        calls.clear()
        asyncio.run(auth.verify_with_vtpm_quote_retry(verify, _manifest("tdx")))
        assert calls == ["verify"]
    finally:
        auth._active.reset(token)


INVALID_IDENTITIES = [
    [],
    {"expected_project_id": "p", "expected_zone": "z"},
    {**IDENTITY, "unexpected": "x"},
    {**IDENTITY, "expected_instance_id": "1618389494578039199"},
    {**IDENTITY, "expected_instance_id": True},
    {**IDENTITY, "expected_instance_id": 0},
    {**IDENTITY, "expected_project_number": -1},
    {**IDENTITY, "expected_zone": ""},
    {**IDENTITY, "expected_instance_name": 7},
]


@pytest.mark.parametrize("value", INVALID_IDENTITIES)
def test_discovered_identity_uses_the_gcp_identity_file_rules(value, tmp_path):
    with pytest.raises(ValueError, match="invalid GCE instance identity"):
        auth.validate_gcp_identity(value)
    # The same value as a --gcp-identity file is refused by the command's own reader.
    path = tmp_path / "identity.json"
    path.write_text(json.dumps(value))
    with pytest.raises(typer.Exit):
        c._load_gcp_identity(str(path))


def test_valid_discovered_identity_matches_the_file_reader(tmp_path):
    path = tmp_path / "identity.json"
    for value in (IDENTITY, {k: IDENTITY[k] for k in c._GCP_IDENTITY_REQUIRED}):
        path.write_text(json.dumps(value))
        assert auth.validate_gcp_identity(value) == c._load_gcp_identity(str(path)) == value


def test_invalid_discovered_identity_is_refused_before_verification(website):
    website.identity = {**IDENTITY, "expected_instance_id": "not-a-number"}
    outcome = website.connect()
    assert outcome.exit_code == 1, outcome.output
    assert "invalid GCE instance identity" in outcome.output
    assert website.calls == []
    _assert_never_connected(website, outcome)


def test_identity_is_refused_by_a_command_without_an_identity_check():
    with pytest.raises(ValueError, match="cannot check the GCE instance identity"):
        with auth._gcp_identity_argument({}, {"vm_id": None}, dict(IDENTITY)):
            pass


def test_receipt_mode_keeps_the_intent_identity(tmp_path):
    arguments = {"receipt": "receipt.json", "gcp_identity": None}
    with auth._gcp_identity_argument(arguments, {"gcp_identity": None}, dict(IDENTITY)):
        assert arguments["gcp_identity"] is None
    arguments = {"gcp_identity": None}
    with auth._gcp_identity_argument(arguments, {"gcp_identity": None}, dict(IDENTITY)):
        written = Path(arguments["gcp_identity"])
        assert written.stat().st_mode & 0o777 == 0o600
        assert c._load_gcp_identity(str(written)) == IDENTITY
    assert not written.exists()


def test_job_ssh_profile_applies_the_same_identity(website, monkeypatch):
    """`chutes ssh --profile` shares the connect flow: the discovered identity reaches the
    verifier, and an absent one is refused before any provisioning or SSH."""
    from chutes.cli import app

    host_key = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        )
        .decode()
    )

    def provision(*args, **kwargs):
        website.calls.append("provision")
        return [{"public_key": host_key, "type": "ssh-ed25519", "fingerprint": "fp"}]

    def ssh(argv):
        website.calls.append("ssh")
        return SimpleNamespace(returncode=0)

    website.ssh_port = 2202
    monkeypatch.setattr(c, "_provision_and_get_host_keys", provision)
    monkeypatch.setattr(c.subprocess, "run", ssh)

    def run():
        return CliRunner().invoke(app, ["ssh", "--job", "job1", "--profile", "vms"])

    outcome = run()
    assert outcome.exit_code == 0, outcome.output
    assert website.calls == ["verify", "provision", "tunnel", "ssh"]
    assert website.verify_kwargs[0]["expected_gcp_identity"] == IDENTITY
    website.calls.clear()
    website.identity = None
    outcome = run()
    assert outcome.exit_code == 1, outcome.output
    assert "a GCP SEV-SNP manifest requires --gcp-identity FILE" in outcome.output
    assert website.calls == []
