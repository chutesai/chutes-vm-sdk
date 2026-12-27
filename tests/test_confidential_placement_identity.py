"""Receipt mode binds the verified statement to the placement: before any host key is pinned its
placement identity must agree key-wise with discovery's and the provisioning token's, and every
placement payload the guest returns must name it.
"""

import copy
from types import SimpleNamespace

import httpx
import jwt
import pytest
import typer
from typer.testing import CliRunner

from chutes import config
from chutes.entrypoint import confidential, receipt_verification
from chutes.util.placement_identity import (
    GENERATION_KEY_SETS,
    identity_mismatches,
    project_statement_identity,
)
from runtime_statement_support import (  # noqa: F401 - the "attest" fixture
    WG_SERVER_KEY,
    Site,
    attest_fixture,
)

API = "https://api.example"
# The real client, captured once: every Harness wraps this, never an earlier Harness's wrapper.
REAL_CLIENT = httpx.Client
# Captured at import, before any Harness replaces the module attribute with its stub.
REAL_VERIFY_WITH_RECEIPT = receipt_verification.verify_with_receipt
HOST_KEYS = [{"type": "ssh-ed25519", "public_key": "ssh-ed25519 AAAAPinnedHostKey"}]


def _identity(config_id="cfg-A", instance_id="inst-A", placement_generation=1, **generation):
    return {
        "schema": "chutes.cpu-placement.v1",
        "server_id": "srv-1",
        "config_id": config_id,
        "instance_id": instance_id,
        "deployment_model": "model-a",
        "cert_spki_sha256": "a" * 64,
        "serving_spki_sha256": "b" * 64,
        "generation": {
            "enrollment_generation": 1,
            "placement_generation": placement_generation,
            "boot_generation": 1,
            "workload_process_incarnation": f"workload-{config_id}",
            **generation,
        },
    }


def _token(config_id="cfg-A", placement_generation=1, **claims):
    body = {
        "scope": "workload_owner",
        "server_id": "srv-1",
        "config_id": config_id,
        "enrollment_generation": 1,
        "placement_generation": placement_generation,
        **claims,
    }
    return jwt.encode(body, "placement-synthetic-key-not-a-secret", algorithm="HS256")


def _status(config_id="cfg-A", placement_generation=1, **extra):
    return {
        "provisioned": True,
        "allow_reprovision": False,
        "server_id": "srv-1",
        "ssh_host_keys": HOST_KEYS,
        "wireguard": None,
        "placed_config_id": config_id,
        "enrollment_generation": 1,
        "placement_generation": placement_generation,
        "placement_binding": None,
        **extra,
    }


def _discovery(**overrides):
    body = {
        "server_id": "srv-1",
        "compute_type": "cpu",
        "host": "203.0.113.10",
        "attest_port": 8443,
        "provision_port": 8444,
        "ssh_port": 2202,
        "wg_port": 51820,
        "provision_token": _token(),
        "placement_binding": None,
        "instance_id": "inst-A",
        "cert_spki_sha256": "a" * 64,
        "serving_port": 30443,
        "serving_spki_sha256": "b" * 64,
        "placement_identity": _identity(),
    }
    body.update(overrides)
    return body


def _result(identity=None, *, serving_tls=True, gpu_binding=None):
    checks = [SimpleNamespace(name="serving_tls", passed=True, detail="")] if serving_tls else []
    return SimpleNamespace(
        passed=True,
        checks=checks,
        gpu_placement_binding=gpu_binding,
        pinned_cert_pem="PINNED-PEM",
        pinned_cert_pubkey_sha256="a" * 64,
        placement_identity=_identity() if identity is None else identity,
        quote=None,
    )


class Harness:
    """The CLI with discovery, the verifier and the guest stubbed; records every step."""

    def __init__(self, monkeypatch, tmp_path, *, discovery=None, result=None, guest=None):
        self.discovery = _discovery() if discovery is None else discovery
        self.result = _result() if result is None else result
        self.verify_calls = []
        self.pinned = []
        self.requests = []
        self.guest = guest or self.default_guest
        monkeypatch.setattr(
            config,
            "get_config",
            lambda: SimpleNamespace(generic=SimpleNamespace(api_base_url=API)),
        )
        monkeypatch.setattr(confidential, "_discover_instance", lambda _instance: self.discovery)

        def pinned_ssl_context(pem):
            self.pinned.append(pem)
            return object()

        monkeypatch.setattr(
            confidential,
            "_require_verifier",
            lambda: (None, None, pinned_ssl_context, None, None),
        )

        def verify_with_receipt(*args, **kwargs):
            self.verify_calls.append(kwargs)
            return self.result

        monkeypatch.setattr(receipt_verification, "verify_with_receipt", verify_with_receipt)
        monkeypatch.setattr(confidential, "_render_verification", lambda *args: None)
        monkeypatch.setattr(confidential, "_wg_genkey", lambda: ("client-priv", "client-pub"))
        monkeypatch.setattr(confidential, "_wg_conf_dir", lambda: tmp_path)
        monkeypatch.setattr(confidential, "_wgquick", lambda *args: 0)
        monkeypatch.setattr(confidential, "wgquick_look", lambda *args: False)
        monkeypatch.setattr(
            confidential, "_read_user_pubkey", lambda identity: ("ssh-ed25519 OWNER", None)
        )
        monkeypatch.setattr(
            confidential.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=0)
        )
        def guest_client(*args, **kwargs):
            kwargs.pop("verify", None)
            return REAL_CLIENT(transport=httpx.MockTransport(self._handle), **kwargs)

        monkeypatch.setattr(httpx, "Client", guest_client)

    def _handle(self, request):
        self.requests.append((request.method, request.url.path))
        return self.guest(request)

    @staticmethod
    def default_guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=_status())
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
            return httpx.Response(200, json=_status())
        return httpx.Response(404, json={"detail": "not found"})

    def run(self, name, *extra):
        function = {"ssh": confidential.instance_ssh, "connect": confidential.instance_connect}[name]
        app = typer.Typer()
        app.callback()(lambda: None)
        app.command(name=name)(function)
        args = [
            name,
            *(["srv-1"] if "--host" not in extra else []),
            "--receipt",
            "r.json",
            "--intent",
            "i.json",
            "--receipt-key",
            "r.pub",
            "--provenance-key",
            "p.pub",
            *extra,
        ]
        return CliRunner().invoke(app, args)


def unchecked_wg_answer(monkeypatch):
    """Pass the guest's /wg/peer answer through without ``_wg_peer_answer``: the tests of the
    console's and the ssh hint's own quoting feed them overlay addresses and keys that the answer
    check refuses (test_connect_wireguard_answer)."""

    def unchecked(wg, wg_port):
        answer = {name: wg[name] for name in confidential.WG_ANSWER_FIELDS}
        return {**answer, "listen_port": wg_port or wg["listen_port"]}

    monkeypatch.setattr(confidential, "_wg_peer_answer", unchecked)


def test_a_receipt_with_b_token_same_key_is_refused(monkeypatch, tmp_path):
    """Placement A's verified statement with placement B's token and status under the same pinned
    agent key: refused (exit 1) before any host key is pinned."""
    b_guest = lambda request: httpx.Response(  # noqa: E731
        200, json=_status(config_id="cfg-B", placement_generation=2)
    )
    for discovered_identity in (_identity(), _identity(config_id="cfg-B", placement_generation=2)):
        harness = Harness(
            monkeypatch,
            tmp_path,
            discovery=_discovery(
                provision_token=_token(config_id="cfg-B", placement_generation=2),
                placement_identity=discovered_identity,
            ),
            guest=b_guest,
        )
        result = harness.run("connect")
        assert result.exit_code == 10, result.output
        assert harness.pinned == [] and harness.requests == []


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_status_placement_must_match_verified_identity(monkeypatch, tmp_path, name):
    """A guest status naming another config or placement generation than the verified
    statement is refused with exit 1, and no /provision or /wg/peer request follows."""
    for status in (_status(config_id="cfg-B"), _status(placement_generation=2)):
        harness = Harness(
            monkeypatch,
            tmp_path,
            guest=lambda request, status=status: httpx.Response(200, json=status),
        )
        result = harness.run(name)
        assert result.exit_code == 10, result.output
        assert harness.pinned == ["PINNED-PEM"]
        assert harness.requests == [("GET", "/provision/status")]


def test_wg_peer_is_preceded_by_a_fail_closed_status_compare(monkeypatch, tmp_path):
    """connect: /wg/peer is POSTed only after a successful tokened status read naming the verified
    placement; a failing read (503) or a mismatching one never registers the peer."""
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run("connect")
    assert result.exit_code == 0, result.output
    assert harness.requests[:2] == [("GET", "/provision/status"), ("POST", "/wg/peer")]

    def failing(request):
        if request.url.path == "/provision/status":
            return httpx.Response(503, json={"detail": "not ready"})
        return Harness.default_guest(request)

    harness = Harness(monkeypatch, tmp_path, guest=failing)
    result = harness.run("connect")
    assert result.exit_code == 1, result.output
    assert ("POST", "/wg/peer") not in harness.requests

    def other_placement(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=_status(config_id="cfg-B"))
        return Harness.default_guest(request)

    harness = Harness(monkeypatch, tmp_path, guest=other_placement)
    result = harness.run("connect")
    assert result.exit_code == 10, result.output
    assert ("POST", "/wg/peer") not in harness.requests


def test_extra_statement_generation_keys_do_not_fail_the_compare(monkeypatch, tmp_path):
    """The statement always carries process_incarnation and launch_reservation_id; generation keys
    only the verified identity carries are ignored (the relay's rule), while dict equality would
    refuse every legitimate placement."""
    verified = _identity(process_incarnation="proc-A", launch_reservation_id="res-A")
    published = _identity()
    assert published != verified
    assert identity_mismatches(published, verified) == []
    harness = Harness(monkeypatch, tmp_path, result=_result(verified))
    result = harness.run("connect")
    assert result.exit_code == 0, result.output
    assert harness.pinned == ["PINNED-PEM"]


def test_published_identity_missing_keys_fails_the_compare(monkeypatch, tmp_path):
    """A published identity without a required top-level key, reduced to {schema}, or whose
    generation key set is none of the three per-model sets never agrees; exit 1 before host keys.
    Nor does one whose key set belongs to another deployment model (the ``model_a`` set, an
    enrolled machine's, on a ``model-b`` statement)."""
    lease = {
        **_identity(),
        "deployment_model": "model-b",
        "generation": {
            "lease_id": "lease-1",
            "lease_generation": 2,
            "boot_generation": 1,
            "process_incarnation": "proc-1",
            "workload_process_incarnation": "workload-1",
        },
    }
    verified_lease = copy.deepcopy(lease)
    verified_lease["generation"]["launch_reservation_id"] = "lease-1"
    assert frozenset(lease["generation"]) == GENERATION_KEY_SETS["lease"]
    assert identity_mismatches(lease, verified_lease) == []
    without_instance = {key: value for key, value in _identity().items() if key != "instance_id"}
    lease_without_generation = copy.deepcopy(lease)
    del lease_without_generation["generation"]["lease_generation"]
    # A ``model-b`` statement also carries the agent's enrollment and the launch's placement
    # generation (both 1), so a published identity with the ``model_a`` key set would agree
    # value-wise; the key set must be the one of its deployment_model.
    verified_reservation = {
        **_identity(),
        "deployment_model": "model-b",
        "generation": {
            "launch_reservation_id": "res-1",
            "boot_generation": 3,
            "process_incarnation": "proc-1",
            "workload_process_incarnation": "workload-1",
            "enrollment_generation": 1,
            "placement_generation": 1,
        },
    }
    reservation = copy.deepcopy(verified_reservation)
    reservation["generation"] = {
        key: verified_reservation["generation"][key] for key in GENERATION_KEY_SETS["reservation"]
    }
    model_a_set_on_model_b = copy.deepcopy(verified_reservation)
    model_a_set_on_model_b["generation"] = {
        key: verified_reservation["generation"][key] for key in GENERATION_KEY_SETS["model_a"]
    }
    assert identity_mismatches(reservation, verified_reservation) == []
    assert identity_mismatches(model_a_set_on_model_b, verified_reservation) == [
        "generation (key set)"
    ]
    # A deployment_model that is not a string names no key set: a mismatch, never a TypeError
    # from the unhashable lookup.
    unhashable_models = []
    for model in ([], {}, ["model-b"], {"model-b": 1}):
        published = copy.deepcopy(lease)
        published["deployment_model"] = model
        assert identity_mismatches(published, verified_lease) == [
            "deployment_model",
            "generation (key set)",
        ]
        unhashable_models.append((published, verified_lease))
    cases = [
        (without_instance, _identity()),
        ({"schema": "chutes.cpu-placement.v1"}, _identity()),
        (lease_without_generation, verified_lease),
        (model_a_set_on_model_b, verified_reservation),
        *unhashable_models,
    ]
    for published, verified in cases:
        assert identity_mismatches(published, verified)
        harness = Harness(
            monkeypatch,
            tmp_path,
            discovery=_discovery(placement_identity=published),
            result=_result(verified),
        )
        result = harness.run("connect")
        assert result.exit_code == 10, result.output
        # A decided exit 1, not an unhandled exception.
        assert isinstance(result.exception, SystemExit), result.exception
        assert harness.pinned == [] and harness.requests == []
    # Strict values: a boolean never stands in for a generation counter.
    tampered = _identity()
    tampered["generation"]["boot_generation"] = True
    assert identity_mismatches(tampered, _identity()) == ["generation.boot_generation"]


def test_intent_config_id_is_injected_from_discovery(monkeypatch, tmp_path):
    """Discovery's config_id/instance_id reach verify_with_receipt and fill the intent's unset
    fields; an explicit, different intent value exits 2 before any connection."""
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run("connect")
    assert result.exit_code == 0, result.output
    (call,) = harness.verify_calls
    assert call["discovered_placement"] == {"config_id": "cfg-A", "instance_id": "inst-A"}

    from pydantic import BaseModel

    class Intent(BaseModel):
        receipt_ids: list
        config_id: str | None = None
        instance_id: str | None = None

    inject = receipt_verification.inject_discovered_placement
    filled = inject(Intent(receipt_ids=["r"]), {"config_id": "cfg-A", "instance_id": "inst-A"})
    assert (filled.config_id, filled.instance_id) == ("cfg-A", "inst-A")
    kept = Intent(receipt_ids=["r"], config_id="cfg-A")
    assert inject(kept, {"config_id": "cfg-A", "instance_id": None}) == kept
    with pytest.raises(ValueError, match="config_id"):
        inject(Intent(receipt_ids=["r"], config_id="cfg-Z"), {"config_id": "cfg-A"})

    def conflicting(*args, **kwargs):
        inject(Intent(receipt_ids=["r"], instance_id="inst-Z"), kwargs["discovered_placement"])

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", conflicting)
    harness.requests.clear()
    result = harness.run("connect")
    assert result.exit_code == 1, result.output
    assert harness.requests == []


def test_missing_placement_identity_fails_closed(monkeypatch, tmp_path):
    """A CPU discovery body from the Chutes API without placement_identity, and a verified result
    without one, both exit 1 before host keys (discovery never publishes a null identity)."""
    unidentified = _result()
    unidentified.placement_identity = None
    for discovery, result in (
        (_discovery(placement_identity=None), _result()),
        (_discovery(), unidentified),
    ):
        harness = Harness(monkeypatch, tmp_path, discovery=discovery, result=result)
        outcome = harness.run("connect")
        assert outcome.exit_code == 10, outcome.output
        assert harness.pinned == [] and harness.requests == []


def test_receipt_mode_uses_the_discovered_relay_url(monkeypatch, tmp_path):
    """Without --evidence-url, receipt mode reads the statement through the discovered instance's
    validator relay on the configured API origin; an explicit --evidence-url is kept."""
    harness = Harness(monkeypatch, tmp_path)
    assert harness.run("connect").exit_code == 0
    assert harness.verify_calls[-1]["evidence_url"] == f"{API}/instances/inst-A/evidence"
    explicit = f"{API}/instances/inst-A/evidence?source=explicit"
    assert harness.run("connect", "--evidence-url", explicit).exit_code == 0
    assert harness.verify_calls[-1]["evidence_url"] == explicit


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_host_target_without_evidence_url_exits_2(monkeypatch, tmp_path, name):
    """A --host target has no discovered instance, so no validator relay: without --evidence-url
    receipt mode exits 2 before any verification."""
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run(name, "--host", "198.51.100.7")
    assert result.exit_code == 1, result.output
    assert harness.verify_calls == [] and harness.requests == []


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_host_target_without_provision_token_exits_2(monkeypatch, tmp_path, name):
    """In receipt mode a --host target without --provision-token exits 2 before any verification
    or guest request: the guest publishes the placement identifiers only to a token, so a
    tokenless status read could never name the verified placement."""
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run(
        name, "--host", "198.51.100.7", "--evidence-url", f"{API}/instances/inst-A/evidence"
    )
    assert result.exit_code == 1, result.output
    assert "--provision-token" in result.output
    assert harness.verify_calls == [] and harness.requests == []


def test_host_target_with_provision_token_connects_in_receipt_mode(monkeypatch, tmp_path):
    """The supported --host receipt-mode form: --evidence-url and --provision-token; the tokened
    status read names the verified placement and the connection proceeds."""
    harness = Harness(monkeypatch, tmp_path)
    result = harness.run(
        "connect",
        "--host",
        "198.51.100.7",
        "--evidence-url",
        f"{API}/instances/inst-A/evidence",
        "--provision-token",
        _token(),
    )
    assert result.exit_code == 0, result.output
    assert harness.verify_calls[-1]["evidence_url"] == f"{API}/instances/inst-A/evidence"
    assert harness.pinned == ["PINNED-PEM"]
    assert harness.requests[:2] == [("GET", "/provision/status"), ("POST", "/wg/peer")]


def test_gpu_receipt_path_keeps_the_binding_compare(monkeypatch, tmp_path):
    """A GPU discovery publishes placement_binding and no placement_identity: a matching verified
    binding proceeds to the token and status compares; a mismatching one exits 1."""
    binding = {
        "server_id": "srv-1",
        "config_id": "cfg-G",
        "lease_id": "lease-1",
        "lease_generation": 2,
        "host_boot_generation": 3,
        "process_incarnation": "proc-G",
        "cert_spki_sha256": "a" * 64,
    }
    identity = {
        **_identity(config_id="cfg-G", instance_id="inst-G"),
        "deployment_model": "model-b",
        "generation": {
            "lease_id": "lease-1",
            "lease_generation": 2,
            "boot_generation": 3,
            "process_incarnation": "proc-G",
            "workload_process_incarnation": "workload-G",
            "launch_reservation_id": "lease-1",
        },
    }
    token = jwt.encode(
        {
            "scope": "workload_owner",
            "server_id": "srv-1",
            "config_id": "cfg-G",
            "placement_binding": binding,
        },
        "placement-synthetic-key-not-a-secret",
        algorithm="HS256",
    )
    discovery = _discovery(
        compute_type="gpu",
        provision_token=token,
        placement_binding=binding,
        instance_id="inst-G",
        placement_identity=None,
        cert_spki_sha256=None,
        serving_port=None,
        serving_spki_sha256=None,
    )
    gpu_status = _status(
        config_id="cfg-G",
        enrollment_generation=None,
        placement_generation=None,
        placement_binding=binding,
    )

    def guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=gpu_status)
        return Harness.default_guest(request)

    harness = Harness(
        monkeypatch,
        tmp_path,
        discovery=discovery,
        result=_result(identity, serving_tls=False, gpu_binding=binding),
        guest=guest,
    )
    result = harness.run("connect")
    assert result.exit_code == 0, result.output
    assert harness.verify_calls[-1]["serving_port"] is None
    harness = Harness(
        monkeypatch,
        tmp_path,
        discovery=discovery,
        result=_result(identity, serving_tls=False, gpu_binding={**binding, "lease_generation": 1}),
        guest=guest,
    )
    result = harness.run("connect")
    assert result.exit_code == 10, result.output
    assert harness.pinned == [] and harness.requests == []


def test_reference_projection_is_chutes_attest_rule():
    """The SDK's reference projection keeps every non-null statement generation field."""
    statement = {
        "workload": {"config_id": "cfg-A", "instance_id": "inst-A"},
        "keys": {"agent_spki_sha256": "a" * 64, "serving_spki_sha256": "b" * 64},
        "platform": {"deployment_model": "model-a"},
        "generation": {
            "enrollment_generation": 1,
            "placement_generation": 1,
            "boot_generation": 1,
            "workload_process_incarnation": "workload-cfg-A",
            "lease_id": None,
            "process_incarnation": "proc-A",
        },
    }
    projected = project_statement_identity(statement, "srv-1")
    assert projected["generation"] == {
        "boot_generation": 1,
        "enrollment_generation": 1,
        "placement_generation": 1,
        "process_incarnation": "proc-A",
        "workload_process_incarnation": "workload-cfg-A",
    }
    assert identity_mismatches(_identity(), projected) == []


# --- manifest mode binds the connection to the verified runtime statement ---


@pytest.fixture(params=["sev-snp", "tdx"])
def gcp_deploy_site(request, monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest, tee=request.param)


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_manifest_mode_a_statement_with_b_token_is_refused_before_any_guest_request(
    gcp_deploy_site, name
):
    """A's verified statement with B's token (another config, placement_generation 2) under the
    same agent key: exit 1, and the guest sees no request at all."""
    b = gcp_deploy_site.a.sibling("B", config_id="cfg-B", placement_generation=2)
    gcp_deploy_site.discovery["provision_token"] = b.token()
    result = gcp_deploy_site.run(name)
    assert result.exit_code == 10, result.output
    assert gcp_deploy_site.requests == [] and "pin" not in gcp_deploy_site.calls
    ((capture),) = gcp_deploy_site.captures
    assert {row["row"] for row in capture["rows"] if row["status"] == "fail"} == {
        "token_placement"
    }
    assert "Verified" not in result.output


@pytest.mark.parametrize("name", ["ssh", "connect"])
def test_manifest_mode_status_must_name_the_verified_placement(gcp_deploy_site, name):
    """A tokened status naming cfg-B or placement_generation 2: exit 1 after GET /provision/status
    only (no /provision, no /wg/peer), with the client's placement-mismatch text."""
    for other in (
        gcp_deploy_site.a.sibling("B", config_id="cfg-B"),
        gcp_deploy_site.a.sibling("generation-2", placement_generation=2),
    ):
        gcp_deploy_site.status = other
        gcp_deploy_site.requests.clear()
        result = gcp_deploy_site.run(name)
        assert result.exit_code == 10, result.output
        assert gcp_deploy_site.requests == [("GET", "/provision/status")]
        assert confidential.PLACEMENT_MISMATCH in " ".join(result.output.split())


def test_manifest_mode_wg_peer_follows_a_fail_closed_status_compare(gcp_deploy_site):
    """connect: /wg/peer is POSTed only after a tokened status read naming the verified placement;
    a failing (503) or mismatching read never registers the peer."""
    result = gcp_deploy_site.run("connect")
    assert result.exit_code == 0, result.output
    # The profile's key push (its own placement-checked status read), then the tunnel's.
    assert gcp_deploy_site.requests[:3] == [
        ("GET", "/provision/status"), ("GET", "/provision/status"), ("POST", "/wg/peer")
    ]

    def failing(request):
        if request.url.path == "/provision/status":
            return httpx.Response(503, json={"detail": "not ready"})
        return gcp_deploy_site.default_guest(request)

    gcp_deploy_site.guest = failing
    gcp_deploy_site.requests.clear()
    result = gcp_deploy_site.run("connect")
    assert result.exit_code == 1, result.output
    assert ("POST", "/wg/peer") not in gcp_deploy_site.requests
    gcp_deploy_site.guest = gcp_deploy_site.default_guest
    gcp_deploy_site.status = gcp_deploy_site.a.sibling("B", config_id="cfg-B")
    gcp_deploy_site.requests.clear()
    result = gcp_deploy_site.run("connect")
    assert result.exit_code == 10, result.output
    assert ("POST", "/wg/peer") not in gcp_deploy_site.requests


def test_manifest_mode_ssh_provision_answer_must_name_the_verified_placement(gcp_deploy_site):
    """ssh: the /provision answer naming another placement exits 1 (no tunnel, no ssh)."""
    other = gcp_deploy_site.a.sibling("B", config_id="cfg-B")

    def guest(request):
        if request.url.path == "/provision/status":
            return httpx.Response(200, json=gcp_deploy_site.status_body(provisioned=False))
        if request.url.path == "/provision":
            return httpx.Response(200, json=gcp_deploy_site.status_body(other))
        return gcp_deploy_site.default_guest(request)

    gcp_deploy_site.guest = guest
    result = gcp_deploy_site.run("ssh")
    assert result.exit_code == 10, result.output
    assert gcp_deploy_site.requests == [("GET", "/provision/status"), ("POST", "/provision")]
    assert confidential.PLACEMENT_MISMATCH in " ".join(result.output.split())
    # The same answer naming the verified placement provisions, tunnels and runs ssh.
    gcp_deploy_site.requests.clear()
    other_guest = guest

    def matching(request):
        if request.url.path == "/provision":
            return httpx.Response(200, json=gcp_deploy_site.status_body())
        return other_guest(request)

    gcp_deploy_site.guest = matching
    result = gcp_deploy_site.run("ssh")
    assert result.exit_code == 0, result.output
    assert gcp_deploy_site.requests[:4] == [
        ("GET", "/provision/status"),
        ("POST", "/provision"),
        ("GET", "/provision/status"),
        ("POST", "/wg/peer"),
    ]
