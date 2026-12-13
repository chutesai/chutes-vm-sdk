import importlib.util
import json
from pathlib import Path
import shlex
import sys
import types
from contextlib import asynccontextmanager
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

# Exercise the optional command without importing deployment engines or native wallet extensions.
ROOT = Path(__file__).parents[1]


@pytest.fixture
def vm(monkeypatch):
    for name, attrs in {
        "chutes.config": {"get_config": Mock()},
        "chutes.util.api": {"api_session": Mock()},
        "chutes.util.auth": {"sign_request": Mock()},
    }.items():
        module = types.ModuleType(name)
        module.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, name, module)
    spec = importlib.util.spec_from_file_location("vm_cli_test", ROOT / "chutes/entrypoint/vm.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ID = "11111111-1111-4111-8111-111111111111"


def test_launch_uses_vm_route_and_preserves_mounts(vm, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(vm, "request", lambda *args: calls.append(args) or {"state": "requested"})
    path = tmp_path / "mounts.json"
    path.write_text('[{"name":"data","kind":"persistent","size_gb":16,"mount_point":"/mnt/data"}]')
    result = CliRunner().invoke(vm.vm_app, ["launch", ID, "worker", "tdx", "4", "8192", "--mounts", str(path)])
    assert result.exit_code == 0, result.output
    method, route, payload = calls[0]
    assert (method, route) == ("POST", "/vm/workloads")
    assert payload["mounts"][0]["mount_point"] == "/mnt/data"
    assert payload["allow_external_egress"] is False


def test_discovery_never_uses_cpu_job_routes_or_assumes_ssh(vm, monkeypatch):
    request = Mock(return_value={"host": "example.test", "vm_id": ID})
    monkeypatch.setattr(vm, "request", request)
    assert vm._discover_vm(ID)["ssh_port"] is None
    request.assert_called_once_with("GET", f"/vm/workloads/{ID}/connection")


def test_missing_trust_inputs_refused_by_cli_before_discovery(vm, monkeypatch):
    request = Mock()
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, ["connect", ID])
    assert result.exit_code == 2
    request.assert_not_called()


def test_revoke_is_explicit_artifact_delete(vm, monkeypatch):
    request = Mock(return_value={})
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, ["revoke", ID, "--yes"])
    assert result.exit_code == 0
    request.assert_called_once_with("DELETE", f"/vm/artifacts/{ID}")


def test_profile_projection_does_not_import_optional_verifier(vm, monkeypatch):
    monkeypatch.setitem(sys.modules, "chutes_attest", None)
    provenance = {"schema": "chutes.vm-artifact-provenance.v1", "artifact_name": "worker",
                  "artifact_id": ID, "artifact_version": "1.0.0", "tee_type": "tdx",
                  "measurements": [{"profile_id": "4vcpu-8g", "values": {
                      "mrtd": "a" * 96, "runtime_rtmrs": {f"RTMR{i}": str(i) * 96 for i in range(4)}}}]}
    result = vm.manifest_from_vm_artifact(provenance, "4vcpu-8g")
    assert result["image"] == ID
    assert result["measurements"]["rtmr3"] == "3" * 96
    with pytest.raises(ValueError):
        vm.manifest_from_vm_artifact(provenance, "wrong")
    provenance["measurements"] *= 2
    with pytest.raises(ValueError):
        vm.manifest_from_vm_artifact(provenance, "4vcpu-8g")


def test_document_bound_checked_before_json(vm, tmp_path):
    path = tmp_path / "large.json"
    path.write_bytes(b" " * (vm.MAX_DOCUMENT + 1))
    with pytest.raises(ValueError, match="exceeds"):
        vm.read_document(path)


def test_api_artifact_envelope_projects_runtime_not_boot_rtmr3(vm):
    artifact = {"artifact_id": ID, "artifact_version": "1.0.0", "provenance": {
        "schema": "chutes.vm-artifact-provenance.v1", "artifact_name": "worker", "tee_type": "tdx"},
        "measurements": [{"profile_id": "platform-v1-4vcpu", "values": {
            "mrtd": "a" * 96, "rtmr0": "0" * 96, "rtmr1": "1" * 96, "rtmr2": "2" * 96,
            "boot_rtmr3": "b" * 96, "runtime_rtmr3": "c" * 96}}]}
    manifest = vm.manifest_from_vm_artifact(artifact, "platform-v1-4vcpu")
    assert manifest["image"] == ID
    assert manifest["image_version"] == "1.0.0"
    assert manifest["measurements"]["rtmr3"] == "c" * 96


def test_vm_intent_rejects_wrong_generation_owner_mounts(vm):
    expected = {"vm_id": ID, "artifact_id": ID, "owner_user_id": "owner",
                "launch_generation": 7, "mount_declarations_sha256": "a" * 64}
    vm.verify_vm_intent(expected, expected, ID)
    for field in expected:
        changed = dict(expected, **{field: "wrong"})
        with pytest.raises(ValueError):
            vm.verify_vm_intent(expected, changed, ID)
    with pytest.raises(ValueError):
        vm.verify_vm_intent(dict(expected, launch_generation=True), expected, ID)


@pytest.mark.parametrize("development", [False, True])
def test_platform_contracts_signs_the_exact_opt_in_query(vm, monkeypatch, development):
    path = "/vm/platform-contracts?channel=test-channel"
    args = ["platform-contracts", "--channel", "test-channel"]
    if development:
        path += "&allow_development_platform=true"
        args.append("--allow-development-platform")
    document = {"contracts": [{"qualification": {"status": "dev-static"}}]}

    async def chunks(size):
        assert size == 65536
        yield json.dumps(document).encode()

    @asynccontextmanager
    async def response():
        yield types.SimpleNamespace(
            status=200, content=types.SimpleNamespace(iter_chunked=chunks)
        )

    send = Mock(return_value=response())

    @asynccontextmanager
    async def session(_config):
        yield types.SimpleNamespace(request=send)

    signer = Mock(return_value=({"Authorization": "owner-auth"}, None))
    monkeypatch.setattr(vm, "sign_request", signer)
    monkeypatch.setattr(vm, "api_session", session)
    result = CliRunner().invoke(vm.vm_app, args)
    assert result.exit_code == 0, result.output
    signer.assert_called_once_with(payload=None, method="GET", path=path)
    send.assert_called_once_with(
        "GET", path, data=None, headers={"Authorization": "owner-auth"}
    )
    assert json.loads(result.output) == document


def test_platform_contracts_rejects_query_injection_before_auth(vm, monkeypatch):
    request = Mock()
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, [
        "platform-contracts", "--channel", "stable&allow_development_platform=true",
    ])
    assert result.exit_code == 2
    request.assert_not_called()


@pytest.mark.parametrize("development", [False, True])
@pytest.mark.parametrize("execute", [False, True])
def test_measure_forwards_explicit_development_opt_in(
    vm, monkeypatch, tmp_path, development, execute
):
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    tools = tmp_path / "tools with spaces"
    key = tmp_path / "receipt key.pub"
    args = ["measure", str(tmp_path), str(tmp_path / "contract.json"), "tdx",
            "4:8192", "--tools-dir", str(tools), "--receipt-key", str(key)]
    # The helper runs under the SDK's own interpreter (it carries `cryptography`).
    expected = [sys.executable, str(tools / "vm-artifact-measure.py"), "--tee-type", "tdx",
                "--artifact-dir", str(tmp_path), "--platform-contract",
                str(tmp_path / "contract.json"), "--shapes", "4:8192", "--receipt-key", str(key)]
    if development:
        args.append("--allow-development-platform")
        expected.append("--allow-development-platform")
    if execute:
        args.append("--execute")
        expected.append("--execute")
    result = CliRunner().invoke(vm.vm_app, args)
    assert result.exit_code == 0, result.output
    runner.assert_called_once_with(expected, check=True)
    # Without the owner's receipt key the command refuses before any helper runs.
    missing = CliRunner().invoke(vm.vm_app, [arg for arg in args if arg not in {
        "--receipt-key", str(key)}])
    assert missing.exit_code == 2
    assert "--receipt-key" in missing.output
    runner.assert_called_once()


def test_missing_measurement_helper_preserves_opt_in_in_preview(vm, monkeypatch, tmp_path):
    monkeypatch.setattr(vm.shutil, "which", lambda _: None)
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, [
        "measure", str(tmp_path), str(tmp_path / "contract.json"), "sev-snp",
        "4:8192", "--allow-development-platform", "--receipt-key", str(tmp_path / "r.pub"),
        "--provenance-key", str(tmp_path / "p.pub"),
    ])
    assert result.exit_code == 2
    argv = shlex.split(result.output)
    # The preview keeps the helper argv (no interpreter) with the verification options.
    assert argv[0] == "vm-artifact-measure.py"
    assert argv[argv.index("--receipt-key") + 1] == str(tmp_path / "r.pub")
    assert argv[argv.index("--provenance-key") + 1] == str(tmp_path / "p.pub")
    assert argv[-1] == "--allow-development-platform"
    assert "--execute" not in argv
    runner.assert_not_called()


def _measure_args(tmp_path, *options):
    return ["measure", str(tmp_path / "artifact"), str(tmp_path / "contract.json"), "tdx",
            "4:8192", "--receipt-key", str(tmp_path / "receipt.pub"), *options]


VERIFICATION_OPTIONS = {
    "--provenance-key": "provenance.pub",
    "--cosign": "./bin/cosign",
    "--l0-publisher-keys": "l0-publisher-keys.json",
    "--transparency-checkpoint": "checkpoint.json",
    "--transparency-entries": "log entries.json",
}


@pytest.mark.parametrize("given", [(), tuple(VERIFICATION_OPTIONS), ("--l0-publisher-keys",),
                                   ("--transparency-checkpoint", "--transparency-entries")])
@pytest.mark.parametrize("relax", [False, True])
@pytest.mark.parametrize("found", [True, False])
def test_measure_forwards_verification_keys(vm, monkeypatch, tmp_path, given, relax, found):
    helper = tmp_path / "tools" / "vm-artifact-measure.py"
    monkeypatch.setattr(vm.shutil, "which", lambda _: str(helper) if found else None)
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    options = []
    for option in given:
        value = VERIFICATION_OPTIONS[option]
        options += [option, value if option == "--cosign" else str(tmp_path / value)]
    if relax:
        options.append("--allow-receipt-without-transparency")
    result = CliRunner().invoke(vm.vm_app, _measure_args(tmp_path, *options, "--execute"))
    # 1:1 and only when given, directly after the receipt key and before the selectors.
    tail = ["--shapes", "4:8192", "--receipt-key", str(tmp_path / "receipt.pub"), *options,
            "--execute"]
    if found:
        assert result.exit_code == 0, result.output
        argv = runner.call_args.args[0]
        assert argv[:2] == [sys.executable, str(helper)]
        runner.assert_called_once_with(argv, check=True)
    else:
        assert result.exit_code == 2
        runner.assert_not_called()
        argv = shlex.split(result.output)
        assert argv[0] == "vm-artifact-measure.py"
    assert argv[-len(tail):] == tail
    for option in set(VERIFICATION_OPTIONS) - set(given):
        assert option not in argv
    assert ("--allow-receipt-without-transparency" in argv) is relax
    assert "--cosign" not in given or "./bin/cosign" in argv  # a cosign name/path is kept as is


@pytest.mark.parametrize("args", [
    ["measure", "a", "c.json", "tdx", "4:8192", "--tools-dir", "t"],
    ["measure", "a", "c.json", "tdx", "4:8192", "--tools-dir", "t", "--receipt-key", "r.pub",
     "--accept-receipt-envelope-v1"],
    ["measure", "a", "c.json", "tdx", "4:8192", "--tools-dir", "t", "--receipt-key", "r.pub",
     "--accept-receipt-envelope-v1", "--allow-receipt-without-transparency"],
])
def test_measure_refuses_missing_receipt_key_and_v1_envelope_option(vm, monkeypatch, args):
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, args)
    assert result.exit_code == 2
    assert ("No such option" in result.output) is ("--accept-receipt-envelope-v1" in args)
    runner.assert_not_called()


@pytest.fixture
def vm_ssh(vm, monkeypatch):
    from chutes.entrypoint import confidential

    target = {"host": "203.0.113.10", "provision_port": 8444,
              "token": "owner-token", "wg_port": 51820, "ssh_port": 22}
    context = object()
    verified = Mock(return_value=(target, context))
    read_key = Mock(return_value=("ssh-ed25519 owner-key", "/owner/id_ed25519"))
    provision = Mock(return_value=[{"public_key": "ssh-ed25519 pinned-host-key"}])
    tunnel = Mock(return_value={"overlay_server_ip": "10.77.0.1"})
    monkeypatch.setattr(vm, "_verified", verified)
    monkeypatch.setattr(confidential, "_read_user_pubkey", read_key)
    monkeypatch.setattr(confidential, "_provision_and_get_host_keys", provision)
    monkeypatch.setattr(confidential, "_establish_wg_tunnel", tunnel)
    args = ["ssh", ID, "--manifest", "manifest.json", "--manifest-signature", "manifest.sig",
            "--manifest-key", "owner.pub", "--intent", "intent.json"]
    return types.SimpleNamespace(
        args=args, target=target, context=context, verified=verified,
        read_key=read_key, provision=provision, tunnel=tunnel,
    )


@pytest.mark.parametrize("override", [None, "custom-owner"])
@pytest.mark.parametrize("port", [22, 2222])
def test_vm_ssh_user_and_attested_host_key_pinning(vm, vm_ssh, monkeypatch, override, port):
    vm_ssh.target["ssh_port"] = port
    known_hosts = []

    def ssh(argv, *, check):
        assert check is False
        options = dict(arg.split("=", 1) for arg in argv if "=" in arg)
        assert options["StrictHostKeyChecking"] == "yes"
        assert options["GlobalKnownHostsFile"] == "/dev/null"
        assert options["IdentitiesOnly"] == "yes"
        path = Path(options["UserKnownHostsFile"])
        known_hosts.append(path)
        host = "10.77.0.1" if port == 22 else f"[10.77.0.1]:{port}"
        assert path.read_text() == f"{host} ssh-ed25519 pinned-host-key\n"
        assert argv[argv.index("-p") + 1] == str(port)
        assert argv[argv.index("-i") + 1] == "/owner/id_ed25519"
        assert argv[-1] == f"{override or 'chutes-vm-app'}@10.77.0.1"
        return types.SimpleNamespace(returncode=7)

    monkeypatch.setattr(vm.subprocess, "run", ssh)
    args = vm_ssh.args + (["--ssh-user", override] if override else [])
    result = CliRunner().invoke(vm.vm_app, args)
    assert result.exit_code == 7, result.output
    vm_ssh.verified.assert_called_once_with(
        ID, Path("manifest.json"), Path("manifest.sig"), Path("owner.pub"), 30,
        Path("intent.json"),
    )
    vm_ssh.provision.assert_called_once_with(
        vm_ssh.context, "203.0.113.10", 8444, "owner-token", "ssh-ed25519 owner-key",
    )
    assert len(known_hosts) == 1 and not known_hosts[0].exists()


@pytest.mark.parametrize("keys", [[], [{"public_key": "ssh-ed25519 key\nforged-host"}]])
def test_vm_ssh_refuses_missing_or_malformed_host_keys(vm, vm_ssh, monkeypatch, keys):
    vm_ssh.provision.return_value = keys
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, vm_ssh.args)
    assert result.exit_code == 2
    assert "refusing unpinned SSH" in result.output
    vm_ssh.tunnel.assert_not_called()
    runner.assert_not_called()


def test_vm_ssh_requires_an_advertised_ssh_endpoint(vm, vm_ssh, monkeypatch):
    vm_ssh.target["ssh_port"] = None
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, vm_ssh.args)
    assert result.exit_code == 2
    assert "no owner SSH" in result.output
    vm_ssh.provision.assert_not_called()
    vm_ssh.tunnel.assert_not_called()
    runner.assert_not_called()


@pytest.fixture
def profile_vm_ssh(vm_ssh, monkeypatch, tmp_path):
    from contextlib import contextmanager
    from chutes.entrypoint import website_auth

    @contextmanager
    def references(profile, runtime, identifier, trust_file=None, explicit=False,
                   trust_file_v1=False):
        assert (profile, runtime, identifier) == ("vms", "vm", ID)
        yield {"manifest": Path("catalog.json"), "manifest_signature": Path("catalog.sig"),
               "manifest_key": Path("publisher.pem"), "intent": Path("intent.json")}, {}

    monkeypatch.setattr(website_auth, "connection_references", references)
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
    vm_ssh.args = ["ssh", ID, "--profile", "vms"]
    vm_ssh.profile_dir = tmp_path / "profiles"
    return vm_ssh


def test_profile_vm_ssh_uses_pinned_host_key_and_dedicated_identity(vm, profile_vm_ssh, monkeypatch):
    state = profile_vm_ssh
    state.target["ssh_port"] = 2202
    known_hosts = []

    def ssh(argv, *, check):
        options = dict(arg.split("=", 1) for arg in argv if "=" in arg)
        assert options["StrictHostKeyChecking"] == "yes"
        assert options["GlobalKnownHostsFile"] == "/dev/null"
        assert options["IdentitiesOnly"] == "yes"
        path = Path(options["UserKnownHostsFile"])
        known_hosts.append(path)
        assert path.read_text() == "[10.77.0.1]:2202 ssh-ed25519 pinned-host-key\n"
        identity = Path(argv[argv.index("-i") + 1])
        assert identity == state.profile_dir / "vms.ssh-ed25519"
        assert identity.stat().st_mode & 0o777 == 0o600
        assert argv[-1] == "chutes-vm-app@10.77.0.1"
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(vm.subprocess, "run", ssh)
    result = CliRunner().invoke(vm.vm_app, state.args)
    assert result.exit_code == 0, result.output
    assert "Environment: vms" in result.output
    assert "PRIVATE KEY" not in result.output and "owner-token" not in result.output
    state.read_key.assert_not_called()
    state.verified.assert_called_once_with(
        ID, Path("catalog.json"), Path("catalog.sig"), Path("publisher.pem"), 30, Path("intent.json")
    )
    assert state.provision.call_args.args[-1].startswith("ssh-ed25519 ")
    assert len(known_hosts) == 1 and not known_hosts[0].exists()


@pytest.mark.parametrize("failure", ["attestation", "no-ssh", "host-key"])
def test_profile_vm_ssh_never_opens_unverified_shell(vm, profile_vm_ssh, monkeypatch, failure):
    state = profile_vm_ssh
    if failure == "attestation":
        state.verified.side_effect = ValueError("attestation failed")
    elif failure == "no-ssh":
        state.target["ssh_port"] = None
    else:
        state.provision.return_value = []
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, state.args)
    # A refused attestation (a ValueError of the verifier stub) is 1; the SSH refusals are usage (2).
    assert result.exit_code == (1 if failure == "attestation" else 2), result.output
    runner.assert_not_called()
    state.tunnel.assert_not_called()
    if failure != "host-key":
        state.provision.assert_not_called()
        assert not state.profile_dir.exists()


def test_profile_vm_ssh_explicit_identity_keeps_owner_choice(vm, profile_vm_ssh, monkeypatch):
    state = profile_vm_ssh
    monkeypatch.setattr(vm.subprocess, "run", Mock(return_value=types.SimpleNamespace(returncode=0)))
    result = CliRunner().invoke(vm.vm_app, state.args + ["--identity", "/chosen/key"])
    assert result.exit_code == 0, result.output
    state.read_key.assert_called_once_with("/chosen/key")
    assert not state.profile_dir.exists()


@pytest.fixture
def owner_vm_connection(vm, monkeypatch, tmp_path):
    """Keep the VM -> discovery -> binding -> verifier path real."""
    import httpx
    import jwt
    from chutes.entrypoint import confidential

    reservation = "22222222-2222-4222-8222-222222222222"
    binding = {"schema": "chutes.vm-placement.v1", "server_id": "vm-" + ID,
               "config_id": reservation, "reservation_id": reservation, "vm_id": ID,
               "launch_generation": 7, "cert_spki_sha256": "a" * 64}
    intent = {"vm_id": ID, "artifact_id": ID, "owner_user_id": "owner",
              "launch_generation": 7, "mount_declarations_sha256": "b" * 64}
    path = tmp_path / "intent.json"
    path.write_text(json.dumps(intent))
    # The SDK reads the manifest file once and verifies a private copy.
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text("{}")
    state = types.SimpleNamespace(
        discovery={"host": "203.0.113.10", "compute_type": "cpu"},
        observed=dict(intent), path=path, calls=[], manifest_gpu=None,
        verified_gpu_binding=None, context=object(),
    )

    def set_binding(value):
        state.discovery["placement_binding"] = value
        state.discovery["provision_token"] = jwt.encode(
            {"placement_binding": value}, "untrusted-test-key", algorithm="HS256"
        )

    state.set_binding = set_binding
    set_binding(binding)
    request = Mock(side_effect=lambda *_args: dict(state.discovery))
    monkeypatch.setattr(vm, "request", request)
    state.request = request

    class Manifest:
        @classmethod
        def load(cls, _path):
            return types.SimpleNamespace(gpu=state.manifest_gpu)

    async def attest(**kwargs):
        state.calls.append("attest")
        state.attest_kwargs = kwargs
        return types.SimpleNamespace(
            passed=True, checks=[], tee_type="tdx", pinned_cert_pem="attested-certificate",
            gpu_placement_binding=state.verified_gpu_binding,
        )

    def signature(*_args):
        state.calls.append("signature")

    def pin(cert):
        assert cert == "attested-certificate"
        return state.context

    monkeypatch.setattr(confidential, "_require_verifier",
                        lambda: (attest, Manifest, pin, signature, None))
    monkeypatch.setattr(confidential, "_render_verification", lambda *_args: None)
    client = httpx.Client

    def identity(request):
        assert request.method == "GET"
        assert str(request.url) == "https://203.0.113.10:8443/vm/identity"
        # Every owner VM (CPU and GPU): the discovery token as Bearer, after verification.
        assert request.headers["authorization"] == (
            "Bearer " + state.discovery["provision_token"]
        )
        state.calls.append("identity")
        return httpx.Response(200, json=state.observed)

    def pinned_client(*, verify, **kwargs):
        assert verify is state.context
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return client(transport=httpx.MockTransport(identity), **kwargs)

    monkeypatch.setattr(httpx, "Client", pinned_client)
    state.verify = lambda: vm._verified(
        ID, manifest_file, Path("manifest.sig"), Path("owner.pub"), 30, path
    )
    return state


def test_vm_verified_accepts_real_vm_binding_before_pinned_identity(owner_vm_connection):
    state = owner_vm_connection
    target, context = state.verify()
    state.request.assert_called_once_with("GET", f"/vm/workloads/{ID}/connection")
    assert target["compute_type"] == "cpu"
    assert target["placement_binding"] == state.discovery["placement_binding"]
    assert context is state.context
    assert state.calls == ["signature", "attest", "identity"]


def test_vm_verified_rejects_token_discovery_disagreement(owner_vm_connection):
    import typer
    state = owner_vm_connection
    state.discovery["placement_binding"] = dict(
        state.discovery["placement_binding"], launch_generation=8
    )
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 1
    assert state.calls == []


def test_vm_verified_rejects_stale_token_generation_against_owner_intent(owner_vm_connection):
    state = owner_vm_connection
    state.set_binding(dict(state.discovery["placement_binding"], launch_generation=6))
    with pytest.raises(ValueError, match="provisioning target differs"):
        state.verify()
    assert state.calls == []


@pytest.mark.parametrize("changed", [
    {"launch_generation": 6}, {"owner_user_id": "other-owner"},
    {"artifact_id": "22222222-2222-4222-8222-222222222222"},
    {"mount_declarations_sha256": "c" * 64},
])
def test_vm_verified_rejects_changed_attested_identity(owner_vm_connection, changed):
    state = owner_vm_connection
    state.observed.update(changed)
    with pytest.raises(ValueError, match="attested VM does not match"):
        state.verify()
    assert state.calls == ["signature", "attest", "identity"]


@pytest.mark.parametrize("changed", [
    {"schema": "chutes.vm-placement.v2"}, {"extra": "not-admitted"},
    {"launch_generation": True}, {"launch_generation": 0},
    {"vm_id": "not-a-uuid"}, {"cert_spki_sha256": "bad"},
    {"config_id": ID}, {"server_id": ""},
])
def test_vm_verified_rejects_unknown_or_malformed_bindings(owner_vm_connection, changed):
    import typer
    state = owner_vm_connection
    state.set_binding(dict(state.discovery["placement_binding"], **changed))
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 1
    assert state.calls == []


def test_vm_binding_cannot_downgrade_discovered_gpu(owner_vm_connection):
    import typer
    state = owner_vm_connection
    state.discovery["compute_type"] = "gpu"
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 1
    assert state.calls == []


@pytest.mark.parametrize("compute_type", [None, "cpu", "gpu"])
def test_vm_path_keeps_gpu_manifest_requirement(owner_vm_connection, compute_type):
    import typer
    state = owner_vm_connection
    state.set_binding(dict(server_id="s", config_id="c", lease_id="l", lease_generation=1,
                           host_boot_generation=1, process_incarnation="p", cert_spki_sha256="a" * 64))
    state.discovery["compute_type"] = compute_type
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 1
    assert "attest" not in state.calls
    assert "identity" not in state.calls


def test_vm_path_keeps_verified_gpu_placement_requirement(owner_vm_connection):
    import typer
    state = owner_vm_connection
    state.set_binding(dict(server_id="s", config_id="c", lease_id="l", lease_generation=1,
                           host_boot_generation=1, process_incarnation="p", cert_spki_sha256="a" * 64))
    state.discovery["compute_type"] = "gpu"
    state.manifest_gpu = object()
    state.verified_gpu_binding = dict(state.discovery["placement_binding"], lease_generation=2)
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 10
    assert state.calls == ["signature", "attest"]


def test_gpu_launch_selects_exact_profile_and_shape(vm, monkeypatch):
    request = Mock(return_value={"state": "requested"})
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, [
        "launch", ID, "gpu-owner", "tdx", "14", "114688", "--scratch-gb", "40",
        "--compute-type", "gpu", "--gpu-profile-id", "pro6000-one",
        "--gpu-shape-id", "1gpu-n1",
    ])
    assert result.exit_code == 0, result.output
    payload = request.call_args.args[2]
    assert {key: payload[key] for key in ("compute_type", "gpu_profile_id", "gpu_shape_id")} == {
        "compute_type": "gpu", "gpu_profile_id": "pro6000-one", "gpu_shape_id": "1gpu-n1",
    }
    assert payload["vcpus"] == 14 and payload["scratch_gb"] == 40
    assert payload["allow_external_egress"] is False


@pytest.mark.parametrize("tee,options", [
    ("tdx", ["--compute-type", "gpu"]),
    ("sev-snp", ["--compute-type", "gpu", "--gpu-profile-id", "p", "--gpu-shape-id", "s"]),
    ("tdx", ["--gpu-profile-id", "p", "--gpu-shape-id", "s"]),
    ("tdx", ["--compute-type", "gpu", "--gpu-profile-id", "p", "--gpu-shape-id", "s/other"]),
])
def test_invalid_gpu_selection_never_submits_launch(vm, monkeypatch, tee, options):
    request = Mock()
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, ["launch", ID, "gpu", tee, "14", "114688", *options])
    assert result.exit_code == 2
    request.assert_not_called()


def test_gpu_platform_contract_query_and_measurement_selectors(vm, monkeypatch, tmp_path):
    request = Mock(return_value={})
    monkeypatch.setattr(vm, "request", request)
    result = CliRunner().invoke(vm.vm_app, [
        "platform-contracts", "--channel", "test-channel", "--compute-type", "gpu",
        "--allow-development-platform",
    ])
    assert result.exit_code == 0, result.output
    request.assert_called_once_with("GET", "/vm/platform-contracts?channel=test-channel&compute_type=gpu&allow_development_platform=true")
    runner = Mock()
    monkeypatch.setattr(vm.subprocess, "run", runner)
    result = CliRunner().invoke(vm.vm_app, [
        "measure", str(tmp_path), str(tmp_path / "contract.json"), "tdx", "14:114688",
        "--tools-dir", str(tmp_path), "--compute-type", "gpu", "--gpu-profile-id", "p",
        "--gpu-shape-id", "1gpu-n1", "--allow-development-platform", "--execute",
        "--receipt-key", str(tmp_path / "receipt.pub"),
    ])
    assert result.exit_code == 0, result.output
    argv = runner.call_args.args[0]
    assert argv[-8:] == ["--compute-type", "gpu", "--gpu-profile-id", "p", "--gpu-shape-id",
                        "1gpu-n1", "--allow-development-platform", "--execute"]


def test_gpu_manifest_keeps_exact_signed_policy_and_unambiguous_profile(vm):
    gpu = {"count": 1, "identifiers": ["pro_6000"], "profile_id": "pro6000-one",
           "profile_contract_sha256": "d" * 64, "shape_id": "1gpu-n1",
           "guest_pci_slots": ["0000:80:00.0"], "management_mode": "platform", "trust_mode": "td-native"}
    selector = vm._gpu_artifact_selector(gpu["profile_id"], gpu["shape_id"])
    assert selector != vm._gpu_artifact_selector("another-profile", gpu["shape_id"])
    row = {"profile_id": selector, "gpu": gpu, "values": {
        "mrtd": "a" * 96, "runtime_rtmrs": {f"RTMR{i}": str(i) * 96 for i in range(4)}}}
    artifact = {"artifact_id": ID, "artifact_version": "1.0.0", "provenance": {
        "schema": "chutes.vm-artifact-provenance.v2", "version": 2, "compute_type": "gpu",
        "artifact_name": "gpu-owner", "tee_type": "tdx"}, "measurements": [row]}
    assert vm.manifest_from_vm_artifact(artifact, selector)["gpu"] == gpu
    row["profile_id"] = gpu["shape_id"]
    with pytest.raises(ValueError, match="exact platform-managed GPU"):
        vm.manifest_from_vm_artifact(artifact, gpu["shape_id"])
    row["profile_id"] = selector
    del row["gpu"]
    with pytest.raises(ValueError, match="exact platform-managed GPU"):
        vm.manifest_from_vm_artifact(artifact, selector)


@pytest.fixture
def gpu_owner_connection(owner_vm_connection):
    state = owner_vm_connection
    binding = {"schema": "chutes.vm-placement.v2", "compute_type": "gpu", "server_id": "gpu-vm-" + ID,
               "vm_id": ID, "artifact_id": ID, "launch_generation": 7,
               "mount_declarations_sha256": "b" * 64, "lease_id": "22222222-2222-4222-8222-222222222222",
               "lease_generation": 2, "host_boot_generation": 4, "process_incarnation": ID,
               "cert_spki_sha256": "a" * 64}
    state.set_binding(binding)
    state.discovery["compute_type"] = "gpu"
    state.manifest_gpu = object()
    state.verified_gpu_binding = dict(binding)
    return state


def test_gpu_owner_connection_requires_verified_gpu_and_pinned_vm_intent(gpu_owner_connection):
    state = gpu_owner_connection
    target, context = state.verify()
    assert target["compute_type"] == "gpu"
    assert context is state.context
    assert state.calls == ["signature", "attest", "identity"]
    # The discovery token reaches the verifier for the GPU owner-evidence request.
    assert state.attest_kwargs["owner_token"] == state.discovery["provision_token"]


@pytest.mark.parametrize("token_kind", ["trailing_lf", "not_jws", "8193_bytes"])
def test_vm_identity_refuses_a_malformed_token_before_the_request(
    owner_vm_connection, capsys, token_kind
):
    """A CPU owner VM's token never passes the GPU-only check in _verify_or_exit, so vm checks
    the discovery answer itself before building the /vm/identity header (exit 2, no echo)."""
    import typer

    state = owner_vm_connection
    good = state.discovery["provision_token"]
    bad = {
        "trailing_lf": good + "\n",
        "not_jws": "not-a-compact-jws",
        "8193_bytes": good + "A" * (8193 - len(good)),
    }[token_kind]
    state.discovery["provision_token"] = bad
    with pytest.raises(typer.Exit) as error:
        state.verify()
    assert error.value.exit_code == 1
    assert state.calls == []
    captured = capsys.readouterr()
    assert bad.strip() not in captured.out + captured.err


@pytest.mark.parametrize("change", [
    {"compute_type": "cpu"}, {"lease_id": "not-a-uuid"}, {"lease_generation": True},
    {"config_id": ID}, {"mount_declarations_sha256": "invalid"}, {"process_incarnation": "old"},
])
def test_gpu_owner_invalid_binding_fails_before_verification(gpu_owner_connection, change):
    state = gpu_owner_connection
    state.set_binding(dict(state.discovery["placement_binding"], **change))
    with pytest.raises(__import__("typer").Exit):
        state.verify()
    assert state.calls == []


@pytest.mark.parametrize("change", [
    {"launch_generation": 6}, {"artifact_id": "33333333-3333-4333-8333-333333333333"},
    {"mount_declarations_sha256": "c" * 64},
])
def test_gpu_owner_stale_intent_fails_before_verification(gpu_owner_connection, change):
    state = gpu_owner_connection
    state.set_binding(dict(state.discovery["placement_binding"], **change))
    with pytest.raises(ValueError, match="provisioning target differs"):
        state.verify()
    assert state.calls == []


def test_gpu_owner_cannot_use_cpu_manifest(gpu_owner_connection):
    state = gpu_owner_connection
    state.manifest_gpu = None
    with pytest.raises(__import__("typer").Exit):
        state.verify()
    assert state.calls == ["signature"]


def test_gpu_owner_cannot_use_a_different_attested_lease(gpu_owner_connection):
    state = gpu_owner_connection
    state.verified_gpu_binding["lease_generation"] = 3
    with pytest.raises(__import__("typer").Exit):
        state.verify()
    assert state.calls == ["signature", "attest"]


@pytest.fixture
def vm_provision(vm, monkeypatch, tmp_path):
    import httpx
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    keys = tmp_path / "mount-keys.json"
    keys.write_text(json.dumps({"data": "private-owner-disk-key"}))
    pub = tmp_path / "owner.pub"
    public_key = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    pub.write_text(public_key + " owner comment\n")
    target = {"host": "guest.example", "provision_port": 8444,
              "token": "placement-token", "ssh_port": 2202}
    context = object()
    verified = Mock(return_value=(target, context))
    monkeypatch.setattr(vm, "_verified", verified)
    state = types.SimpleNamespace(
        target=target, verified=verified, pub=pub, public_key=public_key,
        calls=[], status=200, keys=keys, transport_error=False,
        args=["provision-keys", ID, str(keys), "--manifest", "manifest.json",
              "--manifest-signature", "manifest.sig", "--manifest-key", "owner.pub",
              "--intent", "intent.json"],
    )
    client = httpx.Client

    def receive(request):
        state.calls.append(request)
        if state.transport_error:
            raise httpx.ReadTimeout("private-owner-disk-key")
        return httpx.Response(state.status, text="private-owner-disk-key")

    def pinned_client(*, verify, **kwargs):
        assert verify is context
        assert kwargs["follow_redirects"] is False
        return client(transport=httpx.MockTransport(receive), **kwargs)

    monkeypatch.setattr(httpx, "Client", pinned_client)
    return state


@pytest.mark.parametrize("with_ssh", [False, True])
@pytest.mark.parametrize("status", [200, 409])
def test_provision_keys_uses_one_attested_request_and_keeps_secrets_out_of_output(
    vm, vm_provision, with_ssh, status
):
    state = vm_provision
    state.status = status
    args = state.args + (["--ssh-public-key", str(state.pub)] if with_ssh else [])
    result = CliRunner().invoke(vm.vm_app, args)
    assert result.exit_code == (0 if status == 200 else 2), result.output
    state.verified.assert_called_once()
    assert len(state.calls) == 1
    request = state.calls[0]
    assert str(request.url) == "https://guest.example:8444/provision"
    assert request.headers["Authorization"] == "Bearer placement-token"
    payload = {"mount_keys": {"data": "private-owner-disk-key"}}
    if with_ssh:
        payload["ssh_authorized_key"] = state.public_key
    assert json.loads(request.content) == payload
    assert "private-owner-disk-key" not in result.output
    assert "placement-token" not in result.output


@pytest.mark.parametrize("bad_key", [
    b"private-key-material", b"ssh-ed25519 invalid", b"x" * 16385,
    b"ssh-ed25519 key\nssh-ed25519 second", b"ssh-ed25519 key\x00", b"\xff",
])
def test_provision_refuses_invalid_ssh_file_before_attestation_or_key_delivery(
    vm, vm_provision, bad_key
):
    state = vm_provision
    state.pub.write_bytes(bad_key)
    result = CliRunner().invoke(
        vm.vm_app, state.args + ["--ssh-public-key", str(state.pub)]
    )
    assert result.exit_code == 2
    state.verified.assert_not_called()
    assert state.calls == []
    assert "private-key-material" not in result.output


def test_provision_ssh_key_requires_ssh_capability(vm, vm_provision):
    state = vm_provision
    state.target["ssh_port"] = None
    result = CliRunner().invoke(
        vm.vm_app, state.args + ["--ssh-public-key", str(state.pub)]
    )
    assert result.exit_code == 2
    assert state.calls == []


def test_provision_does_not_read_or_send_keys_after_failed_attestation(vm, vm_provision, monkeypatch):
    state = vm_provision
    state.verified.side_effect = ValueError("attestation failed")
    read = Mock()
    monkeypatch.setattr(vm, "read_document", read)
    result = CliRunner().invoke(
        vm.vm_app, state.args + ["--ssh-public-key", str(state.pub)]
    )
    assert result.exit_code != 0
    assert state.calls == []
    read.assert_not_called()


def test_provision_redacts_malformed_private_document(vm, vm_provision):
    state = vm_provision
    state.keys.write_text('{"data":"private-owner-disk-key"')
    result = CliRunner().invoke(vm.vm_app, state.args)
    assert result.exit_code == 2
    assert state.calls == []
    assert "private-owner-disk-key" not in result.output


def test_provision_redacts_uncertain_transport_failure(vm, vm_provision):
    state = vm_provision
    state.transport_error = True
    result = CliRunner().invoke(vm.vm_app, state.args)
    assert result.exit_code == 2
    assert len(state.calls) == 1
    assert "did not return a confirmed result" in result.output
    assert "private-owner-disk-key" not in result.output
