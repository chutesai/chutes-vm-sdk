"""A fresh install signed in through the vms profile keeps the attestation and native trust gates."""

import base64
import json
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from chutes.entrypoint import confidential as c
from chutes.entrypoint import website_auth as auth


def pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def encoded(value):
    return base64.b64encode(value).decode("ascii")


@pytest.fixture
def published(monkeypatch, tmp_path):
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
    user_home = tmp_path / "home"
    user_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: user_home))
    monkeypatch.setattr(config, "CONFIG_PATH", str(user_home / ".chutes/config.ini"))
    monkeypatch.setattr(config, "ALLOW_MISSING", False)
    monkeypatch.setattr(config, "_config", None)

    def native_config_forbidden():
        raise AssertionError("profile connections must not load native account configuration")

    monkeypatch.setattr(config, "get_config", native_config_forbidden)
    monkeypatch.setattr(vm, "get_config", native_config_forbidden)
    root, publisher = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    # A published job manifest names its provider; only "gcp" takes the published path.
    manifest = json.dumps(
        {"image": "managed", "image_version": "1.0.0-test", "tee_type": "tdx", "provider": "gcp"}
    ).encode()
    selector = {
        "runtime": "job",
        "tee_type": "tdx",
        "image": "managed",
        "image_version": "1.0.0-test",
    }
    now = time.time()
    catalog = {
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
    root_path = tmp_path / "publisher.pem"
    root_path.write_bytes(pem(root))
    original_profile = auth._profile
    monkeypatch.setattr(
        auth, "_profile", lambda name: {**original_profile(name), "publisher": root_path}
    )
    connection = {
        "compute_type": "cpu",
        "server_id": "server1",
        "host": "203.0.113.10",
        "attest_port": 8443,
        "provision_port": 8444,
        "wg_port": 51820,
        "ssh_port": None,
        "provision_token": "private-capability",
        # Discovery of a native CPU placement names its attested SPKI.
        "cert_spki_sha256": "ab" * 32,
    }

    broker_requests = []

    def broker(profile, operation, body, token=None):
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
        broker_requests.append(dict(body))
        raw = json.dumps(catalog).encode()
        return {
            "runtime": "job",
            "workload_id": "job1",
            "owner_id": "owner",
            "connection": connection,
            "job": {"job_id": "job1", "server_id": "server1", "ports": [8003]},
            "selector": selector,
            "trust_catalog": {"payload": encoded(raw), "signature": encoded(root.sign(raw))},
        }

    monkeypatch.setattr(auth, "_request", broker)
    monkeypatch.setattr(auth.time, "sleep", lambda _: None)
    calls = []
    result = SimpleNamespace(
        passed=True,
        checks=[],
        quote=None,
        pinned_cert_pem="pinned guest",
        tee_type="tdx",
        pinned_cert_pubkey_sha256="ab" * 32,
    )

    async def verify_instance(**kwargs):
        calls.append("hardware")
        return result

    def cosign(*args):
        calls.append("cosign")

    monkeypatch.setattr(
        c,
        "_require_verifier",
        lambda: (
            verify_instance,
            SimpleNamespace(load=lambda _: SimpleNamespace(gpu=None)),
            lambda certificate: certificate,
            cosign,
            cosign,
        ),
    )

    def tunnel(*args, **kwargs):  # receipt mode passes verified_identity
        assert args[3] == "pinned guest"
        assert args[6] is True  # Only wg-quick is privileged; the CLI/profile stays this user.
        calls.append("tunnel")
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
    return SimpleNamespace(
        home=user_home,
        root=root_path,
        catalog=catalog,
        publisher=publisher,
        result=result,
        calls=calls,
        connection=connection,
        broker_requests=broker_requests,
    )


def login():
    from chutes.cli import app

    outcome = CliRunner().invoke(app, ["auth", "login", "--pairing", "--profile", "vms", "--no-browser"])
    assert outcome.exit_code == 0, outcome.output
    return app


def connect(app, *extra):
    return CliRunner().invoke(app, ["connect", "--job", "job1", "--profile", "vms", *extra])


def test_fresh_login_and_connect_without_native_config_ca_overrides_or_cosign(published):
    app = login()
    assert (published.home / ".chutes/profiles/vms.json").stat().st_mode & 0o777 == 0o600
    outcome = connect(app)
    assert outcome.exit_code == 0, outcome.output
    assert published.calls == ["hardware", "tunnel"]
    assert "Verified and connected." in outcome.output
    assert "private-capability" not in outcome.output
    assert not (published.home / ".chutes/config.ini").exists()
    assert auth._published_manifest.get() is None


@pytest.mark.parametrize(
    "kind", ["manifest", "signature", "unknown-manifest-key", "unknown-catalog-key"]
)
def test_published_tamper_rejected_before_hardware_or_tunnel(published, kind):
    app = login()
    entry = published.catalog["entries"][0]
    if kind == "manifest":
        entry["manifest"] = encoded(b'{"image":"changed"}')
    elif kind == "signature":
        entry["manifest_signature"] = encoded(published.publisher.sign(b"other bytes"))
    elif kind == "unknown-manifest-key":
        entry["manifest_key"] = pem(ed25519.Ed25519PrivateKey.generate()).decode()
    else:
        published.root.write_bytes(pem(ed25519.Ed25519PrivateKey.generate()))
    outcome = connect(app)
    assert outcome.exit_code == 1, outcome.output
    assert published.calls == []
    assert "signature is invalid" in outcome.output
    assert auth._published_manifest.get() is None


@pytest.mark.parametrize("field", ["manifest", "manifest_signature", "manifest_key"])
def test_changed_materialized_reference_fails_before_hardware(published, monkeypatch, field):
    app = login()
    original = auth.connection_references

    @contextmanager
    def changed(*args, **kwargs):
        with original(*args, **kwargs) as (paths, response):
            Path(paths[field]).write_bytes(b"changed reference")
            yield paths, response

    monkeypatch.setattr(auth, "connection_references", changed)
    outcome = connect(app)
    assert outcome.exit_code == 1, outcome.output
    assert published.calls == []
    assert "reference changed" in outcome.output
    assert auth._published_manifest.get() is None


def test_valid_profile_signature_does_not_bypass_hardware(published):
    app = login()
    published.result.passed = False
    outcome = connect(app)
    assert outcome.exit_code == 10, outcome.output
    assert published.calls == ["hardware"]
    assert "refusing to connect" in outcome.output


@pytest.mark.parametrize("mode", ["native", "owner-flags", "owner-file", "keyless"])
def test_other_trust_modes_retain_cosign(published, tmp_path, mode):
    app = login()
    paths = {}
    for name, content in {
        "manifest": "{}",
        "manifest_signature": "signature",
        "manifest_key": "key",
    }.items():
        path = tmp_path / name
        path.write_text(content)
        paths[name] = str(path)
    if mode == "owner-file":
        path = tmp_path / "trust.json"
        path.write_text(json.dumps({"schema": "chutes.connection-trust.v1", **paths}))
        outcome = connect(app, "--trust-file", str(path))
    elif mode == "owner-flags":
        outcome = connect(
            app, *[part for k, v in paths.items() for part in ("--" + k.replace("_", "-"), v)]
        )
    else:
        # Native and keyless direct verification still go through the verifier with cosign.
        kwargs = (
            paths
            if mode == "native"
            else {
                "manifest": paths["manifest"],
                "manifest_bundle": "bundle",
                "manifest_identity": "identity",
                "manifest_oidc_issuer": "issuer",
            }
        )
        c._verify_or_exit("203.0.113.10", 8443, kwargs.pop("manifest"), None, False, 30, **kwargs)
        outcome = SimpleNamespace(exit_code=0, output="")
    assert outcome.exit_code == 0, outcome.output
    assert published.calls[:2] == ["cosign", "hardware"]


def test_nested_owner_scope_cannot_reuse_published_reference(published, tmp_path):
    login()
    with auth.connection_references("vms", "job", "job1") as (paths, _):
        assert auth.verify_published_manifest(
            paths["manifest"], paths["manifest_signature"], paths["manifest_key"]
        )
        with auth.connection_references("vms", "job", "job1", explicit=True):
            assert not auth.verify_published_manifest("not-read", "not-read", "not-read")
        assert auth.verify_published_manifest(
            paths["manifest"], paths["manifest_signature"], paths["manifest_key"]
        )
    assert not auth.verify_published_manifest("not-read", "not-read", "not-read")


@pytest.fixture
def ssh_published(published, monkeypatch, tmp_path):
    published.connection["ssh_port"] = 2202
    owner = ed25519.Ed25519PrivateKey.generate()
    identity = tmp_path / "selected-owner"
    identity.write_bytes(
        owner.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    identity.chmod(0o600)
    public = (
        owner.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        )
        .decode()
    )
    Path(str(identity) + ".pub").write_text(public + " selected-owner\n")
    host_key = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        )
        .decode()
    )
    published.identity = identity
    published.provisioned_public_keys = []
    published.ssh_argv = []
    published.known_hosts = []
    published.host_keys = [
        {"public_key": host_key, "type": "ssh-ed25519", "fingerprint": "host-fingerprint"}
    ]

    def provision(context, host, port, token, user_pubkey, **kwargs):  # takes verified_identity
        assert context == "pinned guest"
        assert (host, port, token) == ("203.0.113.10", 8444, "private-capability")
        published.calls.append("provision")
        published.provisioned_public_keys.append(user_pubkey)
        return published.host_keys

    def ssh(argv):
        assert argv[0] == "ssh"
        assert "StrictHostKeyChecking=yes" in argv
        assert "GlobalKnownHostsFile=/dev/null" in argv
        assert "IdentitiesOnly=yes" in argv
        assert argv[argv.index("-p") + 1] == "2202"
        assert "chutes@10.66.0.1" in argv
        hosts = Path(
            next(
                value.split("=", 1)[1] for value in argv if value.startswith("UserKnownHostsFile=")
            )
        )
        assert hosts.stat().st_mode & 0o777 == 0o600
        assert hosts.read_text() == f"[10.66.0.1]:2202 {host_key}\n"
        published.calls.append("ssh")
        published.ssh_argv.append(argv)
        published.known_hosts.append(hosts)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(c, "_provision_and_get_host_keys", provision)
    monkeypatch.setattr(c.subprocess, "run", ssh)
    return published


def ssh(app, *extra):
    return CliRunner().invoke(app, ["ssh", "--job", "job1", "--profile", "vms", *extra])


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_job_profile_ssh_exact_gcp_catalog_owner_key_and_attested_host(ssh_published, tee):
    state = ssh_published
    entry = state.catalog["entries"][0]
    image = (
        "chutes-cpu-tee-cpu-gcp-tdx-1.13.0-4vcpu"
        if tee == "tdx"
        else "chutes-cpu-snp-cpu-gcp-snp-milan-1.13.0-4vcpu"
    )
    selector = entry["selector"]
    selector.update(
        tee_type=tee, image=image, image_version=f"1.13.0-{'tdx' if tee == 'tdx' else 'snp'}-4vcpu"
    )
    manifest = json.dumps(
        {**{k: v for k, v in selector.items() if k != "runtime"}, "provider": "gcp"}
    ).encode()
    entry.update(
        manifest=encoded(manifest), manifest_signature=encoded(state.publisher.sign(manifest))
    )
    app = login()
    result = ssh(app, "--identity", str(state.identity), "--command", "printf acceptance-ok")
    assert result.exit_code == 0, result.output
    assert state.calls == ["hardware", "provision", "tunnel", "ssh"]
    assert state.provisioned_public_keys == [Path(str(state.identity) + ".pub").read_text().strip()]
    assert state.ssh_argv[0][state.ssh_argv[0].index("-i") + 1] == str(state.identity)
    assert state.ssh_argv[0][-1] == "printf acceptance-ok"
    assert not state.known_hosts[0].exists()
    # A job connection also says this client checks the runtime statement (SEV-SNP and TDX), and
    # only against the owner's trust file; this answer carries no statement_expectations, so no
    # statement is fetched (one website request only).
    assert state.broker_requests == [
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
    assert "Verified and connected." in result.output
    assert "Environment: vms" in result.output
    assert "private-capability" not in result.output
    assert auth._active.get() is None and auth._published_manifest.get() is None


def test_job_profile_ssh_reuses_protected_profile_key(ssh_published):
    app = login()
    result = ssh(app)
    assert result.exit_code == 0, result.output
    public, identity = auth.profile_ssh_identity("vms")
    assert ssh_published.provisioned_public_keys == [public]
    argv = ssh_published.ssh_argv[0]
    assert argv[argv.index("-i") + 1] == identity
    assert Path(identity).stat().st_mode & 0o777 == 0o600


def test_job_profile_ssh_public_key_without_private_key_refuses_agent_fallback(ssh_published):
    app = login()
    ssh_published.identity.unlink()
    result = ssh(app, "--identity", str(ssh_published.identity))
    assert result.exit_code == 2, result.output
    assert "private key matching" in result.output
    assert ssh_published.calls == ["hardware"]


def test_job_profile_ssh_no_provision_still_selects_exact_owner_identity(ssh_published):
    app = login()
    result = ssh(app, "--identity", str(ssh_published.identity), "--no-provision")
    assert result.exit_code == 0, result.output
    assert ssh_published.provisioned_public_keys == [None]
    argv = ssh_published.ssh_argv[0]
    assert argv[argv.index("-i") + 1] == str(ssh_published.identity)


@pytest.mark.parametrize("failure", ["catalog-signature", "unknown-root", "hardware", "host-keys"])
def test_job_profile_ssh_refuses_before_unverified_ssh(ssh_published, failure):
    app = login()
    if failure == "catalog-signature":
        ssh_published.catalog["entries"][0]["manifest_signature"] = encoded(b"changed")
    elif failure == "unknown-root":
        ssh_published.root.write_bytes(pem(ed25519.Ed25519PrivateKey.generate()))
    elif failure == "hardware":
        ssh_published.result.passed = False
    else:
        ssh_published.host_keys.clear()
    result = ssh(app, "--identity", str(ssh_published.identity))
    # A refusal (1) or, for the hardware check, a verification failure (10).
    assert result.exit_code == (10 if failure == "hardware" else 1), result.output
    assert "ssh" not in ssh_published.calls and "tunnel" not in ssh_published.calls
    assert auth._active.get() is None and auth._published_manifest.get() is None


def test_job_profile_ssh_owner_policy_failure_never_uses_published_fallback(
    ssh_published, tmp_path
):
    app = login()
    policy = tmp_path / "incomplete-owner-policy.json"
    policy.write_text('{"schema":"chutes.connection-trust.v1"}')
    result = ssh(app, "--trust-file", str(policy), "--identity", str(ssh_published.identity))
    assert result.exit_code == 1, result.output
    assert "no published fallback" in result.output
    assert ssh_published.broker_requests[-1]["trust_mode"] == "owner"
    assert ssh_published.calls == []


@pytest.mark.parametrize(
    "extra", [["--host", "203.0.113.99"], ["--provision-token", "override"], ["server-override"]]
)
def test_job_profile_ssh_rejects_discovery_overrides_before_any_website_request(
    ssh_published, extra
):
    app = login()
    result = ssh(app, *extra)
    assert result.exit_code == 2, result.output
    assert ssh_published.broker_requests == [] and ssh_published.calls == []


def test_job_ssh_native_explicit_trust_path_is_preserved(ssh_published, tmp_path):
    from chutes.cli import app

    flags = []
    for name, value in {
        "manifest": "{}",
        "manifest_signature": "signature",
        "manifest_key": "key",
    }.items():
        path = tmp_path / name
        path.write_text(value)
        flags += ["--" + name.replace("_", "-"), str(path)]
    result = CliRunner().invoke(
        app,
        [
            "ssh",
            "--host",
            "203.0.113.10",
            "--provision-token",
            "private-capability",
            "--identity",
            str(ssh_published.identity),
            *flags,
        ],
    )
    assert result.exit_code == 0, result.output
    assert ssh_published.broker_requests == []
    assert ssh_published.calls == ["cosign", "hardware", "provision", "tunnel", "ssh"]
    assert "Verified and connected." not in result.output
    assert "Pinned attested SSH host key" in result.output
