"""The job-ingress fixture shared with the Chutes API and the miner runtime: the SDK's projection
of the runner/miner-advertised `CHUTES_PORT_<PROTO>_<port>` env into activation `port_mappings`,
and the example notebook's import-guarded owner-secret publication."""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from chutes.entrypoint.run import _port_mappings_from_env, _runtime_port_mappings

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "cpu_job_ingress_contract_v1.json"
FIXTURE_SHA256 = "6b8d1121741f34779b8343510b80caa674baa208ab4a437bad7ee47f51713de0"


def _fixture() -> dict:
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256
    document = json.loads(raw)
    assert raw == (
        json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    ).encode("ascii")
    return document


def test_fixture_bytes_are_pinned():
    fixture = _fixture()
    assert (
        fixture["schema"] == "chutes.cpu-job-ingress-contract"
        and fixture["version"] == 1
    )


def test_port_mappings_from_env_matches_fixture():
    fixture = _fixture()
    assert _port_mappings_from_env(fixture["env"]) == fixture["expected_port_mappings"]
    # Unrelated / malformed variables never leak into port_mappings.
    noisy = dict(
        fixture["env"],
        CHUTES_PORT_PRIMARY="31000",
        CHUTES_PORT_SCTP_1234="1234",
        CHUTES_PORT_TCP_X="1",
    )
    noisy["CHUTES_PORT_TCP_5555"] = "not-a-port"
    assert _port_mappings_from_env(noisy) == fixture["expected_port_mappings"]
    assert all(
        entry["default"] is False for entry in _port_mappings_from_env(fixture["env"])
    )


def test_container_port_8000_does_not_replace_native_management_activation_port():
    mappings = _runtime_port_mappings(
        {"CHUTES_PORT_PRIMARY": "31000", "CHUTES_PORT_LOGGING": "31001", "CHUTES_PORT_HTTP_8003": "31003"},
        18000, 8001, td_native=True,
    )
    assert mappings == [
        {"proto": "tcp", "internal_port": 8000, "external_port": 31000, "default": True},
        {"proto": "tcp", "internal_port": 8001, "external_port": 31001, "default": True},
        {"proto": "HTTP", "internal_port": 8003, "external_port": 31003, "default": False},
    ]
    assert _runtime_port_mappings({}, 18000, 8001, td_native=False)[0]["internal_port"] == 18000


def test_owner_secrets_response_shape():
    fixture = _fixture()
    response = fixture["owner_secrets_response"]
    assert set(response) == {"server_id", "secrets"}
    assert response["secrets"] == {"jupyter_token": "fixture-token"}


def _load_example(module_name: str):
    spec = importlib.util.spec_from_file_location(
        module_name, REPO_ROOT / "examples" / "jupyter_chute.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeProc:
    async def wait(self):
        return 0


async def _fake_exec(*_args, **_kwargs):
    return _FakeProc()


def test_jupyter_example_imports_with_and_without_owner_secrets(monkeypatch, capsys):
    source = (REPO_ROOT / "examples" / "jupyter_chute.py").read_text()
    assert "left empty because the tunnel is the access control" not in source
    assert (
        "The tunnel gates reachability; the per-launch token gates the notebook."
        in source
    )
    assert "--ServerApp.token=" in source and '"--ServerApp.token=",' not in source
    example = _load_example("jupyter_example_with_secrets")
    assert example.publish_owner_secret is not None
    assert example.chute.name == "jupyter-dev"

    # An image baked with an SDK that predates the module: the import guard degrades to the log.
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.owner_secrets", None)
    without_secrets = _load_example("jupyter_example_without_secrets")
    assert without_secrets.publish_owner_secret is None
    monkeypatch.setattr(without_secrets.asyncio, "create_subprocess_exec", _fake_exec)
    import asyncio

    asyncio.run(without_secrets.notebook._func(without_secrets.chute))
    out = capsys.readouterr().out
    assert "WARNING: owner-secrets channel unavailable" in out
    assert "read the JupyterLab token from these job logs" in out

    # With the module present but no bridge dir (not an owner-connect job) the same fallback fires.
    monkeypatch.delitem(sys.modules, "chutes.entrypoint.owner_secrets")
    from chutes.entrypoint import owner_secrets

    monkeypatch.setattr(owner_secrets, "_BRIDGE_DIR", "/nonexistent/chutes-jobssh")
    monkeypatch.setattr(example.asyncio, "create_subprocess_exec", _fake_exec)
    asyncio.run(example.notebook._func(example.chute))
    assert "WARNING: owner-secrets channel unavailable" in capsys.readouterr().out
