"""The SDK verifier of instance-bound validator signatures (v3): in TD-native mode only v3 (bound to
this chute's served leaf SPKI, method, request-target, a single-use nonce and the body hash) is
accepted, and v3 is refused outside it. Frozen vector:
``tests/fixtures/validator_instance_sig_v3.json``.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
import time
from pathlib import Path

import httpx
import pytest
from bittensor_wallet import Keypair
from fastapi import FastAPI
from starlette.requests import Request

import chutes.entrypoint.run as run
from chutes import _version
from chutes.constants import SIG_VERSION_HEADER, SIG_VERSION_V2, SIG_VERSION_V3
from chutes.entrypoint import _shared
from chutes.entrypoint import logger as log_server
from chutes.util.auth import (
    SingleUseNonceCache,
    build_v3_instance_message,
    generate_v2_nonce,
    leaf_spki_sha256,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VECTOR_PATH = FIXTURES / "validator_instance_sig_v3.json"
VECTOR = json.loads(VECTOR_PATH.read_text(encoding="ascii"))
LEAF_FIXTURE = json.loads((FIXTURES / "workload_delegation_v1.json").read_text(encoding="ascii"))
VALIDATOR = Keypair.create_from_seed("0x" + hashlib.sha256(b"sdk-test-validator").hexdigest())
MINER = "5Gmsqr1v8cQmAoWfS2L75W3T4kB85Dw5f1K4MYXM6fvLrsNs"
SPKI_A = LEAF_FIXTURE["leaf_spki_sha256"]
SPKI_B = LEAF_FIXTURE["issuer_spki_sha256"]  # "another instance": any other SPKI


@pytest.fixture
def identity(monkeypatch):
    """This process is instance A of MINER, served by VALIDATOR, in TD-native mode."""
    tee = _shared.miner()
    saved = (tee._miner_ss58, tee._validator_ss58, tee._keypair, tee._instance_spki)
    tee._miner_ss58 = MINER
    tee._validator_ss58 = VALIDATOR.ss58_address
    tee._keypair = Keypair(ss58_address=VALIDATOR.ss58_address)
    tee._instance_spki = SPKI_A
    monkeypatch.setattr(_shared, "is_td_native_env", lambda: True)
    _shared._v3_nonce_cache.clear()
    yield tee
    tee._miner_ss58, tee._validator_ss58, tee._keypair, tee._instance_spki = saved
    _shared._v3_nonce_cache.clear()


def _sign_v3(
    *,
    method: str,
    target: str,
    body: bytes = b"",
    nonce: str | None = None,
    spki: str = SPKI_A,
    keypair: Keypair = VALIDATOR,
    miner: str = MINER,
) -> dict:
    nonce = nonce or generate_v2_nonce()
    body_sha256 = hashlib.sha256(body).hexdigest() if body else ""
    message = build_v3_instance_message(
        miner, keypair.ss58_address, spki, method, target, nonce, body_sha256
    )
    return {
        "X-Chutes-Miner": miner,
        "X-Chutes-Validator": keypair.ss58_address,
        "X-Chutes-Nonce": nonce,
        "X-Chutes-Signature": keypair.sign(message.encode()).hex(),
        SIG_VERSION_HEADER: SIG_VERSION_V3,
    }


def _sign_v1(*, body: bytes = b"", keypair: Keypair = VALIDATOR, miner: str = MINER) -> dict:
    nonce = str(int(time.time()))
    payload = hashlib.sha256(body).hexdigest() if body else "chutes"
    message = ":".join([miner, keypair.ss58_address, nonce, payload])
    return {
        "X-Chutes-Miner": miner,
        "X-Chutes-Validator": keypair.ss58_address,
        "X-Chutes-Nonce": nonce,
        "X-Chutes-Signature": keypair.sign(message.encode()).hex(),
    }


def _sign_v2(*, method: str, target: str, body: bytes = b"") -> dict:
    nonce = generate_v2_nonce()
    body_sha256 = hashlib.sha256(body).hexdigest() if body else ""
    message = (
        f"v2:{MINER}:{VALIDATOR.ss58_address}:{method.upper()}:{target}:{nonce}:{body_sha256}"
    )
    return {
        "X-Chutes-Miner": MINER,
        "X-Chutes-Validator": VALIDATOR.ss58_address,
        "X-Chutes-Nonce": nonce,
        "X-Chutes-Signature": VALIDATOR.sign(message.encode()).hex(),
        SIG_VERSION_HEADER: SIG_VERSION_V2,
    }


def _request(
    method: str,
    raw_path: bytes,
    headers: dict,
    *,
    query: bytes = b"",
    body: bytes = b"",
    decoded_path: str | None = None,
    include_raw_path: bool = True,
) -> Request:
    """A request as the ASGI server hands it over: ``raw_path`` is the wire target; ``path`` may
    already have been rewritten by the main app's NativeTransportMiddleware."""
    scope = {
        "type": "http",
        "method": method,
        "path": decoded_path or raw_path.decode(),
        "query_string": query,
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("203.0.113.5", 4242),
    }
    if include_raw_path:
        scope["raw_path"] = raw_path

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive)


async def _auth(request: Request):
    body, failure = await _shared.authenticate_request(request)
    return body, (None if failure is None else json.loads(failure.body)["detail"])


# --- the frozen vector ----------------------------------------------------------------------


def test_version_is_the_instance_signature_floor():
    assert _version.version == "0.7.1"


def test_v3_message_grammar_matches_vector():
    for name, case in VECTOR["v3"].items():
        assert (
            build_v3_instance_message(
                VECTOR["miner_ss58"],
                VECTOR["validator_ss58"],
                VECTOR["leaf_spki_sha256"],
                case["method"],
                case["wire_target"],
                case["nonce"],
                case["body_sha256"],
            )
            == case["message"]
        ), name
    assert leaf_spki_sha256(LEAF_FIXTURE["leaf_cert_pem"]) == VECTOR["leaf_spki_sha256"]


@pytest.mark.asyncio
async def test_v3_from_vector_is_accepted_in_td_native_mode(identity, monkeypatch):
    """The API-produced vector headers verify on an SDK configured as that instance."""
    identity._miner_ss58 = VECTOR["miner_ss58"]
    identity._validator_ss58 = VECTOR["validator_ss58"]
    identity._keypair = Keypair(ss58_address=VECTOR["validator_ss58"])
    identity._instance_spki = VECTOR["leaf_spki_sha256"]
    for name, case in VECTOR["v3"].items():
        monkeypatch.setattr(time, "time", lambda ts=int(case["nonce"].split(".")[0]): ts + 3.0)
        raw_path, _, query = case["wire_target"].partition("?")
        body = (case["body"] or "").encode()
        headers = {
            "X-Chutes-Miner": VECTOR["miner_ss58"],
            "X-Chutes-Validator": VECTOR["validator_ss58"],
            "X-Chutes-Nonce": case["nonce"],
            "X-Chutes-Signature": case["signature_hex"],
            SIG_VERSION_HEADER: SIG_VERSION_V3,
        }
        got_body, detail = await _auth(
            _request(case["method"], raw_path.encode(), headers, query=query.encode(), body=body)
        )
        assert detail is None, (name, detail)
        assert got_body == (body if case["method"] in ("POST", "PUT", "PATCH") else None)
        # The frozen vector nonce is now consumed: an exact replay is refused.
        _, detail = await _auth(
            _request(case["method"], raw_path.encode(), headers, query=query.encode(), body=body)
        )
        assert detail == "go away (replay)", name


# --- the attack: cross-instance / cross-target replay ---------------------------------------


@pytest.mark.asyncio
async def test_replay_to_another_instance_spki_is_rejected(identity):
    headers = _sign_v3(method="GET", target="/logs/stream?backfill=100")
    body, detail = await _auth(
        _request("GET", b"/logs/stream", headers, query=b"backfill=100")
    )
    assert detail is None
    # The same headers reach instance B (same miner, same validator, another leaf): even with
    # a fresh nonce cache (another process) they never verify: the SPKI is in the message.
    _shared._v3_nonce_cache.clear()
    identity._instance_spki = SPKI_B
    body, detail = await _auth(
        _request("GET", b"/logs/stream", headers, query=b"backfill=100")
    )
    assert detail == "go away (sig)"


@pytest.mark.asyncio
async def test_replay_to_another_path_is_rejected(identity):
    headers = _sign_v3(method="GET", target="/logs/stream?backfill=100")
    _, detail = await _auth(_request("GET", b"/logs/read/current", headers))
    assert detail == "go away (sig)"
    _, detail = await _auth(_request("GET", b"/logs/stream", headers, query=b"backfill=101"))
    assert detail == "go away (sig)"
    _, detail = await _auth(_request("GET", b"/logs/stream", headers, query=b"backfill=100"))
    assert detail is None


@pytest.mark.asyncio
async def test_replay_to_another_method_is_rejected(identity):
    headers = _sign_v3(method="GET", target="/x")
    _, detail = await _auth(_request("DELETE", b"/x", headers))
    assert detail == "go away (sig)"
    _, detail = await _auth(_request("POST", b"/x", headers))
    assert detail == "go away (sig)"


@pytest.mark.asyncio
async def test_body_is_bound(identity):
    body = b'{"hello":"world"}'
    headers = _sign_v3(method="POST", target="/2f68656c6c6f", body=body)
    _, detail = await _auth(_request("POST", b"/2f68656c6c6f", headers, body=b'{"hello":"mars"}'))
    assert detail == "go away (sig)"
    got, detail = await _auth(_request("POST", b"/2f68656c6c6f", headers, body=body))
    assert detail is None and got == body


@pytest.mark.asyncio
async def test_nonce_is_single_use_across_main_app_and_log_server(identity):
    """One process-wide cache: a nonce consumed on the log server is dead for the main app."""
    headers = _sign_v3(method="GET", target="/")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=log_server.app, client=("203.0.113.5", 4242)),
        base_url="https://instance",
    ) as client:
        first = await client.get("/", headers=headers)
        assert first.status_code == 200, first.text
        replay = await client.get("/", headers=headers)
        assert replay.status_code == 401 and "replay" in replay.text
    # ... and the same nonce presented to the main-app verifier (same scope shape) is refused.
    _, detail = await _auth(_request("GET", b"/", headers))
    assert detail == "go away (replay)"
    # The other direction: consumed by the main-app verifier first, dead on the log server.
    headers = _sign_v3(method="GET", target="/")
    _, detail = await _auth(_request("GET", b"/", headers))
    assert detail is None
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=log_server.app, client=("203.0.113.5", 4242)),
        base_url="https://instance",
    ) as client:
        assert (await client.get("/", headers=headers)).status_code == 401


@pytest.mark.asyncio
async def test_nonce_is_consumed_only_after_the_signature_verifies(identity):
    nonce = generate_v2_nonce()
    forged = _sign_v3(method="GET", target="/x", nonce=nonce)
    forged["X-Chutes-Signature"] = "00" * 64
    _, detail = await _auth(_request("GET", b"/x", forged))
    assert detail == "go away (sig)"
    honest = _sign_v3(method="GET", target="/x", nonce=nonce)
    _, detail = await _auth(_request("GET", b"/x", honest))
    assert detail is None


# --- TD-native policy: v3 only ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_v1_is_rejected_in_td_native_mode(identity):
    """A miner-wide v1 token would authenticate every route of every listener."""
    _, detail = await _auth(_request("GET", b"/logs/stream", _sign_v1()))
    assert detail == "go away (v3 required)"
    body = b"payload"
    _, detail = await _auth(_request("POST", b"/p", _sign_v1(body=body), body=body))
    assert detail == "go away (v3 required)"


@pytest.mark.asyncio
async def test_v2_is_rejected_in_td_native_mode(identity):
    _, detail = await _auth(_request("GET", b"/logs/stream", _sign_v2(method="GET", target="/logs/stream")))
    assert detail == "go away (v3 required)"


@pytest.mark.asyncio
async def test_bare_int_nonce_rejected_for_v3(identity):
    headers = _sign_v3(method="GET", target="/x", nonce=str(int(time.time())))
    _, detail = await _auth(_request("GET", b"/x", headers))
    assert detail == "go away (missing)"


@pytest.mark.asyncio
async def test_future_nonce_beyond_leeway_rejected(identity):
    now = int(time.time())
    headers = _sign_v3(method="GET", target="/x", nonce=f"{now + 6}.{'ab' * 8}")
    _, detail = await _auth(_request("GET", b"/x", headers))
    assert detail == "go away (future)"
    headers = _sign_v3(method="GET", target="/x", nonce=f"{now + 4}.{'ab' * 8}")
    _, detail = await _auth(_request("GET", b"/x", headers))
    assert detail is None


@pytest.mark.asyncio
async def test_stale_nonce_rejected_at_540s(identity):
    now = int(time.time())
    headers = _sign_v3(method="GET", target="/x", nonce=f"{now - 540}.{'cd' * 8}")
    _, detail = await _auth(_request("GET", b"/x", headers))
    assert detail == "go away (missing)"
    headers = _sign_v3(method="GET", target="/x", nonce=f"{now - 539}.{'cd' * 8}")
    _, detail = await _auth(_request("GET", b"/x", headers))
    assert detail is None


@pytest.mark.asyncio
async def test_missing_instance_identity_rejects_v3(identity):
    identity._instance_spki = None
    _, detail = await _auth(_request("GET", b"/x", _sign_v3(method="GET", target="/x")))
    assert detail == "go away (no instance identity)"


@pytest.mark.asyncio
async def test_missing_wire_target_fails_closed(identity):
    headers = _sign_v3(method="GET", target="/x")
    _, detail = await _auth(_request("GET", b"/x", headers, include_raw_path=False))
    assert detail == "go away (no wire target)"


@pytest.mark.asyncio
async def test_wrong_miner_or_validator_is_rejected(identity):
    other = Keypair.create_from_seed("0x" + hashlib.sha256(b"t07-sdk-other").hexdigest())
    _, detail = await _auth(_request("GET", b"/x", _sign_v3(method="GET", target="/x", keypair=other)))
    assert detail == "go away (missing)"
    _, detail = await _auth(
        _request("GET", b"/x", _sign_v3(method="GET", target="/x", miner=other.ss58_address))
    )
    assert detail == "go away (missing)"


# --- the main app: the WIRE path is what verifies, not the decoded cord path -----------------


def _main_app() -> FastAPI:
    app = FastAPI()

    @app.get("/hello")
    async def hello():
        return {"ok": True}

    app.add_middleware(run.NativeTransportMiddleware, concurrency=4)
    return app


@pytest.mark.asyncio
async def test_main_app_verifies_wire_path_not_decoded_path(identity):
    wire_path = "/" + "/hello".encode().hex()  # what the validator sends: /2f68656c6c6f
    transport = httpx.ASGITransport(app=_main_app(), client=("203.0.113.5", 4242))
    async with httpx.AsyncClient(transport=transport, base_url="https://instance") as client:
        signed_for_wire = _sign_v3(method="GET", target=wire_path)
        response = await client.get(wire_path, headers=signed_for_wire)
        assert response.status_code == 200, response.text
        assert response.json() == {"ok": True}
        # A signature over the decoded cord path (what scope["path"] holds after the rewrite)
        # does NOT verify: the grammar binds the request-target as it travelled on the wire.
        signed_for_decoded = _sign_v3(method="GET", target="/hello")
        response = await client.get(wire_path, headers=signed_for_decoded)
        assert response.status_code == 401
        assert response.json()["detail"] == "go away (sig)"
        # And v1 does not open the main app either.
        response = await client.get(wire_path, headers=_sign_v1())
        assert response.status_code == 401


# --- outside TD-native mode ---------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("leaf_present", [True, False])
async def test_non_td_native_keeps_v1_and_rejects_v3(identity, monkeypatch, leaf_present):
    monkeypatch.setattr(_shared, "is_td_native_env", lambda: False)
    identity._instance_spki = SPKI_A if leaf_present else None
    _, detail = await _auth(_request("GET", b"/x", _sign_v1()))
    assert detail is None
    _, detail = await _auth(_request("GET", b"/x", _sign_v2(method="GET", target="/x")))
    assert detail is None
    _, detail = await _auth(_request("GET", b"/x", _sign_v3(method="GET", target="/x")))
    assert detail == "go away (v3 unsupported)"


# --- identity installation and logging ------------------------------------------------------


def _run_py_ast() -> tuple[ast.Module, ast.AST]:
    """``run.py`` parsed, and its ``run_chute`` function node."""
    tree = ast.parse(Path(run.__file__).read_text(encoding="utf-8"), filename=run.__file__)
    run_chute = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "run_chute"
    )
    return tree, run_chute


def _is_td_native_and_not_dev(test: ast.AST) -> bool:
    return (
        isinstance(test, ast.BoolOp)
        and isinstance(test.op, ast.And)
        and len(test.values) == 2
        and isinstance(test.values[0], ast.Name)
        and test.values[0].id == "td_native"
        and isinstance(test.values[1], ast.UnaryOp)
        and isinstance(test.values[1].op, ast.Not)
        and isinstance(test.values[1].operand, ast.Name)
        and test.values[1].operand.id == "dev"
    )


def _calls(node: ast.AST, dotted_name: str) -> list[ast.Call]:
    return [
        child
        for child in ast.walk(node)
        if isinstance(child, ast.Call) and ast.unparse(child.func) == dotted_name
    ]


def _td_native_tls_block(run_chute: ast.AST | None = None) -> ast.If:
    """run_chute's ``if td_native and not dev:`` statement that installs the instance identity
    (exactly one such block exists; it is the TLS block that serves the delegated leaf)."""
    if run_chute is None:
        _, run_chute = _run_py_ast()
    blocks = [
        node
        for node in ast.walk(run_chute)
        if isinstance(node, ast.If)
        and _is_td_native_and_not_dev(node.test)
        and _calls(node, "install_instance_identity")
    ]
    assert len(blocks) == 1, "expected exactly one TD-native block installing the identity"
    return blocks[0]


def _exec_td_native_tls_block() -> dict:
    """Run the real statements of run_chute's TD-native TLS block (extracted from ``run.py`` by
    AST, compiled against ``run.py``'s own module namespace) as the launcher would in a TD-native,
    non-dev process: ``td_native=True``, ``dev=False``, credentials from the environment. The
    block writes the served cert/key under ``/dev/shm`` exactly as in production; callers unlink
    ``tee_cert_path``/``tee_key_path`` from the returned namespace."""
    block = _td_native_tls_block()
    code = compile(ast.Module(body=[block], type_ignores=[]), run.__file__, "exec")
    namespace = dict(vars(run))
    namespace.update(
        td_native=True,
        dev=False,
        ssl_certfile=None,
        ssl_keyfile=None,
        ssl_keyfile_password=None,
        ssl_ca_certs=None,
    )
    exec(code, namespace)  # noqa: S102 - the extracted block IS run.py's code
    return namespace


def _served_files(namespace: dict) -> list[Path]:
    return [Path(namespace[k]) for k in ("tee_cert_path", "tee_key_path") if namespace.get(k)]


def _b64(pem: str) -> str:
    return base64.b64encode(pem.encode()).decode()


def _inject_credential(monkeypatch, *, leaf_pem: str, issuer_pem: str | None) -> None:
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", _b64(leaf_pem))
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", _b64(LEAF_FIXTURE["leaf_key_pem"]))
    if issuer_pem is None:
        monkeypatch.delenv("CHUTES_TEE_TLS_ISSUER_CERT", raising=False)
    else:
        monkeypatch.setenv("CHUTES_TEE_TLS_ISSUER_CERT", _b64(issuer_pem))


def test_instance_spki_is_set_from_served_leaf(identity, monkeypatch):
    """run_chute path with the fixture leaf: driving the TD-native TLS block of ``run.py`` with
    the fixture leaf/key/issuer in the environment installs SPKI_A as this process's instance
    identity, and the certificate file the block hands to the server IS that leaf (the v3
    verifier is therefore bound to the SPKI of the leaf actually served)."""
    assert _shared.install_instance_identity(LEAF_FIXTURE["leaf_cert_pem"].encode()) == SPKI_A
    assert _shared.install_instance_identity(LEAF_FIXTURE["leaf_cert_pem"]) == SPKI_A
    identity._instance_spki = None
    _inject_credential(
        monkeypatch,
        leaf_pem=LEAF_FIXTURE["leaf_cert_pem"],
        issuer_pem=LEAF_FIXTURE["issuer_cert_pem"],
    )
    namespace = _exec_td_native_tls_block()
    try:
        assert identity._instance_spki == SPKI_A
        assert _shared.miner()._instance_spki == SPKI_A
        served = Path(namespace["ssl_certfile"]).read_bytes()
        assert served == LEAF_FIXTURE["leaf_cert_pem"].encode()
        assert leaf_spki_sha256(served) == identity._instance_spki
        assert namespace["ssl_keyfile"] == namespace["tee_key_path"]
        assert namespace["ssl_ca_certs"] is None  # server-auth only, no client CA
    finally:
        for path in _served_files(namespace):
            path.unlink(missing_ok=True)


@pytest.mark.parametrize(
    "case",
    ["ca_capable_leaf", "leaf_not_signed_by_issuer", "missing_key"],
)
def test_run_chute_refuses_a_bad_credential_before_installing_any_identity(
    identity, monkeypatch, case
):
    """The install happens only AFTER the leaf checks: a CA-capable leaf, a leaf that does not
    chain to CHUTES_TEE_TLS_ISSUER_CERT, or a missing key exits 137 with no identity installed
    and no served file written."""
    identity._instance_spki = None
    if case == "ca_capable_leaf":
        bad = LEAF_FIXTURE["negative"]["ca_capable"]["leaf_cert_pem"]
        assert "CA-capable" in run._delegated_serving_cert_problem(bad.encode(), None)
        _inject_credential(monkeypatch, leaf_pem=bad, issuer_pem=None)
    elif case == "leaf_not_signed_by_issuer":
        assert "not signed by" in run._delegated_serving_cert_problem(
            LEAF_FIXTURE["leaf_cert_pem"].encode(), LEAF_FIXTURE["leaf_cert_pem"].encode()
        )
        _inject_credential(
            monkeypatch,
            leaf_pem=LEAF_FIXTURE["leaf_cert_pem"],
            issuer_pem=LEAF_FIXTURE["leaf_cert_pem"],
        )
    else:
        _inject_credential(
            monkeypatch,
            leaf_pem=LEAF_FIXTURE["leaf_cert_pem"],
            issuer_pem=LEAF_FIXTURE["issuer_cert_pem"],
        )
        monkeypatch.delenv("CHUTES_TEE_TLS_KEY")
    with pytest.raises(SystemExit) as refused:
        _exec_td_native_tls_block()
    assert refused.value.code == 137
    assert identity._instance_spki is None
    assert _shared.miner()._instance_spki is None


def test_run_chute_installs_the_identity_inside_the_td_native_block_after_the_leaf_checks():
    """AST guard for ``run.py``: exactly one ``install_instance_identity(tee_cert_pem_bytes)``
    call exists, in the BODY (not an else branch) of run_chute's ``if td_native and not dev:``
    TLS block, after the ``_delegated_serving_cert_problem`` check and its ``sys.exit`` refusal,
    before the served files are written and before the log-server thread starts, so the SPKI
    the v3 verifier binds to is the served leaf's, and a refused credential never installs one."""
    tree, run_chute = _run_py_ast()
    installs = _calls(tree, "install_instance_identity")
    assert len(installs) == 1
    (install,) = installs
    assert [ast.unparse(arg) for arg in install.args] == ["tee_cert_pem_bytes"]
    assert install.keywords == []
    block = _td_native_tls_block(run_chute)  # same parse: node identity is meaningful
    body_nodes = {node for stmt in block.body for node in ast.walk(stmt)}
    assert install in body_nodes, "the install call must be in the block body, not in an else"
    (problem,) = _calls(block, "_delegated_serving_cert_problem")
    assert ast.unparse(problem.args[0]) == "tee_cert_pem_bytes"
    refusal = next(
        node
        for node in ast.walk(block)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Name)
        and node.test.id == "tee_cert_problem"
    )
    assert _calls(refusal, "sys.exit"), "the credential problem must sys.exit before the install"
    assert problem.lineno < refusal.lineno < install.lineno
    first_write = min(
        node.lineno
        for node in ast.walk(block)
        if isinstance(node, ast.With)
        and any("open(" in ast.unparse(item.context_expr) for item in node.items)
    )
    assert install.lineno < first_write, "install before the served files are written"
    thread_start = next(
        node
        for node in ast.walk(run_chute)
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "logging_thread" for t in node.targets)
    )
    assert install.lineno < thread_start.lineno


def test_rejection_log_never_contains_signature_or_nonce(identity):
    import asyncio

    from loguru import logger

    records: list[str] = []
    handle = logger.add(lambda message: records.append(message.record["message"]), level="WARNING")
    try:
        headers = _sign_v1()
        _, detail = asyncio.run(_auth(_request("GET", b"/logs/stream", headers)))
        assert detail == "go away (v3 required)"
        headers = _sign_v3(method="GET", target="/other")
        _, detail = asyncio.run(_auth(_request("GET", b"/logs/stream", headers)))
        assert detail == "go away (sig)"
    finally:
        logger.remove(handle)
    rejected = [line for line in records if line.startswith("Rejected validator request")]
    assert len(rejected) == 2
    for line in rejected:
        assert headers["X-Chutes-Signature"] not in line
        assert headers["X-Chutes-Nonce"] not in line
        assert VALIDATOR.ss58_address not in line and MINER not in line
        assert "present_headers=" in line and "X-Chutes-Signature" in line
    assert "sig_version=None" in rejected[0] and "reason=v3 required" in rejected[0]
    assert "sig_version='3'" in rejected[1] and "reason=bad signature" in rejected[1]


def test_nonce_cache_evicts_oldest_at_cap_and_warns():
    from loguru import logger

    warnings: list[str] = []
    handle = logger.add(lambda message: warnings.append(message.record["message"]), level="WARNING")
    try:
        cache = SingleUseNonceCache(leeway_seconds=5, max_entries=3)
        base = time.time() + 545
        # Distinct expiries in insertion order: v:0 expires first.
        assert all(cache.consume(f"v:{i}", base + i) for i in range(3))
        assert cache.consume("v:0", base) is False
        assert cache.consume("v:3", base + 3) is True  # at the cap: evicts v:0, warns once
        assert len(cache) == 3
        assert cache.consume("v:1", base + 1) is False
        assert cache.consume("v:4", base + 4) is True  # evicts v:1, no second warning
        assert cache.consume("v:0", base) is True  # the documented bounded gap
    finally:
        logger.remove(handle)
    assert warnings.count("nonce cache at capacity; earliest-expiring entry evicted") == 1


def test_nonce_cache_prunes_expired_entries():
    cache = SingleUseNonceCache(leeway_seconds=5)
    assert cache.consume("old", time.time() - 10) is True
    assert cache.consume("fresh", time.time() + 545) is True
    assert len(cache) == 1  # "old" was pruned when "fresh" was consumed
    assert cache.consume("old", time.time() + 545) is True


def test_nonce_cache_eviction_and_pruning_are_expiry_ordered_not_insertion_ordered():
    """The validator may present a nonce up to 540 s old right after a fresh one, so expiry is
    not monotonic in insertion order. At the cap the entry that expires EARLIEST goes (never a
    still-valid fresh nonce inserted earlier), and pruning removes every expired entry even when
    it was inserted after live ones."""
    now = time.time()
    cache = SingleUseNonceCache(leeway_seconds=5, max_entries=2)
    assert cache.consume("fresh", now + 545) is True  # inserted first, expires last
    assert cache.consume("old-but-valid", now + 10) is True  # inserted second, expires first
    assert cache.consume("next", now + 545) is True  # at the cap
    assert cache.consume("fresh", now + 545) is False  # the fresh nonce survived (no replay)
    assert cache.consume("old-but-valid", now + 10) is True  # the earliest-expiring one went
    # Pruning: an expired entry inserted AFTER live ones is still removed.
    cache = SingleUseNonceCache(leeway_seconds=5, max_entries=8)
    assert cache.consume("live-1", now + 545) is True
    assert cache.consume("expired", now - 10) is True
    assert cache.consume("live-2", now + 545) is True
    assert len(cache) == 2 and cache.consume("expired", now - 10) is True
    assert cache.consume("live-1", now + 545) is False
    # Re-recording a key after eviction leaves no stale ordering behind.
    cache = SingleUseNonceCache(leeway_seconds=5, max_entries=1)
    assert cache.consume("a", now + 100) is True
    assert cache.consume("b", now + 50) is True  # evicts a
    assert cache.consume("a", now + 200) is True  # evicts b; a re-recorded with a later expiry
    assert cache.consume("a", now + 200) is False
    assert len(cache) == 1 and len(cache._heap) == 1
    cache.clear()
    assert len(cache) == 0 and cache._heap == []


def test_v3_nonce_shape_is_timestamp_dot_hex16():
    nonce = generate_v2_nonce()
    assert re.fullmatch(r"\d+\.[0-9a-f]{16}", nonce)
