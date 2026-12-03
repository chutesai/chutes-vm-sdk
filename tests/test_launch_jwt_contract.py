"""The launch token the SDK receives is explicitly typed and carries the validator's own ss58
among its signed dispatch claims; the SDK refuses an argv ``--validator-ss58`` that differs from
that claim (defence in depth behind the guest agent's own verification) and stays a no-op for a
token without the claim.

``tests/fixtures/launch_jwt_v2.json`` holds tokens made by the Chutes validator's own signing code.
"""

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest
from loguru import logger

import chutes.entrypoint.run as run
from chutes.entrypoint import _shared

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "launch_jwt_v2.json"
LAUNCH_JWT_TYP = "chutes-launch+jwt"
LAUNCH_JWT_AUD = "chutes-launch"
LAUNCH_JWT_PURPOSE = "launch"
OTHER_SS58 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _header(token: str) -> dict:
    segment = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def test_fixture_tokens_are_typed_and_carry_the_signed_validator():
    """Every positive vector: header typ, purpose/aud, the validator_ss58 claim, and the claims
    the SDK reads through get_launch_token_data() (unverified decode, as _shared.py does)."""
    fixture = _fixture()
    constants = fixture["constants"]
    assert constants["LAUNCH_JWT_TYP"] == LAUNCH_JWT_TYP
    assert constants["LAUNCH_JWT_AUD"] == LAUNCH_JWT_AUD
    assert constants["LAUNCH_JWT_PURPOSE"] == LAUNCH_JWT_PURPOSE
    assert "validator_ss58" in constants["DISPATCH_CLAIM_NAMES"]
    for name, vector in fixture["vectors"].items():
        assert _header(vector["token"]) == {"alg": "ES256", "typ": LAUNCH_JWT_TYP}, name
        claims = jwt.decode(vector["token"], options={"verify_signature": False})
        assert claims == vector["claims"], name
        assert claims["purpose"] == LAUNCH_JWT_PURPOSE and claims["aud"] == LAUNCH_JWT_AUD
        assert claims["validator_ss58"] == fixture["inputs"]["validator_ss58"]
        assert vector["deploy_body"]["validator"] == claims["validator_ss58"]
        for claim in constants["DISPATCH_CLAIM_NAMES"]:
            assert claims[claim] == vector["dispatch"][claim], (name, claim)


def test_signed_validator_problem_helper():
    signed = _fixture()["inputs"]["validator_ss58"]
    token_data = {"validator_ss58": signed}
    assert run._signed_validator_problem(token_data, signed) is None
    problem = run._signed_validator_problem(token_data, OTHER_SS58)
    assert problem and signed in problem and OTHER_SS58 in problem
    # A missing argv never satisfies a signed claim.
    assert run._signed_validator_problem(token_data, None)
    # No claim (or a malformed one) -> no check: a token without the claim is not refused here.
    assert run._signed_validator_problem({}, OTHER_SS58) is None
    assert run._signed_validator_problem({"validator_ss58": ""}, OTHER_SS58) is None
    assert run._signed_validator_problem({"validator_ss58": None}, OTHER_SS58) is None
    assert run._signed_validator_problem({"validator_ss58": 5}, OTHER_SS58) is None
    assert run._signed_validator_problem({}, None) is None


def _td_native_env(monkeypatch, token: str | None):
    """A TD-native launch with the given launch token and NO serving credential: an argv that
    passes the validator gate reaches the TLS-credential gate, which exits 137 on its own."""
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(run, "is_td_native_env", lambda: True)
    monkeypatch.setattr(
        run,
        "miner",
        lambda: SimpleNamespace(_miner_ss58=None, _validator_ss58=None, _keypair=None),
    )
    monkeypatch.setattr(run, "Keypair", lambda **_kwargs: None)
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    for name in ("CHUTES_TEE_TLS_CERT", "CHUTES_TEE_TLS_KEY", "CHUTES_TEE_TLS_ISSUER_CERT"):
        monkeypatch.delenv(name, raising=False)
    if token is None:
        monkeypatch.delenv("CHUTES_LAUNCH_JWT", raising=False)
    else:
        monkeypatch.setenv("CHUTES_LAUNCH_JWT", token)
    _shared.get_launch_token.cache_clear()
    _shared.get_launch_token_data.cache_clear()
    _shared.is_tee_env.cache_clear()


def _run_chute_expecting_exit(validator_ss58: str | None) -> list[str]:
    """Run run_chute() to its SystemExit(137); returns the error messages logged on the way
    (the first is the gate's own; the wrapper then logs the SystemExit traceback)."""
    messages: list[str] = []
    handle = logger.add(lambda message: messages.append(message.record["message"]), level="ERROR")
    try:
        with pytest.raises(SystemExit) as excinfo:
            run.run_chute(
                "mychute:chute",
                miner_ss58=None,
                validator_ss58=validator_ss58,
                host="127.0.0.1",
                port=18123,
                logging_port=18124,
                debug=False,
                dev=False,
                dev_job_data_path=None,
                dev_job_method=None,
            )
        assert excinfo.value.code == 137
    finally:
        logger.remove(handle)
    return messages


def test_sdk_refuses_argv_validator_that_differs_from_signed_claim(monkeypatch):
    """A genuine (fixture) launch token whose validator_ss58 differs from the argv: exit 137 at
    the validator gate, before the serving-credential gate (which is not reached)."""
    fixture = _fixture()
    _td_native_env(monkeypatch, fixture["vectors"]["cpu_cord"]["token"])
    messages = _run_chute_expecting_exit(OTHER_SS58)
    assert "validator_ss58 claim" in messages[0]
    assert fixture["inputs"]["validator_ss58"] in messages[0] and OTHER_SS58 in messages[0]
    assert not any("CHUTES_TEE_TLS_CERT" in message for message in messages)


def test_sdk_accepts_token_without_the_claim(monkeypatch):
    """A token without validator_ss58 passes the validator gate (the later serving-credential
    gate is what exits here), and so does a token whose claim matches."""
    unsigned = jwt.encode(
        {"sub": "config-unsigned", "iss": "chutes", "env_type": "tee", "exp": 2000000000},
        "not-verified-by-the-sdk",
        algorithm="HS256",
    )
    _td_native_env(monkeypatch, unsigned)
    messages = _run_chute_expecting_exit(OTHER_SS58)
    assert "CHUTES_TEE_TLS_CERT" in messages[0]
    assert not any("validator_ss58 claim" in message for message in messages)

    fixture = _fixture()
    _td_native_env(monkeypatch, fixture["vectors"]["cpu_cord"]["token"])
    messages = _run_chute_expecting_exit(fixture["inputs"]["validator_ss58"])
    assert "CHUTES_TEE_TLS_CERT" in messages[0]
    assert not any("validator_ss58 claim" in message for message in messages)


class _MemberRunStarted(BaseException):
    """Raised where the run binds its native identity: past the launch-storage branch."""


def test_a_member_volume_token_starts_the_run_without_chutefs(monkeypatch):
    """The member-mode token (``storage_mode`` ``member_volume``) allows
    no storage-session exchange; the validator's answer carries no launch context or session,
    and the run goes on without ChuteFS (no context installed, no "omitted" refusal, the CPU TD
    trust check passes) to the native identity bind."""
    import chutes.entrypoint.logger as logging_server

    fixture = _fixture()
    vector = fixture["member_volume_vectors"]["cpu_job_member"]
    claims = jwt.decode(vector["token"], options={"verify_signature": False})
    assert claims == vector["claims"]
    assert claims["storage_mode"] == "member_volume"
    assert claims["member_volume"]["profile_id"] == "gcp-member-pd-v1"
    assert claims["storage_session_exchange_allowed"] is False
    assert claims["permissions"] == [] and claims["default_volume_id"] is None

    _td_native_env(monkeypatch, vector["token"])
    monkeypatch.delenv("CHUTES_NVIDIA_DEVICES", raising=False)  # a CPU TD
    monkeypatch.setenv("CHUTES_DEV_MODE", "false")  # restored after the dev-mode run

    async def no_logging_server(**_kwargs):
        return None

    async def answer(*_args, **_kwargs):
        # The verified claim answer of a member launch: no launch_context, no storage_session.
        return True, False, {"instance_id": "instance-member-0001", "code": "", "job_id": None}

    def no_context(_response):
        raise AssertionError("a member-volume launch installs no ChuteFS context")

    bound = []

    def bind(config_id, instance_id):
        bound.append((config_id, instance_id))
        raise _MemberRunStarted()

    monkeypatch.setattr(logging_server, "launch_server", no_logging_server)
    monkeypatch.setattr(run, "is_local", lambda: False)
    monkeypatch.setattr(run, "_gather_devices_and_initialize", answer)
    monkeypatch.setattr(run, "install_launch_context", no_context)
    monkeypatch.setattr(run.native_runtime, "bind", bind)
    messages: list[str] = []
    handle = logger.add(lambda message: messages.append(message.record["message"]), level="ERROR")
    try:
        with pytest.raises(_MemberRunStarted):
            run.run_chute(
                "mychute:chute",
                miner_ss58=None,
                validator_ss58=fixture["inputs"]["validator_ss58"],
                host="127.0.0.1",
                port=18125,
                logging_port=18126,
                debug=False,
                dev=True,
                dev_job_data_path=None,
                dev_job_method=None,
            )
    finally:
        logger.remove(handle)
    assert bound == [(claims["sub"], "instance-member-0001")]
    assert not any("omitted the launch-bound ChuteFS" in message for message in messages)
