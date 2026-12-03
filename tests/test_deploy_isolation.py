"""``chutes deploy --isolated-netuid``: a typer ``int`` in 1..65535 sent in the signed body only
when given; a 200 answer that does not echo it, or any non-200 with the option, exits 1. The
"Isolated chutes" section of docs/chutes.md names the option.
"""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from loguru import logger
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import deploy

SDK = Path(__file__).resolve().parents[1]
# The signed body's keys without the option.
BASE_KEYS = {
    "name",
    "tagline",
    "readme",
    "logo_id",
    "image",
    "public",
    "standard_template",
    "node_selector",
    "filename",
    "ref_str",
    "code",
    "concurrency",
    "max_instances",
    "mounts",
    "scaling_threshold",
    "shutdown_after_seconds",
    "allow_external_egress",
    "encrypted_fs",
    "tee",
    "lock_modules",
    "revision",
    "cords",
    "jobs",
}


def _option():
    command = typer.main.get_command(app).commands["deploy"]
    (param,) = [p for p in command.params if "--isolated-netuid" in p.opts]
    return param


def test_the_option_is_a_bounded_integer():
    param = _option()
    # typer vendors click (typer._click); compare by the type's own name and bounds.
    assert type(param.type).__name__ == "IntRange" and param.type.name == "int range"
    assert (param.type.min, param.type.max) == (1, 65535)
    assert not param.type.min_open and not param.type.max_open
    assert param.default is None
    for value in ("0", "65536", "abc"):
        answer = CliRunner().invoke(app, ["deploy", "my_chute:chute", "--isolated-netuid", value])
        assert answer.exit_code == 2, value


class _Response:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def json(self):
        return self.body

    async def text(self):
        return json.dumps(self.body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False


class _Session:
    def __init__(self, response):
        self.response, self.posts = response, []

    def post(self, path, **kwargs):
        self.posts.append((path, kwargs))
        return self.response

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False


@pytest.fixture
def world(monkeypatch, tmp_path):
    """A chute file, a fake API session, a capturing signer, prompt and error log."""
    source = tmp_path / "my_chute.py"
    source.write_text("chute = None\n")
    state = SimpleNamespace(prompts=[], signed=[], errors=[], session=None)

    def answer(status, body):
        state.session = _Session(_Response(status, body))

    def sign(payload):
        state.signed.append(payload)
        return {"X-Test": "signed"}, json.dumps(payload)

    monkeypatch.setattr(deploy, "get_config", lambda: SimpleNamespace())
    monkeypatch.setattr(deploy, "api_session", lambda config: state.session)
    monkeypatch.setattr(deploy, "sign_request", sign)
    monkeypatch.setattr("builtins.input", lambda prompt: state.prompts.append(prompt) or "y")
    sink = logger.add(lambda message: state.errors.append(str(message)), level="ERROR")
    state.answer = answer
    state.module = SimpleNamespace(__file__=str(source))
    state.chute = SimpleNamespace(
        name="my-chute",
        tagline="",
        readme="",
        image="user/image:tag",
        node_selector=SimpleNamespace(
            compute_type="cpu", model_dump=lambda: {"compute_type": "cpu"}
        ),
        standard_template=None,
        concurrency=1,
        max_instances=1,
        mounts=[],
        scaling_threshold=None,
        shutdown_after_seconds=None,
        allow_external_egress=False,
        encrypted_fs=False,
        tee=True,
        lock_modules=False,
        revision=None,
        _cords=[],
        _jobs=[],
    )
    yield state
    logger.remove(sink)


def _run(world, **kwargs):
    return asyncio.run(deploy._deploy("my_chute:chute", world.module, world.chute, **kwargs))


def test_the_option_signs_the_netuid_and_names_the_isolation(world):
    world.answer(200, {"chute_id": "c", "version": "v", "isolated_netuid": 120})
    _run(world, isolated_netuid=120)
    (body,) = world.signed
    assert set(body) == BASE_KEYS | {"isolated_netuid"} and body["isolated_netuid"] == 120
    ((path, kwargs),) = world.session.posts
    assert path == "/chutes/" and json.loads(kwargs["data"])["isolated_netuid"] == 120
    (prompt,) = world.prompts
    assert "ISOLATED for subnet netuid 120" in prompt and "permanent" in prompt
    assert world.errors == []


def test_without_the_option_the_body_and_prompt_name_no_isolation(world):
    world.answer(200, {"chute_id": "c", "version": "v", "isolated_netuid": None})
    _run(world)
    (body,) = world.signed
    assert set(body) == BASE_KEYS
    (prompt,) = world.prompts
    assert "ISOLATED" not in prompt and "netuid" not in prompt
    assert world.errors == []


@pytest.mark.parametrize("echo", ["absent", None, 59])
def test_an_answer_that_does_not_echo_the_netuid_exits_1(world, echo):
    body = {"chute_id": "c", "version": "v"}
    if echo != "absent":
        body["isolated_netuid"] = echo
    world.answer(200, body)
    with pytest.raises(SystemExit) as stopped:
        _run(world, isolated_netuid=120)
    assert stopped.value.code == 1
    assert any("NOT isolated" in message for message in world.errors)


@pytest.mark.parametrize("status", [400, 403, 409])
def test_with_the_option_every_refusal_exits_1_after_its_detail(world, status):
    detail = f"CHUTE_ISOLATION_TEST: refused with {status}"
    world.answer(status, {"detail": detail})
    with pytest.raises(SystemExit) as stopped:
        _run(world, isolated_netuid=120)
    assert stopped.value.code == 1
    assert any(detail in message for message in world.errors)


@pytest.mark.parametrize("status", [400, 403, 409])
def test_without_the_option_a_refusal_is_only_logged(world, status):
    detail = f"refused with {status}"
    world.answer(status, {"detail": detail})
    assert _run(world) is None  # logged, no exit
    assert any(detail in message for message in world.errors)


def test_the_chute_guide_documents_the_option():
    text = (SDK / "docs" / "chutes.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    start = text.index("### Isolated chutes")
    section = text[start : text.index("\n### ", start + 1)]
    assert "--isolated-netuid N" in section
    assert "`chutes-attest verify --require-isolated N`" in section
    assert "by its `chute_id`, never by its name" in section
    assert "deleting and re-creating the chute under the same name keeps it" in section
    for needle in ("snpq", "covert", "host-emulated", "platform table"):
        assert needle not in section.lower(), needle
