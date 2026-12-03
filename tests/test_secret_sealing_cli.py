import importlib.util
from pathlib import Path
import sys
import types
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
import typer
from typer.testing import CliRunner


@pytest.fixture
def setup_cli(monkeypatch):
    request = Mock(return_value={"mode": "sealed", "policy_id": "p", "chute_id": "c"})
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.vm", SimpleNamespace(request=request))
    monkeypatch.setitem(sys.modules, "chutes.config", SimpleNamespace(get_config=lambda: SimpleNamespace(auth=SimpleNamespace(user_id="owner"))))
    spec = importlib.util.spec_from_file_location("sealed_secret_cli_test", Path(__file__).parents[1] / "chutes/entrypoint/secret.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    app = typer.Typer()
    app.command()(module.create_secret)
    return app, request


def test_a_sealed_chute_refuses_an_unsealed_secret_before_any_post(setup_cli):
    app, request = setup_cli
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value", "customer-secret"])
    assert result.exit_code == 2
    request.assert_called_once_with("GET", "/secrets/mode/owned")


def test_wrong_locally_approved_policy_never_deposits_or_posts(setup_cli, monkeypatch, tmp_path):
    app, request = setup_cli
    deposit = AsyncMock()
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.custody", SimpleNamespace(
        policy_client=lambda _: (SimpleNamespace(policy_id="wrong", owner_id="owner"), None, None), deposit_value=deposit))
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value", "customer-secret",
        "--sealed", "--policy", "p", "--policy-chain", str(tmp_path / "chain"), "--signing-key", str(tmp_path / "key")])
    assert result.exit_code == 2
    deposit.assert_not_awaited()
    assert request.call_count == 1


def test_sealed_post_contains_only_opaque_envelope(setup_cli, monkeypatch, tmp_path):
    app, request = setup_cli
    request.side_effect = [{"mode": "sealed", "policy_id": "p", "chute_id": "c"}, {"sealed_secret_id": "s"}]
    envelope = SimpleNamespace(model_dump=lambda **_: {"ciphertext": "opaque-test-ciphertext"})
    deposit = AsyncMock(return_value=(envelope, None))
    custody = types.SimpleNamespace(policy_client=lambda _: (SimpleNamespace(policy_id="p", owner_id="owner"), None, None), deposit_value=deposit)
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.custody", custody)
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value", "customer-secret",
        "--sealed", "--policy", "p", "--policy-chain", str(tmp_path / "chain"), "--signing-key", str(tmp_path / "key")])
    assert result.exit_code == 0, result.output
    assert deposit.await_args.kwargs["value"] == b"customer-secret"
    assert "customer-secret" not in str(request.call_args_list)
    assert request.call_args.args == ("POST", "/secrets/sealed", {
        "chute_id": "c", "name": "TOKEN", "policy_id": "p", "envelope": {"ciphertext": "opaque-test-ciphertext"}})


# --- the value without argv (--value-file) -------------------------------------------------------


def _letters(text):
    """The letters of CLI output only: a help or error box may wrap between any two words."""
    return "".join(character for character in text.lower() if character.isalpha())


def test_value_file_content_is_the_value_less_one_trailing_newline(setup_cli, tmp_path):
    app, request = setup_cli
    request.side_effect = [{"mode": "legacy"}, {"secret_id": "s"}]
    source = tmp_path / "value"
    source.write_bytes(b" first line\nsecond line \n\n")
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value-file", str(source)])
    assert result.exit_code == 0, result.output
    assert request.call_args.args == ("POST", "/secrets/", {
        "purpose": "owned", "key": "TOKEN", "value": " first line\nsecond line \n"})


def test_value_file_dash_reads_standard_input(setup_cli):
    app, request = setup_cli
    request.side_effect = [{"mode": "legacy"}, {"secret_id": "s"}]
    arguments = ["--purpose", "owned", "--key", "TOKEN", "--value-file", "-"]
    result = CliRunner().invoke(app, arguments, input="customer-secret\n")
    assert result.exit_code == 0, result.output
    assert request.call_args.args == ("POST", "/secrets/", {
        "purpose": "owned", "key": "TOKEN", "value": "customer-secret"})


@pytest.mark.parametrize("given", [[], ["--value", "from-argv", "--value-file", "-"]], ids=["neither", "both"])
def test_exactly_one_of_value_and_value_file_is_required(setup_cli, given):
    app, request = setup_cli
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", *given], input="from-stdin\n")
    assert result.exit_code == 2
    assert "exactlyoneofvalueandvaluefile" in _letters(result.output)
    request.assert_not_called()


@pytest.mark.parametrize("content", [None, b"\xff\xfe not UTF-8"], ids=["missing", "not-utf8"])
def test_unreadable_value_file_is_refused_before_any_request(setup_cli, tmp_path, content):
    app, request = setup_cli
    source = tmp_path / "value"
    if content is not None:
        source.write_bytes(content)
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value-file", str(source)])
    assert result.exit_code == 2
    assert "valuefilemustbeareadablefileofutftext" in _letters(result.output)
    request.assert_not_called()


@pytest.mark.parametrize("content, accepted", [
    (b"x" * 65536 + b"\n", b"x" * 65536),
    (b"x" * 65537, None),
    (b"\n", None),
    (b"with\x00nul\n", None),
], ids=["largest-plus-newline", "too-large", "empty", "nul"])
def test_sealed_size_and_nul_rules_apply_to_the_file_value(setup_cli, monkeypatch, tmp_path, content, accepted):
    app, request = setup_cli
    request.side_effect = [{"mode": "sealed", "policy_id": "p", "chute_id": "c"}, {"sealed_secret_id": "s"}]
    envelope = SimpleNamespace(model_dump=lambda **_: {"ciphertext": "opaque-test-ciphertext"})
    deposit = AsyncMock(return_value=(envelope, None))
    monkeypatch.setitem(sys.modules, "chutes.entrypoint.custody", SimpleNamespace(
        policy_client=lambda _: (SimpleNamespace(policy_id="p", owner_id="owner"), None, None), deposit_value=deposit))
    source = tmp_path / "value"
    source.write_bytes(content)
    sealed = ["--sealed", "--policy", "p", "--policy-chain", str(tmp_path / "chain"), "--signing-key", str(tmp_path / "key")]
    result = CliRunner().invoke(app, ["--purpose", "owned", "--key", "TOKEN", "--value-file", str(source), *sealed])
    if accepted is None:
        assert result.exit_code == 2
        deposit.assert_not_awaited()
        assert request.call_count == 1
    else:
        assert result.exit_code == 0, result.output
        assert deposit.await_args.kwargs["value"] == accepted


def test_help_states_how_the_value_file_is_read(setup_cli):
    app, _ = setup_cli
    result = CliRunner().invoke(app, ["--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "valuefile" in _letters(result.output)
    assert "usedasisexceptforonetrailingnewlinewhichisdropped" in _letters(result.output)
