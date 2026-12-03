"""Native engine TLS stays opt-in and needs no preload interception."""

import os

import pytest

from chutes.chute.template.helpers import mtls_enabled, set_encrypted_env_var


def test_engine_mtls_opt_in_does_not_require_preload(monkeypatch):
    monkeypatch.delenv("LD_PRELOAD", raising=False)
    monkeypatch.setenv("LLM_ENGINE_MTLS_ENABLE", "1")
    assert mtls_enabled() is True
    monkeypatch.setenv("LLM_ENGINE_MTLS_ENABLE", "0")
    assert mtls_enabled() is False


def test_engine_password_replaces_the_cenc_child_entry_without_mutating_parent(monkeypatch):
    name = "VLLM_SSL_KEYFILE_PASSWORD"
    monkeypatch.delenv(name, raising=False)
    child = {f"CENC_{name}": "obsolete", "UNCHANGED": "yes"}
    set_encrypted_env_var(child, name, "ephemeral-test-password")
    assert child == {name: "ephemeral-test-password", "UNCHANGED": "yes"}
    assert name not in os.environ


@pytest.mark.parametrize("name", ["", "lowercase", "KEY=OTHER", "KEY\nOTHER"])
def test_invalid_engine_environment_name_is_rejected(name):
    with pytest.raises(ValueError):
        set_encrypted_env_var({}, name, "value")


def test_nul_engine_password_is_rejected():
    with pytest.raises(ValueError):
        set_encrypted_env_var({}, "VLLM_SSL_KEYFILE_PASSWORD", "a\x00b")
