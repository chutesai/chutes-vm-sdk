"""The v1 state envelope in two profiles.

The ``agent`` profile must reproduce the website's ``agent_state_format_vector.json`` byte for
byte; the ``workspace`` profile is pinned by
``workspace_format_vector.json``, a vector shared with the website. Every shared fixture copy
records its SHA-256.
"""

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from chutes.workspace import envelope as e

import workspace_fakes as fakes

FIXTURES = Path(__file__).parent / "fixtures"
AGENT_FIXTURE = json.loads((FIXTURES / "agent_state_format_vector.json").read_text())
WORKSPACE_FIXTURE = json.loads((FIXTURES / "workspace_format_vector.json").read_text())


def _raw(public):
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# --- The agent profile reproduces the website's vector ----------------------------


def test_the_agent_profile_reproduces_the_backend_vector_byte_for_byte():
    vector = AGENT_FIXTURE
    part, m, c = e.encode_vector(e.AGENT, vector)
    assert part == base64.b64decode(vector["part"])
    assert m == base64.b64decode(vector["m"])
    assert c == base64.b64decode(vector["c"])
    assert hashlib.sha256(c).hexdigest() == vector["statement_sha256"]
    assert e.verify_key(e.AGENT, bytes.fromhex(vector["k_state"])).hex() == vector["verify_key"]
    assert e.decode_vector(e.AGENT, vector) == vector["members"]


def test_the_embedded_agent_vector_is_the_fixture():
    assert e.AGENT_VECTOR == {
        key: value for key, value in AGENT_FIXTURE.items() if key not in {"contract", "scope"}
    }


# --- The workspace profile's vector ------------------------------------------------


def test_the_workspace_vector_reproduces_and_is_embedded():
    vector = WORKSPACE_FIXTURE
    assert vector["contract"] == "chutes-workspace-format" and vector["profile"] == "workspace"
    for key, value in e.WORKSPACE_VECTOR.items():
        assert vector[key] == value, key
    part, m, c = e.encode_vector(e.WORKSPACE, vector)
    assert (part, m, c) == tuple(base64.b64decode(vector[name]) for name in ("part", "m", "c"))
    assert hashlib.sha256(c).hexdigest() == vector["statement_sha256"]
    assert json.loads(c)["statement"] == vector["statement"]
    assert e.decode_vector(e.WORKSPACE, vector) == vector["members"]


def test_the_workspace_vector_names_its_profile_constants():
    vector = WORKSPACE_FIXTURE
    key = bytes.fromhex(vector["key_hex"])
    assert vector["labels"] == {
        "part": e.WORKSPACE.part.decode(),
        "manifest": e.WORKSPACE.manifest.decode(),
        "commit": e.WORKSPACE.commit.decode(),
    }
    assert e.parse_key(e.WORKSPACE, vector["key_value"]) == key
    assert vector["key_value"].startswith("cws1:")
    prefix = f"w1/{vector['sid']}/{vector['seq']:012d}/"
    assert vector["object_names"] == {"p0000": prefix + "p0000", "m": prefix + "m", "c": prefix + "c"}
    # The verify key is the one derived from the raw primitives (``workspace_fakes``).
    assert vector["verify_key"] == _raw(fakes.independent_verify_key(key)).hex()
    m = base64.b64decode(vector["m"])
    assert m[:5] == b"CAS1\x01" and len(m[: e.HEADER_BYTES]) == 101
    members = vector["members"]
    assert members[0] == "workspace" and any(name.startswith("links/") for name in members)
    assert all(name == "workspace" or name.startswith(("workspace/", "links/")) for name in members)
    body = vector["body"]
    assert "hermes_zip" not in body and body["incarnation"] == vector["statement"]["incarnation"]


def test_the_profiles_differ_only_in_labels_prefix_and_objects():
    assert (e.AGENT.key_prefix, e.WORKSPACE.key_prefix) == ("cas1:", "cws1:")
    assert (e.AGENT.objects, e.WORKSPACE.objects) == ("v1", "w1")
    assert e.AGENT.commit == b"chutes-agent-state/v1/commit"
    assert e.WORKSPACE.part == b"chutes-workspace/v1/part"
    assert e.WORKSPACE.manifest == b"chutes-workspace/v1/manifest"
    assert e.WORKSPACE.commit == b"chutes-workspace/v1/commit"
    assert e.WORKSPACE.prefix("ab" * 16, 7) == f"w1/{'ab' * 16}/000000000007/"


def test_a_checkpoint_never_opens_under_the_other_profile():
    """Wrong-profile label: the agent vector's objects fail under the workspace labels."""
    vector = AGENT_FIXTURE
    key = bytes.fromhex(vector["k_state"])
    sid = bytes.fromhex(vector["sid"])
    c = base64.b64decode(vector["c"])
    m = base64.b64decode(vector["m"])
    with pytest.raises(e.RestoreFailed, match="authentication_failed"):
        e.open_statement(e.WORKSPACE, e.verify_key(e.AGENT, key), c)
    with pytest.raises(e.RestoreFailed, match="authentication_failed"):
        e.open_statement(e.WORKSPACE, e.verify_key(e.WORKSPACE, key), c)
    with pytest.raises(e.RestoreFailed, match="authentication_failed"):
        e.open_manifest(e.WORKSPACE, key, m, sid, vector["seq"], (None, None))
    e.open_manifest(e.AGENT, key, m, sid, vector["seq"], (None, None))
    assert e.verify_key(e.AGENT, key) != e.verify_key(e.WORKSPACE, key)


# --- Self-test ---------------------------------------------------------------------


def test_the_selftest_passes_and_reports_the_cryptography_version():
    result = e.selftest()
    assert result["passed"] is True
    assert result["cryptography"] == e.cryptography.__version__


@pytest.mark.parametrize("profile_vector", ["AGENT_VECTOR", "WORKSPACE_VECTOR"])
def test_the_selftest_fails_on_any_changed_vector_byte(monkeypatch, profile_vector):
    vector = dict(getattr(e, profile_vector))
    c = bytearray(base64.b64decode(vector["c"]))
    c[-5] ^= 1
    vector["c"] = base64.b64encode(bytes(c)).decode()
    monkeypatch.setattr(e, profile_vector, vector)
    assert e.selftest()["passed"] is False


# --- Keys and encodings ------------------------------------------------------------


def test_workspace_key_values_are_canonical_cws1():
    key = bytes(range(32))
    for value in (fakes.key_value(key), fakes.key_value(key, padded=False)):
        assert e.parse_key(e.WORKSPACE, value) == key
    text = fakes.key_value(key, padded=False)
    for value in (
        None,
        "",
        text[5:],
        "cas1:" + text[5:],
        "cws2:" + text[5:],
        text[:-1],
        text + "AA",
        text[:-1] + "B",  # non-zero unused bits: not canonical
        "cws1:" + base64.urlsafe_b64encode(bytes(31)).decode(),
        " " + text,
        text + "==",
    ):
        with pytest.raises(e.StateFailure, match="key_invalid"):
            e.parse_key(e.WORKSPACE, value)
    # The agent profile keeps cas1: only.
    with pytest.raises(e.StateFailure, match="key_invalid"):
        e.parse_key(e.AGENT, fakes.key_value(key))


def test_the_verify_key_is_the_independently_derived_one():
    key = os.urandom(32)
    assert e.verify_key(e.WORKSPACE, key) == _raw(fakes.independent_verify_key(key))


def test_canonical_json_is_jcs_for_the_shapes_used():
    value = {"b": [1, None, True], "a": {"z": "é\n", "y": 2**53}}
    assert e.jcs(value) == '{"a":{"y":9007199254740992,"z":"é\\n"},"b":[1,null,true]}'.encode()
    for invalid in ({"a": 1.5}, {"a": 2**53 + 1}, {"é": 1}, {1: 2}, {"a": b"x"}):
        with pytest.raises(ValueError):
            e.jcs(invalid)


def test_a_statement_must_be_canonical_and_complete():
    key = os.urandom(32)
    statement = dict(WORKSPACE_FIXTURE["statement"])
    c = e.sign_statement(e.WORKSPACE, key, statement)
    public = e.verify_key(e.WORKSPACE, key)
    assert e.open_statement(e.WORKSPACE, public, c) == statement
    spaced = json.dumps(json.loads(c)).encode()
    with pytest.raises(e.RestoreFailed, match="format_invalid"):
        e.open_statement(e.WORKSPACE, public, spaced)
    partial = dict(statement)
    del partial["created_at"]
    with pytest.raises(e.RestoreFailed, match="format_invalid"):
        e.open_statement(e.WORKSPACE, public, e.sign_statement(e.WORKSPACE, key, partial))
    with pytest.raises(e.RestoreFailed, match="authentication_failed"):
        e.open_statement(e.WORKSPACE, e.verify_key(e.WORKSPACE, os.urandom(32)), c)


def test_record_framing_boundaries():
    record = e.RECORD_CIPHER
    assert e.record_sizes(0) is None
    assert e.record_sizes(e.TAG_BYTES) is None
    assert e.record_sizes(e.TAG_BYTES + 1) == [e.TAG_BYTES + 1]
    assert e.record_sizes(record) == [record]
    assert e.record_sizes(record + e.TAG_BYTES) is None
    assert e.record_sizes(256 * record) == [record] * 256
    assert e.record_sizes(256 * record + e.TAG_BYTES + 1) is None
    assert e.framing(1) == 1 + e.TAG_BYTES
    assert e.framing(e.RECORD_BYTES) == record
    assert e.framing(e.RECORD_BYTES + 1) == record + 1 + e.TAG_BYTES
