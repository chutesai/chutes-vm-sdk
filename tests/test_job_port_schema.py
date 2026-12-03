"""`chutes.chute.job.Port.proto` is validated: only the declared protocols pass, and an omitted
proto is the string "tcp" (a `str = Literal[...]` annotation would make the Literal the default
value and accept every string).
"""

import pytest
from pydantic import ValidationError

from chutes.chute.job import Port


def test_invalid_proto_is_rejected():
    with pytest.raises(ValidationError):
        Port(name="x", port=8888, proto="sctp")
    with pytest.raises(ValidationError):
        Port(name="x", port=8888, proto="TCP")


def test_default_proto_is_the_string_tcp():
    port = Port(name="x", port=8888)
    assert port.proto == "tcp" and isinstance(port.proto, str)
    assert port.model_dump()["proto"] == "tcp"


@pytest.mark.parametrize("proto", ["tcp", "udp", "http"])
def test_declared_protos_are_accepted(proto):
    assert Port(name="x", port=8888, proto=proto).model_dump()["proto"] == proto


def test_the_ssh_port_passes_and_a_reserved_port_fails():
    assert Port(name="ssh", port=2202).port == 2202
    with pytest.raises(ValidationError):
        Port(name="x", port=8001)
