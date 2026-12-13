"""`_serving_port_to_check` in `chutes ssh` and `chutes connect` receipt mode: the explicit
`--serving-port`, else the discovered one; an explicit port that differs from a discovered one
exits 2 before any verification or connection.
"""

import io

import pytest
from rich.console import Console

from chutes.entrypoint import confidential
from tests.test_confidential_placement_identity import Harness, _discovery, _token

COMMANDS = ["ssh", "connect"]
# case: (extra CLI arguments, discovered serving_port, serving port the verifier receives)
CASES = {
    "explicit_only": (["--serving-port", "8445"], None, 8445),
    "discovered_only": ([], 30443, 30443),
    "both_equal": (["--serving-port", "30443"], 30443, 30443),
    "neither": ([], None, None),
}


@pytest.mark.parametrize("case", sorted(CASES))
@pytest.mark.parametrize("name", COMMANDS)
def test_serving_port_to_check_reaches_the_receipt_verifier(monkeypatch, tmp_path, name, case):
    extra, discovered, expected = CASES[case]
    harness = Harness(monkeypatch, tmp_path, discovery=_discovery(serving_port=discovered))
    result = harness.run(name, *extra)
    assert result.exit_code == 0, result.output
    (kwargs,) = harness.verify_calls
    assert kwargs["serving_port"] == expected
    assert harness.pinned == ["PINNED-PEM"]


@pytest.mark.parametrize("name", COMMANDS)
def test_explicit_serving_port_differing_from_discovery_exits_2_before_any_connection(
    monkeypatch, tmp_path, name
):
    harness = Harness(monkeypatch, tmp_path, discovery=_discovery(serving_port=30443))
    stream = io.StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    result = harness.run(name, "--serving-port", "8445")
    assert result.exit_code == 1, result.output
    # No verification (no connection to the attestation port), no guest request, no pin.
    assert harness.verify_calls == [] and harness.requests == [] and harness.pinned == []
    message = " ".join(stream.getvalue().split())
    assert (
        "--serving-port 8445 differs from the serving port discovery names for this placement "
        "(30443): a discovered serving port is always checked; refusing to connect"
    ) in message


@pytest.mark.parametrize(
    "explicit,discovered,expected",
    [(8445, None, 8445), (None, 30443, 30443), (30443, 30443, 30443), (None, None, None)],
)
def test_serving_port_to_check_selects_the_port(explicit, discovered, expected):
    assert confidential._serving_port_to_check(explicit, discovered) == expected


HOST_TARGET = [
    "--host",
    "198.51.100.7",
    "--evidence-url",
    "https://api.example/instances/inst-A/evidence",
]


@pytest.mark.parametrize("name", COMMANDS)
def test_no_serving_tls_with_an_explicit_serving_port_exits_2_before_any_connection(
    monkeypatch, tmp_path, name
):
    """On a receipt-mode ``--host`` target ``--no-serving-tls`` (skip the live serving check, with
    a warning) and ``--serving-port`` (a named port is always checked) contradict each other, so
    the pair exits 2 before any verification or connection."""
    harness = Harness(monkeypatch, tmp_path)
    stream = io.StringIO()
    monkeypatch.setattr(
        confidential, "err_console", Console(file=stream, color_system=None, width=300)
    )
    result = harness.run(
        name,
        *HOST_TARGET,
        "--provision-token",
        _token(),
        "--no-serving-tls",
        "--serving-port",
        "8445",
    )
    assert result.exit_code == 1, result.output
    assert harness.verify_calls == [] and harness.requests == [] and harness.pinned == []
    message = " ".join(stream.getvalue().split())
    assert (
        "--no-serving-tls contradicts --serving-port: an explicit serving port is always "
        "checked (serving_tls); pass only one of them"
    ) in message
    # Each option alone still reaches the verifier: the named port, or no port at all.
    for extra, expected in ((["--serving-port", "8445"], 8445), (["--no-serving-tls"], None)):
        harness = Harness(monkeypatch, tmp_path)
        harness.run(name, *HOST_TARGET, "--provision-token", _token(), *extra)
        (kwargs,) = harness.verify_calls
        assert kwargs["serving_port"] == expected
