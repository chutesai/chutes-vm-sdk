"""chutes-runtime-events/v1 in the client: a job whose signed manifest names runtime events is
checked against the machine's runtime register. The client refuses a chutes-attest that cannot
replay the log, a hardware row without the runtime-events sub-checks, a log whose recorded
placement is not the trust file's, an operator guest login this boot, and (in the direct
verification) a recorded placement other than the one an owner's volume key is for."""

import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from chutes.entrypoint import runtime_statement_check as check
from chutes.entrypoint import volume_unlock
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    CODE,
    DIGEST,
    JOB_A,
    MANIFEST,
    OWNER,
    Placement,
    attest_fixture,
    context,
    failing,
    pass_hardware,
    pins,
)

NOW = datetime(2026, 10, 16, 18, 0, 0, tzinfo=timezone.utc)
PROTOCOL = "chutes-runtime-events/v1"
RUNTIME_MANIFEST = {**MANIFEST, "runtime_events": {"protocol": PROTOCOL}}
RUNTIME_MANIFEST_BYTES = json.dumps(RUNTIME_MANIFEST, sort_keys=True).encode()


def _log(attest_rt, placement, *, extra=(), **changes):
    """A PCR15 log of this placement's agent: agent-ready, then its placement (``changes``)."""
    body = {
        "config_id": placement.config_id,
        "server_id": placement.server_id,
        "owner": OWNER,
        "job_id": placement.job_id,
        "chute_id": "chute-1",
        "container_repository": "registry.invalid/job",
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "launch_token_sha256": "01" * 32,
        "enrollment_generation": 1,
        "placement_generation": 1,
        "storage_mode": "chutefs_default",
        "isolation": {
            "isolated_netuid": None,
            "container_root": False,
            "endpoint_callers_sha256": None,
            "ssh_enabled": True,
        },
        "image_key": None,
        "volumes": [],
    }
    body.update(changes)
    events = [
        (
            attest_rt.AGENT_READY,
            {"boot_id": "b", "server_id": placement.server_id, "agent_spki_sha256": placement.agent_spki},
        ),
        (attest_rt.PLACEMENT, body),
        *extra,
    ]
    entries = []
    for label, value in events:
        raw = attest_rt.canonical(value)
        entries.append((label, raw, attest_rt.event_digest(label, raw, "sha256")))
    return attest_rt.build_document("pcr15", "0" * 64, entries)


def _guest_ops(attest_rt):
    return (
        attest_rt.GUEST_OPS,
        {
            "boot_id": "b",
            "server_id": "srv",
            "enrollment_generation": 1,
            "jti_sha256": "02" * 32,
            "ssh_key_sha256": None,
            "secrets": False,
        },
    )


@pytest.fixture
def rt(attest):
    if not check.attest_reads_runtime_events():
        pytest.fail("the test environment's chutes-attest must read runtime events (>= 0.9.0)")
    from chutes_attest import runtime_events

    return runtime_events


def _runtime_context(placement, nonce):
    sha = hashlib.sha256(RUNTIME_MANIFEST_BYTES).hexdigest()
    value = context(placement, nonce)
    value["manifest_bytes"] = base64.b64encode(RUNTIME_MANIFEST_BYTES).decode("ascii")
    value["owner_trust"] = pins(placement.job_id, manifest_sha256=sha)
    return value


def _runtime_hardware(monkeypatch, attest, *, rows=True):
    Check = attest.verifier.Check
    checks = [
        Check("hardware_signature", True, "AMD VCEK chain"),
        Check("not_debug", True),
        Check("statement_binding", True),
        Check("provider_root", True, "Google AK"),
        Check("provider_measurements", True),
    ]
    if rows:
        checks += [Check("runtime_events", True), Check("runtime_events_placement", True)]
    pass_hardware(monkeypatch, attest, checks=checks)


def _evaluate(attest, rt, monkeypatch, *, rows=True, **log_changes):
    import asyncio

    _runtime_hardware(monkeypatch, attest, rows=rows)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    extra = log_changes.pop("extra", ())
    log = _log(rt, a, extra=extra, **log_changes)
    evidence = a.evidence(
        attest, nonce, now=NOW, mutate=lambda value: value.update(runtime_events=log)
    )
    return asyncio.run(check.evaluate(evidence, _runtime_context(a, nonce), now=NOW))


def _rows(rows):
    return {row["row"]: row for row in rows}


def _sub(row, name):
    return next(item for item in row["checks"] if item["name"] == name)


# --- evaluate ----------------------------------------------------------------------------------


def test_a_recorded_placement_of_the_trust_files_job_passes(attest, rt, monkeypatch):
    passed, rows, _ = _evaluate(attest, rt, monkeypatch)
    assert passed is True, failing(rows)
    assert _sub(_rows(rows)["workload"], "recorded_placement")["status"] == "pass"


@pytest.mark.parametrize(
    "changes",
    [
        {"owner": "another-account"},
        {"container_manifest_digest": "sha256:" + "00" * 32},
        {"code_sha256": "00" * 32},
        {"job_id": "another-job"},
    ],
)
def test_a_recorded_placement_that_is_not_the_trust_files_refuses(attest, rt, monkeypatch, changes):
    passed, rows, _ = _evaluate(attest, rt, monkeypatch, **changes)
    assert passed is False
    workload = _rows(rows)["workload"]
    assert workload["status"] == "fail"
    assert _sub(workload, "recorded_placement")["status"] == "fail"


@pytest.mark.parametrize("where", ["before", "after"])
def test_guest_ops_before_or_after_the_placement_refuses(attest, rt, monkeypatch, where):
    import asyncio

    _runtime_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    log = _log(rt, a, extra=[_guest_ops(rt)])
    if where == "before":
        log["events"] = [log["events"][0], log["events"][2], log["events"][1]]
    evidence = a.evidence(
        attest, nonce, now=NOW, mutate=lambda value: value.update(runtime_events=log)
    )
    passed, rows, _ = asyncio.run(check.evaluate(evidence, _runtime_context(a, nonce), now=NOW))
    assert passed is False
    detail = _sub(_rows(rows)["workload"], "recorded_placement")["detail"]
    assert "guest_ops_seen" in detail


def test_a_hardware_row_without_the_runtime_events_subchecks_refuses(attest, rt, monkeypatch):
    passed, rows, _ = _evaluate(attest, rt, monkeypatch, rows=False)
    assert passed is False
    hardware = _rows(rows)["hardware"]
    assert hardware["status"] == "fail"
    assert {"runtime_events", "runtime_events_placement"} <= {
        item["name"] for item in hardware["checks"] if item["status"] == "fail"
    }


def test_an_image_without_runtime_events_adds_no_subcheck_and_no_line(attest, monkeypatch):
    pass_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    import asyncio

    passed, rows, _ = asyncio.run(
        check.evaluate(a.evidence(attest, nonce, now=NOW), context(a, nonce), now=NOW)
    )
    assert passed is True, failing(rows)
    assert "recorded_placement" not in {item["name"] for item in _rows(rows)["workload"]["checks"]}
    assert check.runtime_events_line({"statement": {}}, b"{}") is None


# --- the gates ---------------------------------------------------------------------------------


def test_the_reader_gate(monkeypatch):
    plain = json.dumps(MANIFEST).encode()
    assert check.manifest_runtime_events(RUNTIME_MANIFEST_BYTES) is True
    assert check.manifest_runtime_events(plain) is False
    monkeypatch.setattr(check, "attest_reads_runtime_events", lambda: False)
    assert check.runtime_events_problem(RUNTIME_MANIFEST_BYTES) == check.RUNTIME_EVENTS_ATTEST_LINE
    assert check.runtime_events_problem(plain) is None
    monkeypatch.setattr(check, "attest_reads_runtime_events", lambda: True)
    assert check.runtime_events_problem(RUNTIME_MANIFEST_BYTES) is None
    # The client floor: once set, an image without runtime events is refused (no downgrade).
    monkeypatch.setattr(check, "REQUIRE_RUNTIME_EVENTS", True)
    assert check.runtime_events_problem(plain) == check.RUNTIME_EVENTS_REQUIRED_LINE
    assert check.runtime_events_problem(RUNTIME_MANIFEST_BYTES) is None


def test_the_pass_lines(rt):
    a = Placement("A")
    log = _log(rt, a)
    line = check.runtime_events_line({"statement": {"runtime_events": log}}, RUNTIME_MANIFEST_BYTES)
    assert line.startswith("Runtime events: the machine's runtime register replays")
    assert "earlier placement" not in line
    report = dict(log, register="report-data", baseline=None)
    assert "bare-metal SEV-SNP" in check.runtime_events_line(
        {"statement": {"runtime_events": report}}, RUNTIME_MANIFEST_BYTES
    )


# --- the direct verification and the owner's volume key ---------------------------------------


def _result(placement=None, *, row=True, passed=True, skipped=False):
    rows = {"runtime_events": SimpleNamespace(passed=passed, skipped=skipped)} if row else {}
    return SimpleNamespace(
        check=lambda name: rows.get(name),
        runtime_events={"placement": placement} if placement is not None else None,
    )


def test_direct_recorded_placement():
    plain = json.dumps(MANIFEST).encode()
    assert check.direct_recorded_placement(_result(), plain) is None
    placed = {"config_id": "cfg-A"}
    assert check.direct_recorded_placement(_result(placed), RUNTIME_MANIFEST_BYTES) == placed
    assert check.direct_recorded_placement(_result(skipped=True), RUNTIME_MANIFEST_BYTES) is None
    with pytest.raises(ValueError):
        check.direct_recorded_placement(_result(row=False), RUNTIME_MANIFEST_BYTES)
    with pytest.raises(ValueError):
        check.direct_recorded_placement(_result(passed=False), RUNTIME_MANIFEST_BYTES)


def _trust(**changes):
    value = {
        "owner": OWNER,
        "review": {"job_id": JOB_A},
        "workload": {"container_manifest_digest": DIGEST, "code_sha256": CODE},
    }
    return SimpleNamespace(value=value)


def test_the_volume_key_goes_only_to_the_recorded_placement(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(RUNTIME_MANIFEST_BYTES)
    placed = {
        "config_id": "cfg-A",
        "owner": OWNER,
        "job_id": JOB_A,
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "volumes": [{"kind": "member", "id": "vol-1", "custody": "owner"}],
    }
    expected = volume_unlock._trust_expectation(_trust())
    volume_unlock._require_recorded_placement(_result(placed), manifest, "cfg-A", "vol-1", expected)
    for changes, config_id, volume in (
        ({}, "cfg-B", "vol-1"),
        ({}, "cfg-A", "vol-2"),
        ({"job_id": "other-job"}, "cfg-A", "vol-1"),
        ({"owner": "another-account"}, "cfg-A", "vol-1"),
        ({"container_manifest_digest": "sha256:" + "00" * 32}, "cfg-A", "vol-1"),
        ({"code_sha256": "00" * 32}, "cfg-A", "vol-1"),
    ):
        with pytest.raises(volume_unlock.UnlockRefusal) as refused:
            volume_unlock._require_recorded_placement(
                _result({**placed, **changes}), manifest, config_id, volume, expected
            )
        assert refused.value.code == "placement_mismatch"
    with pytest.raises(volume_unlock.UnlockRefusal) as refused:
        volume_unlock._require_recorded_placement(
            _result(row=False), manifest, "cfg-A", "vol-1", expected
        )
    assert refused.value.code == "runtime_events_unverified"
    plain = tmp_path / "plain.json"
    plain.write_bytes(json.dumps(MANIFEST).encode())
    volume_unlock._require_recorded_placement(_result(row=False), plain, "cfg-B", "y", expected)
    with pytest.raises(volume_unlock.UnlockRefusal) as refused:
        volume_unlock._require_recorded_placement(
            _result(placed), tmp_path / "missing.json", "cfg-A", "vol-1", expected
        )
    assert refused.value.code == "manifest_unreadable"
