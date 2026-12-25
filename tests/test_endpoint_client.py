"""``chutes.endpoint.EndpointClient`` against a fake site validator whose E2E relay ends in the
SDK's own instance side (``CpuE2EHandle``): verify before encrypting, the verdict cache, nonces,
streaming, the plaintext owner-mode relay and the pinned TLS."""

import datetime as dt
import http.server
import ipaddress
import json
import ssl
import threading

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from chutes.endpoint import client as client_module  # noqa: E402
from chutes.endpoint import crypto  # noqa: E402
from chutes.endpoint import trust as endpoint_trust  # noqa: E402
from chutes.endpoint import (  # noqa: E402
    EndpointClient,
    EndpointError,
    EndpointHTTPError,
    EndpointRefusal,
    EndpointVerificationFailed,
)
from endpoint_support import (  # noqa: E402
    CALLER,
    ENDPOINT_ID,
    KEY,
    OTHER_CALLER,
    FakeResponse,
    FakeValidator,
    Instance,
    endpoint_document,
    endpoint_trust_object,
    endpoint_view,
    gcp_deployment,
)
from runtime_statement_support import attest_fixture, pass_hardware  # noqa: E402, F401


@pytest.fixture
def ca_file(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("test CA\n")
    return path


def _setup(attest, monkeypatch, ca_file, *, mode="isolated", instance=None, view=True):
    """The client against the fake validator; ``view``: True for the endpoint's own current view
    (as the website relays it), a dict of view changes, or None for no view source."""
    pass_hardware(monkeypatch, attest)
    instance = instance or Instance()
    validator = FakeValidator(attest, instance)
    value = endpoint_document(gcp_deployment(), mode=mode)
    trust = endpoint_trust_object(value)
    validator.view_reads = 0
    validator.view = endpoint_view(value, **(view if isinstance(view, dict) else {}))

    def read_view(endpoint_id):
        assert endpoint_id == ENDPOINT_ID
        validator.view_reads += 1
        validator.events.append("view")
        return validator.view

    calls = []
    real = crypto.encrypt_request

    def recording(key, body, **binding):
        validator.events.append("encrypt")
        calls.append((key, body))
        validator.bindings.append(binding)
        return real(key, body, **binding)

    validator.bindings = []

    monkeypatch.setattr(crypto, "encrypt_request", recording)
    client = EndpointClient(
        endpoint_trust.VALIDATOR_ORIGINS["vms"],
        ENDPOINT_ID,
        KEY,
        trust,
        ca_file=ca_file,
        session=validator.session(),
        view=read_view if view is not None else None,
    )
    return client, validator, instance, calls


def test_a_call_verifies_then_encrypts_then_relays(attest, monkeypatch, ca_file):
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    answer = client.call("/v1/compress", {"text": "hello"})
    assert answer == {"path": "/v1/compress", "received": {"text": "hello"}}
    assert validator.events == ["instances", "view", "evidence", "encrypt", "e2e"]
    # Encrypted to the attested key, which is the instance's own.
    assert calls == [(instance.e2e_pubkey, {"text": "hello"})]
    e2e = validator.requests[-1]
    assert e2e["headers"]["X-Instance-Id"] == instance.instance_id
    assert e2e["headers"]["X-E2E-Path"] == "/v1/compress"
    assert e2e["headers"]["Content-Type"] == "application/octet-stream"
    assert b"hello" not in e2e["data"]
    evidence = validator.requests[1]
    assert evidence["params"]["instance_id"] == instance.instance_id
    assert (
        len(evidence["params"]["nonce"]) == 64
        and evidence["params"]["nonce"] == evidence["params"]["nonce"].lower()
    )
    int(evidence["params"]["nonce"], 16)
    assert all(row["status"] == "pass" for row in client.last_rows)
    assert client.last_rows[0]["row"] == "callers" and CALLER in client.last_rows[0]["detail"]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(
            lambda v: v["workload"].update(owner="99999999-9999-4999-8999-999999999999"), id="owner"
        ),
        pytest.param(
            lambda v: v["workload"].update(chute_id="88888888-8888-4888-8888-888888888888"),
            id="chute",
        ),
        pytest.param(
            lambda v: (v["workload"].update(kind="chute"), v["workload"].pop("endpoint_isolation")),
            id="kind",
        ),
        pytest.param(lambda v: v["keys"].update(serving_spki_sha256="e" * 64), id="serving_spki"),
        pytest.param(
            lambda v: v["workload"].update(container_manifest_digest="sha256:" + "0" * 64),
            id="digest",
        ),
        pytest.param(lambda v: v["posture"].update(debug_attribute=True), id="debug"),
    ],
)
def test_no_encryption_happens_when_any_check_fails(attest, monkeypatch, ca_file, mutate):
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    instance.mutate = mutate
    with pytest.raises(EndpointVerificationFailed) as raised:
        client.call("/v1/compress", {"text": "secret"})
    assert calls == [] and "encrypt" not in validator.events and "e2e" not in validator.events
    assert validator.events == ["instances", "view", "evidence"]
    assert raised.value.rows and any(row["status"] == "fail" for row in raised.value.rows)
    assert "nothing was encrypted or sent" in str(raised.value)


@pytest.mark.parametrize(
    "instance_kwargs, mutate, code",
    [
        ({"isolation_callers": None}, None, "endpoint_isolation_unattested"),
        ({"isolation_callers": [OTHER_CALLER]}, None, "endpoint_isolation_callers_mismatch"),
        (
            {},
            lambda v: v["workload"]["endpoint_isolation"].update(enforced=["no_egress"]),
            "endpoint_isolation_unenforced",
        ),
    ],
    ids=["unattested", "other-callers", "unenforced"],
)
def test_an_isolated_endpoint_whose_machine_does_not_state_its_isolation_is_refused(
    attest, monkeypatch, ca_file, instance_kwargs, mutate, code
):
    """No fallback to the validator's word: the view's callers are the trust file's (its row
    passes); the machine's statement is what decides."""
    instance = Instance(**instance_kwargs)
    instance.mutate = mutate
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, instance=instance)
    with pytest.raises(EndpointVerificationFailed) as raised:
        client.call("/v1/compress", {"text": "secret"})
    assert raised.value.code == code
    assert f"Endpoint call refused ({code})" in str(raised.value)
    assert calls == [] and "encrypt" not in validator.events and "e2e" not in validator.events
    assert raised.value.rows[0]["row"] == "callers" and raised.value.rows[0]["status"] == "pass"


@pytest.mark.parametrize("stream", [False, True], ids=["call", "stream"])
def test_an_unattested_isolated_instance_is_refused_before_any_e2e_v2_step(
    attest, monkeypatch, ca_file, stream
):
    """E2E v2 with guest-enforced isolation: an isolated trust file against a statement without
    ``workload.endpoint_isolation`` raises ``endpoint_isolation_unattested`` before any E2E v2
    step: no request blob is encrypted or relayed, no admission nonce is taken from the listing,
    and no verdict is kept for the instance."""
    instance = Instance(isolation_callers=None)
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, instance=instance)
    path = "/v1/stream" if stream else "/v1/compress"
    with pytest.raises(EndpointVerificationFailed) as raised:
        client.call(path, {"text": "secret"}, stream=stream)
    assert raised.value.code == "endpoint_isolation_unattested"
    assert validator.events == ["instances", "view", "evidence"]
    assert calls == [] and validator.bindings == [] and validator.blobs == []
    listed = client._listing["instances"][instance.instance_id]["nonces"]
    assert len(listed) == 10 and set(listed) <= validator.issued_nonces
    assert client._verdicts == {}


def test_a_listing_key_other_than_the_attested_one_is_never_encrypted_to(
    attest, monkeypatch, ca_file
):
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    validator.entry_changes = {"e2e_pubkey": Instance().e2e_pubkey}
    with pytest.raises(EndpointVerificationFailed):
        client.call("/v1/compress", {"a": 1})
    assert calls == [] and "e2e" not in validator.events


def test_a_stale_statement_is_refused_before_encryption(attest, monkeypatch, ca_file):
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    instance.evidence_options = {"issued_delta": -600.0}
    with pytest.raises(EndpointVerificationFailed) as raised:
        client.call("/v1/compress", {"a": 1})
    # The caller-set row (checked first, from the view) passes; the statement row fails.
    rows = raised.value.rows
    assert [row["row"] for row in rows[:2]] == ["callers", "statement"]
    assert rows[0]["status"] == "pass" and rows[1]["status"] == "fail"
    assert calls == []


def test_the_verdict_is_cached_for_at_most_900_seconds(attest, monkeypatch, ca_file):
    clock = [1000.0]
    monkeypatch.setattr(client_module, "_monotonic", lambda: clock[0])
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    client.call("/v1/compress", {"a": 2})
    # One verification; the second call reuses the listing's nonces.
    assert validator.events.count("evidence") == 1 and validator.events.count("instances") == 1
    clock[0] += 899
    client.call("/v1/compress", {"a": 3})
    assert validator.events.count("evidence") == 1
    clock[0] += 2
    client.call("/v1/compress", {"a": 4})
    assert validator.events.count("evidence") == 2
    assert client_module.MAX_CACHE_SECONDS == 900
    longer = EndpointClient(
        endpoint_trust.VALIDATOR_ORIGINS["vms"],
        ENDPOINT_ID,
        KEY,
        client.trust,
        ca_file=ca_file,
        cache_seconds=5000,
        session=validator.session(),
    )
    assert longer.cache_seconds == 900


def test_a_new_key_for_a_cached_instance_is_verified_again(attest, monkeypatch, ca_file):
    clock = [1000.0]
    monkeypatch.setattr(client_module, "_monotonic", lambda: clock[0])
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    # The instance's runtime restarted with a new ML-KEM key under the same instance id; the
    # listing's nonces expire, so the next call lists again while the verdict is still fresh.
    fresh = Instance()
    instance.handle, instance.e2e_pubkey = fresh.handle, fresh.e2e_pubkey
    clock[0] += 60
    assert client.call("/v1/compress", {"a": 2})["received"] == {"a": 2}
    assert validator.events[5:] == ["instances", "view", "evidence", "encrypt", "e2e"]
    assert calls[-1][0] == fresh.e2e_pubkey


def test_each_relay_spends_one_listed_nonce_and_a_refused_nonce_lists_again(
    attest, monkeypatch, ca_file
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    first = validator.requests[-1]["headers"]["X-E2E-Nonce"]
    client.call("/v1/compress", {"a": 2})
    second = validator.requests[-1]["headers"]["X-E2E-Nonce"]
    assert first != second
    validator.answers["e2e"] = FakeResponse(403, {"detail": {"code": "endpoint_nonce_invalid"}})
    assert client.call("/v1/compress", {"a": 3})["received"] == {"a": 3}
    # Encrypted once; the same blob is sent again to the same instance with a fresh nonce.
    assert validator.events[-4:] == ["encrypt", "e2e", "instances", "e2e"]
    first_try, retry = [r for r in validator.requests if r["route"] == "/e2e"][-2:]
    assert first_try["data"] == retry["data"]
    assert first_try["headers"]["X-Instance-Id"] == retry["headers"]["X-Instance-Id"]
    assert first_try["headers"]["X-E2E-Nonce"] != retry["headers"]["X-E2E-Nonce"]
    # Not verified again: the verdict stays bound to the key it verified.
    assert validator.events.count("evidence") == 1


def test_streaming_adds_stream_true_and_decrypts_each_chunk(attest, monkeypatch, ca_file):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file)
    chunks = list(client.call("/v1/stream", {"text": "t"}, stream=True))
    assert calls[0][1] == {"text": "t", "stream": True}
    assert validator.received["stream_options"] == {
        "include_usage": True,
        "continuous_usage_stats": True,
    }
    assert b"".join(chunks) == (
        b'data: {"n": 0, "got": "t"}\n\ndata: {"n": 1, "got": "t"}\n\ndata: {"n": 2, "got": "t"}\n\n'
        b"data: [DONE]\n\n"
    )


def test_a_stream_without_its_init_or_with_a_changed_chunk_is_refused(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(
        200, headers={"Content-Type": "text/event-stream"}, chunks=[b'data: {"e2e": "AAAA"}\n\n']
    )
    with pytest.raises(crypto.E2EError, match="before e2e_init"):
        list(client.call("/v1/stream", {}, stream=True))
    validator.answers["e2e"] = FakeResponse(
        200, headers={"Content-Type": "text/event-stream"}, chunks=[b"\n"]
    )
    with pytest.raises(crypto.E2EError, match="without e2e_init"):
        list(client.call("/v1/stream", {}, stream=True))


@pytest.mark.parametrize(
    "path, body, stream, code",
    [
        ("/v1/other", {}, False, "endpoint_route_undeclared"),
        ("/v1/stream", {}, False, "endpoint_stream_mismatch"),
        ("/v1/compress", {}, True, "endpoint_stream_mismatch"),
        ("/v1/stream", {"stream": False}, True, "endpoint_body_invalid"),
        ("/v1/compress", {"stream": True}, False, "endpoint_body_invalid"),
        ("/v1/compress", ["a"], False, "endpoint_body_invalid"),
    ],
)
def test_requests_the_routes_cannot_take_are_refused_before_any_request(
    attest, monkeypatch, ca_file, path, body, stream, code
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    with pytest.raises(EndpointRefusal) as raised:
        client.call(path, body, stream=stream)
    assert raised.value.code == code and validator.events == []


def test_validator_refusals_carry_their_code(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    validator.answers["instances"] = FakeResponse(
        503, {"detail": {"code": "endpoint_no_instance"}}, headers={"Retry-After": "5"}
    )
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {})
    assert (raised.value.status, raised.value.code, raised.value.retry_after) == (
        503,
        "endpoint_no_instance",
        5,
    )
    validator.answers["instances"] = FakeResponse(401, {"detail": {"code": "endpoint_key_invalid"}})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {})
    assert raised.value.code == "endpoint_key_invalid"


def test_an_error_after_decryption_is_the_instance_s_sealed_answer(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    validator.app = lambda path, body: (422, {"detail": "the app refused", "got": body})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"text": "x"})
    error = raised.value
    assert error.status == 422 and error.code is None and error.encrypted is True
    assert error.detail == {"detail": "the app refused", "got": {"text": "x"}}
    assert "the instance's encrypted answer" in str(error)


def test_a_refusal_before_decryption_is_surfaced_as_plaintext(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(400, {"detail": "E2E decryption failed"})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 1})
    error = raised.value
    assert (error.status, error.code, error.encrypted) == (400, None, False)
    assert error.detail == "E2E decryption failed" and "plaintext" in str(error)
    validator.answers["e2e"] = FakeResponse(502, {"detail": {"code": "endpoint_upstream_failed"}})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 2})
    assert raised.value.code == "endpoint_upstream_failed" and raised.value.encrypted is False


def test_the_relay_s_stream_lines_decrypt_and_others_are_ignored(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    real = validator._e2e

    def with_extra_lines(headers, data):
        response = real(headers, data)
        joined = b"".join(response._chunks)
        response._chunks = [b": comment\n", b'data: {"usage": {"t": 1}}\n\n', joined]
        return response

    validator._e2e = with_extra_lines
    chunks = list(client.call("/v1/stream", {"text": "y"}, stream=True))
    assert b"".join(chunks).endswith(b"data: [DONE]\n\n")


# --- E2E v2: what the relay cannot do unnoticed -------------------------------------------------


def test_the_request_is_bound_to_the_endpoint_instance_route_and_stream(
    attest, monkeypatch, ca_file
):
    client, validator, instance, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    list(client.call("/v1/stream", {"text": "t"}, stream=True))
    assert validator.bindings == [
        {
            "endpoint_id": ENDPOINT_ID,
            "instance_id": instance.instance_id,
            "path": "/v1/compress",
            "stream": False,
        },
        {
            "endpoint_id": ENDPOINT_ID,
            "instance_id": instance.instance_id,
            "path": "/v1/stream",
            "stream": True,
        },
    ]


def _relay_changes(validator, change):
    """The relay changes what it relays: ``change(headers, data)`` returns the headers and data
    it passes on (the client's own request is recorded unchanged)."""
    real = validator._e2e

    def relayed(headers, data):
        headers, data = change(dict(headers), data)
        return real(headers, data)

    validator._e2e = relayed


def test_a_request_delivered_to_another_route_is_refused_by_the_instance(
    attest, monkeypatch, ca_file
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    validator.app = lambda path, body: (_ for _ in ()).throw(AssertionError("app reached"))
    _relay_changes(validator, lambda headers, data: ({**headers, "X-E2E-Path": "/v1/stream"}, data))
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"text": "x"})
    error = raised.value
    assert (error.status, error.code, error.encrypted) == (403, "e2e_v2_wrong_path", False)


def test_a_replayed_request_is_refused_by_the_instance(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    # The relay replays the first request in place of the second (with the second's nonce).
    _relay_changes(validator, lambda headers, data: (headers, validator.blobs[0]))
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 2})
    assert (raised.value.status, raised.value.code) == (409, "e2e_v2_replayed")


@pytest.mark.parametrize("presented", [200, 201, 500])
def test_a_sealed_error_presented_with_another_status_is_refused(
    attest, monkeypatch, ca_file, presented
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    validator.app = lambda path, body: (422, {"detail": "the app refused"})
    real = validator._e2e

    def restatus(headers, data):
        response = real(headers, data)
        response.status_code = presented
        return response

    validator._e2e = restatus
    with pytest.raises(
        crypto.E2EError, match=f"presented HTTP {presented}; the instance sealed 422"
    ):
        client.call("/v1/compress", {"text": "x"})


def test_a_sealed_success_presented_as_an_error_is_refused(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    real = validator._e2e

    def restatus(headers, data):
        response = real(headers, data)
        response.status_code = 503
        return response

    validator._e2e = restatus
    with pytest.raises(crypto.E2EError, match="presented HTTP 503; the instance sealed 200"):
        client.call("/v1/compress", {"text": "x"})


@pytest.mark.parametrize(
    "answer",
    [
        FakeResponse(200, {"path": "/v1/compress", "received": {"text": "x"}}),
        FakeResponse(200, b"", headers={"Content-Type": "application/octet-stream"}),
        FakeResponse(204, b""),
    ],
)
def test_an_unsealed_success_is_never_a_success(attest, monkeypatch, ca_file, answer):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = answer
    with pytest.raises(crypto.E2EError):
        client.call("/v1/compress", {"text": "x"})


def test_another_request_s_answer_is_refused(attest, monkeypatch, ca_file):
    """A swapped answer: the relay answers the second call with the first call's sealed
    answer."""
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    real = validator._e2e
    answers = []

    def keep(headers, data):
        response = real(headers, data)
        answers.append(response)
        return response

    validator._e2e = keep
    assert client.call("/v1/compress", {"a": 1})["received"] == {"a": 1}
    first = answers[0]
    validator._e2e = lambda headers, data: (real(headers, data), first)[1]
    with pytest.raises(crypto.E2EError, match="this request"):
        client.call("/v1/compress", {"a": 2})


@pytest.mark.parametrize(
    "refusal",
    [(403, "endpoint_nonce_invalid"), (409, "endpoint_instance_not_ready")],
)
def test_one_call_never_runs_the_application_twice(attest, monkeypatch, ca_file, refusal):
    """The relay delivers the first attempt (the application runs), then presents an unsealed
    refusal the client resends after. The resend is the same blob to the same instance, which
    refuses it as a replay: the application ran exactly once, and the caller is told its answer
    was lost, not given a second run's answer."""
    client, validator, instance, _ = _setup(attest, monkeypatch, ca_file)
    runs = []

    def app(path, body):
        runs.append(body)
        return {"path": path, "received": body}

    validator.app = app
    real = validator._e2e
    status, code = refusal
    attempts = []

    def deliver_then_refuse(headers, data):
        attempts.append(data)
        response = real(headers, data)
        if len(attempts) == 1:
            return FakeResponse(status, {"detail": {"code": code}})
        return response

    validator._e2e = deliver_then_refuse
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"charge": 1})
    assert (raised.value.status, raised.value.code) == (409, "e2e_v2_replayed")
    assert runs == [{"charge": 1}]
    assert len(attempts) == 2 and attempts[0] == attempts[1]


def test_the_resend_goes_to_the_same_instance_or_nowhere(attest, monkeypatch, ca_file):
    client, validator, instance, calls = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(403, {"detail": {"code": "endpoint_nonce_invalid"}})
    # The instance is listed again with another key: the call fails, nothing is sent again.
    validator.entry_changes = {"e2e_pubkey": Instance().e2e_pubkey}
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"a": 1})
    assert raised.value.code == "endpoint_instance_changed"
    assert "not sent again" in raised.value.text
    assert validator.events[-3:] == ["encrypt", "e2e", "instances"] and len(calls) == 2


def test_every_failure_of_a_call_is_an_endpoint_error(attest, monkeypatch, ca_file):
    """The answer's binding failures are ``EndpointError``s (and still ``ValueError``s)."""
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    assert issubclass(crypto.E2EError, EndpointError) and issubclass(crypto.E2EError, ValueError)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(200, {"not": "sealed"})
    with pytest.raises(EndpointError, match="not a success"):
        client.call("/v1/compress", {"a": 1})
    real = validator._e2e

    def restatus(headers, data):
        response = real(headers, data)
        response.status_code = 201
        return response

    validator._e2e = restatus
    with pytest.raises(EndpointError, match="presented HTTP 201"):
        client.call("/v1/compress", {"a": 2})


def test_a_busy_refusal_is_retryable_and_not_resent(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(503, {"detail": {"code": "e2e_v2_busy"}})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 1})
    error = raised.value
    assert (error.status, error.code, error.retryable, error.encrypted) == (
        503,
        "e2e_v2_busy",
        True,
        False,
    )
    assert validator.events[-2:] == ["encrypt", "e2e"]
    validator.answers["e2e"] = FakeResponse(400, {"detail": {"code": "e2e_v2_stale"}})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 2})
    assert raised.value.retryable is False


@pytest.fixture
def waits(monkeypatch):
    from chutes.util import rate_limit

    found = []
    monkeypatch.delenv(rate_limit.WAIT_ENV, raising=False)
    monkeypatch.setattr(rate_limit, "_sleep", found.append)
    return found


def _busy(retry_after, times=1, detail="EVIDENCE_BUSY"):
    """The evidence route's answer: busy ``times`` times, then the evidence. Second value: the
    nonces it was asked for."""
    asked = []

    def install(validator):
        def answer(request):
            asked.append(request["params"]["nonce"])
            if len(asked) < times:
                validator.answers["evidence"] = answer
            headers = {"Retry-After": retry_after} if retry_after else None
            return FakeResponse(429, {"detail": detail}, headers=headers)

        validator.answers["evidence"] = answer

    return install, asked


def test_a_busy_machine_is_asked_again_for_another_nonce(attest, monkeypatch, ca_file, waits):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    install, asked = _busy("10", times=2)
    install(validator)
    assert client.call("/v1/compress", {"a": 0})["received"] == {"a": 0}
    assert waits == [10, 10] and len(set(asked)) == 2
    assert validator.events.count("evidence") == 3


def test_a_machine_that_stays_busy_ends_the_call_before_anything_is_encrypted(
    attest, monkeypatch, ca_file, waits
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    install, _asked = _busy("10", times=9)
    install(validator)
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 0})
    assert raised.value.status == 429 and raised.value.retryable
    assert waits == [10] * 4 and "encrypt" not in validator.events
    # A time beyond the budget is not waited for.
    waits.clear()
    install, _asked = _busy("301")
    install(validator)
    with pytest.raises(EndpointHTTPError):
        client.call("/v1/compress", {"a": 0})
    assert waits == []


def test_a_limit_that_names_no_time_is_not_asked_again(attest, monkeypatch, ca_file, waits):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    install, asked = _busy(None, detail={"code": "endpoint_monthly_limit"})
    install(validator)
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 0})
    assert raised.value.code == "endpoint_monthly_limit" and waits == [] and len(asked) == 1


def test_an_unsealed_answer_is_read_only_up_to_its_bound(attest, monkeypatch, ca_file):
    """The client never holds more than ``MAX_UNSEALED_BYTES`` of a plaintext answer."""
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    big = b'{"detail": "' + b"x" * (client_module.MAX_UNSEALED_BYTES + 1) + b'"}'
    validator.answers["e2e"] = FakeResponse(502, big, headers={"Content-Type": "application/json"})
    with pytest.raises(EndpointError, match="exceeds"):
        client.call("/v1/compress", {"a": 1})


def _drop_data(lines):
    return lines[:2] + lines[3:]


def _swap_data(lines):
    return [lines[0], lines[1], lines[3], lines[2], *lines[4:]]


@pytest.mark.parametrize(
    "mutate, match",
    [
        pytest.param(_drop_data, "chunk 2 arrived where chunk 1 was due", id="dropped"),
        pytest.param(_swap_data, "chunk 2 arrived where chunk 1 was due", id="reordered"),
        pytest.param(lambda lines: lines[:-1], "without its sealed end", id="missing-end"),
        pytest.param(lambda lines: lines[:3], "without its sealed end", id="truncated"),
        pytest.param(lambda lines: [lines[0], *lines[2:]], "chunk 1 arrived", id="missing-head"),
    ],
)
def test_a_dropped_reordered_or_cut_stream_is_refused(attest, monkeypatch, ca_file, mutate, match):
    client, validator, instance, _ = _setup(attest, monkeypatch, ca_file)
    assert len(b"".join(client.call("/v1/stream", {"text": "t"}, stream=True))) > 0
    instance.stream_mutate = mutate
    with pytest.raises(crypto.E2EError, match=match):
        list(client.call("/v1/stream", {"text": "t"}, stream=True))


def test_a_stream_s_chunks_come_as_they_arrive_and_its_end_last(attest, monkeypatch, ca_file):
    client, validator, instance, _ = _setup(attest, monkeypatch, ca_file)
    instance.stream_mutate = lambda lines: lines[:-1]
    chunks = client.call("/v1/stream", {"text": "t"}, stream=True)
    received = []
    with pytest.raises(crypto.E2EError, match="without its sealed end"):
        for chunk in chunks:
            received.append(chunk)
    # Every part before the cut was delivered; the stream is never complete without its end.
    assert received == [
        b'data: {"n": 0, "got": "t"}\n\n',
        b'data: {"n": 1, "got": "t"}\n\n',
        b'data: {"n": 2, "got": "t"}\n\n',
        b"data: [DONE]\n\n",
    ]


# --- the caller set -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change, code, text",
    [
        ({"callers": [CALLER, OTHER_CALLER]}, "endpoint_callers_changed", f"added {OTHER_CALLER}"),
        ({"callers": [OTHER_CALLER]}, "endpoint_callers_changed", f"removed {CALLER}"),
        ({"mode": "owner", "callers": []}, "endpoint_callers_changed", "removed"),
        ({"routes": [{"path": "/v1/other", "stream": False}]}, "endpoint_view_changed", "routes"),
        (
            {"owner_id": "99999999-9999-4999-8999-999999999999"},
            "endpoint_view_changed",
            "owner",
        ),
    ],
)
def test_a_changed_view_refuses_before_any_evidence_or_encryption(
    attest, monkeypatch, ca_file, change, code, text
):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, view=change)
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"text": "secret"})
    assert raised.value.code == code and text in raised.value.text
    assert validator.events == ["instances", "view"] and calls == []


def test_without_a_view_source_the_caller_set_is_unchecked_and_refused(
    attest, monkeypatch, ca_file
):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, view=None)
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"text": "secret"})
    assert raised.value.code == "endpoint_callers_unchecked"
    assert validator.events == ["instances"] and calls == []


def test_a_view_that_cannot_be_read_or_is_another_endpoint_s_refuses(attest, monkeypatch, ca_file):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file)
    client._view_source = lambda endpoint_id: (_ for _ in ()).throw(ValueError("session ended"))
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"a": 1})
    assert (
        raised.value.code == "endpoint_callers_unchecked" and "session ended" in raised.value.text
    )
    validator.view = {**validator.view, "endpoint_id": "77777777-7777-4777-8777-777777777777"}
    client._view_source = lambda endpoint_id: validator.view
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"a": 1})
    assert raised.value.code == "endpoint_callers_unchecked" and calls == []


def test_callers_in_the_listing_are_used_when_the_validator_names_them(
    attest, monkeypatch, ca_file
):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, view=None)
    real = validator.handle

    def listing_with_callers(method, url, params, headers, data, json_body):
        response = real(method, url, params, headers, data, json_body)
        if url.endswith("/instances"):
            body = json.loads(b"".join(response._chunks))
            response = FakeResponse(200, {**body, "callers": validator.listed_callers})
        return response

    validator.handle = listing_with_callers
    validator.listed_callers = [CALLER]
    assert client.call("/v1/compress", {"a": 1})["received"] == {"a": 1}
    assert "view" not in validator.events
    client.forget()
    validator.listed_callers = [CALLER, OTHER_CALLER]
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {"a": 2})
    assert raised.value.code == "endpoint_callers_changed" and len(calls) == 1


def test_the_view_is_checked_once_per_verdict(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    for n in range(3):
        client.call("/v1/compress", {"n": n})
    assert validator.view_reads == 1 and validator.events.count("evidence") == 1


# --- validator refusals --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status, code, retry_after",
    [
        (429, "endpoint_busy", "1"),
        (429, "endpoint_nonce_limit", "60"),
        (429, "endpoint_caller_monthly_limit", None),
        (502, "endpoint_response_too_large", None),
        (503, "endpoint_limiter_unavailable", None),
        (418, "endpoint_some_future_code", None),
    ],
)
def test_validator_codes_are_surfaced_verbatim(
    attest, monkeypatch, ca_file, status, code, retry_after
):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(
        status,
        {"detail": {"code": code}},
        headers={"Retry-After": retry_after} if retry_after else None,
    )
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"a": 1})
    error = raised.value
    assert (error.status, error.code, error.encrypted) == (status, code, False)
    assert error.retry_after == (int(retry_after) if retry_after else None)
    assert code in str(error)


def test_an_instance_not_ready_lists_again_once(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 0})
    validator.answers["e2e"] = FakeResponse(
        409, {"detail": {"code": "endpoint_instance_not_ready"}}
    )
    assert client.call("/v1/compress", {"a": 1})["received"] == {"a": 1}
    assert validator.events[-4:] == ["encrypt", "e2e", "instances", "e2e"]


def test_the_verification_runs_under_the_amd_kds_reuse(attest, monkeypatch, ca_file):
    import contextlib

    from chutes.endpoint import verify
    from chutes.entrypoint import amd_kds

    state = {"inside": False, "seen": []}

    @contextlib.contextmanager
    def reuse():
        state["inside"] = True
        try:
            yield
        finally:
            state["inside"] = False

    real = verify.evaluate_endpoint

    async def recording(evidence, context, *, now):
        state["seen"].append(state["inside"])
        return await real(evidence, context, now=now)

    monkeypatch.setattr(amd_kds, "reuse", reuse)
    monkeypatch.setattr(verify, "evaluate_endpoint", recording)
    client, _, _, _ = _setup(attest, monkeypatch, ca_file)
    client.call("/v1/compress", {"a": 1})
    client.call("/v1/compress", {"a": 2})
    # One verification (the 900 s verdict), inside the reuse block: one KDS fetch at most.
    assert state["seen"] == [True]


def test_an_e2e_call_needs_the_trust_file(attest, monkeypatch, ca_file):
    validator = FakeValidator(attest, Instance())
    client = EndpointClient(
        endpoint_trust.VALIDATOR_ORIGINS["vms"], ENDPOINT_ID, KEY, None, session=validator.session()
    )
    with pytest.raises(EndpointRefusal) as raised:
        client.call("/v1/compress", {})
    assert raised.value.code == "endpoint_trust_required" and validator.events == []


# --- plaintext owner mode ----------------------------------------------------------------------------


def test_plain_calls_go_to_the_call_route_in_owner_mode(attest, monkeypatch, ca_file):
    client, validator, _, calls = _setup(attest, monkeypatch, ca_file, mode="owner")
    assert client.call_plain("/v1/compress", {"a": 1}) == {
        "path": "/v1/compress",
        "received": {"a": 1},
    }
    assert validator.requests[-1]["route"] == "/call/v1/compress" and validator.requests[-1][
        "json"
    ] == {"a": 1}
    assert b"".join(client.call_plain("/v1/stream", {"text": "x"}, stream=True)).endswith(
        b"[DONE]\n\n"
    )
    assert calls == [] and "evidence" not in validator.events


def test_plain_calls_are_refused_for_an_isolated_endpoint(attest, monkeypatch, ca_file):
    client, validator, _, _ = _setup(attest, monkeypatch, ca_file, mode="isolated")
    with pytest.raises(EndpointRefusal) as raised:
        client.call_plain("/v1/compress", {"a": 1})
    assert raised.value.code == "endpoint_e2e_required" and validator.events == []


# --- construction and TLS -------------------------------------------------------------------------


def test_the_vms_profile_pins_the_built_in_site_validator_ca(attest, monkeypatch):
    import hashlib

    trust = endpoint_trust_object(endpoint_document(gcp_deployment(profile="vms")))
    assert trust.validator_origin == endpoint_trust.VALIDATOR_ORIGINS["vms"]
    validator = FakeValidator(attest, Instance())
    session = validator.session()
    client = EndpointClient(trust.validator_origin, ENDPOINT_ID, KEY, trust, session=session)
    path = endpoint_trust.validator_ca_path("vms")
    assert client.ca_file == path and session.verify == str(path) and session.trust_env is False
    raw = path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "5b5db366fc4fe701dd68ab46db012712fc7187cae351901a590a869e2ddae0d7"
    )
    certificate = x509.load_pem_x509_certificate(raw)
    assert certificate.subject.rfc4514_string() == "CN=Chutes VMs Site Validator CA"
    assert certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    # A trust file saved under a profile without a site CA needs ca_file; verification is never
    # switched off.
    monkeypatch.setattr(endpoint_trust, "VALIDATOR_CAS", {})
    with pytest.raises(EndpointRefusal) as raised:
        EndpointClient(
            "https://203.0.113.9",
            ENDPOINT_ID,
            KEY,
            endpoint_trust_object(endpoint_document(gcp_deployment())),
        )
    assert raised.value.code == "endpoint_ca_unknown"


@pytest.mark.parametrize(
    "base",
    [
        "http://198.51.100.7",
        "https://198.51.100.7/path",
        "https://u:p@198.51.100.7",
        "198.51.100.7",
    ],
)
def test_the_base_must_be_an_https_origin(base, ca_file):
    with pytest.raises(EndpointRefusal):
        EndpointClient(base, ENDPOINT_ID, KEY, None, ca_file=ca_file)


@pytest.mark.parametrize(
    "key", ["", "cek_" + "a" * 32, "Bearer x", "cek_" + "A" * 32 + "_" + "b" * 43, KEY + "x"]
)
def test_the_key_grammar(key, ca_file):
    with pytest.raises(EndpointRefusal) as raised:
        EndpointClient(endpoint_trust.VALIDATOR_ORIGINS["vms"], ENDPOINT_ID, key, None, ca_file=ca_file)
    assert raised.value.code == "endpoint_key_invalid"
    assert key not in str(raised.value) or key == ""


def test_the_trust_file_must_be_this_endpoint_s(ca_file):
    trust = endpoint_trust_object(endpoint_document(gcp_deployment()))
    with pytest.raises(EndpointRefusal) as raised:
        EndpointClient(
            endpoint_trust.VALIDATOR_ORIGINS["vms"],
            "77777777-7777-4777-8777-777777777777",
            KEY,
            trust,
            ca_file=ca_file,
        )
    assert raised.value.code == "endpoint_trust_other"


def _certificate(subject, issuer_name, key, signer, *, ca, ip=None):
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False
        )
    )
    if ip is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False
        )
    return builder.sign(signer, hashes.SHA256())


@pytest.fixture
def https_validator(tmp_path):
    """A local HTTPS server whose certificate (SAN IP:127.0.0.1) a test CA issued."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate("Test Site CA", "Test Site CA", ca_key, ca_key, ca=True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _certificate("validator", "Test Site CA", leaf_key, ca_key, ca=False, ip="127.0.0.1")
    ca_path, chain, key_path = (
        tmp_path / "test-ca.pem",
        tmp_path / "chain.pem",
        tmp_path / "leaf.key",
    )
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("X-Chutes-Endpoint-Key")))
            body = json.dumps({"detail": {"code": "endpoint_no_instance"}}).encode()
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}", ca_path, seen
    finally:
        server.shutdown()
        server.server_close()


def test_tls_is_verified_against_the_pinned_ca_only(https_validator):
    origin, ca_path, seen = https_validator
    with pytest.raises(EndpointHTTPError) as raised:
        EndpointClient(origin, ENDPOINT_ID, KEY, None, ca_file=ca_path).discover()
    assert raised.value.code == "endpoint_no_instance"
    assert seen == [(f"/endpoints/{ENDPOINT_ID}/instances", KEY)]
    # The site's built-in CA (or any other) does not chain this certificate: nothing is sent.
    with pytest.raises(EndpointError, match="SSLError"):
        EndpointClient(
            origin, ENDPOINT_ID, KEY, None, ca_file=endpoint_trust.validator_ca_path("vms")
        ).discover()
    assert len(seen) == 1
