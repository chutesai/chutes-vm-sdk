"""HTTP 429 from the website: a read is sent again after the answer's Retry-After (else a backoff),
at most ``MAX_ATTEMPTS`` times and within the waiting budget; a write only when the website says it
did nothing (``X-Compute-Submitted: false`` or one of its own rate-limit codes)."""

import pytest
import requests

from chutes.entrypoint import endpoint, website_auth as auth
from chutes.util import rate_limit
from owner_vm_support import pair
from runtime_statement_support import FakeResponse, fake_session


class Answers:
    """A queue of responses; ``closed`` counts the ones the retry closed."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.sent = 0
        self.closed = 0

    def __call__(self):
        self.sent += 1
        response = self.responses.pop(0)
        answers = self

        original = response.close

        def close():
            answers.closed += 1
            original()

        response.close = close
        return response


def _limited(retry_after=None, code=None, submitted=None):
    headers = {}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    if code is not None:
        headers["X-Compute-Problem"] = code
    if submitted is not None:
        headers["X-Compute-Submitted"] = submitted
    return FakeResponse(429, {"detail": "limited"}, headers)


@pytest.fixture
def sleeps(monkeypatch):
    recorded = []
    monkeypatch.setenv(rate_limit.WAIT_ENV, "300")
    monkeypatch.setattr(rate_limit, "_sleep", recorded.append)
    monkeypatch.setattr(rate_limit, "_random", lambda: 0.5)
    return recorded


def test_a_read_waits_for_retry_after_then_succeeds(sleeps):
    answers = Answers(_limited(7), FakeResponse(200, {"ok": True}))
    response = rate_limit.send(answers, read=True, label="CLI evidence")
    assert response.status_code == 200
    assert sleeps == [7.0] and answers.sent == 2 and answers.closed == 1


def test_without_retry_after_the_backoff_doubles(sleeps):
    answers = Answers(_limited(), _limited(), _limited(), FakeResponse(200, {}))
    rate_limit.send(answers, read=True, label="x")
    assert sleeps == [2.0, 4.0, 8.0]


def test_attempts_are_bounded(sleeps):
    answers = Answers(*[_limited(1) for _ in range(rate_limit.MAX_ATTEMPTS + 2)])
    response = rate_limit.send(answers, read=True, label="x")
    assert response.status_code == 429
    assert answers.sent == rate_limit.MAX_ATTEMPTS
    assert len(sleeps) == rate_limit.MAX_ATTEMPTS - 1


def test_a_wait_past_the_budget_is_not_started(sleeps, monkeypatch):
    monkeypatch.setenv(rate_limit.WAIT_ENV, "100")
    answers = Answers(_limited(60), _limited(60), FakeResponse(200, {}))
    response = rate_limit.send(answers, read=True, label="x")
    assert response.status_code == 429 and answers.sent == 2 and sleeps == [60.0]


def test_a_zero_budget_turns_retries_off(sleeps, monkeypatch):
    monkeypatch.setenv(rate_limit.WAIT_ENV, "0")
    answers = Answers(_limited(1), FakeResponse(200, {}))
    assert rate_limit.send(answers, read=True, label="x").status_code == 429
    assert sleeps == []


@pytest.mark.parametrize("value,expected", [("", 300.0), ("12", 12.0), ("-5", 0.0), ("9999", 3600.0),
                                            ("nan", 300.0), ("soon", 300.0)])
def test_the_budget_is_read_and_bounded(monkeypatch, value, expected):
    monkeypatch.setenv(rate_limit.WAIT_ENV, value)
    assert rate_limit.max_wait() == expected


def test_a_write_is_not_sent_again(sleeps):
    answers = Answers(_limited(1), FakeResponse(200, {}))
    assert rate_limit.send(answers, read=False, label="x").status_code == 429
    assert answers.sent == 1 and sleeps == []


@pytest.mark.parametrize(
    "limited",
    [
        _limited(1, submitted="false"),
        _limited(1, code="account_rate_limited"),
        _limited(1, code="address_rate_limited"),
        _limited(1, code="owner_vm_rate_limited"),
        _limited(1, code="container_image_rate_limited"),
    ],
)
def test_a_write_the_website_did_not_act_on_is_sent_again(sleeps, limited):
    answers = Answers(limited, FakeResponse(200, {}))
    assert rate_limit.send(answers, read=False, label="x").status_code == 200
    assert answers.sent == 2


def test_another_code_on_a_write_is_not_sent_again(sleeps):
    answers = Answers(_limited(1, code="definition_allowance"), FakeResponse(200, {}))
    assert rate_limit.send(answers, read=False, label="x").status_code == 429


def test_other_statuses_are_returned_at_once(sleeps):
    answers = Answers(FakeResponse(503, {}), FakeResponse(200, {}))
    assert rate_limit.send(answers, read=True, label="x").status_code == 503
    assert answers.sent == 1


@pytest.mark.parametrize(
    "path,body,read",
    [
        ("evidence", {}, True),
        ("token", {}, True),
        ("owner-vm", {"op": "status"}, True),
        ("owner-vm", {"op": "connection"}, True),
        ("owner-vm", {"op": "stop"}, False),
        ("owner-vm/images/list", {}, True),
        ("owner-vm/images/register", {}, False),
        ("volumes/get", {}, True),
        ("volumes/create", {}, False),
        ("container-images/awaiting", {}, True),
        ("container-images/delete", {}, False),
        ("vm-endpoint-images/measurements-list", {}, True),
        ("trust", {}, False),
        ("connect", {}, False),
        ("device", {}, False),
    ],
)
def test_which_cli_operations_are_reads(path, body, read):
    assert auth.read_operation(path, body) is read


def test_the_evidence_route_is_retried_through_the_website_client(sleeps, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    answers = [
        _limited(5, code="account_rate_limited"),
        FakeResponse(200, {"runtime": "job", "workload_id": "j", "nonce": "n", "evidence": {}}),
    ]
    seen = []

    def answer(url, body):
        seen.append(url)
        return answers.pop(0)

    monkeypatch.setattr(auth.requests, "Session", fake_session(answer))
    value = auth._request("vms", "evidence", {"workload_id": "j"}, "token")
    assert value["runtime"] == "job"
    assert seen == [auth.SITES["vms"] + "/api/compute/cli/evidence"] * 2
    assert sleeps == [5.0]


def test_a_rate_limited_trust_save_is_not_sent_again_without_the_websites_word(
    sleeps, monkeypatch, tmp_path
):
    pair(monkeypatch, tmp_path)
    seen = []

    def answer(url, body):
        seen.append(url)
        return _limited(1)

    monkeypatch.setattr(auth.requests, "Session", fake_session(answer))
    with pytest.raises(auth.TrustBrokerRefusal) as raised:
        auth._request("vms", "trust", {}, "token")
    assert raised.value.status == 429 and len(seen) == 1 and sleeps == []


def test_endpoint_reads_are_retried(sleeps, monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    answers = [_limited(2), FakeResponse(200, {"items": []})]
    seen = []

    class Session(fake_session(None)):
        def request(self, method, url, json=None, **kwargs):
            seen.append(url)
            return answers.pop(0)

    monkeypatch.setattr(requests, "Session", Session)
    assert endpoint.cli_request("vms", "keys-list", {"endpoint_id": "e"}) == {"items": []}
    assert len(seen) == 2 and sleeps == [2.0]
