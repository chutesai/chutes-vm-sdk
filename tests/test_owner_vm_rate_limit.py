"""The website's owner-VM rate limit (``owner_vm_rate_limited``) and the API's image signing
budgets (``vm_image_signing_rate_limited``) are transient: calls wait out a short Retry-After (at
most 60 s a wait), and ``unlock --watch`` keeps watching with a bounded backoff that honours it."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from chutes.cli import app
from chutes.entrypoint import owner_vm as ovm
from chutes.entrypoint import owner_vm_image as img
from chutes.entrypoint import website_auth as auth
from owner_vm_support import VM_ID, FakeStore, World, pair, read_grant, store_record
from runtime_statement_support import FakeResponse, fake_session


def limited(retry_after="7"):
    headers = {"X-Compute-Problem": "owner_vm_rate_limited"}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return FakeResponse(429, {"detail": "Too many requests."}, headers=headers)


@pytest.fixture
def world(tmp_path, monkeypatch):
    value = World(tmp_path / "w", monkeypatch)
    pair(monkeypatch, tmp_path)
    yield value
    value.close()


def test_the_refusal_carries_the_code_and_retry_after(world, monkeypatch):
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: limited("7")))
    with pytest.raises(auth.BrokerRefusal) as caught:
        auth.owner_vm_request("vms", "connection", {"vm_id": VM_ID})
    assert (caught.value.status, caught.value.code, caught.value.retry_after) == (429, "owner_vm_rate_limited", 7)
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: limited("soon")))
    with pytest.raises(auth.BrokerRefusal) as caught:
        auth.owner_vm_request("vms", "connection", {"vm_id": VM_ID})
    assert caught.value.retry_after is None


def test_one_website_call_waits_out_a_short_retry_after(world, monkeypatch):
    answers = iter([limited("3"), limited("4"), FakeResponse(200, world.connection_answer())])
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: next(answers)))
    sleeps = []
    connection = ovm.BrokerPlatform("vms", sleep=sleeps.append).connection(world.state())
    assert connection["vm_id"] == VM_ID and sleeps == [3, 4]


def test_a_long_retry_after_is_a_transient_refusal(world, monkeypatch):
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: limited("120")))
    sleeps = []
    with pytest.raises(ovm.BrokerRateLimited) as caught:
        ovm.BrokerPlatform("vms", sleep=sleeps.append).connection(world.state())
    assert caught.value.code == "owner_vm_rate_limited" and caught.value.retry_after == 120
    assert caught.value.code in ovm.TRANSIENT and sleeps == []
    # The read grant of a first claim is rate limited the same way (never image_unavailable).
    with pytest.raises(ovm.BrokerRateLimited):
        ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), "77777777-7777-4777-8777-777777777777")


def test_watch_keeps_watching_through_rate_limits_with_a_bounded_backoff(world, monkeypatch):
    from chutes.entrypoint import vm

    state = world.state()
    answers = iter([
        ovm.BrokerRateLimited(120),
        ovm.BrokerRateLimited(None),
        ovm.BrokerRateLimited(None),
        ovm.Outcome("unlocked", state, {}),
        ovm.BrokerRateLimited(5000),
        ovm.OwnerVmRefusal("stage0_revoked", "revoked"),
    ])

    def fake_run(self, rescue=False, accept_reinitialise=False):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    sleeps = []
    monkeypatch.setattr(ovm.OwnerVmClient, "run", fake_run)
    monkeypatch.setattr(vm.time, "sleep", sleeps.append)
    outcome = CliRunner().invoke(app, ["vm", "unlock", VM_ID, "--watch"])
    assert outcome.exit_code == 1 and "stage0_revoked" in outcome.output
    assert "Waiting: owner_vm_rate_limited (next try in 120 s)" in outcome.output
    assert "Unlocked" in outcome.output
    # Retry-After honoured; without one 15 s doubling; capped at 600 s; the streak resets.
    assert sleeps == [120, 30, 60, 15, 600]


def test_watch_delay_bounds():
    assert ovm.watch_delay(ovm.BrokerRateLimited(3), 0) == ovm.WATCH_INTERVAL_SECONDS
    assert ovm.watch_delay(ovm.BrokerRateLimited(5000), 0) == ovm.WATCH_BACKOFF_MAX_SECONDS
    assert ovm.watch_delay(ovm.BrokerRateLimited(None), 20) == ovm.WATCH_BACKOFF_MAX_SECONDS
    assert ovm.watch_delay(ovm.OwnerVmRefusal("vm_not_running"), 9) == ovm.WATCH_INTERVAL_SECONDS


def test_website_image_calls_wait_out_the_rate_limit_without_spending_resends():
    calls, sleeps = [], []

    async def call():
        calls.append(1)
        if len(calls) <= 5:
            raise img.StoreRefusal(429, "owner_vm_rate_limited", "limited", retry_after=7)
        return "ok"

    async def sleep(seconds):
        sleeps.append(seconds)

    assert asyncio.run(img._again(call, idempotent=False, sleep=sleep)) == "ok"
    assert sleeps == [7] * 5

    async def always():
        raise img.StoreRefusal(429, "owner_vm_rate_limited", "limited", retry_after=300)

    sleeps.clear()
    with pytest.raises(img.StoreRefusal):
        asyncio.run(img._again(always, idempotent=True, sleep=sleep))
    assert sum(sleeps) <= img.RATE_LIMIT_WAIT_SECONDS


# --- the API's image signing budgets ---------------------------------------------------------------

SIGNING = "vm_image_signing_rate_limited"


async def _record(sleeps, seconds):
    sleeps.append(seconds)


@pytest.mark.parametrize(("retry_after", "wait"), [(5, 5), (70, 60), (0, 1), (None, 4)])
def test_the_signing_limit_is_waited_out_without_spending_resends(retry_after, wait):
    """Its Retry-After, at most 60 s; without one the rate-limit backoff. Nothing was signed, so
    even a call that is not idempotent is sent again, and the waits are not attempts."""
    calls, sleeps = [], []

    async def call():
        calls.append(1)
        if len(calls) <= 5:
            raise img.StoreRefusal(429, SIGNING, "limited", retry_after=retry_after)
        return "ok"

    assert asyncio.run(img._again(call, idempotent=False, sleep=lambda s: _record(sleeps, s))) == "ok"
    assert sleeps == [wait] * 5 and len(calls) == 6


def test_the_signing_limit_is_waited_out_for_at_most_ten_minutes_in_all():
    sleeps = []

    async def always():
        raise img.StoreRefusal(429, SIGNING, "limited", retry_after=60)

    with pytest.raises(img.StoreRefusal) as caught:
        asyncio.run(img._again(always, idempotent=True, sleep=lambda s: _record(sleeps, s)))
    assert caught.value.store_code == SIGNING and caught.value.status == 429
    assert sleeps == [60] * 10 and sum(sleeps) == img.RATE_LIMIT_WAIT_SECONDS


def _api_answering(monkeypatch, status, body, headers):
    """``vm._request_async`` against a fake API session answering ``status``/``body``/``headers``."""
    from chutes.entrypoint import vm

    async def chunks(size):
        yield body

    @asynccontextmanager
    async def answer(method, path, data=None, headers=None):
        yield SimpleNamespace(status=status, headers=response_headers,
                              content=SimpleNamespace(iter_chunked=chunks))

    @asynccontextmanager
    async def session(config):
        yield SimpleNamespace(request=answer)

    response_headers = headers
    monkeypatch.setattr(vm, "get_config", lambda: None)
    monkeypatch.setattr(vm, "sign_request", lambda payload=None, method=None, path=None: ({}, None))
    monkeypatch.setattr(vm, "api_session", session)
    return vm


def test_a_chutes_api_refusal_keeps_its_status_code_and_retry_after(monkeypatch):
    body = json.dumps({"detail": {"code": SIGNING}}).encode()
    vm = _api_answering(monkeypatch, 429, body, {"Retry-After": "17"})
    path = "/vm-images/6c000000-0000-4000-8000-000000000001/multipart-uploads/s/parts"
    with pytest.raises(vm.ApiRefusal) as caught:
        asyncio.run(vm._request_async("POST", path, {"file": "image", "first": 1, "count": 1}))
    refusal = caught.value
    assert (refusal.status, refusal.code, refusal.retry_after) == (429, SIGNING, 17)
    assert isinstance(refusal, RuntimeError) and str(refusal) == f"POST {path}: HTTP 429: {body.decode()}"
    # The image store hands all three to its retries.
    with pytest.raises(img.StoreRefusal) as stored:
        asyncio.run(img.ApiImageStore().parts("6c000000-0000-4000-8000-000000000001", "s", 1, 1))
    assert (stored.value.status, stored.value.store_code, stored.value.retry_after) == (429, SIGNING, 17)


@pytest.mark.parametrize(
    ("body", "headers"),
    [(b"Too many requests", {}), (b'{"detail": "Rate limit exceeded"}', {"Retry-After": "soon"}),
     (b'{"detail": {"code": "Not A Code!"}}', {})],
)
def test_a_chutes_api_refusal_without_a_code_or_retry_after_names_none(monkeypatch, body, headers):
    vm = _api_answering(monkeypatch, 429, body, headers)
    with pytest.raises(vm.ApiRefusal) as caught:
        asyncio.run(vm._request_async("GET", "/vm-images"))
    assert (caught.value.status, caught.value.code, caught.value.retry_after) == (429, None, None)


PLAIN = 10 * 1024 * 1024


def _signing_refusal_of_part_pages(monkeypatch, tmp_path, through, store, refusals):
    """``through`` the Chutes API or a website that relays the API's code (and Retry-After when
    given): the first part pages answer the signing limit, one per entry of ``refusals``."""
    from chutes.entrypoint import vm

    if through == "api":
        async def request(method, path, payload=None):
            if path.endswith("/parts") and refusals:
                retry_after = refusals.pop(0)
                raise vm.ApiRefusal(f"{method} {path}: HTTP 429: limited", 429, SIGNING, retry_after)
            return await store.request(method, path, payload)

        monkeypatch.setattr(vm, "_request_async", request)
        return img.ApiImageStore()

    def answer(url, body):
        if url.endswith("/parts") and refusals:
            retry_after = refusals.pop(0)
            headers = {"X-Compute-Problem": SIGNING}
            if retry_after is not None:
                headers["Retry-After"] = str(retry_after)
            store.broker_calls.append(("parts", body))
            return FakeResponse(429, {"detail": "limited"}, headers=headers)
        return store.broker(url, body)

    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(auth.requests, "Session", fake_session(answer))
    return img.BrokerImageStore("vms")


@pytest.mark.parametrize("through", ["api", "website"])
def test_an_upload_waits_out_the_signing_limit_on_its_part_pages(tmp_path, monkeypatch, through):
    from chutes.entrypoint import vm_upload

    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    (tmp_path / "owner-vm").mkdir()
    fake = FakeStore()
    store = _signing_refusal_of_part_pages(monkeypatch, tmp_path, through, fake, [70, None, 3])
    stream = tmp_path / "image.stream"
    stream.write_bytes(b"x" * (PLAIN + 21 * 3 + 300))
    body = {"name": "noble", "os": "ubuntu-24.04", "plaintext_bytes": PLAIN, "plaintext_sha256": "a1" * 32,
            "ciphertext_bytes": stream.stat().st_size,
            "ciphertext_sha256": hashlib.sha256(stream.read_bytes()).hexdigest(), "header_sha256": "c3" * 32}
    sleeps, puts = [], []

    async def upload_part(http, url, path, offset, count):
        puts.append(url)
        return '"e"'

    monkeypatch.setattr(vm_upload, "upload_part", upload_part)
    import_id = str(uuid.uuid4())
    record = asyncio.run(img.register(store, import_id, body, sleep=lambda s: _record(sleeps, s)))
    session = asyncio.run(img.upload(store, record["image_id"], stream, body["ciphertext_sha256"],
                                     body["ciphertext_bytes"], tmp_path / "owner-vm" / "c.json", import_id,
                                     sleep=lambda s: _record(sleeps, s)))
    assert session["state"] == "completed" and fake.images[record["image_id"]]["state"] == "ready"
    # 70 s asked: 60; none: the backoff; 3 s asked: 3. The same page each time, one part sent.
    assert sleeps == [60, 4, 3] and len(puts) == 1
    if through == "website":
        pages = [b for op, b in fake.broker_calls if op == "parts"]
        assert len(pages) == 4 and all(page == pages[0] for page in pages)


# --- a first claim's image read through the website ------------------------------------------------

IMAGE_ID = "77777777-7777-4777-8777-777777777777"


def signing_limited(retry_after="17"):
    """The website relaying the API's signing limit on ``owner-vm/images/read-grant``."""
    headers = {"X-Compute-Problem": SIGNING}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return FakeResponse(429, {"detail": "The image store is signing too many URLs right now."}, headers=headers)


def _read_grant_answers(monkeypatch, *answers):
    calls, queue = [], iter(answers)

    def answer(url, body):
        calls.append((url, body))
        return next(queue)

    monkeypatch.setattr(auth.requests, "Session", fake_session(answer))
    return calls


@pytest.mark.parametrize(("retry_after", "wait"), [("5", 5), ("70", 60), ("0", 1), (None, 4)])
def test_the_first_claims_image_read_waits_out_the_signing_limit(world, monkeypatch, retry_after, wait):
    """The same wait as an import's (``_again``): the Retry-After, at most 60 s, else the 4 s backoff;
    the same read is asked again, and the grant is then checked as usual."""
    grant = read_grant(store_record(IMAGE_ID), VM_ID)
    calls = _read_grant_answers(monkeypatch, signing_limited(retry_after), signing_limited(retry_after),
                                FakeResponse(200, grant))
    sleeps = []
    value = ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), IMAGE_ID)
    assert value["download_url"] == grant["download_url"] and value["vm_id"] == VM_ID
    assert sleeps == [wait, wait]
    assert len(calls) == 3 and calls[0][0].endswith("/owner-vm/images/read-grant")
    assert all(body == {"vm_id": VM_ID, "image_id": IMAGE_ID} for _, body in calls)


def test_the_first_claims_image_read_waits_ten_minutes_at_most(world, monkeypatch):
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: signing_limited("60")))
    sleeps = []
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), IMAGE_ID)
    assert caught.value.code == "image_unavailable" and SIGNING in caught.value.text
    assert sleeps == [60] * 10 and sum(sleeps) == img.RATE_LIMIT_WAIT_SECONDS


def test_the_first_claims_image_read_waits_out_both_limits_and_nothing_else(world, monkeypatch):
    """The website's own rate limit keeps its handling (``_rate_limited``) between signing
    limits; any other refusal is ``image_unavailable`` at once."""
    grant = read_grant(store_record(IMAGE_ID), VM_ID)
    _read_grant_answers(monkeypatch, limited("3"), signing_limited("5"), limited("4"), FakeResponse(200, grant))
    sleeps = []
    assert ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), IMAGE_ID)["vm_id"] == VM_ID
    assert sleeps == [3, 5, 4]
    not_ready = FakeResponse(409, {"detail": "This image has not finished uploading."},
                             headers={"X-Compute-Problem": "owner_vm_image_not_ready", "Retry-After": "5"})
    _read_grant_answers(monkeypatch, not_ready)
    sleeps.clear()
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), IMAGE_ID)
    assert caught.value.code == "image_unavailable" and "owner_vm_image_not_ready" in caught.value.text
    assert sleeps == []


@pytest.mark.parametrize(
    ("cycle", "code", "expected"),
    [
        # Alternating limits must not restart the website limit's wait budget on each pass.
        ((lambda: limited("59"), lambda: signing_limited("1")), "owner_vm_rate_limited", [59, 1] * 10),
        ((lambda: signing_limited("60"), lambda: limited("5")), "image_unavailable", [60, 5] * 9),
    ],
    ids=["website-59-signing-1", "signing-60-website-5"],
)
def test_the_first_claims_image_read_spends_one_budget_on_both_limits(world, monkeypatch, cycle, code, expected):
    """The two limits alternating spend one budget of RATE_LIMIT_WAIT_SECONDS, as an
    import's (``_again``); the read then ends with the refusal of the limit that would exceed it."""
    import itertools

    answers = itertools.cycle(cycle)
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: next(answers)()))
    sleeps = []
    with pytest.raises(ovm.OwnerVmRefusal) as caught:
        ovm.BrokerPlatform("vms", sleep=sleeps.append).image(world.state(), IMAGE_ID)
    assert caught.value.code == code
    assert sleeps == expected and sum(sleeps) <= img.RATE_LIMIT_WAIT_SECONDS
