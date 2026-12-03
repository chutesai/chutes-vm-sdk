import asyncio

import pytest
from fastapi import HTTPException

from chutes.entrypoint.native_runtime import NativeRuntimeState, NativeWorkloadMiddleware


def state():
    runtime = NativeRuntimeState()
    runtime.bind('config', 'instance')
    runtime.ready = True
    return runtime


def drain_message(runtime):
    return dict(version='native-drain-v1', operation_id='op', config_id='config', instance_id='instance', process_incarnation=runtime.process_incarnation, deadline='2026-09-11T12:00:00+00:00', reason='scale_down')


def test_identity_and_replay_fencing():
    runtime = state()
    message = drain_message(runtime)
    assert runtime.drain(message)['state'] == 'drained'
    assert runtime.drain(message)['state'] == 'drained'
    with pytest.raises(HTTPException) as error:
        runtime.drain(message | {'deadline': '2026-09-11T13:00:00+00:00'})
    assert error.value.status_code == 409
    with pytest.raises(HTTPException):
        runtime.health(dict(version='native-health-v1', nonce='a'*64, config_id='other', instance_id='instance'))
    health = runtime.health(dict(version='native-health-v1', nonce='a'*64, config_id='config', instance_id='instance'))
    assert health['draining'] and not health['ready']


@pytest.mark.asyncio
async def test_stream_stays_in_flight_until_app_completion_and_drain_rejects_new_work():
    runtime = state()
    started, finish = asyncio.Event(), asyncio.Event()
    calls = []

    async def app(scope, receive, send):
        calls.append(scope['path'])
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        started.set()
        await finish.wait()
        await send({'type': 'http.response.body', 'body': b'done'})

    async def send(message):
        messages.append(message)

    async def receive():
        return {'type': 'http.request', 'body': b''}

    messages = []
    wrapped = NativeWorkloadMiddleware(app, runtime=runtime)
    task = asyncio.create_task(wrapped({'type': 'http', 'path': '/cord'}, receive, send))
    await started.wait()
    assert runtime.drain(drain_message(runtime))['active_requests'] == 1
    await wrapped({'type': 'http', 'path': '/cord'}, receive, send)
    assert calls == ['/cord']
    assert messages[-2]['status'] == 503
    assert dict(messages[-2]['headers'])[b'x-chutes-request-dispatched'] == b'false'
    finish.set()
    await task
    assert runtime.active_requests == 0
    assert runtime.last_request_completed_at
    assert runtime.drain(drain_message(runtime))['state'] == 'drained'


@pytest.mark.asyncio
async def test_cancellation_releases_count_without_reopening_admission():
    runtime = state()
    started = asyncio.Event()

    async def app(*args):
        started.set()
        await asyncio.Event().wait()

    wrapped = NativeWorkloadMiddleware(app, runtime=runtime)
    task = asyncio.create_task(wrapped({'type': 'http', 'path': '/cord'}, None, None))
    await started.wait()
    runtime.drain(drain_message(runtime))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runtime.active_requests == 0
    assert runtime.draining
