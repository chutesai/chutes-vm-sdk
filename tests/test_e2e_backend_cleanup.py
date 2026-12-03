from types import SimpleNamespace

import chutes.entrypoint.cpu_e2e as cpu_e2e
import chutes.entrypoint.run as run


class _CleanupBackend:
    def __init__(self):
        self.freed = []

    def e2e_free_ctx(self, context):
        self.freed.append(context)


def test_cpu_request_cleanup_uses_cpu_e2e_backend(monkeypatch):
    backend = _CleanupBackend()
    context = object()
    request = SimpleNamespace(state=SimpleNamespace(e2e_ctx=context))

    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: True)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)

    run._free_request_e2e_context(request)

    assert backend.freed == [context]
    assert request.state.e2e_ctx is None


def test_gpu_request_cleanup_uses_the_same_ml_kem_backend(monkeypatch):
    backend = _CleanupBackend()
    context = object()
    request = SimpleNamespace(state=SimpleNamespace(e2e_ctx=context))

    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)

    run._free_request_e2e_context(request)

    assert backend.freed == [context]
    assert request.state.e2e_ctx is None


def test_request_cleanup_is_exactly_once(monkeypatch):
    backend = _CleanupBackend()
    context = object()
    request = SimpleNamespace(state=SimpleNamespace(e2e_ctx=context))
    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: False)
    monkeypatch.setattr(cpu_e2e, "get_cpu_e2e_handle", lambda: backend)

    run._free_request_e2e_context(request)
    run._free_request_e2e_context(request)

    assert backend.freed == [context]
