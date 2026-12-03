"""A restricted job (claim answer marker ``job_input``) starts once from the activation answer's
``job_data``, after the placement's egress seal, and no activation answer body is logged; without
the marker the job starts from the claim answer.
"""

import ast
import asyncio
import inspect
import textwrap

import pytest

import chutes.entrypoint.run as run

INPUT = {"prompt": "the job's input", "_ssh_public_key": None}


def test_the_claim_body_carries_the_capability(monkeypatch):
    seen = {}

    class _Verifier:
        @classmethod
        def create(cls, body):
            seen["body"] = body
            return cls()

        async def verify(self):
            return {"job_input": run.JOB_INPUT_AT_ACTIVATION}

    monkeypatch.setattr(run, "is_cpu_tee_env", lambda: True)
    monkeypatch.setattr(run, "get_launch_token_data", lambda: {"sub": "config-1"})
    monkeypatch.setattr(run, "GpuVerifier", _Verifier)
    egress, lock_modules, response = asyncio.run(
        run._gather_devices_and_initialize("192.0.2.10", [], "/app/chute.py")
    )
    assert seen["body"]["job_input"] == "at_activation" == run.JOB_INPUT_AT_ACTIVATION
    assert response == {"job_input": "at_activation"}


def test_a_marked_job_starts_once_from_the_activation_answer():
    started = []
    claim = {"job_id": "job-1", "job_method": "run", "job_input": "at_activation"}
    # At the claim: no input, so the starter is not called.
    at_claim = run._job_input_at_claim(claim)
    assert at_claim is None
    marked = claim.get("job_input") == run.JOB_INPUT_AT_ACTIVATION
    # At activation: the delivered input starts the job exactly once.
    delivered = run._job_input_at_activation(marked, {"ok": True, "job_data": dict(INPUT)})
    if delivered is not None:
        started.append(delivered)
    assert started == [INPUT]
    # A marker beside a stray job_data never starts the job at the claim either.
    assert run._job_input_at_claim({**claim, "job_data": dict(INPUT)}) is None


@pytest.mark.parametrize(
    "answer",
    [{"ok": True}, {"ok": True, "job_data": None}, {"ok": True, "job_data": "x"}, None, []],
    ids=["absent", "null", "string", "unparsed", "list"],
)
def test_an_activation_answer_without_an_input_object_exits_137(answer):
    with pytest.raises(SystemExit) as stopped:
        run._job_input_at_activation(True, answer)
    assert stopped.value.code == 137


def test_an_unmarked_job_starts_from_the_claim_answer():
    claim = {"job_id": "job-1", "job_method": "run", "job_data": dict(INPUT)}
    assert run._job_input_at_claim(claim) == INPUT
    # The activation answer adds nothing for an unmarked launch (no second start).
    assert run._job_input_at_activation(False, {"ok": True, "job_data": {"other": 1}}) is None
    assert run._job_input_at_activation(False, {"ok": True}) is None


def _run_chute_tree():
    return ast.parse(textwrap.dedent(inspect.getsource(run.run_chute)))


def _function(tree, name):
    (node,) = [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
    ]
    return node


def _calls(node, name):
    return [
        n for n in ast.walk(node) if isinstance(n, ast.Call) and getattr(n.func, "id", None) == name
    ]


def test_run_chute_starts_a_marked_job_only_from_the_activation():
    tree = _run_chute_tree()
    activation = _function(tree, "_do_activation")
    starts = _calls(tree, "start_job_with_monitoring")
    assert len(starts) == 2
    in_activation = _calls(activation, "start_job_with_monitoring")
    assert len(in_activation) == 1
    # The other start is guarded by ``if not job_input_marked``.
    guarded = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.UnaryOp)
        and isinstance(node.test.op, ast.Not)
        and getattr(node.test.operand, "id", None) == "job_input_marked"
    ]
    assert len(guarded) == 1 and len(_calls(guarded[0], "start_job_with_monitoring")) == 1
    # The claim-time input goes through the helper; the SSH key comes from the delivered input.
    assert len(_calls(tree, "_job_input_at_claim")) == 1
    assert len(_calls(activation, "_job_input_at_activation")) == 1
    source = inspect.getsource(run.run_chute)
    assert 'job_data.get("_ssh_public_key")' not in source
    assert 'kwargs.get("_ssh_public_key")' in source


def test_the_activation_success_log_carries_no_answer_body():
    activation = _function(_run_chute_tree(), "_do_activation")
    successes = [
        node
        for node in ast.walk(activation)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "success"
    ]
    assert successes
    for node in successes:
        assert [type(arg) for arg in node.args] == [ast.Constant], ast.dump(node)
