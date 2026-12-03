"""``chutes.extractive-output.v1`` beyond the shared vectors (``test_endpoint_vm_vectors`` runs
them all): the whitespace set (never ``str.split``), the markers' rules, the request's rules, and
the cost: linear in the request and the answer (each output message tokenized and canonicalized
once)."""

import json
import signal
import time
from contextlib import contextmanager

import pytest

from chutes.endpoint import extractive


def raw(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def outcome(request, answer, markers=()):
    try:
        return extractive.check(
            request, answer if isinstance(answer, bytes) else raw(answer), markers
        )
    except extractive.ExtractiveRefused as exc:
        return exc.reason, exc.message_index


def test_whitespace_is_unicode_white_space_not_str_split():
    """U+001C..U+001F are not whitespace here (``str.split`` splits on them)."""
    request = {"messages": [{"role": "user", "content": "alpha\x1cbeta gamma"}]}
    assert outcome(request, {"messages": [{"role": "user", "content": "alpha beta"}]}) == (
        "message_unmatched",
        0,
    )
    assert outcome(request, {"messages": [{"role": "user", "content": "alpha\x1cbeta"}]}) == {
        "messages": [{"role": "user", "content": "alpha\x1cbeta"}]
    }
    spaced = {"messages": [{"role": "user", "content": "alpha beta　gamma"}]}
    assert outcome(spaced, {"messages": [{"role": "user", "content": "alpha gamma"}]}) == {
        "messages": [{"role": "user", "content": "alpha gamma"}]
    }
    assert outcome(spaced, {"messages": [{"role": "user", "content": "alpha beta"}]}) == {
        "messages": [{"role": "user", "content": "alpha beta"}]
    }


def test_a_word_of_another_input_message_is_refused():
    """An output message is made of its own source message's words only."""
    request = {
        "messages": [
            {"role": "user", "content": "alpha beta"},
            {"role": "user", "content": "gamma delta"},
        ]
    }
    assert outcome(request, {"messages": [{"role": "user", "content": "gamma alpha"}]}) == (
        "message_unmatched",
        0,
    )
    assert outcome(request, {"messages": [{"role": "user", "content": "alpha gamma"}]}) == (
        "message_unmatched",
        0,
    )
    assert outcome(
        request,
        {"messages": [{"role": "user", "content": "beta"}, {"role": "user", "content": "delta"}]},
    ) == {"messages": [{"role": "user", "content": "beta"}, {"role": "user", "content": "delta"}]}


def test_order_is_kept_and_counts_are_respected():
    request = {"messages": [{"role": "user", "content": "one two three two"}]}
    assert outcome(request, {"messages": [{"role": "user", "content": "two one"}]}) == (
        "message_unmatched",
        0,
    )
    assert outcome(request, {"messages": [{"role": "user", "content": "two two"}]}) == {
        "messages": [{"role": "user", "content": "two two"}]
    }
    assert outcome(request, {"messages": [{"role": "user", "content": "two two two"}]}) == (
        "message_unmatched",
        0,
    )


def test_a_marker_counts_only_as_a_whole_token_and_never_twice_in_a_row():
    request = {"messages": [{"role": "user", "content": "keep this and that"}]}
    markers = ("<cut>",)
    assert outcome(
        request, {"messages": [{"role": "user", "content": "<cut> keep <cut> that <cut>"}]}, markers
    ) == {"messages": [{"role": "user", "content": "<cut> keep <cut> that <cut>"}]}
    assert outcome(
        request, {"messages": [{"role": "user", "content": "keep<cut> that"}]}, markers
    ) == ("message_unmatched", 0)
    assert outcome(
        request, {"messages": [{"role": "user", "content": "keep <cut> <cut> that"}]}, markers
    ) == ("message_unmatched", 0)


def test_a_marker_that_is_also_a_source_word_is_always_a_marker():
    request = {"messages": [{"role": "user", "content": "a <cut> b"}]}
    assert outcome(
        request, {"messages": [{"role": "user", "content": "a <cut> b"}]}, ("<cut>",)
    ) == {"messages": [{"role": "user", "content": "a <cut> b"}]}


def test_every_other_field_is_compared_as_json():
    request = {"messages": [{"role": "tool", "content": "x y", "tool_call_id": "1"}]}
    assert outcome(
        request, {"messages": [{"role": "tool", "content": "y", "tool_call_id": 1}]}
    ) == ("message_unmatched", 0)
    assert outcome(
        request, {"messages": [{"role": "tool", "content": "y", "tool_call_id": "1"}]}
    ) == {"messages": [{"role": "tool", "content": "y", "tool_call_id": "1"}]}


@pytest.mark.parametrize(
    "body",
    [
        {"model": "x"},
        {"messages": []},
        {"messages": [{"content": "no role"}]},
        {"messages": [{"role": 1, "content": "x"}]},
        {"messages": [{"role": "user", "content": "x"}] * 2049},
        {"messages": [{"role": "user", "content": float("nan")}]},
        [{"role": "user", "content": "x"}],
        # A lone surrogate in any string.
        {"messages": [{"role": "user", "content": "a \ud800 b"}]},
        {"messages": [{"role": "\udc00", "content": "x"}]},
        {"messages": [{"role": "user", "content": [{"text": "\ud83d"}]}]},
    ],
)
def test_the_request_rules(body):
    with pytest.raises(extractive.ExtractiveRefused) as exc:
        extractive.check_request(body)
    assert exc.value.reason == "request_invalid"


@pytest.mark.parametrize(
    "answer",
    [
        b'{"messages":[{"role":"user","content":"x"}],"n":1e999}',
        b"[1]",
        b'"x"',
        b"\xff",
        b"{" * 100000,
        # A lone surrogate in any string, keys included.
        b'{"messages":[{"role":"\\ud800","content":"x"}]}',
        b'{"messages":[{"role":"user","content":"x","k":"\\udfff"}]}',
        b'{"messages":[{"role":"user","content":[{"t":"\\ud800"}]}]}',
        b'{"messages":[{"role":"user","content":"x \\ud800"}]}',
        b'{"messages":[{"role":"user","content":"x"}],"\\ud800":1}',
        b'{"messages":[{"role":"user","content":"x"}],"n":"\\ude00\\ud83d"}',
    ],
)
def test_the_answer_parse_is_strict(answer):
    request = {"messages": [{"role": "user", "content": "x"}]}
    assert outcome(request, answer)[0] == "answer_not_object"


def test_an_escaped_surrogate_pair_is_one_scalar_value_and_admitted():
    """A valid pair (\\ud83d\\ude00, U+1F600) decodes to one scalar value."""
    request = {"messages": [{"role": "user", "content": "\U0001f600 and more"}]}
    answer = b'{"messages":[{"role":"user","content":"\\ud83d\\ude00 more"}]}'
    assert extractive.check(request, answer) == {
        "messages": [{"role": "user", "content": "\U0001f600 more"}]
    }


@pytest.mark.parametrize(
    "markers", [("a b",), ("",), ("x" * 65,), ("café",), ("m", "m"), tuple("abcdefghijklmnopq")]
)
def test_markers_rules(markers):
    with pytest.raises(ValueError):
        extractive.validate_markers(markers)


@contextmanager
def deadline(seconds):
    def expired(*_):
        raise TimeoutError(f"the check took more than {seconds} s")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _bound(single: float) -> float:
    """Linear work is a few passes over the answer; a check that re-reads it per candidate does
    about 2,000 (one per input message it is compared with)."""
    return max(1.0, 50 * single)


def test_the_cost_is_linear_for_text_messages():
    """2,000 input messages and a 2 MiB answer whose one output message is scanned against
    1,999 sources it does not match (each output message is tokenized once)."""
    words = " ".join(f"w{n}" for n in range(300000))  # more than 2 MiB
    sources = [{"role": "user", "content": f"s{n} t{n}"} for n in range(1999)]
    sources.append({"role": "user", "content": words})
    request = {"messages": sources}
    answer = raw({"messages": [{"role": "user", "content": words}]})
    assert len(answer) > 2 * 1024 * 1024
    started = time.monotonic()
    extractive.tokens(words)
    single = time.monotonic() - started
    with deadline(30):
        started = time.monotonic()
        result = extractive.check(request, answer, ())
        elapsed = time.monotonic() - started
    assert result["messages"][0]["content"] == words
    assert elapsed < _bound(2 * single), (elapsed, single)


def test_the_cost_is_linear_for_non_text_messages():
    """A non-text output message is canonicalized once, not per candidate."""
    part = [{"type": "text", "text": "x" * 1000} for _ in range(2200)]  # more than 2 MiB
    sources = [
        {"role": "user", "content": [{"type": "text", "text": f"other {n}"}]} for n in range(1999)
    ]
    sources.append({"role": "user", "content": part})
    answer = raw({"messages": [{"role": "user", "content": part}]})
    assert len(answer) > 2 * 1024 * 1024
    started = time.monotonic()
    extractive.canon({"role": "user", "content": part})
    single = time.monotonic() - started
    with deadline(30):
        started = time.monotonic()
        result = extractive.check({"messages": sources}, answer, ())
        elapsed = time.monotonic() - started
    assert result["messages"][0]["content"] == part
    assert elapsed < _bound(single), (elapsed, single)


def test_the_returned_messages_are_the_request_s_own_text():
    request = {"messages": [{"role": "user", "content": "Hello,\n\n  world   and   all"}]}
    assert outcome(
        request,
        {"messages": [{"role": "user", "content": "Hello,   world\tall"}], "usage": {"x": 1}},
    ) == {"messages": [{"role": "user", "content": "Hello,\n\n  world all"}]}
