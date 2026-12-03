"""The extractive-output check, ``chutes.extractive-output.v1``.

A caller's own policy for an endpoint whose application compresses a request's messages: every
answered message must be made of whole words of the same request's input messages, in order, plus
fixed marker words. ``EndpointClient.call`` applies :func:`check` to every sealed 2xx answer when
the trust file's ``output_check`` is set, and returns only what it rebuilds from the request's own
words and whitespace (``{"messages": [...]}``).

- **Whitespace:** the 25 code points of Unicode's ``White_Space`` property (:data:`WHITESPACE`);
  never ``str.split()``, which also splits on U+001C..U+001F.
- **tokens(s):** the maximal runs of non-whitespace code points of NFC(s), each with the
  whitespace run just before it.
- **The request** (checked before anything is sent): a JSON object whose ``messages`` is a list of
  1 to 2048 messages (objects whose ``role`` is a string). A span of the input means tokens of the
  ``content`` strings of exactly this list.
- **The answer:** strict UTF-8 JSON (no duplicate key at any level, no ``NaN`` or ``Infinity``,
  no number that overflows to infinity, every string of Unicode scalar values: no lone surrogate
  from a ``\\uD800``-style escape) and an object; ``messages`` a list of 1 to
  len(request messages) messages; an order-preserving map (output message k to input message
  i_k, i_1 < i_2 < ..., the earliest valid one: dropped, never merged, split, duplicated or
  reordered); a non-text source is answered exactly; a text source keeps every other key and
  value and its ``content`` is a subsequence of its tokens plus markers, never two markers in a
  row.

The check is linear in the request's and the answer's size.
"""

from __future__ import annotations

import json
import math
import unicodedata
from typing import Optional

RULE = "chutes.extractive-output.v1"
MAX_MESSAGES = 2048
MAX_MARKERS = 16
MAX_MARKER_LENGTH = 64
# The answer's refusal reasons, in check order, and the request's.
REQUEST_INVALID = "request_invalid"
REASONS = (
    "answer_not_object",
    "answer_messages_missing",
    "answer_messages_count",
    "answer_message_invalid",
    "message_unmatched",
)
WHITESPACE = frozenset(
    chr(code)
    for code in (
        0x0009,
        0x000A,
        0x000B,
        0x000C,
        0x000D,
        0x0020,
        0x0085,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    )
)
assert len(WHITESPACE) == 25


class ExtractiveRefused(ValueError):
    """The check refused: ``reason`` (``request_invalid`` or one of :data:`REASONS`) and the
    output ``message_index`` (or None)."""

    def __init__(self, reason: str, message_index: Optional[int] = None):
        self.reason, self.message_index = reason, message_index
        super().__init__(reason if message_index is None else f"{reason} (message {message_index})")


def validate_markers(markers) -> list:
    """0..16 distinct markers, each 1..64 code points, its own NFC form, without whitespace.
    Raises ``ValueError``."""
    if not isinstance(markers, (list, tuple)) or len(markers) > MAX_MARKERS:
        raise ValueError(f"at most {MAX_MARKERS} markers")
    seen = set()
    for marker in markers:
        if (
            not isinstance(marker, str)
            or not 1 <= len(marker) <= MAX_MARKER_LENGTH
            or unicodedata.normalize("NFC", marker) != marker
            or any(char in WHITESPACE for char in marker)
        ):
            raise ValueError(
                f"a marker is 1 to {MAX_MARKER_LENGTH} characters in NFC form, without whitespace"
            )
        if marker in seen:
            raise ValueError("each marker once")
        seen.add(marker)
    return list(markers)


def tokens(text: str) -> list:
    """``[(token, whitespace before it)]`` of NFC(``text``)."""
    text = unicodedata.normalize("NFC", text)
    out, index, gap, size = [], 0, "", len(text)
    while index < size:
        start = index
        if text[index] in WHITESPACE:
            while index < size and text[index] in WHITESPACE:
                index += 1
            gap = text[start:index]
            continue
        while index < size and text[index] not in WHITESPACE:
            index += 1
        out.append((text[start:index], gap))
        gap = ""
    return out


def canon(value) -> bytes:
    """Canonical UTF-8 JSON (``owner_trust.canonical_bytes``' form; ``ValueError`` for a
    non-finite number): the equality of JSON values."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _message(value) -> bool:
    return isinstance(value, dict) and isinstance(value.get("role"), str)


class _Source:
    """One input message: its canonical forms and tokens, each computed once."""

    __slots__ = ("message", "text", "keys", "others", "whole", "_tokens")

    def __init__(self, message: dict):
        self.message = message
        self.text = isinstance(message.get("content"), str)
        self.keys = frozenset(message)
        if self.text:
            self.others = {key: canon(item) for key, item in message.items() if key != "content"}
            self.whole = None
        else:
            self.others = None
            self.whole = canon(message)
        self._tokens = None

    @property
    def tokens(self) -> list:
        if self._tokens is None:
            self._tokens = tokens(self.message["content"])
        return self._tokens


def check_request(body) -> list:
    """The request's messages, each with its canonical forms (computed here, before anything is
    sent), or :class:`ExtractiveRefused` ``request_invalid``."""
    messages = body.get("messages") if isinstance(body, dict) else None
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ExtractiveRefused(REQUEST_INVALID)
    if not all(_message(item) for item in messages):
        raise ExtractiveRefused(REQUEST_INVALID)
    try:
        # Every string of the request must be Unicode scalar values too.
        canon(messages)
        return [_Source(item) for item in messages]
    except (TypeError, UnicodeError, ValueError, RecursionError):
        raise ExtractiveRefused(REQUEST_INVALID) from None


def _pairs(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _constant(_name):
    raise ValueError("NaN or Infinity")


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("a number overflows")
    return value


def parse_answer(raw) -> dict:
    """The decrypted answer: strict UTF-8 JSON, no duplicate key, no non-finite number, every
    string (keys included) of Unicode scalar values (a ``\\ud800`` escape decodes to a lone
    surrogate, which is refused), an object; anything else
    ``answer_not_object``."""
    try:
        value = json.loads(
            bytes(raw).decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_finite,
        )
        # One linear pass: UTF-8 encoding refuses a lone surrogate anywhere in the value.
        canon(value)
    except (TypeError, UnicodeError, ValueError, RecursionError):
        raise ExtractiveRefused("answer_not_object") from None
    if not isinstance(value, dict):
        raise ExtractiveRefused("answer_not_object")
    return value


def rebuild(source: list, output: list, markers: frozenset) -> Optional[str]:
    """The text rebuilt from ``source`` (tokens with their whitespace) for the output's token
    strings, or None when they are not a subsequence of the source (markers aside) or two markers
    are adjacent. Greedy earliest match; a marker emits itself; adjacent source tokens keep the
    source's own whitespace, anything else one U+0020."""
    emitted, position, last_marker = [], 0, False
    for token in output:
        if token in markers:
            if last_marker:
                return None
            emitted.append((True, token))
            last_marker = True
            continue
        last_marker = False
        index = position
        while index < len(source) and source[index][0] != token:
            index += 1
        if index == len(source):
            return None
        emitted.append((False, index))
        position = index + 1
    parts = []
    for number, (marker, value) in enumerate(emitted):
        if number:
            previous_marker, previous = emitted[number - 1]
            if not marker and not previous_marker and value == previous + 1:
                parts.append(source[value][1])
            else:
                parts.append(" ")
        parts.append(value if marker else source[value][0])
    return "".join(parts)


def check(request_body, answer_raw, markers=(), *, sources: Optional[list] = None) -> dict:
    """``{"messages": rebuilt}`` for a decrypted sealed 2xx answer, or :class:`ExtractiveRefused`.
    ``sources`` is :func:`check_request`'s answer for ``request_body`` when the caller already
    computed it (the client does, before sending)."""
    marker_set = frozenset(validate_markers(list(markers)))
    if sources is None:
        sources = check_request(request_body)
    answer = parse_answer(answer_raw)
    outputs = answer.get("messages")
    if not isinstance(outputs, list):
        raise ExtractiveRefused("answer_messages_missing")
    if not 1 <= len(outputs) <= len(sources):
        raise ExtractiveRefused("answer_messages_count")
    if not all(_message(item) for item in outputs):
        raise ExtractiveRefused("answer_message_invalid")
    rebuilt, pointer = [], 0
    for number, output in enumerate(outputs):
        text_output = isinstance(output.get("content"), str)
        out_tokens = [token for token, _ in tokens(output["content"])] if text_output else None
        keys = frozenset(output)
        others = (
            {key: canon(item) for key, item in output.items() if key != "content"}
            if text_output
            else None
        )
        whole = None
        found = None
        for index in range(pointer, len(sources)):
            source = sources[index]
            if source.text:
                if not text_output or keys != source.keys or others != source.others:
                    continue
                text = rebuild(source.tokens, out_tokens, marker_set)
                if text is None:
                    continue
                found = (index, {**source.message, "content": text})
                break
            if whole is None:
                whole = canon(output)
            if whole == source.whole:
                found = (index, json.loads(source.whole))
                break
        if found is None:
            raise ExtractiveRefused("message_unmatched", number)
        pointer = found[0] + 1
        rebuilt.append(found[1])
    return {"messages": rebuilt}
