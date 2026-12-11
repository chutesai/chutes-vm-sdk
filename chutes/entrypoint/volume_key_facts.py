"""What a verified machine states about the key that opened an owner-held container volume.

A guest that names ``volume-custody/v3`` in its ``/provision/status`` capabilities states, for the
owner-held volume its placement opened, ``member_volume_key``: exactly ``{storage_uuid, key_check,
initialized_this_boot, key_source}``, where

- ``key_check`` is the check of the key that opened the volume (``owner_phrase.key_check`` under
  the volume's label), the same check ``chutes volume key init`` registers;
- ``initialized_this_boot`` is whether this boot formatted the volume with that key (the disk was
  blank);
- ``key_source`` is ``prompt`` (typed at the SSH unlock prompt) or ``posted`` (``POST
  /volume-key``).

The guest states it in its tokened ``/provision/status`` (null unless the opened volume is
owner-held), in its 409 answers to ``POST /volume-key`` (null while it is still applying a key), and
in the signed runtime statement. This client compares it with the recovery phrase it keeps for the
volume: a machine that opened the volume with another key is an alarm, and Connect, ``chutes
container unlock`` and the runtime statement check stop there. A computer that keeps no phrase for
the volume reports what the machine states, unchecked.
"""

from __future__ import annotations

import re
from typing import Optional

from chutes.entrypoint import volume_keys
from chutes.entrypoint.volume_broker import VolumeRefusal

CAPABILITY = "volume-custody/v3"
MEMBER = "member_volume_key"
KEYS = frozenset({"storage_uuid", "key_check", "initialized_this_boot", "key_source"})
SOURCE_PROMPT = "prompt"
SOURCE_POSTED = "posted"
SOURCES = (SOURCE_PROMPT, SOURCE_POSTED)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX64 = re.compile(r"[0-9a-f]{64}")

ALARM = (
    "ALARM: the machine opened volume {name} with a key that is not the one of the recovery phrase "
    "this computer keeps for it ({how}). Whoever chose that key can read what this deployment "
    "writes to the volume. Do not use this volume: stop this deployment and put no data on it."
)
OTHER_VOLUME = (
    "ALARM: the machine states the key of volume {stated}, not of volume {name}. Do not use this "
    "deployment: stop it."
)
INVALID = (
    "The machine's statement of its volume key is not valid. Do not use this deployment: stop it."
)


class VolumeKeyAlarm(RuntimeError):
    """The verified machine opened the owner-held volume with a key that is not this computer's,
    or states another volume's key."""


def valid(value) -> bool:
    """``member_volume_key``'s exact shape."""
    return (
        isinstance(value, dict)
        and set(value) == KEYS
        and isinstance(value["storage_uuid"], str)
        and _UUID.fullmatch(value["storage_uuid"]) is not None
        and isinstance(value["key_check"], str)
        and _HEX64.fullmatch(value["key_check"]) is not None
        and type(value["initialized_this_boot"]) is bool
        and value["key_source"] in SOURCES
    )


def describe(facts: dict) -> str:
    """How the key arrived and what it did, from the machine's statement."""
    source = (
        "typed at the SSH unlock prompt"
        if facts["key_source"] == SOURCE_PROMPT
        else "sent to the machine's key endpoint"
    )
    if facts["initialized_this_boot"]:
        return f"a key {source}, which formatted the blank volume this boot"
    return f"a key {source}, which opened a volume formatted before this boot"


def local_check(profile: Optional[str], volume_id: str) -> Optional[str]:
    """The key check of the recovery phrase this computer keeps for ``volume_id``; None when it
    keeps none. An unreadable record is refused (``VolumeRefusal``)."""
    if not profile:
        return None
    phrase = volume_keys.load(profile, volume_id)
    if phrase is None:
        return None
    return volume_keys.phrase_check(volume_id, phrase)[1]


def compare(
    facts, *, profile: Optional[str], volume_id: str, name: Optional[str] = None
) -> tuple[str, bool]:
    """Check the machine's ``member_volume_key`` for ``volume_id`` against the phrase this computer
    keeps: ``(detail line, matched)``, matched False when no phrase is kept here (unchecked);
    :class:`VolumeKeyAlarm` when the machine opened the volume with another key or names another
    volume. ``ValueError`` for a malformed statement."""
    if not valid(facts):
        raise ValueError(INVALID)
    name = name or volume_id
    if facts["storage_uuid"] != volume_id:
        raise VolumeKeyAlarm(OTHER_VOLUME.format(stated=facts["storage_uuid"], name=name))
    how = describe(facts)
    try:
        check = local_check(profile, volume_id)
    except VolumeRefusal as exc:
        return f"{how}; not checked here: {exc}", False
    if check is None:
        return (
            f"{how}; not checked here: this computer keeps no recovery phrase for this volume "
            f"(key check {facts['key_check']})",
            False,
        )
    if facts["key_check"] != check:
        raise VolumeKeyAlarm(ALARM.format(name=name, how=how))
    return f"{how}; it is the key of the recovery phrase this computer keeps", True
