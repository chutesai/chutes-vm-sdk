"""Owner-held container volume keys on this computer.

A container volume whose key you hold (custody ``owner``) is unlocked with a 24-word recovery
phrase (``owner_phrase``, the same format as the guest's). This computer keeps a phrase at
``~/.chutes/profiles/<profile>/volume-keys/<volume id>.json`` (0600 in 0700), as
``chutes.volume-key.v1`` ``{volume_id, phrase}``:

- ``chutes volume key init NAME`` makes a new phrase for a volume that has no key yet, shows it
  once, keeps it here and registers its public check with the website (``volumes/key_check``),
  so the container can be unlocked from this computer from its first start;
- ``chutes volume key add NAME`` keeps a phrase you have (one set over SSH at the first start, or
  copied from another computer), checked against the volume's key check;
- ``chutes volume key show NAME`` prints the kept phrase.

Whoever holds the phrase can read the volume. Chutes never receives it: the client derives the key
and sends it only to a machine it verified (``volume_unlock``).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from chutes.entrypoint import container_image as ci
from chutes.entrypoint import owner_phrase
from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint.volume_broker import VolumeRefusal

SCHEMA = "chutes.volume-key.v1"
MAX_RECORD = 4096
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def keys_dir(profile: str) -> Path:
    return ci._private_dir(ci.profile_dir(profile) / "volume-keys")


def record_path(profile: str, volume_id: str) -> Path:
    if not isinstance(volume_id, str) or not _UUID.fullmatch(volume_id):
        raise VolumeRefusal("A volume id is a lowercase hyphenated UUID.")
    return keys_dir(profile) / f"{volume_id}.json"


def label(volume_id: str) -> str:
    return owner_phrase.volume_label(volume_id)


def canonical(phrase) -> str:
    """A phrase as its 24 full words, space-separated (``PhraseInvalid`` otherwise)."""
    if isinstance(phrase, (list, tuple)):
        phrase = " ".join(str(word) for word in phrase)
    return " ".join(owner_phrase.words_of(owner_phrase.parse(phrase)))


def phrase_check(volume_id: str, phrase) -> tuple[bytes, str]:
    """``(K, key_check)`` of ``phrase`` for the volume (``PhraseInvalid`` if it is not one)."""
    if isinstance(phrase, (list, tuple)):
        phrase = " ".join(str(word) for word in phrase)
    entropy = owner_phrase.parse(phrase)
    key = bytes(owner_phrase.derive_key(entropy, label(volume_id)))
    return key, owner_phrase.key_check(key, label(volume_id))


def load(profile: str, volume_id: str) -> Optional[str]:
    """The phrase this computer keeps for ``volume_id``, else None."""
    path = record_path(profile, volume_id)
    if not os.path.lexists(path):
        return None
    raw = ci._read_private(path, MAX_RECORD, "volume_key_invalid")
    try:
        record = json.loads(raw)
    except ValueError:
        raise VolumeRefusal(f"{path} is not a volume key record.") from None
    if (
        not isinstance(record, dict)
        or set(record) != {"schema", "volume_id", "phrase"}
        or record["schema"] != SCHEMA
        or record["volume_id"] != volume_id
    ):
        raise VolumeRefusal(f"{path} is not this volume's key record.")
    try:
        return canonical(record["phrase"])
    except owner_phrase.PhraseInvalid as exc:
        raise VolumeRefusal(f"{path} holds no valid recovery phrase ({exc.detail}).") from None


def store(profile: str, volume_id: str, phrase: str) -> Path:
    """Keep ``phrase`` for ``volume_id`` (the same phrase again changes nothing; another one is
    refused: delete the file yourself if you mean to replace it)."""
    phrase = canonical(phrase)
    path = record_path(profile, volume_id)
    held = load(profile, volume_id)
    if held is not None:
        if held != phrase:
            raise VolumeRefusal(
                f"This computer already keeps another phrase for this volume ({path})."
            )
        return path
    data = json.dumps({"schema": SCHEMA, "volume_id": volume_id, "phrase": phrase}).encode()
    ci._write_new(path, data)
    return path


def key_for(profile: str, volume_id: str, key_check: Optional[str]) -> bytes:
    """The key of the phrase kept for ``volume_id``, checked against ``key_check`` when given."""
    phrase = load(profile, volume_id)
    if phrase is None:
        raise VolumeRefusal(
            f"This computer keeps no recovery phrase for volume {volume_id}: add it with chutes "
            "volume key add NAME."
        )
    key, check = phrase_check(volume_id, phrase)
    if key_check is not None and check != key_check:
        raise VolumeRefusal(
            f"The phrase this computer keeps for volume {volume_id} is not its key."
        )
    return key


def find(profile: str, name_or_id: str) -> dict:
    """The account's volume by id or name."""
    canonical = None
    try:
        canonical = broker.canonical_id(name_or_id, "volume")
    except VolumeRefusal:
        pass
    if canonical is not None:
        return broker.get(profile, canonical)
    answer = broker.list_volumes(profile)
    if not answer["enabled"]:
        raise VolumeRefusal(answer["reason"] or broker.CLOSED)
    matches = [item for item in answer["items"] if item["name"] == name_or_id]
    if len(matches) != 1:
        raise VolumeRefusal(f"You have no volume named {name_or_id}.")
    return matches[0]


def _owner_volume(volume: dict) -> dict:
    if volume["custody"] != "owner":
        raise VolumeRefusal(
            f"Chutes holds the key of volume {volume['name']}: there is no phrase to keep."
        )
    return volume


def init(profile: str, name_or_id: str, *, show, confirm) -> tuple[dict, str, Path]:
    """Make, keep and register a new phrase for an owner-held volume that has no key yet.
    ``show(words)`` presents the phrase once; ``confirm(words)`` returns once the owner wrote it
    down (it may raise to stop). A phrase kept here but not registered (a lost answer) is reused."""
    volume = _owner_volume(find(profile, name_or_id))
    if volume["key_set"]:
        raise VolumeRefusal(
            f"Volume {volume['name']} already has its key. Keep its phrase here with chutes volume "
            "key add NAME."
        )
    phrase = load(profile, volume["id"])
    if phrase is None:
        _entropy, words = owner_phrase.generate()
        phrase = " ".join(words)
        show(words)
        confirm(words)
        path = store(profile, volume["id"], phrase)
    else:
        path = record_path(profile, volume["id"])
    _key, check = phrase_check(volume["id"], phrase)
    volume = broker.set_key_check(profile, volume["id"], check)
    return volume, phrase, path


def add(profile: str, name_or_id: str, phrase: str) -> tuple[dict, Path]:
    volume = _owner_volume(find(profile, name_or_id))
    _key, check = phrase_check(volume["id"], phrase)
    if volume["key_check"] is not None and check != volume["key_check"]:
        raise VolumeRefusal(f"This phrase is not the key of volume {volume['name']}.")
    return volume, store(profile, volume["id"], phrase)


def show(profile: str, name_or_id: str) -> tuple[dict, str]:
    volume = _owner_volume(find(profile, name_or_id))
    phrase = load(profile, volume["id"])
    if phrase is None:
        raise VolumeRefusal(f"This computer keeps no recovery phrase for volume {volume['name']}.")
    return volume, phrase
