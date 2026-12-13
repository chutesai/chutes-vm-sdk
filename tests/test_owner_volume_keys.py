"""Owner-held container volume keys in the client.

* ``owner_phrase`` and its word list on the shared vectors fixture.
* The volume view's custody fields (a view without them reads as Chutes-held), ``--key``.
* ``chutes volume key init/add/show`` on this computer's private key store.
* ``POST /volume-key``'s answers, and ``chutes container unlock``'s choice of key.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest
import typer

from chutes.entrypoint import container_unlock, owner_phrase, volume_keys, volume_unlock
from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint.image_unlock import UnlockRefusal

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "owner_phrase_vectors_v1.json").read_text()
)
VOLUME = "9a3e1f6c-2b4d-4e8a-9c1f-0d2e3f4a5b6c"
JOB = "11111111-2222-4333-8444-555555555555"


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["label"][:20])
def test_the_shared_vectors(vector):
    entropy = bytes.fromhex(vector["entropy"])
    key = bytes(owner_phrase.derive_key(entropy, vector["label"]))
    assert owner_phrase.parse(vector["phrase"]) == entropy
    assert owner_phrase.key_check(key, vector["label"]) == vector["key_check"]
    assert owner_phrase.passphrase(key) == vector["passphrase"]


def _view(**changes):
    view = {
        "id": VOLUME,
        "name": "data-1",
        "location": "gcp",
        "zone": "us-central1-a",
        "size_gb": 20,
        "state": "available",
        "created_at": "2026-11-22T00:00:00Z",
        "attached": None,
        "actions": ["delete"],
        "custody": "owner",
        "key_set": False,
        "key_check": None,
    }
    view.update(changes)
    return view


def test_the_view_reads_custody_and_a_view_without_it_as_chutes_held():
    assert broker.validate_volume(_view(), "get")["custody"] == "owner"
    old = {k: v for k, v in _view().items() if k not in ("custody", "key_set", "key_check")}
    read = broker.validate_volume(old, "get")
    assert (read["custody"], read["key_set"], read["key_check"]) == ("chutes_escrow", True, None)
    for bad in (
        _view(custody="customer"),
        _view(key_set=True),
        _view(key_check="A" * 64, key_set=True),
        _view(key_set="no"),
    ):
        with pytest.raises(broker.VolumeRefusal):
            broker.validate_volume(bad, "get")


def test_create_names_who_holds_the_key_only_when_asked(monkeypatch):
    sent = []

    def call(profile, operation, body):
        sent.append(body)
        return _view(
            name=body["name"], zone=body["zone"], size_gb=body["size_gb"], state="creating"
        )

    monkeypatch.setattr(broker, "call", call)
    broker.create("vms", name="data-1", size=20, gcp_zone="us-central1-a")
    broker.create("vms", name="data-1", size=20, gcp_zone="us-central1-a", key="you")
    broker.create("vms", name="data-1", size=20, gcp_zone="us-central1-a", key="chutes")
    assert [body.get("key_holder") for body in sent] == [None, "owner", "chutes"]
    with pytest.raises(broker.VolumeRefusal, match="--key takes chutes or owner"):
        broker.create("vms", name="data-1", size=20, gcp_zone="us-central1-a", key="me")


@pytest.fixture
def store(tmp_path, monkeypatch):
    directory = tmp_path / "volume-keys"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(volume_keys, "keys_dir", lambda profile: directory)
    state = {"view": _view(), "registered": []}

    def set_key_check(profile, volume_id, check):
        state["registered"].append(check)
        state["view"] = _view(key_set=True, key_check=check)
        return state["view"]

    monkeypatch.setattr(volume_keys, "find", lambda profile, name: state["view"])
    monkeypatch.setattr(broker, "set_key_check", set_key_check)
    monkeypatch.setattr(broker, "get", lambda profile, volume_id: state["view"])
    state["directory"] = directory
    return state


def test_key_init_keeps_a_phrase_privately_and_registers_its_check(store):
    shown = []
    volume, phrase, path = volume_keys.init(
        "vms", "data-1", show=shown.append, confirm=lambda words: None
    )
    assert shown and " ".join(shown[0]) == phrase
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    _key, check = volume_keys.phrase_check(VOLUME, phrase)
    assert store["registered"] == [check] and volume["key_check"] == check
    assert volume_keys.show("vms", "data-1") == (volume, phrase)
    with pytest.raises(broker.VolumeRefusal, match="already has its key"):
        volume_keys.init("vms", "data-1", show=shown.append, confirm=lambda words: None)
    assert volume_keys.key_for("vms", VOLUME, check) == volume_keys.phrase_check(VOLUME, phrase)[0]


def test_a_kept_but_unregistered_phrase_is_registered_again(store):
    _entropy, words = owner_phrase.generate()
    volume_keys.store("vms", VOLUME, " ".join(words))
    _volume, phrase, _path = volume_keys.init(
        "vms", "data-1", show=lambda words: pytest.fail("shown twice"), confirm=lambda words: None
    )
    assert phrase == " ".join(words)


def test_key_add_checks_the_phrase_against_the_volume(store):
    _entropy, words = owner_phrase.generate()
    _key, check = volume_keys.phrase_check(VOLUME, words)
    store["view"] = _view(key_set=True, key_check=check)
    other = owner_phrase.words_of(bytes(32))
    with pytest.raises(broker.VolumeRefusal, match="not the key"):
        volume_keys.add("vms", "data-1", " ".join(other))
    _volume, path = volume_keys.add("vms", "data-1", " ".join(w[:4] for w in words))
    assert json.loads(path.read_text())["phrase"] == " ".join(words)
    with pytest.raises(broker.VolumeRefusal, match="another phrase"):
        volume_keys.store("vms", VOLUME, " ".join(other))
    with pytest.raises(owner_phrase.PhraseInvalid):
        volume_keys.add("vms", "data-1", "not a phrase")


def test_a_chutes_held_volume_has_no_phrase(store):
    store["view"] = _view(custody="chutes_escrow", key_set=True)
    with pytest.raises(broker.VolumeRefusal, match="Chutes holds the key"):
        volume_keys.show("vms", "data-1")


class _Response:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


def _client(answer, sent):
    class Client:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json):
            sent.append((url, json))
            return answer

    return Client


@pytest.mark.parametrize(
    ("status", "body", "outcome"),
    [
        (202, {"status": "accepted"}, "delivered"),
        (404, {"detail": "no_awaiting_launch"}, "not_awaiting"),
        (409, {"detail": "volume_key_applied"}, "already_applied"),
    ],
)
def test_send_key_outcomes(monkeypatch, status, body, outcome):
    import httpx

    sent = []
    monkeypatch.setattr(httpx, "Client", _client(_Response(status, body), sent))
    context = type("Ctx", (), {"keylog_filename": "x"})()
    key = bytes(range(32))
    assert volume_unlock.send_key(context, "h", 8444, "cfg", VOLUME, key, 5) == outcome
    assert context.keylog_filename is None
    assert sent == [
        (
            "https://h:8444/volume-key",
            {"config_id": "cfg", "storage_uuid": VOLUME, "key": base64.urlsafe_b64encode(key).decode().rstrip('=')},
        )
    ]


@pytest.mark.parametrize(
    ("status", "body", "code"),
    [
        (409, {"detail": "volume_key_unset"}, "volume_key_unset"),
        (422, {"detail": "volume_key_mismatch"}, "volume_key_mismatch"),
        (429, {"detail": "rate_limited"}, "rate_limited"),
        (500, {}, "volume_key_delivery_failed"),
    ],
)
def test_send_key_refusals(monkeypatch, status, body, code):
    import httpx

    monkeypatch.setattr(httpx, "Client", _client(_Response(status, body), []))
    context = type("Ctx", (), {"keylog_filename": None})()
    with pytest.raises(UnlockRefusal) as refused:
        volume_unlock.send_key(context, "h", 8444, "cfg", VOLUME, bytes(32), 5)
    assert refused.value.code == code


def _awaiting(**changes):
    item = {
        "workload_id": JOB,
        "runtime": "job",
        "name": "web",
        "volume_id": VOLUME,
        "volume_name": "data-1",
        "key_set": True,
        "deadline": "2026-11-22T00:30:00Z",
        "ssh": False,
    }
    item.update(changes)
    return item


def test_awaiting_entries_are_read_strictly(monkeypatch):
    answer = {"items": [_awaiting(), _awaiting(runtime="vm"), {"x": 1}]}
    monkeypatch.setattr(broker, "call", lambda profile, operation, body: answer)
    items, unread = broker.awaiting("vms")
    assert items == [_awaiting()] and unread == 2


def test_container_unlock_sends_the_key_the_deployment_waits_for(monkeypatch):
    from chutes.entrypoint import image_unlock

    calls = []
    monkeypatch.setattr(image_unlock, "awaiting", lambda profile: [])
    monkeypatch.setattr(volume_unlock, "awaiting", lambda profile: [_awaiting()])
    monkeypatch.setattr(
        volume_unlock, "unlock", lambda profile, item, **kw: calls.append(item) or "delivered"
    )
    container_unlock.unlock("vms", "web")
    assert calls == [_awaiting()]
    monkeypatch.setattr(volume_unlock, "awaiting", lambda profile: [])
    # Chutes-managed keys: nor does it wait for an approval of its volume.
    monkeypatch.setattr(volume_unlock, "approval_waits", lambda profile: [])
    with pytest.raises(typer.Exit):
        container_unlock.unlock("vms", "web")
    image = {"workload_id": JOB, "name": "web"}
    monkeypatch.setattr(image_unlock, "awaiting", lambda profile: [image])
    monkeypatch.setattr(
        image_unlock, "unlock_named", lambda profile, name, **kw: calls.append("image")
    )
    container_unlock.unlock("vms", JOB)
    assert calls[-1] == "image"
