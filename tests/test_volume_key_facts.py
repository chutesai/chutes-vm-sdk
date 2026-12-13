"""The key facts a verified machine states for an owner-held container volume
(``volume_key_facts``): Connect's tokened status, ``chutes container unlock``'s 409 answers and the
runtime statement, each compared with the recovery phrase this computer keeps.
"""

from __future__ import annotations

import pytest

from chutes.entrypoint import owner_phrase, volume_keys, volume_unlock
from chutes.entrypoint import runtime_statement_check as check
from chutes.entrypoint import volume_approval as va
from chutes.entrypoint import volume_key_facts as vkf
from chutes.entrypoint import website_auth as auth
from chutes.entrypoint.image_unlock import UnlockRefusal
from runtime_statement_support import attest_fixture  # noqa: F401 - registers "attest"

VOLUME = "9a3e1f6c-2b4d-4e8a-9c1f-0d2e3f4a5b6c"
OTHER = "0b7e2c1d-3f4a-4b5c-8d6e-7f8091a2b3c4"
JOB = "11111111-2222-4333-8444-555555555555"
PROFILE = "vms"


@pytest.fixture
def phrase(tmp_path, monkeypatch):
    """A recovery phrase kept on this computer for VOLUME; its key check."""
    directory = tmp_path / "volume-keys"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(volume_keys, "keys_dir", lambda profile: directory)
    _entropy, words = owner_phrase.generate()
    volume_keys.store(PROFILE, VOLUME, " ".join(words))
    return volume_keys.phrase_check(VOLUME, words)[1]


def _facts(check_value, **changes):
    value = {
        "storage_uuid": VOLUME,
        "key_check": check_value,
        "initialized_this_boot": True,
        "key_source": "posted",
    }
    value.update(changes)
    return value


@pytest.mark.parametrize(
    "changes",
    [
        {"key_source": "validator"},
        {"key_source": None},
        {"initialized_this_boot": 1},
        {"key_check": "A" * 64},
        {"key_check": "a" * 63},
        {"storage_uuid": VOLUME.upper()},
        {"extra": True},
    ],
)
def test_only_the_exact_shape_is_valid(changes):
    assert vkf.valid(_facts("a" * 64))
    assert not vkf.valid(_facts("a" * 64, **changes))
    missing = _facts("a" * 64)
    del missing["key_source"]
    assert not vkf.valid(missing)
    assert not vkf.valid(None) and not vkf.valid([])


def test_the_key_of_this_computer_s_phrase_matches(phrase):
    line, matched = vkf.compare(_facts(phrase), profile=PROFILE, volume_id=VOLUME)
    assert matched
    assert line == (
        "a key sent to the machine's key endpoint, which formatted the blank volume this boot; it "
        "is the key of the recovery phrase this computer keeps"
    )
    line, _ = vkf.compare(
        _facts(phrase, key_source="prompt", initialized_this_boot=False),
        profile=PROFILE,
        volume_id=VOLUME,
    )
    assert line.startswith(
        "a key typed at the SSH unlock prompt, which opened a volume formatted before this boot"
    )


@pytest.mark.parametrize(
    ("source", "initialized", "how"),
    [
        ("posted", True, "a key sent to the machine's key endpoint, which formatted the blank "
         "volume this boot"),
        ("posted", False, "a key sent to the machine's key endpoint, which opened a volume "
         "formatted before this boot"),
        ("prompt", True, "a key typed at the SSH unlock prompt, which formatted the blank volume "
         "this boot"),
    ],
)
def test_another_key_is_an_alarm(phrase, source, initialized, how):
    other = "0" * 64 if phrase != "0" * 64 else "1" * 64
    facts = _facts(other, key_source=source, initialized_this_boot=initialized)
    with pytest.raises(vkf.VolumeKeyAlarm) as alarm:
        vkf.compare(facts, profile=PROFILE, volume_id=VOLUME, name="data-1")
    assert str(alarm.value) == (
        f"ALARM: the machine opened volume data-1 with a key that is not the one of the recovery "
        f"phrase this computer keeps for it ({how}). Whoever chose that key can read what this "
        "deployment writes to the volume. Do not use this volume: stop this deployment and put no "
        "data on it."
    )


def test_another_volume_s_facts_are_an_alarm(phrase):
    with pytest.raises(vkf.VolumeKeyAlarm, match=f"states the key of volume {OTHER}"):
        vkf.compare(_facts(phrase, storage_uuid=OTHER), profile=PROFILE, volume_id=VOLUME)
    with pytest.raises(ValueError):
        vkf.compare({"storage_uuid": VOLUME}, profile=PROFILE, volume_id=VOLUME)


def test_without_a_phrase_here_the_facts_are_shown_unchecked(tmp_path, monkeypatch):
    directory = tmp_path / "volume-keys"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(volume_keys, "keys_dir", lambda profile: directory)
    line, matched = vkf.compare(_facts("c" * 64), profile=PROFILE, volume_id=VOLUME)
    assert not matched
    assert line.endswith(
        "not checked here: this computer keeps no recovery phrase for this volume (key check "
        + "c" * 64
        + ")"
    )
    assert vkf.compare(_facts("c" * 64), profile=None, volume_id=VOLUME)[1] is False


# --- Connect: the tokened status ---------------------------------------------------------------


def _member(custody="owner"):
    return {
        "storage_uuid": VOLUME,
        "custody": custody,
        "initialized": True,
        "kid": None,
        "approval_sha256": None,
        "approval_sequence": None,
    }


def _status(member, facts=..., *, v3=True):
    status = {
        "provisioned": True,
        "capabilities": [va.VOLUME_CUSTODY_CAPABILITY, va.VOLUME_APPROVAL_KEY_CAPABILITY],
        "member_volume": member,
        "member_volume_approval_key": None,
    }
    if v3:
        status["capabilities"].append(vkf.CAPABILITY)
    if facts is not ...:
        status[vkf.MEMBER] = facts
    return status


@pytest.fixture
def no_site(monkeypatch):
    monkeypatch.setattr(va, "remembered_vault", lambda profile, volume_id: False)
    return lambda profile: []


def test_connect_names_the_owner_s_own_key(phrase, no_site):
    status = _status(_member(), _facts(phrase))
    lines = va.machine_volume_lines(PROFILE, JOB, status, site_volumes=no_site)
    assert lines == [
        f"Volume {VOLUME}: owner-held key (stated by the verified machine; a key sent to the "
        "machine's key endpoint, which formatted the blank volume this boot; it is the key of the "
        "recovery phrase this computer keeps)"
    ]


def test_connect_stops_at_a_volume_opened_with_another_key(phrase, no_site):
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        va.machine_volume_lines(
            PROFILE, JOB, _status(_member(), _facts("0" * 64)), site_volumes=no_site
        )
    assert str(refused.value).startswith(f"ALARM: the machine opened volume {VOLUME} with a key")


@pytest.mark.parametrize(
    "status",
    [
        _status(_member()),  # v3 without the member
        _status(_member(), None),  # an owner-held volume without facts
        _status(_member(), {"storage_uuid": VOLUME}),
        _status(_member(), _facts("a" * 64, storage_uuid=OTHER)),
        _status(None, _facts("a" * 64)),  # facts without a volume
        _status(_member("chutes_escrow"), _facts("a" * 64)),  # facts for a key Chutes holds
    ],
)
def test_a_v3_machine_s_malformed_facts_are_refused(phrase, no_site, status):
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        va.machine_volume_lines(PROFILE, JOB, status, site_volumes=no_site)
    assert str(refused.value) == va.MACHINE_INVALID


def test_a_machine_without_v3_is_read_as_before(phrase, no_site):
    status = _status(_member(), _facts("0" * 64), v3=False)
    assert va.machine_volume_lines(PROFILE, JOB, status, site_volumes=no_site) == [
        f"Volume {VOLUME}: owner-held key (stated by the verified machine)"
    ]
    assert va.machine_volume_lines(
        PROFILE, JOB, _status(_member("chutes_escrow"), None), site_volumes=no_site
    ) == [f"Volume {VOLUME}: key Chutes holds (escrow custody) (stated by the verified machine)"]


# --- chutes container unlock: the 409 answers -------------------------------------------------


class _Response:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def _client(answers, sent):
    class Client:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json):
            sent.append(("POST", url))
            return answers["post"]

        def get(self, url):
            sent.append(("GET", url))
            answer = answers["get"]
            if isinstance(answer, Exception):
                raise answer
            return answer

    return Client


def _send(monkeypatch, body, *, states_facts=True, status=409):
    import httpx

    monkeypatch.setattr(httpx, "Client", _client({"post": _Response(status, body)}, []))
    context = type("Ctx", (), {"keylog_filename": None})()
    return volume_unlock.send_key(
        context, "h", 8444, "cfg", VOLUME, bytes(32), 5, profile=PROFILE, states_facts=states_facts
    )


def test_a_409_with_this_computer_s_key_is_checked(phrase, monkeypatch):
    body = {"detail": "volume_key_applied", vkf.MEMBER: _facts(phrase, initialized_this_boot=False)}
    assert _send(monkeypatch, body) == "already_applied_checked"
    outcome = volume_unlock.OUTCOMES["already_applied_checked"]
    assert "recovery phrase this computer keeps" in outcome


def test_a_409_with_another_key_is_an_alarm(phrase, monkeypatch):
    body = {"detail": "volume_key_applied", vkf.MEMBER: _facts("0" * 64)}
    with pytest.raises(UnlockRefusal) as refused:
        _send(monkeypatch, body)
    assert refused.value.code == "volume_key_alarm" and not refused.value.transient
    assert refused.value.text.startswith("ALARM: the machine opened volume")


@pytest.mark.parametrize(
    ("body", "code", "transient"),
    [
        ({"detail": "volume_key_applied", vkf.MEMBER: None}, "volume_key_applying", True),
        ({"detail": "volume_key_applied"}, "volume_key_facts_invalid", False),
        ({"detail": "volume_key_applied", vkf.MEMBER: {"x": 1}}, "volume_key_facts_invalid", False),
        (ValueError("not json"), "volume_key_facts_invalid", False),
    ],
)
def test_a_v3_409_without_valid_facts_is_never_already_opened(
    phrase, monkeypatch, body, code, transient
):
    with pytest.raises(UnlockRefusal) as refused:
        _send(monkeypatch, body)
    assert (refused.value.code, refused.value.transient) == (code, transient)


def test_an_older_machine_s_409_reads_as_before(phrase, monkeypatch):
    applied = {"detail": "volume_key_applied"}
    assert _send(monkeypatch, applied, states_facts=False) == "already_applied"
    with pytest.raises(UnlockRefusal) as refused:
        _send(monkeypatch, {"detail": "volume_key_unset"})
    assert refused.value.code == "volume_key_unset"
    assert _send(monkeypatch, {"status": "accepted"}, status=202) == "delivered"


def test_the_capabilities_come_from_the_attested_channel_or_the_unlock_stops(monkeypatch):
    import httpx

    sent = []
    context = type("Ctx", (), {"keylog_filename": "x"})()
    ok = _Response(200, {"capabilities": ["volume-custody/v1", vkf.CAPABILITY]})
    monkeypatch.setattr(httpx, "Client", _client({"get": ok}, sent))
    assert vkf.CAPABILITY in volume_unlock.machine_capabilities(context, "h", 8444, 5)
    assert sent == [("GET", "https://h:8444/provision/status")]
    assert context.keylog_filename is None
    # A status that lists no capabilities states no volume key facts (as Connect reads it).
    bare = _Response(200, {"provisioned": True})
    monkeypatch.setattr(httpx, "Client", _client({"get": bare}, []))
    assert volume_unlock.machine_capabilities(context, "h", 8444, 5) == []
    for answer in (
        _Response(503, {}),
        _Response(200, ["not", "an", "object"]),
        _Response(200, ValueError("not json")),
        httpx.ConnectError("down"),
    ):
        monkeypatch.setattr(httpx, "Client", _client({"get": answer}, []))
        with pytest.raises(UnlockRefusal) as refused:
            volume_unlock.machine_capabilities(context, "h", 8444, 5)
        assert refused.value.code == "machine_status_unreadable" and refused.value.transient


def test_unlock_passes_the_machine_s_capability_to_the_key_delivery(phrase, monkeypatch):
    from contextlib import contextmanager

    from chutes.entrypoint import confidential
    from chutes.entrypoint import volume_broker as broker

    view = {"id": VOLUME, "custody": "owner", "key_check": phrase}
    monkeypatch.setattr(broker, "get", lambda profile, volume_id: view)
    trust = type("Trust", (), {"job_id": JOB})()

    @contextmanager
    def connection(profile, job_id, trust, details=False):
        yield {}, {"connection": {"config_id": "cfg", "storage_uuid": VOLUME}}

    monkeypatch.setattr(auth, "volume_key_connection", connection)
    target = {"host": "h", "provision_port": 8444, "manifest_path": "m"}
    result = type("Result", (), {"pinned_cert_pem": b"pem"})()
    monkeypatch.setattr(volume_unlock, "_verify", lambda *a: (target, result))
    monkeypatch.setattr(volume_unlock, "_require_recorded_placement", lambda *a: None)
    monkeypatch.setattr(volume_unlock, "_trust_expectation", lambda trust: {})
    monkeypatch.setattr(
        confidential,
        "_require_verifier",
        lambda: (None, None, lambda pem: type("Ctx", (), {"keylog_filename": None})(), None, None),
    )
    seen = []
    for capabilities, expected in ((["volume-custody/v1"], False), ([vkf.CAPABILITY], True)):
        monkeypatch.setattr(volume_unlock, "machine_capabilities", lambda *a, c=capabilities: c)
        monkeypatch.setattr(
            volume_unlock,
            "send_key",
            lambda *a, **kw: seen.append((kw["profile"], kw["states_facts"])) or "delivered",
        )
        item = {"workload_id": JOB, "volume_id": VOLUME}
        assert volume_unlock.unlock(PROFILE, item, trust=trust) == "delivered"
        assert seen[-1] == (PROFILE, expected)


# --- the runtime statement ----------------------------------------------------------------------


def test_the_statement_s_facts_are_checked_with_the_connection_s_profile(phrase, monkeypatch):
    token = auth._presentation.set({"profile": PROFILE, "details": False})
    try:
        assert check.statement_volume_key_line({"statement": {"workload": {}}}) is None
        line = check.statement_volume_key_line({"statement": {vkf.MEMBER: _facts(phrase)}})
        assert line == (
            f"Volume {VOLUME} (stated by the verified machine): a key sent to the machine's key "
            "endpoint, which formatted the blank volume this boot; it is the key of the recovery "
            "phrase this computer keeps."
        )
        with pytest.raises(vkf.VolumeKeyAlarm):
            check.statement_volume_key_line({"statement": {vkf.MEMBER: _facts("0" * 64)}})
        with pytest.raises(ValueError):
            check.statement_volume_key_line({"statement": {vkf.MEMBER: None}})
    finally:
        auth._presentation.reset(token)


def test_an_alarm_in_the_statement_refuses_before_the_pass_line(phrase, monkeypatch, capsys):
    import typer

    token = auth._presentation.set({"profile": PROFILE, "details": False})
    try:
        with pytest.raises(typer.Exit) as stopped:
            check._volume_key_line({"statement": {vkf.MEMBER: _facts("0" * 64)}})
        assert stopped.value.exit_code == 10
        err = capsys.readouterr().err
        assert "ALARM: the machine opened volume" in err and check.FAILED_LINE in err
    finally:
        auth._presentation.reset(token)


# --- end to end: Connect with a verified statement that carries the facts -------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    from runtime_statement_support import Site

    return Site(monkeypatch, tmp_path, attest)


def _statement_facts(site, facts):
    def add(value):
        value[vkf.MEMBER] = facts

    site.evidence_options.update(mutate=add)


def test_connect_names_the_statement_s_volume_key_of_this_computer(site, phrase, attest):
    """chutes-attest accepts the statement's ``member_volume_key``; the check passes and names
    the volume key as this computer's phrase's."""
    assert "member_volume_key" in attest.statement.RuntimeStatementV1.model_fields
    _statement_facts(site, _facts(phrase))
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    line = next(item for item in lines if item.startswith(f"Volume {VOLUME} (stated by"))
    assert line.endswith("it is the key of the recovery phrase this computer keeps.")
    assert lines.index(check.PASS_LINE) < lines.index(line) < lines.index("Verified and connected.")


def test_connect_stops_at_a_statement_naming_another_key(site, phrase):
    _statement_facts(site, _facts("0" * 64))
    outcome = site.run("connect")
    assert outcome.exit_code == 10
    assert "ALARM: the machine opened volume" in outcome.output
    assert check.PASS_LINE not in outcome.output.splitlines()
    assert "Verified and connected." not in outcome.output
    assert site.key_pushes() == []
