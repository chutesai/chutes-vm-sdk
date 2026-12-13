"""Chutes-managed volumes: approvals of the exact digest a review shows (``chutes trust save
--review``, ``chutes volume approve --review``), custody shown as Chutes-managed only from a
creation receipt verified on this computer, and Connect's check of the volume the verified machine
states it opened.
"""

from __future__ import annotations

import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from chutes.entrypoint import owner_trust
from chutes.entrypoint import volume_approval as va
from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import FakeResponse, fake_session
from test_owner_trust import REVIEW, Website
from test_volume_approval import (
    IMAGE_A,
    IMAGE_B,
    VECTORS,
    VOLUME,
    _raw,
    _signed_receipt,
    _view,
)
import test_volume_approval

# test_volume_approval's fixtures: the approval key store, the pinned test key service and the
# volume site.
keystore = test_volume_approval.keystore
service = test_volume_approval.service
site = test_volume_approval.site

PROFILE = "vms"
# The review's digest: the image as Chutes prepared it (with its runtime layer), not the template's
# published index digest.
REVIEWED = "sha256:" + "9d8abec1" * 8
TEMPLATE_INDEX = "sha256:" + "42527649" * 8
OTHER_VOLUME = "0b7e2c1d-3f4a-4b5c-8d6e-7f8091a2b3c4"
ANSWER_VOLUME = {"volume_id": VOLUME, "name": "data-1", "custody": "chutes_vault"}


@pytest.fixture
def vault(site, monkeypatch):
    """The volume site (``test_volume_approval.Site``) with its profile pinning the test key
    service."""
    monkeypatch.setattr(va, "KEY_VAULT_PROFILES", (PROFILE,))
    return site


@pytest.fixture
def website(vault, monkeypatch, tmp_path):
    """``chutes trust save`` against the website's trust routes (test_owner_trust.Website behind
    the client's real website requests); its Google Cloud job answer names the reviewed volume
    (``volume``)."""
    web = Website(monkeypatch, tmp_path)
    web.record["workload"]["container_manifest_digest"] = REVIEWED
    web.answer_volume = dict(ANSWER_VOLUME)

    def trust(body):
        envelope, _ = web.envelope()
        answer = {
            "schema": "chutes.gcp-deploy-trust-answer.v1",
            "review_id": body["review_id"],
            "record": copy.deepcopy(web.record),
            "trust_catalog": envelope,
        }
        if web.answer_volume is not None:
            answer["volume"] = copy.deepcopy(web.answer_volume)
        return FakeResponse(200, answer)

    web.trust_answer = trust
    monkeypatch.setattr(auth.requests, "Session", fake_session(web.handle))
    return web


def _cli(*arguments, input=None):
    from chutes.cli import app

    return CliRunner().invoke(app, [*arguments, "--profile", PROFILE], input=input)


def _save(input=None):
    return _cli("trust", "save", "--review", REVIEW, input=input)


# --- chutes trust save offers the approval -------------------------------------------------------


def test_trust_save_prompts_for_the_reviewed_digest_and_signs_the_next_approval(
    website, vault, monkeypatch
):
    monkeypatch.setattr(owner_trust, "_interactive", lambda: True)
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0, outcome.output
    # The file is saved and recorded first; the approval follows.
    assert website.operations() == ["trust", "trust-saved"]
    assert website.path.exists()
    (approval,) = vault.approvals
    # With the image, this client's own SSH key, which chutes ssh pushes.
    key, _name = owner_trust._client_ssh_key(PROFILE)
    assert approval["document"]["sequence"] == 1
    assert approval["document"]["images"] == [REVIEWED]
    assert approval["document"]["ssh_keys"] == [key]
    trust = owner_trust.load(website.path)
    assert trust.value["workload"]["container_manifest_digest"] == REVIEWED
    lines = outcome.output.splitlines()
    command = f"chutes volume approve data-1 --image {REVIEWED} --ssh-key {va.fingerprint(key)}"
    warning = (
        "Volume data-1 opens only for images you approve. This image is not approved: run "
        f"{command} before or after you deploy; the container waits up to 30 minutes."
    )
    assert warning in lines
    assert lines[lines.index(warning) + 2 :][:4] == [
        "Volume data-1 (Chutes-managed key, key service receipt verified), approval 1:",
        f"  + image {REVIEWED} (from review {REVIEW})",
        f"  + SSH key {va.fingerprint(key)} ({PROFILE} profile key)",
        va.PROMPT_CLOSING,
    ]
    assert "Approved (approval 1, receipt verified): 1 images, 1 SSH keys." in outcome.output
    # A second review of the same image: the approval names it, nothing is asked.
    website.path.unlink()
    outcome = _save(input="")
    assert outcome.exit_code == 0, outcome.output
    assert len(vault.approvals) == 1 and "opens only for images you approve" not in outcome.output


def test_trust_save_builds_approval_n_plus_1_on_the_current_one(website, vault, monkeypatch):
    va.approve(
        PROFILE, "data-1", images=[IMAGE_A], confirm=lambda lines: True, echo=lambda text: None
    )
    monkeypatch.setattr(owner_trust, "_interactive", lambda: True)
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0, outcome.output
    document = vault.approvals[-1]["document"]
    assert document["sequence"] == 2 and document["images"] == sorted([IMAGE_A, REVIEWED])


@pytest.mark.parametrize("interactive", [False, True], ids=["not-a-terminal", "declined"])
def test_trust_save_prints_the_command_when_not_approved_and_still_succeeds(
    website, vault, monkeypatch, interactive
):
    monkeypatch.setattr(owner_trust, "_interactive", lambda: interactive)
    outcome = _save(input="n\n")
    assert outcome.exit_code == 0, outcome.output
    assert vault.approvals == [] and website.operations() == ["trust", "trust-saved"]
    key, _name = owner_trust._client_ssh_key(PROFILE)
    command = f"chutes volume approve data-1 --image {REVIEWED} --ssh-key {va.fingerprint(key)}"
    assert f"run {command} before or after you deploy" in " ".join(outcome.output.split())
    if interactive:
        assert f"Not approved: Nothing was approved. Run: {command}" in " ".join(outcome.output.split())


def test_trust_save_never_fails_on_an_approval_refusal(website, vault, monkeypatch):
    monkeypatch.setattr(owner_trust, "_interactive", lambda: True)
    original = vault.call

    def refusing(profile, operation, body):
        if operation == "approve":
            raise broker._refused("approve", 503, "approval_store_unavailable")
        return original(profile, operation, body)

    monkeypatch.setattr(broker, "call", refusing)
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert "Not approved: The key service can't record approvals right now." in outcome.output
    assert f"Run: chutes volume approve data-1 --image {REVIEWED}" in outcome.output

    def broken(profile, operation, body):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(broker, "call", broken)
    website.path.unlink()
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert "Not approved: unexpected Run: chutes volume approve" in outcome.output


def test_trust_save_shows_an_unverified_volume_as_such_and_offers_nothing(
    website, vault, service, monkeypatch
):
    monkeypatch.setattr(owner_trust, "_interactive", lambda: True)
    vault.volume["key_receipt"] = _signed_receipt(
        ed25519.Ed25519PrivateKey.generate(), approval_key=vault.volume["approval_key"]
    )
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert vault.approvals == []
    assert (
        "Volume data-1: NOT verified as a Chutes-managed key: the key service's receipt does not hold"
        in outcome.output
    )
    assert "Do not use this volume." in outcome.output
    assert "opens only for images you approve" not in outcome.output


def test_trust_save_without_a_volume_or_with_another_custody_offers_nothing(
    website, vault, monkeypatch
):
    monkeypatch.setattr(owner_trust, "_interactive", lambda: True)
    website.answer_volume = None
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0 and vault.approvals == []
    assert "opens only for images you approve" not in outcome.output
    website.path.unlink()
    website.answer_volume = dict(ANSWER_VOLUME, custody="owner")
    outcome = _save(input="y\n")
    assert outcome.exit_code == 0 and vault.approvals == []


# --- approvals name the exact digest the review shows -------------------------------------------


def test_approve_review_approves_the_review_s_digest(website, vault):
    outcome = _cli("volume", "approve", "data-1", "--review", REVIEW, input="y\n")
    assert outcome.exit_code == 0, outcome.output
    assert vault.approvals[-1]["document"]["images"] == [REVIEWED]
    assert f"  + image {REVIEWED} (from review {REVIEW})" in outcome.output.splitlines()
    assert website.operations() == ["trust"]
    # A review whose answer names no volume is read the same way.
    website.answer_volume = None
    website.record["workload"]["container_manifest_digest"] = IMAGE_B
    outcome = _cli("volume", "approve", "data-1", "--review", REVIEW, "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert vault.approvals[-1]["document"]["images"] == sorted([REVIEWED, IMAGE_B])


def test_approve_review_refuses_a_review_of_another_volume(website, vault):
    website.answer_volume = {"volume_id": OTHER_VOLUME, "name": "data-2", "custody": "chutes_vault"}
    outcome = _cli("volume", "approve", "data-1", "--review", REVIEW, "--yes")
    assert outcome.exit_code == 1
    assert (
        f"Review {REVIEW} attaches volume data-2, not data-1; nothing was approved."
        in outcome.output
    )
    assert vault.approvals == []


@pytest.mark.parametrize(
    "change",
    [
        lambda web: web.record.update(owner="55555555-5555-4555-8555-555555555555"),
        lambda web: web.record.update(job_id="66666666-6666-4666-8666-666666666666"),
        lambda web: web.record["workload"].update(container_manifest_digest="sha256:short"),
        lambda web: setattr(web, "answer_volume", {"volume_id": VOLUME}),
    ],
    ids=["another-owner", "another-job", "bad-digest", "unreadable-volume"],
)
def test_approve_review_validates_the_record_as_trust_save_does(website, vault, change):
    change(website)
    outcome = _cli("volume", "approve", "data-1", "--review", REVIEW, "--yes")
    assert outcome.exit_code == 1, outcome.output
    assert "Trust file refused" not in outcome.output
    assert f"The website's trust record for review {REVIEW} is not consistent" in outcome.output
    assert "Nothing was approved." in outcome.output and vault.approvals == []


def test_approve_review_of_a_closed_review_names_container_unlock(website, vault):
    website.trust_answer = lambda body: FakeResponse(
        409, {"detail": "closed"}, {"X-Compute-Problem": "review_closed"}
    )
    outcome = _cli("volume", "approve", "data-1", "--review", REVIEW, "--yes")
    assert outcome.exit_code == 6
    text = " ".join(outcome.output.split())
    assert "This review was used or expired." in text and "chutes container unlock JOB" in text


def test_approve_with_nothing_named_names_the_exact_digest_ways(vault):
    outcome = _cli("volume", "approve", "data-1")
    assert outcome.exit_code == 1
    text = " ".join(outcome.output.split())
    assert "chutes trust save --review REVIEW" in text
    assert "chutes volume approve data-1 --review REVIEW" in text
    assert "chutes container unlock JOB" in text
    assert "an OS template's published digest is not it" in text
    assert vault.approvals == []
    with pytest.raises(broker.VolumeRefusal) as refused:
        va.approve(PROFILE, "data-1", confirm=lambda lines: True, echo=print)
    assert refused.value.code == "volume_approval_unnamed"


def test_a_raw_digest_stays_allowed(vault):
    outcome = _cli("volume", "approve", "data-1", "--image", REVIEWED, "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert vault.approvals[-1]["document"]["images"] == [REVIEWED]


def _refusing_website(monkeypatch, tmp_path, answer):
    web = Website(monkeypatch, tmp_path)
    monkeypatch.setattr(auth.requests, "Session", fake_session(lambda url, body: answer))
    return web


SITE_TEXT = (
    f"{TEMPLATE_INDEX} is the published digest of the OS template ubuntu-26-04, not the image its "
    "containers run. Approve the digest the deploy review shows, the image as Chutes runs it, "
    "including the runtime layer: chutes trust save offers it, or run chutes volume approve data-1 "
    f"--review REVIEW. ubuntu-26-04 runs as {REVIEWED}."
)


def test_the_template_digest_refusal_is_the_website_s_text_verbatim(monkeypatch, tmp_path):
    headers = {"X-Compute-Problem": "approval_names_template_digest"}
    _refusing_website(monkeypatch, tmp_path, FakeResponse(422, {"detail": SITE_TEXT}, headers))
    with pytest.raises(broker.VolumeRefusal) as refused:
        broker.approve(PROFILE, VOLUME, {"document": {}, "signature": "x"})
    assert str(refused.value) == SITE_TEXT
    assert (refused.value.status, refused.value.code) == (422, "approval_names_template_digest")


@pytest.mark.parametrize(
    "body", [{}, {"detail": ""}, {"detail": "line\nbreak"}, {"detail": "x" * 2000}, {"detail": 5}]
)
def test_a_template_digest_refusal_without_readable_text_gets_the_fixed_one(
    monkeypatch, tmp_path, body
):
    headers = {"X-Compute-Problem": "approval_names_template_digest"}
    _refusing_website(monkeypatch, tmp_path, FakeResponse(422, body, headers))
    with pytest.raises(broker.VolumeRefusal) as refused:
        broker.approve(PROFILE, VOLUME, {"document": {}, "signature": "x"})
    assert str(refused.value) == broker.TEMPLATE_DIGEST
    assert "OS template's published digest" in broker.PROBLEMS["approval_names_template_digest"]


def test_other_codes_keep_their_fixed_text(monkeypatch, tmp_path):
    headers = {"X-Compute-Problem": "approval_stale"}
    _refusing_website(monkeypatch, tmp_path, FakeResponse(409, {"detail": "site words"}, headers))
    with pytest.raises(broker.VolumeRefusal) as refused:
        broker.approve(PROFILE, VOLUME, {"document": {}, "signature": "x"})
    assert str(refused.value) == broker.APPROVAL_CHANGED


def test_the_help_names_the_exact_digest():
    import typer

    from chutes.entrypoint.volume import volume_app

    command = typer.main.get_command(volume_app).commands["approve"]
    assert "exact digest a container runs, with the Chutes runtime layer" in command.help
    options = {param.name: param for param in command.params}
    assert "exact image digest the review shows" in options["review"].help
    assert "published digest is not it" in options["image"].help


# --- custody from what is attested ------------------------------------------------------------


def test_a_verified_receipt_shows_chutes_managed(vault):
    line = va.key_line(PROFILE, broker.validate_volume(vault.volume, "get"))
    assert line.startswith("Key: " + broker.VAULT_CUSTODY_LINE + " Verified on this computer:")
    assert va.holder_word(PROFILE, broker.validate_volume(vault.volume, "get")) == (
        "chutes-managed (receipt verified)"
    )


@pytest.mark.parametrize(
    "change, reason",
    [
        ("no receipt", "the site shows no key service receipt for it"),
        (
            "other service",
            "the key service's receipt does not hold (the signature does not verify)",
        ),
        (
            "other approval key",
            "the key service's receipt does not hold (it names another approval key",
        ),
        ("no approval key here", "this computer keeps no approval key"),
        ("not pinned", "this client pins no key service for vms"),
    ],
)
def test_without_a_verified_receipt_the_volume_is_not_to_be_used(
    vault, keystore, monkeypatch, change, reason
):
    view = broker.validate_volume(vault.volume, "get")
    if change == "no receipt":
        view["key_receipt"] = None
    elif change == "other service":
        view["key_receipt"] = _signed_receipt(
            ed25519.Ed25519PrivateKey.generate(), approval_key=view["approval_key"]
        )
    elif change == "other approval key":
        view["approval_key"] = _raw(ed25519.Ed25519PrivateKey.generate())
    elif change == "no approval key here":
        keystore.unlink()
    else:
        monkeypatch.setattr(va, "KEY_VAULT_PROFILES", ())
    line = va.key_line(PROFILE, view)
    assert line.startswith("Key: NOT verified as a Chutes-managed key: " + reason), line
    assert line.endswith("Do not use this volume.")
    assert broker.VAULT_CUSTODY_LINE not in line
    assert va.holder_word(PROFILE, view) == "chutes-managed NOT verified (do not use)"


def test_other_custodies_are_the_site_s_statement(vault):
    escrow = broker.validate_volume(
        {
            k: v
            for k, v in _view(custody="chutes_escrow", approval_key=None).items()
            if k not in broker.VAULT_FIELDS
        },
        "get",
    )
    assert va.key_line(PROFILE, escrow) == (
        "Key (the site's statement): Chutes holds this volume's key (escrow custody)."
    )
    owner = dict(escrow, custody="owner", key_set=False, key_check=None)
    assert va.key_line(PROFILE, owner) == (
        "Key (the site's statement): you hold it; not set yet (chutes volume key init data-1, or "
        "ssh at the first start)."
    )
    assert va.key_line(PROFILE, dict(owner, key_set=True, key_check="a" * 64)) == (
        "Key (the site's statement): you hold it (recovery phrase)."
    )
    assert va.holder_word(PROFILE, owner) == "you (the site's statement)"


def test_volume_get_and_list_show_the_verified_custody(vault):
    outcome = _cli("volume", "get", VOLUME)
    assert outcome.exit_code == 0, outcome.output
    assert "Verified on this computer: the key service's receipt" in outcome.output
    outcome = _cli("volume", "list")
    assert outcome.exit_code == 0, outcome.output
    assert "key: chutes-managed (receipt verified)" in outcome.output
    vault.volume["key_receipt"] = None
    outcome = _cli("volume", "get", VOLUME)
    assert outcome.exit_code == 0, outcome.output
    assert (
        "Key: NOT verified as a Chutes-managed key: the site shows no key service receipt"
        in outcome.output
    )
    assert "Key: " + broker.VAULT_CUSTODY_LINE not in outcome.output
    outcome = _cli("volume", "list")
    assert "key: chutes-managed NOT verified (do not use)" in outcome.output


def test_a_verified_receipt_is_kept_on_this_computer(vault, keystore):
    assert not va.remembered_vault(PROFILE, VOLUME)
    va.key_line(PROFILE, broker.validate_volume(vault.volume, "get"))
    path = keystore.parent / va.RECEIPTS_DIR / f"{VOLUME}.json"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert oct(path.parent.stat().st_mode & 0o777) == "0o700"
    assert json.loads(path.read_text()) == vault.volume["key_receipt"]
    assert va.remembered_vault(PROFILE, VOLUME)
    path.write_text(
        json.dumps(
            _signed_receipt(
                ed25519.Ed25519PrivateKey.generate(), approval_key=vault.volume["approval_key"]
            )
        )
    )
    assert not va.remembered_vault(PROFILE, VOLUME)


# --- Connect reads the custody the verified machine states ---------------------------------------

JOB = "11111111-2222-4333-8444-555555555555"


def _member(custody="chutes_vault", **changes):
    vault = custody == "chutes_vault"
    value = {
        "storage_uuid": VOLUME,
        "custody": custody,
        "initialized": True,
        "kid": va.KEY_VAULT_KID if vault else None,
        "approval_sha256": "e" * 64 if vault else None,
        "approval_sequence": 1 if vault else None,
    }
    value.update(changes)
    return value


def _status(member=None, *, capable=True, absent=False, approval_key=...):
    """The guest's tokened status; ``approval_key`` given (a key or None), a ``volume-custody/v2``
    guest's, which also states the approval key the key service's release named."""
    status = {"provisioned": True, "capabilities": ["gateway-peer/v1"]}
    if capable:
        status["capabilities"].append(va.VOLUME_CUSTODY_CAPABILITY)
    if not absent:
        status["member_volume"] = member
    if approval_key is not ...:
        status["capabilities"].append(va.VOLUME_APPROVAL_KEY_CAPABILITY)
        status["member_volume_approval_key"] = approval_key
    return status


OWNER_KEY = VECTORS["phrase"]["approval_key"]
STRANGER_KEY = _raw(ed25519.Ed25519PrivateKey.generate())


def _attached(view, job=JOB):
    return dict(
        view,
        state="attached",
        attached={"job_id": job, "deployment_id": None, "name": "web", "state": "running"},
    )


@pytest.fixture
def machine(vault, monkeypatch):
    """The site's view of the vault volume attached to JOB, with its current approval."""
    va.approve(
        PROFILE, "data-1", images=[IMAGE_A], confirm=lambda lines: True, echo=lambda text: None
    )
    state = {"views": [broker.validate_volume(_attached(vault.volume), "list")]}
    monkeypatch.setattr(va, "_site_volumes", lambda profile: copy.deepcopy(state["views"]))
    state["approval_sha256"] = va.approval_sha256(vault.volume["approval"]["document"])
    return state


def _lines(status, job=JOB):
    return va.machine_volume_lines(PROFILE, job, status, site_volumes=va._site_volumes)


def test_an_image_without_the_custody_capability_states_no_custody(machine):
    assert _lines(_status(capable=False)) == [va.NO_CUSTODY_STATEMENT]
    assert va.machine_volume_lines(PROFILE, JOB, {"provisioned": True}) == [va.NO_CUSTODY_STATEMENT]


def test_the_machine_s_chutes_managed_volume_is_named_with_its_kid_and_approval(machine):
    member = _member(approval_sha256=machine["approval_sha256"])
    assert _lines(_status(member)) == [
        f"Volume data-1: Chutes-managed key (stated by the verified machine; key service kid "
        f"{va.KEY_VAULT_KID}, approval 1)"
    ]
    # A later approval than the site's view names: its hash is not compared.
    later = _member(approval_sha256="f" * 64, approval_sequence=2)
    assert "approval 2)" in _lines(_status(later))[0]


@pytest.mark.parametrize("custody", ["owner", "chutes_escrow"])
def test_a_machine_that_opened_a_chutes_managed_volume_with_another_key_is_refused(
    machine, custody
):
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member(custody)))
    words = {"owner": "an owner-held key", "chutes_escrow": "a key Chutes holds"}[custody]
    assert str(refused.value) == (
        f"The machine opened volume data-1 with {words}, not its Chutes-managed key. Do not use "
        "this volume: stop this deployment."
    )


def test_a_receipt_verified_here_is_enough_when_the_site_says_otherwise(machine, vault):
    va.key_line(PROFILE, broker.validate_volume(vault.volume, "get"))  # keeps the receipt
    machine["views"] = []  # the site names no volume
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member("chutes_escrow")))
    assert str(refused.value).startswith(
        f"The machine opened volume {VOLUME} with a key Chutes holds"
    )
    escrow_view = broker.validate_volume(
        dict(
            _attached(vault.volume),
            custody="chutes_escrow",
            approval_key=None,
            key_receipt=None,
            approval=None,
            approval_sequence=0,
        ),
        "list",
    )
    machine["views"] = [escrow_view]
    with pytest.raises(va.MachineVolumeRefusal, match="not its Chutes-managed key"):
        _lines(_status(_member("chutes_escrow")))


def test_another_kid_or_approval_is_refused(machine):
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member(kid="0" * 16, approval_sha256=machine["approval_sha256"])))
    assert "released by key service 0000000000000000, not the one this client pins" in str(
        refused.value
    )
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member(approval_sha256="0" * 64)))
    assert str(refused.value) == (
        "The machine opened volume data-1 under approval 1, but that approval's document differs "
        "from your approval 1 on the site. Do not use this volume: stop this deployment."
    )


def test_a_machine_stating_the_owner_s_approval_key_is_named_so(machine):
    member = _member(approval_sha256=machine["approval_sha256"])
    assert _lines(_status(member, approval_key=OWNER_KEY)) == [
        f"Volume data-1: Chutes-managed key (stated by the verified machine; key service kid "
        f"{va.KEY_VAULT_KID}, approval 1, your approval key)"
    ]


def test_a_release_under_another_approval_key_is_refused(machine):
    """A key released for another approval key than the owner's (a volume bound to a blob the
    owner never saw) stops Connect before any key push or tunnel."""
    member = _member(approval_sha256=machine["approval_sha256"])
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(member, approval_key=STRANGER_KEY))
    assert str(refused.value) == (
        "The machine opened volume data-1 with a key the key service released under another "
        "approval key than yours. Do not use this volume: stop this deployment."
    )


def test_the_owner_s_key_comes_from_a_verified_receipt_without_a_key_record(
    machine, vault, keystore
):
    va.key_line(PROFILE, broker.validate_volume(vault.volume, "get"))  # keeps the receipt
    keystore.unlink()  # this computer keeps no approval key
    member = _member(approval_sha256=machine["approval_sha256"])
    assert _lines(_status(member, approval_key=OWNER_KEY))[0].endswith(
        "approval 1, your approval key)"
    )
    with pytest.raises(va.MachineVolumeRefusal, match="another approval key"):
        _lines(_status(member, approval_key=STRANGER_KEY))
    # Neither a key nor a receipt it can verify: the stated key is shown, not checked.
    (keystore.parent / va.RECEIPTS_DIR / f"{VOLUME}.json").unlink()
    machine["views"] = [dict(machine["views"][0], key_receipt=None)]
    assert _lines(_status(member, approval_key=STRANGER_KEY))[0].endswith(
        f"approval 1; approval key {STRANGER_KEY}, not checked here: this computer keeps no "
        "approval key or receipt for this volume)"
    )


@pytest.mark.parametrize(
    "status",
    [
        _status(_member(), approval_key=None),
        _status(_member(), approval_key="short"),
        _status(_member("owner"), approval_key=OWNER_KEY),
        _status(None, approval_key=OWNER_KEY),
        {
            "capabilities": [va.VOLUME_CUSTODY_CAPABILITY, va.VOLUME_APPROVAL_KEY_CAPABILITY],
            "member_volume": _member(),
        },
    ],
)
def test_a_malformed_approval_key_statement_is_refused(machine, status):
    with pytest.raises(va.MachineVolumeRefusal, match="not valid"):
        _lines(status)


def test_another_volume_than_the_job_s_is_refused(machine, vault):
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member("chutes_escrow", storage_uuid=OTHER_VOLUME)))
    assert str(refused.value) == (
        f"The machine opened volume {OTHER_VOLUME}, not volume data-1 attached to this job. Do not "
        "use this deployment: stop it."
    )


@pytest.mark.parametrize(
    "member",
    [
        _member(extra=1),
        _member(kid=None),
        _member("owner", kid="a" * 16),
        _member(approval_sequence=True),
        _member(approval_sequence=0),
        _member(initialized="yes"),
        _member(custody="chutes"),
        _member(storage_uuid="not-a-uuid"),
        "volume",
    ],
)
def test_a_malformed_statement_is_refused(machine, member):
    with pytest.raises(va.MachineVolumeRefusal, match="not valid"):
        _lines(_status(member))
    with pytest.raises(va.MachineVolumeRefusal, match="not valid"):
        _lines(_status(absent=True))


def test_no_volume_opened_and_a_site_that_does_not_answer(machine, vault, monkeypatch):
    assert _lines(_status(None)) == ["Volume data-1: not opened (stated by the verified machine)"]
    machine["views"] = []
    assert _lines(_status(None)) == []
    # A volume the site does not name (and this computer verified no receipt of): its id, and the
    # custody the machine states.
    assert _lines(_status(_member("owner", storage_uuid=OTHER_VOLUME))) == [
        f"Volume {OTHER_VOLUME}: owner-held key (stated by the verified machine)"
    ]
    # The volume whose receipt this computer verified (at its approval): Chutes-managed whatever
    # the site says.
    with pytest.raises(va.MachineVolumeRefusal, match="not its Chutes-managed key"):
        _lines(_status(_member("owner")))
    monkeypatch.setattr(va, "KEY_VAULT_PROFILES", ())
    with pytest.raises(va.MachineVolumeRefusal, match="not the one this client pins \\(none\\)"):
        _lines(_status(_member()))


def test_an_owner_held_volume_must_be_opened_with_the_owner_s_key(machine, vault, keystore):
    # No receipt kept on this computer for it (a volume the site says the owner holds the key of).
    (keystore.parent / va.RECEIPTS_DIR / f"{VOLUME}.json").unlink()
    owner_view = broker.validate_volume(
        dict(
            _attached(vault.volume),
            custody="owner",
            key_set=True,
            key_check="a" * 64,
            approval_key=None,
            key_receipt=None,
            approval=None,
            approval_sequence=0,
        ),
        "list",
    )
    machine["views"] = [owner_view]
    assert _lines(_status(_member("owner"))) == [
        "Volume data-1: owner-held key (stated by the verified machine)"
    ]
    with pytest.raises(va.MachineVolumeRefusal) as refused:
        _lines(_status(_member("chutes_escrow")))
    assert str(refused.value) == (
        "The machine opened volume data-1 with a key Chutes holds, while the site shows an "
        "owner-held key. Do not use this volume: stop this deployment."
    )


# --- Connect end to end (runtime_statement_support.Site: the website, verifier and guest stubbed) --

from runtime_statement_support import JOB_A, attest_fixture  # noqa: E402,F401
from runtime_statement_support import Site as ConnectSite  # noqa: E402
from test_connect_profile_ssh_key import PEER, PUSH, STATUS, Guest  # noqa: E402


class CustodyGuest(Guest):
    def __init__(self, site, member, *, capable=True, approval_key=..., **kwargs):
        super().__init__(site, **kwargs)
        self.member, self.capable, self.approval_key = member, capable, approval_key

    def status(self):
        body = super().status()
        if self.capable:
            body["capabilities"] = [va.VOLUME_CUSTODY_CAPABILITY]
            body["member_volume"] = copy.deepcopy(self.member)
            if self.approval_key is not ...:
                body["capabilities"].append(va.VOLUME_APPROVAL_KEY_CAPABILITY)
                body["member_volume_approval_key"] = self.approval_key
        return body


@pytest.fixture
def connect(monkeypatch, tmp_path, attest):
    site = ConnectSite(monkeypatch, tmp_path, attest)
    monkeypatch.setattr(va, "KEY_VAULT_PROFILES", (PROFILE,))
    view = _view(
        approval_key=VECTORS["phrase"]["approval_key"],
        state="attached",
        attached={"job_id": JOB_A, "deployment_id": None, "name": "web", "state": "running"},
    )
    site.volume_views = [view]
    stub = auth._request

    def request(profile, operation, body, token=None):
        if operation == "volumes/list":
            site.broker_calls.append((operation, copy.deepcopy(body)))
            return {"enabled": True, "reason": None, "items": copy.deepcopy(site.volume_views)}
        return stub(profile, operation, body, token)

    monkeypatch.setattr(auth, "_request", request)
    return site


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_connect_refuses_a_chutes_managed_volume_opened_with_another_key(connect, command):
    guest = CustodyGuest(connect, _member("chutes_escrow"))
    outcome = connect.run(command)
    assert outcome.exit_code == 1, outcome.output
    text = " ".join(outcome.output.split())
    assert (
        "The machine opened volume data-1 with a key Chutes holds, not its Chutes-managed key. Do "
        "not use this volume: stop this deployment."
    ) in text
    # The status read only: no key push, no peer.
    assert connect.requests == [STATUS] and guest.pushed == []
    assert "Verified and connected." not in outcome.output


def test_connect_names_the_machine_s_volume_and_connects(connect):
    CustodyGuest(connect, _member())
    outcome = connect.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert (
        f"Volume data-1: Chutes-managed key (stated by the verified machine; key service kid "
        f"{va.KEY_VAULT_KID}, approval 1)"
    ) in outcome.output.splitlines()
    assert connect.requests[:4] == [STATUS, PUSH, STATUS, PEER]
    assert ("volumes/list", {}) in connect.broker_calls


def test_connect_refuses_a_release_under_another_approval_key(connect, monkeypatch):
    # This computer keeps the owner's approval key.
    monkeypatch.setattr(
        va, "load_record", lambda profile: {"approval_key": OWNER_KEY, "owner_id": None}
    )
    guest = CustodyGuest(connect, _member(), approval_key=STRANGER_KEY)
    outcome = connect.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert "released under another approval key than yours" in " ".join(outcome.output.split())
    assert connect.requests == [STATUS] and guest.pushed == []


def test_connect_with_no_key_push_checks_before_anything_else(connect):
    CustodyGuest(connect, _member("owner"), provisioned=True)
    outcome = connect.run("connect", "--no-key-push")
    assert outcome.exit_code == 1, outcome.output
    assert "not its Chutes-managed key" in " ".join(outcome.output.split())
    assert connect.requests == [STATUS]


def test_connect_without_a_key_push_checks_at_the_tunnel_s_status_read(connect):
    """No SSH listener: no key push, so the tunnel's status read (before /wg/peer) checks it."""
    connect.discovery["ssh_port"] = None
    guest = CustodyGuest(connect, _member("owner"))
    outcome = connect.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert "not its Chutes-managed key" in " ".join(outcome.output.split())
    assert connect.requests == [STATUS] and guest.pushed == []
    guest.member = _member()
    outcome = connect.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert connect.requests[-2:] == [STATUS, PEER] or PEER in connect.requests
    assert any(
        line.startswith("Volume data-1: Chutes-managed key") for line in outcome.output.splitlines()
    )


def test_connect_to_an_image_without_the_custody_capability_says_so(connect):
    CustodyGuest(connect, None, capable=False)
    outcome = connect.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert va.NO_CUSTODY_STATEMENT in " ".join(outcome.output.split())
    assert "volumes/list" not in connect.operations()
