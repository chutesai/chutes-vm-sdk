"""A bare-metal release receipt at a later receipt-log index: the client checks the log rows from
index 1 through the receipt's own (:func:`receipt_anchors.check_log_rows`), passes them to
chutes-attest and keeps only the checkpoint it verified. Synthetic chains and the vms site's real
receipt ``b0bb254c`` (log index 2); no network, no cosign."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from bare_metal_support import (  # noqa: F401 - no_cosign_fixture is a fixture
    JOB_P1,
    REVIEW_P1,
    b64,
    install_anchors,
    kit,
    no_cosign_fixture,
    pem,
    pool_record,
    sha256,
    trust_document,
    write_file,
)
from bare_metal_tdx_support import (
    TDX_NAME_4,
    TDX_NAME_8,
    tdx_kit,
    tdx_pool_expectations,
    tdx_pool_record,
    tdx_pool_site,
    tdx_trust_document,
)
from chutes.entrypoint import owner_trust, receipt_anchors
from chutes.entrypoint import runtime_statement_check as check
from chutes.entrypoint import website_auth as auth
from receipt_log_support import (
    REAL_BOOTSTRAP_ID,
    REAL_RECEIPT_ID,
    REAL_RELEASE_ID,
    ReceiptLog,
    chain_receipt,
    own_checkpoint,
    real_entries,
    real_log,
    real_receipt,
)
from runtime_statement_support import (  # noqa: F401 - attest_fixture is a fixture
    OWNER,
    FakeResponse,
    attest_fixture,
    fake_session,
)
from test_owner_trust_bare_metal import PoolWebsite, _invalid, _refused

TOKEN = "cwc_" + "t" * 43
LINK = "missing or forked consistency link"
REAL_KEY_ID = "585bd718ad90eb8b072ab2c1f7328126fff20f586a5ccd59ef1c4b4df9aa7f78"
REAL_ENTRY = "4893961f516ecd7571d482349462acaf0a05e8a3675784e6e167c647bb5fcad2"


def _strict(receipt_kit) -> dict:
    """The kit's policy with transparency required (the vms anchors' rule)."""
    return {**receipt_kit.anchors()["policy"], "require_transparency": True}


def _logged(receipt_kit=None, earlier=2):
    """A receipt at log index ``earlier + 1`` of a log signed by the kit's receipt key, the log
    and the rows from index 1 through the receipt's own."""
    receipt_kit = receipt_kit or kit()
    log = ReceiptLog(receipt_kit.receipt_key)
    log.earlier(earlier)
    receipt = chain_receipt(receipt_kit, log)
    return receipt, log, log.through(earlier + 1)


def _refusal(receipt, rows):
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.check_log_rows(receipt, rows)
    assert refused.value.check == "receipt_transparency"
    return refused.value.detail


# --- the rows ------------------------------------------------------------------------------------


def test_the_rows_from_index_1_through_the_receipt_s_own_pass():
    receipt, _, rows = _logged()
    checked = receipt_anchors.check_log_rows(receipt, rows)
    assert checked == rows and checked is not rows
    assert [row["log_index"] for row in checked] == [1, 2, 3]
    assert checked[-1]["receipt_id"] == receipt["receipt_id"]
    single, _, one = _logged(earlier=0)
    assert receipt_anchors.check_log_rows(single, one) == one


def _forked_middle(rows, log, receipt):
    """Row 2 replaced by a consistent row of another receipt: row 3 does not link."""
    other = ReceiptLog(log.key)
    other.append(rows[0]["receipt_id"])
    rows[1] = other.append(sha256("another receipt at index 2"))
    return rows


def _forged_history(rows, log, receipt):
    """A self-consistent history of other receipts whose last row names the receipt."""
    other = ReceiptLog(log.key)
    for number in range(len(rows) - 1):
        other.append(sha256(f"a forged earlier receipt {number}"))
    other.append(receipt["receipt_id"])
    assert [row["receipt_id"] for row in other.rows[:-1]] != [row["receipt_id"] for row in rows[:-1]]
    return other.rows


def _forged_history_own_entry(rows, log, receipt):
    """The forged history with the last row's entry set to the receipt's own."""
    forged = _forged_history(rows, log, receipt)
    forged[-1]["entry_sha256"] = receipt["transparency"]["entries"][0]["entry_sha256"]
    return forged


def _later(rows, log, receipt):
    log.append(sha256("a later receipt"))
    return log.through(len(rows) + 1)


def _without(row, name):
    return {key: value for key, value in row.items() if key != name}


ROW_DEFECTS = {
    # name: (change(rows, log, receipt) -> rows, detail fragment)
    "truncated: the receipt's own row missing": (
        lambda rows, log, r: rows[:-1], "truncated or extended",
    ),
    "truncated: index 1 missing": (lambda rows, log, r: rows[1:], "truncated or extended"),
    "extended: a later row": (_later, "truncated or extended"),
    "no rows": (lambda rows, log, r: [], "truncated or extended"),
    "not a list": (lambda rows, log, r: {"1": rows[0]}, "(got no list)"),
    "wrong order": (lambda rows, log, r: [rows[1], rows[0], rows[2]], "out of order"),
    "a repeated index": (lambda rows, log, r: [rows[0], rows[0], rows[2]], "out of order"),
    "a missing index (2), the next row repeated": (
        lambda rows, log, r: [rows[0], rows[2], rows[2]], "out of order",
    ),
    "a boolean index": (
        lambda rows, log, r: [{**rows[0], "log_index": True}, *rows[1:]], "out of order",
    ),
    "a forked row": (_forked_middle, "log row 3 does not link"),
    "index 1 naming a predecessor": (
        lambda rows, log, r: [{**rows[0], "previous_entry_sha256": "0" * 64}, *rows[1:]],
        "log row 1 does not link",
    ),
    "a wrong entry digest": (
        lambda rows, log, r: [rows[0], {**rows[1], "entry_sha256": sha256("x")}, rows[2]],
        "log row 2's entry_sha256 is not sha256",
    ),
    "a changed receipt id": (
        lambda rows, log, r: [{**rows[0], "receipt_id": sha256("y")}, *rows[1:]],
        "log row 1's entry_sha256 is not sha256",
    ),
    "a forged history that does not reach the checkpoint": (
        _forged_history, "the last log row is not the receipt's own inclusion checkpoint",
    ),
    "a forged history ending on the receipt's own entry": (
        _forged_history_own_entry, "log row 3's entry_sha256 is not sha256",
    ),
    "the last row's signature differs": (
        lambda rows, log, r: [*rows[:-1], {**rows[-1], "checkpoint_signature": b64(b"s" * 64)}],
        "not the receipt's own inclusion checkpoint",
    ),
    "the last row's key id differs": (
        lambda rows, log, r: [*rows[:-1], {**rows[-1], "key_id": "e" * 64}],
        "not the receipt's own inclusion checkpoint",
    ),
    "an extra key": (
        lambda rows, log, r: [{**rows[0], "extra": 1}, *rows[1:]], "does not carry exactly",
    ),
    "a missing key": (
        lambda rows, log, r: [_without(rows[0], "key_id"), *rows[1:]], "does not carry exactly",
    ),
    "a row that is not an object": (
        lambda rows, log, r: ["row", *rows[1:]], "does not carry exactly",
    ),
    "an upper-case receipt id": (
        lambda rows, log, r: [{**rows[0], "receipt_id": rows[0]["receipt_id"].upper()}, *rows[1:]],
        "receipt_id is not 64 lowercase",
    ),
    "a key id that is not hex": (
        lambda rows, log, r: [{**rows[0], "key_id": "z" * 64}, *rows[1:]],
        "key_id is not 64 lowercase",
    ),
    "an empty signature": (
        lambda rows, log, r: [{**rows[0], "checkpoint_signature": ""}, *rows[1:]],
        "checkpoint_signature is not a signature",
    ),
    "a signature over 512 characters": (
        lambda rows, log, r: [{**rows[0], "checkpoint_signature": "A" * 513}, *rows[1:]],
        "checkpoint_signature is not a signature",
    ),
}


@pytest.mark.parametrize("name", sorted(ROW_DEFECTS))
def test_each_row_defect_is_refused(name):
    receipt, log, rows = _logged()
    change, fragment = ROW_DEFECTS[name]
    assert fragment in _refusal(receipt, change(copy.deepcopy(rows), log, receipt))


def test_a_last_row_of_another_entry_with_the_receipt_s_signature_is_refused():
    """A chain-consistent history ending on the receipt's id whose last row
    carries the receipt's own checkpoint signature and key id but another entry: only the
    last row's entry comparison refuses it in the client (chutes-attest also would)."""
    receipt, log, rows = _logged()
    forged = _forged_history(rows, log, receipt)
    own = own_checkpoint(receipt)
    forged[-1].update(checkpoint_signature=own["checkpoint_signature"], key_id=own["key_id"])
    assert forged[-1]["receipt_id"] == receipt["receipt_id"]
    assert forged[-1]["entry_sha256"] != own["entry_sha256"]
    assert _refusal(receipt, forged) == "the last log row is not the receipt's own inclusion checkpoint"


def test_a_last_row_of_another_receipt_on_the_receipt_s_entry_is_refused():
    """The receipt's own entry is another receipt's digest (an envelope that
    chutes-attest refuses, "receipt entry digest mismatch"); rows ending on that other receipt match
    the entry, signature and key id, so only the last row's receipt id comparison refuses them."""
    receipt_kit = kit()
    log = ReceiptLog(receipt_kit.receipt_key)
    log.earlier(2)
    other = chain_receipt(receipt_kit, log)
    receipt = copy.deepcopy(other)
    receipt["receipt_id"] = sha256("a receipt whose own entry is another's digest")
    receipt["transparency"]["entries"][0]["subject_sha256"] = receipt["receipt_id"]
    rows = log.through(3)
    assert rows[-1]["entry_sha256"] == own_checkpoint(receipt)["entry_sha256"]
    assert rows[-1]["receipt_id"] != receipt["receipt_id"]
    assert _refusal(receipt, rows) == "the last log row is not the receipt's own inclusion checkpoint"


def test_rows_for_a_receipt_with_no_log_entry_are_refused():
    receipt = kit().receipt()
    assert receipt["transparency"] == {"mode": "none", "entries": []}
    assert "has no transparency log entry" in _refusal(receipt, [])
    _, _, rows = _logged()
    assert "has no transparency log entry" in _refusal(receipt, rows)


@pytest.mark.parametrize("index", [0, -1, True, "3", receipt_anchors.MAX_LOG_ROWS + 1])
def test_a_receipt_log_index_out_of_range_is_refused(index):
    receipt, _, rows = _logged()
    receipt["transparency"]["entries"][0]["log_index"] = index
    assert "log index is not an integer from 1 to 10000" in _refusal(receipt, rows)


# --- the saved checkpoint ----------------------------------------------------------------------


def test_a_saved_checkpoint_is_null_or_exactly_the_receipt_s_own():
    receipt, log, _ = _logged()
    own = own_checkpoint(receipt)
    assert receipt_anchors.own_checkpoint(receipt) == own
    assert receipt_anchors.validate_saved_checkpoint(None, receipt) is None
    assert receipt_anchors.validate_saved_checkpoint(own, receipt) == own
    other = log.rows[1]
    for value, fragment in (
        ({**own, "log_index": 2}, "not the saved receipt's own"),
        ({**own, "log_index": "3"}, "not the saved receipt's own"),
        ({**own, "entry_sha256": other["entry_sha256"]}, "not the saved receipt's own"),
        ({**own, "checkpoint_signature": other["checkpoint_signature"]}, "not the saved receipt's own"),
        ({**own, "key_id": "e" * 64}, "not the saved receipt's own"),
        # Another, validly signed checkpoint of the same log.
        ({name: other[name] for name in own}, "not the saved receipt's own"),
        ({**own, "extra": 1}, "must be null or carry exactly"),
        (_without(own, "key_id"), "must be null or carry exactly"),
        ([own], "must be null or carry exactly"),
    ):
        with pytest.raises(ValueError, match=fragment):
            receipt_anchors.validate_saved_checkpoint(value, receipt, "x")
    with pytest.raises(ValueError, match="not the saved receipt's own"):
        receipt_anchors.validate_saved_checkpoint(own, kit().receipt())


# --- verify under chutes-attest ------------------------------------------------------------------


@pytest.mark.usefixtures("no_cosign")
def test_a_receipt_at_index_1_needs_no_rows(attest):
    receipt_kit = kit()
    receipt, _, _ = _logged(receipt_kit, earlier=0)
    result = receipt_anchors.verify(receipt, receipt_kit.anchors(), _strict(receipt_kit))
    assert result["checks"]["receipt_transparency"] == "passed"
    assert result["checkpoint"] == own_checkpoint(receipt)


@pytest.mark.usefixtures("no_cosign")
def test_a_later_receipt_without_rows_is_refused(attest):
    receipt_kit = kit()
    receipt, _, _ = _logged(receipt_kit)
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(receipt, receipt_kit.anchors(), _strict(receipt_kit))
    assert (refused.value.check, refused.value.detail) == ("receipt_transparency", LINK)


@pytest.mark.usefixtures("no_cosign")
def test_with_the_rows_it_verifies_and_returns_its_own_checkpoint(attest):
    receipt_kit = kit()
    receipt, _, rows = _logged(receipt_kit)
    result = receipt_anchors.verify(
        receipt, receipt_kit.anchors(), _strict(receipt_kit), transparency_entries=rows
    )
    assert result["checks"]["receipt_transparency"] == "passed"
    assert all(state == "passed" for state in result["checks"].values())
    assert result["checkpoint"] == own_checkpoint(receipt)
    assert set(result) == {"checks", "verified_payload_sha256", "checkpoint"}


@pytest.mark.usefixtures("no_cosign")
def test_the_saved_checkpoint_verifies_it_with_no_rows(attest):
    """Connect: the file's checkpoint (the receipt's own) and no rows."""
    receipt_kit = kit()
    receipt, _, _ = _logged(receipt_kit)
    result = receipt_anchors.verify(
        receipt,
        receipt_kit.anchors(),
        _strict(receipt_kit),
        transparency_checkpoint=own_checkpoint(receipt),
    )
    assert result["checks"]["receipt_transparency"] == "passed"
    assert result["checkpoint"] == own_checkpoint(receipt)


@pytest.mark.usefixtures("no_cosign")
def test_another_checkpoint_or_bad_rows_are_refused_before_chutes_attest(attest, monkeypatch):
    import chutes_attest.receipt as attest_receipt

    receipt_kit = kit()
    receipt, log, rows = _logged(receipt_kit)

    def never(*args, **kwargs):
        raise AssertionError("chutes-attest was called")

    monkeypatch.setattr(attest_receipt, "verify_receipt", never)
    other = {name: log.rows[1][name] for name in own_checkpoint(receipt)}
    for options in (
        {"transparency_checkpoint": other},
        {"transparency_entries": rows[:-1]},
        {"transparency_entries": [rows[1], rows[0], rows[2]]},
    ):
        with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
            receipt_anchors.verify(receipt, receipt_kit.anchors(), _strict(receipt_kit), **options)
        assert refused.value.check == "receipt_transparency"


@pytest.mark.usefixtures("no_cosign")
def test_only_what_is_given_reaches_chutes_attest(attest, monkeypatch):
    import chutes_attest.receipt as attest_receipt

    receipt_kit = kit()
    receipt, _, rows = _logged(receipt_kit)
    real, seen = attest_receipt.verify_receipt, []

    def observed(*args, **kwargs):
        seen.append({name: kwargs[name] for name in kwargs if name.startswith("transparency")})
        return real(*args, **kwargs)

    monkeypatch.setattr(attest_receipt, "verify_receipt", observed)
    anchors, policy = receipt_kit.anchors(), _strict(receipt_kit)
    with pytest.raises(receipt_anchors.ReceiptAnchorsError):
        receipt_anchors.verify(receipt, anchors, policy)
    receipt_anchors.verify(receipt, anchors, policy, transparency_entries=rows)
    receipt_anchors.verify(
        receipt, anchors, policy, transparency_checkpoint=own_checkpoint(receipt)
    )
    assert seen == [
        {},
        {"transparency_entries": rows},
        {"transparency_checkpoint": own_checkpoint(receipt)},
    ]


@pytest.mark.usefixtures("no_cosign")
def test_a_mode_none_receipt_takes_no_rows_or_checkpoint(attest):
    receipt_kit = kit()
    receipt, anchors = receipt_kit.receipt(), receipt_kit.anchors()
    assert receipt_anchors.verify(receipt, anchors, anchors["policy"])["checkpoint"] is None
    logged, _, rows = _logged(receipt_kit)
    for options in (
        {"transparency_entries": rows},
        {"transparency_checkpoint": own_checkpoint(logged)},
    ):
        with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
            receipt_anchors.verify(receipt, anchors, anchors["policy"], **options)
        assert refused.value.check == "receipt_transparency"


# --- the real site data: release f2c56a05, receipt b0bb254c at log index 2 ------------------------


def test_the_real_fixture_is_the_served_receipt_and_the_public_rows():
    receipt, rows = real_receipt(), real_log()
    assert receipt["receipt_id"] == REAL_RECEIPT_ID
    assert receipt["document"]["release_id"] == REAL_RELEASE_ID
    assert receipt_anchors.receipt_digest(receipt["document"]) == REAL_RECEIPT_ID
    assert [row["log_index"] for row in rows] == [1, 2]
    assert [row["receipt_id"] for row in rows] == [REAL_BOOTSTRAP_ID, REAL_RECEIPT_ID]
    assert receipt_anchors.own_checkpoint(receipt) == {
        "log_index": 2,
        "entry_sha256": REAL_ENTRY,
        "checkpoint_signature": rows[1]["checkpoint_signature"],
        "key_id": REAL_KEY_ID,
    }
    assert receipt_anchors.check_log_rows(receipt, rows) == rows


@pytest.mark.usefixtures("no_cosign")
def test_the_real_receipt_without_rows_or_checkpoint_is_refused(attest):
    anchors = receipt_anchors.load_anchors("vms").value
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(real_receipt(), anchors, anchors["policy"])
    assert (refused.value.check, refused.value.detail) == ("receipt_transparency", LINK)


@pytest.mark.usefixtures("no_cosign")
def test_with_the_public_rows_1_2_all_nine_checks_pass(attest):
    anchors = receipt_anchors.load_anchors("vms").value
    policy = anchors["policy"]
    assert policy["require_transparency"] and policy["require_hardware_qualified"]
    assert policy["require_reproduced"] and not policy["allow_dev_identity"]
    result = receipt_anchors.verify(
        real_receipt(), anchors, policy, transparency_entries=real_log()
    )
    assert result["checks"] == {
        name: "passed" for name in (*receipt_anchors.RECEIPT_CHECKS, receipt_anchors.INPROCESS_CHECK)
    }
    assert len(result["verified_payload_sha256"]) == 6
    assert result["checkpoint"] == receipt_anchors.own_checkpoint(real_receipt())
    assert result["checkpoint"]["log_index"] == 2


@pytest.mark.usefixtures("no_cosign")
def test_the_real_checkpoint_alone_verifies_it(attest):
    anchors = receipt_anchors.load_anchors("vms").value
    receipt = real_receipt()
    result = receipt_anchors.verify(
        receipt,
        anchors,
        anchors["policy"],
        transparency_checkpoint=receipt_anchors.own_checkpoint(receipt),
    )
    assert result["checks"]["receipt_transparency"] == "passed"


REAL_DEFECTS = {
    "reversed": lambda rows: rows[::-1],
    "index 1 dropped": lambda rows: rows[1:],
    "the receipt's own row dropped": lambda rows: rows[:1],
    "index 1 another receipt": lambda rows: [{**rows[0], "receipt_id": sha256("bootstrap")}, rows[1]],
    "index 1 naming a predecessor": lambda rows: [
        {**rows[0], "previous_entry_sha256": rows[1]["entry_sha256"]}, rows[1]
    ],
    "a later row": lambda rows: [
        *rows,
        {**rows[1], "log_index": 3, "previous_entry_sha256": rows[1]["entry_sha256"]},
    ],
    "the own row's signature swapped": lambda rows: [
        rows[0], {**rows[1], "checkpoint_signature": rows[0]["checkpoint_signature"]}
    ],
}


@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("name", sorted(REAL_DEFECTS))
def test_real_row_defects_are_refused(attest, name):
    anchors = receipt_anchors.load_anchors("vms").value
    rows = REAL_DEFECTS[name](real_log())
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(real_receipt(), anchors, anchors["policy"], transparency_entries=rows)
    assert refused.value.check == "receipt_transparency"


# --- the first save in a temporary HOME and the Connect path, real data ------------------------


class RealSite:
    """The vms site's two trust operations for a TDX pool review of the real receipt, behind the
    real request function, under ``--profile vms`` and the client's own vms anchors (package data).
    Only the catalog is signed by test keys (the real entries' manifests, the vms publisher
    replaced); the HOME is a temporary directory."""

    def __init__(self, monkeypatch, tmp_path):
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        root_path = tmp_path / "publisher.pem"
        root_path.write_text(pem(self.root.public_key()))
        original = auth._profile

        def profile(name):
            value = original(name)
            return {**value, "publisher": root_path} if name == "vms" else value

        monkeypatch.setattr(auth, "_profile", profile)
        monkeypatch.delenv("CHUTES_TRUST_DIR", raising=False)
        monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
        self.home = tmp_path / "home"
        self.home.mkdir()
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: self.home))
        auth._save(
            "vms",
            {
                "profile": "vms",
                "access_token": TOKEN,
                "expires_at": time.time() + 600,
                "username": "owner",
                "owner_id": OWNER,
            },
        )
        self.receipt = real_receipt()
        self.record = tdx_pool_record(self.receipt)
        self.log = real_log()
        self.requests = []

    def envelope(self):
        now = time.time()
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": "vms",
            "audience": auth.SITES["vms"],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": [
                {
                    "selector": selector,
                    "manifest": b64(raw),
                    "manifest_signature": b64(self.manifest_key.sign(raw)),
                    "manifest_key": pem(self.manifest_key.public_key()),
                }
                for _, selector, raw in real_entries()
            ],
        }
        raw = json.dumps(catalog).encode()
        return {"payload": b64(raw), "signature": b64(self.root.sign(raw))}

    def handle(self, url, body):
        operation = url.rsplit("/", 1)[1]
        self.requests.append((operation, copy.deepcopy(body)))
        if operation == "trust":
            answer = {
                "schema": "chutes.pool-job-trust-answer.v1",
                "review_id": body["review_id"],
                "record": copy.deepcopy(self.record),
                "trust_catalog": self.envelope(),
                "receipts": [copy.deepcopy(self.receipt)],
            }
            if self.log is not None:
                answer["transparency_log"] = copy.deepcopy(self.log)
            return FakeResponse(200, answer)
        assert operation == "trust-saved", operation
        return FakeResponse(
            200,
            {"schema": "chutes.gcp-deploy-trust-saved.v1", "review_id": body["review_id"],
             "saved_at": time.time()},
        )

    def save(self):
        from chutes.cli import app

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(auth.requests, "Session", fake_session(self.handle))
            return CliRunner().invoke(
                app, ["trust", "save", "--profile", "vms", "--review", REVIEW_P1]
            )

    @property
    def path(self):
        return self.home / ".chutes" / "trust" / f"{JOB_P1}.json"


@pytest.fixture
def real_site(monkeypatch, tmp_path, attest, no_cosign):
    return RealSite(monkeypatch, tmp_path)


def _receipt_row(trust):
    """Connect's ``receipt`` row on a loaded file: its receipt under its ``receipt`` block."""
    context = owner_trust.receipt_context(trust)
    check.validate_receipt_block(context)
    rows = []

    def done(name, ok, detail, checks=()):
        rows.append({"row": name, "ok": ok, "detail": detail, "checks": list(checks)})

    verified = check._bm_receipt_row(context["receipts"][0], context, done, site=True)
    return verified, rows[0]


def test_the_real_receipt_s_first_save_and_connect_s_receipt_row_pass(real_site):
    outcome = real_site.save()
    assert outcome.exit_code == 0, outcome.output
    raw = real_site.path.read_bytes()
    assert [operation for operation, _ in real_site.requests] == ["trust", "trust-saved"]
    assert real_site.requests[1][1]["trust_file_sha256"] == hashlib.sha256(raw).hexdigest()
    trust = owner_trust.load(real_site.path)
    anchors = trust.value["anchors"]
    assert trust.value["saved"]["profile"] == "vms"
    assert owner_trust.profile_problem(trust, "vms", auth.SITES["vms"]) is None
    assert anchors["source"]["anchors_sha256"] == receipt_anchors.load_anchors("vms").sha256
    assert anchors["receipt_ids"] == [REAL_RECEIPT_ID]
    assert anchors["transparency_checkpoint"] == receipt_anchors.own_checkpoint(real_receipt())
    # The rows are not kept: the file keeps only the one checkpoint.
    assert "transparency_log" not in json.dumps(trust.value)
    assert trust.value["platform"]["measurement_names"] == sorted(
        json.loads(raw_manifest)["measurement_name"] for _, _, raw_manifest in real_entries()
    )
    # The client's 256 KiB cap, with more than 64 KiB of headroom.
    assert len(raw) <= owner_trust.MAX_FILE_BYTES - 64 * 1024
    verified, row = _receipt_row(trust)
    assert verified is not None and row["ok"], row
    assert [item["status"] for item in row["checks"]] == ["pass"] * 9
    assert "waived by policy: none" in row["detail"]


def test_without_the_rows_the_real_save_is_refused_and_writes_nothing(real_site):
    real_site.log = None
    outcome = real_site.save()
    _refused(outcome, "trust_record_inconsistent")
    assert LINK in outcome.output
    assert not real_site.path.exists()
    assert [operation for operation, _ in real_site.requests] == ["trust"]


def test_a_saved_real_file_without_its_checkpoint_fails_connect_s_receipt_row(real_site):
    assert real_site.save().exit_code == 0
    value = json.loads(real_site.path.read_bytes())
    value["anchors"]["transparency_checkpoint"] = None
    real_site.path.write_bytes(owner_trust.canonical_bytes(value))
    verified, row = _receipt_row(owner_trust.load(real_site.path))
    assert verified is None and not row["ok"]
    assert row["checks"] == [{"name": "receipt_transparency", "status": "fail", "detail": LINK}]


# --- a logged receipt's file: loader rules, show -------------------------------------------------


def _logged_file(path, policy=None):
    """A TDX bare-metal trust file at ``path`` whose receipt sits at receipt-log index 3, with the
    receipt's own checkpoint saved (as ``chutes trust save`` keeps it); returns the receipt, the
    log and the written value."""
    receipt_kit = tdx_kit()
    receipt, log, _ = _logged(receipt_kit)
    value = tdx_trust_document(
        receipt_kit, publisher=ed25519.Ed25519PrivateKey.generate(), receipt=receipt
    )
    value["anchors"]["transparency_checkpoint"] = own_checkpoint(receipt)
    value["anchors"]["policy"].update(policy or {"require_transparency": True})
    write_file(path, value)
    return receipt, log, value


def _checkpoint_cases(receipt, log):
    own = own_checkpoint(receipt)
    other = {name: log.rows[1][name] for name in own}
    return {
        "another checkpoint of the log": other,
        "another index": {**own, "log_index": 2},
        "another entry": {**own, "entry_sha256": "0" * 64},
        "another signature": {**own, "checkpoint_signature": other["checkpoint_signature"]},
        "another key id": {**own, "key_id": "e" * 64},
        "an extra key": {**own, "extra": 1},
        "a missing key": _without(own, "entry_sha256"),
    }


def test_the_loader_and_the_context_refuse_any_other_checkpoint(tmp_path):
    path = tmp_path / "trust" / f"{JOB_P1}.json"
    receipt, log, value = _logged_file(path)
    assert owner_trust.load(path).bare_metal
    for checkpoint in _checkpoint_cases(receipt, log).values():
        changed = copy.deepcopy(value)
        changed["anchors"]["transparency_checkpoint"] = checkpoint
        _invalid(path, changed, "anchors.transparency_checkpoint")
        context = owner_trust.receipt_context(owner_trust.OwnerTrust(path, b"", changed))
        with pytest.raises(ValueError, match="context.receipt.anchors.transparency_checkpoint"):
            check.validate_receipt_block(context)


def test_show_prints_the_saved_checkpoint_after_the_receipt(tmp_path):
    from chutes.cli import app

    path = tmp_path / "trust" / f"{JOB_P1}.json"
    receipt, _, _ = _logged_file(path)
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 0, outcome.output
    entry = receipt["transparency"]["entries"][0]["entry_sha256"]
    lines = outcome.output.splitlines()
    line = (
        f"  Transparency: receipt log index 3, entry {entry} (its chain from index 1, as the "
        "website served it, checked at save)"
    )
    receipt_line = next(index for index, text in enumerate(lines) if text.startswith("  Release receipt: "))
    assert lines[receipt_line + 1] == line


def test_show_of_a_file_without_a_checkpoint_has_no_transparency_line(tmp_path):
    from chutes.cli import app

    path = tmp_path / "trust" / f"{JOB_P1}.json"
    write_file(path, trust_document(kit(), publisher=ed25519.Ed25519PrivateKey.generate()))
    outcome = CliRunner().invoke(app, ["trust", "show", str(path)])
    assert outcome.exit_code == 0, outcome.output
    assert "Transparency:" not in outcome.output


# --- a saved checkpoint, then chutes connect, end to end --------------------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    """``tdx_pool_site`` with a TDX receipt at log index 3 and a trust file that requires
    transparency and keeps the receipt's own checkpoint."""
    site = tdx_pool_site(monkeypatch, tmp_path, attest)
    site.receipt, site.log, _ = _logged(site.kit)
    site.evidence_options = {"receipt_id": site.receipt["receipt_id"]}
    site.expectations = tdx_pool_expectations(site.receipt)
    site.trust = tdx_trust_document(site.kit, publisher=site._publisher, receipt=site.receipt)
    site.trust["anchors"]["transparency_checkpoint"] = own_checkpoint(site.receipt)
    site.trust["anchors"]["policy"]["require_transparency"] = True
    return site


def test_connect_passes_with_the_saved_checkpoint(site):
    entries = site.trust["manifest"]["entries"]
    assert [
        json.loads(base64.b64decode(entry["manifest_b64"]))["measurement_name"] for entry in entries
    ] == [TDX_NAME_4, TDX_NAME_8]
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert "Verified and connected." in outcome.output
    ((capture),) = site.captures
    receipt_row = next(row for row in capture["rows"] if row["row"] == "receipt")
    assert receipt_row["status"] == "pass", receipt_row
    transparency = next(
        item for item in receipt_row["checks"] if item["name"] == "receipt_transparency"
    )
    assert transparency["status"] == "pass"
    check.validate_bm_capture(json.loads(json.dumps(capture)))


def test_connect_with_the_checkpoint_removed_is_refused(site):
    site.trust["anchors"]["transparency_checkpoint"] = None
    outcome = site.run("connect")
    assert outcome.exit_code == 10, outcome.output
    assert "Verified and connected." not in outcome.output
    ((capture),) = site.captures
    receipt_row = next(row for row in capture["rows"] if row["row"] == "receipt")
    assert receipt_row["status"] == "fail" and LINK in receipt_row["detail"]


# --- the policy's qualification and reproduction requirements at save ------------------------


def test_the_requirements_follow_select_receipt_s_rule():
    strict = {**kit().anchors()["policy"], "require_hardware_qualified": True, "require_reproduced": True}
    waivers = kit().anchors()["policy"]
    qualified = {"qualification": {"status": "hardware-qualified"}, "reproduction": {"matched": True}}
    assert receipt_anchors.unmet_requirements(qualified, strict) == []
    assert receipt_anchors.unmet_requirements(real_receipt()["document"], strict) == []
    predicted = kit().receipt()["document"]
    assert (predicted["qualification"]["status"], predicted["reproduction"]["matched"]) == (
        "predicted-only",
        False,
    )
    assert receipt_anchors.unmet_requirements(predicted, strict) == [
        "hardware qualification",
        "independent reproduction",
    ]
    assert receipt_anchors.unmet_requirements(predicted, waivers) == []
    for document, unmet in (
        ({**qualified, "reproduction": {"matched": "true"}}, ["independent reproduction"]),
        ({**qualified, "reproduction": {}}, ["independent reproduction"]),
        ({**qualified, "reproduction": None}, ["independent reproduction"]),
        ({**qualified, "qualification": {"status": "predicted-only"}}, ["hardware qualification"]),
        ({**qualified, "qualification": "hardware-qualified"}, ["hardware qualification"]),
        ({}, ["hardware qualification", "independent reproduction"]),
    ):
        assert receipt_anchors.unmet_requirements(document, strict) == unmet, document
    assert receipt_anchors.unmet_requirements(
        predicted, {**waivers, "require_reproduced": True}
    ) == ["independent reproduction"]
    assert receipt_anchors.unmet_requirements(
        predicted, {**waivers, "require_hardware_qualified": True}
    ) == ["hardware qualification"]


def test_a_predicted_unreproduced_receipt_is_refused_at_save(monkeypatch, tmp_path, attest, no_cosign):
    """Under the site's policy (hardware qualification and reproduction required, no waiver), the
    save of a predicted-only, unreproduced receipt (a kit receipt at log index 1, which needs no
    rows) refuses before any file or confirmation."""
    receipt_kit = kit(dev_identity=False)
    website = PoolWebsite(monkeypatch, tmp_path, receipt_kit)
    install_anchors(
        monkeypatch, tmp_path, receipt_kit, require_transparency=True,
        require_hardware_qualified=True, require_reproduced=True, allow_dev_identity=False,
    )
    receipt, _, _ = _logged(receipt_kit, earlier=0)
    website.receipt, website.receipts = receipt, [receipt]
    website.record = pool_record(receipt)
    outcome = website.save()
    _refused(outcome, "trust_record_inconsistent")
    assert (
        "the release receipt does not meet this client's receipt policy, which requires "
        "hardware qualification and independent reproduction"
    ) in outcome.output
    assert not website.path.exists()
    assert website.operations() == ["trust"]


# --- the pool receipt-log capability ---------------------------------------------------------


def test_the_site_s_requests_name_the_pool_receipt_log_capability(monkeypatch):
    """Every vms site CLI request names ``pool-receipt-log/v1`` after the client's other
    capabilities."""
    sent = []

    class Session:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None, **kwargs):
            sent.append((url, dict(headers)))
            return FakeResponse(200, {"ok": True})

    monkeypatch.setattr(auth.requests, "Session", Session)
    assert auth.POOL_RECEIPT_LOG_CAPABILITY == "pool-receipt-log/v1"
    assert auth.client_capabilities("vms") == (*auth.CLIENT_CAPABILITIES, "pool-receipt-log/v1")
    paths = ["trust", "trust-saved", "connect", "evidence", "device", auth.OWNER_VM_PATH]
    for path in paths:
        assert auth._request("vms", path, {}, "token") == {"ok": True}
    assert [url for url, _ in sent] == [
        auth.SITES["vms"] + "/api/compute/cli/" + path for path in paths
    ]
    for _, headers in sent:
        assert headers["X-Chutes-Client-Capabilities"] == ", ".join(
            (*auth.CLIENT_CAPABILITIES, "pool-receipt-log/v1")
        )


def test_the_site_s_update_refusal_reads_as_an_update(real_site):
    """The site's refusal of a pool trust read from a client without the capability (a 409 whose
    problem code asks for a newer client) prints a fixed update text. Nothing is written."""
    code = "update_program_client_to_cr7_1_or_later"
    real_site.handle_trust = lambda: FakeResponse(
        409, {"detail": "update"}, {"X-Compute-Problem": code}
    )
    original = real_site.handle

    def handle(url, body):
        if url.endswith("/trust"):
            real_site.requests.append(("trust", copy.deepcopy(body)))
            return real_site.handle_trust()
        return original(url, body)

    real_site.handle = handle
    outcome = real_site.save()
    assert outcome.exit_code != 0
    assert auth._TRUST_PROBLEMS[code] in outcome.output
    assert "newer program client" in auth._TRUST_PROBLEMS[code]
    assert not real_site.path.exists()
    assert str(auth.TrustBrokerRefusal("trust", 409, code)) == auth._TRUST_PROBLEMS[code]
