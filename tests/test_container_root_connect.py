"""Connect pins a container's access mode: `chutes ssh` logs in as root only when the verified
runtime statement, the website's record and the owner's trust file all say root inside the
container (``workload.container_root``); otherwise both keep ``chutes``. Synthetic inputs.
"""

import asyncio
import copy
import json
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from bare_metal_support import no_cosign_fixture  # noqa: F401 - the fixture
from chutes.entrypoint import confidential
from chutes.entrypoint import owner_trust
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    FAILED_LINE,
    PASS_LINE,
    Placement,
    Site,
    attest_fixture,
    context,
    failing,
    pass_hardware,
)

ROOTED = pytest.mark.skipif(
    "not __import__('chutes.entrypoint.runtime_statement_check', fromlist=['x'])"
    ".attest_reads_container_root()",
    reason="needs chutes-attest with workload.container_root; a skip is no evidence",
)
NOW = datetime(2026, 10, 21, 22, 0, 0, tzinfo=timezone.utc)


def _root_statement(value):
    value["workload"]["container_root"] = True


def _evaluate(evidence, value):
    return asyncio.run(check.evaluate(evidence, value, now=NOW))


def _case(attest, monkeypatch, *, statement, pinned, website):
    pass_hardware(monkeypatch, attest)
    a = Placement("A")
    nonce = secrets.token_hex(32)
    evidence = a.evidence(attest, nonce, now=NOW, mutate=_root_statement if statement else None)
    value = context(a, nonce)
    if pinned:
        value["owner_trust"]["container_root"] = True
    if website:
        value["website_record"]["statement_expectations"]["container_root"] = True
    return evidence, value


def _intent_row():
    """The installed chutes-attest reports the container_root_intent row."""
    from chutes_attest.intent import VerificationIntent

    return "container_root" in VerificationIntent.model_fields


INTENT_ROW = pytest.mark.skipif(
    "not __import__('importlib').util.find_spec('chutes_attest') or 'container_root' not in "
    "__import__('chutes_attest.intent', fromlist=['x']).VerificationIntent.model_fields",
    reason="needs chutes-attest with the container_root_intent row; a skip is no evidence",
)


def _with_intent(rows, statement, pinned):
    """The failing rows with chutes-attest's intent row added when it compares the mode."""
    return rows | ({"intent"} if statement != pinned and _intent_row() else set())


def _sub(rows, row, name):
    (found,) = [row_ for row_ in rows if row_["row"] == row]
    return [check_ for check_ in found["checks"] if check_["name"] == name]


# --- the rows ----------------------------------------------------------------------------------


@ROOTED
def test_root_everywhere_passes_with_the_access_sub_checks(attest, monkeypatch):
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, statement=True, pinned=True, website=True))
    assert passed is True, failing(rows)
    (workload,) = _sub(rows, "workload", "container_root")
    assert workload == {
        "name": "container_root",
        "status": "pass",
        "detail": "the statement and your trust file: root inside the container",
    }
    (website,) = _sub(rows, "website_record", "container_root")
    assert website["status"] == "pass"


def test_locked_down_rows_carry_no_access_sub_check(attest, monkeypatch):
    """Nothing to state: a locked-down job's rows carry no access sub-check."""
    passed, rows, _ = _evaluate(
        *_case(attest, monkeypatch, statement=False, pinned=False, website=False)
    )
    assert passed is True, failing(rows)
    assert _sub(rows, "workload", "container_root") == []
    assert _sub(rows, "website_record", "container_root") == []


@ROOTED
@pytest.mark.parametrize(
    ("statement", "pinned", "website", "rows_failing", "detail"),
    [
        # The machine runs locked down; the file (and the website) expect root.
        (False, True, True, {"workload"}, "the statement says locked down (user chutes, UID 1000); "
         "your trust file pins root inside the container"),
        # The machine runs as root; the file (and the website) expect locked down.
        (True, False, False, {"workload"}, "the statement says root inside the container; your "
         "trust file pins locked down (user chutes, UID 1000)"),
        # The website's record disagrees with the file, both ways.
        (True, True, False, {"website_record"}, None),
        (False, False, True, {"website_record"}, None),
    ],
    ids=["file-root-machine-locked", "file-locked-machine-root", "website-locked", "website-root"],
)
def test_any_disagreement_fails_its_row(
    attest, monkeypatch, statement, pinned, website, rows_failing, detail
):
    passed, rows, identity = _evaluate(
        *_case(attest, monkeypatch, statement=statement, pinned=pinned, website=website)
    )
    assert passed is False and identity is None
    assert failing(rows) == _with_intent(rows_failing, statement, pinned)
    row = "workload" if "workload" in rows_failing else "website_record"
    (sub,) = _sub(rows, row, "container_root")
    assert sub["status"] == "fail"
    if detail is not None:
        assert sub["detail"] == detail


@pytest.mark.parametrize("value", [False, None, 1, "true"])
@pytest.mark.parametrize("where", ["pins", "expectations"])
def test_container_root_is_present_only_as_true(attest, monkeypatch, where, value):
    a = Placement("A")
    nonce = secrets.token_hex(32)
    ctx = context(a, nonce)
    target = (
        ctx["owner_trust"] if where == "pins" else ctx["website_record"]["statement_expectations"]
    )
    target["container_root"] = value
    with pytest.raises(ValueError, match="container_root is present only as true"):
        check.validate_context(ctx)


def test_another_extra_key_is_still_refused(attest, monkeypatch):
    a = Placement("A")
    ctx = context(a, secrets.token_hex(32))
    ctx["owner_trust"]["container_rooted"] = True
    with pytest.raises(ValueError, match="must carry exactly the keys"):
        check.validate_context(ctx)


# --- the trust file ------------------------------------------------------------------------------


def test_the_trust_file_pins_root_and_the_pins_carry_it(tmp_path):
    from runtime_statement_support import MANIFEST_BYTES, trust_document, write_trust
    from cryptography.hazmat.primitives.asymmetric import ed25519

    publisher = ed25519.Ed25519PrivateKey.generate()
    value = trust_document(manifest=MANIFEST_BYTES, publisher=publisher)
    path = tmp_path / "trust" / "file.json"
    write_trust(path, value)
    locked = owner_trust.load(path)
    assert owner_trust.container_root(locked) is False
    assert "container_root" not in owner_trust.pins(locked)

    value["workload"]["container_root"] = True
    write_trust(path, value)
    rooted = owner_trust.load(path)
    assert owner_trust.container_root(rooted) is True
    pins = owner_trust.pins(rooted)
    assert pins["container_root"] is True
    check.validate_owner_trust_pins(pins)
    assert "  " + owner_trust.ROOT_ACCESS in owner_trust.show_lines(rooted)
    assert all("Access:" not in line for line in owner_trust.show_lines(locked))

    for bad in (False, None, "true"):
        value["workload"]["container_root"] = bad
        write_trust(path, value)
        with pytest.raises(owner_trust.TrustFileRefusal) as refused:
            owner_trust.load(path)
        assert refused.value.code == "trust_file_invalid"
        assert "container_root is present only as true" in str(refused.value)


def test_a_record_naming_root_saves_a_root_file(monkeypatch, tmp_path):
    from test_owner_trust import JOB, Website

    website = Website(monkeypatch, tmp_path)
    website.record["workload"]["container_root"] = True
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    saved = json.loads(website.path.read_bytes())
    assert saved["workload"]["container_root"] is True
    assert owner_trust.ROOT_ACCESS in outcome.output.splitlines()
    assert owner_trust.pins(owner_trust.load(website.path))["container_root"] is True
    assert saved["review"]["job_id"] == JOB


@pytest.mark.parametrize("bad", [False, None])
def test_a_record_with_a_false_or_null_flag_writes_nothing(monkeypatch, tmp_path, bad):
    from test_owner_trust import Website

    website = Website(monkeypatch, tmp_path)
    website.record["workload"]["container_root"] = bad
    outcome = website.save()
    assert outcome.exit_code == 2, outcome.output
    assert not website.path.exists()
    assert website.operations() == ["trust"]


# --- the live check, chutes connect / chutes ssh -----------------------------------------------


@pytest.fixture
def site(monkeypatch, tmp_path, attest):
    return Site(monkeypatch, tmp_path, attest)


def _rooted(site):
    site.trust["workload"]["container_root"] = True
    site.expectations["container_root"] = True
    site.evidence_options = {"mutate": _root_statement}


def _ssh_argv(site, monkeypatch):
    argvs = []

    def run(argv, *args, **kwargs):
        argvs.append(list(argv))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(confidential.subprocess, "run", run)
    return argvs


@ROOTED
def test_connect_to_a_root_job_prints_the_root_line_and_hints_root(site):
    _rooted(site)
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    lines = outcome.output.splitlines()
    first = lines.index(PASS_LINE)
    assert lines[first + 2] == check.ROOT_LINE
    ssh_hint = next(line for line in lines if line.startswith("SSH: "))
    assert ssh_hint.endswith(" root@10.66.0.1")
    assert "chutes@" not in outcome.output
    # Nothing about the starting image.
    assert "starting image" not in outcome.output and "not attested" not in outcome.output


def test_connect_to_a_locked_down_job_keeps_chutes_and_prints_no_root_line(site):
    outcome = site.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert check.ROOT_LINE not in outcome.output
    ssh_hint = next(line for line in outcome.output.splitlines() if line.startswith("SSH: "))
    assert ssh_hint.endswith(" chutes@10.66.0.1")


@ROOTED
@pytest.mark.parametrize(
    ("extra", "login"), [((), "root"), (("--ssh-user", "chutes"), "chutes"), (("--ssh-user", "bob"), "bob")]
)
def test_ssh_to_a_root_job_logs_in_as_root_unless_told_otherwise(site, monkeypatch, extra, login):
    _rooted(site)
    argvs = _ssh_argv(site, monkeypatch)
    outcome = site.run("ssh", *extra)
    assert outcome.exit_code == 0, outcome.output
    assert check.ROOT_LINE in outcome.output.splitlines()
    (argv,) = [argv for argv in argvs if argv[0] == "ssh"]
    assert argv[-1] == f"{login}@10.66.0.1"


@pytest.mark.parametrize(("extra", "login"), [((), "chutes"), (("--ssh-user", "root"), "root")])
def test_ssh_to_a_locked_down_job_logs_in_as_chutes_unless_told_otherwise(
    site, monkeypatch, extra, login
):
    argvs = _ssh_argv(site, monkeypatch)
    outcome = site.run("ssh", *extra)
    assert outcome.exit_code == 0, outcome.output
    (argv,) = [argv for argv in argvs if argv[0] == "ssh"]
    assert argv[-1] == f"{login}@10.66.0.1"


@ROOTED
@pytest.mark.parametrize("command", ["connect", "ssh"])
@pytest.mark.parametrize(
    "case",
    ["file-root-machine-locked", "file-locked-machine-root", "website-disagrees"],
)
def test_a_pinned_mode_the_machine_or_website_does_not_share_refuses(
    site, monkeypatch, command, case
):
    argvs = _ssh_argv(site, monkeypatch)
    if case == "file-root-machine-locked":
        site.trust["workload"]["container_root"] = True
        site.expectations["container_root"] = True
        expected = _with_intent({"workload"}, False, True)
    elif case == "file-locked-machine-root":
        site.evidence_options = {"mutate": _root_statement}
        expected = _with_intent({"workload"}, True, False)
    else:
        _rooted(site)
        del site.expectations["container_root"]
        expected = {"website_record"}
    outcome = site.run(command)
    assert outcome.exit_code == 10, outcome.output
    assert FAILED_LINE in outcome.output.splitlines()
    assert site.requests == [] and "pin" not in site.calls
    assert not [argv for argv in argvs if argv[0] == "ssh"]
    ((capture),) = site.captures
    assert failing(capture["rows"]) == expected


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_a_root_file_with_a_chutes_attest_that_cannot_read_it_is_refused_before_the_fetch(
    site, monkeypatch, command
):
    site.trust["workload"]["container_root"] = True
    site.expectations["container_root"] = True
    monkeypatch.setattr(check, "attest_reads_container_root", lambda: False)
    outcome = site.run(command)
    assert outcome.exit_code == 1, outcome.output
    assert check.ROOT_ATTEST_LINE in outcome.output
    assert site.operations() == ["connect"]
    assert site.requests == [] and "pin" not in site.calls


def test_the_default_login_user_reads_only_a_verified_root():
    assert confidential._default_login_user(None) == "chutes"
    assert confidential._default_login_user({"container_root": None}) == "chutes"
    assert confidential._default_login_user({"container_root": False}) == "chutes"
    assert confidential._default_login_user({"container_root": 1}) == "chutes"
    assert confidential._default_login_user({"container_root": True}) == "root"


# --- the bare-metal check ----------------------------------------------------------------------


@pytest.fixture
def pool(monkeypatch, tmp_path, attest):
    from bare_metal_support import pool_site

    return pool_site(monkeypatch, tmp_path, attest)


def _pool_rooted(pool):
    pool.trust["workload"]["container_root"] = True
    pool.expectations["container_root"] = True
    pool.evidence_options = {**pool.evidence_options, "mutate": _root_statement}


@ROOTED
@pytest.mark.usefixtures("no_cosign")
def test_a_bare_metal_root_job_passes_and_logs_in_as_root(pool, monkeypatch):
    _pool_rooted(pool)
    argvs = _ssh_argv(pool, monkeypatch)
    outcome = pool.run("ssh")
    assert outcome.exit_code == 0, outcome.output
    assert check.ROOT_LINE in outcome.output.splitlines()
    (argv,) = [argv for argv in argvs if argv[0] == "ssh"]
    assert argv[-1] == "root@10.66.0.1"
    ((capture),) = pool.captures
    assert capture["context"]["owner_trust"]["container_root"] is True
    check.validate_bm_capture(json.loads(json.dumps(capture)))


@ROOTED
@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize(
    ("change", "expected"),
    [("machine-locked", {"workload"}), ("website-locked", {"website_record"})],
)
def test_a_bare_metal_mismatch_refuses(pool, monkeypatch, change, expected):
    _pool_rooted(pool)
    if change == "machine-locked":
        options = dict(pool.evidence_options)
        options.pop("mutate")
        pool.evidence_options = options
    else:
        del pool.expectations["container_root"]
    outcome = pool.run("connect")
    assert outcome.exit_code == 10, outcome.output
    assert pool.requests == []
    ((capture),) = pool.captures
    if change == "machine-locked":
        expected = _with_intent(expected, False, True)
    assert failing(capture["rows"]) == expected


@pytest.mark.usefixtures("no_cosign")
def test_a_bare_metal_locked_down_job_keeps_chutes(pool, monkeypatch):
    argvs = _ssh_argv(pool, monkeypatch)
    outcome = pool.run("ssh")
    assert outcome.exit_code == 0, outcome.output
    assert check.ROOT_LINE not in outcome.output
    (argv,) = [argv for argv in argvs if argv[0] == "ssh"]
    assert argv[-1] == "chutes@10.66.0.1"
    ((capture),) = pool.captures
    assert "container_root" not in capture["context"]["owner_trust"]


def test_the_bare_metal_pins_and_pool_record_take_the_flag_only_as_true():
    from bare_metal_support import kit, pool_expectations, bm_pins

    receipt = kit().receipt()
    pins = bm_pins(receipt)
    check.validate_bm_pins(copy.deepcopy(pins))
    check.validate_bm_pins({**pins, "container_root": True})
    record = pool_expectations(receipt)
    check.validate_pool_expectations({**record, "container_root": True})
    for bad in (False, None):
        with pytest.raises(ValueError, match="container_root is present only as true"):
            check.validate_bm_pins({**pins, "container_root": bad})
        with pytest.raises(ValueError, match="container_root is present only as true"):
            check.validate_pool_expectations({**record, "container_root": bad})


def test_root_after_a_pass_needs_both_the_statement_and_the_file():
    rooted = {"statement": {"workload": {"container_root": True}}}
    assert check._verified_root(rooted, {"container_root": True}) is True
    assert check._verified_root(rooted, {}) is False
    assert check._verified_root({"statement": {"workload": {}}}, {"container_root": True}) is False
    for malformed in ({}, {"statement": None}, {"statement": {"workload": None}}, None):
        assert check._verified_root(malformed, {"container_root": True}) is False


# --- chutes-attest's container_root_intent row --------------------------------------------------


def _intent_sub(rows):
    (found,) = [row for row in rows if row["row"] == "intent"]
    return found, [item for item in found["checks"] if item["name"] == "container_root_intent"]


@ROOTED
@INTENT_ROW
def test_the_real_intent_row_passes_a_root_statement_under_the_file_s_pin(attest, monkeypatch):
    """A root statement, a file pinned to root: the real chutes-attest intent_checks gets
    container_root True and passes its row."""
    seen = []
    real = attest.runtime_verifier.intent_checks

    def spy(bundle, intent):
        seen.append(intent.container_root)
        return real(bundle, intent)

    monkeypatch.setattr(attest.runtime_verifier, "intent_checks", spy)
    passed, rows, _ = _evaluate(*_case(attest, monkeypatch, statement=True, pinned=True, website=True))
    assert passed is True, failing(rows)
    assert seen == [True]
    row, (sub,) = _intent_sub(rows)
    assert row["status"] == "pass"
    assert sub == {
        "name": "container_root_intent",
        "status": "pass",
        "detail": "the container runs as root in a user namespace (workload.container_root), as "
        "the intent pins",
    }


@INTENT_ROW
def test_the_real_intent_row_passes_a_locked_down_statement_with_no_pin(attest, monkeypatch):
    seen = []
    real = attest.runtime_verifier.intent_checks

    def spy(bundle, intent):
        seen.append(intent.container_root)
        return real(bundle, intent)

    monkeypatch.setattr(attest.runtime_verifier, "intent_checks", spy)
    passed, rows, _ = _evaluate(
        *_case(attest, monkeypatch, statement=False, pinned=False, website=False)
    )
    assert passed is True, failing(rows)
    # Locked down: the intent names no container_root (chutes-attest reads absent as locked down).
    assert seen == [None]
    row, (sub,) = _intent_sub(rows)
    assert row["status"] == "pass"
    assert sub["status"] == "pass"
    assert sub["detail"] == "the container is locked down (no workload.container_root)"


@ROOTED
@INTENT_ROW
@pytest.mark.parametrize(
    ("statement", "pinned", "detail"),
    [
        (True, False, "the container runs as root in a user namespace (workload.container_root); "
         "the intent does not pin container_root"),
        (False, True, "the container is locked down (no workload.container_root); the intent pins "
         "container_root"),
    ],
    ids=["statement-root-file-locked", "statement-locked-file-root"],
)
def test_the_real_intent_row_refuses_a_mode_the_file_does_not_pin(
    attest, monkeypatch, statement, pinned, detail
):
    passed, rows, identity = _evaluate(
        *_case(attest, monkeypatch, statement=statement, pinned=pinned, website=pinned)
    )
    assert passed is False and identity is None
    assert failing(rows) == {"intent", "workload"}
    _, (sub,) = _intent_sub(rows)
    assert sub == {"name": "container_root_intent", "status": "fail", "detail": detail}


@ROOTED
@INTENT_ROW
@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("rooted", [True, False], ids=["root", "locked-down"])
def test_the_bare_metal_intent_carries_the_file_s_pin(pool, monkeypatch, rooted):
    from chutes_attest import runtime_verifier

    seen = []
    real = runtime_verifier.intent_checks

    def spy(bundle, intent):
        seen.append(intent.container_root)
        return real(bundle, intent)

    monkeypatch.setattr(runtime_verifier, "intent_checks", spy)
    if rooted:
        _pool_rooted(pool)
    outcome = pool.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert seen == [True if rooted else None]
    ((capture),) = pool.captures
    _, (sub,) = _intent_sub(capture["rows"])
    assert sub["status"] == "pass"


def test_the_intent_s_container_root_follows_the_pin_only():
    assert check._intent_container_root({"container_root": True}) is True
    assert check._intent_container_root({}) is None
    for value in (False, None, 1, "true"):
        assert check._intent_container_root({"container_root": value}) is None
