"""One Connect to a bare-metal SEV-SNP job fetches its chip's VCEK and the model's certificate
chain from AMD KDS once (``chutes.entrypoint.amd_kds``), not once per verification. Synthetic and
network-free: a mock KDS counts every GET, and a synthetic chain is pinned as the Genoa root in the
installed chutes-attest, whose real ``verify_snp_report`` runs behind both verifications.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import hashlib
import os
import stat
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
import typer
from amd_kds_support import CHIP_ID, KDS, AmdChain, Kds, snp_report
from bare_metal_support import (  # noqa: F401 - no_cosign_fixture is a fixture
    NAME_4,
    POLICY,
    catalog_manifest,
    no_cosign_fixture,
    pool_site,
    snp_measurement,
)
from cryptography.hazmat.primitives import serialization
from runtime_statement_support import Site, attest_fixture  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("no_cosign")

FAILED_LINE = "Runtime statement check failed; refusing to connect."
REFUSED = (
    "chutes-attest's verify_snp_report is not the library's own function; refusing before "
    "verification"
)


def _amd_kds():
    """The reuse module, or None when it is absent (the end-to-end tests then run without it)."""
    try:
        from chutes.entrypoint import amd_kds
    except ImportError:
        return None
    return amd_kds


@pytest.fixture(autouse=True)
def _fresh_kds_memory():
    module = _amd_kds()
    if module is not None:
        module._MEMORY.clear()
    yield
    if module is not None:
        module._MEMORY.clear()


@pytest.fixture
def sleeps(monkeypatch):
    """Every bounded wait before a 429 retry (no real waiting)."""
    waited = []
    module = _amd_kds()
    if module is not None:

        async def sleep(seconds):
            waited.append(seconds)

        monkeypatch.setattr(module, "_sleep", sleep)
    return waited


def _snp_verify():
    from chutes_attest import snp_verify

    return snp_verify


def _without_collateral(result):
    """A verification result's fields without its kept collateral and the collateral's digest
    (absent when the installed chutes-attest keeps none)."""
    return {
        name: value
        for name, value in vars(result).items()
        if name not in ("collateral", "collateral_sha256")
    }


def _collateral_chain(result):
    """The kept collateral's certificates (``ark``, ``ask``, ``vcek``) without the CRL; None when
    the installed chutes-attest keeps no collateral."""
    collateral = getattr(result, "collateral", None)
    return None if collateral is None else {k: v for k, v in collateral.items() if k != "crl"}


def _new_process():
    """What a new process starts without: this module's memory and chutes-attest's CRL cache."""
    module = _amd_kds()
    if module is not None:
        module._MEMORY.clear()
    _snp_verify()._CRL_CACHE.clear()


def _cache_dir(home):
    return home / ".chutes" / "cache" / "amd-kds"


def _entry(home, url, suffix):
    return _cache_dir(home) / (hashlib.sha256(url.encode()).hexdigest() + suffix)


def _http_error(url, status=429):
    """httpx's own text for ``raise_for_status`` on ``status`` (the hardware row's detail)."""
    response = httpx.Response(status, request=httpx.Request("GET", url))
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        return str(exc)
    raise AssertionError("not an error status")


class BareMetal:
    """The bare-metal pool site with chutes-attest's real ``verify_snp_report`` behind both
    verifications (module docstring), the synthetic chain pinned and the mock KDS installed.
    ``instance_snp=False``: the instance verification is the pool site's stub (no SNP call)."""

    def __init__(self, monkeypatch, tmp_path, attest, *, instance_snp=True):
        real_hardware = attest.runtime_verifier.hardware_checks
        self.site = site = pool_site(monkeypatch, tmp_path, attest)
        monkeypatch.setattr(attest.runtime_verifier, "hardware_checks", real_hardware)
        self.attest = attest
        self.snp_verify = _snp_verify()
        self.original = self.snp_verify.verify_snp_report
        self.chain = AmdChain()
        self.chain.pin(monkeypatch, self.snp_verify)
        self.kds = Kds(self.chain).install(monkeypatch)
        self.instance_results = []
        self.substituted = []
        evidence = site.a.evidence

        def evidence_with_report(attest_, nonce, **options):
            bundle = evidence(attest_, nonce, **options)
            statement = bundle["statement"]
            report_data = bytes.fromhex(statement["binding"]["report_data_nonce"]) + bytes.fromhex(
                statement["keys"]["agent_spki_sha256"]
            )
            bundle["quote"] = base64.b64encode(self.report(report_data)).decode("ascii")
            return bundle

        monkeypatch.setattr(site.a, "evidence", evidence_with_report)
        if not instance_snp:
            return
        from chutes.entrypoint import confidential as c

        stub = c._require_verifier()
        stubbed_verify = stub[0]

        async def verify_instance(**kwargs):
            from chutes_attest.snp_quote import parse_snp_report

            self.substituted.append(
                (self.attest.verifier.verify_snp_report, self.snp_verify.verify_snp_report)
            )
            # As chutes-attest's verify_instance calls it: the module's name, the manifest's
            # model, no inline chain.
            result = await self.attest.verifier.verify_snp_report(
                parse_snp_report(self.report(b"\x11" * 64)),
                model=kwargs["manifest"].snp.processor_model,
                timeout=kwargs["timeout"],
                cert_chain=None,
                crl_outage_grace_seconds=0,
            )
            self.instance_results.append(result)
            verified = await stubbed_verify(**kwargs)
            verified.passed = result.valid
            verified.checks = [
                SimpleNamespace(
                    name="amd_signature",
                    passed=result.valid,
                    detail="; ".join(result.errors) or "VCEK->ASK->ARK + report signature verified",
                )
            ]
            return verified

        monkeypatch.setattr(c, "_require_verifier", lambda: (verify_instance, *stub[1:]))

    def report(self, report_data):
        return snp_report(
            self.chain,
            report_data=report_data,
            measurement=bytes.fromhex(snp_measurement(NAME_4)),
            policy=POLICY,
        )

    def run(self, command="connect", *extra):
        return self.site.run(command, *extra)

    def hardware(self):
        ((capture),) = self.site.captures[-1:]
        (row,) = [row for row in capture["rows"] if row["row"] == "hardware"]
        return row

    def restored(self) -> bool:
        return (
            self.snp_verify.verify_snp_report is self.original
            and self.attest.verifier.verify_snp_report is self.original
        )


@pytest.fixture
def bm(monkeypatch, tmp_path, attest):
    return BareMetal(monkeypatch, tmp_path, attest)


# --- one Connect, one fetch -------------------------------------------------------------------


@pytest.mark.parametrize("command", ["connect", "ssh"])
def test_one_connect_fetches_the_vcek_and_the_chain_once_for_both_verifications(bm, command):
    outcome = bm.run(command)
    assert outcome.exit_code == 0, outcome.output
    assert bm.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    assert bm.kds.urls[:2] == [bm.chain.vcek_url(), f"{KDS}/vcek/v1/Genoa/cert_chain"]
    ((instance),) = bm.instance_results
    assert instance.valid is True and instance.revocation_status == {"amd_vcek": "good"}
    row = bm.hardware()
    assert row["status"] == "pass", row
    signature = [check for check in row["checks"] if check["name"] == "hardware_signature"]
    assert [check["status"] for check in signature] == ["pass"]
    assert bm.site.captures[-1]["passed"] is True
    assert bm.restored()


def test_the_cache_holds_the_two_public_certificates_privately(bm):
    outcome = bm.run("connect")
    assert outcome.exit_code == 0, outcome.output
    home, chain = bm.site.home, bm.chain
    directory = _cache_dir(home)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    vcek = _entry(home, chain.vcek_url(), ".der")
    pem = _entry(home, f"{KDS}/vcek/v1/Genoa/cert_chain", ".pem")
    assert sorted(path.name for path in directory.iterdir()) == sorted([vcek.name, pem.name])
    assert vcek.read_bytes() == chain.vcek_der and pem.read_bytes() == chain.chain_pem
    assert {stat.S_IMODE(path.stat().st_mode) for path in (vcek, pem)} == {0o600}


def test_a_second_process_with_a_warm_disk_cache_fetches_neither(bm):
    assert bm.run("connect").exit_code == 0
    _new_process()
    bm.kds.gets = dict.fromkeys(bm.kds.gets, 0)
    outcome = bm.run("connect")
    assert outcome.exit_code == 0, outcome.output
    # The CRL is chutes-attest's own fetch and process cache, unchanged.
    assert bm.kds.gets == {"vcek": 0, "cert_chain": 0, "crl": 1, "other": 0}
    assert bm.hardware()["status"] == "pass"


# --- 429 --------------------------------------------------------------------------------------


def _short(value):
    """A readable test id for a Retry-After value or header (long ones by length)."""
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= 40 else f"{text[:20]}...({len(text)} chars)"


@pytest.mark.parametrize(
    "headers,wait",
    [
        ({"Retry-After": "3"}, 3.0),
        ({"Retry-After": "40"}, 15.0),
        ({}, 10.0),
        ({"Retry-After": "soon"}, 10.0),
        ({"Retry-After": "-1"}, 10.0),
        ({"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, 0.0),
        ({"Retry-After": "Wed, 21 Oct 2099 07:28:00 GMT"}, 15.0),
        # too large for a float, or for Python's int conversion: still 15 s.
        ({"Retry-After": "9" * 309}, 15.0),
        ({"Retry-After": "1" * 5000}, 15.0),
        ({"Retry-After": "Wed, 21 Oct 99999999999999999999 07:28:00 GMT"}, 10.0),
    ],
    ids=_short,
)
def test_a_429_is_retried_once_after_its_bounded_retry_after(bm, sleeps, headers, wait):
    bm.kds.script["vcek"] = [(429, headers)]
    outcome = bm.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert sleeps == [wait]
    assert bm.kds.gets == {"vcek": 2, "cert_chain": 1, "crl": 1, "other": 0}


def test_a_429_on_the_chain_is_retried_once_too(bm, sleeps):
    bm.kds.script["cert_chain"] = [(429, {"Retry-After": "10"})]
    outcome = bm.run("connect")
    assert outcome.exit_code == 0, outcome.output
    assert sleeps == [10.0]
    assert bm.kds.gets == {"vcek": 1, "cert_chain": 2, "crl": 1, "other": 0}


def test_two_429s_fail_closed_with_the_hardware_row_failed(monkeypatch, tmp_path, attest, sleeps):
    bm = BareMetal(monkeypatch, tmp_path, attest, instance_snp=False)
    bm.kds.script["vcek"] = [(429, {"Retry-After": "10"}), (429, {"Retry-After": "10"})]
    outcome = bm.run("connect")
    assert outcome.exit_code == 10, outcome.output
    assert FAILED_LINE in outcome.output
    assert sleeps == [10.0]
    assert bm.kds.gets == {"vcek": 2, "cert_chain": 0, "crl": 0, "other": 0}
    row = bm.hardware()
    assert row["status"] == "fail"
    (signature,) = [check for check in row["checks"] if check["name"] == "hardware_signature"]
    assert signature["status"] == "fail"
    assert signature["detail"] == _http_error(bm.chain.vcek_url())
    assert bm.site.key_pushes() == []
    assert not (_cache_dir(bm.site.home)).exists() or not any(_cache_dir(bm.site.home).iterdir())
    assert bm.restored()


@pytest.mark.parametrize("status", [404, 500])
def test_any_other_kds_failure_is_the_library_s_own_failed_result(attest, monkeypatch, status):
    """The wrapper's failed result equals the library's for the same KDS answer (no retry)."""
    amd_kds, snp_verify = _amd_kds(), _snp_verify()
    chain = AmdChain()
    chain.pin(monkeypatch, snp_verify)
    report = _parsed(chain)
    kds = Kds(chain).install(monkeypatch)
    kds.script["vcek"] = [(status, {})]
    unwrapped = asyncio.run(snp_verify.verify_snp_report(report, model="Genoa", timeout=5))
    kds.script["vcek"] = [(status, {})]
    wrapped = asyncio.run(
        amd_kds.wrapper(snp_verify.verify_snp_report, snp_verify)(report, model="Genoa", timeout=5)
    )
    assert wrapped == unwrapped and unwrapped.valid is False
    assert unwrapped.errors == [_http_error(chain.vcek_url(), status)]
    assert kds.gets["vcek"] == 2 and kds.gets["cert_chain"] == 0


def test_a_second_429_is_the_library_s_failed_result(attest, monkeypatch, sleeps):
    amd_kds, snp_verify = _amd_kds(), _snp_verify()
    chain = AmdChain()
    chain.pin(monkeypatch, snp_verify)
    report = _parsed(chain)
    kds = Kds(chain).install(monkeypatch)
    kds.script["vcek"] = [(429, {"Retry-After": "1"})]
    unwrapped = asyncio.run(snp_verify.verify_snp_report(report, model="Genoa", timeout=5))
    kds.script["vcek"] = [(429, {"Retry-After": "1"}), (429, {"Retry-After": "1"})]
    wrapped = asyncio.run(
        amd_kds.wrapper(snp_verify.verify_snp_report, snp_verify)(report, model="Genoa", timeout=5)
    )
    assert wrapped == unwrapped and sleeps == [1.0]


@pytest.mark.parametrize(
    "value,wait",
    [("0", 0.0), ("10", 10.0), ("15", 15.0), ("16", 15.0), ("9999999", 15.0), (None, 10.0),
     ("", 10.0), ("1.5", 10.0), (" 7 ", 7.0), ("٣", 10.0), ("Wed, 99 Foo", 10.0),
     ("0000000005", 5.0), ("0" * 400, 0.0), ("1" * 400, 15.0), ("9" * 309, 15.0),
     ("1" * 5000, 15.0), ("Wed, 21 Oct 99999999999999999999 07:28:00 GMT", 10.0),
     ("Wed, 21 Oct 99999 07:28:00 GMT", 10.0)],
    ids=_short,
)
def test_retry_after_is_bounded(value, wait):
    assert _amd_kds().retry_after(value) == wait


def test_a_retry_after_date_waits_until_then_at_most_15_s():
    from email.utils import format_datetime

    amd_kds = _amd_kds()
    soon = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=6), usegmt=True)
    assert 4.0 <= amd_kds.retry_after(soon) <= 6.0
    assert amd_kds.retry_after("Wed, 21 Oct 2015 07:28:00 -0000") == 10.0  # no zone: invalid


# --- cached bytes never pass unverified ---------------------------------------------------------


def _parsed(chain, **options):
    from chutes_attest.snp_quote import parse_snp_report

    return parse_snp_report(snp_report(chain, **options))


def _recording(original, seen):
    """``original`` (its signature kept), recording the VCEK bytes and verdict of each call."""

    @functools.wraps(original)
    async def recording(*args, **kwargs):
        result = await original(*args, **kwargs)
        seen.append((kwargs.get("vcek_der"), kwargs.get("ca_pem"), result.valid, list(result.errors)))
        return result

    return recording


def _seed(home, url, suffix, data):
    path = _entry(home, url, suffix)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def _tampered(der: bytes) -> bytes:
    """The VCEK with its last signature byte changed: it still parses."""
    return der[:-1] + bytes([der[-1] ^ 0x01])


class Unit:
    """The wrapper alone around chutes-attest's real function, under a temporary home, for a
    synthetic chain of ``model``."""

    def __init__(self, monkeypatch, tmp_path, model="Genoa"):
        from pathlib import Path

        self.amd_kds, self.snp_verify = _amd_kds(), _snp_verify()
        self.home = tmp_path / "home"
        self.home.mkdir()
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: self.home))
        self.chain = AmdChain(model=model)
        self.chain.pin(monkeypatch, self.snp_verify)
        self.kds = Kds(self.chain).install(monkeypatch)
        self.seen = []
        self.verify = self.amd_kds.wrapper(
            _recording(self.snp_verify.verify_snp_report, self.seen), self.snp_verify
        )
        self.vcek_url = self.chain.vcek_url()
        self.chain_url = f"{KDS}/vcek/v1/{self.chain.kds_product}/cert_chain"

    def run(self, report=None, **kwargs):
        report = report or _parsed(self.chain)
        return asyncio.run(self.verify(report, model=self.chain.model, timeout=5, **kwargs))


@pytest.fixture
def unit(attest, monkeypatch, tmp_path):
    return Unit(monkeypatch, tmp_path)


def _no_certificate_fetch(unit):
    return unit.kds.gets["vcek"] == 0 and unit.kds.gets["cert_chain"] == 0


def test_a_tampered_cached_vcek_is_refused_without_a_kds_call(unit):
    """Cached bytes that do not verify are the refusal, with the library's reason;
    nothing is fetched again and nothing passes."""
    vcek = _seed(unit.home, unit.vcek_url, ".der", _tampered(unit.chain.vcek_der))
    _seed(unit.home, unit.chain_url, ".pem", unit.chain.chain_pem)
    result = unit.run()
    assert (result.valid, result.errors) == (
        False, ["VCEK<-ASK signature is invalid (broken certificate chain)"]
    )
    ((only),) = unit.seen
    assert only[0] == _tampered(unit.chain.vcek_der) and only[2] is False
    assert _no_certificate_fetch(unit) and unit.amd_kds._MEMORY == {}
    assert vcek.read_bytes() == _tampered(unit.chain.vcek_der)


def test_a_tampered_vcek_from_kds_never_passes_and_is_not_cached(unit):
    unit.kds.vcek = _tampered(unit.chain.vcek_der)
    result = unit.run()
    assert result.valid is False
    assert result.errors == ["VCEK<-ASK signature is invalid (broken certificate chain)"]
    assert unit.amd_kds._MEMORY == {}
    assert not _cache_dir(unit.home).exists() or list(_cache_dir(unit.home).iterdir()) == []


def test_a_cached_chain_to_another_root_is_refused_without_a_kds_call(unit):
    foreign = AmdChain()  # same model and chip, another ARK
    _seed(unit.home, unit.vcek_url, ".der", foreign.vcek_der)
    _seed(unit.home, unit.chain_url, ".pem", foreign.chain_pem)
    result = unit.run(_parsed(unit.chain))
    assert (result.valid, result.errors) == (
        False, ["ARK public key does not match the pinned AMD root (untrusted root)"]
    )
    ((only),) = unit.seen
    assert only[:3] == (foreign.vcek_der, foreign.chain_pem, False)
    assert _no_certificate_fetch(unit) and unit.amd_kds._MEMORY == {}


def test_a_chain_to_another_root_from_kds_never_passes(unit):
    foreign = AmdChain()
    unit.kds.vcek, unit.kds.cert_chain = foreign.vcek_der, foreign.chain_pem
    result = unit.run(_parsed(foreign))
    assert result.valid is False
    assert result.errors == ["ARK public key does not match the pinned AMD root (untrusted root)"]
    assert unit.amd_kds._MEMORY == {}


@pytest.mark.parametrize(
    "case,error",
    [
        ("another chip", "VCEK did not sign this report (report signature invalid)"),
        ("another TCB", "reported_tcb bootloader=9 does not match VCEK cert (7)"),
    ],
)
def test_a_cached_vcek_of_another_chip_or_tcb_is_refused_without_a_kds_call(unit, case, error):
    # Both chain to the pinned root; "another TCB" even carries this chip's key.
    other = (
        AmdChain(ark=unit.chain)
        if case == "another chip"
        else AmdChain(ark=unit.chain, tcb={**unit.chain.tcb, "bootloader": 7},
                      vcek_key=unit.chain.vcek_key)
    )
    _seed(unit.home, unit.vcek_url, ".der", other.vcek_der)
    _seed(unit.home, unit.chain_url, ".pem", other.chain_pem)
    result = unit.run()
    assert (result.valid, result.errors) == (False, [error])
    ((only),) = unit.seen
    assert only[:3] == (other.vcek_der, other.chain_pem, False)
    assert _no_certificate_fetch(unit)


NOT_SIGNED = "VCEK did not sign this report (report signature invalid)"
ASK_REVOKED = (
    "ASK certificate is revoked (present in the ARK-issued AMD KDS product CRL); no VCEK it "
    "issued is trusted"
)


def _forged(chain):
    """A report with ``chain``'s chip id and TCB that its VCEK did not sign."""
    from cryptography.hazmat.primitives.asymmetric import ec

    return _parsed(chain, signer=ec.generate_private_key(ec.SECP384R1()))


def _on_disk(unit):
    """The genuine VCEK and chain are still cached on disk."""
    return (
        _entry(unit.home, unit.vcek_url, ".der").read_bytes() == unit.chain.vcek_der
        and _entry(unit.home, unit.chain_url, ".pem").read_bytes() == unit.chain.chain_pem
    )


def _kept(unit):
    """The genuine VCEK and chain are still cached, in memory and on disk."""
    return (
        unit.amd_kds._MEMORY == {unit.vcek_url: unit.chain.vcek_der,
                                 unit.chain_url: unit.chain.chain_pem}
        and _on_disk(unit)
    )


@pytest.mark.parametrize("cache", ["memory", "disk"])
def test_a_refusal_on_cached_bytes_is_the_answer_without_a_kds_call(unit, sleeps, cache):
    """Verification 1 fills the cache; verification 2 is a report the chip's
    VCEK did not sign. The answer is the library's reason on the cached bytes, verified once, with
    no KDS request and no wait, and the cache is kept."""
    assert unit.run().valid is True
    if cache == "disk":
        unit.amd_kds._MEMORY.clear()
    result = unit.run(_forged(unit.chain))
    assert (result.valid, result.errors) == (False, [NOT_SIGNED])
    assert [call[2:] for call in unit.seen] == [(True, []), (False, [NOT_SIGNED])]
    assert sleeps == []
    assert unit.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    assert _kept(unit) if cache == "memory" else _on_disk(unit)


def test_a_crl_429_on_a_warm_disk_cache_is_one_refusal_with_no_certificate_fetch(unit, sleeps):
    """A new process with a warm disk cache whose CRL fetch is refused (429).
    The answer is the library's CRL refusal; the VCEK and chain are not fetched again and nothing
    waits for a Retry-After in this module."""
    assert unit.run().valid is True
    _new_process()
    unit.kds.gets = dict.fromkeys(unit.kds.gets, 0)
    unit.kds.script["crl"] = [(429, {"Retry-After": "10"})]
    result = unit.run()
    unavailable = (
        "AMD VCEK CRL is unavailable and no authenticated current cached revocation state "
        f"exists: {_http_error(f'{KDS}/vcek/v1/Genoa/crl')}"
    )
    assert (result.valid, result.errors) == (False, [unavailable])
    assert len(unit.seen) == 2 and unit.seen[1][:3] == (
        unit.chain.vcek_der, unit.chain.chain_pem, False
    )
    assert unit.kds.gets == {"vcek": 0, "cert_chain": 0, "crl": 1, "other": 0} and sleeps == []
    assert _on_disk(unit)


@pytest.mark.parametrize("cache", ["memory", "disk"])
def test_revocation_still_runs_on_cached_certificates(unit, cache):
    """The ARK-issued CRL revokes the ASK after the cache was filled. The verdict on
    the cached certificates is the library's revocation refusal (nothing else is fetched)."""
    assert unit.run().valid is True
    if cache == "disk":
        unit.amd_kds._MEMORY.clear()
    unit.snp_verify._CRL_CACHE.clear()
    unit.kds.revoked = [unit.chain.ask.serial_number]
    result = unit.run()
    assert (result.valid, result.errors, result.revocation_status) == (False, [ASK_REVOKED], {})
    assert unit.seen[1][:3] == (unit.chain.vcek_der, unit.chain.chain_pem, False)
    assert len(unit.seen) == 2
    assert unit.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 2, "other": 0}


@pytest.mark.parametrize("path", ["instance verification", "hardware row"])
def test_revocation_runs_on_a_warm_disk_cache_in_a_connect(monkeypatch, tmp_path, attest, path):
    """A second process with a warm disk cache, the ASK revoked since: Connect is
    refused with the library's revocation reason on the instance path and in the hardware row."""
    bm = BareMetal(monkeypatch, tmp_path, attest, instance_snp=path == "instance verification")
    assert bm.run("connect").exit_code == 0
    _new_process()
    pushed = bm.site.key_pushes()
    bm.kds.gets = dict.fromkeys(bm.kds.gets, 0)
    bm.kds.revoked = [bm.chain.ask.serial_number]
    outcome = bm.run("connect")
    assert outcome.exit_code != 0, outcome.output
    assert bm.site.key_pushes() == pushed  # no key pushed by the refused Connect
    if path == "instance verification":
        _, refused = bm.instance_results
        assert (refused.valid, refused.errors) == (False, [ASK_REVOKED])
    else:
        assert FAILED_LINE in outcome.output
        row = bm.hardware()
        assert row["status"] == "fail"
        (signature,) = [check for check in row["checks"] if check["name"] == "hardware_signature"]
        assert (signature["status"], signature["detail"]) == ("fail", ASK_REVOKED)
    # Only the cached certificates carry the revocation reason: neither is fetched again.
    assert bm.kds.gets == {"vcek": 0, "cert_chain": 0, "crl": 1, "other": 0}
    assert bm.restored()


def test_an_expired_cached_vcek_is_not_used_and_is_refetched(unit):
    expired = AmdChain(vcek_not_after=datetime.now(timezone.utc) - timedelta(days=1))
    # The genuine chain's ASK signs nothing of the expired chain: its VCEK is never even tried.
    _seed(unit.home, unit.vcek_url, ".der", expired.vcek_der)
    _seed(unit.home, unit.chain_url, ".pem", unit.chain.chain_pem)
    assert unit.amd_kds.usable("vcek", expired.vcek_der) is False
    result = unit.run()
    assert result.valid is True
    ((only),) = unit.seen
    assert only[0] == unit.chain.vcek_der
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 0


def test_an_expired_vcek_from_kds_never_passes(unit):
    expired = AmdChain(ark=unit.chain, vcek_not_after=datetime.now(timezone.utc) - timedelta(days=1))
    unit.kds.vcek, unit.kds.cert_chain = expired.vcek_der, expired.chain_pem
    result = unit.run(_parsed(expired))
    assert result.valid is False
    assert result.errors[0].startswith("VCEK certificate is outside its validity period")
    assert unit.amd_kds._MEMORY == {}


def test_an_expired_vcek_in_memory_is_not_used(unit):
    expired = AmdChain(vcek_not_after=datetime.now(timezone.utc) - timedelta(days=1))
    unit.amd_kds._MEMORY[unit.vcek_url] = expired.vcek_der
    unit.amd_kds._MEMORY[unit.chain_url] = unit.chain.chain_pem
    assert unit.run().valid is True
    ((only),) = unit.seen
    assert only[0] == unit.chain.vcek_der


@pytest.mark.parametrize(
    "data",
    [b"not a certificate", b"", b"\x30" * (16 * 1024 + 1)],
    ids=["garbage", "empty", "oversized"],
)
def test_an_unparseable_or_oversized_cached_vcek_is_a_miss(unit, data):
    _seed(unit.home, unit.vcek_url, ".der", data)
    _seed(unit.home, unit.chain_url, ".pem", unit.chain.chain_pem)
    assert unit.run().valid is True
    ((only),) = unit.seen
    assert only[0] == unit.chain.vcek_der and unit.kds.gets["vcek"] == 1


def test_a_cached_chain_of_one_or_three_certificates_is_a_miss(unit):
    ask_only = unit.chain.ask.public_bytes(serialization.Encoding.PEM)
    for data in (ask_only, unit.chain.chain_pem + ask_only):
        unit.amd_kds._MEMORY.clear()
        unit.seen.clear()
        unit.snp_verify._CRL_CACHE.clear()
        _seed(unit.home, unit.chain_url, ".pem", data)
        assert unit.amd_kds.usable("chain", data) is False
        assert unit.run().valid is True
        assert unit.seen[0][1] == unit.chain.chain_pem


def _reported_owner(monkeypatch, path, uid):
    """``os.fstat`` reports ``uid`` as the owner of ``path`` (another user or root, no chown)."""
    target = os.stat(path, follow_symlinks=False)
    real = os.fstat

    def fstat(descriptor):
        info = real(descriptor)
        if (info.st_dev, info.st_ino) != (target.st_dev, target.st_ino):
            return info
        values = list(info)
        values[4] = uid  # st_uid
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", fstat)


def _foreign_or_unsafe(unit, kind, monkeypatch):
    vcek = _seed(unit.home, unit.vcek_url, ".der", unit.chain.vcek_der)
    _seed(unit.home, unit.chain_url, ".pem", unit.chain.chain_pem)
    if kind == "symlinked entry":
        target = unit.home / "elsewhere.der"
        target.write_bytes(unit.chain.vcek_der)
        vcek.unlink()
        vcek.symlink_to(target)
    elif kind == "group-writable entry":
        vcek.chmod(0o620)
    elif kind == "world-writable entry":
        vcek.chmod(0o602)
    elif kind == "foreign owner":
        real = os.getuid()
        monkeypatch.setattr(os, "getuid", lambda: real + 1)
    elif kind == "symlinked directory":
        directory = _cache_dir(unit.home)
        moved = unit.home / "moved"
        directory.rename(moved)
        directory.symlink_to(moved)
    elif kind == "group-writable directory":
        _cache_dir(unit.home).chmod(0o770)
    elif kind == "foreign-owned directory":
        _reported_owner(monkeypatch, _cache_dir(unit.home), os.getuid() + 1)
    elif kind.startswith("symlinked ~/"):  # an ancestor of the cache directory
        ancestor = unit.home / kind.removeprefix("symlinked ~/")
        moved = unit.home / "moved"
        ancestor.rename(moved)
        ancestor.symlink_to(moved)
    elif kind == "symlinked ~":
        moved = unit.home.parent / "moved-home"
        unit.home.rename(moved)
        unit.home.symlink_to(moved)
    elif kind.startswith("foreign-owned ~"):  # an ancestor must still be this user's
        ancestor = unit.home / kind.removeprefix("foreign-owned ~").lstrip("/")
        _reported_owner(monkeypatch, ancestor, os.getuid() + 1)


@pytest.mark.parametrize(
    "kind",
    [
        "symlinked entry",
        "group-writable entry",
        "world-writable entry",
        "foreign owner",
        "symlinked directory",
        "group-writable directory",
        "foreign-owned directory",
        "symlinked ~/.chutes",
        "symlinked ~/.chutes/cache",
        "symlinked ~",
        "foreign-owned ~/.chutes",
        "foreign-owned ~/.chutes/cache",
        "foreign-owned ~",
    ],
)
def test_unsafe_disk_entries_are_ignored(unit, monkeypatch, kind):
    _foreign_or_unsafe(unit, kind, monkeypatch)
    assert unit.run().valid is True
    # Only the VCEK entry is unsafe in the "entry" cases; otherwise the whole directory is.
    chain_gets = 0 if kind.endswith(" entry") else 1
    assert (unit.kds.gets["vcek"], unit.kds.gets["cert_chain"]) == (1, chain_gets), kind
    if kind == "symlinked entry":
        assert (unit.home / "elsewhere.der").read_bytes() == unit.chain.vcek_der
    if kind in ("group-writable directory", "foreign-owned directory"):
        # The unsafe directory is neither read nor written.
        assert sorted(path.name for path in _cache_dir(unit.home).iterdir()) == sorted(
            [_entry(unit.home, unit.vcek_url, ".der").name,
             _entry(unit.home, unit.chain_url, ".pem").name]
        )
        assert unit.amd_kds._MEMORY  # the process memory still saves the fetch


@pytest.mark.parametrize(
    "ancestor",
    [
        "group-writable ~/.chutes",
        "group-writable ~/.chutes/cache",
        "world-writable ~/.chutes/cache",
        "group-writable ~",
        "root-owned ~",
    ],
)
def test_ancestors_need_only_be_owned_and_not_symlinks(unit, monkeypatch, ancestor):
    """A ``~/.chutes`` that ``config.py`` made 0775 (umask 002), or another writable
    or root-owned ancestor, keeps the disk cache: the first process writes it, a second one
    fetches neither certificate. The leaf and its entries stay 0700 / 0600."""
    (unit.home / ".chutes" / "cache").mkdir(mode=0o700, parents=True)
    if ancestor == "root-owned ~":
        _reported_owner(monkeypatch, unit.home, 0)
    else:
        path, mode = {
            "group-writable ~/.chutes": (unit.home / ".chutes", 0o775),
            "group-writable ~/.chutes/cache": (unit.home / ".chutes" / "cache", 0o770),
            "world-writable ~/.chutes/cache": (unit.home / ".chutes" / "cache", 0o777),
            "group-writable ~": (unit.home, 0o775),
        }[ancestor]
        path.chmod(mode)
    assert unit.run().valid is True
    directory = _cache_dir(unit.home)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in directory.iterdir()} == {0o600}
    assert len(list(directory.iterdir())) == 2
    _new_process()
    assert unit.run().valid is True
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 1


def test_the_caller_s_timeout_and_crl_grace_reach_the_library_unchanged(unit, monkeypatch):
    """On the fetch path and on the cache-hit path the library receives the caller's
    ``timeout`` and ``crl_outage_grace_seconds`` unchanged; the KDS fetch uses that timeout."""
    received, timeouts = [], []
    library = unit.snp_verify.verify_snp_report

    @functools.wraps(library)
    async def recording(*args, **kwargs):
        received.append(
            (kwargs.get("timeout"), kwargs.get("crl_outage_grace_seconds"),
             kwargs.get("vcek_der"), kwargs.get("ca_pem"))
        )
        return await library(*args, **kwargs)

    mock_client = httpx.AsyncClient

    def client(*args, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return mock_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    verify = unit.amd_kds.wrapper(recording, unit.snp_verify)
    report = _parsed(unit.chain)
    fetched = asyncio.run(verify(report, model="Genoa", timeout=7.5, crl_outage_grace_seconds=1800))
    assert fetched.valid is True and unit.kds.gets["vcek"] == 1
    assert timeouts[0] == 7.5  # the wrapper's KDS fetch, before the library's own CRL fetch
    cached = asyncio.run(verify(report, model="Genoa", timeout=2.25, crl_outage_grace_seconds=3600))
    assert cached.valid is True
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 1
    certificates = (unit.chain.vcek_der, unit.chain.chain_pem)
    assert received == [(7.5, 1800, *certificates), (2.25, 3600, *certificates)]


@pytest.mark.parametrize("ancestor", [".chutes", ".chutes/cache"])
def test_a_symlinked_ancestor_is_never_written_through(unit, ancestor):
    """Nothing is created at a symlinked ancestor's destination; the process memory
    still saves the fetch, and a new process fetches again."""
    elsewhere = unit.home / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    link = unit.home / ancestor
    link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    link.symlink_to(elsewhere)
    assert unit.run().valid is True
    assert unit.run().valid is True
    assert list(elsewhere.iterdir()) == []
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 1
    _new_process()
    assert unit.run().valid is True
    assert list(elsewhere.iterdir()) == []
    assert unit.kds.gets["vcek"] == 2 and unit.kds.gets["cert_chain"] == 2


def test_no_home_directory_only_disables_the_disk_cache(unit, monkeypatch):
    """``Path.home()`` raising (no HOME, no passwd entry) is no disk cache, never an
    exception out of ``verify_snp_report``."""
    from pathlib import Path

    def no_home(cls):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", classmethod(no_home))
    assert unit.run().valid is True
    assert unit.run().valid is True
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 1
    assert list(unit.home.iterdir()) == []


def _unrepresentable_date(certificate_der: bytes) -> bytes:
    """``certificate_der`` (notAfter 9999-01-01) with notAfter year 0: it still parses, but
    reading its validity raises ``ValueError``."""
    assert certificate_der.count(b"99990101000000Z") == 1
    return certificate_der.replace(b"99990101000000Z", b"00000101000000Z")


def test_a_cached_certificate_with_an_unrepresentable_date_is_a_miss(unit):
    """A parseable DER VCEK or PEM chain whose validity cannot be read is a miss
    (refetched), not an exception on every later connection."""
    from amd_kds_support import _certificate
    from cryptography import x509

    far = datetime(9999, 1, 1, tzinfo=timezone.utc)
    vcek = _unrepresentable_date(AmdChain(vcek_not_after=far).vcek_der)
    ask = _certificate(
        "SEV-Genoa", unit.chain.ask_key, "ARK-Genoa", unit.chain.ark_key, ca=True,
        not_before=datetime.now(timezone.utc) - timedelta(days=1), not_after=far,
    )
    ask_der = _unrepresentable_date(ask.public_bytes(serialization.Encoding.DER))
    pem = (
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(ask_der)
        + b"-----END CERTIFICATE-----\n"
        + unit.chain.ark.public_bytes(serialization.Encoding.PEM)
    )
    assert len(x509.load_pem_x509_certificates(pem)) == 2
    x509.load_der_x509_certificate(vcek)
    assert unit.amd_kds.usable("vcek", vcek) is False
    assert unit.amd_kds.usable("chain", pem) is False
    _seed(unit.home, unit.vcek_url, ".der", vcek)
    _seed(unit.home, unit.chain_url, ".pem", pem)
    assert unit.run().valid is True
    ((only),) = unit.seen
    assert only[:3] == (unit.chain.vcek_der, unit.chain.chain_pem, True)
    assert unit.kds.gets["vcek"] == 1 and unit.kds.gets["cert_chain"] == 1
    assert _entry(unit.home, unit.vcek_url, ".der").read_bytes() == unit.chain.vcek_der
    assert _entry(unit.home, unit.chain_url, ".pem").read_bytes() == unit.chain.chain_pem


def test_the_disk_write_is_atomic_and_private_under_a_permissive_umask(unit):
    old = os.umask(0o000)
    try:
        assert unit.run().valid is True
    finally:
        os.umask(old)
    directory = _cache_dir(unit.home)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    names = sorted(path.name for path in directory.iterdir())
    assert not any(name.endswith(".tmp") for name in names) and len(names) == 2
    assert {stat.S_IMODE(path.stat().st_mode) for path in directory.iterdir()} == {0o600}


def test_a_failing_disk_never_fails_the_verification(unit, monkeypatch):
    (unit.home / ".chutes").write_text("not a directory")
    assert unit.run().valid is True
    assert unit.run().valid is True  # the process memory still saves the fetch
    assert unit.kds.gets["vcek"] == 1


# --- pass-through: GCP's inline chain, explicit certificates, TDX --------------------------------


def _ghcb_table(chain) -> bytes:
    certificates = [
        certificate.public_bytes(serialization.Encoding.DER)
        for certificate in (chain.vcek, chain.ask, chain.ark)
    ]
    header = 24 * (len(certificates) + 1)
    table, body, offset = b"", b"", header
    for index, der in enumerate(certificates):
        table += bytes([index + 1]) * 16 + offset.to_bytes(4, "little") + len(der).to_bytes(4, "little")
        body += der
        offset += len(der)
    return table + b"\x00" * 24 + body


@pytest.mark.parametrize("given", ["cert_chain", "explicit"])
def test_an_inline_or_explicit_chain_passes_through_unchanged(attest, monkeypatch, given):
    amd_kds, snp_verify = _amd_kds(), _snp_verify()
    chain = AmdChain()
    chain.pin(monkeypatch, snp_verify)
    report = _parsed(chain)
    kwargs = (
        {"cert_chain": _ghcb_table(chain)}
        if given == "cert_chain"
        else {"vcek_der": chain.vcek_der, "ca_pem": chain.chain_pem}
    )
    kds = Kds(chain).install(monkeypatch)
    unwrapped = asyncio.run(
        snp_verify.verify_snp_report(report, model="Genoa", timeout=5, **kwargs)
    )
    unwrapped_urls = list(kds.urls)
    snp_verify._CRL_CACHE.clear()
    kds.urls.clear()
    calls = []

    async def original(*args, **kw):
        calls.append((args, kw))
        return await snp_verify.verify_snp_report(*args, **kw)

    wrapped = asyncio.run(
        amd_kds.wrapper(functools.wraps(snp_verify.verify_snp_report)(original), snp_verify)(
            report, model="Genoa", timeout=5, **kwargs
        )
    )
    # The verdicts agree field for field except the kept collateral (when chutes-attest keeps
    # it): its CRL is this fake KDS's, signed afresh on every fetch, so only the chain's
    # certificates are compared there.
    assert unwrapped.valid is True
    assert _without_collateral(wrapped) == _without_collateral(unwrapped)
    assert set(wrapped.collateral or {}) == set(unwrapped.collateral or {})
    assert _collateral_chain(wrapped) == _collateral_chain(unwrapped)
    assert calls == [((report,), {"model": "Genoa", "timeout": 5, **kwargs})]
    # Only the library's own CRL fetch, exactly as without the wrapper.
    assert kds.urls == unwrapped_urls == [f"{KDS}/vcek/v1/Genoa/crl"]
    assert amd_kds._MEMORY == {}


@pytest.mark.parametrize("tee", ["sev-snp", "tdx"])
def test_gcp_snp_and_tdx_connections_are_byte_identical_with_the_reuse(
    monkeypatch, tmp_path, attest, tee
):
    from chutes.entrypoint import amd_kds

    site = Site(monkeypatch, tmp_path, attest, tee=tee)
    kds = Kds(AmdChain()).install(monkeypatch)
    with_reuse = site.run("connect")
    site.captures.clear()
    with monkeypatch.context() as patch:
        patch.setattr(amd_kds, "reuse", contextlib.nullcontext)
        without = site.run("connect")
    assert with_reuse.exit_code == without.exit_code == 0, with_reuse.output
    assert with_reuse.output == without.output
    assert kds.total() == 0


def test_gcp_s_real_hardware_checks_reach_the_wrapper_with_its_inline_chain(attest, monkeypatch):
    """The real chutes-attest ``hardware_checks`` on a GCP SEV-SNP bundle (the inline
    GHCB chain, the GCP manifest's Milan pin) calls the stand-in, which passes the chain straight
    through (no cache, no KDS fetch): rows and roots equal those without the reuse."""
    from runtime_statement_support import MANIFEST

    from chutes.entrypoint import amd_kds

    snp_verify = _snp_verify()
    chain = AmdChain(model="Milan")
    chain.pin(monkeypatch, snp_verify)
    kds = Kds(chain).install(monkeypatch)
    nonce, spki = "ab" * 32, "cd" * 32
    report = snp_report(
        chain,
        report_data=bytes.fromhex(nonce + spki),
        measurement=bytes.fromhex(MANIFEST["snp"]["measurement"]),
        policy=MANIFEST["snp"]["policy"],
    )
    table = _ghcb_table(chain)
    bundle = SimpleNamespace(
        tee_type="sev-snp",
        provider="gcp",
        quote=base64.b64encode(report).decode("ascii"),
        snp_cert_chain=base64.b64encode(table).decode("ascii"),
        vtpm_quote=None,
        event_log=None,
        statement=SimpleNamespace(
            binding=SimpleNamespace(report_data_nonce=nonce),
            keys=SimpleNamespace(agent_spki_sha256=spki),
        ),
    )
    manifest = attest.manifest.MeasurementManifest.model_validate(MANIFEST)

    def rows():
        snp_verify._CRL_CACHE.clear()
        checks, roots, _ = asyncio.run(
            attest.runtime_verifier.hardware_checks(bundle, manifest, timeout=5)
        )
        return checks, roots

    without = rows()
    real_wrapper, calls = amd_kds.wrapper, []

    def spying(original, module):
        stand_in = real_wrapper(original, module)

        @functools.wraps(stand_in)
        async def recorded(*args, **kwargs):
            calls.append(kwargs)
            return await stand_in(*args, **kwargs)

        return recorded

    def never(*args, **kwargs):
        raise AssertionError("an inline chain never reaches the cache or KDS")

    monkeypatch.setattr(amd_kds, "wrapper", spying)
    monkeypatch.setattr(amd_kds, "_lookup", never)
    monkeypatch.setattr(amd_kds, "_fetch", never)
    with amd_kds.reuse():
        with_reuse = rows()
    assert with_reuse == without
    checks, roots = without
    (signature,) = [check for check in checks if check.name == "hardware_signature"]
    assert signature.passed is True and roots["amd"] == "verified"
    ((kwargs),) = calls
    assert kwargs["model"] == "Milan" and kwargs["cert_chain"] == table
    assert kds.urls == [f"{KDS}/vcek/v1/Milan/crl"] * 2
    assert amd_kds._MEMORY == {}


# --- the substitution ------------------------------------------------------------------------


def test_the_substitution_is_installed_for_both_names_and_restored(bm):
    outcome = bm.run("connect")
    assert outcome.exit_code == 0, outcome.output
    ((verifier_name, snp_name),) = bm.substituted
    assert verifier_name is snp_name and verifier_name is not bm.original
    assert getattr(verifier_name, "_chutes_amd_kds_wrapper", False) is True
    assert bm.restored()


def test_the_substitution_is_restored_after_a_failing_connect(bm):
    bm.kds.vcek = _tampered(bm.chain.vcek_der)
    outcome = bm.run("connect")
    assert outcome.exit_code == 10, outcome.output
    ((verifier_name, snp_name),) = bm.substituted
    assert getattr(verifier_name, "_chutes_amd_kds_wrapper", False) is True
    assert snp_name is verifier_name
    assert bm.restored()


def test_the_substitution_is_restored_after_an_exception(attest):
    from chutes_attest import snp_verify, verifier

    amd_kds, original = _amd_kds(), snp_verify.verify_snp_report
    with pytest.raises(RuntimeError, match="boom"), amd_kds.reuse():
        assert snp_verify.verify_snp_report is verifier.verify_snp_report is not original
        raise RuntimeError("boom")
    assert snp_verify.verify_snp_report is verifier.verify_snp_report is original
    with amd_kds.reuse():  # the lock was released
        pass


@pytest.mark.parametrize("name", ["verifier", "snp_verify"])
def test_a_replaced_verify_snp_report_is_refused_before_verification(bm, monkeypatch, name):
    async def other(*args, **kwargs):
        raise AssertionError("never called")

    module = bm.attest.verifier if name == "verifier" else bm.snp_verify
    monkeypatch.setattr(module, "verify_snp_report", other)
    outcome = bm.run("connect")
    assert outcome.exit_code == 1, outcome.output
    assert REFUSED in " ".join(outcome.output.split())
    assert bm.site.calls == [] and bm.kds.total() == 0 and bm.site.key_pushes() == []
    assert module.verify_snp_report is other


def test_a_second_scope_and_a_stand_in_are_refused(attest):
    from chutes_attest import snp_verify, verifier

    amd_kds = _amd_kds()
    refused = pytest.raises(amd_kds.KdsReuseRefused, match="another AMD KDS")
    with amd_kds.reuse(), refused, amd_kds.reuse():
        pass
    stand_in = amd_kds.wrapper(snp_verify.verify_snp_report, snp_verify)
    for module in (snp_verify, verifier):
        saved = module.verify_snp_report
        module.verify_snp_report = stand_in
        try:
            refused = pytest.raises(amd_kds.KdsReuseRefused, match="not the library's own")
            with refused, amd_kds.reuse():
                pass
        finally:
            module.verify_snp_report = saved


def test_without_chutes_attest_the_scope_does_nothing(monkeypatch):
    amd_kds = _amd_kds()
    for name in [name for name in sys.modules if name.split(".")[0] == "chutes_attest"]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "chutes_attest", None)
    with amd_kds.reuse():
        pass


def test_every_connection_command_verifies_inside_the_scope(attest, monkeypatch):
    """``_verify_or_exit`` (connect, ssh, vm connect|ssh; manifest and receipt modes; profile or
    not) is the scoped function: a native receipt-mode verification runs under the wrapper."""
    from chutes_attest import snp_verify, verifier

    from chutes.entrypoint import confidential as c
    from chutes.entrypoint import receipt_verification

    assert c._verify_or_exit.__wrapped__.__name__ == "_verify_or_exit"
    seen = []

    def verify_with_receipt(*args, **kwargs):
        seen.append(verifier.verify_snp_report is snp_verify.verify_snp_report)
        seen.append(getattr(snp_verify.verify_snp_report, "_chutes_amd_kds_wrapper", False))
        return SimpleNamespace(passed=True, checks=[], gpu_placement_binding=None)

    monkeypatch.setattr(receipt_verification, "verify_with_receipt", verify_with_receipt)
    original = snp_verify.verify_snp_report
    c._verify_or_exit("203.0.113.9", 8443, None, None, False, 5, require_receipt=True)
    assert seen == [True, True]
    assert snp_verify.verify_snp_report is verifier.verify_snp_report is original


def test_a_refused_scope_exits_2_with_inert_text(attest, monkeypatch, capsys):
    from chutes_attest import verifier

    from chutes.entrypoint import confidential as c

    async def other(*args, **kwargs):
        raise AssertionError("never called")

    monkeypatch.setattr(verifier, "verify_snp_report", other)
    with pytest.raises(typer.Exit) as exited:
        c._verify_or_exit("203.0.113.9", 8443, None, None, False, 5, require_receipt=True)
    assert exited.value.exit_code == 1
    assert REFUSED in " ".join(capsys.readouterr().err.split())


def test_the_vcek_url_is_the_library_s_and_names_chip_and_tcb(unit):
    report = _parsed(unit.chain)
    assert unit.snp_verify._build_vcek_url(report, "Genoa") == unit.vcek_url
    assert CHIP_ID.hex() in unit.vcek_url and "ucodeSPL=72" in unit.vcek_url
    assert catalog_manifest(4)  # the bare-metal manifest these reports satisfy


# --- AMD Turin (chutes-attest 0.4.0, SNP policy module 2) ---


@pytest.fixture
def turin(attest, monkeypatch, tmp_path):
    return Unit(monkeypatch, tmp_path, model="Turin")


def test_chutes_attest_pins_the_turin_root_the_wrapper_requires(attest):
    """The wrapper reuses only a model chutes-attest pins: 0.4.0 pins Turin's KDS ARK."""
    from amd_kds_support import TURIN

    assert _snp_verify().ARK_PUBKEY_SHA384[TURIN] == (
        "3475f08a9727f8ac9a1deaea5f2a2097aa59d64d05c2a678c229c873e6359d3a"
        "6926287a2a22cd5f88a385e333a2fcc5"
    )


def test_a_turin_vcek_url_names_the_psn_and_fmc_spl_first(turin):
    from amd_kds_support import TURIN_PSN

    report = _parsed(turin.chain)
    assert turin.snp_verify._build_vcek_url(report, "Turin") == turin.vcek_url == (
        f"{KDS}/vcek/v1/Turin/{TURIN_PSN.hex()}"
        "?fmcSPL=01&blSPL=09&teeSPL=02&snpSPL=05&ucodeSPL=81"
    )
    # The 8-byte hwID only: never the 64-byte CHIP_ID field.
    assert report.chip_id.lower() not in turin.vcek_url


def test_a_turin_chip_is_fetched_once_and_reused_from_memory_and_disk(turin):
    first = turin.run()
    assert first.valid is True, first.errors
    assert first.matched_model == "Turin" and first.vcek_product_name == "Turin"
    assert turin.kds.urls[:2] == [turin.vcek_url, turin.chain_url]
    assert turin.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    assert _entry(turin.home, turin.vcek_url, ".der").read_bytes() == turin.chain.vcek_der
    assert _entry(turin.home, turin.chain_url, ".pem").read_bytes() == turin.chain.chain_pem
    # The same process: memory; a new process: the disk. Only the library's own CRL fetch.
    assert turin.run().valid is True
    _new_process()
    assert turin.run().valid is True
    assert turin.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 2, "other": 0}


def test_a_cached_turin_vcek_of_another_fmc_spl_is_refused_without_a_kds_call(turin):
    """The fmcSPL binding holds on cached bytes: a VCEK of this chip's key at another fmc,
    chaining to the pinned root, fails the library's TCB binding; nothing is fetched."""
    other = AmdChain(model="Turin", ark=turin.chain, tcb={**turin.chain.tcb, "fmc": 2},
                     vcek_key=turin.chain.vcek_key)
    _seed(turin.home, turin.vcek_url, ".der", other.vcek_der)
    _seed(turin.home, turin.chain_url, ".pem", other.chain_pem)
    result = turin.run()
    assert (result.valid, result.errors) == (
        False, ["reported_tcb fmc=1 does not match VCEK cert (2)"]
    )
    assert _no_certificate_fetch(turin)


# --- AMD Siena (chutes-attest 0.5.0; AMD KDS serves Siena as Genoa) ---


@pytest.fixture
def siena(attest, monkeypatch, tmp_path):
    return Unit(monkeypatch, tmp_path, model="Siena")


def test_a_siena_chip_is_fetched_once_from_the_genoa_kds_product(siena):
    from amd_kds_support import SIENA_CPUID

    assert siena.snp_verify.kds_product_name("Siena") == "Genoa"
    assert siena.vcek_url == (
        f"{KDS}/vcek/v1/Genoa/{CHIP_ID.hex()}?blSPL=09&teeSPL=00&snpSPL=23&ucodeSPL=72"
    )
    assert siena.chain_url == f"{KDS}/vcek/v1/Genoa/cert_chain"
    report = _parsed(siena.chain)
    assert (report.fields.cpuid_fam_id, report.fields.cpuid_mod_id) == SIENA_CPUID[:2]
    assert siena.snp_verify._build_vcek_url(report, "Siena") == siena.vcek_url
    first = siena.run()
    assert first.valid is True, first.errors
    assert first.matched_model == "Siena" and first.vcek_product_name == "Genoa"
    assert siena.kds.urls == [siena.vcek_url, siena.chain_url, f"{KDS}/vcek/v1/Genoa/crl"]
    assert siena.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    # The same process reuses both from memory (and the library its CRL); a new process the disk.
    assert siena.run().valid is True
    _new_process()
    assert siena.run().valid is True
    assert siena.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 2, "other": 0}


def test_the_synthetic_reports_cpuid_names_their_model(turin, attest):
    """chutes-attest's CPUID gate, which runs before any KDS request on the instance and hardware
    paths, reads the synthetic Turin report as Turin and the synthetic Genoa report as Genoa."""
    names = attest.verifier.snp_report_names_model
    turin_report, genoa_report = _parsed(turin.chain), _parsed(AmdChain())
    assert names(turin_report, "Turin") is True and names(turin_report, "Genoa") is False
    assert names(genoa_report, "Genoa") is True and names(genoa_report, "Turin") is False
