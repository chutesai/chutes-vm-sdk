"""The AMD KDS reuse (``chutes.entrypoint.amd_kds``) on AMD's real Genoa certificates and CRL
(``fixtures/genoa-kds/``, fetched 2026-10-18), with time frozen at ``NOW`` and a mock KDS that
counts every GET; the ARK is checked against chutes-attest's real Genoa pin.
"""

from __future__ import annotations

import asyncio
import hashlib
import stat
import warnings
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from amd_kds_support import Kds
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from runtime_statement_support import attest_fixture  # noqa: F401 - a fixture

FIXTURES = Path(__file__).with_name("fixtures")
DIGESTS = {
    "vcek.der": "a87332ad4e4ddaa19e0710b5ffba5df810d6e605fcbd5e163d659664ad4a96c9",
    "cert_chain.pem": "e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3",
    "crl.der": "f242adeb201bd20fc6bf2cd5b77646619ac4a55983e53bbe34a29ae58ba0cc16",
}
REPORT_SHA256 = "1cbe337f22bad888c72c9f4eb59b6920f2b313fe69af2e27bc7a09f2ce17b4c5"
KDS = "https://kdsintf.amd.com"
CHIP_ID = (
    "97696108a73e21a9a7de6ffa3b3ac2ccd5bad7059d4280a93fa00ed8998272e5"
    "e5737bd3287723f48be3624a97658566c644b33cae9df4df745b324b859cb126"
)
VCEK_URL = f"{KDS}/vcek/v1/Genoa/{CHIP_ID}?blSPL=09&teeSPL=00&snpSPL=23&ucodeSPL=72"
CHAIN_URL = f"{KDS}/vcek/v1/Genoa/cert_chain"
NOW = datetime(2026, 10, 18, 13, 0, 0, tzinfo=timezone.utc)
RSASSA_PSS = x509.ObjectIdentifier("1.2.840.113549.1.1.10")


def _fixture(name) -> bytes:
    raw = (FIXTURES / "genoa-kds" / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == DIGESTS[name], f"{name} is not AMD's answer"
    return raw


def _genuine_report_bytes() -> bytes:
    raw = (FIXTURES / "genoa-kds" / "report.bin").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == REPORT_SHA256, "not the kept genuine report"
    return raw


class _Frozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz is not None else NOW.replace(tzinfo=None)


def _amd_kds():
    from chutes.entrypoint import amd_kds

    return amd_kds


class Real:
    """The real AMD bytes behind a mock KDS, time frozen, a temporary home; ``report`` is the
    genuine report parsed by chutes-attest."""

    def __init__(self, monkeypatch, tmp_path):
        from chutes_attest import snp_verify, verifier
        from chutes_attest.snp_quote import parse_snp_report

        self.amd_kds, self.snp_verify, self.verifier = _amd_kds(), snp_verify, verifier
        self.vcek, self.chain = _fixture("vcek.der"), _fixture("cert_chain.pem")
        self.crl = _fixture("crl.der")
        self.home = tmp_path / "home"
        self.home.mkdir()
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: self.home))
        monkeypatch.setattr(snp_verify, "datetime", _Frozen)
        monkeypatch.setattr(self.amd_kds, "datetime", _Frozen)
        self.amd_kds._MEMORY.clear()
        snp_verify._CRL_CACHE.clear()
        served = SimpleNamespace(
            model="Genoa", vcek_der=self.vcek, chain_pem=self.chain, crl_der=lambda revoked: self.crl
        )
        self.kds = Kds(served).install(monkeypatch)
        self.report = parse_snp_report(_genuine_report_bytes())

    def entry(self, url, suffix) -> Path:
        name = hashlib.sha256(url.encode()).hexdigest() + suffix
        return self.home / ".chutes" / "cache" / "amd-kds" / name

    def new_process(self):
        self.amd_kds._MEMORY.clear()
        self.snp_verify._CRL_CACHE.clear()

    def connect(self):
        """One connection's two verifications inside the reuse: the instance verification
        (chutes-attest ``verifier``'s call: its name and arguments) and the hardware row's
        (``runtime_verifier.hardware_checks``, ``snp_verify``'s name)."""

        async def both():
            instance = await self.verifier.verify_snp_report(
                self.report, model="Genoa", timeout=5, cert_chain=None, crl_outage_grace_seconds=0
            )
            hardware = await self.snp_verify.verify_snp_report(
                self.report, model="Genoa", timeout=5, cert_chain=None
            )
            return instance, hardware

        with self.amd_kds.reuse():
            return asyncio.run(both())


@pytest.fixture
def real(attest, monkeypatch, tmp_path):
    real = Real(monkeypatch, tmp_path)
    yield real
    real.amd_kds._MEMORY.clear()


def _passed(result) -> bool:
    return (
        result.valid is True
        and result.errors == []
        and result.matched_model == "Genoa"
        and result.revocation_status == {"amd_vcek": "good"}
    )


def test_the_fixtures_are_amd_s_answers_for_the_genuine_chip(real):
    """AMD's real shape (RSA-PSS, serial 0), the chain to chutes-attest's real Genoa
    root, and the URL the library builds from the genuine report."""
    with warnings.catch_warnings():
        # cryptography parses the serial lazily and warns that 0 is not positive.
        warnings.simplefilter("ignore")
        vcek = x509.load_der_x509_certificate(real.vcek)
        assert vcek.serial_number == 0
    ask, ark = x509.load_pem_x509_certificates(real.chain)
    assert vcek.signature_algorithm_oid == RSASSA_PSS == ask.signature_algorithm_oid
    assert isinstance(vcek.public_key(), ec.EllipticCurvePublicKey)
    assert "SEV-VCEK" in vcek.subject.rfc4514_string()
    assert "SEV-Genoa" in ask.subject.rfc4514_string() and "ARK-Genoa" in ark.subject.rfc4514_string()
    assert real.snp_verify._spki_sha384(ark) == real.snp_verify.ARK_PUBKEY_SHA384["Genoa"]
    assert real.snp_verify._build_vcek_url(real.report, "Genoa") == VCEK_URL
    assert real.report.chip_id.lower() == CHIP_ID


def test_usable_accepts_the_real_vcek_and_chain(real):
    # Even with every warning an error: the serial-0 deprecation warning is not a miss.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert real.amd_kds.usable("vcek", real.vcek) is True
        assert real.amd_kds.usable("chain", real.chain) is True
    # The kinds are not interchangeable.
    assert real.amd_kds.usable("vcek", real.chain) is False
    assert real.amd_kds.usable("chain", real.vcek) is False


def test_the_disk_round_trip_keeps_the_real_bytes(real):
    amd_kds = real.amd_kds
    amd_kds._write_disk(VCEK_URL, "vcek", real.vcek)
    amd_kds._write_disk(CHAIN_URL, "chain", real.chain)
    vcek_entry, chain_entry = real.entry(VCEK_URL, ".der"), real.entry(CHAIN_URL, ".pem")
    assert vcek_entry.read_bytes() == real.vcek and chain_entry.read_bytes() == real.chain
    assert stat.S_IMODE(vcek_entry.parent.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in (vcek_entry, chain_entry)} == {0o600}
    assert amd_kds._read_disk(VCEK_URL, "vcek") == real.vcek
    assert amd_kds._read_disk(CHAIN_URL, "chain") == real.chain
    assert amd_kds._MEMORY == {}
    assert amd_kds._lookup(VCEK_URL, "vcek") == real.vcek
    assert amd_kds._lookup(CHAIN_URL, "chain") == real.chain


def test_the_genuine_report_verifies_through_the_wrapper_once_per_connection(real):
    instance, hardware = real.connect()
    assert _passed(instance), instance.errors
    assert _passed(hardware), hardware.errors
    assert real.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    assert real.kds.urls[:2] == [VCEK_URL, CHAIN_URL]
    assert real.entry(VCEK_URL, ".der").read_bytes() == real.vcek
    assert real.entry(CHAIN_URL, ".pem").read_bytes() == real.chain
    assert real.amd_kds._MEMORY == {VCEK_URL: real.vcek, CHAIN_URL: real.chain}
    # Restored after the connection.
    assert real.verifier.verify_snp_report is real.snp_verify.verify_snp_report
    assert not hasattr(real.snp_verify.verify_snp_report, "_chutes_amd_kds_wrapper")


def test_a_second_process_verifies_the_genuine_report_from_the_warm_disk_cache(real):
    assert all(_passed(result) for result in real.connect())
    real.new_process()
    real.kds.gets = dict.fromkeys(real.kds.gets, 0)
    instance, hardware = real.connect()
    assert _passed(instance) and _passed(hardware), (instance.errors, hardware.errors)
    # Only chutes-attest's own CRL fetch (its process cache was empty).
    assert real.kds.gets == {"vcek": 0, "cert_chain": 0, "crl": 1, "other": 0}


def test_the_wrapper_s_verdict_equals_the_library_s_own_kds_fetch(real):
    """The library's unwrapped function fetching the same bytes itself gives the same verdict."""
    library = asyncio.run(
        real.snp_verify.verify_snp_report(real.report, model="Genoa", timeout=5)
    )
    assert _passed(library), library.errors
    assert real.kds.gets == {"vcek": 1, "cert_chain": 1, "crl": 1, "other": 0}
    real.new_process()
    _, wrapped = real.connect()
    assert (wrapped.valid, wrapped.errors, wrapped.matched_model, wrapped.vcek_product_name) == (
        library.valid, library.errors, library.matched_model, library.vcek_product_name
    )


# --- AMD Turin: a real capture the library refuses; the reuse gives the library's refusal ---
TURIN_DIGESTS = {
    "report.bin": "b253c74fd42ffc926a050b751fd7d82d59f48a0b91084deb0c8c8fa3d996493e",
    "vcek.der": "a8eb99a40ccaa37f42d26948617bcff63029daa3dfcffbc4294994f609c26882",
    "cert_chain.pem": "cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85",
}
TURIN_PSN = "cf25552284018606"
TURIN_VCEK_URL = (
    f"{KDS}/vcek/v1/Turin/{TURIN_PSN}?fmcSPL=00&blSPL=00&teeSPL=00&snpSPL=01&ucodeSPL=00"
)
TURIN_CHAIN_URL = f"{KDS}/vcek/v1/Turin/cert_chain"
TURIN_NOW = datetime(2026, 11, 2, 20, 0, 0, tzinfo=timezone.utc)
TURIN_NOT_SIGNED = "VCEK did not sign this report (report signature invalid)"


def _turin_fixture(name) -> bytes:
    raw = (FIXTURES / "turin-kds" / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == TURIN_DIGESTS[name], f"{name} is not the capture"
    return raw


class _TurinFrozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return TURIN_NOW if tz is not None else TURIN_NOW.replace(tzinfo=None)


@pytest.fixture
def turin_real(attest, monkeypatch, tmp_path):
    """The Turin capture behind a mock KDS (no CRL is ever reached), time frozen inside the
    VCEK's validity, a temporary home, and chutes-attest's version gate lifted to admit the
    version-4 report (as chutes-attest's own tests of this capture do)."""
    from chutes_attest import snp_quote, snp_verify, verifier

    amd_kds = _amd_kds()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(snp_verify, "datetime", _TurinFrozen)
    monkeypatch.setattr(amd_kds, "datetime", _TurinFrozen)
    amd_kds._MEMORY.clear()
    snp_verify._CRL_CACHE.clear()
    vcek, chain = _turin_fixture("vcek.der"), _turin_fixture("cert_chain.pem")
    # No CRL is kept: the refusal precedes revocation (the tests assert no CRL request).
    served = SimpleNamespace(model="Turin", vcek_der=vcek, chain_pem=chain, crl_der=lambda revoked: b"")
    kds = Kds(served).install(monkeypatch)
    raw = _turin_fixture("report.bin")
    refusal = None
    try:
        snp_quote.parse_snp_report(raw)
    except Exception as exc:  # noqa: BLE001 - the parse gate's refusal, asserted by the tests
        refusal = str(exc)
    monkeypatch.setattr(snp_quote, "SUPPORTED_REPORT_VERSIONS", frozenset({2, 3, 4, 5}))
    yield SimpleNamespace(
        amd_kds=amd_kds, snp_verify=snp_verify, verifier=verifier, kds=kds, home=home,
        vcek=vcek, chain=chain, report=snp_quote.parse_snp_report(raw), refusal=refusal,
    )
    amd_kds._MEMORY.clear()


def _turin_entry(home, url, suffix) -> Path:
    return home / ".chutes" / "cache" / "amd-kds" / (hashlib.sha256(url.encode()).hexdigest() + suffix)


def test_the_turin_capture_is_refused_at_parse_and_names_turin_by_cpuid(turin_real):
    assert turin_real.refusal == "Unsupported SNP report version 4 (accepted versions: [2, 3, 5])"
    assert turin_real.verifier.snp_report_names_model(turin_real.report, "Turin") is True
    assert turin_real.verifier.snp_report_names_model(turin_real.report, "Genoa") is False


def test_the_turin_fixtures_chain_to_chutes_attest_s_real_turin_root(turin_real):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        vcek = x509.load_der_x509_certificate(turin_real.vcek)
        assert vcek.serial_number == 0
    ask, ark = x509.load_pem_x509_certificates(turin_real.chain)
    assert vcek.signature_algorithm_oid == RSASSA_PSS == ask.signature_algorithm_oid
    assert "SEV-Turin" in ask.subject.rfc4514_string() and "ARK-Turin" in ark.subject.rfc4514_string()
    assert turin_real.snp_verify._spki_sha384(ark) == turin_real.snp_verify.ARK_PUBKEY_SHA384["Turin"]
    # The library's KDS request: the 8-byte PSN and the REPORTED_TCB SPLs, fmcSPL first.
    assert turin_real.snp_verify._build_vcek_url(turin_real.report, "Turin") == TURIN_VCEK_URL
    assert turin_real.report.chip_id.lower() == TURIN_PSN + "0" * 112
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert turin_real.amd_kds.usable("vcek", turin_real.vcek) is True
        assert turin_real.amd_kds.usable("chain", turin_real.chain) is True


def test_the_wrapper_requests_the_library_s_turin_urls_and_gives_its_refusal(turin_real):
    library = asyncio.run(
        turin_real.snp_verify.verify_snp_report(turin_real.report, model="Turin", timeout=5)
    )
    assert turin_real.kds.urls == [TURIN_VCEK_URL, TURIN_CHAIN_URL]
    turin_real.kds.urls.clear()
    with turin_real.amd_kds.reuse():
        wrapped = asyncio.run(
            turin_real.verifier.verify_snp_report(
                turin_real.report, model="Turin", timeout=5, cert_chain=None,
                crl_outage_grace_seconds=0,
            )
        )
    assert turin_real.kds.urls == [TURIN_VCEK_URL, TURIN_CHAIN_URL]
    assert turin_real.kds.gets["crl"] == 0
    for result in (library, wrapped):
        assert (result.valid, result.errors) == (False, [TURIN_NOT_SIGNED])
        assert (result.matched_model, result.vcek_product_name) == ("Turin", "Turin")
    # A refusal keeps nothing.
    assert turin_real.amd_kds._MEMORY == {}
    assert not _turin_entry(turin_real.home, TURIN_VCEK_URL, ".der").exists()
    assert not _turin_entry(turin_real.home, TURIN_CHAIN_URL, ".pem").exists()
