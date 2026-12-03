"""Synthetic AMD SEV-SNP material and a mock AMD KDS for the KDS reuse tests (no network):
:class:`AmdChain` (a synthetic ARK, ASK, VCEK and CRL, pinned as the model's root in
chutes-attest), :func:`snp_report` (a VCEK-signed report) and :class:`Kds` (a mock KDS that counts
every GET by kind).
"""

from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timedelta, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

REAL_ASYNC_CLIENT = httpx.AsyncClient
KDS = "https://kdsintf.amd.com"
MODEL = "Genoa"
TCB = {"bootloader": 9, "tee": 0, "snp": 23, "microcode": 72}
CHIP_ID = bytes(range(64))
PRODUCT_NAME_OID = x509.ObjectIdentifier("1.3.6.1.4.1.3704.1.2")
TCB_OIDS = {
    "bootloader": "1.3.6.1.4.1.3704.1.3.1",
    "tee": "1.3.6.1.4.1.3704.1.3.2",
    "snp": "1.3.6.1.4.1.3704.1.3.3",
    "microcode": "1.3.6.1.4.1.3704.1.3.8",
}
# AMD Turin (family 1Ah), as chutes-attest and the Chutes validator read it: the
# fmcSPL VCEK extension (AMD 57230 Table 11), TCB_VERSION bytes fmc 0, bootloader 1, tee 2, snp 3,
# microcode 7 (AMD 56860 Table 4), the KDS VCEK URL's 8-byte hwID (the PSN, CHIP_ID's first 8
# bytes) with fmcSPL first (57230 Table 13), and CPUID family 1Ah, model 02h (57230 Table 4).
TURIN = "Turin"
TURIN_TCB = {"fmc": 1, "bootloader": 9, "tee": 2, "snp": 5, "microcode": 81}
TURIN_PSN = hashlib.sha256(b"chutes sdk synthetic turin psn").digest()[:8]
TURIN_CHIP_ID = TURIN_PSN + bytes(56)
FMC_SPL_OID = "1.3.6.1.4.1.3704.1.3.9"
# AMD Siena (EPYC 8004, family 19h models A0h-AFh), as chutes-attest and the Chutes validator
# read it: the family-19h layout and 64-byte CHIP_ID, CPUID 19h/A0h stepping 2,
# and the Genoa KDS product (its VCEK, chain and CRL are Genoa's: AMD KDS serves Siena as Genoa).
SIENA = "Siena"
SIENA_CPUID = (0x19, 0xA0, 0x02)
KDS_PRODUCTS = {SIENA: MODEL}
# Every other model (Genoa, Milan) uses the family-19h layout, a Genoa part's CPUID and the
# 64-byte CHIP_ID with four SPLs.
FAMILY_19H_LAYOUT = {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7}
TURIN_LAYOUT = {"fmc": 0, "bootloader": 1, "tee": 2, "snp": 3, "microcode": 7}
GENOA_CPUID = (0x19, 0x11, 0x01)
TURIN_CPUID = (0x1A, 0x02, 0x01)
# The KDS VCEK query: (parameter, TCB component), in AMD's order.
FAMILY_19H_QUERY = (
    ("blSPL", "bootloader"), ("teeSPL", "tee"), ("snpSPL", "snp"), ("ucodeSPL", "microcode"),
)
TURIN_QUERY = (("fmcSPL", "fmc"), *FAMILY_19H_QUERY)


def tcb_oids(model) -> dict:
    """The VCEK's TCB SPL extensions for ``model``: Turin's add fmcSPL."""
    return {"fmc": FMC_SPL_OID, **TCB_OIDS} if model == TURIN else dict(TCB_OIDS)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject, key, issuer, issuer_key, *, ca, not_before, not_after, extensions=()):
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(issuer_key, hashes.SHA384())


def tcb_value(tcb, model=MODEL) -> int:
    """TCB_VERSION in ``model``'s layout (Milan/Genoa: bootloader byte 0, TEE byte 1, SNP byte 6,
    microcode byte 7; Turin: fmc byte 0, bootloader 1, TEE 2, SNP 3, microcode 7)."""
    layout = TURIN_LAYOUT if model == TURIN else FAMILY_19H_LAYOUT
    return sum(tcb[part] << 8 * byte for part, byte in layout.items())


class AmdChain:
    """A synthetic AMD chain for ``model``: ARK -> ASK -> VCEK (``tcb``, ``product``,
    ``vcek_not_after`` and ``vcek_key`` shape the VCEK; ``ark`` reuses another chain's ARK)."""

    def __init__(
        self, *, model=MODEL, tcb=None, vcek_not_after=None, product=None, ark=None,
        vcek_key=None,
    ):
        now = datetime.now(timezone.utc)
        start, end = now - timedelta(days=1), now + timedelta(days=3650)
        self.model = model
        self.kds_product = KDS_PRODUCTS.get(model, model)
        self.tcb = dict(tcb or (TURIN_TCB if model == TURIN else TCB))
        issuer = self.kds_product
        if ark is None:
            self.ark_key = ec.generate_private_key(ec.SECP384R1())
            self.ark = _certificate(
                f"ARK-{issuer}", self.ark_key, f"ARK-{issuer}", self.ark_key,
                ca=True, not_before=start, not_after=end,
            )
        else:
            self.ark_key, self.ark = ark.ark_key, ark.ark
        self.ask_key = ec.generate_private_key(ec.SECP384R1())
        self.ask = _certificate(
            f"SEV-{issuer}", self.ask_key, f"ARK-{issuer}", self.ark_key,
            ca=True, not_before=start, not_after=end,
        )
        self.vcek_key = vcek_key or ec.generate_private_key(ec.SECP384R1())
        name = (product or self.kds_product).encode("ascii")
        extensions = [
            x509.UnrecognizedExtension(PRODUCT_NAME_OID, b"\x16" + bytes([len(name)]) + name),
            *(
                x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(oid), b"\x02\x01" + bytes([self.tcb[part]])
                )
                for part, oid in tcb_oids(model).items()
            ),
        ]
        self.vcek = _certificate(
            "SEV-VCEK", self.vcek_key, f"SEV-{issuer}", self.ask_key,
            ca=False,
            not_before=start if vcek_not_after is None else vcek_not_after - timedelta(days=2),
            not_after=end if vcek_not_after is None else vcek_not_after,
            extensions=extensions,
        )

    @property
    def vcek_der(self) -> bytes:
        return self.vcek.public_bytes(serialization.Encoding.DER)

    @property
    def chain_pem(self) -> bytes:
        return b"".join(
            certificate.public_bytes(serialization.Encoding.PEM)
            for certificate in (self.ask, self.ark)
        )

    def crl_der(self, revoked=()) -> bytes:
        """The ARK-issued CRL (AMD's per-product shape), listing the ``revoked`` serials."""
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.ark.subject)
            .last_update(now - timedelta(hours=1))
            .next_update(now + timedelta(days=1))
        )
        for serial in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(now - timedelta(minutes=5))
                .build()
            )
        return builder.sign(self.ark_key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)

    def ark_sha384(self) -> str:
        spki = self.ark.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return hashlib.sha384(spki).hexdigest()

    def pin(self, monkeypatch, snp_verify) -> None:
        """Pin this chain's ARK as ``model``'s AMD root in chutes-attest (for the test)."""
        monkeypatch.setitem(snp_verify.ARK_PUBKEY_SHA384, self.model, self.ark_sha384())

    @property
    def chip_id(self) -> bytes:
        """This model's synthetic CHIP_ID (Turin's: the PSN, then zeros)."""
        return TURIN_CHIP_ID if self.model == TURIN else CHIP_ID

    def vcek_url(self, chip_id=None) -> str:
        """AMD KDS's VCEK URL for ``chip_id`` (default: the model's) at this chain's TCB, under
        the model's KDS product: the 64-byte CHIP_ID and four SPLs on Genoa (and Siena, under
        Genoa); the 8-byte PSN and fmcSPL first on Turin."""
        chip_id = self.chip_id if chip_id is None else chip_id
        turin = self.model == TURIN
        hwid = chip_id[:8] if turin else chip_id
        query = "&".join(
            f"{name}={self.tcb[part]:02}" for name, part in (TURIN_QUERY if turin else FAMILY_19H_QUERY)
        )
        return f"{KDS}/vcek/v1/{self.kds_product}/{hwid.hex()}?{query}"


def snp_report(
    chain,
    *,
    report_data=b"\x00" * 64,
    measurement=b"\x00" * 48,
    policy=0x30000,
    chip_id=None,
    tcb=None,
    platform_info=0x5,
    signer=None,
    cpuid=None,
) -> bytes:
    """A version-3 SNP report (VMPL 0, VCEK-signed; the CPUID ``cpuid``, else a Turin or Siena
    part's for a Turin or Siena chain and a Genoa part's otherwise) whose four TCB fields are
    ``tcb`` (default: the chain's) in the chain model's layout, with ``chip_id`` (default: the
    model's CHIP_ID), signed by ``signer`` (default: the chain's VCEK)."""
    value = tcb_value(tcb or chain.tcb, chain.model)
    chip_id = chain.chip_id if chip_id is None else chip_id
    report = bytearray(1184)
    struct.pack_into("<I", report, 0x00, 3)
    struct.pack_into("<Q", report, 0x08, policy)
    struct.pack_into("<I", report, 0x30, 0)
    struct.pack_into("<I", report, 0x34, 1)  # signature algorithm: ECDSA P-384 with SHA-384
    struct.pack_into("<Q", report, 0x38, value)
    struct.pack_into("<Q", report, 0x40, platform_info)
    report[0x50:0x90] = report_data
    report[0x90:0xC0] = measurement
    struct.pack_into("<Q", report, 0x180, value)
    default_cpuid = {TURIN: TURIN_CPUID, SIENA: SIENA_CPUID}.get(chain.model, GENOA_CPUID)
    report[0x188:0x18B] = bytes(cpuid or default_cpuid)
    report[0x1A0:0x1E0] = chip_id
    struct.pack_into("<Q", report, 0x1E0, value)
    struct.pack_into("<Q", report, 0x1F0, value)
    key = signer or chain.vcek_key
    r, s = decode_dss_signature(key.sign(bytes(report[:0x2A0]), ec.ECDSA(hashes.SHA384())))
    report[0x2A0:0x2A0 + 72] = r.to_bytes(72, "little")
    report[0x2A0 + 72:0x2A0 + 144] = s.to_bytes(72, "little")
    return bytes(report)


class Kds:
    """A mock AMD KDS serving ``chain`` (its VCEK at any chip/TCB URL of the model, its
    cert_chain and CRL, which lists the serials in ``revoked``). ``script[kind]`` is a list of
    ``(status, headers)`` answered first, one per GET of that kind. ``gets`` counts every GET by
    kind; ``urls`` lists them in order."""

    def __init__(self, chain, *, vcek=None, cert_chain=None):
        self.chain = chain
        self.vcek = chain.vcek_der if vcek is None else vcek
        self.cert_chain = chain.chain_pem if cert_chain is None else cert_chain
        self.revoked = []
        self.script = {}
        self.gets = {"vcek": 0, "cert_chain": 0, "crl": 0, "other": 0}
        self.urls = []

    def kind(self, url) -> str:
        # The chain's KDS product (Genoa's for a Siena chain); a stand-in chain names its model.
        product = getattr(self.chain, "kds_product", self.chain.model)
        prefix = f"{KDS}/vcek/v1/{product}/"
        if not url.startswith(prefix):
            return "other"
        rest = url[len(prefix):]
        if rest == "cert_chain":
            return "cert_chain"
        if rest == "crl":
            return "crl"
        return "vcek" if "?" in rest else "other"

    def handle(self, request):
        url = str(request.url)
        kind = self.kind(url)
        self.urls.append(url)
        self.gets[kind] += 1
        if request.method != "GET" or kind == "other":
            return httpx.Response(404)
        scripted = self.script.get(kind) or []
        if scripted:
            status, headers = scripted.pop(0)
            return httpx.Response(status, headers=headers, content=b"Too Many Requests")
        body = {
            "vcek": self.vcek,
            "cert_chain": self.cert_chain,
            "crl": self.chain.crl_der(self.revoked),
        }[kind]
        return httpx.Response(200, content=body)

    def install(self, monkeypatch) -> Kds:
        def client(*args, **kwargs):
            kwargs.pop("transport", None)
            return REAL_ASYNC_CLIENT(*args, transport=httpx.MockTransport(self.handle), **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", client)
        return self

    def total(self) -> int:
        return sum(self.gets.values())
