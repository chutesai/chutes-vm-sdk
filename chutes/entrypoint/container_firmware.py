"""GCP container firmware floor.

A signed GCP container manifest may carry ``firmware_floor`` (``chutes.gcp-firmware-floor.v1``)::

    SEV-SNP: {"schema", "min_cl_spec", "min_svn", "denied_builds", "reference_uefi_sha384", "vcpus"}
    TDX:     {"schema", "min_cl_spec", "min_svn", "denied_builds", "reference_uefi_sha384",
              "rtmr0_template", ["rtmr0_alternatives"]}

With it, Connect admits the guest's pre-read firmware value through the owner's firmware index
(``owner_vm_firmware``: Google's endorsement under the pinned GCE root) at or above the floor and
substitutes only the firmware fields into a private copy of the signed manifest (``substitute``),
against which chutes-attest verifies the hardware-signed values. The floor is keyed on the build's
changelist (``cl_spec``), never the signing time; the site's current signed catalog entry can
raise it, never lower it, and an unreadable catalog refuses
(``firmware_floor_catalog_unavailable``). A TDX MRTD is admitted only as a RAM-independent entry.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Optional

from chutes.entrypoint import owner_vm_firmware as fw

FLOOR_KEY = "firmware_floor"
FLOOR_SCHEMA = "chutes.gcp-firmware-floor.v1"
SUBSTITUTION_SCHEMA = "chutes.container-firmware-substitution.v1"
# The code floors (the validator uses the same constants): Google's build 53c558fe, endorsed
# 2026-05-21, cl_spec 919307640, the oldest build qualified for this platform.
CL_SPEC_CODE_FLOOR = 919307640
ENDORSED_AT_CODE_FLOOR = dt.datetime(2026, 5, 21, tzinfo=dt.timezone.utc)
MAX_DENIED_BUILDS = 256
_COMMON_KEYS = frozenset({"schema", "min_cl_spec", "min_svn", "denied_builds", "reference_uefi_sha384"})
_SNP_KEYS = _COMMON_KEYS | {"vcpus"}
_TDX_KEYS = _COMMON_KEYS | {"rtmr0_template"}
_TDX_OPTIONAL = frozenset({"rtmr0_alternatives"})
_TEMPLATE_KEYS = frozenset({"profile_id", "profile_sha256", "before_cfv", "after_cfv"})
_HEX96 = re.compile(r"[0-9a-f]{96}")
_HEX96_ANY = re.compile(r"[0-9a-fA-F]{96}")
_HEX64_ANY = re.compile(r"[0-9a-fA-F]{64}")
_VCPU_NAME = re.compile(r"-([1-9][0-9]*)vcpu(?:-|$)")
_UINT32_MAX = 0xFFFFFFFF
_UINT64_MAX = (1 << 64) - 1
MAX_TEMPLATE_EVENTS = 32
MAX_RTMR0_ALTERNATIVES = 8
# GCE's PCR0 statement (the validator computes the same value; shared test vectors keep the two
# equal): the sha256 fold of EV_S_CRTM_VERSION "GCE Virtual Firmware v<svn>",
# EV_NONHOST_INFO "GCE NonHostInfo\0" + the technology byte + 15 zero bytes, and the separator.
_GCE_SCRTM_VERSION_PREFIX = "GCE Virtual Firmware v"
_GCE_NONHOST_INFO_SIGNATURE = b"GCE NonHostInfo\x00"
# The NonHostInfo technology byte (go-tpm-tools proto/attest: SEV 1, SEV-ES 2, TDX 3, SEV-SNP 4).
_GCE_PCR0_TECHNOLOGY = {"sev": 1, "sev-es": 2, "tdx": 3, "sev-snp": 4}


class ContainerFirmwareRefusal(ValueError):
    """A refusal of the firmware floor path with its code (the owner-VM codes, plus
    ``firmware_floor_invalid``, ``firmware_denied``, ``firmware_floor_catalog_unavailable`` and
    ``firmware_pcr0_pinned``)."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"GCP firmware refused ({code}): {text}")


def _invalid(text: str) -> ContainerFirmwareRefusal:
    return ContainerFirmwareRefusal("firmware_floor_invalid", text)


@dataclass(frozen=True)
class Floor:
    """One signed ``firmware_floor`` block (or the effective floor at Connect)."""

    tee: str
    min_cl_spec: int
    min_svn: int
    denied_builds: frozenset
    reference_uefi_sha384: str
    vcpus: Optional[int] = None
    templates: tuple = ()  # TDX: (the base template, *its alternatives)

    def raised_by(self, current: "Floor") -> "Floor":
        """The larger changelist and SVN floors and the union of the denied builds; the vCPU
        count, the templates and the reference build stay the trust file's."""
        return Floor(
            tee=self.tee,
            min_cl_spec=max(self.min_cl_spec, current.min_cl_spec),
            min_svn=max(self.min_svn, current.min_svn),
            denied_builds=self.denied_builds | current.denied_builds,
            reference_uefi_sha384=self.reference_uefi_sha384,
            vcpus=self.vcpus,
            templates=self.templates,
        )

    def document(self) -> dict:
        return {"min_cl_spec": self.min_cl_spec, "min_svn": self.min_svn,
                "denied_builds": sorted(self.denied_builds)}

    def refusal(self, build) -> Optional[str]:
        """``firmware_denied``, ``firmware_below_floor`` or None for an index build."""
        if build.uefi_sha384 in self.denied_builds:
            return "firmware_denied"
        cl_spec = getattr(build, "cl_spec", 0)
        if (
            type(cl_spec) is not int
            or cl_spec <= 0
            or cl_spec < max(CL_SPEC_CODE_FLOOR, self.min_cl_spec)
            or build.svn < max(fw.GCE_FIRMWARE_SVN_CODE_FLOOR, self.min_svn)
            or build.endorsed_at < ENDORSED_AT_CODE_FLOOR
        ):
            return "firmware_below_floor"
        return None


def _uint(value, name: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _invalid(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _template(value, name: str) -> dict:
    if (
        not isinstance(value, dict)
        or set(value) != _TEMPLATE_KEYS
        or not isinstance(value["profile_id"], str)
        or not 1 <= len(value["profile_id"]) <= 128
        or not isinstance(value["profile_sha256"], str)
        or not _HEX64_ANY.fullmatch(value["profile_sha256"])
        or not isinstance(value["before_cfv"], str)
        or not _HEX96_ANY.fullmatch(value["before_cfv"])
        or not isinstance(value["after_cfv"], list)
        or not 1 <= len(value["after_cfv"]) <= MAX_TEMPLATE_EVENTS
        or any(not isinstance(item, str) or not _HEX96_ANY.fullmatch(item) for item in value["after_cfv"])
    ):
        raise _invalid(f"{name} is not an RTMR0 template {{profile_id, profile_sha256, before_cfv, after_cfv}}")
    return value


def _template_key(template) -> tuple:
    return (template["before_cfv"].upper(), tuple(item.upper() for item in template["after_cfv"]))


def parse_floor(document) -> Optional[Floor]:
    """The signed manifest document's ``firmware_floor`` (None when absent), checked against the
    rest of the document: a ``provider: gcp`` manifest of the block's TEE; on SEV-SNP the vCPU count
    is the served pin's (``exact_pin.gcp_firmware.vcpus``) and the image's ``-<n>vcpu``; on
    TDX the templates are the served pin's when it names them. ``firmware_floor_invalid``
    otherwise."""
    if not isinstance(document, dict) or FLOOR_KEY not in document:
        return None
    block = document[FLOOR_KEY]
    tee = document.get("tee_type")
    if document.get("provider") != "gcp" or tee not in ("sev-snp", "tdx"):
        raise _invalid("a firmware floor is valid only in a provider gcp SEV-SNP or TDX manifest")
    if document.get("gpu") is not None:
        raise _invalid("a GPU manifest takes no firmware floor")
    if not isinstance(block, dict):
        raise _invalid("firmware_floor is not an object")
    required = _SNP_KEYS if tee == "sev-snp" else _TDX_KEYS
    optional = frozenset() if tee == "sev-snp" else _TDX_OPTIONAL
    if not required <= set(block) or set(block) - required - optional:
        raise _invalid(f"firmware_floor carries exactly {sorted(required)}"
                       + (f" and optionally {sorted(optional)}" if optional else ""))
    if block["schema"] != FLOOR_SCHEMA:
        raise _invalid(f"firmware_floor.schema is not {FLOOR_SCHEMA}")
    min_cl_spec = _uint(block["min_cl_spec"], "firmware_floor.min_cl_spec", minimum=1, maximum=_UINT64_MAX)
    min_svn = _uint(block["min_svn"], "firmware_floor.min_svn", minimum=fw.GCE_FIRMWARE_SVN_CODE_FLOOR,
                    maximum=_UINT32_MAX)
    denied = block["denied_builds"]
    if (
        not isinstance(denied, list)
        or len(denied) > MAX_DENIED_BUILDS
        or any(not isinstance(item, str) or not _HEX96.fullmatch(item) for item in denied)
        or len(set(denied)) != len(denied)
    ):
        raise _invalid("firmware_floor.denied_builds lists distinct lower-case 96-hex UEFI digests")
    reference = block["reference_uefi_sha384"]
    if not isinstance(reference, str) or not _HEX96.fullmatch(reference):
        raise _invalid("firmware_floor.reference_uefi_sha384 is a lower-case 96-hex UEFI digest")
    pin = document.get("exact_pin") if isinstance(document.get("exact_pin"), dict) else {}
    served = pin.get("gcp_firmware") if isinstance(pin.get("gcp_firmware"), dict) else {}
    if tee == "sev-snp":
        vcpus = _uint(block["vcpus"], "firmware_floor.vcpus", minimum=2, maximum=1024)
        if "vcpus" in served and served["vcpus"] != vcpus:
            raise _invalid("firmware_floor.vcpus is not the served pin's vCPU count")
        names = [document.get(key) for key in ("image", "measurement_name")]
        counts = {int(match.group(1)) for name in names if isinstance(name, str)
                  for match in [_VCPU_NAME.search(name)] if match}
        if counts and counts != {vcpus}:
            raise _invalid("firmware_floor.vcpus is not the image's vCPU count")
        if served.get("acceptance") not in (None, "endorsed"):
            raise _invalid("a firmware floor rides only on an endorsed served pin")
        return Floor(tee, min_cl_spec, min_svn, frozenset(denied), reference, vcpus=vcpus)
    template = _template(block["rtmr0_template"], "firmware_floor.rtmr0_template")
    alternatives = block.get("rtmr0_alternatives", None)
    if alternatives is not None:
        if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= MAX_RTMR0_ALTERNATIVES:
            raise _invalid(f"firmware_floor.rtmr0_alternatives lists 1 to {MAX_RTMR0_ALTERNATIVES} templates")
        alternatives = [_template(item, "firmware_floor.rtmr0_alternatives[]") for item in alternatives]
    templates = (template, *(alternatives or []))
    keys = [_template_key(item) for item in templates]
    if len(set(keys)) != len(keys):
        raise _invalid("firmware_floor repeats an RTMR0 template")
    if "gcp_rtmr0_template" in pin:
        served_keys = [_template_key(pin["gcp_rtmr0_template"]),
                       *(_template_key(item) for item in pin.get("gcp_rtmr0_alternatives") or [])]
        if served_keys != keys:
            raise _invalid("firmware_floor's RTMR0 templates are not the served pin's")
    return Floor(tee, min_cl_spec, min_svn, frozenset(denied), reference, templates=templates)


def current_floor(envelope, selector, *, profile: str, public_key: bytes, now=None):
    """The floor of the site's current signed catalog entry for ``selector``: a ``Floor``, or
    None when that entry carries no block (the site turned the floor off). Raises
    ``firmware_floor_catalog_unavailable`` when the catalog cannot be verified or read or has no
    active entry for the selector."""
    from chutes.entrypoint import website_auth as auth

    try:
        catalog = auth.verified_catalog(envelope, profile=profile, public_key=public_key, now=now)
        matches = [entry for entry in catalog["entries"]
                   if isinstance(entry, dict) and entry.get("selector") == selector]
        if len(matches) != 1:
            raise ValueError("no unique entry for the selector")
        raw, _, _ = auth.entry_manifest(matches[0], selector)
        document = json.loads(raw)
    except (ValueError, TypeError, KeyError) as exc:
        raise ContainerFirmwareRefusal(
            "firmware_floor_catalog_unavailable",
            f"the site's current signed catalog cannot raise this job's firmware floor ({exc})",
        ) from None
    return parse_floor(document)


def effective_floor(trust: Floor, current: Optional[Floor]) -> Optional[Floor]:
    """The trust file's floor raised by the current entry's; None when the current entry has no
    block (Connect then compares the trust file's literal values)."""
    if current is None:
        return None
    if current.tee != trust.tee:
        raise ContainerFirmwareRefusal("firmware_floor_catalog_unavailable",
                                       "the site's current entry is for another TEE")
    return trust.raised_by(current)


def gce_pcr0(svn: int, technology: str) -> str:
    """GCE vTPM PCR0 (64 upper hex) for firmware SVN ``svn`` (the validator computes the same)."""
    if type(svn) is not int or not 0 <= svn <= _UINT32_MAX or technology not in _GCE_PCR0_TECHNOLOGY:
        raise ValueError("gce_pcr0 takes a uint32 SVN and a GCE technology")
    events = (
        f"{_GCE_SCRTM_VERSION_PREFIX}{svn}\0".encode("utf-16-le"),
        _GCE_NONHOST_INFO_SIGNATURE + bytes([_GCE_PCR0_TECHNOLOGY[technology]]) + bytes(15),
        bytes(4),
    )
    register = bytes(32)
    for event in events:
        register = hashlib.sha256(register + hashlib.sha256(event).digest()).digest()
    return register.hex().upper()


# --- admission and substitution -----------------------------------------------------------------


@dataclass(frozen=True)
class Admission:
    """The admitted build and what is substituted (the substitution record of a capture)."""

    tee: str
    build: object  # fw.SnpBuild or fw.TdxBuild
    value: str  # the admitted MEASUREMENT or MRTD (lower hex)
    endorsement: bytes
    floor: Floor
    rtmr0_values: tuple = ()

    def display(self) -> str:
        return (
            f"Google firmware {self.build.uefi_sha384[:16]}…, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')} (SVN {self.build.svn}, changelist "
            f"{self.build.cl_spec}): accepted by the firmware floor (changelist >= "
            f"{max(CL_SPEC_CODE_FLOOR, self.floor.min_cl_spec)}, SVN >= "
            f"{max(fw.GCE_FIRMWARE_SVN_CODE_FLOOR, self.floor.min_svn)})"
        )


def _eligible(floor: Floor, builds):
    reasons = {}
    for build in builds:
        reasons[build] = floor.refusal(build)
    allowed = [build for build in builds if reasons[build] is None]
    if allowed:
        return sorted(allowed, key=lambda build: build.cl_spec, reverse=True)
    code = "firmware_denied" if "firmware_denied" in reasons.values() else "firmware_below_floor"
    raise ContainerFirmwareRefusal(code, f"Google endorses this firmware only below the floor or as a "
                                         f"denied build ({', '.join(b.uefi_sha384[:16] for b in builds)})")


def _endorsement_bytes(directory, uefi_sha384: str) -> bytes:
    return fw._read_build((directory or fw.firmware_dir()) / f"{uefi_sha384}.binarypb")


def admit_snp(measurement: str, floor: Floor, *, now, fetch=None, trusted_root_der=None,
              directory=None, echo=None) -> Admission:
    """The SEV-SNP MEASUREMENT under the floor: endorsed for exactly the floor's vCPU count."""
    value = str(measurement).lower()
    index = fw.load_index(directory, now=now, trusted_root_der=trusted_root_der)
    if not index.admissions(value):
        if echo is not None:
            echo("Unknown Google firmware MEASUREMENT: refreshing your firmware index …")
        index, _ = fw.refresh([value], directory=directory, now=now, fetch=fetch,
                              trusted_root_der=trusted_root_der, refetch_stored=False)
    fw._require_current(index, now)
    found = index.admissions(value)
    if not found:
        raise ContainerFirmwareRefusal("firmware_unendorsed", f"MEASUREMENT {value[:16]}… is not endorsed")
    shaped = [admission.build for admission in found if admission.vcpus == floor.vcpus]
    if not shaped:
        raise ContainerFirmwareRefusal(
            "firmware_vcpu_mismatch",
            f"Google endorses this MEASUREMENT for {sorted({a.vcpus for a in found})} vCPUs, not {floor.vcpus}",
        )
    build = _eligible(floor, shaped)[0]
    return Admission("sev-snp", build, value, _endorsement_bytes(directory, build.uefi_sha384), floor)


def admit_tdx(mrtd: str, observed_rtmr0: Optional[str], floor: Floor, *, now, fetch=None,
              trusted_root_der=None, directory=None, echo=None) -> Admission:
    """The TDX MRTD under the floor: a RAM-independent entry of a build whose binary is indexed;
    RTMR0 = the signed templates at the chosen build's CFV (the one whose value the pre-read RTMR0
    equals, else the highest changelist's: the verifier's exact compare then decides)."""
    value = str(mrtd).lower()

    def found_in(index):
        return [admission.build for admission in index.tdx_admissions(value, None)
                if admission.build.cfv_sha384 is not None]

    index = fw.load_index(directory, now=now, trusted_root_der=trusted_root_der)
    if not found_in(index):
        if echo is not None:
            echo("Unknown Google firmware MRTD: refreshing your firmware index …")
        index, _ = fw.refresh(mrtds=[value], directory=directory, now=now, fetch=fetch,
                              trusted_root_der=trusted_root_der, refetch_stored=False)
    fw._require_current(index, now)
    builds = found_in(index)
    if not builds:
        raise ContainerFirmwareRefusal(
            "firmware_unendorsed",
            f"TDX MRTD {value[:16]}… is not endorsed as a RAM-independent entry (with its binary)",
        )
    eligible = _eligible(floor, builds)
    selections = [fw.select_rtmr0([fw.TdxAdmission(build, value)], list(floor.templates), observed_rtmr0)
                  for build in eligible]
    chosen = next((item for item in selections if item.matched is not None), selections[0])
    build = chosen.admission.build
    return Admission("tdx", build, value, _endorsement_bytes(directory, build.uefi_sha384), floor,
                     rtmr0_values=tuple(chosen.values))


def substitute(document: dict, admission: Admission) -> dict:
    """The signed manifest with the admitted firmware values (only those keys change)."""
    effective = copy.deepcopy(document)
    if admission.tee == "sev-snp":
        snp = effective["snp"]
        pcrs = snp.setdefault("vtpm_pcrs", {})
        if "0" in pcrs:
            # The signed manifest's own PCR0 is never overwritten.
            raise ContainerFirmwareRefusal("firmware_pcr0_pinned",
                                           "the signed manifest pins PCR0 itself; refusing to substitute")
        snp["measurement"] = admission.value.upper()
        pcrs["0"] = gce_pcr0(admission.build.svn, "sev-snp")
    else:
        measurements = effective["measurements"]
        measurements["mrtd"] = admission.value.upper()
        measurements["rtmr0"] = admission.rtmr0_values[0]
        if len(admission.rtmr0_values) > 1:
            measurements["rtmr0_alternatives"] = list(admission.rtmr0_values[1:])
        else:
            measurements.pop("rtmr0_alternatives", None)
    changed = _changed_paths(document, effective)
    allowed = ({("snp", "measurement"), ("snp", "vtpm_pcrs", "0")} if admission.tee == "sev-snp"
               else {("measurements", "mrtd"), ("measurements", "rtmr0"), ("measurements", "rtmr0_alternatives")})
    if not changed <= allowed:
        raise ContainerFirmwareRefusal("firmware_floor_invalid", f"the substitution changed {sorted(changed)}")
    return effective


def _changed_paths(old, new, prefix=()) -> set:
    if isinstance(old, dict) and isinstance(new, dict):
        paths = set()
        for key in set(old) | set(new):
            if key not in old or key not in new:
                paths.add((*prefix, key))
            else:
                paths |= _changed_paths(old[key], new[key], (*prefix, key))
        return paths
    return set() if old == new else {prefix}


def substitution_record(admission: Admission) -> dict:
    """What a runtime-statement capture carries to re-derive the substitution: the
    endorsement, the floor applied, the value and, for TDX, the CFV and the pre-read RTMR0 choice."""
    return {
        "schema": SUBSTITUTION_SCHEMA,
        "tee": admission.tee,
        "value": admission.value,
        "endorsement_b64": base64.b64encode(admission.endorsement).decode("ascii"),
        "floor": admission.floor.document(),
        "vcpus": admission.floor.vcpus,
        "cfv_sha384": getattr(admission.build, "cfv_sha384", None) if admission.tee == "tdx" else None,
        "rtmr0_values": list(admission.rtmr0_values),
    }


def rederive(signed_manifest_bytes: bytes, record: dict, *, now, trusted_root_der=None, index=None) -> dict:
    """The effective manifest re-derived from the signed manifest, its block and the recorded
    endorsement and floor (verified under the pinned root at ``now``, the substitution recomputed),
    else ``ContainerFirmwareRefusal``. The endorsement does not bind a TDX build's CFV, so when
    ``index`` holds the build's binary the recorded CFV must be the one derived from it
    (``firmware_cfv_mismatch``)."""
    document = json.loads(signed_manifest_bytes)
    floor = parse_floor(document)
    if floor is None:
        raise _invalid("a firmware substitution needs a manifest with a firmware floor")
    expected = {"schema", "tee", "value", "endorsement_b64", "floor", "vcpus", "cfv_sha384", "rtmr0_values"}
    if not isinstance(record, dict) or set(record) != expected or record["schema"] != SUBSTITUTION_SCHEMA:
        raise _invalid("the substitution record is not chutes.container-firmware-substitution.v1")
    recorded = record["floor"]
    if not isinstance(recorded, dict) or set(recorded) != {"min_cl_spec", "min_svn", "denied_builds"}:
        raise _invalid("the substitution record's floor is malformed")
    applied = floor.raised_by(Floor(floor.tee, recorded["min_cl_spec"], recorded["min_svn"],
                                    frozenset(recorded["denied_builds"]), floor.reference_uefi_sha384))
    if record["tee"] != floor.tee or (floor.tee == "sev-snp" and record["vcpus"] != floor.vcpus):
        raise _invalid("the substitution record is for another TEE or vCPU count")
    try:
        blob = base64.b64decode(record["endorsement_b64"], validate=True)
        verified = fw.verify_launch_endorsement(blob, now=now, trusted_root_der=trusted_root_der)
    except (ValueError, fw.GceEndorsementError) as exc:
        raise ContainerFirmwareRefusal("firmware_unendorsed", f"the recorded endorsement does not verify ({exc})") from None
    value = str(record["value"]).lower()
    if floor.tee == "sev-snp":
        build = fw._snp_build(verified)
        if build is None or dict(build.measurements).get(floor.vcpus) != value:
            raise ContainerFirmwareRefusal("firmware_unendorsed", "the endorsement does not list the value for the vCPU count")
        code = applied.refusal(build)
        if code is not None:
            raise ContainerFirmwareRefusal(code, "the recorded build is below the floor or denied")
        return substitute(document, Admission("sev-snp", build, value, blob, applied))
    cfv = record["cfv_sha384"]
    if not isinstance(cfv, str) or not _HEX96.fullmatch(cfv):
        raise _invalid("the substitution record names no CFV")
    build = fw._tdx_build(verified, cfv)
    if build is None or not any(gib == 0 and item == value for gib, item in build.mrtds):
        raise ContainerFirmwareRefusal("firmware_unendorsed", "the endorsement does not list the MRTD (RAM-independent)")
    local = next((item.cfv_sha384 for item in getattr(index, "tdx_builds", ())
                  if item.uefi_sha384 == build.uefi_sha384 and item.cfv_sha384 is not None), None)
    if local is not None and local != cfv.lower():
        raise ContainerFirmwareRefusal(
            "firmware_cfv_mismatch", "the recorded CFV is not the one derived from the build's binary in the local index")
    code = applied.refusal(build)
    if code is not None:
        raise ContainerFirmwareRefusal(code, "the recorded build is below the floor or denied")
    values = tuple(fw.evaluate_rtmr0_template(template, cfv) for template in floor.templates)
    if list(values) != record["rtmr0_values"]:
        raise _invalid("the recorded RTMR0 values are not the templates at the recorded CFV")
    return substitute(document, Admission("tdx", build, value, blob, applied, rtmr0_values=values))


def canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --- Connect -----------------------------------------------------------------------------------------


def pre_read(host: str, port: int, tee: str, *, timeout: float) -> tuple[str, Optional[str]]:
    """The guest's unverified firmware value over its TLS leaf: the SEV-SNP MEASUREMENT, or the TDX
    MRTD and RTMR0. Untrusted: it only selects the build to check; chutes-attest then verifies the
    hardware-signed values against the substituted manifest."""
    import asyncio
    import secrets

    from chutes_attest.verifier import _fetch_evidence_b64, _fetch_leaf_cert_der
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    der = _fetch_leaf_cert_der(host, port, timeout)
    pem = x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM).decode()
    path = "snp/report" if tee == "sev-snp" else "tdx/quote"
    raw = base64.b64decode(asyncio.run(_fetch_evidence_b64(host, port, path, secrets.token_hex(32), pem, timeout)))
    if tee == "sev-snp":
        from chutes_attest.snp_quote import parse_snp_report

        return parse_snp_report(raw).measurement.lower(), None
    from chutes_attest.quote import parse_quote

    quote = parse_quote(raw)
    return quote.mrtd.lower(), quote.rtmr0.upper()


def admit_at_connect(host: str, port: int, floor: Floor, *, timeout: float, now=None, echo=None,
                     fetch=None, read=None) -> Admission:
    """Connect's admission: the pre-read value under ``floor`` (``read`` and ``fetch`` are test
    seams for the guest read and Google's bucket)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        value, observed_rtmr0 = (read or pre_read)(host, port, floor.tee, timeout=timeout)
    except ContainerFirmwareRefusal:
        raise
    except Exception as exc:  # noqa: BLE001 - no pre-read: no verdict, never a pass
        raise ContainerFirmwareRefusal(
            "firmware_preread_failed", f"the guest's firmware value could not be read ({type(exc).__name__})"
        ) from None
    if not isinstance(value, str) or not _HEX96_ANY.fullmatch(value):
        raise ContainerFirmwareRefusal("firmware_preread_failed", "the guest's firmware value is malformed")
    try:
        if floor.tee == "sev-snp":
            return admit_snp(value, floor, now=now, fetch=fetch, echo=echo)
        return admit_tdx(value, observed_rtmr0, floor, now=now, fetch=fetch, echo=echo)
    except fw.FirmwareRefusal as exc:
        raise ContainerFirmwareRefusal(exc.code, exc.text) from None
