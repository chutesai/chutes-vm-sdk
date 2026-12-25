"""Stage-0 releases for owner VMs: the signed catalog's ``runtime: vm`` entries with an
``owner_vm`` block, platform variants, boot-update approval, revocation and the downgrade rule.

A catalog entry (``chutes.connection-trust-catalog.v1``) is::

    {"selector": {"runtime": "vm", "tee_type", "artifact_id", "vcpus", "memory_mib"},
     "manifest", "manifest_signature", "manifest_key",
     "owner_vm": {"schema": "chutes-owner-vm/v1/stage0-entry", "release", "variant", "backend",
                  "kernel_release", "seed", "ownership_binding", "register_baseline", "gce_image",
                  "gcp", "supersedes", "status"}}

Acceptance is by release and measurement values (an approved *variant*), never by ``artifact_id``:
a platform release rebinds a VM to a new artifact with the same values.

A release that takes data volumes signs a v2 block (``chutes-owner-vm/v2/stage0-entry``): the v1
keys plus ``features: ["data-volumes/v1"]`` and ``data_volumes: {"max_per_vm": n}``; on GCP TDX
its ``gcp`` block also signs ``data_volume_rtmr0`` (one RTMR0 template per attached-volume count,
optionally with ``rtmr0_alternatives``: the ACPI host variants of the count's layout and the
attached-later layout of each). These are approved values too.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from typing import Optional

from chutes.entrypoint.owner_vm_state import PREFIX

STAGE0_ENTRY_SCHEMA = PREFIX + "stage0-entry"
STAGE0_ENTRY_SCHEMA_V2 = "chutes-owner-vm/v2/stage0-entry"
DATA_VOLUMES_FEATURE = "data-volumes/v1"
# The features this client implements; a v2 block naming any other is not this client's.
FEATURES = (DATA_VOLUMES_FEATURE,)
MAX_DATA_VOLUMES_PER_VM = 8
BLOCK_KEYS = frozenset(
    {
        "schema",
        "release",
        "variant",
        "backend",
        "kernel_release",
        "seed",
        "ownership_binding",
        "register_baseline",
        "gce_image",
        "gcp",
        "supersedes",
        "status",
    }
)
BLOCK_KEYS_V2 = BLOCK_KEYS | {"features", "data_volumes"}
GCP_REQUIRED = frozenset({"project_id", "zones", "min_endorsed_at"})
# GCP TDX also signs the project number (Google sets MR_OWNER from it) and the shape's RTMR0
# template, which the client evaluates at the endorsed firmware build's CFV.
GCP_TDX_REQUIRED = GCP_REQUIRED | {"project_number", "rtmr0_template"}
GCP_OPTIONAL = frozenset({"min_svn"})
# Google's c3 hosts do not all serve a VM the same ACPI tables (RTMR0 measures them): a GCP TDX
# block may also sign 1..8 ACPI-variant templates of the base profile, each profile once.
GCP_TDX_OPTIONAL = GCP_OPTIONAL | {"rtmr0_alternatives"}
MAX_RTMR0_ALTERNATIVES = 8
_ACPI_VARIANT = re.compile(r"(.*)-acpi[0-9]{1,3}")
# pd1: boot + owner-os; pd2: and one data volume (a v1 block names pd1 only). RTMR0 measures UEFI
# BootOrder, which GCE keeps across boots: pd2-attached is a VM created without a volume and given
# one later, pd1-detached a VM created with one and booted after its detach.
_TDX_TOPOLOGY_SUFFIXES = ("-pd1", "-pd2", "-pd2-attached", "-pd1-detached")
ATTACHED_SUFFIX = "-attached"
DETACHED_SUFFIX = "-detached"
RTMR0_TEMPLATE_KEYS = frozenset({"profile_id", "profile_sha256", "before_cfv", "after_cfv"})
MAX_TEMPLATE_EVENTS = 32
SEED_KEYS = frozenset({"os", "sha256"})
STATUSES = ("active", "inactive", "revoked")
# The ownership binding each backend and TEE uses.
BINDINGS = {
    ("bare-metal", "tdx"): "rtmr3",
    ("bare-metal", "sev-snp"): "snp-host-data",
    ("gcp", "sev-snp"): "vtpm-pcr15",
    ("gcp", "tdx"): "rtmr3",
}
GCP_SNP_PCRS = ("4", "7", "8", "9")
_RELEASE = re.compile(r"[a-z0-9][a-z0-9.+_-]{0,63}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX96 = re.compile(r"[0-9a-fA-F]{96}")
_ZONE = re.compile(r"[a-z0-9-]{1,63}")


class ReleaseRefusal(ValueError):
    """A stage-0 release refusal with its fixed code: ``stage0_not_approved``,
    ``stage0_revoked``, ``stage0_entry_invalid``, ``boot_update_*``."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Stage-0 release refused ({code}): {text}")


def _invalid(text):
    return ReleaseRefusal("stage0_entry_invalid", text)


def block_v2(block) -> bool:
    return isinstance(block, dict) and block.get("schema") == STAGE0_ENTRY_SCHEMA_V2


def validate_block(block, *, tee_type: str) -> dict:
    """The closed ``owner_vm`` block of a catalog entry: v1, or v2 (data volumes)."""
    v2 = block_v2(block)
    if not isinstance(block, dict) or set(block) != (BLOCK_KEYS_V2 if v2 else BLOCK_KEYS):
        raise _invalid("the entry's owner_vm block does not carry exactly its keys")
    if block["schema"] not in (STAGE0_ENTRY_SCHEMA, STAGE0_ENTRY_SCHEMA_V2):
        raise _invalid(f"the owner_vm block's schema is not {STAGE0_ENTRY_SCHEMA}")
    if not isinstance(block["release"], str) or not _RELEASE.fullmatch(block["release"]):
        raise _invalid("the owner_vm release is not a release name")
    if block["variant"] is not None and (
        not isinstance(block["variant"], str) or not 1 <= len(block["variant"]) <= 128
    ):
        raise _invalid("the owner_vm variant must be null or text")
    backend = block["backend"]
    if (backend, tee_type) not in BINDINGS:
        raise _invalid(f"no owner VM exists for {backend} {tee_type}")
    if block["ownership_binding"] != BINDINGS[(backend, tee_type)]:
        raise _invalid(
            f"the ownership binding of {backend} {tee_type} is {BINDINGS[(backend, tee_type)]}"
        )
    if not isinstance(block["kernel_release"], str) or not block["kernel_release"]:
        raise _invalid("the owner_vm kernel_release is missing")
    seed = block["seed"]
    if (
        not isinstance(seed, dict)
        or set(seed) != SEED_KEYS
        or not isinstance(seed["os"], str)
        or not isinstance(seed["sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", seed["sha256"])
    ):
        raise _invalid("the owner_vm seed must name its os and sha256")
    baseline = block["register_baseline"]
    if block["ownership_binding"] == "rtmr3":
        if not isinstance(baseline, str) or len(baseline) != 96 or not _HEX.fullmatch(baseline):
            raise _invalid("an RTMR3 binding needs the predicted boot-time RTMR3 (96 hex)")
    elif block["ownership_binding"] == "vtpm-pcr15":
        if baseline not in (None, "0" * 64):
            raise _invalid("the PCR15 baseline is zero")
    elif baseline is not None:
        raise _invalid("a HOST_DATA binding has no register baseline")
    gcp = block["gcp"]
    if v2:
        _validate_data_volumes(block, tee_type)
    if backend == "gcp":
        required = GCP_TDX_REQUIRED if tee_type == "tdx" else GCP_REQUIRED
        optional = GCP_TDX_OPTIONAL if tee_type == "tdx" else GCP_OPTIONAL
        if v2 and tee_type == "tdx":
            # A GCP TDX release that takes volumes signs the RTMR0 of each topology.
            required = required | {"data_volume_rtmr0"}
        if (
            not isinstance(gcp, dict)
            or not required <= set(gcp)
            or set(gcp) - required - optional
            or not isinstance(gcp["project_id"], str)
            or not gcp["project_id"]
            or not isinstance(gcp["zones"], list)
            or not 1 <= len(gcp["zones"]) <= 64
            or any(not isinstance(zone, str) or not _ZONE.fullmatch(zone) for zone in gcp["zones"])
            or not isinstance(gcp["min_endorsed_at"], str)
        ):
            raise _invalid(
                "a GCP release must sign its project, zones and min_endorsed_at"
                + (" (TDX: and its project number and RTMR0 template)" if tee_type == "tdx" else "")
            )
        if tee_type == "tdx":
            number = gcp["project_number"]
            if type(number) is not int or not 1 <= number < 1 << 64:
                raise _invalid("a GCP TDX release signs its project number (the PZID's)")
            _validate_template(gcp["rtmr0_template"])
            if "rtmr0_alternatives" in gcp:
                _validate_alternatives(gcp["rtmr0_alternatives"], gcp["rtmr0_template"])
            if v2:
                _validate_data_volume_rtmr0(gcp, block["data_volumes"]["max_per_vm"])
        if not isinstance(block["gce_image"], str) or not block["gce_image"]:
            raise _invalid("a GCP release names its GCE image")
    elif gcp is not None or block["gce_image"] is not None:
        raise _invalid("a bare-metal release has no gcp block or GCE image")
    supersedes = block["supersedes"]
    if (
        not isinstance(supersedes, list)
        or len(supersedes) > 32
        or any(not isinstance(item, str) or not _RELEASE.fullmatch(item) for item in supersedes)
    ):
        raise _invalid("supersedes must list release names")
    if block["status"] not in STATUSES:
        raise _invalid("the owner_vm status must be active, inactive or revoked")
    return block


def _validate_template(template) -> dict:
    """The signed RTMR0 template of a GCP TDX shape: ``{profile_id, profile_sha256, before_cfv,
    after_cfv}`` (1-32 events after the CFV), as the measurement predictor emits it."""
    if (
        not isinstance(template, dict)
        or set(template) != RTMR0_TEMPLATE_KEYS
        or not isinstance(template["profile_id"], str)
        or not 1 <= len(template["profile_id"]) <= 128
        or not isinstance(template["profile_sha256"], str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", template["profile_sha256"])
        or not isinstance(template["before_cfv"], str)
        or not _HEX96.fullmatch(template["before_cfv"])
        or not isinstance(template["after_cfv"], list)
        or not 1 <= len(template["after_cfv"]) <= MAX_TEMPLATE_EVENTS
        or any(not isinstance(item, str) or not _HEX96.fullmatch(item) for item in template["after_cfv"])
    ):
        raise _invalid("the GCP TDX RTMR0 template is not {profile_id, profile_sha256, before_cfv, after_cfv}")
    return template


def acpi_base_profile_id(profile_id: str) -> Optional[str]:
    """The platform profile an ACPI-variant profile id varies (``tdx-c3-standard-4-acpi3-pd1``:
    ``tdx-c3-standard-4-pd1``), or None (the validator applies the same rule)."""
    suffix = next((item for item in _TDX_TOPOLOGY_SUFFIXES if profile_id.endswith(item)), "")
    match = _ACPI_VARIANT.fullmatch(profile_id[: len(profile_id) - len(suffix)])
    return match.group(1) + suffix if match else None


def _template_key(template) -> tuple:
    return (template["before_cfv"].upper(), tuple(item.upper() for item in template["after_cfv"]))


def detached_variant_of(profile_id: str) -> Optional[str]:
    """The profile a ``-pd1-detached`` boot-order variant varies (``tdx-c3-standard-4-acpi3-
    pd1-detached``: ``tdx-c3-standard-4-acpi3-pd1``), else None."""
    if not profile_id.endswith("-pd1" + DETACHED_SUFFIX):
        return None
    return profile_id[: len(profile_id) - len(DETACHED_SUFFIX)]


def _validate_alternatives(alternatives, template) -> list:
    """The signed ``rtmr0_alternatives`` of a GCP TDX block: 1..8 exact templates of the base
    template's shape, each an ACPI variant of its profile or the ``-pd1-detached`` boot-order
    variant of an ACPI-variant alternative listed beside it, each profile once, none equal to the
    base or to another (no pattern exists: every value is exact hex)."""
    if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= MAX_RTMR0_ALTERNATIVES:
        raise _invalid(f"rtmr0_alternatives lists 1 to {MAX_RTMR0_ALTERNATIVES} RTMR0 templates")
    for item in alternatives:
        _validate_template(item)
    profiles = [item["profile_id"] for item in alternatives]
    variants = {profile for profile in profiles if acpi_base_profile_id(profile) == template["profile_id"]}
    if len(set(profiles)) != len(profiles) or any(
        profile not in variants and detached_variant_of(profile) not in variants for profile in profiles
    ):
        raise _invalid(
            f"each rtmr0_alternatives entry is one ACPI variant of {template['profile_id']}, or the "
            "pd1-detached variant of one listed, once"
        )
    keys = [_template_key(item) for item in alternatives]
    if len(set(keys)) != len(keys) or _template_key(template) in keys:
        raise _invalid("an rtmr0_alternatives entry repeats the base template or another entry")
    return alternatives


def _validate_data_volumes(block, tee_type) -> None:
    """A v2 block's ``features`` (exactly this client's ``data-volumes/v1``) and ``data_volumes``
    (exactly ``{"max_per_vm": 1..8}``). Bare metal takes no data volumes."""
    if block["backend"] != "gcp":
        raise _invalid("a bare-metal release takes no data volumes")
    features = block["features"]
    if not isinstance(features, list) or features != list(FEATURES):
        raise _invalid(f"a v2 owner_vm block lists exactly the features {', '.join(FEATURES)}")
    volumes = block["data_volumes"]
    if (
        not isinstance(volumes, dict)
        or set(volumes) != {"max_per_vm"}
        or type(volumes["max_per_vm"]) is not int
        or not 1 <= volumes["max_per_vm"] <= MAX_DATA_VOLUMES_PER_VM
    ):
        raise _invalid(f"data_volumes is exactly {{max_per_vm: 1..{MAX_DATA_VOLUMES_PER_VM}}}")


def _machine(profile_id: str, suffix: str) -> Optional[str]:
    """``tdx-c3-standard-4`` of ``tdx-c3-standard-4[-acpi<n>]<suffix>``, else None."""
    if not profile_id.endswith(suffix):
        return None
    stem = profile_id[: len(profile_id) - len(suffix)]
    match = _ACPI_VARIANT.fullmatch(stem)
    return match.group(1) if match else stem


def _layout_acpi_machine(profile_id: str, suffix: str) -> Optional[str]:
    """``tdx-c3-standard-4`` of an ACPI-variant ``tdx-c3-standard-4-acpi<n><suffix>``, else None."""
    if not profile_id.endswith(suffix):
        return None
    match = _ACPI_VARIANT.fullmatch(profile_id[: len(profile_id) - len(suffix)])
    return match.group(1) if match else None


def _validate_count_alternatives(count, alternatives, template, machine) -> list:
    """A count's signed ``rtmr0_alternatives``: 1..8 exact templates, each profile once, each an ACPI
    variant of the count's layout on the base machine other than ``template``
    (``tdx-<machine>-acpi<n>-pd<count+1>``), or the ``-attached`` variant of ``template`` or of one
    of those listed beside it (no pattern exists: every value is exact hex)."""
    suffix = f"-pd{int(count) + 1}"
    if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= MAX_RTMR0_ALTERNATIVES:
        raise _invalid(f"data_volume_rtmr0[{count}].rtmr0_alternatives lists 1 to "
                       f"{MAX_RTMR0_ALTERNATIVES} RTMR0 templates")
    profiles = [_validate_template(alternative)["profile_id"] for alternative in alternatives]
    variants = {
        profile for profile in profiles
        if profile != template["profile_id"] and _layout_acpi_machine(profile, suffix) == machine
    }
    sources = variants | {template["profile_id"]}
    if len(set(profiles)) != len(profiles) or any(
        profile not in variants
        and not (profile.endswith(ATTACHED_SUFFIX) and profile[: -len(ATTACHED_SUFFIX)] in sources)
        for profile in profiles
    ):
        raise _invalid(f"each data_volume_rtmr0[{count}].rtmr0_alternatives entry is one ACPI variant "
                       f"of {machine}{suffix}, or the {suffix[1:]}{ATTACHED_SUFFIX} variant of "
                       f"{template['profile_id']} or of one listed, once")
    return alternatives


def _validate_data_volume_rtmr0(gcp, max_per_vm) -> dict:
    """``gcp.data_volume_rtmr0``: for each count ``"1".."max_per_vm"`` exactly ``rtmr0_template``
    T (``tdx-<machine>[-acpi<n>]-pd<count+1>`` of the base machine) and optionally
    ``rtmr0_alternatives`` (``_validate_count_alternatives``: the layout's other ACPI variants and
    the ``-attached`` variants of T and of those); every template of every count distinct from the
    others and from the zero-volume ones, so each count can be told apart."""
    value = gcp["data_volume_rtmr0"]
    expected = {str(count) for count in range(1, max_per_vm + 1)}
    if not isinstance(value, dict) or set(value) != expected:
        raise _invalid(f"data_volume_rtmr0 names exactly the counts 1 to {max_per_vm}")
    base = gcp["rtmr0_template"]["profile_id"]
    machine = _machine(base, "-pd1") or base
    keys = [_template_key(gcp["rtmr0_template"])]
    keys += [_template_key(item) for item in gcp.get("rtmr0_alternatives") or []]
    for count in sorted(value, key=int):
        item = value[count]
        if not isinstance(item, dict) or set(item) not in (
            {"rtmr0_template"}, {"rtmr0_template", "rtmr0_alternatives"}
        ):
            raise _invalid("a data_volume_rtmr0 count carries exactly its rtmr0_template (and its rtmr0_alternatives)")
        template = _validate_template(item["rtmr0_template"])
        if _machine(template["profile_id"], f"-pd{int(count) + 1}") != machine:
            raise _invalid(f"data_volume_rtmr0[{count}] is not a pd{int(count) + 1} profile of {machine}")
        keys.append(_template_key(template))
        if "rtmr0_alternatives" in item:
            alternatives = _validate_count_alternatives(count, item["rtmr0_alternatives"], template, machine)
            keys += [_template_key(alternative) for alternative in alternatives]
    if len(set(keys)) != len(keys):
        raise _invalid("a data_volume_rtmr0 template repeats another topology's template")
    return value


def has_data_volumes(block) -> bool:
    """Whether a verified block's release takes owner-VM data volumes."""
    return block_v2(block) and DATA_VOLUMES_FEATURE in block["features"]


def max_data_volumes(block) -> int:
    return block["data_volumes"]["max_per_vm"] if has_data_volumes(block) else 0


def rtmr0_templates_by_count(block) -> dict:
    """GCP TDX: ``{n: [templates]}`` for every attached-volume count the release signs: 0 is the
    base template and its alternatives (ACPI variants, pd1-detached), n >= 1 the count's
    ``data_volume_rtmr0`` template and its alternatives (attached-later)."""
    gcp = block["gcp"]
    result = {0: [gcp["rtmr0_template"], *(gcp.get("rtmr0_alternatives") or [])]}
    if has_data_volumes(block):
        for count, item in gcp["data_volume_rtmr0"].items():
            result[int(count)] = [item["rtmr0_template"], *(item.get("rtmr0_alternatives") or [])]
    return result


def _normalized_template(template) -> dict:
    return {
        "profile_id": template["profile_id"],
        "profile_sha256": template["profile_sha256"].lower(),
        "before_cfv": _upper(template["before_cfv"]),
        "after_cfv": [_upper(item) for item in template["after_cfv"]],
    }


def _upper(value):
    return value.strip().upper() if isinstance(value, str) else value


def variant_values(manifest: dict, block: dict) -> dict:
    """The measurement values an approval covers (a *variant*): every signed value the verifier
    compares except the two the client substitutes (RTMR3 or PCR15; the GCP SEV-SNP MEASUREMENT),
    hex upper-cased. A v2 block's ``features``, ``data_volumes`` and ``data_volume_rtmr0`` are
    approved values too, so the catalog signer cannot widen RTMR0 without the owner's approval. So
    are the GPUs a manifest names: their profile, shape and number."""
    values = _variant_values(manifest, block)
    if manifest.get("gpu") is not None:
        values["gpu"] = copy.deepcopy(manifest["gpu"])
    if block_v2(block):
        values["features"] = sorted(block["features"])
        values["data_volumes"] = copy.deepcopy(block["data_volumes"])
        if block["backend"] == "gcp" and values["tee_type"] == "tdx":
            values["data_volume_rtmr0"] = {
                count: {
                    "rtmr0_template": _normalized_template(item["rtmr0_template"]),
                    **({"rtmr0_alternatives": [_normalized_template(alternative)
                                               for alternative in item["rtmr0_alternatives"]]}
                       if "rtmr0_alternatives" in item else {}),
                }
                for count, item in sorted(block["gcp"]["data_volume_rtmr0"].items())
            }
    return values


def _variant_values(manifest: dict, block: dict) -> dict:
    tee = manifest.get("tee_type")
    if tee == "tdx":
        measurements = manifest.get("measurements")
        if not isinstance(measurements, dict):
            raise _invalid("a TDX manifest pins its measurements")
        if _upper(measurements.get("rtmr3")) != _upper(block["register_baseline"]):
            raise _invalid("the manifest's RTMR3 is not the release's register baseline")
        if block["backend"] == "gcp":
            # GCP TDX: the client substitutes MRTD (Google's firmware) and RTMR0 (the signed
            # template), so an approval covers the templates and the project number, never the
            # manifest's MRTD or RTMR0.
            values = {
                "tee_type": "tdx",
                "provider": manifest.get("provider"),
                **{name: _upper(measurements.get(name)) for name in ("rtmr1", "rtmr2")},
                "register_baseline": _upper(block["register_baseline"]),
                "td_identity": copy.deepcopy(measurements.get("td_identity")),
                "rtmr0_template": _normalized_template(block["gcp"]["rtmr0_template"]),
                "project_number": block["gcp"]["project_number"],
            }
            if "rtmr0_alternatives" in block["gcp"]:
                values["rtmr0_alternatives"] = [
                    _normalized_template(item) for item in block["gcp"]["rtmr0_alternatives"]
                ]
            return values
        return {
            "tee_type": "tdx",
            "provider": manifest.get("provider"),
            **{name: _upper(measurements.get(name)) for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2")},
            "register_baseline": _upper(block["register_baseline"]),
            "td_identity": copy.deepcopy(measurements.get("td_identity")),
        }
    snp = manifest.get("snp")
    if tee != "sev-snp" or not isinstance(snp, dict):
        raise _invalid("an SEV-SNP manifest pins its snp block")
    values = {
        "tee_type": "sev-snp",
        "provider": manifest.get("provider"),
        **{
            name: copy.deepcopy(snp.get(name))
            for name in ("policy", "processor_model", "min_tcb", "expected_vmpl")
        },
    }
    if block["backend"] == "gcp":
        pcrs = snp.get("vtpm_pcrs")
        if not isinstance(pcrs, dict) or any(not isinstance(pcrs.get(i), str) for i in GCP_SNP_PCRS):
            raise _invalid("a GCP SEV-SNP manifest pins PCR4, 7, 8 and 9")
        if "15" in pcrs:
            raise _invalid("PCR15 is the ownership register: a release never pins it")
        values["vtpm_pcrs"] = {index: _upper(value) for index, value in sorted(pcrs.items())}
        values["vtpm_security_flags"] = copy.deepcopy(snp.get("vtpm_security_flags"))
    else:
        values["measurement"] = _upper(snp.get("measurement"))
        values["id_key_digest"] = _upper(snp.get("id_key_digest"))
    return values


@dataclass(frozen=True)
class Stage0Entry:
    """One verified catalog entry: the entry as signed, its manifest bytes and document."""

    entry: dict
    raw_manifest: bytes
    manifest: dict

    @property
    def block(self) -> dict:
        return self.entry["owner_vm"]

    @property
    def release(self) -> str:
        return self.block["release"]

    @property
    def selector(self) -> dict:
        return self.entry["selector"]

    @property
    def status(self) -> str:
        return self.block["status"]

    @property
    def gpu(self) -> Optional[dict]:
        """The GPUs of the VM as the manifest signs them, or None for a VM without."""
        return self.manifest.get("gpu")

    @property
    def values(self) -> dict:
        return variant_values(self.manifest, self.block)


# The largest OS disk in GiB, by the GPUs of the VM.
OS_VOLUME_MAX_GB = {0: 512, 1: 1024}
OS_VOLUME_MAX_GB_BOARD = 4096


def os_volume_max_gb(gpu) -> int:
    """For a VM with the ordered ``gpu`` (``validate_ordered_gpus``), or None."""
    return OS_VOLUME_MAX_GB.get(gpu["count"] if gpu else 0, OS_VOLUME_MAX_GB_BOARD)


def validate_ordered_gpus(value) -> dict:
    """The GPUs of an order, ``{"identifier": "h200", "count": 8}``, as a review records them."""
    if (
        not isinstance(value, dict)
        or set(value) != {"identifier", "count"}
        or not isinstance(value["identifier"], str)
        or not re.fullmatch(r"[a-z0-9_]{1,64}", value["identifier"])
        or type(value["count"]) is not int
        or not 1 <= value["count"] <= 64
    ):
        raise ValueError("the ordered GPUs must be an identifier and a number")
    return value


def ordered_gpus_text(gpu) -> str:
    return f"{gpu['count']} × {gpu['identifier'].upper()}" if gpu else "no GPUs"


def signed_gpus_problem(entry: "Stage0Entry", ordered) -> Optional[str]:
    """Why ``entry`` is not a release for a VM with the ``ordered`` GPUs (None: without), or None."""
    signed = entry.gpu
    if (signed is None) == (ordered is None) and (
        signed is None
        or (signed.get("identifiers"), signed.get("count")) == ([ordered["identifier"]], ordered["count"])
    ):
        return None
    names = " or ".join(signed.get("identifiers") or []).upper() if signed else ""
    if ordered is None:
        return (
            "the website names no GPUs in your order, but the signed release that it names is for a VM with "
            f"{signed.get('count')} × {names}. Your client compares the two, so it stops here"
        )
    return (
        f"you ordered a VM with {ordered_gpus_text(ordered)}, but the signed release that the website "
        f"names for it is for one with {signed.get('count')} × {names}"
        if signed
        else f"you ordered a VM with {ordered_gpus_text(ordered)}, but the signed release that the "
        "website names for it has no GPUs, so your client could not check them"
    )


def entry_signals_inactive(entry) -> bool:
    """The catalog-level revocation markers (``website_auth._require_active_reference``) or the
    owner_vm block's own status."""
    block = entry.get("owner_vm") if isinstance(entry, dict) else None
    return (
        not isinstance(entry, dict)
        or entry.get("revoked", False) is not False
        or entry.get("status", "active") != "active"
        or entry.get("revoked_at") is not None
        or (isinstance(block, dict) and block.get("status") != "active")
    )


def verify_entry(entry, *, allow_inactive: bool = False) -> Stage0Entry:
    """A catalog entry's selector (``runtime: vm``), manifest signature under the entry's key and
    manifest/selector agreement (``website_auth.entry_manifest``, as for any ``runtime: vm``
    selector), then the closed ``owner_vm`` block and the manifest's agreement with it. An
    inactive or revoked entry is refused unless ``allow_inactive`` (status reads only)."""
    from chutes.entrypoint import website_auth as auth

    if not isinstance(entry, dict) or not isinstance(entry.get("selector"), dict):
        raise _invalid("a catalog entry has a selector")
    selector = entry["selector"]
    if selector.get("runtime") != "vm" or set(selector) != {
        "runtime",
        "tee_type",
        "artifact_id",
        "vcpus",
        "memory_mib",
    }:
        raise _invalid("an owner-VM entry has a runtime: vm selector")
    if entry_signals_inactive(entry) and not allow_inactive:
        raise ReleaseRefusal("stage0_revoked", "the catalog marks this stage-0 release inactive")
    checked = dict(entry)
    if allow_inactive:
        checked = {key: value for key, value in entry.items() if key not in ("revoked", "status", "revoked_at")}
    try:
        raw, _, _ = auth.entry_manifest(checked, selector)
        manifest = json.loads(raw)
    except ValueError as exc:
        raise _invalid(f"the entry's signed manifest does not verify ({exc})") from None
    block = validate_block(entry.get("owner_vm"), tee_type=selector["tee_type"])
    provider = "gcp" if block["backend"] == "gcp" else "bare-metal"
    if manifest.get("provider") != provider:
        raise _invalid(f"the manifest's provider is not {provider}")
    if provider == "gcp" and selector["tee_type"] == "tdx":
        # The client pins MR_OWNER itself (the SHA-384 of Google's PZID payload); chutes-attest
        # then requires MR_CONFIG_ID and MR_OWNER_CONFIG to be zero.
        measurements = manifest.get("measurements")
        identity = measurements.get("td_identity") if isinstance(measurements, dict) else None
        if identity is not None and (not isinstance(identity, dict) or set(identity) - {"xfam"}):
            raise _invalid("a GCP TDX release pins only XFAM in td_identity: the client pins MR_OWNER")
        if manifest.get("gcp_tdx") is not None:
            raise _invalid(
                "a GCP TDX owner-VM release names no keys for the validator's signed instance "
                "identity statement"
            )
    if type(selector["vcpus"]) is not int or type(selector["memory_mib"]) is not int:
        raise _invalid("the selector names an integer shape")
    result = Stage0Entry(entry=copy.deepcopy(entry), raw_manifest=raw, manifest=manifest)
    result.values  # noqa: B018 - the variant values must be computable
    return result


def fresh_entries(envelope, *, profile: str, now=None):
    """The fresh catalog's owner-VM entries: ``(entries, statuses)`` where ``entries`` are the
    active, verified ones and ``statuses`` maps each named release to its status
    (``revoked`` > ``inactive`` > ``active`` when one release is named more than once). None when
    no fresh catalog is given or it does not verify (the caller warns)."""
    from chutes.entrypoint import website_auth as auth

    if envelope is None:
        return None
    try:
        catalog = auth.verified_catalog(
            envelope, profile=profile, public_key=auth._bounded(auth._profile(profile)["publisher"]), now=now
        )
    except (ValueError, OSError, KeyError, TypeError):
        return None
    entries, statuses = [], {}
    rank = {"active": 0, "inactive": 1, "revoked": 2}
    for entry in catalog["entries"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("owner_vm"), dict):
            continue
        selector = entry.get("selector")
        if not isinstance(selector, dict) or selector.get("runtime") != "vm":
            continue
        try:
            verified = verify_entry(entry, allow_inactive=True)
        except ReleaseRefusal:
            continue
        status = "revoked" if entry.get("revoked", False) is not False or entry.get(
            "revoked_at"
        ) is not None else (
            "inactive" if entry.get("status", "active") != "active" else verified.status
        )
        previous = statuses.get(verified.release)
        if previous is None or rank[status] > rank[previous]:
            statuses[verified.release] = status
        if status == "active":
            entries.append(verified)
    return entries, statuses


def select_entry(catalog: dict, selector: dict) -> Stage0Entry:
    """The one verified, active owner-VM entry of an already-verified catalog for ``selector``."""
    matches = [
        entry
        for entry in catalog.get("entries", [])
        if isinstance(entry, dict) and entry.get("selector") == selector
    ]
    if len(matches) != 1:
        raise ReleaseRefusal(
            "stage0_not_approved", "no unique catalog entry matches this VM's stage-0 selector"
        )
    return verify_entry(matches[0])


# --- approvals -----------------------------------------------------------------------------------


def approval_for(entry: Stage0Entry) -> dict:
    """A state ``stage0.approved`` item for a newly approved entry."""
    return {"entry": copy.deepcopy(entry.entry), "variants": [entry.values]}


def stored(state) -> list:
    """``(approval, Stage0Entry, is_next_boot)`` for every approval in the state, each entry
    re-verified (a corrupted stored entry refuses)."""
    items = [(item, False) for item in state["stage0"]["approved"]]
    if state["stage0"]["next_boot"] is not None:
        items.append((state["stage0"]["next_boot"], True))
    result = []
    for approval, next_boot in items:
        try:
            # A stored approval may be marked inactive by now: revocation is decided separately.
            entry = verify_entry(approval["entry"], allow_inactive=True)
        except ReleaseRefusal as exc:
            raise _invalid(f"a stored approval no longer verifies: {exc.text}") from None
        result.append((approval, entry, next_boot))
    return result


@dataclass(frozen=True)
class Resolution:
    entry: Stage0Entry
    next_boot: bool
    rebound: bool


def resolve(state, selector, fresh) -> Resolution:
    """The stage-0 entry for the VM's current ``selector`` (discovery's, e.g. a rebound
    ``stage0_artifact_id``), accepted only when its release is approved (or the pending
    ``next_boot``) and its measurement values are an approved variant of it. ``fresh`` is
    :func:`fresh_entries`' value (or None). ``stage0_not_approved`` otherwise."""
    approvals = stored(state)
    candidates = []
    if fresh is not None:
        candidates.extend(entry for entry in fresh[0] if entry.selector == selector)
    candidates.extend(entry for _, entry, _ in approvals if entry.selector == selector)
    if not candidates:
        raise ReleaseRefusal(
            "stage0_not_approved",
            "this VM boots a stage-0 artifact your client has no approved entry for",
        )
    for candidate in candidates:
        for approval, entry, next_boot in approvals:
            if candidate.release != entry.release:
                continue
            if candidate.values in approval["variants"]:
                return Resolution(
                    entry=candidate,
                    next_boot=next_boot,
                    rebound=candidate.selector != entry.selector,
                )
    release = candidates[0].release
    if any(entry.release == release for _, entry, _ in approvals):
        raise ReleaseRefusal(
            "stage0_not_approved",
            f"release {release} now has other measurement values (a platform update): approve "
            "them with chutes vm boot-update",
        )
    raise ReleaseRefusal(
        "stage0_not_approved", f"release {release} is not approved for this VM"
    )


def unapproved_variants(state, selector, fresh, release: str) -> list:
    """The fresh catalog's active entries of ``release`` (an approved release of this
    VM, not its pending next boot) for this VM's shape and backend whose values are no approved
    variant of it yet: what ``chutes vm boot-update`` would approve (``plan_boot_update``'s
    approval-only step). Empty without a fresh catalog."""
    if fresh is None:
        return []
    found = []
    for approval, entry, next_boot in stored(state):
        if next_boot or entry.release != release:
            continue
        found += [
            item for item in fresh[0]
            if item.release == release and _shape(item.selector, item) == _shape(selector, entry)
            and item.block["backend"] == state["backend"] and item.values not in approval["variants"]
        ]
    return found


def catalog_status(release: str, fresh) -> Optional[str]:
    """The fresh signed catalog's status of ``release`` for the release check:
    ``active``, ``revoked``, ``inactive``, ``unlisted`` (the catalog no longer names it), or None
    (no fresh catalog was delivered, or it did not verify)."""
    if fresh is None:
        return None
    return fresh[1].get(release, "unlisted")


def revocation_warnings(release: str, status: Optional[str]) -> list:
    """The warnings for a status the release check accepts."""
    if status is None:
        return [
            "The signed catalog was not delivered or does not verify: the revocation of stage-0 "
            f"release {release} was not re-checked. Without the catalog, a revocation does not "
            "reach this client."
        ]
    if status == "unlisted":
        return [f"The current signed catalog no longer lists stage-0 release {release}."]
    return []


def revocation(release: str, fresh) -> list:
    """Revocation re-check: ``stage0_revoked`` when a fresh catalog marks the release revoked
    or inactive; warnings when no fresh catalog is reachable or it no longer lists the release.
    (The release check enforces the same through ``Observation.catalog_status``.)"""
    status = catalog_status(release, fresh)
    if status in ("revoked", "inactive"):
        raise ReleaseRefusal(
            "stage0_revoked",
            f"the signed catalog marks stage-0 release {release} {status}: run chutes vm "
            "boot-update while the VM is stopped",
        )
    return revocation_warnings(release, status)


def _shape(selector, entry: Stage0Entry):
    """What an update keeps: the VM's size as its ``selector`` names it, and the GPUs that ``entry``
    signs, by model, number and shape. One-GPU VMs on the two halves of a GPU board have the same
    size, but other GPU slots and another RTMR0. SEV-SNP VMs of one size have another launch
    measurement on each processor family (``processor_model``; None on TDX)."""
    gpu = entry.gpu or {}
    return (selector["tee_type"], selector["vcpus"], selector["memory_mib"],
            gpu.get("profile_id"), gpu.get("shape_id"), gpu.get("identifiers"), gpu.get("count"),
            entry.values.get("processor_model"))


def _diff_lines(old: Stage0Entry, new: Stage0Entry) -> list:
    lines = [f"Release: {old.release} -> {new.release}"]
    for name in ("kernel_release", "seed"):
        if old.block[name] != new.block[name]:
            lines.append(f"{name}: {old.block[name]} -> {new.block[name]}")
    for name, value in sorted(new.values.items()):
        if old.values.get(name) != value:
            lines.append(f"{name}: {old.values.get(name)} -> {value}")
    return lines


@dataclass(frozen=True)
class BootUpdatePlan:
    kind: str  # "variant" (approval only) | "release" | "cancel"
    stage0: dict
    lines: list
    target: Optional[Stage0Entry]


def plan_boot_update(state, selector, fresh, *, release=None, cancel=False) -> BootUpdatePlan:
    """``boot-update`` (the VM is stopped; the caller checks): ``cancel`` drops a pending
    ``next_boot`` the platform has not started applying; a new variant of an approved release for
    this VM's shape is approval only (``kind == "variant"``); else a new release becomes
    ``next_boot``: the named active ``release``, else one whose ``supersedes`` contains the current
    release (the downgrade rule). The current approval is dropped after the first unlock under it.
    """
    stage0 = copy.deepcopy(state["stage0"])
    if cancel:
        if stage0["next_boot"] is None:
            raise ReleaseRefusal("boot_update_nothing_pending", "no boot update is pending")
        dropped = stage0["next_boot"]["entry"]["owner_vm"]["release"]
        stage0["next_boot"] = None
        return BootUpdatePlan("cancel", stage0, [
            f"Cancel the pending release {dropped} (possible only until the platform starts "
            "applying it, shortly after the approval)."
        ], None)
    if fresh is None:
        raise ReleaseRefusal(
            "boot_update_catalog_unavailable",
            "a boot update needs the current signed catalog, which could not be verified",
        )
    approvals = stored(state)
    current = [entry for approval, entry, nb in approvals if not nb]
    current_release = current[0].release
    shape = _shape(selector, current[0])
    shaped = [entry for entry in fresh[0] if _shape(entry.selector, entry) == shape
              and entry.block["backend"] == state["backend"]]
    if release is None or release == current_release:
        # Approval only: values of an approved release that are no approved variant of it.
        for index, (approval, entry, nb) in enumerate(approvals):
            if nb:
                continue
            news = [
                item for item in shaped
                if item.release == entry.release and item.values not in approval["variants"]
            ]
            if news:
                target = news[0]
                stage0["approved"][index]["variants"].append(target.values)
                lines = [f"Approve platform variant of release {entry.release} "
                         f"({target.block['variant'] or 'unnamed'}); no disk change:"]
                lines += _diff_lines(entry, target)[1:]
                return BootUpdatePlan("variant", stage0, lines, target)
        if release == current_release:
            raise ReleaseRefusal(
                "boot_update_nothing_new", f"release {release} has no unapproved variant"
            )
    if release is None:
        targets = [entry for entry in shaped if current_release in entry.block["supersedes"]]
        names = sorted({entry.release for entry in targets})
        if not names:
            raise ReleaseRefusal(
                "boot_update_nothing_new",
                f"no active release supersedes {current_release} for this VM's shape",
            )
        if len(names) > 1:
            # The newest one supersedes the others; otherwise the owner chooses.
            newest = [name for name in names if all(
                other == name or other in next(e for e in targets if e.release == name).block["supersedes"]
                for other in names
            )]
            if len(newest) != 1:
                raise ReleaseRefusal(
                    "boot_update_ambiguous",
                    f"several releases supersede {current_release} ({', '.join(names)}): use --release",
                )
            names = newest
        target_release = names[0]
    else:
        target_release = release
    targets = [entry for entry in shaped if entry.release == target_release]
    if not targets:
        status = fresh[1].get(target_release)
        raise ReleaseRefusal(
            "boot_update_target_unavailable",
            f"release {target_release} is not an active release for this VM's shape"
            + (f" (it is {status})" if status else ""),
        )
    if len({json.dumps(entry.values, sort_keys=True) for entry in targets}) != 1:
        raise ReleaseRefusal(
            "boot_update_ambiguous", f"release {target_release} has several variants for this shape"
        )
    target = targets[0]
    stage0["next_boot"] = approval_for(target)
    lines = ["Boot update (applies at the next Start; your OS volume is unchanged):"]
    lines += _diff_lines(current[0], target)
    if release is not None and current_release not in target.block["supersedes"]:
        lines.append(
            f"Note: {target_release} does not supersede {current_release}; you chose it explicitly."
        )
    return BootUpdatePlan("release", stage0, lines, target)


def reconcile(state: dict) -> Optional[dict]:
    """The ``stage0`` block after promotion when this client already holds a result
    stage 0 of the pending ``next_boot`` release produced (a first unlock under it that may have
    lost its commit response), else None."""
    pending, nxt = state["pending_claim"], state["stage0"]["next_boot"]
    if (
        nxt is None
        or pending is None
        or pending["result_sha256"] is None
        or pending["stage0_release"] != nxt["entry"]["owner_vm"]["release"]
    ):
        return None
    return promote(state["stage0"], pending["stage0_release"])


def promote(stage0: dict, booted_release: str) -> dict:
    """After the first unlock under ``next_boot``: it becomes the only approval (the old release
    is dropped)."""
    stage0 = copy.deepcopy(stage0)
    pending = stage0["next_boot"]
    if pending is not None and pending["entry"]["owner_vm"]["release"] == booted_release:
        stage0["approved"] = [pending]
        stage0["next_boot"] = None
    return stage0
