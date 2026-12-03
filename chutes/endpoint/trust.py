"""An endpoint caller's trust file, ``chutes.endpoint-trust.v1``, written by ``chutes endpoint trust
save`` after checking the website's trust record against the signed catalog (GCP) or the release
receipt (bare metal). Closed and typed: ``endpoint`` (owner, mode, routes, callers), ``pins`` and
``deployment``. Every listed caller is trusted as much as the owner's code; a call is refused when
the endpoint's current view differs from the file (``compare_view``).

An endpoint on its owner's own TDX VM gets ``chutes.endpoint-trust.v3`` (adds ``endpoint.kind``,
``vm`` and ``output_check``), saved from ``chutes.endpoint-trust-record.v2``; its save requires
``--measurement-key-sha256``, the out-of-band confirmation of the owner's measurement key.

The file is canonical JSON, mode 0600 in a mode-0700 directory (``$CHUTES_ENDPOINTS_DIR``, else
``~/.chutes/endpoints``), named ``<endpoint id>.json`` and written once (create-only).
"""

from __future__ import annotations

import base64
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Optional

from chutes.entrypoint import owner_trust

SCHEMA = "chutes.endpoint-trust.v1"
# A TDX VM endpoint's file (only those; container endpoints write v1).
SCHEMA_V3 = "chutes.endpoint-trust.v3"
SCHEMAS = (SCHEMA, SCHEMA_V3)
RECORD_SCHEMA = "chutes.endpoint-trust-record.v1"
RECORD_SCHEMA_V2 = "chutes.endpoint-trust-record.v2"
TOP_KEYS = frozenset({"schema", "saved", "endpoint", "pins", "deployment"})
SAVED_KEYS = frozenset({"at", "client", "profile", "origin", "validator_origin"})
ENDPOINT_KEYS = frozenset({"endpoint_id", "owner", "mode", "routes", "callers"})
# The validator's upper bound on an isolated endpoint's caller set.
MAX_CALLERS = 64
PINS_KEYS = frozenset({"image_digests", "code_sha256s", "container_root"})
ROUTE_KEYS = frozenset({"path", "stream"})
DEPLOYMENT_KEYS = frozenset(
    {
        "destination",
        "review_id",
        "job_id",
        "workload",
        "platform",
        "instance_policy",
        "manifest",
        "anchors",
    }
)
WORKLOAD_KEYS = frozenset({"image_id", "container_manifest_digest", "code_sha256"})
LAUNCH_KEYS = frozenset(
    {
        "destination",
        "review_id",
        "job_id",
        "owner",
        "offer",
        "catalog_selector",
        "pool",
        "platform",
        "workload",
    }
)
RECORD_KEYS = frozenset(
    {"schema", "endpoint", "launch", "receipts", "transparency_log", "trust_catalog"}
)
POOL_KEYS = frozenset({"tee_type", "release_id", "image_sha256", "receipt_ids"})
MODES = ("owner", "isolated")
DESTINATIONS = ("gcp", "bare_metal")
CONTAINER_ROOT = owner_trust.CONTAINER_ROOT
MAX_FILE_BYTES = 512 * 1024
MAX_ROUTES = 64
MAX_PINS = 16
# The validator's route grammar (lower case only, as the runtime's cord paths are).
_ROUTE = re.compile(r"(/[a-z][a-z0-9_-]*)+")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")

# The site validator a profile's endpoints are called at, and the CA its TLS certificate chains
# to (package data beside the profile's catalog publisher key). Callers use the site origin
# itself; its certificate names the IP only.
VALIDATOR_ORIGINS = {"vms": "https://34.72.151.153"}
VALIDATOR_CAS = {"vms": "vms-validator-ca.pem"}


class EndpointTrustRefusal(ValueError):
    """A trust-file refusal with its code: ``Endpoint trust refused (<code>): <text>``."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Endpoint trust refused ({code}): {text}")


def _invalid(text: str) -> EndpointTrustRefusal:
    return EndpointTrustRefusal("endpoint_trust_invalid", text)


def validator_ca_path(profile) -> Optional[Path]:
    """The site validator CA built into this client for ``profile`` (None: no built-in one)."""
    name = VALIDATOR_CAS.get(profile)
    if name is None:
        return None
    from chutes.entrypoint import website_auth

    return Path(website_auth.__file__).with_name(name)


def endpoints_dir() -> Path:
    """``$CHUTES_ENDPOINTS_DIR``, else ``~/.chutes/endpoints``."""
    configured = os.environ.get("CHUTES_ENDPOINTS_DIR")
    return Path(configured) if configured else Path.home() / ".chutes" / "endpoints"


def ensure_endpoints_dir() -> Path:
    """The endpoint trust directory, created mode 0700; refused unless it is a directory (not a
    symlink) owned by you that no one else can read or write."""
    directory = endpoints_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(
            f"The endpoint trust directory {directory} must be owned by you with mode 0700."
        )
    return directory


def canonical_endpoint_id(value) -> str:
    """The endpoint id (a chute id) in its canonical spelling, else ``ValueError``."""
    canonical = owner_trust.canonical_uuid(value)
    if canonical is None:
        raise ValueError("An endpoint id is the endpoint's chute id (a UUID).")
    return canonical


def default_path(endpoint_id) -> Path:
    return endpoints_dir() / f"{canonical_endpoint_id(endpoint_id)}.json"


# --- validation ----------------------------------------------------------------------------------


def _closed(value, keys, name):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def valid_route_path(path) -> bool:
    """An exact endpoint path in the validator's grammar (``^(/[a-z][a-z0-9_-]*)+$``), at most
    200 characters."""
    return isinstance(path, str) and len(path) <= 200 and _ROUTE.fullmatch(path) is not None


def validate_routes(value, name="routes") -> list:
    """1 to 64 declared routes ``{path, stream}``: exact paths, unique, ``stream`` a boolean."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ROUTES:
        raise ValueError(f"{name} must list 1 to {MAX_ROUTES} routes")
    seen = set()
    for index, route in enumerate(value):
        _closed(route, ROUTE_KEYS, f"{name}[{index}]")
        if not valid_route_path(route["path"]):
            raise ValueError(f"{name}[{index}].path is not a declared endpoint path")
        if type(route["stream"]) is not bool:
            raise ValueError(f"{name}[{index}].stream must be true or false")
        if route["path"] in seen:
            raise ValueError(f"{name} repeats {route['path']}")
        seen.add(route["path"])
    return value


def validate_callers(value, mode, owner, name="callers") -> list:
    """An endpoint's caller set: distinct canonical user ids; isolated mode 1 to 64 accounts, never
    the owner; owner mode none (the validator's caller rules)."""
    if not isinstance(value, list) or len(value) > MAX_CALLERS:
        raise ValueError(f"{name} must list at most {MAX_CALLERS} user ids")
    for index, item in enumerate(value):
        if owner_trust.canonical_uuid(item) != item:
            raise ValueError(f"{name}[{index}] must be a lowercase hyphenated user id")
    if len(set(value)) != len(value):
        raise ValueError(f"{name} repeats a caller")
    if mode == "isolated" and (not value or owner in value):
        raise ValueError(f"{name} of an isolated endpoint lists 1 or more callers, never the owner")
    if mode == "owner" and value:
        raise ValueError(f"{name} of an owner-mode endpoint is empty")
    return value


def _pin_list(value, pattern, name) -> list:
    if (
        not isinstance(value, list)
        or len(value) > MAX_PINS
        or any(not isinstance(item, str) or pattern.fullmatch(item) is None for item in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError(f"{name} must list at most {MAX_PINS} distinct values of its grammar")
    return value


def _workload(value, name) -> dict:
    """The launch record's workload: image id, image digest, code hash; ``container_root`` only
    as true."""
    root = isinstance(value, dict) and CONTAINER_ROOT in value
    _closed(value, WORKLOAD_KEYS | ({CONTAINER_ROOT} if root else set()), name)
    if root and value[CONTAINER_ROOT] is not True:
        raise ValueError(f"{name}.{CONTAINER_ROOT} is present only as true")
    owner_trust._text(value["image_id"], f"{name}.image_id")
    owner_trust._digest(value["container_manifest_digest"], f"{name}.container_manifest_digest")
    owner_trust._hex64(value["code_sha256"], f"{name}.code_sha256")
    return value


def validate_deployment(value, owner) -> dict:
    """The ``deployment`` block: GCP's platform, instance policy and manifest blocks or bare
    metal's platform, manifest and anchors blocks (``owner_trust``'s validators), consistent with
    each other; the recorded review, job (``uuid5(owner, review)``) and workload. Raises
    ``ValueError``."""
    _closed(value, DEPLOYMENT_KEYS, "deployment")
    owner_trust._one_of(value["destination"], DESTINATIONS, "deployment.destination")
    owner_trust._uuid_text(value["review_id"], "deployment.review_id")
    owner_trust._uuid_text(value["job_id"], "deployment.job_id")
    if value["job_id"] != owner_trust.job_id_for(owner, value["review_id"]):
        raise ValueError("deployment.job_id is not uuid5(owner, review_id)")
    _workload(value["workload"], "deployment.workload")
    if value["destination"] == "bare_metal":
        platform = owner_trust._bare_metal_platform(value["platform"], "deployment.platform")
        if value["instance_policy"] is not None:
            raise ValueError("deployment.instance_policy must be null on bare metal")
        owner_trust.validate_bm_manifest(value["manifest"], platform)
        owner_trust.validate_bm_anchors(value["anchors"])
        return value
    platform = owner_trust._platform(value["platform"], "deployment.platform")
    policy = owner_trust.validate_instance_policy(value["instance_policy"])
    manifest = owner_trust.validate_gcp_manifest(value["manifest"])
    if value["anchors"] is not None:
        raise ValueError("deployment.anchors must be null on GCP")
    document = owner_trust._manifest_document(
        base64.b64decode(manifest["manifest_b64"], validate=True), "manifest.manifest_b64"
    )
    problems = [
        name
        for name, ok in (
            ("instance_policy.tee_type", policy["tee_type"] == platform["tee_type"]),
            (
                "manifest.selector.tee_type",
                manifest["selector"]["tee_type"] == platform["tee_type"],
            ),
            ("manifest provider", document.get("provider") == "gcp"),
            ("manifest tee_type", document.get("tee_type") == platform["tee_type"]),
            ("manifest image_sha256", document.get("image_sha256") == platform["image_sha256"]),
            (
                "manifest measurement_name",
                document.get("measurement_name") == platform["measurement_name"],
            ),
        )
        if not ok
    ]
    if problems:
        raise ValueError("deployment blocks differ: " + ", ".join(problems))
    return value


def validate(value) -> dict:
    """A ``chutes.endpoint-trust.v1`` document: closed blocks, the deployment valid
    (:func:`validate_deployment`), and the pins consistent with its workload. Raises
    :class:`EndpointTrustRefusal`."""
    if not isinstance(value, dict) or value.get("schema") not in SCHEMAS:
        raise _invalid(f"The endpoint trust file's schema is not {SCHEMA_V3} or {SCHEMA}.")
    if value["schema"] == SCHEMA_V3:
        return validate_v3(value)
    try:
        _closed(value, TOP_KEYS, "the endpoint trust file")
        saved = _closed(value["saved"], SAVED_KEYS, "saved")
        for name in ("client", "profile", "origin"):
            owner_trust._text(saved[name], f"saved.{name}")
        owner_trust._number(saved["at"], "saved.at")
        if saved["validator_origin"] is not None:
            owner_trust._text(saved["validator_origin"], "saved.validator_origin")
        endpoint = _closed(value["endpoint"], ENDPOINT_KEYS, "endpoint")
        owner_trust._uuid_text(endpoint["endpoint_id"], "endpoint.endpoint_id")
        owner_trust._uuid_text(endpoint["owner"], "endpoint.owner")
        owner_trust._one_of(endpoint["mode"], MODES, "endpoint.mode")
        validate_routes(endpoint["routes"], "endpoint.routes")
        validate_callers(
            endpoint["callers"], endpoint["mode"], endpoint["owner"], "endpoint.callers"
        )
        if endpoint["callers"] != sorted(endpoint["callers"]):
            raise ValueError("endpoint.callers must be sorted")
        pins = _closed(value["pins"], PINS_KEYS, "pins")
        _pin_list(pins["image_digests"], _DIGEST, "pins.image_digests")
        _pin_list(pins["code_sha256s"], _HEX64, "pins.code_sha256s")
        if type(pins["container_root"]) is not bool:
            raise ValueError("pins.container_root must be true or false")
        deployment = validate_deployment(value["deployment"], endpoint["owner"])
    except (ValueError, TypeError) as exc:
        raise _invalid(f"The endpoint trust file is not valid: {exc}.") from None
    workload = deployment["workload"]
    problems = [
        name
        for name, ok in (
            (
                "image_digests",
                not pins["image_digests"]
                or workload["container_manifest_digest"] in pins["image_digests"],
            ),
            (
                "code_sha256s",
                not pins["code_sha256s"] or workload["code_sha256"] in pins["code_sha256s"],
            ),
            ("container_root", pins["container_root"] == (workload.get(CONTAINER_ROOT) is True)),
        )
        if not ok
    ]
    if problems:
        raise _invalid(
            "The endpoint trust file's pins differ from its deployment: "
            + ", ".join(problems)
            + "."
        )
    return value


def _signed_entries(deployment) -> list:
    """``(manifest bytes, signature text, key PEM)`` of each signed manifest of the deployment."""
    manifest = deployment["manifest"]
    entries = manifest["entries"] if deployment["destination"] == "bare_metal" else [manifest]
    return [
        (
            base64.b64decode(entry["manifest_b64"], validate=True),
            entry["manifest_signature"],
            entry["manifest_key_pem"],
        )
        for entry in entries
    ]


def _verify_manifest_signatures(deployment) -> None:
    """Each signed manifest under the key the same block names (corruption, as ``chutes connect``
    re-checks a v2 file's manifest; the catalog key was checked at save)."""
    from chutes.entrypoint import website_auth

    for raw, signature, key in _signed_entries(deployment):
        try:
            website_auth.verify_signature(
                raw, base64.b64decode(signature, validate=True), key.encode()
            )
        except (ValueError, TypeError) as exc:
            raise _invalid(
                f"A signed manifest in the endpoint trust file does not verify ({exc})."
            ) from None


class EndpointTrust:
    """A loaded endpoint trust file."""

    __slots__ = ("path", "raw", "value", "sha256")

    def __init__(self, path, raw: bytes, value: dict):
        self.path, self.raw, self.value = Path(path), raw, value
        self.sha256 = hashlib.sha256(raw).hexdigest()

    @property
    def endpoint_id(self) -> str:
        return self.value["endpoint"]["endpoint_id"]

    @property
    def kind(self) -> str:
        """``tdx-vm`` for a v3 file (your own TDX VM endpoint), ``container`` for v1."""
        return self.value["endpoint"]["kind"] if self.value["schema"] == SCHEMA_V3 else "container"

    @property
    def vm(self) -> Optional[dict]:
        """A v3 file's ``vm`` block (the image, the measurement key, the machine type and region,
        the signed platform entry); None for a container endpoint's file."""
        return self.value.get("vm")

    @property
    def vm_platform(self) -> Optional[dict]:
        """A v3 file's ``chutes.cvm-platform.v1`` document (decoded from its signed manifest)."""
        vm = self.vm
        if vm is None:
            return None
        return json.loads(base64.b64decode(vm["platform"]["manifest_b64"], validate=True))

    @property
    def output_check(self) -> Optional[dict]:
        """The caller's extractive-output check (``{"rule", "markers"}``), or None: off (every
        v1 file, and a v3 file saved without it)."""
        return self.value.get("output_check")

    @property
    def owner(self) -> str:
        return self.value["endpoint"]["owner"]

    @property
    def mode(self) -> str:
        return self.value["endpoint"]["mode"]

    @property
    def routes(self) -> list:
        return self.value["endpoint"]["routes"]

    @property
    def callers(self) -> list:
        """The caller set saved for this endpoint (sorted; empty in owner mode)."""
        return self.value["endpoint"]["callers"]

    @property
    def callers_sha256(self) -> Optional[str]:
        """An isolated endpoint's caller-set digest, the value its machine's runtime statement
        must state (``workload.endpoint_isolation.callers_sha256``: sha256 of
        ``"chutes-endpoint-callers-v1\\0"`` and the sorted caller ids joined by commas,
        ``chutes_attest.statement.endpoint_callers_sha256``); None in owner mode."""
        if self.mode != "isolated":
            return None
        from chutes_attest.statement import endpoint_callers_sha256

        return endpoint_callers_sha256(self.callers)

    def route(self, path) -> Optional[dict]:
        return next((route for route in self.routes if route["path"] == path), None)

    @property
    def profile(self) -> str:
        return self.value["saved"]["profile"]

    @property
    def validator_origin(self) -> Optional[str]:
        return self.value["saved"]["validator_origin"]

    @property
    def pins(self) -> dict:
        return self.value["pins"]

    @property
    def deployment(self) -> dict:
        return self.value["deployment"]

    @property
    def bare_metal(self) -> bool:
        return self.deployment["destination"] == "bare_metal"

    @property
    def platform(self) -> dict:
        return self.deployment["platform"]

    @property
    def instance_policy(self) -> Optional[dict]:
        return self.deployment["instance_policy"]

    def manifests(self) -> list:
        """The signed manifest bytes: GCP's one base image, or the pool release's measured
        profiles in file order."""
        return [raw for raw, _, _ in _signed_entries(self.deployment)]

    def receipt_context(self) -> dict:
        """Bare metal: the runtime statement check's ``receipt`` block (the file's anchors
        without ``source``, its policy, receipt ids and receipt; ``owner_trust.receipt_context``'s
        shape). Copies."""
        anchors = self.deployment["anchors"]
        return copy.deepcopy(
            {
                "anchors": {
                    name: anchors[name]
                    for name in (
                        "receipt_public_keys",
                        "provenance_public_key",
                        "l0_publisher_registry",
                        "transparency_checkpoint",
                    )
                },
                "policy": anchors["policy"],
                "receipt_ids": anchors["receipt_ids"],
                "receipts": anchors["receipts"],
            }
        )


def load(path) -> EndpointTrust:
    """The loader: ``O_RDONLY|O_NOFOLLOW``, a regular file owned by you and not writable by group
    or others, at most 512 KiB, JSON, :func:`validate` and the manifests' signatures."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        reason = (
            "a symbolic link" if exc.errno == errno.ELOOP else (exc.strerror or type(exc).__name__)
        )
        raise EndpointTrustRefusal(
            "endpoint_trust_unreadable", f"Cannot read the endpoint trust file {path}: {reason}."
        ) from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            problem = "not a regular file"
        elif info.st_uid != os.getuid():
            problem = "not owned by you"
        elif info.st_mode & 0o022:
            problem = "writable by others"
        else:
            problem = None
        if problem is not None:
            raise EndpointTrustRefusal(
                "endpoint_trust_unreadable", f"The endpoint trust file {path} is {problem}."
            )
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise EndpointTrustRefusal(
            "endpoint_trust_unreadable",
            f"The endpoint trust file {path} exceeds {MAX_FILE_BYTES} bytes.",
        )
    try:
        value = owner_trust._parse(raw)
    except (ValueError, UnicodeDecodeError):
        raise _invalid(f"The endpoint trust file {path} is not JSON.") from None
    validate(value)
    if value["schema"] == SCHEMA_V3:
        _verify_platform_signature(value["vm"]["platform"])
    else:
        _verify_manifest_signatures(value["deployment"])
    return EndpointTrust(path, raw, value)


# --- the website's endpoint trust record -----------------------------------------------------------


def _inconsistent(text) -> EndpointTrustRefusal:
    return EndpointTrustRefusal(
        "endpoint_trust_record_inconsistent",
        f"The website's trust record for this endpoint is not consistent: {text}. Nothing was "
        "written.",
    )


def _view(value, endpoint_id) -> dict:
    """The validator's endpoint view the record carries: only what the file keeps is read, each
    field checked."""
    if not isinstance(value, dict):
        raise ValueError("its endpoint is not a JSON object")
    if value.get("endpoint_id") != endpoint_id or value.get("chute_id") != endpoint_id:
        raise ValueError("its endpoint is another endpoint")
    if owner_trust.canonical_uuid(value.get("owner_id")) != value.get("owner_id"):
        raise ValueError("its endpoint names no owner user id")
    if value.get("mode") not in MODES:
        raise ValueError("its endpoint mode is neither owner nor isolated")
    validate_routes(value.get("routes"), "endpoint.routes")
    validate_callers(value.get("callers"), value["mode"], value["owner_id"], "endpoint.callers")
    return value


def compare_view(trust, view) -> list:
    """What the endpoint's current view (the validator's, as the website relays it) names
    differently from the trust file: ``owner``, ``mode``, ``routes`` or ``callers`` (as sets).
    A view that is not one of this endpoint raises ``ValueError``. A v3 file (a TDX VM endpoint)
    is compared by :func:`compare_vm_view`."""
    if trust.kind == VM_KIND:
        return compare_vm_view(trust, view)
    current = _view(view, trust.endpoint_id)
    return [
        name
        for name, ok in (
            ("owner", current["owner_id"] == trust.owner),
            ("mode", current["mode"] == trust.mode),
            (
                "routes",
                {(r["path"], r["stream"]) for r in current["routes"]}
                == {(r["path"], r["stream"]) for r in trust.routes},
            ),
            ("callers", set(current["callers"]) == set(trust.callers)),
        )
        if not ok
    ]


def caller_changes(trust, view) -> tuple[list, list]:
    """``(added, removed)``: the current view's callers that the trust file does not list, and the
    trust file's callers the view no longer lists (sorted)."""
    current = set(view.get("callers") or [])
    saved = set(trust.callers)
    return sorted(current - saved), sorted(saved - current)


def _offer(value) -> dict:
    """The launch's GCP offer: ``chutes.gcp-deploy-trust-record.v1``'s offer block."""
    offer = _closed(value, owner_trust.RECORD_OFFER_KEYS, "launch.offer")
    owner_trust._text(offer["id"], "launch.offer.id")
    owner_trust._hex64(offer["policy_sha256"], "launch.offer.policy_sha256")
    owner_trust._text(offer["zone"], "launch.offer.zone")
    owner_trust._one_of(
        offer["provider_identity_assurance"],
        owner_trust.ASSURANCES,
        "launch.offer.provider_identity_assurance",
    )
    owner_trust._text(offer["image"], "launch.offer.image")
    owner_trust._text(offer["image_version"], "launch.offer.image_version")
    return offer


def _pool_platform(value) -> dict:
    """The launch's pool platform: ``chutes.pool-job-trust-record.v1``'s platform block."""
    platform = _closed(value, owner_trust.POOL_PLATFORM_KEYS, "launch.platform")
    owner_trust._one_of(platform["provider"], ("bare-metal",), "launch.platform.provider")
    owner_trust._one_of(platform["tee_type"], owner_trust.TEE_TYPES, "launch.platform.tee_type")
    owner_trust._one_of(
        platform["deployment_model"], ("model-b",), "launch.platform.deployment_model"
    )
    owner_trust._text(platform["release_id"], "launch.platform.release_id")
    owner_trust._hex64(platform["image_sha256"], "launch.platform.image_sha256")
    return platform


def _gcp_deployment(profile, launch, record) -> dict:
    platform = owner_trust._platform(launch["platform"], "launch.platform")
    offer = _offer(launch["offer"])
    if launch["pool"] is not None or record["receipts"] is not None:
        raise ValueError("a GCP launch names no pool and no receipts")
    selector, raw, signature, key, catalog = owner_trust.check_gcp_base_image(
        profile, platform, offer, record["trust_catalog"]
    )
    if launch["catalog_selector"] != selector:
        raise ValueError("its catalog selector is not the offer's base image")
    return {
        "platform": dict(platform),
        "instance_policy": {
            "provider": "gcp",
            "tee_type": platform["tee_type"],
            "zone": offer["zone"],
            "provider_identity_assurance": offer["provider_identity_assurance"],
        },
        "manifest": {
            "selector": dict(selector),
            "manifest_b64": base64.b64encode(raw).decode("ascii"),
            "manifest_signature": signature,
            "manifest_key_pem": key,
            "catalog": dict(catalog),
        },
        "anchors": None,
    }


def _pool_deployment(profile, launch, record) -> dict:
    platform = _pool_platform(launch["platform"])
    pool = _closed(launch["pool"], POOL_KEYS, "launch.pool")
    ids = pool["receipt_ids"]
    if not isinstance(ids, list) or not 1 <= len(ids) <= 8:
        raise ValueError("launch.pool.receipt_ids must name 1 to 8 receipts")
    for index, receipt_id in enumerate(ids):
        owner_trust._hex64(receipt_id, f"launch.pool.receipt_ids[{index}]")
    if any(pool[name] != platform[name] for name in ("tee_type", "release_id", "image_sha256")):
        raise ValueError("its pool differs from its platform")
    if launch["offer"] is not None or launch["catalog_selector"] is not None:
        raise ValueError("a bare-metal launch names no offer and no catalog selector")
    receipt, anchors, checkpoint, entries, catalog = owner_trust.check_pool_release(
        profile,
        platform,
        ids,
        record["receipts"],
        record["transparency_log"],
        record["trust_catalog"],
    )
    value = anchors.value
    return {
        "platform": {
            **{name: platform[name] for name in owner_trust.POOL_PLATFORM_KEYS},
            "measurement_names": [entry[4] for entry in entries],
        },
        "instance_policy": None,
        "manifest": {
            "entries": [
                {
                    "selector": dict(selector),
                    "manifest_b64": base64.b64encode(raw).decode("ascii"),
                    "manifest_signature": signature,
                    "manifest_key_pem": key,
                }
                for selector, raw, signature, key, _ in entries
            ],
            "catalog": dict(catalog),
        },
        "anchors": {
            "source": {"anchors_sha256": anchors.sha256},
            "receipt_public_keys": copy.deepcopy(value["receipt_public_keys"]),
            "provenance_public_key": copy.deepcopy(value["provenance_public_key"]),
            "l0_publisher_registry": copy.deepcopy(value["l0_publisher_registry"]),
            "transparency_checkpoint": copy.deepcopy(checkpoint),
            "policy": copy.deepcopy(value["policy"]),
            "receipt_ids": [receipt["receipt_id"]],
            "receipts": [copy.deepcopy(receipt)],
        },
    }


def document_from_record(
    profile, endpoint_id, record, *, image_digests=(), code_sha256s=(), callers=None, now=None
) -> dict:
    """The checked ``chutes.endpoint-trust.v1`` document of the website's endpoint trust record,
    or :class:`EndpointTrustRefusal` before anything is written (an inconsistent record, a failed
    base-image or receipt check, or pins that do not include what the launch record names or a
    ``callers`` pin that is not exactly the endpoint's)."""
    from chutes.entrypoint import website_auth as auth

    if (
        not isinstance(record, dict)
        or not RECORD_KEYS <= set(record)
        or record.get("schema") != RECORD_SCHEMA
    ):
        raise _inconsistent(f"it is not {RECORD_SCHEMA}")
    try:
        view = _view(record["endpoint"], endpoint_id)
        owner = view["owner_id"]
        launch = record["launch"]
        if not isinstance(launch, dict) or not LAUNCH_KEYS <= set(launch):
            raise ValueError("its launch record is incomplete")
        if launch["owner"] != owner:
            raise ValueError("its launch record names another owner than the endpoint's")
        owner_trust._uuid_text(launch["review_id"], "launch.review_id")
        if launch["job_id"] != owner_trust.job_id_for(owner, launch["review_id"]):
            raise ValueError("its launch record's job is not uuid5(owner, review id)")
        workload = _workload(copy.deepcopy(launch["workload"]), "launch.workload")
        owner_trust._one_of(launch["destination"], DESTINATIONS, "launch.destination")
        if record["trust_catalog"] is None:
            raise ValueError("it carries no signed trust catalog")
        blocks = (
            _gcp_deployment(profile, launch, record)
            if launch["destination"] == "gcp"
            else _pool_deployment(profile, launch, record)
        )
    except owner_trust.TrustFileRefusal:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise _inconsistent(str(exc)) from None
    digests, codes = list(dict.fromkeys(image_digests)), list(dict.fromkeys(code_sha256s))
    for item in digests:
        if _DIGEST.fullmatch(item) is None:
            raise ValueError(
                f"--image-digest {item!r} is not sha256: and 64 lowercase hexadecimal characters"
            )
    for item in codes:
        if _HEX64.fullmatch(item) is None:
            raise ValueError(f"--code-sha256 {item!r} is not 64 lowercase hexadecimal characters")
    if digests and workload["container_manifest_digest"] not in digests:
        raise EndpointTrustRefusal(
            "endpoint_trust_pin_mismatch",
            "The website's launch record says this endpoint runs image "
            f"{workload['container_manifest_digest']}, which is not an --image-digest you pinned. "
            "Nothing was written.",
        )
    if codes and workload["code_sha256"] not in codes:
        raise EndpointTrustRefusal(
            "endpoint_trust_pin_mismatch",
            f"The website's launch record says this endpoint runs code {workload['code_sha256']}, "
            "which is not a --code-sha256 you pinned. Nothing was written.",
        )
    if callers is not None:
        pinned = set()
        for item in callers:
            canonical = owner_trust.canonical_uuid(item)
            if canonical is None:
                raise ValueError(f"--callers {item!r} is not a user id (a UUID)")
            pinned.add(canonical)
        if pinned != set(view["callers"]):
            raise EndpointTrustRefusal(
                "endpoint_trust_pin_mismatch",
                "The endpoint's callers are "
                + (", ".join(sorted(view["callers"])) or "none")
                + ", not exactly the --callers you pinned. Every listed caller is trusted as much "
                "as the owner's code. Nothing was written.",
            )
    value = {
        "schema": SCHEMA,
        "saved": {
            "at": time.time() if now is None else now,
            "client": owner_trust._client_version(),
            "profile": profile,
            "origin": auth._profile(profile)["origin"],
            "validator_origin": VALIDATOR_ORIGINS.get(profile),
        },
        "endpoint": {
            "endpoint_id": endpoint_id,
            "owner": owner,
            "mode": view["mode"],
            "routes": [{"path": r["path"], "stream": r["stream"]} for r in view["routes"]],
            "callers": sorted(view["callers"]),
        },
        "pins": {
            "image_digests": digests or [workload["container_manifest_digest"]],
            "code_sha256s": codes or [workload["code_sha256"]],
            "container_root": workload.get(CONTAINER_ROOT) is True,
        },
        "deployment": {
            "destination": launch["destination"],
            "review_id": launch["review_id"],
            "job_id": launch["job_id"],
            "workload": workload,
            **blocks,
        },
    }
    validate(value)
    return value


def write_once(endpoint_id, value) -> EndpointTrust:
    """Write the checked document create-only (``owner_trust.write_create_only``) and load it back.
    ``FileExistsError`` when a file for the endpoint exists."""
    data = owner_trust.canonical_bytes(value)
    if len(data) > MAX_FILE_BYTES:
        raise _invalid(
            f"The endpoint trust file would be {len(data)} bytes, more than {MAX_FILE_BYTES}."
        )
    validate(owner_trust._parse(data))
    directory = ensure_endpoints_dir()
    owner_trust.remove_stale_temps(directory, endpoint_id)
    path = owner_trust.write_create_only(directory, endpoint_id, data)
    return load(path)


# --- your own TDX VM endpoints: chutes.endpoint-trust.v3 -------------------------------------------

# The kind in a v3 file, and in the validator's and the website's views.
VM_KIND = "tdx-vm"
VIEW_VM_KIND = "tdx_vm"
VM_DESTINATION = "gcp-tdx-vm"
VM_SERVICE_PORT = 8080
V3_TOP_KEYS = frozenset({"schema", "saved", "endpoint", "vm", "output_check", "deployment"})
V3_ENDPOINT_KEYS = ENDPOINT_KEYS | {"kind"}
VM_KEYS = frozenset(
    {
        "image_id",
        "image_sha256",
        "measurement_key",
        "measurement_key_sha256",
        "machine_type",
        "region",
        "platform",
    }
)
VM_PLATFORM_KEYS = frozenset(
    {"selector", "manifest_b64", "manifest_signature", "manifest_key_pem", "catalog"}
)
CATALOG_META_KEYS = frozenset({"payload_sha256", "issued_at", "expires_at", "publisher_key_sha256"})
OUTPUT_CHECK_KEYS = frozenset({"rule", "markers"})
V3_DEPLOYMENT_KEYS = frozenset({"destination", "review_id"})
CVM_SELECTOR = {"runtime": "cvm", "tee_type": "tdx", "provider": "gcp"}
PLATFORM_SCHEMA = "chutes.cvm-platform.v1"
PLATFORM_KEYS = frozenset(
    {
        "schema",
        "provider",
        "tee_type",
        "project_numbers",
        "regions",
        "machine_types",
        "firmware_floor",
    }
)
PLATFORM_FLOOR_KEYS = frozenset({"min_cl_spec", "min_svn", "denied_builds"})
RECORD_V2_KEYS = frozenset({"schema", "endpoint", "launch", "trust_catalog"})
VM_LAUNCH_KEYS = frozenset({"destination", "review_id", "owner", "vm"})
VM_LAUNCH_VM_KEYS = frozenset(
    {
        "image_id",
        "image_sha256",
        "measurement_key",
        "measurement_key_sha256",
        "machine_type",
        "region",
        "port",
        "health_path",
    }
)
# The view's vm block keys a launch record pins (with the view's port).
VIEW_VM_PINNED = (
    "image_id",
    "image_sha256",
    "measurement_key",
    "measurement_key_sha256",
    "machine_type",
    "region",
    "health_path",
)
# The view's vm block keys the client compares with the file (:func:`compare_vm_view`).
VIEW_VM_COMPARED = ("image_sha256", "measurement_key_sha256", "machine_type", "region")
OUTPUT_CHECK_EXTRACTIVE = "extractive-v1"
_GCE_ID = re.compile(r"[1-9][0-9]{0,19}")
_REGION = re.compile(r"[a-z]+(-[a-z]+)+[0-9]+")
_MACHINE_TYPE = re.compile(r"[a-z][a-z0-9-]{0,62}")
_HEX96 = re.compile(r"[0-9a-f]{96}")


def _canonical_b64(value, name) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is not base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError(f"{name} is not base64") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError(f"{name} is not canonical base64")
    return raw


def measurement_key_bytes(value, name="measurement_key") -> bytes:
    """The 32 raw bytes of a measurement key: canonical base64 of an Ed25519 public key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw = _canonical_b64(value, name)
    if len(raw) != 32:
        raise ValueError(f"{name} is not 32 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise ValueError(f"{name} is not an Ed25519 public key") from None
    return raw


def _distinct(value, pattern, low, high, name) -> list:
    if (
        not isinstance(value, list)
        or not low <= len(value) <= high
        or any(not isinstance(item, str) or pattern.fullmatch(item) is None for item in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError(f"{name} must list {low} to {high} distinct values of its grammar")
    return value


def validate_platform_document(value) -> dict:
    """``chutes.cvm-platform.v1``, closed: provider ``gcp``, TEE ``tdx``, 1..4
    project numbers, 1..16 regions, 1..8 machine types, and the firmware floor (changelist >= 1,
    SVN >= 2, at most 256 denied builds)."""
    _closed(value, PLATFORM_KEYS, "the platform document")
    if (
        value["schema"] != PLATFORM_SCHEMA
        or value["provider"] != "gcp"
        or value["tee_type"] != "tdx"
    ):
        raise ValueError(f"the platform document is not a GCP TDX {PLATFORM_SCHEMA}")
    for number in _distinct(value["project_numbers"], _GCE_ID, 1, 4, "project_numbers"):
        if int(number) >= 1 << 64:
            raise ValueError("a project number is not below 2**64")
    _distinct(value["regions"], _REGION, 1, 16, "regions")
    _distinct(value["machine_types"], _MACHINE_TYPE, 1, 8, "machine_types")
    floor = _closed(value["firmware_floor"], PLATFORM_FLOOR_KEYS, "firmware_floor")
    if type(floor["min_cl_spec"]) is not int or floor["min_cl_spec"] < 1:
        raise ValueError("firmware_floor.min_cl_spec must be an integer of at least 1")
    if type(floor["min_svn"]) is not int or floor["min_svn"] < 2:
        raise ValueError("firmware_floor.min_svn must be an integer of at least 2")
    if not isinstance(floor["denied_builds"], list) or len(floor["denied_builds"]) > 256:
        raise ValueError("firmware_floor.denied_builds lists at most 256 builds")
    if floor["denied_builds"]:
        _distinct(floor["denied_builds"], _HEX96, 1, 256, "firmware_floor.denied_builds")
    return value


def platform_document(raw: bytes) -> dict:
    """The signed platform manifest's document: strict JSON, :func:`validate_platform_document`."""
    from chutes.endpoint.vm_verify import strict_json

    try:
        value = strict_json(bytes(raw))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("the platform manifest is not strict JSON") from None
    return validate_platform_document(value)


def validate_output_check(value):
    """Null, or ``{"rule": "chutes.extractive-output.v1", "markers": [...]}`` (markers as
    ``chutes.endpoint.extractive`` validates them)."""
    from chutes.endpoint import extractive

    if value is None:
        return None
    _closed(value, OUTPUT_CHECK_KEYS, "output_check")
    if value["rule"] != extractive.RULE:
        raise ValueError(f"output_check.rule must be {extractive.RULE}")
    extractive.validate_markers(value["markers"])
    if not isinstance(value["markers"], list):
        raise ValueError("output_check.markers must be a list")
    return value


def _vm_block(vm) -> dict:
    _closed(vm, VM_KEYS, "vm")
    owner_trust._uuid_text(vm["image_id"], "vm.image_id")
    owner_trust._hex64(vm["image_sha256"], "vm.image_sha256")
    key = measurement_key_bytes(vm["measurement_key"], "vm.measurement_key")
    owner_trust._hex64(vm["measurement_key_sha256"], "vm.measurement_key_sha256")
    if vm["measurement_key_sha256"] != hashlib.sha256(key).hexdigest():
        raise ValueError("vm.measurement_key_sha256 is not the sha256 of vm.measurement_key")
    if not isinstance(vm["machine_type"], str) or not _MACHINE_TYPE.fullmatch(vm["machine_type"]):
        raise ValueError("vm.machine_type is not a machine type")
    if not isinstance(vm["region"], str) or not _REGION.fullmatch(vm["region"]):
        raise ValueError("vm.region is not a region")
    platform = _closed(vm["platform"], VM_PLATFORM_KEYS, "vm.platform")
    if platform["selector"] != CVM_SELECTOR:
        raise ValueError("vm.platform.selector is not the customer-VM platform's")
    document = platform_document(
        _canonical_b64(platform["manifest_b64"], "vm.platform.manifest_b64")
    )
    _canonical_b64(platform["manifest_signature"], "vm.platform.manifest_signature")
    if (
        not isinstance(platform["manifest_key_pem"], str)
        or not 0 < len(platform["manifest_key_pem"]) <= 16384
    ):
        raise ValueError("vm.platform.manifest_key_pem is not a PEM key")
    catalog = _closed(platform["catalog"], CATALOG_META_KEYS, "vm.platform.catalog")
    owner_trust._hex64(catalog["payload_sha256"], "vm.platform.catalog.payload_sha256")
    owner_trust._hex64(catalog["publisher_key_sha256"], "vm.platform.catalog.publisher_key_sha256")
    owner_trust._number(catalog["issued_at"], "vm.platform.catalog.issued_at")
    owner_trust._number(catalog["expires_at"], "vm.platform.catalog.expires_at")
    if (
        vm["region"] not in document["regions"]
        or vm["machine_type"] not in document["machine_types"]
    ):
        raise ValueError("vm.region or vm.machine_type is not one the platform entry offers")
    return vm


def validate_v3(value) -> dict:
    """A ``chutes.endpoint-trust.v3`` document: every block closed and typed; the
    measurement key's sha256; the platform manifest's shape, with the region and machine type in
    it. Raises :class:`EndpointTrustRefusal`."""
    try:
        _closed(value, V3_TOP_KEYS, "the endpoint trust file")
        saved = _closed(value["saved"], SAVED_KEYS, "saved")
        for name in ("client", "profile", "origin"):
            owner_trust._text(saved[name], f"saved.{name}")
        owner_trust._number(saved["at"], "saved.at")
        if saved["validator_origin"] is not None:
            owner_trust._text(saved["validator_origin"], "saved.validator_origin")
        endpoint = _closed(value["endpoint"], V3_ENDPOINT_KEYS, "endpoint")
        if endpoint["kind"] != VM_KIND:
            raise ValueError(f"endpoint.kind must be {VM_KIND}")
        owner_trust._uuid_text(endpoint["endpoint_id"], "endpoint.endpoint_id")
        owner_trust._uuid_text(endpoint["owner"], "endpoint.owner")
        owner_trust._one_of(endpoint["mode"], MODES, "endpoint.mode")
        validate_routes(endpoint["routes"], "endpoint.routes")
        validate_callers(
            endpoint["callers"], endpoint["mode"], endpoint["owner"], "endpoint.callers"
        )
        if endpoint["callers"] != sorted(endpoint["callers"]):
            raise ValueError("endpoint.callers must be sorted")
        _vm_block(value["vm"])
        validate_output_check(value["output_check"])
        if value["output_check"] is not None and any(r["stream"] for r in endpoint["routes"]):
            raise ValueError("output_check is not taken by an endpoint with a streaming route")
        deployment = _closed(value["deployment"], V3_DEPLOYMENT_KEYS, "deployment")
        owner_trust._one_of(deployment["destination"], (VM_DESTINATION,), "deployment.destination")
        owner_trust._uuid_text(deployment["review_id"], "deployment.review_id")
    except (ValueError, TypeError, KeyError) as exc:
        raise _invalid(f"The endpoint trust file is not valid: {exc}.") from None
    return value


def _verify_platform_signature(platform) -> None:
    """The platform manifest under the key the block names (corruption, as a v1 file's manifests;
    the catalog key was checked at save)."""
    from chutes.entrypoint import website_auth

    try:
        website_auth.verify_signature(
            base64.b64decode(platform["manifest_b64"], validate=True),
            base64.b64decode(platform["manifest_signature"], validate=True),
            platform["manifest_key_pem"].encode(),
        )
    except (ValueError, TypeError) as exc:
        raise _invalid(
            f"The signed platform manifest in the endpoint trust file does not verify ({exc})."
        ) from None


def vm_view(value, endpoint_id) -> dict:
    """A TDX VM endpoint's view (the validator's, as the website relays it): this endpoint, no
    chute, kind ``tdx_vm``, port 8080, its owner, mode, routes and callers, and the ``vm`` block's
    image, key and placement, each checked."""
    if not isinstance(value, dict):
        raise ValueError("its endpoint is not a JSON object")
    if value.get("endpoint_id") != endpoint_id or value.get("chute_id") is not None:
        raise ValueError("its endpoint is another endpoint, or not a TDX VM endpoint")
    if (
        value.get("kind") != VIEW_VM_KIND
        or type(value.get("port")) is not int
        or value["port"] != VM_SERVICE_PORT
    ):
        raise ValueError("its endpoint is not a TDX VM endpoint on port 8080")
    if owner_trust.canonical_uuid(value.get("owner_id")) != value.get("owner_id"):
        raise ValueError("its endpoint names no owner user id")
    if value.get("mode") not in MODES:
        raise ValueError("its endpoint mode is neither owner nor isolated")
    validate_routes(value.get("routes"), "endpoint.routes")
    validate_callers(value.get("callers"), value["mode"], value["owner_id"], "endpoint.callers")
    vm = value.get("vm")
    if not isinstance(vm, dict) or not set(VIEW_VM_PINNED) <= set(vm):
        raise ValueError("its endpoint's vm block is incomplete")
    owner_trust._uuid_text(vm["image_id"], "endpoint.vm.image_id")
    owner_trust._hex64(vm["image_sha256"], "endpoint.vm.image_sha256")
    key = measurement_key_bytes(vm["measurement_key"], "endpoint.vm.measurement_key")
    owner_trust._hex64(vm["measurement_key_sha256"], "endpoint.vm.measurement_key_sha256")
    if vm["measurement_key_sha256"] != hashlib.sha256(key).hexdigest():
        raise ValueError("its endpoint's measurement key fingerprint is not its key's sha256")
    if not isinstance(vm["machine_type"], str) or not _MACHINE_TYPE.fullmatch(vm["machine_type"]):
        raise ValueError("its endpoint's machine type is malformed")
    if not isinstance(vm["region"], str) or not _REGION.fullmatch(vm["region"]):
        raise ValueError("its endpoint's region is malformed")
    if not valid_route_path(vm["health_path"]):
        raise ValueError("its endpoint's health path is malformed")
    return value


_SHA256_SEPARATORS = re.compile(r"[\s:-]")


def normalize_sha256(value, flag: str) -> Optional[str]:
    """A SHA-256 given on the command line as 64 hex digits, in upper or lower case, optionally
    grouped with spaces, colons or hyphens (the website shows fingerprints in groups of eight):
    its 64 lower-case hex digits; None stays None. ``ValueError`` naming ``flag`` otherwise."""
    if value is None:
        return None
    text = _SHA256_SEPARATORS.sub("", value).lower() if isinstance(value, str) else None
    if text is None or not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError(
            f"{flag} is a SHA-256: 64 hex digits (upper or lower case; spaces, colons or hyphens "
            "between groups are ignored)"
        )
    return text


def compare_vm_view(trust, view) -> list:
    """What a TDX VM endpoint's current view names differently from its v3 file: ``owner``,
    ``mode``, ``routes``, ``callers`` (as sets), ``kind`` and ``vm`` (the image sha256, the
    measurement key fingerprint, the machine type and the region). ``EndpointClient`` compares
    the listing with ``vm_verify.view_differences`` and, given a ``view`` source, this view too."""
    if not isinstance(view, dict) or view.get("endpoint_id") != trust.endpoint_id:
        raise ValueError("its endpoint is another endpoint")
    if view.get("kind") != VIEW_VM_KIND:
        return ["kind"]
    current = vm_view(view, trust.endpoint_id)
    return [
        name
        for name, ok in (
            ("owner", current["owner_id"] == trust.owner),
            ("mode", current["mode"] == trust.mode),
            (
                "routes",
                {(r["path"], r["stream"]) for r in current["routes"]}
                == {(r["path"], r["stream"]) for r in trust.routes},
            ),
            ("callers", set(current["callers"]) == set(trust.callers)),
            ("vm", all(current["vm"][name] == trust.vm[name] for name in VIEW_VM_COMPARED)),
        )
        if not ok
    ]


def _vm_launch(value, view) -> dict:
    """The record's launch of a TDX VM endpoint: the website's sealed review facts, equal to the
    view's vm subset, port and owner."""
    launch = _closed(value, VM_LAUNCH_KEYS, "launch")
    if launch["destination"] != VM_DESTINATION:
        raise ValueError(f"its launch is not a {VM_DESTINATION} launch")
    owner_trust._uuid_text(launch["review_id"], "launch.review_id")
    if launch["owner"] != view["owner_id"]:
        raise ValueError("its launch record names another owner than the endpoint's")
    vm = _closed(launch["vm"], VM_LAUNCH_VM_KEYS, "launch.vm")
    if vm["port"] != view["port"] or any(vm[name] != view["vm"][name] for name in VIEW_VM_PINNED):
        raise ValueError("its launch record differs from the endpoint's image, key or placement")
    return launch


def vm_document_from_record(
    profile,
    endpoint_id,
    record,
    *,
    measurement_key_sha256=None,
    image_sha256=None,
    callers=None,
    output_check=None,
    markers=(),
    now=None,
) -> dict:
    """The checked ``chutes.endpoint-trust.v3`` document of the website's
    ``chutes.endpoint-trust-record.v2``, or :class:`EndpointTrustRefusal` before anything is
    written. Checks, in order: the record's shape and launch, the out-of-band measurement key, an
    image pin, the signed customer-VM platform entry, the caller set and the output check."""
    from chutes.endpoint import extractive
    from chutes.entrypoint import website_auth as auth

    if (
        not isinstance(record, dict)
        or set(record) != RECORD_V2_KEYS
        or record.get("schema") != RECORD_SCHEMA_V2
    ):
        raise _inconsistent(f"it is not {RECORD_SCHEMA_V2}")
    try:
        view = vm_view(record["endpoint"], endpoint_id)
        launch = _vm_launch(record["launch"], view)
    except (ValueError, TypeError, KeyError) as exc:
        raise _inconsistent(str(exc)) from None
    # The owner's measurement key, confirmed out of band.
    if measurement_key_sha256 is None:
        raise EndpointTrustRefusal(
            "endpoint_trust_measurement_key_required",
            "Give --measurement-key-sha256: the SHA-256 of the endpoint owner's measurement key, "
            "as its owner gave it to you outside this website. Nothing was written.",
        )
    measurement_key_sha256 = normalize_sha256(measurement_key_sha256, "--measurement-key-sha256")
    image_sha256 = normalize_sha256(image_sha256, "--image-sha256")
    key = measurement_key_bytes(view["vm"]["measurement_key"])
    if (
        measurement_key_sha256 != view["vm"]["measurement_key_sha256"]
        or measurement_key_sha256 != hashlib.sha256(key).hexdigest()
    ):
        # The message never shows the website's value, which a user could copy instead of checking.
        raise EndpointTrustRefusal(
            "endpoint_trust_measurement_key_mismatch",
            "The endpoint's measurement key does not match the --measurement-key-sha256 you gave "
            "(the value its owner gave you outside this website). Check that value with the "
            "owner; do not take one from this website. Nothing was written.",
        )
    # An image pin.
    if image_sha256 is not None and image_sha256 != view["vm"]["image_sha256"]:
        raise EndpointTrustRefusal(
            "endpoint_trust_pin_mismatch",
            "The endpoint's image does not match the --image-sha256 you pinned. Nothing was "
            "written.",
        )
    # The site's signed customer-VM platform entry.
    if record["trust_catalog"] is None:
        raise _inconsistent("it carries no signed trust catalog")
    publisher = auth._bounded(auth._profile(profile)["publisher"])
    try:
        raw, signature, key_pem, document = auth.cvm_platform_entry(
            record["trust_catalog"], profile=profile, public_key=publisher
        )
        catalog = owner_trust._catalog_metadata(record["trust_catalog"], publisher)
    except (ValueError, KeyError, TypeError) as exc:
        raise _inconsistent(
            "the signed catalog does not verify a customer-VM platform under "
            f"{owner_trust.catalog_key_words(profile)} ({exc})"
        ) from None
    if view["vm"]["region"] not in document["regions"] or (
        view["vm"]["machine_type"] not in document["machine_types"]
    ):
        raise _inconsistent(
            "the endpoint's region or machine type is not one the signed platform offers"
        )
    # The caller set you accept.
    if callers is not None:
        pinned = set()
        for item in callers:
            canonical = owner_trust.canonical_uuid(item)
            if canonical is None:
                raise ValueError(f"--callers {item!r} is not a user id (a UUID)")
            pinned.add(canonical)
        if pinned != set(view["callers"]):
            raise EndpointTrustRefusal(
                "endpoint_trust_pin_mismatch",
                "The endpoint's callers are "
                + (", ".join(sorted(view["callers"])) or "none")
                + ", not exactly the --callers you pinned. Every listed caller is trusted as much "
                "as the owner's code. Nothing was written.",
            )
    # The extractive-output check.
    check = None
    if output_check is not None:
        if output_check != OUTPUT_CHECK_EXTRACTIVE:
            raise ValueError(f"--output-check takes {OUTPUT_CHECK_EXTRACTIVE}")
        if any(route["stream"] for route in view["routes"]):
            raise EndpointTrustRefusal(
                "endpoint_output_check_stream",
                "The extractive-output check takes non-streaming routes only, and this endpoint "
                "declares a streaming route. Nothing was written.",
            )
        try:
            check = {"rule": extractive.RULE, "markers": extractive.validate_markers(list(markers))}
        except ValueError as exc:
            raise EndpointTrustRefusal(
                "endpoint_output_check_markers",
                f"A --marker is not valid: {exc}. Nothing was written.",
            ) from None
    elif markers:
        raise ValueError("--marker needs --output-check extractive-v1")
    value = {
        "schema": SCHEMA_V3,
        "saved": {
            "at": time.time() if now is None else now,
            "client": owner_trust._client_version(),
            "profile": profile,
            "origin": auth._profile(profile)["origin"],
            "validator_origin": VALIDATOR_ORIGINS.get(profile),
        },
        "endpoint": {
            "endpoint_id": endpoint_id,
            "kind": VM_KIND,
            "owner": view["owner_id"],
            "mode": view["mode"],
            "routes": [{"path": r["path"], "stream": r["stream"]} for r in view["routes"]],
            "callers": sorted(view["callers"]),
        },
        "vm": {
            "image_id": view["vm"]["image_id"],
            "image_sha256": view["vm"]["image_sha256"],
            "measurement_key": view["vm"]["measurement_key"],
            "measurement_key_sha256": view["vm"]["measurement_key_sha256"],
            "machine_type": view["vm"]["machine_type"],
            "region": view["vm"]["region"],
            "platform": {
                "selector": dict(CVM_SELECTOR),
                "manifest_b64": base64.b64encode(raw).decode("ascii"),
                "manifest_signature": signature,
                "manifest_key_pem": key_pem,
                "catalog": dict(catalog),
            },
        },
        "output_check": check,
        "deployment": {"destination": VM_DESTINATION, "review_id": launch["review_id"]},
    }
    validate(value)
    return value
