"""Verify an endpoint instance's runtime statement before encrypting to its key.

The checks are Connect's (``chutes.entrypoint.runtime_statement_check``), run on the evidence the
endpoint relay answers, against the caller's endpoint trust file (``chutes.endpoint.trust``). What
differs for a third-party caller: the pins are the endpoint's owner and chute and the file's image
digests and code hashes, never a job id (a restart makes a new job); an owner-encrypted image must
be stated ``key_state`` ``applied``; the instance, its E2E key and serving SPKI must be the
listing's; an isolated endpoint's isolation must be stated by the machine (row ``isolation``), with
no fallback to the validator's word, and its caller-set digest proves only that the launch names
exactly these callers; the GCP identity inputs come from the listing entry; the firmware floor is
the trust file's as saved. Connect's rows about its own connection are not run: the quote's
``statement_binding`` is the key-possession proof.

``evaluate_endpoint`` is a pure function of ``(evidence, context, now)`` apart from chutes-attest's
network checks (AMD KDS, Intel collateral, Google's roots and host registry).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from datetime import datetime
from types import SimpleNamespace
from typing import Optional

from chutes.entrypoint import runtime_statement_check as rsc

CONTEXT_SCHEMA = "chutes.endpoint-statement-context.v1"
# The context's deployment modes: the Connect trust-file modes whose checks run.
GCP_MODE = "gcp-manifest-statement"
ROWS_GCP_SNP = (
    "statement",
    "gcp_identity",
    "hardware",
    "instance_policy",
    "intent",
    "platform",
    "workload",
    "isolation",
    "listing",
    "posture",
    "relay",
)
ROWS_GCP_TDX = (
    "statement",
    "model_a_identity",
    "hardware",
    "provider_root",
    "instance_policy",
    "intent",
    "platform",
    "workload",
    "isolation",
    "listing",
    "posture",
    "relay",
)
ROWS_BARE_METAL = (
    "statement",
    "hardware",
    "receipt",
    "receipt_binding",
    "release",
    "intent",
    "platform",
    "workload",
    "isolation",
    "listing",
    "posture",
    "relay",
)
CONTEXT_KEYS = frozenset(
    {
        "schema",
        "endpoint_id",
        "owner",
        "deployment_mode",
        "platform",
        "instance_policy",
        "manifests",
        "firmware",
        "model_a_identity",
        "gcp_identity",
        "receipt",
        "listing",
        "pins",
        "isolation",
        "nonce",
        "allowed_dev_flags",
    }
)
# The context's ``isolation`` block: the trust file's mode and, in isolated mode, the digest of its
# caller set (``chutes_attest.statement.endpoint_callers_sha256``; null in owner mode).
ISOLATION_KEYS = frozenset({"mode", "callers_sha256"})
# The isolation row's sub-checks, each the refusal code of an ``EndpointVerificationFailed`` whose
# isolation row fails (``refusal_code``).
ISOLATION_UNATTESTED = "endpoint_isolation_unattested"
ISOLATION_MODE_MISMATCH = "endpoint_isolation_mode_mismatch"
ISOLATION_CALLERS_MISMATCH = "endpoint_isolation_callers_mismatch"
ISOLATION_UNENFORCED = "endpoint_isolation_unenforced"
UNVERIFIED = "endpoint_unverified"
# chutes-attest 0.8.0 is the first that reads workload.endpoint_isolation (and pins its caller set).
ISOLATION_ATTEST_MIN_VERSION = (0, 8, 0)
ISOLATION_ATTEST_LINE = (
    "This endpoint is isolated, and the installed chutes-attest cannot read the machine's isolation "
    "statement (workload.endpoint_isolation; chutes-attest 0.8.0 or later). Install the current "
    "program client; nothing was encrypted or sent."
)
LISTING_KEYS = frozenset({"instance_id", "e2e_pubkey", "serving_spki_sha256"})
E2E_PUBKEY_BYTES = 1184
_HEX64 = re.compile(r"[0-9a-f]{64}")

PASS_LINE = (
    "Endpoint instance verified: {tee} on {provider}, signed by the attested agent key; owner "
    "{owner}, endpoint {endpoint}, image {digest}, code {code}; encrypting to its attested E2E key "
    "with E2E v2."
)
FAILED_LINE = "Endpoint verification failed; nothing was encrypted or sent."


def _text(value, name):
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable():
        raise ValueError(f"{name} must be a printable string of 1 to 128 characters")
    return value


def valid_e2e_pubkey(value) -> bool:
    """Standard base64 of a 1184-byte ML-KEM-768 public key."""
    if not isinstance(value, str):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == E2E_PUBKEY_BYTES
    except (binascii.Error, ValueError):
        return False


def validate_listing_entry(value) -> dict:
    """One listing entry's instance id, E2E key and serving SPKI (the rest is read elsewhere)."""
    if not isinstance(value, dict):
        raise ValueError("a listing entry is not a JSON object")
    _text(value.get("instance_id"), "listing.instance_id")
    if not valid_e2e_pubkey(value.get("e2e_pubkey")):
        raise ValueError(
            f"listing.e2e_pubkey is not a {E2E_PUBKEY_BYTES}-byte base64 ML-KEM-768 key"
        )
    spki = value.get("serving_spki_sha256")
    if not isinstance(spki, str) or _HEX64.fullmatch(spki) is None:
        raise ValueError("listing.serving_spki_sha256 must be 64 lowercase hexadecimal characters")
    return value


def validate_context(context) -> None:
    """The closed ``chutes.endpoint-statement-context.v1``, or ``ValueError`` before any row."""
    rsc._closed(context, CONTEXT_KEYS, "context")
    if context["schema"] != CONTEXT_SCHEMA:
        raise ValueError(f"context.schema must be {CONTEXT_SCHEMA}")
    for name in ("endpoint_id", "owner"):
        _text(context[name], f"context.{name}")
    rsc._hex64(context["nonce"], "context.nonce")
    rsc._closed(context["listing"], LISTING_KEYS, "context.listing")
    validate_listing_entry(context["listing"])
    pins = rsc._closed(
        context["pins"], {"image_digests", "code_sha256s", "container_root"}, "context.pins"
    )
    if type(pins["container_root"]) is not bool:
        raise ValueError("context.pins.container_root must be a boolean")
    for name in ("image_digests", "code_sha256s"):
        if not isinstance(pins[name], list) or any(
            not isinstance(item, str) for item in pins[name]
        ):
            raise ValueError(f"context.pins.{name} must be a list of strings")
    isolation = rsc._closed(context["isolation"], ISOLATION_KEYS, "context.isolation")
    if isolation["mode"] == "isolated":
        rsc._hex64(isolation["callers_sha256"], "context.isolation.callers_sha256")
    elif isolation["mode"] != "owner" or isolation["callers_sha256"] is not None:
        raise ValueError(
            "context.isolation is an isolated endpoint's caller-set digest, or owner mode with none"
        )
    flags = context["allowed_dev_flags"]
    if not isinstance(flags, list) or flags not in ([], list(rsc.DEV_STATEMENT_FLAGS)):
        raise ValueError(
            "context.allowed_dev_flags must be [] or [" + ", ".join(rsc.DEV_STATEMENT_FLAGS) + "]"
        )
    manifests = context["manifests"]
    if not isinstance(manifests, list) or not 1 <= len(manifests) <= 8:
        raise ValueError("context.manifests must list 1 to 8 signed manifests")
    for item in manifests:
        rsc._manifest(item)
    mode = context["deployment_mode"]
    if mode == rsc.BARE_METAL_MODE:
        rsc._vocabulary_platform(context["platform"], rsc.BM_PLATFORM_KEYS, "context.platform")
        rsc.validate_receipt_block(context["receipt"])
        for name in ("instance_policy", "firmware", "model_a_identity", "gcp_identity"):
            if context[name] is not None:
                raise ValueError(f"context.{name} must be null on bare metal")
        return
    if mode != GCP_MODE:
        raise ValueError(
            "context.deployment_mode is neither the Google Cloud nor the bare-metal mode"
        )
    rsc._platform_block(context["platform"], "context.platform")
    rsc._closed(context["instance_policy"], rsc.INSTANCE_POLICY_KEYS, "context.instance_policy")
    if len(manifests) != 1 or context["receipt"] is not None:
        raise ValueError("a GCP context has one manifest and no receipt")
    if context["firmware"] is not None and not isinstance(context["firmware"], dict):
        raise ValueError("context.firmware must be a firmware substitution record")
    _, document = rsc._manifest(manifests[0])
    tdx = document.get("tee_type") == "tdx"
    token = context["model_a_identity"]
    if token is not None and (not tdx or not rsc._model_a_token_shape_ok(token)):
        raise ValueError("context.model_a_identity is a compact JWS on a GCP TDX manifest only")
    if context["gcp_identity"] is not None:
        if tdx:
            raise ValueError("context.gcp_identity applies only to a GCP SEV-SNP manifest")
        from chutes.entrypoint.website_auth import validate_gcp_identity

        validate_gcp_identity(context["gcp_identity"])


def _leaf_server(bundle) -> Optional[str]:
    from chutes_attest.statement import cert_identity
    from chutes_attest.workload_delegation import leaf_claims

    try:
        leaf, _, _ = cert_identity(bundle.serving_certificate)
        named = leaf_claims(leaf).get("server_id")
    except Exception:  # noqa: BLE001 - a leaf without delegation claims names no server
        return None
    return named if isinstance(named, str) and named else None


def _intent(statement, context, provider, min_image_version):
    """chutes-attest's verification intent for an endpoint call: the endpoint's owner and chute,
    the listing's instance, serving key and E2E key; the job is the statement's own (an endpoint
    pins no job: the ``workload`` row requires a job and reads its id)."""
    listing = context["listing"]
    return SimpleNamespace(
        owner=context["owner"],
        job_id=statement.workload.job_id,
        chute_id=context["endpoint_id"],
        config_id=None,
        instance_id=listing["instance_id"],
        container_manifest_digest=None,
        code_sha256=None,
        serving_spki_sha256=listing["serving_spki_sha256"],
        providers_allowed=[provider],
        allowed_statement_dev_flags=list(context["allowed_dev_flags"]),
        require_agent_private_statement_key=True,
        validator_ss58=None,
        isolated_netuid=None,
        container_root=True if context["pins"]["container_root"] else None,
        min_image_version=min_image_version,
        min_boot_generation=None,
        min_lease_generation=None,
        release_target_sha256=None,
        e2e_pubkey_sha256=hashlib.sha256(listing["e2e_pubkey"].encode()).hexdigest(),
        gpu_uuids=None,
        require_active_release=None,
        receipt_ids=None,
        # chutes-attest's endpoint_isolation_intent row pins the caller set.
        endpoint_callers_sha256=context["isolation"]["callers_sha256"],
    )


def _isolation_row(statement, context, done):
    """The machine's isolation: an isolated endpoint's statement states
    ``workload.endpoint_isolation`` with mode ``isolated``, the trust file's caller-set digest and
    every restriction; an owner-mode endpoint's states none. Each failing sub-check is named by
    its refusal code."""
    from chutes_attest.statement import ENDPOINT_ISOLATION_ENFORCED

    pinned = context["isolation"]
    stated = getattr(statement.workload, "endpoint_isolation", None)
    if pinned["mode"] == "owner":
        if stated is None:
            done("isolation", True, "owner mode: the owner holds the endpoint; nothing is stated")
            return
        detail = "the statement states an isolated endpoint; your trust file pins owner mode"
        done("isolation", False, detail, [rsc._sub(ISOLATION_MODE_MISMATCH, False, detail)])
        return
    if stated is None:
        detail = (
            "the statement states no guest-enforced isolation (workload.endpoint_isolation): the "
            "machine's guest predates it, or its placement is not sealed at activation yet"
        )
        done("isolation", False, detail, [rsc._sub(ISOLATION_UNATTESTED, False, detail)])
        return
    missing = sorted(set(ENDPOINT_ISOLATION_ENFORCED) - set(stated.enforced))
    sub = [
        rsc._sub(
            ISOLATION_MODE_MISMATCH,
            stated.mode == "isolated",
            f"the statement's mode ({stated.mode}) and your trust file's (isolated)",
        ),
        rsc._sub(
            ISOLATION_CALLERS_MISMATCH,
            stated.callers_sha256 == pinned["callers_sha256"],
            "the statement's caller set and your trust file's"
            if stated.callers_sha256 == pinned["callers_sha256"]
            else f"the statement names caller set {stated.callers_sha256}, not your trust file's "
            f"{pinned['callers_sha256']}",
        ),
        rsc._sub(
            ISOLATION_UNENFORCED,
            not missing,
            "the machine enforces " + ", ".join(stated.enforced)
            if not missing
            else "the machine does not state " + ", ".join(missing),
        ),
    ]
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "isolation",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "the machine itself enforces no owner access, logs, outputs, ports, volumes, root "
        "or outbound access, and its launch names exactly your trust file's callers (Chutes' "
        "validator decides who calls)",
        sub,
    )


def refusal_code(rows) -> str:
    """The refusal code of a failed check: the isolation row's first failing sub-check, else (a
    TDX VM endpoint, ``chutes.endpoint.vm_verify``) the first failing row's own ``code``, else
    ``endpoint_unverified``."""
    for row in rows:
        if row.get("row") == "isolation" and row.get("status") == "fail":
            for check in row.get("checks") or []:
                if check.get("status") == "fail":
                    return check["name"]
    for row in rows:
        if row.get("status") == "fail" and isinstance(row.get("code"), str):
            return row["code"]
    return UNVERIFIED


def attest_reads_endpoint_isolation() -> bool:
    """The installed chutes-attest is at least ``ISOLATION_ATTEST_MIN_VERSION`` and its statement
    model has ``workload.endpoint_isolation``."""
    import chutes_attest
    from chutes_attest.statement import Workload

    from chutes.entrypoint.confidential import _verifier_version_ok

    return _verifier_version_ok(
        getattr(chutes_attest, "__version__", None), ISOLATION_ATTEST_MIN_VERSION
    ) and "endpoint_isolation" in getattr(Workload, "model_fields", {})


def _intent_row(bundle, intent, done):
    from chutes_attest import runtime_verifier

    try:
        sub = rsc._check_rows(runtime_verifier.intent_checks(bundle, intent))
        failed = [row["name"] for row in sub if row["status"] != "pass"]
        done(
            "intent",
            bool(sub) and not failed,
            "failed: " + ", ".join(failed)
            if failed
            else "owner, chute, instance, serving key, E2E key, posture and the agent-issued "
            "serving leaf",
            sub,
        )
    except Exception as exc:  # noqa: BLE001 - the delegation verifier raises on a bad leaf
        done("intent", False, f"intent verification raised: {rsc._reason(exc)}")


def _pinned(name, stated, pinned, what) -> dict:
    if not pinned:
        return {"name": name, "status": "skipped", "detail": f"no {what} pinned in your trust file"}
    return rsc._sub(
        name,
        stated in pinned,
        f"the statement's {what} is one your trust file pins"
        if stated in pinned
        else f"the statement's {what} ({stated}) is not one your trust file pins",
    )


def _image_encryption_subs(workload) -> list:
    """An encrypted image's ``image_encryption`` sub-check: listed only when the statement names
    one; it passes only with the scheme and ``key_state`` ``applied``."""
    stated = rsc.statement_image_encryption(workload)
    if stated is None:
        return []
    applied = stated.get("scheme") == rsc.IMAGE_SCHEME and stated.get("key_state") == "applied"
    return [
        rsc._sub(
            rsc.IMAGE_ENCRYPTION,
            applied,
            "an encrypted image whose key the machine applied (config digest "
            f"{stated.get('config_digest')})"
            if applied
            else "an encrypted image whose key the machine has not applied (key state "
            f"{stated.get('key_state')}): it serves nothing yet",
        )
    ]


def _workload_row(statement, context, done):
    workload, pins = statement.workload, context["pins"]
    job = workload.job_id
    sub = [
        rsc._sub(
            "owner",
            workload.owner == context["owner"],
            "the statement's owner and your trust file's endpoint owner",
        ),
        rsc._sub(
            "chute_id",
            workload.chute_id == context["endpoint_id"],
            "the statement's chute and the endpoint id",
        ),
        rsc._sub(
            "kind",
            workload.kind == "job",
            "the statement names a job, an endpoint's container deployment, whose runtime takes "
            "E2E v2 requests only"
            if workload.kind == "job"
            else f"the statement names a {workload.kind}, not a job",
        ),
        rsc._sub(
            "job_id",
            isinstance(job, str) and bool(job),
            f"job {job} (read, not pinned: a restart makes a new job on the same chute)"
            if isinstance(job, str) and job
            else "the statement names no job",
        ),
        _pinned(
            "container_manifest_digest",
            workload.container_manifest_digest,
            pins["image_digests"],
            "container image digest",
        ),
        _pinned("code_sha256", workload.code_sha256, pins["code_sha256s"], "code hash"),
        *rsc._container_root_subs(
            rsc.statement_container_root(workload), pins["container_root"], "the statement"
        ),
        *_image_encryption_subs(workload),
    ]
    failed = [item["name"] for item in sub if item["status"] == "fail"]
    done(
        "workload",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "owner, endpoint chute, job kind, image digest and code hash match your trust file",
        sub,
    )


def _listing_row(statement, context, done):
    listing, keys = context["listing"], statement.keys
    sub = [
        rsc._sub(
            "instance_id",
            statement.workload.instance_id == listing["instance_id"],
            "the statement's instance and the listing's",
        ),
        rsc._sub(
            "e2e_pubkey",
            keys.e2e_pubkey is not None and keys.e2e_pubkey == listing["e2e_pubkey"],
            "the statement's E2E key and the listing's"
            if keys.e2e_pubkey is not None
            else "the statement names no E2E key",
        ),
        rsc._sub(
            "serving_spki_sha256",
            keys.serving_spki_sha256 == listing["serving_spki_sha256"],
            "the statement's serving key and the listing's",
        ),
    ]
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "listing",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "the listing's instance, E2E key and serving key are the attested statement's",
        sub,
    )


def _select_manifest(manifests, measurement_name) -> tuple[bytes, dict]:
    """Bare metal: the trust file's base image whose signed manifest names the statement's
    measurement (an untrusted selection: the hardware, receipt_binding and platform rows verify
    it), else the first one (those rows then fail)."""
    decoded = [rsc._manifest(item) for item in manifests]
    for raw, document in decoded:
        if document.get("measurement_name") == measurement_name:
            return raw, document
    return decoded[0]


async def evaluate_endpoint(evidence, context, *, now):
    """Every row of the endpoint check over ``(evidence, context, now)``; returns
    ``(passed, rows)``. ``rows`` lists :data:`ROWS_GCP_SNP`, :data:`ROWS_GCP_TDX` or
    :data:`ROWS_BARE_METAL` (with ``gpus`` when the signed manifest names some) in order (each
    ``{"row", "status", "detail", "checks"}``); ``passed``
    is every row ``pass``. A ``statement`` failure leaves every later row ``not_run``. A malformed
    context raises ``ValueError`` before any row runs."""
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    validate_context(context)
    from chutes_attest.manifest import MeasurementManifest

    bare_metal = context["deployment_mode"] == rsc.BARE_METAL_MODE
    platform_pins = context["platform"]
    if bare_metal:
        names, document = ROWS_BARE_METAL, None
    else:
        raw_manifest, document = rsc._manifest(context["manifests"][0])
        if context["firmware"] is not None:
            from chutes.entrypoint import container_firmware

            try:
                document = container_firmware.rederive(
                    raw_manifest, context["firmware"], now=now, index=rsc._local_firmware_index(now)
                )
            except container_firmware.ContainerFirmwareRefusal as exc:
                raise ValueError(
                    f"context.firmware does not re-derive ({exc.code}: {exc.text})"
                ) from None
            raw_manifest = container_firmware.canonical(document)
        loaded = MeasurementManifest.model_validate_json(raw_manifest)
        tdx = document.get("tee_type") == "tdx"
        names = ROWS_GCP_TDX if tdx else ROWS_GCP_SNP
    rows = {name: {"row": name, "status": "not_run", "detail": "", "checks": []} for name in names}

    def done(name, passed, detail, checks=None):
        row = rows.setdefault(name, {"row": name})
        row.update(status="pass" if passed else "fail", detail=detail, checks=checks or [])

    def result():
        ordered = [rows[name] for name in names]
        return all(row["status"] == "pass" for row in ordered), ordered

    bundle = rsc.statement_row(evidence, context["nonce"], now, done)
    if bundle is None:
        return result()
    statement = bundle.statement

    if bare_metal:
        from chutes_attest import runtime_verifier

        raw_manifest, document = _select_manifest(
            context["manifests"], statement.platform.measurement_name
        )
        loaded = MeasurementManifest.model_validate_json(raw_manifest)
        block = context["receipt"]
        policy, receipt = block["policy"], block["receipts"][0]
        file_tee = platform_pins["tee_type"]
        await rsc.bm_hardware_row(bundle, loaded, file_tee, now, done)
        if document.get("gpu") is not None:
            # The signed manifest that the statement's measurement selects names the GPUs, and the
            # hardware row holds the machine to that measurement.
            names = rsc.rows_with_gpus(names, document)
            await rsc.bm_gpu_row(bundle, loaded, done)
        verified = rsc._bm_receipt_row(receipt, block, done, site=rsc.site_check(context))
        rsc._bm_receipt_binding_row(
            bundle,
            statement.model_dump(mode="json", by_alias=True),
            receipt,
            block,
            verified,
            loaded,
            document,
            {"platform": platform_pins},
            done,
        )
        try:
            check = runtime_verifier.release_check(
                bundle, SimpleNamespace(require_active_release=policy["require_active_release"])
            )
            done("release", check.passed is True, str(getattr(check, "detail", "") or ""))
        except Exception as exc:  # noqa: BLE001
            done("release", False, f"release verification raised: {rsc._reason(exc)}")
        _intent_row(
            bundle, _intent(statement, context, "bare-metal", policy["min_image_version"]), done
        )
        rsc.bm_platform_row(statement.platform, document, platform_pins, file_tee, done)
    else:
        policy_pins = {"instance_policy": context["instance_policy"]}
        if tdx:
            token = context["model_a_identity"]
            if token is None:
                done(
                    "model_a_identity",
                    False,
                    "the endpoint listing names no validator-signed identity statement for "
                    "this instance: nothing names the instance for Google to vouch for",
                )
            else:
                row_context = {
                    "model_a_identity": token,
                    # The quote-bound agent key (statement_binding): this caller has no direct
                    # connection to pin, so the token must name the statement's own key.
                    "cert_spki_sha256": statement.keys.agent_spki_sha256,
                    "server_id": _leaf_server(bundle),
                }
                identity = rsc._model_a_identity_row(statement, row_context, loaded, done)
                if identity is not None:
                    await rsc._tdx_hardware_rows(bundle, identity, document, loaded, now, done)
                    rsc._instance_policy_row(
                        policy_pins,
                        "tdx",
                        getattr(identity, "zone", None),
                        "the instance the validator's signed identity statement names (Google's "
                        "provenance: provider_root)",
                        done,
                    )
        else:
            gcp_identity = context["gcp_identity"]
            if gcp_identity is None:
                done(
                    "gcp_identity",
                    False,
                    "the endpoint listing names no GCE instance identity for this instance: "
                    "without it any Google AK would be accepted",
                )
            else:
                done(
                    "gcp_identity",
                    True,
                    "GCE instance identity: "
                    + "/".join(
                        str(gcp_identity.get(key))
                        for key in ("expected_project_id", "expected_zone", "expected_instance_id")
                    ),
                )
                await rsc.gcp_snp_hardware_row(bundle, loaded, gcp_identity, now, done)
            rsc._instance_policy_row(
                policy_pins,
                "sev-snp",
                (gcp_identity or {}).get("expected_zone"),
                "the GCE instance the listing names (Google-attested by the hardware row)",
                done,
            )
        _intent_row(bundle, _intent(statement, context, "gcp", None), done)
        rsc.gcp_platform_row(statement.platform, document, platform_pins, tdx, done)

    _workload_row(statement, context, done)
    _isolation_row(statement, context, done)
    _listing_row(statement, context, done)
    rsc.posture_row(
        statement, context["allowed_dev_flags"], done, gpus=document.get("gpu") is not None
    )
    rsc.relay_row(bundle, done)
    return result()


# --- the live inputs -------------------------------------------------------------------------------


def build_context(trust, entry, nonce) -> dict:
    """The context for one listing ``entry`` of the endpoint and the trust file ``trust``
    (``chutes.endpoint.trust.EndpointTrust``)."""
    bare_metal = trust.bare_metal
    return {
        "schema": CONTEXT_SCHEMA,
        "endpoint_id": trust.endpoint_id,
        "owner": trust.owner,
        "deployment_mode": rsc.BARE_METAL_MODE if bare_metal else GCP_MODE,
        "platform": json.loads(json.dumps(trust.platform)),
        "instance_policy": None if bare_metal else dict(trust.instance_policy),
        "manifests": [base64.b64encode(raw).decode("ascii") for raw in trust.manifests()],
        "firmware": None,
        "model_a_identity": None if bare_metal else entry.get("model_a_identity"),
        "gcp_identity": None if bare_metal else listed_gcp_identity(entry.get("gcp_identity")),
        "receipt": trust.receipt_context() if bare_metal else None,
        "listing": {
            "instance_id": entry["instance_id"],
            "e2e_pubkey": entry["e2e_pubkey"],
            "serving_spki_sha256": entry["serving_spki_sha256"],
        },
        "pins": {
            "image_digests": list(trust.pins["image_digests"]),
            "code_sha256s": list(trust.pins["code_sha256s"]),
            "container_root": trust.pins["container_root"],
        },
        "isolation": {"mode": trust.mode, "callers_sha256": trust.callers_sha256},
        "nonce": nonce,
        "allowed_dev_flags": rsc.allowed_dev_flags(trust.profile),
    }


# The listing's GCE identity's optional names (the validator's ``gcp_identity``: SEV-SNP members
# only, null elsewhere); a null one names nothing, and the required three are checked as given.
_GCP_IDENTITY_OPTIONAL = ("expected_project_number", "expected_instance_name")


def listed_gcp_identity(value):
    """The listing entry's ``gcp_identity`` (the validator's GCE identity of the member:
    ``expected_project_id``, ``expected_zone``, ``expected_instance_id``,
    ``expected_project_number`` and ``expected_instance_name``), or None; an optional name the
    validator leaves null is dropped (it names nothing to compare), anything else is kept for
    ``validate_gcp_identity``."""
    if not isinstance(value, dict):
        return value
    return {
        name: item
        for name, item in value.items()
        if not (name in _GCP_IDENTITY_OPTIONAL and item is None)
    }


def _quote_firmware(evidence, tee):
    """The evidence quote's firmware value (``container_firmware.pre_read``'s answer, from the
    relayed quote instead of the guest): untrusted, it only selects the endorsed build."""
    raw = base64.b64decode(evidence["quote"], validate=True)
    if tee == "sev-snp":
        from chutes_attest.snp_quote import parse_snp_report

        return parse_snp_report(raw).measurement.lower(), None
    from chutes_attest.quote import parse_quote

    quote = parse_quote(raw)
    return quote.mrtd.lower(), quote.rtmr0.upper()


def firmware_record(trust, evidence, *, timeout=30.0, echo=None) -> Optional[dict]:
    """GCP: the firmware substitution record when the trust file's signed manifest carries a
    firmware floor (``container_firmware``), else None. Raises
    ``container_firmware.ContainerFirmwareRefusal``."""
    if trust.bare_metal:
        return None
    from chutes.entrypoint import container_firmware

    document = json.loads(trust.manifests()[0])
    floor = container_firmware.parse_floor(document)
    if floor is None:
        return None
    admission = container_firmware.admit_at_connect(
        None,
        None,
        floor,
        timeout=timeout,
        echo=echo,
        read=lambda host, port, tee, timeout: _quote_firmware(evidence, tee),
    )
    return container_firmware.substitution_record(admission)


def preflight_problem(trust) -> Optional[str]:
    """Why the installed chutes-attest cannot run this check (Connect's floors), else None."""
    from chutes.entrypoint import confidential as c

    installed = c._installed_verifier_version()
    if installed is None:
        return (
            "Verifying an endpoint instance needs chutes-attest, which is not installed. "
            + c._ATTEST_HELP
        )
    if not c._verifier_version_ok(installed):
        return (
            f"chutes-attest {installed} is below the 0.2.0 floor or a pre-release. "
            + c._ATTEST_HELP
        )
    platform = trust.platform
    if (
        platform["provider"] == "gcp"
        and platform["tee_type"] == "tdx"
        and not c._verifier_version_ok(installed, c.GCP_TDX_ATTEST_MIN_VERSION)
    ):
        return (
            f"chutes-attest {installed} is below the 0.6.0 floor of a GCP TDX check: it does not "
            "check Google's provenance of the instance. " + c._ATTEST_HELP
        )
    if trust.pins["container_root"] and not rsc.attest_reads_container_root():
        return rsc.ROOT_ATTEST_LINE
    if trust.mode == "isolated" and not attest_reads_endpoint_isolation():
        return ISOLATION_ATTEST_LINE
    for raw in trust.manifests():
        snp = c._raw_snp_block(raw)
        problem = c.snp_attest_floor_problem(snp) if snp is not None else None
        if problem is None and json.loads(raw).get("gpu") is not None:
            problem = c.gpu_verifier_problem()
        if problem is not None:
            return problem
    return None
