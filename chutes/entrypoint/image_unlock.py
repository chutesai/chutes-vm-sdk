"""Release an encrypted image's key to the machine of a deployment that waits for it:
``chutes image unlock <deployment>``, ``chutes image unlock --watch`` and Connect's own delivery.

The key this computer holds must be the recipient the launch names, the job's trust file must pin
exactly that ``image_encryption``, and the uploading computer's checked final image must be the
launch's. The machine (``/connect`` with ``purpose: image-key``) is then verified exactly as
Connect verifies it, with a fresh runtime statement in the awaiting shape (key state
``awaiting``, ``runtime_statement_check``). Only then the key goes, as ``{config_id,
private_key_pem}``, to ``https://<host>:<provision port>/image-key`` over TLS pinned to the agent
certificate the statement names. ``--watch`` repeats this every 30 s for each waiting deployment
whose key this computer holds, backing off up to 10 minutes after a refusal.
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Optional

import typer

from chutes.entrypoint import container_image as ci
from chutes.entrypoint import owner_trust

WATCH_INTERVAL_SECONDS = 30
WATCH_BACKOFF_MAX_SECONDS = 600
# After a delivery the watcher leaves the same launch alone this long (the website lists it until
# the machine reports the key applied, after its pull).
WATCH_HOLD_SECONDS = 600
CONNECT_WAIT_SECONDS = 1800
CONNECT_POLL_SECONDS = 10
AWAITING_KEYS = frozenset({"workload_id", "runtime", "name", "image_id", "image_encryption", "deadline"})
_ANSWER_CODE = re.compile(r"[a-z0-9_]{1,64}")
OUTCOMES = {
    "delivered": "Key sent: the machine accepted it and now pulls and decrypts your image.",
    "already_applied": "The machine has already applied this image's key.",
    "not_awaiting": "The machine has no launch waiting for this key (it started or ended).",
}


class UnlockRefusal(ValueError):
    """A refusal with its fixed code; printed ``Image unlock refused (<code>): <text>``. No key
    was sent before any refusal except the machine's own (``send_key``) and ``image_key_wait``."""

    def __init__(self, code: str, text: str, *, transient: bool = False):
        self.code, self.text, self.transient = code, text, transient
        super().__init__(f"Image unlock refused ({code}): {text}")


def _printable(value) -> str:
    from chutes.entrypoint.website_auth import _inert

    return _inert(value)


def validate_awaiting(item) -> Optional[dict]:
    """One ``awaiting`` entry (closed, typed: a canonical job id, ``runtime: job``, a printable
    name or null, an image id, the launch's ``image_encryption`` and a deadline or null), else
    None."""
    from chutes.entrypoint.runtime_statement_check import validate_image_encryption

    if not isinstance(item, dict) or set(item) != AWAITING_KEYS:
        return None
    name, deadline = item["name"], item["deadline"]
    if (
        owner_trust.canonical_uuid(item["workload_id"]) != item["workload_id"]
        or item["runtime"] != "job"
        or not (name is None or (isinstance(name, str) and 1 <= len(name) <= 128 and name.isprintable()))
        or not (deadline is None or type(deadline) in (int, float, str))
        or not isinstance(item["image_id"], str)
        or not ci._UUID.fullmatch(item["image_id"])
    ):
        return None
    try:
        validate_image_encryption(item["image_encryption"], "awaiting.image_encryption")
    except ValueError:
        return None
    return item


def _note(text: str) -> None:
    typer.echo(text, err=True)


def awaiting(profile: str, *, sleep=None, note=_note) -> list:
    """The account's deployments that wait for their image key (the website's JSON array; an
    ``{"items": [...]}`` object is read the same). An entry this client cannot read is left out
    (no key goes to it) and counted in a note."""
    answer = ci.ImageStore(profile, sleep=sleep).call("awaiting", {})
    listed = answer if isinstance(answer, list) else ci.items(answer, "awaiting")
    found = [validate_awaiting(item) for item in listed]
    unread = sum(item is None for item in found)
    if unread:
        note(
            f"Note: the website names {unread} waiting deployment(s) this client cannot read; "
            "no key goes to them."
        )
    return [item for item in found if item is not None]


def _label(item: dict) -> str:
    return f"{item['name'] or 'deployment'} ({item['workload_id']})"


def key_held(profile: str, item: dict) -> bool:
    return ci.key_spki(profile, item["image_id"]) == item["image_encryption"]["recipient_spki_sha256"]


def _key(profile: str, item: dict) -> bytes:
    try:
        key, pem = ci.load_key(profile, item["image_id"])
    except ci.ImageRefusal:
        raise UnlockRefusal(
            "image_key_not_held",
            f"this computer holds no key for image {item['image_id']} (import it with chutes image "
            "key import)",
        ) from None
    from chutes.entrypoint import ocicrypt_layers as ocl

    if ocl.spki_sha256(key.public_key()) != item["image_encryption"]["recipient_spki_sha256"]:
        raise UnlockRefusal(
            "image_key_not_held",
            f"the key this computer holds for image {item['image_id']} is not the one the launch "
            "names",
        )
    return pem


def _trust(profile: str, job_id: str, trust_file=None):
    from chutes.entrypoint import website_auth as auth

    path = trust_file if trust_file is not None else owner_trust.local_file(job_id)
    if path is None:
        raise UnlockRefusal(
            "trust_file_required",
            f"this computer holds no trust file for job {job_id}: the key goes only to a machine "
            "checked against the trust file you saved at review (--trust-file)",
        )
    trust = auth._local_trust_checks("job", profile, str(path), job_id, {})
    if trust is None:
        raise UnlockRefusal(
            "trust_file_required", "a chutes.connection-trust.v1 file cannot check this job"
        )
    return trust


def _verify(job_id: str, paths: dict, response: dict, timeout: float):
    """Connect's verification of the job's machine for the image-key check; exits like Connect
    on any refusal. Returns ``(target, result, statement_inputs)``."""
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint.runtime_statement_check import PURPOSE, PURPOSE_IMAGE_KEY
    from chutes.entrypoint.website_auth import active_discovery

    job = active_discovery("job", job_id)
    server_id = c._lookup_or_exit(c._server_id_from_job_data, job_id, job)
    target = c._lookup_or_exit(
        c._resolve_target,
        server_id,
        None,
        8443,
        8444,
        2202,
        None,
        paths.get("manifest"),
        None,
        receipt_mode=False,
    )
    inputs = c._connection_inputs(
        target, direct_host=False, receipt_mode=False, evidence_url=None, no_serving_tls=False
    )
    statement_inputs = c._statement_inputs(target, job_id, None, False)
    if statement_inputs is None:
        raise UnlockRefusal("statement_check_unavailable", "this connection has no statement check")
    statement_inputs[PURPOSE] = PURPOSE_IMAGE_KEY
    statement_inputs["instance_id"] = _awaiting_instance(target)
    # A GPU machine's placement names its attested key; the statement check compares the rest of the
    # placement and has NVIDIA verify the GPUs.
    binding = target.get("placement_binding") or {}
    result = c._verify_or_exit(
        target["host"],
        target["attest_port"],
        target["manifest_path"],
        None,
        False,
        timeout,
        paths.get("manifest_signature"),
        paths.get("manifest_key"),
        require_gpu=target.get("compute_type") == "gpu",
        expected_gcp_identity=response.get("expected_gcp_identity"),
        owner_token=None,
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"] or binding.get("cert_spki_sha256"),
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=statement_inputs,
    )
    return target, result, statement_inputs


def _awaiting_instance(target: dict) -> str:
    """The instance the awaiting statement must name: no instance exists
    while a launch waits for its key, so discovery's top-level ``instance_id`` is null (or, at
    most, the same value) and its ``placement_identity.instance_id`` is the launch's
    ``config_id``. The image-key check then requires the statement's ``instance_id`` and
    ``config_id`` to be this value too (``awaiting_instance``, ``workload_config_id``)."""
    identity = target.get("placement_identity")
    expected = identity.get("instance_id") if isinstance(identity, dict) else None
    if (
        not isinstance(expected, str)
        or not expected
        or expected != identity.get("config_id")
        or target.get("instance_id") not in (None, expected)
    ):
        raise UnlockRefusal(
            "placement_unnamed",
            "the website's image-key discovery names no awaiting placement (its placement "
            "identity's instance_id must be its config_id)",
        )
    return expected


def _answer_code(response) -> Optional[str]:
    try:
        body = response.json()
    except ValueError:
        return None
    if isinstance(body, dict):
        for name in ("detail", "code", "error_code", "error"):
            value = body.get(name)
            if isinstance(value, dict):
                value = value.get("code")
            if isinstance(value, str) and _ANSWER_CODE.fullmatch(value):
                return value
    return None


def send_key(context, host: str, port: int, config_id: str, pem: bytes, timeout: float) -> str:
    """``POST /image-key`` over the attested, pinned TLS channel; the outcome's kind."""
    import httpx

    # The TLS secrets of the channel that carries the key are never written to a key log
    # (chutes-attest's pinned context clears it too; SSLKEYLOGFILE is read when the context is
    # created).
    context.keylog_filename = None
    try:
        # No proxy or other environment setting reaches the key POST.
        with httpx.Client(verify=context, timeout=timeout, trust_env=False) as client:
            response = client.post(
                f"https://{host}:{port}/image-key",
                json={"config_id": config_id, "private_key_pem": pem.decode("ascii")},
            )
    except httpx.HTTPError:
        raise UnlockRefusal(
            "machine_unreachable", "the machine's key endpoint did not answer", transient=True
        ) from None
    code = _answer_code(response)
    if response.status_code == 202:
        return "delivered"
    if response.status_code == 409:
        return "already_applied"
    if response.status_code == 404:
        return "not_awaiting"
    if response.status_code == 429:
        raise UnlockRefusal(
            code or "image_key_rate_limited",
            "the machine limits key attempts; try again later",
            transient=True,
        )
    if response.status_code == 422:
        raise UnlockRefusal(
            code or "image_key_rejected",
            "the machine refused this key (it is not the launch's image key, or not a key it reads)",
        )
    raise UnlockRefusal("image_key_delivery_failed", f"the machine answered HTTP {response.status_code}")


def unlock(profile: str, item: dict, *, trust=None, trust_file=None, timeout: float = 30.0,
           details: bool = False) -> str:
    """Steps 2 to 5 for one waiting deployment; the outcome's kind (``OUTCOMES``)."""
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint import website_auth as auth

    job_id = item["workload_id"]
    # No runtime bundle pinned in this client for the profile, no key goes out.
    # The final image was checked against the pin its checked facts record.
    try:
        ci.runtime_pin(profile)
    except ci.ImageRefusal as exc:
        raise UnlockRefusal(exc.code, exc.text) from None
    pem = _key(profile, item)
    trust = trust if trust is not None else _trust(profile, job_id, trust_file)
    if trust.job_id != job_id:
        raise UnlockRefusal("trust_file_other_job", f"the trust file is for job {trust.job_id}")
    if owner_trust.image_encryption(trust) != item["image_encryption"]:
        raise UnlockRefusal(
            "image_encryption_mismatch",
            "the website names another encrypted image for this job than your trust file",
        )
    facts = ci.checked_facts(profile, item["image_id"])
    if facts is None:
        raise UnlockRefusal(
            "image_not_checked",
            f"this computer has not checked the final image of {item['image_id']}: finish its "
            "upload (chutes image upload <archive> --resume <image id>) or import its key "
            "(chutes image key import)",
        )
    if (
        facts["config_digest"] != item["image_encryption"]["config_digest"]
        or facts["recipient_spki_sha256"] != item["image_encryption"]["recipient_spki_sha256"]
    ):
        raise UnlockRefusal(
            "image_config_mismatch",
            "this launch names another final image than the one this computer checked "
            f"(config digest {facts['config_digest']})",
        )
    # No key for an image checked under a runtime bundle this client has withdrawn.
    try:
        ci.check_not_withdrawn(profile, item["image_id"], facts["runtime_bundle_pin"])
    except ci.ImageRefusal as exc:
        raise UnlockRefusal(exc.code, exc.text) from None
    # The manifest pinned at review must be the one the uploading computer checked.
    if trust.value["workload"]["container_manifest_digest"] != facts["final_manifest_digest"]:
        raise UnlockRefusal(
            "image_manifest_mismatch",
            "your trust file pins another image manifest than the final image this computer "
            f"checked ({facts['final_manifest_digest']})",
        )
    with auth.image_key_connection(profile, job_id, trust, details=details) as (paths, response):
        target, result, statement_inputs = _verify(job_id, paths, response, timeout)
        identity = statement_inputs.get("verified_identity")
        config_id = identity.get("config_id") if isinstance(identity, dict) else None
        if not isinstance(config_id, str) or not config_id:
            raise UnlockRefusal("placement_unverified", "the verified statement names no placement")
        # TLS pinned to the agent certificate whose digest the verified statement names; the
        # relayed PEM is unsigned, so only a matching certificate is used.
        agent_pem, agent_digest, agent_spki = _agent_certificate(
            statement_inputs.get("agent_certificate")
        )
        if (
            agent_pem is None
            or agent_digest != statement_inputs.get("agent_certificate_sha256")
            or agent_spki != getattr(result, "pinned_cert_pubkey_sha256", None)
        ):
            raise UnlockRefusal(
                "agent_certificate_unverified",
                "the relayed agent certificate is not exactly the one certificate of the attested "
                "key that the verified statement names",
            )
        _, _, pinned_ssl_context, _, _ = c._require_verifier()
        context = pinned_ssl_context(agent_pem)
        return send_key(context, target["host"], target["provision_port"], config_id, pem, timeout)


def _agent_certificate(pem) -> tuple:
    """The one certificate the key's TLS pin is built from, as ``(PEM, sha256 of its DER, sha256
    of its SubjectPublicKeyInfo)``, or three Nones. ``pem`` must hold exactly one certificate and
    nothing else: every certificate in a PEM becomes a trust anchor of a pinned context, so an
    added one would let another server receive the key. The PEM returned is that certificate
    re-encoded (``chutes.util.chutefs._single_certificate``, the storage peers' rule)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from chutes.util.chutefs import _single_certificate

    try:
        single, spki = _single_certificate(pem)
        der = x509.load_pem_x509_certificate(single.encode("ascii")).public_bytes(
            serialization.Encoding.DER
        )
    except Exception:  # noqa: BLE001 - anything but one readable certificate is no pin
        return None, None, None
    return single, hashlib.sha256(der).hexdigest(), spki


def _matching(items: list, deployment: str) -> list:
    canonical = owner_trust.canonical_uuid(deployment)
    return [
        item for item in items
        if item["workload_id"] == canonical or (canonical is None and item["name"] == deployment)
    ]


def unlock_named(profile: str, deployment: str, *, trust_file=None, timeout: float = 30.0,
                 details: bool = False) -> str:
    """``chutes image unlock <deployment>``."""
    found = _matching(awaiting(profile), deployment)
    if not found:
        from chutes import cli_contract

        text = f"{_printable(deployment)} is not waiting for its image key."
        typer.echo(text)
        raise cli_contract.stop(cli_contract.EXIT_CONFLICT, "not_waiting", text)
    if len(found) > 1:
        raise UnlockRefusal(
            "deployment_ambiguous", "several waiting deployments have that name: use the job id"
        )
    outcome = unlock(profile, found[0], trust_file=trust_file, timeout=timeout, details=details)
    typer.echo(OUTCOMES[outcome])
    return outcome


def watch(profile: str, *, only: Optional[str] = None, trust_file=None, timeout: float = 30.0,
          details: bool = False, sleep=None, monotonic=None,
          passes: Optional[int] = None) -> None:
    """``chutes image unlock --watch``: every ``WATCH_INTERVAL_SECONDS``, each waiting deployment
    (``only``: that one) whose key this computer holds is unlocked. Each line is printed when it
    changes; a refused deployment is tried again after a backoff (30 s doubling up to 10 min).
    ``passes`` bounds the loop (tests)."""
    sleep, monotonic = sleep or time.sleep, monotonic or time.monotonic
    reported, retry = {}, {}

    def report(key, line):
        if reported.get(key) != line:
            typer.echo(_printable(line))
            reported[key] = line

    typer.echo(
        f"Watching for deployments that wait for their image key (every {WATCH_INTERVAL_SECONDS} "
        "s); Ctrl-C stops."
    )
    count, held = 0, {}
    while passes is None or count < passes:
        count += 1
        try:
            waiting = awaiting(profile, sleep=sleep, note=lambda text: report("unread", text))
        except Exception as exc:  # noqa: BLE001 - the website not answering: ask again later
            report("website", f"Waiting: {exc}")
            sleep(WATCH_INTERVAL_SECONDS)
            continue
        reported.pop("website", None)
        if only is not None:
            waiting = _matching(waiting, only)
        for item in waiting:
            job, label = item["workload_id"], _label(item)
            if not key_held(profile, item):
                report(job, f"{label}: waits for a key this computer does not hold (image {item['image_id']})")
                continue
            # A delivered key: the website lists the job until the machine reports it applied.
            launch = (item["deadline"], item["image_encryption"]["config_digest"])
            if held.get(job, (None, 0.0))[0] == launch and monotonic() < held[job][1]:
                continue
            due, delay = retry.get(job, (0.0, 0.0))
            if monotonic() < due:
                continue
            try:
                outcome = unlock(profile, item, trust_file=trust_file if only else None,
                                 timeout=timeout, details=details)
            except typer.Exit as exc:
                line = f"{label}: verification refused (exit {exc.exit_code}); no key sent"
            except Exception as exc:  # noqa: BLE001 - no key was sent; try again later
                line = f"{label}: {str(exc) or type(exc).__name__}"
            else:
                retry.pop(job, None)
                held[job] = (launch, monotonic() + WATCH_HOLD_SECONDS)
                report(job, f"{label}: {OUTCOMES[outcome]}")
                continue
            delay = min(max(delay * 2, WATCH_INTERVAL_SECONDS), WATCH_BACKOFF_MAX_SECONDS)
            retry[job] = (monotonic() + delay, delay)
            report(job, line + f" (next try in {int(delay)} s)")
        sleep(WATCH_INTERVAL_SECONDS)


def deliver_before_connect(profile: str, trust, *, details: bool = False, sleep=None,
                           monotonic=None) -> Optional[str]:
    """Connect's delivery: when the trust file's job waits for its image key, unlock it (the
    image-key verification first), then wait until the job no longer waits (at most 30 minutes).
    Nothing happens for a job that does not wait; a website that cannot say is noted and Connect
    goes on (its own check requires key state ``applied``)."""
    sleep, monotonic = sleep or time.sleep, monotonic or time.monotonic
    try:
        waiting = [item for item in awaiting(profile, sleep=sleep) if item["workload_id"] == trust.job_id]
    except Exception as exc:  # noqa: BLE001 - Connect goes on; its check requires applied
        typer.echo(_printable(f"Note: could not ask whether this job waits for its image key ({exc})."), err=True)
        return None
    if not waiting:
        return None
    typer.echo(
        "This job is waiting for its image key: verifying its machine before this computer sends it."
    )
    outcome = unlock(profile, waiting[0], trust=trust, details=details)
    typer.echo(OUTCOMES[outcome])
    if outcome == "not_awaiting":
        return outcome
    typer.echo("Waiting for the machine to pull and decrypt your image …")
    deadline = monotonic() + CONNECT_WAIT_SECONDS
    while monotonic() < deadline:
        sleep(CONNECT_POLL_SECONDS)
        try:
            listed = awaiting(profile, sleep=sleep, note=lambda text: None)
            still = any(item["workload_id"] == trust.job_id for item in listed)
        except Exception:  # noqa: BLE001 - asked again at the next poll
            continue
        if not still:
            return outcome
    raise UnlockRefusal(
        "image_key_wait", "the job still waits for its image key after 30 minutes; connect again later"
    )
