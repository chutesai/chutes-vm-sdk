"""Unlock an owner-held container volume for a deployment that waits for it:
``chutes container unlock JOB [--watch]`` (``chutes image unlock`` is its alias), and Connect's
own delivery.

This computer must keep the volume's recovery phrase (``volume_keys``), whose key check must be the
volume's. The machine (``/connect`` with ``purpose: volume-key``) is verified as Connect verifies
it against the trust file saved at review, without a runtime statement (the container starts only
after the volume opens). Only then the key goes, as ``{config_id, storage_uuid, key}``, to
``https://<host>:<provision port>/volume-key`` over TLS pinned to the attested key. ``--watch``
repeats this every 30 s for each waiting deployment whose phrase this computer keeps.

A machine that states its volume key facts (``volume-custody/v3``, ``volume_key_facts``) answers
a key it already applied (409) with the check, source and boot of the key that opened the volume:
one that is not this computer's phrase is an alarm, never "already opened". Connect compares the
same facts after the delivery (the tokened status and the runtime statement).
"""

from __future__ import annotations

import time
from typing import Optional

import typer

from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint import volume_keys
from chutes.entrypoint.image_unlock import UnlockRefusal, _answer_code, _trust

OUTCOMES = {
    "delivered": "Key sent: the machine accepted it, opens the volume and starts your container.",
    "already_applied": "The machine has already opened this volume.",
    "already_applied_checked": (
        "The machine has already opened this volume with the key of the recovery phrase this "
        "computer keeps."
    ),
    "not_awaiting": "The machine has no container waiting for this volume's key (it started or ended).",
}
WATCH_INTERVAL_SECONDS = 30
WATCH_HOLD_SECONDS = 300


def _verify(job_id: str, paths: dict, response: dict, timeout: float):
    """Connect's machine verification for the volume-key discovery (no runtime statement)."""
    from chutes.entrypoint import confidential as c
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
    result = c._verify_or_exit(
        target["host"],
        target["attest_port"],
        target["manifest_path"],
        None,
        False,
        timeout,
        paths.get("manifest_signature"),
        paths.get("manifest_key"),
        expected_gpu_binding=target.get("placement_binding"),
        require_gpu=False,
        expected_gcp_identity=response.get("expected_gcp_identity"),
        owner_token=None,
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"],
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=None,
    )
    return target, result


def _trust_expectation(trust) -> dict:
    """What the trust file saved at review says the placement runs: the account, the job, the
    image digest and the code hash."""
    value = trust.value
    workload = value["workload"]
    return {
        "owner": value["owner"],
        "job_id": value["review"]["job_id"],
        "container_manifest_digest": workload["container_manifest_digest"],
        "code_sha256": workload["code_sha256"],
    }


def _require_recorded_placement(result, manifest_path, config_id, volume_id, expected) -> None:
    """chutes-runtime-events/v1: on an image whose manifest names runtime events, the placement
    the machine's register recorded before any key (the quoted log prefix) is the one the key is
    for: this config and volume, and the trust file's account, job, image digest and code hash.
    The website names the config; the register decides. Bare-metal SEV-SNP has no register: no
    recorded placement is checked there (``direct_recorded_placement`` answers None)."""
    from chutes.entrypoint import runtime_statement_check as check
    from chutes.entrypoint.confidential import _read_manifest_bytes

    try:
        manifest_bytes = _read_manifest_bytes(manifest_path)
    except (OSError, TypeError, ValueError):
        raise UnlockRefusal(
            "manifest_unreadable", "the verified measurement manifest could not be read again"
        ) from None
    try:
        recorded = check.direct_recorded_placement(result, manifest_bytes)
    except ValueError as exc:
        raise UnlockRefusal("runtime_events_unverified", str(exc)) from None
    if recorded is None:
        return
    volumes = {item.get("id") for item in recorded.get("volumes") or [] if isinstance(item, dict)}
    differs = [name for name, value in expected.items() if recorded.get(name) != value]
    if recorded.get("config_id") != config_id or volume_id not in volumes or differs:
        raise UnlockRefusal(
            "placement_mismatch",
            "the machine's runtime register records another placement than the one this key is "
            "for",
        )


def machine_capabilities(context, host: str, port: int, timeout: float) -> list:
    """The verified machine's ``/provision/status`` capabilities (the tokenless read, over the
    attested, pinned TLS channel); none for a status that lists none, as Connect reads it. A read
    that fails refuses (transient): a machine that states its volume key facts is never taken for
    one that does not."""
    import httpx

    context.keylog_filename = None
    try:
        with httpx.Client(verify=context, timeout=timeout, trust_env=False) as client:
            response = client.get(f"https://{host}:{port}/provision/status")
        status = response.json() if response.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        status = None
    if not isinstance(status, dict):
        raise UnlockRefusal(
            "machine_status_unreadable",
            "the machine's provision status did not answer",
            transient=True,
        )
    capabilities = status.get("capabilities")
    return capabilities if isinstance(capabilities, list) else []


def _applied(response, profile: Optional[str], storage_uuid: str, states_facts: bool) -> str:
    """A 409 ``volume_key_applied``: from a machine that states its volume key facts, the key that
    opened the volume must be this computer's phrase's (``volume_key_facts.compare``)."""
    from chutes.entrypoint import volume_key_facts as vkf

    if not states_facts:
        return "already_applied"
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or vkf.MEMBER not in body:
        raise UnlockRefusal("volume_key_facts_invalid", vkf.INVALID)
    facts = body[vkf.MEMBER]
    if facts is None:
        raise UnlockRefusal(
            "volume_key_applying",
            "the machine is applying a key for this volume and states which key once the volume "
            "is open; run the same command again to check it",
            transient=True,
        )
    try:
        _, matched = vkf.compare(facts, profile=profile, volume_id=storage_uuid)
    except vkf.VolumeKeyAlarm as exc:
        raise UnlockRefusal("volume_key_alarm", str(exc)) from None
    except ValueError as exc:
        raise UnlockRefusal("volume_key_facts_invalid", str(exc)) from None
    return "already_applied_checked" if matched else "already_applied"


def send_key(
    context,
    host: str,
    port: int,
    config_id: str,
    storage_uuid: str,
    key: bytes,
    timeout: float,
    *,
    profile: Optional[str] = None,
    states_facts: bool = False,
) -> str:
    """``POST /volume-key`` over the attested, pinned TLS channel; the outcome's kind. Any 409
    from a machine that states its volume key facts (``states_facts``) is checked against the
    phrase ``profile`` keeps (:func:`_applied`)."""
    import httpx

    import base64

    context.keylog_filename = None
    try:
        with httpx.Client(verify=context, timeout=timeout, trust_env=False) as client:
            response = client.post(
                f"https://{host}:{port}/volume-key",
                json={
                    "config_id": config_id,
                    "storage_uuid": storage_uuid,
                    "key": base64.urlsafe_b64encode(bytes(key)).decode("ascii").rstrip("="),
                },
            )
    except httpx.HTTPError:
        raise UnlockRefusal(
            "machine_unreachable", "the machine's key endpoint did not answer", transient=True
        ) from None
    code = _answer_code(response)
    if response.status_code == 202:
        return "delivered"
    if response.status_code == 404:
        return "not_awaiting"
    if response.status_code == 409 and code == "volume_key_unset":
        raise UnlockRefusal(
            "volume_key_unset",
            "this volume has no key yet: set it with chutes volume key init NAME, or connect over "
            "SSH with Easy connect to set its recovery phrase",
        )
    if response.status_code == 409:
        return _applied(response, profile, storage_uuid, states_facts)
    if response.status_code == 429:
        raise UnlockRefusal(
            code or "volume_key_rate_limited",
            "the machine limits key attempts; try again later",
            transient=True,
        )
    if response.status_code == 422:
        raise UnlockRefusal(
            code or "volume_key_rejected",
            "the machine refused this key (it is not this volume's key)",
        )
    raise UnlockRefusal(
        "volume_key_delivery_failed", f"the machine answered HTTP {response.status_code}"
    )


def unlock(
    profile: str,
    item: dict,
    *,
    trust=None,
    trust_file=None,
    timeout: float = 30.0,
    details: bool = False,
    phrase: Optional[str] = None,
) -> str:
    """Steps 2 to 5 for one waiting deployment; the outcome's kind (``OUTCOMES``). The key is the
    phrase this computer keeps, or ``phrase`` when given (``vms run --volume-phrase-file``); either
    must be the volume's key check."""
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint import website_auth as auth

    job_id = item["workload_id"]
    volume = broker.get(profile, item["volume_id"])
    if volume["custody"] != "owner":
        raise UnlockRefusal("volume_key_held_by_chutes", "Chutes holds this volume's key")
    try:
        if phrase is None:
            key = volume_keys.key_for(profile, volume["id"], volume["key_check"])
        else:
            key, check = volume_keys.phrase_check(volume["id"], phrase)
            if volume["key_check"] is None or check != volume["key_check"]:
                raise broker.VolumeRefusal(f"This phrase is not the key of volume {volume['name']}.")
    except (broker.VolumeRefusal, ValueError) as exc:
        raise UnlockRefusal("volume_key_not_held", str(exc)) from None
    trust = trust if trust is not None else _trust(profile, job_id, trust_file)
    if trust.job_id != job_id:
        raise UnlockRefusal("trust_file_other_job", f"the trust file is for job {trust.job_id}")
    with auth.volume_key_connection(profile, job_id, trust, details=details) as (paths, response):
        target, result = _verify(job_id, paths, response, timeout)
        connection = response.get("connection") or {}
        config_id = connection.get("config_id")
        if not isinstance(config_id, str) or not config_id:
            raise UnlockRefusal("placement_unnamed", "the website names no waiting placement")
        if connection.get("storage_uuid") not in (None, volume["id"]):
            raise UnlockRefusal("volume_mismatch", "the waiting placement names another volume")
        _require_recorded_placement(
            result, target["manifest_path"], config_id, volume["id"], _trust_expectation(trust)
        )
        _, _, pinned_ssl_context, _, _ = c._require_verifier()
        context = pinned_ssl_context(result.pinned_cert_pem)
        from chutes.entrypoint import volume_key_facts as vkf

        capabilities = machine_capabilities(
            context, target["host"], target["provision_port"], timeout
        )
        return send_key(
            context,
            target["host"],
            target["provision_port"],
            config_id,
            volume["id"],
            key,
            timeout,
            profile=profile,
            states_facts=vkf.CAPABILITY in capabilities,
        )


def _note(text: str) -> None:
    typer.echo(text, err=True)


def _all_waiting(profile: str, note) -> list:
    items, unread = broker.awaiting(profile)
    if unread:
        note(
            f"Note: the website names {unread} waiting deployment(s) this client cannot read; no "
            "key goes to them."
        )
    return items


def awaiting(profile: str, *, note=_note) -> list:
    """The deployments that wait for a volume key this computer sends (an owner-held volume)."""
    return [item for item in _all_waiting(profile, note) if not broker.approval_wait(item)]


def approval_waits(profile: str, *, note=_note) -> list:
    """The deployments on a Chutes-managed volume that wait for the owner's approval."""
    return [item for item in _all_waiting(profile, note) if broker.approval_wait(item)]


def _label(item: dict) -> str:
    return f"{item['name'] or 'deployment'} ({item['workload_id']})"


def _matching(items: list, deployment: str) -> list:
    from chutes.entrypoint import owner_trust

    canonical = owner_trust.canonical_uuid(deployment)
    return [
        item
        for item in items
        if item["workload_id"] == canonical or (canonical is None and item["name"] == deployment)
    ]


def unlock_named(
    profile: str,
    deployment: str,
    *,
    trust_file=None,
    timeout: float = 30.0,
    details: bool = False,
    echo=typer.echo,
) -> Optional[str]:
    """Unlock the named deployment's volume when it waits for one; None when it does not."""
    from chutes.entrypoint.website_auth import _inert

    matches = _matching(awaiting(profile), deployment)
    if not matches:
        return None
    if len(matches) > 1:
        raise UnlockRefusal("deployment_ambiguous", f"{deployment} names several deployments")
    (item,) = matches
    outcome = unlock(profile, item, trust_file=trust_file, timeout=timeout, details=details)
    echo(_inert(f"{_label(item)}, volume {item['volume_name']}: {OUTCOMES[outcome]}"))
    return outcome


def watch_once(
    profile: str, held: dict, *, timeout: float = 30.0, now=time.time, echo=typer.echo
) -> None:
    """One pass of ``--watch``: every waiting deployment whose phrase this computer keeps. A
    deployment that waits for an approval is named with its command (never approved here)."""
    from chutes.entrypoint import volume_approval
    from chutes.entrypoint.website_auth import _inert

    for item in _all_waiting(profile, _note):
        key = (item["workload_id"], item["volume_id"])
        if now() < held.get(key, 0):
            continue
        if broker.approval_wait(item):
            echo(_inert(volume_approval.wait_line(item)), err=True)
            held[key] = now() + WATCH_HOLD_SECONDS
            continue
        if volume_keys.load(profile, item["volume_id"]) is None:
            continue
        try:
            outcome = unlock(profile, item, timeout=timeout)
        except (UnlockRefusal, ValueError, OSError) as exc:
            echo(_inert(f"{_label(item)}: {exc}"), err=True)
            held[key] = now() + WATCH_INTERVAL_SECONDS * 4
            continue
        except typer.Exit:
            held[key] = now() + WATCH_INTERVAL_SECONDS * 4
            continue
        echo(_inert(f"{_label(item)}, volume {item['volume_name']}: {OUTCOMES[outcome]}"))
        held[key] = now() + WATCH_HOLD_SECONDS
