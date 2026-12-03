"""Opt-in release-receipt and intent verification before any owner provisioning."""

import asyncio
from urllib.parse import urlsplit


def verify_with_receipt(
    host,
    port,
    *,
    receipt_path,
    intent_path,
    receipt_key,
    provenance_key,
    l0_publisher_keys=None,
    transparency_checkpoint=None,
    transparency_entries=None,
    evidence_url=None,
    nonce=None,
    allow_advisories=False,
    timeout=120,
    serving_port=None,
    discovered_placement=None,
):
    """Verify through chutes-attest's receipt mode. ``serving_port`` (the explicit
    ``--serving-port``, else the port owner discovery names) makes ``serving_tls`` a checked row;
    ``discovered_placement`` ({config_id, instance_id} from owner discovery) fills the intent
    fields the customer left unset; an explicit, different value is refused before any
    connection."""
    # Every receipt the API persists carries an L0 publication, so the customer-approved L0
    # publisher registry is a required input: refused here, before any connection.
    if not all((receipt_path, intent_path, receipt_key, provenance_key, l0_publisher_keys)):
        raise ValueError(
            "--receipt requires --intent, --receipt-key, --provenance-key and --l0-publisher-keys"
        )
    from chutes_attest.receipt import (
        load_receipt,
        load_transparency_checkpoint,
        load_transparency_entries,
    )
    from chutes_attest.intent import load_intent
    from chutes_attest.runtime_verifier import verify_instance_v2

    receipt = load_receipt(receipt_path)
    # chutes-attest's ReleaseReceipt (or a receipt mapping, which chutes-attest also accepts);
    # anything else is left to chutes-attest's own checks.
    document = getattr(receipt, "document", None)
    if document is None and isinstance(receipt, dict):
        document = receipt.get("document")
    problem = receipt_snp_floor_problem(document)
    if problem is not None:
        raise ValueError(problem)
    intent = inject_discovered_placement(load_intent(intent_path), discovered_placement)
    checkpoint = (
        load_transparency_checkpoint(transparency_checkpoint)
        if transparency_checkpoint
        else None
    )
    entries = (
        load_transparency_entries(transparency_entries)
        if transparency_entries
        else None
    )
    headers = evidence_relay_headers(evidence_url) if evidence_url else None
    return asyncio.run(
        verify_instance_v2(
            host,
            port,
            intent=intent,
            receipts=[receipt],
            receipt_pubkey=receipt_key,
            provenance_pubkey=provenance_key,
            l0_publisher_registry=l0_publisher_keys,
            transparency_checkpoint=checkpoint,
            transparency_entries=entries,
            evidence_url=evidence_url,
            evidence_headers=headers,
            nonce=nonce,
            serving_port=serving_port,
            allow_advisories=allow_advisories,
            timeout=timeout,
        )
    )


# A receipt pin names no SNP policy module, so its processor model decides: a Genoa pin needs
# module 3, whose report CPUID check tells it from Siena (both chain to the Genoa root).
_RECEIPT_MODULES = {"Genoa": 3}


def receipt_snp_floor_problem(document):
    """The SNP floor's refusal (``confidential.snp_attest_floor_problem``) when the receipt's
    ``expected_measurements`` pin AMD Turin under a chutes-attest older than 0.4.0, or Siena or
    Genoa under one older than 0.5.0 (the highest floor wins); else None. Checked before any
    connection: chutes-attest reads a receipt's pins only after fetching the evidence."""
    from chutes.entrypoint.confidential import snp_attest_floor, snp_attest_floor_problem

    rows = document.get("expected_measurements") if isinstance(document, dict) else None
    worst = None
    for row in rows if isinstance(rows, list) else ():
        source = row.get("measurements", row) if isinstance(row, dict) else None
        model = source.get("processor_model") if isinstance(source, dict) else None
        module = _RECEIPT_MODULES.get(model) if isinstance(model, str) else None
        snp = {"processor_model": model, "policy_module_version": module}
        problem = snp_attest_floor_problem(snp) if isinstance(source, dict) else None
        if problem is None:
            continue
        if module is not None:
            problem += (
                f" (from SNP policy module {module} an AMD {model} pin's report CPUID must name "
                f"{model}: a Siena chip chains to the same Genoa root)"
            )
        floor = snp_attest_floor(snp)[1]
        if worst is None or floor > worst[0]:
            worst = (floor, problem)
    return worst[1] if worst is not None else None


def inject_discovered_placement(intent, discovered_placement):
    """Fill the intent's unset ``config_id``/``instance_id`` from owner discovery; an explicit
    value that differs from the discovered one is refused (the placement the customer named is
    not the one discovery points at)."""
    if not discovered_placement:
        return intent
    updates = {}
    for name in ("config_id", "instance_id"):
        value = discovered_placement.get(name)
        if value is None:
            continue
        current = getattr(intent, name, None)
        if current is None:
            updates[name] = value
        elif current != value:
            raise ValueError(
                f"intent {name} {current!r} differs from the discovered placement's {value!r}"
            )
    if not updates:
        return intent
    return type(intent).model_validate({**intent.model_dump(), **updates})


def evidence_relay_headers(evidence_url):
    """Never send account credentials to a caller-selected origin or insecure URL."""
    from chutes.config import get_config
    from chutes.util.auth import sign_request

    expected = urlsplit(get_config().generic.api_base_url)
    actual = urlsplit(evidence_url)
    if (
        actual.scheme != "https"
        or actual.username
        or actual.password
        or actual.fragment
        or (actual.scheme, actual.hostname, actual.port or 443)
        != (expected.scheme, expected.hostname, expected.port or 443)
    ):
        raise ValueError(
            "--evidence-url must use the configured HTTPS validator API origin without userinfo or fragment"
        )
    headers, _ = sign_request(purpose="chutes")
    return headers
