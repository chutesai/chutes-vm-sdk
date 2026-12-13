"""One attested check of a running container, without a tunnel or SSH: what ``chutes ssh`` and
``chutes connect`` verify before they push a key, with the trust file ``trust save`` wrote at
review. ``vms run`` runs it once the container runs, and ``vms verify ID`` runs it again on
demand.

The machine's hardware evidence is verified under the vendor's chain, bound to this client's nonce
and the attested TLS key, and its measurements against the trust file's signed base-image
manifest; the agent-signed runtime statement is checked against the trust file's pins (owner, job,
image digest, code hash) and, on bare metal, the release receipt. Nothing is pushed to the
machine. A failure exits 10 (``verification_failed``)."""

from __future__ import annotations

from typing import Optional

from chutes.entrypoint.website_auth import with_connection_profile


@with_connection_profile("job")
def verify_job(
    job: str,
    profile: Optional[str] = None,
    trust_file: Optional[str] = None,
    details: bool = False,
    manifest: Optional[str] = None,
    manifest_signature: Optional[str] = None,
    manifest_key: Optional[str] = None,
    gcp_identity: Optional[str] = None,
    attest_port: int = 8443,
    provision_port: int = 8444,
    ssh_port: int = 2202,
    timeout: float = 30.0,
    nonce: Optional[str] = None,
    allow_advisories: bool = False,
) -> dict:
    """Verify job ``job`` of ``profile`` against ``trust_file`` (its v2 trust file). Returns what
    was verified; every refusal prints its reason and exits (10 for a verification failure)."""
    from chutes.entrypoint import confidential as c
    from chutes.entrypoint.website_auth import _presentation

    c._require_verifier()
    instance = c._lookup_or_exit(c._server_id_from_job, job)
    target = c._lookup_or_exit(
        c._resolve_target,
        instance,
        None,
        attest_port,
        provision_port,
        ssh_port,
        None,
        manifest,
        None,
        receipt_mode=False,
    )
    inputs = c._connection_inputs(
        target,
        direct_host=False,
        receipt_mode=False,
        evidence_url=None,
        no_serving_tls=False,
        serving_port_option=None,
    )
    statement_inputs = c._statement_inputs(target, job, nonce, False)
    result = c._verify_or_exit(
        target["host"],
        target["attest_port"],
        target["manifest_path"],
        nonce,
        allow_advisories,
        timeout,
        manifest_signature,
        manifest_key,
        None,
        None,
        None,
        expected_gpu_binding=target.get("placement_binding"),
        require_gpu=target.get("compute_type") == "gpu",
        evidence_url=inputs["evidence_url"],
        expected_gcp_identity=c._load_gcp_identity(gcp_identity),
        serving_port=c._serving_port_to_check(None, inputs["serving_port"]),
        owner_token=target["token"],
        expected_cert_spki_sha256=inputs["expected_cert_spki_sha256"],
        discovered_placement=inputs["discovered_placement"],
        model_a_identity=target.get("model_a_identity"),
        expected_server_id=target.get("server_id"),
        statement_inputs=statement_inputs,
    )
    presentation = _presentation.get() or {}
    checks = [
        {"name": getattr(check, "name", None), "passed": bool(getattr(check, "passed", False))}
        for check in getattr(result, "checks", None) or []
    ]
    tee = (getattr(result, "tee_type", None) or "").lower()
    return {
        "verified": True,
        "job_id": job,
        "server_id": target.get("server_id"),
        "tee": "sev-snp" if tee in ("sev-snp", "snp", "amd-snp") else "tdx" if tee else None,
        "trust": presentation.get("policy"),
        "runtime_statement": statement_inputs is not None,
        "container_root": (statement_inputs or {}).get("container_root"),
        "checks": checks,
        "gcp_instance": getattr(result, "gcp_instance_identity", None),
    }
