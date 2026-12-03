"""Placement identity ``chutes.cpu-placement.v1``: projection and key-wise compare.

Producers publish the identity with different ``generation`` key sets (chutes-attest, the API's
owner discovery, :func:`project_statement_identity`), so a client compares key-wise, never by dict
equality: every key the published identity carries must equal the verified value. Because the API
supplies the published identity, it must also carry every top-level key and exactly its
``deployment_model``'s ``generation`` key set; with fewer keys it would agree with any verified
identity.

Standard library only, so other Chutes components and their tests can import it.
"""

SCHEMA = "chutes.cpu-placement.v1"

TOP_LEVEL_KEYS = (
    "schema",
    "server_id",
    "config_id",
    "instance_id",
    "deployment_model",
    "cert_spki_sha256",
    "serving_spki_sha256",
    "generation",
)

# The API snapshot's generation key set per placement kind (lease, reservation, and ``model_a``:
# a placement on an enrolled machine).
GENERATION_KEY_SETS = {
    "lease": frozenset(
        {
            "lease_id",
            "lease_generation",
            "boot_generation",
            "process_incarnation",
            "workload_process_incarnation",
        }
    ),
    "reservation": frozenset(
        {
            "launch_reservation_id",
            "boot_generation",
            "process_incarnation",
            "workload_process_incarnation",
        }
    ),
    "model_a": frozenset(
        {
            "enrollment_generation",
            "placement_generation",
            "boot_generation",
            "workload_process_incarnation",
        }
    ),
}

# The placement kinds each deployment model publishes: a ``model-a`` identity carries the
# ``model_a`` set, a ``model-b`` identity the lease (GPU) or the reservation (CPU) set; never
# another model's set.
DEPLOYMENT_MODEL_KEY_SETS = {
    "model-a": ("model_a",),
    "model-b": ("lease", "reservation"),
}


def project_statement_identity(statement: dict, server_id: str) -> dict:
    """The reference projection of a verified statement (chutes-attest's rule): the top-level
    identity plus every non-null statement generation field. ``server_id`` is not in the statement;
    chutes-attest reads it from the serving leaf's delegation claims."""
    workload = statement["workload"]
    keys = statement["keys"]
    return {
        "schema": SCHEMA,
        "server_id": server_id,
        "config_id": workload["config_id"],
        "instance_id": workload["instance_id"],
        "deployment_model": statement["platform"]["deployment_model"],
        "cert_spki_sha256": keys["agent_spki_sha256"],
        "serving_spki_sha256": keys["serving_spki_sha256"],
        "generation": {
            key: value
            for key, value in sorted(statement["generation"].items())
            if value is not None
        },
    }


def _same(left, right) -> bool:
    # Strict: 1 == True and 1 == 1.0 in Python, never in an identity.
    return type(left) is type(right) and left == right


def identity_mismatches(published, verified) -> list:
    """Names of the published identity's keys that disagree with the verified identity (empty:
    they agree). Missing top-level keys, a generation key set that is not exactly one of the sets
    of the published ``deployment_model``, and any published value that differs from the verified
    one are mismatches; generation keys only the verified identity carries are ignored."""
    if not isinstance(published, dict):
        return ["placement_identity"]
    if not isinstance(verified, dict):
        return ["verified placement_identity"]
    problems = [key for key in TOP_LEVEL_KEYS if key not in published]
    verified_generation = verified.get("generation")
    if not isinstance(verified_generation, dict):
        verified_generation = {}
    for key, value in published.items():
        if key == "generation":
            continue
        if key not in verified or not _same(value, verified[key]):
            problems.append(key)
    generation = published.get("generation")
    if not isinstance(generation, dict):
        problems.append("generation")
    else:
        # A deployment_model that is not a string (a list or object from the untrusted API) names
        # no key set: a mismatch, never a TypeError from the unhashable lookup.
        model = published.get("deployment_model")
        kinds = DEPLOYMENT_MODEL_KEY_SETS.get(model, ()) if isinstance(model, str) else ()
        allowed = [GENERATION_KEY_SETS[kind] for kind in kinds]
        if frozenset(generation) not in allowed:
            problems.append("generation (key set)")
        for key, value in generation.items():
            if key not in verified_generation or not _same(
                value, verified_generation[key]
            ):
                problems.append(f"generation.{key}")
    return sorted(set(problems))
