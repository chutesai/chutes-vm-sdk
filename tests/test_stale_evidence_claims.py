"""The SDK's key-binding and claim docstrings describe the design as built.

The E2E key signature over ``f"{e2e_pubkey}:{config_id}"`` is API-checked at claim (and re-checked
by the measured agent's relay); a client's only proof of the key is the agent-signed runtime
statement. The claim flow binds no per-claim quote, so no docstring may say the validator fetches
evidence during ``fetch_symmetric_key``.
"""

import ast
from pathlib import Path

SDK = Path(__file__).resolve().parents[1]
CPU_E2E = SDK / "chutes" / "entrypoint" / "cpu_e2e.py"
VERIFY = SDK / "chutes" / "entrypoint" / "verify.py"


def _flat(text: str) -> str:
    return " ".join(text.split())


def _function_docstring(path: Path, name: str) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_docstring(node) or ""
    raise AssertionError(f"{name} missing from {path.name}")


def test_sdk_key_binding_and_claim_docstrings_are_current():
    cpu_e2e = _flat(CPU_E2E.read_text(encoding="utf-8"))
    for stale in (
        "nor the validator can substitute",
        "validator-blind",
        "attestation-bound by the harness",
    ):
        assert stale not in cpu_e2e, stale
    module = _flat(ast.get_docstring(ast.parse(CPU_E2E.read_text(encoding="utf-8"))) or "")
    assert "only proof of it is the agent-signed, quote-bound runtime statement" in module
    assert "A client proves the key is this instance's with the runtime statement" in module
    signer = _flat(_function_docstring(CPU_E2E, "sign_e2e_pubkey"))
    assert "for the claim with the container leaf's key" in signer
    verify = _flat(VERIFY.read_text(encoding="utf-8"))
    assert "Called by the validator during fetch_symmetric_key" not in verify


CHUTEFS = SDK / "chutes" / "util" / "chutefs.py"


def test_chutefs_docstring_states_server_pinning():
    """The model fetch pins the storage TD's certificate; the storage node requests no client
    certificate, so the channel is not attested in both directions. The ensure consumes the
    capability; the file stream is the public route."""
    module = _flat(ast.get_docstring(ast.parse(CHUTEFS.read_text(encoding="utf-8"))) or "")
    assert "mutually-attested TLS" not in module
    assert "pinned to the storage TD's validator-vouched attested certificate" in module
    assert "public model-file route" in module
    assert "the TD consumes the capability" in module


VM_DOC = SDK / "docs" / "vm.md"


def test_vm_docs_name_the_validator_minted_token():
    """The VM guide names the validator as the token's minter, the first-provisioning-wins rule
    and the silent case of ``chutes vm connect``."""
    text = _flat(VM_DOC.read_text(encoding="utf-8"))
    assert "The validator mints the provisioning token (signed with its launch key)." in text
    assert "The guest accepts only its first provisioning" in text
    assert "(`chutes vm connect` does not report it)" in text
    assert "If you did not provision the VM, stop it" in text
    # The silent case's shell and the overlay.
    assert (
        "whoever did holds a shell as its application account (`chutes-vm-app` in the reference "
        "image), with your running workload and its scratch."
    ) in text
    assert (
        "The WireGuard overlay is not an authentication boundary (the guest accepts every packet "
        "on it): authenticate every service your VM serves there."
    ) in text


RECEIPT_GUIDE = SDK / "docs" / "release-receipt-verification.md"


def test_receipt_guide_states_what_the_reproduction_labels_rest_on():
    """The receipt guide states that the client's "reproduced" and "hardware-qualified" rest on the
    provenance key alone, and what they mean on the validator (its builder-key and capture-signer
    registries)."""
    text = _flat(RECEIPT_GUIDE.read_text(encoding="utf-8"))
    assert (
        'The client\'s "reproduced" and "hardware-qualified" results rest on the provenance key '
        "alone."
    ) in text
    assert (
        "On the validator they mean that two keys of its builder-key registry signed matching "
        "build records and that a configured capture signer signed every `hardware-captured` row."
    ) in text


RUN = SDK / "chutes" / "entrypoint" / "run.py"
SHARED = SDK / "chutes" / "entrypoint" / "_shared.py"
JOB = SDK / "chutes" / "chute" / "job.py"
STALE_PIN_PHRASES = (
    "pins the exact LEAF as the instance cacert",
    "re-reads the live client cert",
    "against the certificate it pins",
    "proves possession of the launch's delegated credential",
)


def _comment_blocks(path: Path) -> list[str]:
    """Each run of consecutive comment lines with every line's leading ``#`` and whitespace
    stripped, joined and flattened, so a phrase that wraps across comment lines is still found."""
    blocks, current = [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            current.append(stripped.lstrip("#").strip())
        elif current:
            blocks.append(_flat(" ".join(current)))
            current = []
    if current:
        blocks.append(_flat(" ".join(current)))
    return blocks


def test_sdk_texts_name_the_measured_leaf_pin():
    """The SDK serves the container leaf behind the TD's ingress gate, which pins it; the claim
    sends it as ``tls_cert`` and the E2E-key signature is checked under it; the boot key never
    enters the container. The SDK's comments and docstrings say so, never that the validator pins
    the container leaf."""
    comments = " ".join(_comment_blocks(RUN))
    signer = _flat(_function_docstring(CPU_E2E, "sign_e2e_pubkey"))
    client = _flat(_function_docstring(SHARED, "cpu_tee_client_ssl_context"))
    for text in (comments, signer, client):
        for stale in STALE_PIN_PHRASES:
            assert stale not in text, stale
    assert "pinned to this exact cert" not in comments
    for needle in (
        "serve TLS with the per-launch leaf the in-TD agent issued (the TD's ingress gate pins it)",
        "The claim sends this leaf as tls_cert; the E2E-key signature is checked under it.",
        "The log server uses the same leaf, so the log port the host forwards is TLS end to end",
    ):
        assert needle in comments, needle
    assert "for the claim with the container leaf's key" in signer
    assert "The boot key never enters the container" in client
    module = _flat(ast.get_docstring(ast.parse(CPU_E2E.read_text(encoding="utf-8"))) or "")
    assert "with the claim's container leaf" in module
    assert "the credential the claim pins" not in module
    session = _flat(_function_docstring(SHARED, "validator_session"))
    assert "through the measured relay when CHUTES_CONTROL_SOCKET is set" in session
    job = _flat(JOB.read_text(encoding="utf-8"))
    assert "presents the attested mTLS client cert" not in job
    assert "attested client cert)" not in job


CHUTE_GUIDE = SDK / "docs" / "chutes.md"


def test_chute_guide_states_the_external_egress_default():
    """The chute guide states the code's default: ``Chute(..)`` and the vllm, sglang and embedding
    templates default ``allow_external_egress`` to False, and the storage templates pass True."""
    import inspect

    from chutes.chute.base import Chute

    default = inspect.signature(Chute.__init__).parameters["allow_external_egress"].default
    assert default is False
    text = _flat(CHUTE_GUIDE.read_text(encoding="utf-8"))
    assert "is __true__ for all custom chutes" not in text
    assert (
        "The default is `False`: a `Chute(..)` without the argument and the vLLM, SGLang and "
        "embedding templates block external egress once the chute is activated"
    ) in text
    assert "(the storage templates pass `True`)" in text
