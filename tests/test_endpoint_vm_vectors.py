"""The confidential-VM endpoint test vectors (``tests/fixtures/cvm``, pinned by ``SHA256SUMS``),
each run through the client's own code."""

import base64
import hashlib
import io
import json

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from chutes.endpoint import (
    crypto,
    extractive,
    trust as endpoint_trust,
    vm_archive,
    vm_verify,
)  # noqa: E402
from chutes.endpoint.client import _http_error  # noqa: E402
from chutes.entrypoint import cpu_e2e, owner_vm_firmware  # noqa: E402
from vm_endpoint_support import FIXTURES, VECTORS, FakeResponse  # noqa: E402

SHA256SUMS_DIGEST = "342eab976fc841df56694e03f1fdb09010a31481e0c50cc121697a8585d2a5f8"


def test_the_fixture_copies_are_the_contract_vectors():
    sums = (FIXTURES / "SHA256SUMS").read_bytes()
    assert hashlib.sha256(sums).hexdigest() == SHA256SUMS_DIGEST
    listed = dict(reversed(line.split("  ", 1)) for line in sums.decode().splitlines())
    copied = sorted(path.name for path in FIXTURES.glob("*.json"))
    assert copied == sorted(VECTORS)
    for name in copied:
        assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == listed[name], name


# --- reportdata.json -------------------------------------------------------------------------------


def _key(name):
    return base64.b64decode(VECTORS["reportdata.json"]["keys"][name]["public_key_b64"])


def test_reportdata_cases_and_wrong_forms():
    vectors = VECTORS["reportdata.json"]
    assert vectors["tag_hex"] == vm_verify.TAG.hex()
    for case in vectors["cases"]:
        got = vm_verify.reportdata(bytes.fromhex(case["nonce_hex"]), _key(case["public_key"]))
        assert got.hex() == case["report_data_hex"], case["name"]
    good = vectors["cases"][0]["report_data_hex"]
    for wrong in vectors["wrong_forms_for_cases_0"]:
        assert wrong["report_data_hex"] != good, wrong["name"]


def test_reportdata_refused_answers_are_attest_invalid():
    for case in VECTORS["reportdata.json"]["attest"]["refused_answers"]:
        raw = json.dumps(case["answer"]).encode()
        with pytest.raises(vm_verify.AttestInvalid):
            vm_verify.read_attest(raw)
        assert case["code"] == "vm_attest_invalid"


def test_attest_reader_rules_beyond_the_vectors():
    key = VECTORS["reportdata.json"]["attest"]["answer_shape"]["public_key"]
    quote = base64.b64encode(b"q" * 100).decode()
    ok = json.dumps({"quote": quote, "public_key": key}).encode()
    assert vm_verify.read_attest(ok) == (b"q" * 100, base64.b64decode(key))
    for raw in (
        b'{"quote":"'
        + quote.encode()
        + b'","quote":"'
        + quote.encode()
        + b'","public_key":"'
        + key.encode()
        + b'"}',
        json.dumps({"quote": base64.b64encode(b"q" * 32769).decode(), "public_key": key}).encode(),
        ok + b" " * (65537 - len(ok)),
        b"\xef\xbb\xbf" + ok,
        json.dumps({"quote": quote.rstrip("="), "public_key": key}).encode(),
    ):
        with pytest.raises(vm_verify.AttestInvalid):
            vm_verify.read_attest(raw)


# --- quote.json ------------------------------------------------------------------------------------


def test_quote_offsets_mr_owner_and_binding():
    from chutes_attest import gcp_tdx_provenance
    from chutes_attest.quote import parse_quote

    vectors = VECTORS["quote.json"]
    raw = base64.b64decode(vectors["quotes"][0]["quote_b64"])
    parsed = parse_quote(raw)
    for name, value in vectors["registers_hex"].items():
        assert getattr(parsed, name).lower() == value
    assert parsed.mr_owner.lower() == vectors["mr_owner_hex"]
    named = gcp_tdx_provenance.instance(
        *(vectors["instance"][k] for k in ("project_number", "zone", "instance_id"))
    )
    assert gcp_tdx_provenance.pzid_payload(named).decode() == vectors["pzid"]
    nonce = bytes.fromhex(vectors["nonce_hex"])
    assert parsed.report_data.lower() == vm_verify.reportdata(nonce, _key("vm-1")).hex()
    offsets = vectors["layout"]["absolute_offsets"]
    assert raw[offsets["td_attributes"][0]] == 0  # plain: debug off


def test_quote_variants_set_the_registers_the_rows_refuse():
    from chutes_attest.quote import parse_quote
    from chutes_attest.tdx_policy import debug_enabled

    quotes = {q["name"]: base64.b64decode(q["quote_b64"]) for q in VECTORS["quote.json"]["quotes"]}
    assert debug_enabled(quotes["debug"][168:176].hex()) and not debug_enabled(
        quotes["plain"][168:176].hex()
    )
    assert parse_quote(quotes["mr_config_id set"]).mr_config_id.lower() != vm_verify.ZERO_REGISTER
    assert (
        parse_quote(quotes["mr_owner_config set"]).mr_owner_config.lower()
        != vm_verify.ZERO_REGISTER
    )
    assert parse_quote(quotes["plain"]).mr_config_id.lower() == vm_verify.ZERO_REGISTER
    assert parse_quote(quotes["plain"]).mr_owner_config.lower() == vm_verify.ZERO_REGISTER


# --- measurements.json -----------------------------------------------------------------------------


def _public(name):
    return base64.b64decode(VECTORS["measurements.json"]["keys"][name]["public_key_b64"])


def test_measurement_document_cases():
    vectors = VECTORS["measurements.json"]
    for case in vectors["document_cases"]:
        raw = base64.b64decode(case["document_b64"])
        assert hashlib.sha256(raw).hexdigest() == case["document_sha256"]
        try:
            entries = vm_verify.parse_document(
                raw,
                case["signature_b64"],
                _public(case["verify_with"]),
                case["endpoint_image_sha256"],
            )
            got = {"entries": len(entries)}
        except vm_verify.DocumentRefused as exc:
            got = {"refused": exc.code}
        assert got == case["expect"], case["name"]


def _parsed(listed, image):
    out = []
    for item in listed:
        try:
            out.append(
                vm_verify.parse_document(
                    base64.b64decode(item["document_b64"]),
                    item["signature_b64"],
                    _public("measurement-key-1"),
                    image,
                )
            )
        except vm_verify.DocumentRefused:
            out.append(None)
    return out


def test_measurement_match_cases():
    vectors = VECTORS["measurements.json"]
    for case in vectors["match_cases"]:
        documents = _parsed(case["documents"], vectors["image_sha256"])
        result = vm_verify.match(
            documents, case["endpoint_machine_type"], case["observed"], case["admitted_build_cfvs"]
        )
        got = (
            {"accepted": {"document": result[0], "entry": result[1]}}
            if isinstance(result, tuple)
            else {"refused": result}
        )
        assert got == case["expect"], case["name"]


def test_an_admitted_build_without_its_binary_admits_exact_entries_only():
    """An exact entry needs the build's endorsement, floor and deny list only."""
    vectors = VECTORS["measurements.json"]
    exact = next(c for c in vectors["match_cases"] if c["name"] == "exact form, c3-standard-4")
    follow = next(
        c for c in vectors["match_cases"] if c["name"] == "firmware-following form, build A"
    )
    assert vm_verify.match(
        _parsed(exact["documents"], vectors["image_sha256"]),
        "c3-standard-4",
        exact["observed"],
        [None],
    ) == (0, 0)
    assert (
        vm_verify.match(
            _parsed(follow["documents"], vectors["image_sha256"]),
            "c3-standard-4",
            follow["observed"],
            [None],
        )
        == "measurements_unmatched"
    )


def test_key_proofs():
    vectors = VECTORS["measurements.json"]
    for case in vectors["key_proofs"]:
        message = vm_verify.key_proof_message(case["user_id"], case["archive_sha256"])
        assert message.hex() == case["message_hex"], case["name"]
        ok = vm_verify.verify_key_proof(
            _public(case["verify_with"]), case["proof_b64"], case["user_id"], case["archive_sha256"]
        )
        assert ok == (case["expect"] == "accepted"), case["name"]


def test_the_client_signs_the_vectors_valid_proof():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    vectors = VECTORS["measurements.json"]
    seed = bytes.fromhex(vectors["keys"]["measurement-key-1"]["ed25519_private_seed_hex"])
    key = Ed25519PrivateKey.from_private_bytes(seed)
    valid = next(case for case in vectors["key_proofs"] if case["name"] == "valid")
    assert vm_verify.key_proof(key, valid["user_id"], valid["archive_sha256"]) == valid["proof_b64"]


# --- rtmr0_template.json ---------------------------------------------------------------------------


def test_rtmr0_template_fold():
    for case in VECTORS["rtmr0_template.json"]["cases"]:
        assert vm_verify.fold(case["template"], case["cfv_sha384"]) == case["rtmr0"]
        sdk = owner_vm_firmware.evaluate_rtmr0_template(case["template"], case["cfv_sha384"])
        assert sdk.lower() == case["rtmr0"]


# --- extractive.json -------------------------------------------------------------------------------


def _answer_raw(case):
    if "answer_raw_b64" in case:
        return base64.b64decode(case["answer_raw_b64"])
    return json.dumps(case["answer"], separators=(",", ":"), ensure_ascii=False).encode()


@pytest.mark.parametrize("case", VECTORS["extractive.json"]["cases"], ids=lambda case: case["name"])
def test_extractive_cases(case):
    markers = VECTORS["extractive.json"]["markers"]
    try:
        got = {
            "pass": True,
            "returned": extractive.check(case["request"], _answer_raw(case), markers),
        }
    except extractive.ExtractiveRefused as exc:
        got = {"pass": False, "reason": exc.reason, "message_index": exc.message_index}
    assert got == case["expect"]


def test_extractive_whitespace_set():
    listed = VECTORS["extractive.json"]["whitespace_code_points"]
    assert sorted(f"U+{ord(c):04X}" for c in extractive.WHITESPACE) == listed


# --- archive.json ----------------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTORS["archive.json"]["cases"], ids=lambda case: case["name"])
def test_archive_cases(case):
    raw = base64.b64decode(case["archive_b64"])
    try:
        facts = vm_archive.inspect_stream(io.BytesIO(raw), VECTORS["archive.json"]["cap_gb"])
        got = {"accepted": {"disk_size_gb": facts["disk_size_gb"]}}
        assert facts["archive_sha256"] == case["archive_sha256"]
        assert facts["archive_bytes"] == case["archive_bytes"]
    except vm_archive.ArchiveRefused as exc:
        got = {"refused": exc.code}
    assert got == case["expect"]


# --- trust_v3.json ---------------------------------------------------------------------------------


def test_trust_v3_vector_shape_matches_the_writer():
    """The illustrative file (its platform signature, PEM and catalog metadata are placeholders)
    has the writer's closed blocks; its platform manifest validates; with the placeholders
    replaced by well-formed values, the whole file validates."""
    vector = VECTORS["trust_v3.json"]
    value = json.loads(json.dumps(vector["trust_file"]))
    assert set(value) == endpoint_trust.V3_TOP_KEYS
    assert set(value["endpoint"]) == endpoint_trust.V3_ENDPOINT_KEYS
    assert set(value["vm"]) == endpoint_trust.VM_KEYS
    assert set(value["vm"]["platform"]) == endpoint_trust.VM_PLATFORM_KEYS
    assert set(value["vm"]["platform"]["catalog"]) == endpoint_trust.CATALOG_META_KEYS
    assert set(value["output_check"]) == endpoint_trust.OUTPUT_CHECK_KEYS
    assert set(value["deployment"]) == endpoint_trust.V3_DEPLOYMENT_KEYS
    raw = base64.b64decode(value["vm"]["platform"]["manifest_b64"])
    assert endpoint_trust.platform_document(raw) == vector["platform_manifest"]
    value["vm"]["platform"].update(
        manifest_signature=base64.b64encode(b"s" * 64).decode(), manifest_key_pem="PEM"
    )
    value["vm"]["platform"]["catalog"].update(
        payload_sha256="a" * 64, publisher_key_sha256="b" * 64
    )
    assert endpoint_trust.validate(value) is value
    value["vm"]["measurement_key_sha256"] = "0" * 64
    with pytest.raises(endpoint_trust.EndpointTrustRefusal):
        endpoint_trust.validate(value)


# --- e2e_v2.json: what the client opens ------------------------------------------------------------


def _request(name):
    cases = VECTORS["e2e_v2.json"]["requests"]
    return base64.b64decode(next(c["blob_b64"] for c in cases if c["name"].startswith(name)))


def test_e2e_answers_open_as_the_request_s():
    vectors = VECTORS["e2e_v2.json"]
    dk = base64.b64decode(vectors["response_key"]["decapsulation_key_b64"])
    r1 = _request("R1 ")
    for case in vectors["answers"]:
        secret = crypto.RequestSecret(dk, cpu_e2e.request_digest(r1))
        try:
            status, body = secret.open_answer(base64.b64decode(case["blob_b64"]))
            if status != case["http_status"]:
                raise crypto.E2EError("the presented status differs from the sealed one")
            got = {"status": status, "body_b64": base64.b64encode(body).decode()}
            assert got == case["expect"], case["name"]
        except crypto.E2EError:
            assert "refused" in case["expect"], case["name"]
        if "wire_body" in case:
            assert json.loads(case["wire_body"]) == {"e2e": case["blob_b64"]}


def test_e2e_stream_and_its_broken_variants():
    vectors = VECTORS["e2e_v2.json"]
    dk = base64.b64decode(vectors["response_key"]["decapsulation_key_b64"])
    stream = vectors["stream"]
    secret = crypto.RequestSecret(dk, cpu_e2e.request_digest(_request("R2 ")))
    lines = [
        line
        for line in base64.b64decode(stream["sse_b64"]).split(b"\n")
        if line.startswith(b"data: ")
    ]
    init = json.loads(lines[0][6:])["e2e_init"]
    chunks = [json.loads(line[6:])["e2e"] for line in lines[1:]]

    def run(sequence):
        key, reader, data = secret.stream_key(init), crypto.StreamReader(200), b""
        for item in sequence:
            data += reader.chunk(*key.open_chunk(item)) or b""
        reader.finish()
        return data

    assert base64.b64encode(run(chunks)).decode() == stream["expect"]["data_b64"]
    for sequence in (
        chunks[:-1],
        [chunks[0], chunks[2], chunks[1], *chunks[3:]],
        [*chunks[:3], chunks[2], *chunks[3:]],
    ):
        with pytest.raises(crypto.E2EError):
            run(sequence)


def test_e2e_refusal_bodies_are_the_client_s_unsealed_refusals():
    """The 15 refusal bodies a VM may send (relayed byte-equal): each an unsealed refusal with its
    code, never a success; only ``e2e_v2_busy`` is retryable."""
    bodies = VECTORS["e2e_v2.json"]["refusal_bodies"]
    assert len(bodies) == 15
    for code, body in bodies.items():
        error = _http_error(
            FakeResponse(400, headers={"Content-Type": "application/json"}), body.encode()
        )
        assert error.code == code and error.encrypted is False
        assert error.retryable == (code == "e2e_v2_busy")
    # The VM path's table is exactly the vector's 15 bodies, and each keeps its code only with
    # its own status.
    from chutes.endpoint import client as client_module

    assert {raw.decode(): code for raw, code in client_module.VM_REFUSAL_BODIES.items()} == {
        body: code for code, body in bodies.items()
    }
    assert sorted(VECTORS["e2e_v2.json"]["relay_passes"]["codes"]) == sorted(
        client_module.VM_REFUSALS
    )
    for code, body in bodies.items():
        status = client_module.VM_REFUSALS[code]
        error = client_module._vm_http_error(
            FakeResponse(status, headers={"Content-Type": "application/json"}), body.encode()
        )
        assert error.code == code
    for case in VECTORS["e2e_v2.json"]["relay_passes"]["refused_examples"]:
        error = client_module._vm_http_error(
            FakeResponse(case["status"], headers={"Content-Type": "application/json"}),
            case["body"].encode(),
        )
        assert (error.code, error.detail) == (None, None), case
