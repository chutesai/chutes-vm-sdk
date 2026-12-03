"""The in-process provenance verifier (``receipt_anchors._BlobVerifier``) and its scoped
substitution of ``chutes_attest.receipt``'s ``subprocess``. The oracle cases compare it with
``cosign verify-blob`` and run only with ``CHUTES_TEST_COSIGN`` set (a skip is not a pass)."""

from __future__ import annotations

import base64
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from bare_metal_support import (
    kit,
    no_cosign_fixture,  # noqa: F401 - the fixture
    pem,
    sha256,
)
from chutes.entrypoint import receipt_anchors
from chutes.entrypoint import runtime_statement_check as check
from runtime_statement_support import attest_fixture  # noqa: F401 - the fixture

KWARGS = {"check": False, "capture_output": True, "timeout": 30}
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


class Files:
    """A payload, signature and key in a private directory, and the verifier's exact argv."""

    def __init__(self, directory: Path, payload: bytes, signature: bytes, key_pem: str):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key = directory / "provenance-public.pem"
        self.signature = directory / "payload.sig"
        self.payload = directory / "payload.json"
        self.key.write_text(key_pem, encoding="ascii")
        self.signature.write_bytes(signature)
        self.payload.write_bytes(payload)
        self.sentinel = str(directory / "in-process-verify-blob")
        self.key_pem = key_pem

    def argv(self):
        return [
            self.sentinel,
            "verify-blob",
            "--key",
            str(self.key),
            "--signature",
            str(self.signature),
            "--insecure-ignore-tlog",
            str(self.payload),
        ]

    def verifier(self, key_pem=None):
        return receipt_anchors._BlobVerifier(self.sentinel, str(self.key), key_pem or self.key_pem)


def _record(receipt_kit=None, role="chute"):
    receipt_kit = receipt_kit or kit()
    entry = next(row for row in receipt_kit.receipt()["document"]["provenance"] if row["role"] == role)
    return entry["payload"].encode("ascii"), entry["signature"]


@pytest.fixture
def genuine(tmp_path):
    payload, signature = _record()
    return Files(tmp_path / "g", payload, signature.encode("ascii"), kit().kprov_pem)


# --- unit cases (no cosign) ------------------------------------------------------------------



@pytest.mark.usefixtures("no_cosign")
def test_a_record_signed_by_the_anchors_k_prov_verifies_and_is_logged(genuine):
    verifier = genuine.verifier()
    done = verifier.run(genuine.argv(), **KWARGS)
    assert isinstance(done, subprocess.CompletedProcess)
    assert done.returncode == 0 and done.stderr == b"" and done.args == genuine.argv()
    assert verifier.log == [(sha256(genuine.payload.read_bytes()), True, "")]


def _argv_variants(files):
    argv = files.argv()
    yield "a tuple", tuple(argv), KWARGS
    yield "one argument fewer", argv[:-1], KWARGS
    yield "one argument more", argv + ["--verbose"], KWARGS
    yield "another verb", [argv[0], "verify", *argv[2:]], KWARGS
    yield "another key path", [*argv[:3], str(files.key) + ".other", *argv[4:]], KWARGS
    yield "no --insecure-ignore-tlog", [*argv[:6], "--offline", argv[7]], KWARGS
    yield "--key spelled differently", [argv[0], argv[1], "--key=", *argv[3:]], KWARGS
    yield "a Path argument", [*argv[:7], Path(argv[7])], KWARGS
    yield "check=True", argv, {**KWARGS, "check": True}
    yield "check=0", argv, {**KWARGS, "check": 0}
    yield "no capture_output", argv, {"check": False, "timeout": 30}
    yield "timeout 31", argv, {**KWARGS, "timeout": 31}
    yield "timeout 30.0", argv, {**KWARGS, "timeout": 30.0}
    yield "text=True", argv, {**KWARGS, "text": True}
    yield "an input", argv, {**KWARGS, "input": b"x"}


DEVIATIONS = (
    "a tuple",
    "one argument fewer",
    "one argument more",
    "another verb",
    "another key path",
    "no --insecure-ignore-tlog",
    "--key spelled differently",
    "a Path argument",
    "check=True",
    "check=0",
    "no capture_output",
    "timeout 31",
    "timeout 30.0",
    "text=True",
    "an input",
)


def test_the_deviation_list_names_every_variant(genuine):
    assert tuple(name for name, _, _ in _argv_variants(genuine)) == DEVIATIONS


@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("name", DEVIATIONS)
def test_every_deviation_from_chutes_attest_s_invocation_answers_2(genuine, name):
    argv, kwargs = next((a, k) for n, a, k in _argv_variants(genuine) if n == name)
    verifier = genuine.verifier()
    done = verifier.run(argv, **kwargs)
    assert done.returncode == 2, name
    assert b"invocation differs" in done.stderr
    assert verifier.log == [(None, False, "the invocation differs from chutes-attest 0.3.0's verify-blob call")]


@pytest.mark.usefixtures("no_cosign")
def test_key_bytes_other_than_the_anchors_pem_answer_1(genuine):
    other = pem(ec.generate_private_key(ec.SECP256R1()).public_key())
    done = genuine.verifier(key_pem=other).run(genuine.argv(), **KWARGS)
    assert done.returncode == 1 and b"not the provenance key of your anchors" in done.stderr


@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize(
    "key",
    [ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate()],
    ids=["P-384", "Ed25519"],
)
def test_a_key_that_is_not_p256_answers_1(tmp_path, key):
    payload = b'{"a":1}\n'
    if isinstance(key, ed25519.Ed25519PrivateKey):
        signature = key.sign(payload)
    else:
        signature = key.sign(payload, ec.ECDSA(hashes.SHA256()))
    files = Files(tmp_path / "k", payload, base64.b64encode(signature), pem(key.public_key()))
    done = files.verifier().run(files.argv(), **KWARGS)
    assert done.returncode == 1 and b"not an ECDSA P-256 public key" in done.stderr


def _flip_pad_bits(signature: str):
    pad = len(signature) - len(signature.rstrip("="))
    if pad == 0:
        return None
    index = len(signature) - pad - 1
    return signature[:index] + B64[B64.index(signature[index]) ^ 1] + signature[index + 1:]


def _ber(der: bytes) -> bytes:
    assert der[0] == 0x30 and der[1] < 0x80
    return bytes([0x30, 0x81, der[1]]) + der[2:]


def _padded(payload):
    """A fresh P-256 key and a valid signature whose canonical base64 is padded."""
    while True:
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.sign(payload, ec.ECDSA(hashes.SHA256()))
        if len(der) % 3:
            return pem(key.public_key()), base64.b64encode(der).decode("ascii")


def _noncanonical_forms(payload, signature, key_pem):
    """Six non-canonical encodings of ``signature``: (name, signature bytes, key PEM)."""
    der = base64.b64decode(signature, validate=True)
    padded_key, padded = (key_pem, signature) if _flip_pad_bits(signature) else _padded(payload)
    return [
        ("trailing newline", (signature + "\n").encode(), key_pem),
        ("non-zero pad bits", _flip_pad_bits(padded).encode(), padded_key),
        ("padding removed", padded.rstrip("=").encode(), padded_key),
        ("line break after 64", (signature[:64] + "\n" + signature[64:]).encode(), key_pem),
        ("raw DER", der, key_pem),
        ("BER long form", base64.b64encode(_ber(der)), key_pem),
    ]


@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("role", ["chute", "storage"])
def test_every_noncanonical_signature_form_answers_1(tmp_path, role):
    payload, signature = _record(role=role)
    forms = _noncanonical_forms(payload, signature, kit().kprov_pem)
    for index, (name, raw, key_pem) in enumerate(forms):
        files = Files(tmp_path / f"b{index}", payload, raw, key_pem)
        done = files.verifier().run(files.argv(), **KWARGS)
        assert done.returncode == 1, name


@pytest.mark.usefixtures("no_cosign")
def test_mutated_payloads_and_swapped_signatures_answer_1(tmp_path):
    payload, signature = _record(role="chute")
    other_payload, other_signature = _record(role="storage")
    middle = len(payload) // 2
    cases = [
        ("one byte", payload[:middle] + bytes([payload[middle] ^ 1]) + payload[middle + 1:], signature),
        ("no trailing newline", payload.rstrip(b"\n"), signature),
        ("chute signature over storage", other_payload, signature),
        ("storage signature over chute", payload, other_signature),
    ]
    for index, (name, data, sig) in enumerate(cases):
        files = Files(tmp_path / f"p{index}", data, sig.encode(), kit().kprov_pem)
        done = files.verifier().run(files.argv(), **KWARGS)
        assert done.returncode == 1 and b"does not verify" in done.stderr, name


@pytest.mark.usefixtures("no_cosign")
def test_oversized_signature_or_payload_answers_1(tmp_path):
    payload, signature = _record()
    big_signature = Files(tmp_path / "s", payload, b"A" * 16385, kit().kprov_pem)
    done = big_signature.verifier().run(big_signature.argv(), **KWARGS)
    assert done.returncode == 1 and b"signature file exceeds 16384 bytes" in done.stderr
    big_payload = Files(tmp_path / "p", b" " * (512 * 1024 + 1), signature.encode(), kit().kprov_pem)
    done = big_payload.verifier().run(big_payload.argv(), **KWARGS)
    assert done.returncode == 1 and b"payload file exceeds 524288 bytes" in done.stderr


@pytest.mark.usefixtures("no_cosign")
def test_a_call_that_is_not_the_sentinel_runs_the_real_subprocess(genuine):
    verifier = genuine.verifier()
    done = verifier.run(
        [sys.executable, "-c", "import sys; sys.stdout.write('real')"], capture_output=True
    )
    assert done.returncode == 0 and done.stdout == b"real"
    assert verifier.run([sys.executable, "-c", "pass"]).returncode == 0
    # Every other attribute is the real module's.
    assert verifier.TimeoutExpired is subprocess.TimeoutExpired
    assert verifier.CompletedProcess is subprocess.CompletedProcess
    assert verifier.PIPE is subprocess.PIPE and verifier.Popen is subprocess.Popen
    assert verifier.log == []


@pytest.mark.usefixtures("no_cosign")
def test_the_attribute_is_restored_after_a_pass_and_after_a_refusal(attest):
    import chutes_attest.receipt as attest_receipt

    receipt_kit = kit()
    anchors = receipt_kit.anchors()
    receipt_anchors.verify(receipt_kit.receipt(), anchors, anchors["policy"])
    assert attest_receipt.subprocess is subprocess
    with pytest.raises(receipt_anchors.ReceiptAnchorsError):
        receipt_anchors.verify(
            receipt_kit.receipt(), anchors, {**anchors["policy"], "require_transparency": True}
        )
    assert attest_receipt.subprocess is subprocess

    def raising(*args, **kwargs):
        raise RuntimeError("the library raised something else")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(attest_receipt, "verify_receipt", raising)
        with pytest.raises(RuntimeError):
            receipt_anchors.verify(receipt_kit.receipt(), anchors, anchors["policy"])
        assert attest_receipt.subprocess is subprocess


@pytest.mark.usefixtures("no_cosign")
def test_an_already_replaced_subprocess_is_refused_before_the_call(attest, monkeypatch):
    import chutes_attest.receipt as attest_receipt

    called = []
    monkeypatch.setattr(attest_receipt, "verify_receipt", lambda *a, **k: called.append(1))
    stand_in = object()
    monkeypatch.setattr(attest_receipt, "subprocess", stand_in)
    anchors = kit().anchors()
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(kit().receipt(), anchors, anchors["policy"])
    assert refused.value.check == "receipt_provenance_inprocess"
    assert called == [] and attest_receipt.subprocess is stand_in


@pytest.mark.usefixtures("no_cosign")
def test_without_the_substitution_the_sentinel_fails_closed(attest, tmp_path):
    """Fail closed by construction: chutes-attest's verify_receipt with the never-created
    sentinel as its binary and no substitution refuses ("offline cosign verifier unavailable")."""
    from chutes_attest.receipt import ReceiptVerificationError, verify_receipt

    receipt_kit = kit()
    receipt_key = tmp_path / "receipt.pem"
    receipt_key.write_text(receipt_kit.receipt_pem)
    kprov = tmp_path / "kprov.pem"
    kprov.write_text(receipt_kit.kprov_pem)
    registry = tmp_path / "l0.json"
    registry.write_text(json.dumps(receipt_kit.registry()))
    sentinel = tmp_path / "in-process-verify-blob"
    with pytest.raises(ReceiptVerificationError) as refused:
        verify_receipt(
            receipt_kit.receipt(),
            provenance_pubkey=str(kprov),
            receipt_pubkey=str(receipt_key),
            l0_publisher_registry=str(registry),
            cosign_binary=str(sentinel),
            require_transparency=False,
        )
    assert str(refused.value) == "receipt_provenance_signature: offline cosign verifier unavailable"
    assert not sentinel.exists()


@pytest.mark.usefixtures("no_cosign")
def test_every_signed_record_kind_is_verified_in_process_exactly_once(attest):
    receipt_kit = kit(reproduction=True, qualification=True)
    receipt = receipt_kit.receipt()
    document = receipt["document"]
    expected = Counter(
        [entry["payload_sha256"] for entry in document["provenance"]]
        + [entry["record_sha256"] for entry in document["reproduction"]["records"]]
        + [entry["bundle_sha256"] for entry in document["qualification"]["bundles"]]
    )
    assert sum(expected.values()) == 4
    anchors = receipt_kit.anchors()
    result = receipt_anchors.verify(receipt, anchors, anchors["policy"])
    assert Counter(result["verified_payload_sha256"]) == expected
    assert result["checks"]["receipt_provenance_inprocess"] == "passed"


def _stand_in(attest_receipt, *, skip=0, twice=0):
    """A ``verify_receipt`` that verifies the provenance records through the substitution but
    leaves ``skip`` of them out or verifies ``twice`` of them twice, and reports a pass."""

    def verify_receipt(receipt, *, provenance_pubkey, receipt_pubkey, l0_publisher_registry,
                       cosign_binary, require_transparency):
        import tempfile

        entries = list(receipt["document"]["provenance"])
        entries = entries[skip:] + entries[:twice]
        for entry in entries:
            with tempfile.TemporaryDirectory() as directory:
                payload = Path(directory) / "payload.json"
                signature = Path(directory) / "payload.sig"
                payload.write_text(entry["payload"], encoding="ascii")
                signature.write_text(entry["signature"], encoding="ascii")
                done = attest_receipt.subprocess.run(
                    [cosign_binary, "verify-blob", "--key", str(provenance_pubkey), "--signature",
                     str(signature), "--insecure-ignore-tlog", str(payload)],
                    check=False,
                    capture_output=True,
                    timeout=30,
                )
                assert done.returncode == 0
        checks = {name: "passed" for name in receipt_anchors.RECEIPT_CHECKS}
        checks["receipt_transparency"] = "skipped"
        return {"passed": True, "checks": checks, "checkpoint": None}

    return verify_receipt


@pytest.mark.usefixtures("no_cosign")
@pytest.mark.parametrize("skip,twice", [(1, 0), (0, 1), (2, 0)])
def test_a_library_that_verifies_one_record_fewer_or_one_twice_fails_the_ninth_check(
    attest, monkeypatch, skip, twice
):
    import chutes_attest.receipt as attest_receipt

    monkeypatch.setattr(
        attest_receipt, "verify_receipt", _stand_in(attest_receipt, skip=skip, twice=twice)
    )
    anchors = kit().anchors()
    with pytest.raises(receipt_anchors.ReceiptAnchorsError) as refused:
        receipt_anchors.verify(kit().receipt(), anchors, anchors["policy"])
    assert refused.value.check == "receipt_provenance_inprocess"
    assert attest_receipt.subprocess is subprocess
    # The same stand-in verifying every record exactly once passes.
    monkeypatch.setattr(attest_receipt, "verify_receipt", _stand_in(attest_receipt))
    assert receipt_anchors.verify(kit().receipt(), anchors, anchors["policy"])["checks"][
        "receipt_provenance_inprocess"
    ] == "passed"


@pytest.mark.usefixtures("no_cosign")
def test_dev_identity_reads_only_a_payload_the_verifier_verified(attest):
    receipt_kit = kit()
    receipt = receipt_kit.receipt()
    anchors = receipt_kit.anchors()
    verified = receipt_anchors.verify(receipt, anchors, anchors["policy"])
    provenance = receipt_anchors.verified_provenance(receipt, "chute", verified)
    assert provenance["build_identity"]["dev_identity"] is True
    elsewhere = {"verified_payload_sha256": ["0" * 64]}
    assert receipt_anchors.verified_provenance(receipt, "chute", elsewhere) is None
    refused = check._dev_identity_check(receipt, elsewhere, anchors["policy"])
    assert refused["status"] == "fail"
    assert check._dev_identity_check(receipt, verified, anchors["policy"]) == {
        "name": "dev_identity",
        "status": "pass",
        "detail": check.DEV_IDENTITY_ACCEPTED,
    }
    # A payload changed after verification (its digest no longer in the set) is never read.
    changed = json.loads(json.dumps(receipt))
    changed["document"]["provenance"][0]["payload"] = changed["document"]["provenance"][0][
        "payload"
    ].replace('"dev_identity":true', '"dev_identity":false')
    assert receipt_anchors.verified_provenance(changed, "chute", verified) is None


# --- the cosign oracle (test-only; CHUTES_TEST_COSIGN) -----------------------------------------


COSIGN = os.environ.get("CHUTES_TEST_COSIGN")
oracle = pytest.mark.skipif(
    not COSIGN, reason="not run: CHUTES_TEST_COSIGN names no cosign binary (test-only oracle)"
)


def _cosign(files, home):
    done = subprocess.run(
        [COSIGN, "verify-blob", "--key", str(files.key), "--signature", str(files.signature),
         "--insecure-ignore-tlog", str(files.payload)],
        capture_output=True,
        timeout=120,
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C"},
        check=False,
    )
    return done.returncode == 0


def _sdk(files, key_pem=None):
    verifier = files.verifier(key_pem)
    done = verifier.run(files.argv(), **KWARGS)
    assert done.returncode in (0, 1), done.stderr
    return done.returncode == 0


@oracle
def test_the_oracle_matrix(tmp_path):
    """Synthetic records signed with ``cryptography``: the genuine records accepted by both;
    another key, a changed payload and crossed records refused by both; every non-canonical
    encoding refused by the SDK (cosign's answers recorded); and over all cases
    SDK-accepts => cosign-accepts."""
    home = tmp_path / "cosign-home"
    home.mkdir(mode=0o700)
    receipt_kit = kit()
    roles = ("chute", "storage")
    genuine = {role: _record(role=role) for role in roles}
    publisher_pem = (
        Path(receipt_anchors.__file__).with_name("vms-publisher.pem").read_text("ascii")
    )
    fresh = pem(ec.generate_private_key(ec.SECP256R1()).public_key())
    rows = []

    def case(name, payload, signature, key_pem, expect):
        files = Files(tmp_path / name.replace("/", "-").replace(" ", "_"), payload, signature, key_pem)
        sdk, cosign = _sdk(files), _cosign(files, home)
        rows.append((name, sdk, cosign, expect))

    for role in roles:
        payload, signature = genuine[role]
        case(f"genuine {role}", payload, signature.encode(), receipt_kit.kprov_pem, "both-accept")
    payload, signature = genuine["chute"]
    case("catalog publisher key", payload, signature.encode(), publisher_pem, "both-refuse")
    case("fresh P-256 key", payload, signature.encode(), fresh, "both-refuse")
    middle = len(payload) // 2
    case("one payload byte", payload[:middle] + bytes([payload[middle] ^ 1]) + payload[middle + 1:],
         signature.encode(), receipt_kit.kprov_pem, "both-refuse")
    case("no trailing newline", payload.rstrip(b"\n"), signature.encode(), receipt_kit.kprov_pem,
         "both-refuse")
    case("chute signature over storage", genuine["storage"][0], genuine["chute"][1].encode(),
         receipt_kit.kprov_pem, "both-refuse")
    case("storage signature over chute", genuine["chute"][0], genuine["storage"][1].encode(),
         receipt_kit.kprov_pem, "both-refuse")
    for role in roles:
        payload, signature = genuine[role]
        for name, raw, key_pem in _noncanonical_forms(payload, signature, receipt_kit.kprov_pem):
            case(f"{name}/{role}", payload, raw, key_pem, "sdk-refuse")
    recorded = []
    for name, sdk, cosign, expect in rows:
        recorded.append(f"{name}: sdk={'accept' if sdk else 'refuse'} cosign={'accept' if cosign else 'refuse'}")
        if expect == "both-accept":
            assert sdk and cosign, name
        elif expect == "both-refuse":
            assert not sdk and not cosign, name
        else:
            assert not sdk, name
        assert cosign or not sdk, f"{name}: the SDK accepts what cosign refuses"
    print("\n".join(["oracle matrix (cosign answers recorded):", *recorded]))


@oracle
def test_a_record_cosign_signed_is_accepted_in_process(tmp_path):
    """One record signed by ``cosign sign-blob --key`` (a ``cosign generate-key-pair`` key, empty
    password, a temporary directory, no transparency upload): the SDK accepts it."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "COSIGN_PASSWORD": "", "LC_ALL": "C"}
    prefix = tmp_path / "oracle"
    subprocess.run(
        [COSIGN, "generate-key-pair", "--output-key-prefix", str(prefix)],
        env=env, capture_output=True, timeout=120, check=True,
    )
    payload = (json.dumps({"role": "chute", "schema_version": 2}, sort_keys=True, separators=(",", ":")) + "\n").encode()
    payload_path = tmp_path / "record.json"
    payload_path.write_bytes(payload)
    signature_path = tmp_path / "record.sig"
    subprocess.run(
        [COSIGN, "sign-blob", "--key", f"{prefix}.key", "--tlog-upload=false", "--yes",
         "--output-signature", str(signature_path), str(payload_path)],
        env=env, capture_output=True, timeout=120, check=True,
    )
    key_pem = Path(f"{prefix}.pub").read_text("ascii")
    files = Files(tmp_path / "files", payload, signature_path.read_bytes(), key_pem)
    assert _cosign(files, home)
    assert _sdk(files)
    der = base64.b64decode(signature_path.read_bytes(), validate=True)
    decode_dss_signature(der)
    assert serialization.load_pem_public_key(key_pem.encode()).curve.name == "secp256r1"
