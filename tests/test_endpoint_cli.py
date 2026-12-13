"""``chutes endpoint``: ``trust save`` (the record checked as ``chutes trust save`` checks a
deployment, written once, mode 0600), ``keys create|list|revoke`` and ``call``'s arguments, against
a fake website with a test catalog key. No network."""

import base64
import copy
import json
import os
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from chutes.cli import app  # noqa: E402
from chutes.endpoint import trust as endpoint_trust  # noqa: E402
from chutes.entrypoint import endpoint as cli  # noqa: E402
from chutes.entrypoint import website_auth as auth  # noqa: E402
from endpoint_support import (  # noqa: E402
    ENDPOINT_ID,
    KEY,
    ROUTES,
    FakeResponse,
    FakeValidator,
    Instance,
    endpoint_document,
    gcp_deployment,
    write_endpoint_trust,
)
from runtime_statement_support import (  # noqa: E402, F401
    CODE,
    DIGEST,
    IMAGE_SHA256,
    JOB_A,
    MANIFEST_BYTES,
    MEASUREMENT_NAME,
    OWNER,
    RELEASE_ID,
    REVIEW_A,
    SELECTOR,
    attest_fixture,
    pass_hardware,
)

TOKEN = "cwc_" + "t" * 43
CALLER = "12121212-1212-4212-8212-121212121212"
OTHER_DIGEST = "sha256:" + "e" * 64
NEW_KEY = "cek_" + "c" * 32 + "_" + "d" * 43


def _pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


class Website:
    """The website's endpoint CLI routes for a GCP SEV-SNP endpoint."""

    def __init__(self, monkeypatch, tmp_path, profile="vms"):
        self.profile = profile
        self.root = ed25519.Ed25519PrivateKey.generate()
        self.manifest_key = ed25519.Ed25519PrivateKey.generate()
        publisher = tmp_path / "publisher.pem"
        publisher.write_bytes(_pem(self.root))
        original = auth._profile
        monkeypatch.setattr(
            auth, "_profile", lambda name: {**original(name), "publisher": publisher}
        )
        monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "profiles"))
        self.directory = tmp_path / "endpoints"
        monkeypatch.setenv("CHUTES_ENDPOINTS_DIR", str(self.directory))
        auth._save(
            profile,
            {
                "profile": profile,
                "access_token": TOKEN,
                "expires_at": time.time() + 600,
                "username": "caller",
                "owner_id": CALLER,
            },
        )
        self.view = {
            "endpoint_id": ENDPOINT_ID,
            "chute_id": ENDPOINT_ID,
            "owner_id": OWNER,
            "name": None,
            "mode": "isolated",
            "port": 8080,
            "routes": copy.deepcopy(ROUTES),
            "callers": [CALLER],
            "role": "caller",
            "state": "active",
            "disabled_reason": None,
            "created_at": "2026-11-06T00:00:00Z",
            "instance_ids": [],
            "limits": {"rpm_per_key": 600, "rpm_per_endpoint": 1200, "gib_per_owner_month": 100},
            "e2e_required": True,
        }
        self.launch = {
            "destination": "gcp",
            "review_id": REVIEW_A,
            "job_id": JOB_A,
            "owner": OWNER,
            "offer": {
                "id": "gcp-snp-4-v2-20261016",
                "policy_sha256": "b" * 64,
                "zone": "us-central1-a",
                "provider_identity_assurance": "google-ak",
                "image": SELECTOR["image"],
                "image_version": SELECTOR["image_version"],
            },
            "catalog_selector": dict(SELECTOR),
            "pool": None,
            "platform": {
                "provider": "gcp",
                "tee_type": "sev-snp",
                "deployment_model": "model-a",
                "release_id": RELEASE_ID,
                "image_sha256": IMAGE_SHA256,
                "measurement_name": MEASUREMENT_NAME,
            },
            "workload": {
                "image_id": "66666666-6666-4666-8666-666666666666",
                "container_manifest_digest": DIGEST,
                "code_sha256": CODE,
            },
        }
        self.entries = [(dict(SELECTOR), MANIFEST_BYTES)]
        self.receipts = None
        self.signing_root = self.root
        self.requests = []
        self.answers = {}
        self.keys = []

    def envelope(self):
        now = time.time()
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": self.profile,
            "audience": auth.SITES[self.profile],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": [
                {
                    "selector": selector,
                    "manifest": _b64(raw),
                    "manifest_signature": _b64(self.manifest_key.sign(raw)),
                    "manifest_key": _pem(self.manifest_key).decode(),
                }
                for selector, raw in self.entries
            ],
        }
        raw = json.dumps(catalog).encode()
        return {"payload": _b64(raw), "signature": _b64(self.signing_root.sign(raw))}

    def record(self):
        return {
            "schema": "chutes.endpoint-trust-record.v1",
            "endpoint": copy.deepcopy(self.view),
            "launch": copy.deepcopy(self.launch),
            "receipts": copy.deepcopy(self.receipts),
            "transparency_log": None,
            "trust_catalog": self.envelope(),
        }

    def session_class(self):
        website = self

        class Session:
            trust_env = True

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def request(self, method, url, json=None, headers=None, **kwargs):
                assert self.trust_env is False
                return website.handle(method, url, json, headers, **kwargs)

        return Session

    def handle(self, method, url, json=None, headers=None, **kwargs):
        """One CLI request to the website (``POST /api/compute/cli/endpoints/<operation>``)."""
        assert url.startswith(auth.SITES[self.profile] + "/api/compute/cli/endpoints/"), url
        assert method == "POST" and kwargs.get("allow_redirects") is False
        operation = url.rsplit("/", 1)[1]
        self.requests.append((operation, json, dict(headers or {})))
        if operation in self.answers:
            return self.answers.pop(operation)
        if operation == "trust-record":
            return FakeResponse(200, self.record())
        if operation == "keys-create":
            return FakeResponse(
                200,
                {
                    "key_id": "c" * 32,
                    "name": json["name"],
                    "created_at": "2026-11-06T00:00:00Z",
                    "secret": NEW_KEY,
                    "header": "X-Chutes-Endpoint-Key",
                },
            )
        if operation == "keys-list":
            return FakeResponse(200, {"items": self.keys})
        if operation == "keys-revoke":
            return FakeResponse(200, {"revoked": True})
        raise AssertionError(operation)

    def run(self, *args):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(cli.requests, "Session", self.session_class())
            return CliRunner().invoke(app, ["endpoint", *args])

    def save(self, *args):
        return self.run("trust", "save", ENDPOINT_ID, "--profile", self.profile, *args)

    @property
    def path(self):
        return self.directory / f"{ENDPOINT_ID}.json"


@pytest.fixture
def website(monkeypatch, tmp_path):
    return Website(monkeypatch, tmp_path)


# --- trust save --------------------------------------------------------------------------------------


def test_trust_save_writes_the_checked_file_once_mode_0600(website):
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    path = website.path
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    trust = endpoint_trust.load(path)
    assert trust.endpoint_id == ENDPOINT_ID and trust.owner == OWNER and trust.mode == "isolated"
    assert trust.routes == ROUTES and trust.profile == "vms" and trust.callers == [CALLER]
    assert trust.validator_origin == endpoint_trust.VALIDATOR_ORIGINS["vms"]
    # Default pins: the digest and code hash the website's launch record names.
    assert trust.pins == {
        "image_digests": [DIGEST],
        "code_sha256s": [CODE],
        "container_root": False,
    }
    deployment = trust.deployment
    assert deployment["destination"] == "gcp" and trust.manifests() == [MANIFEST_BYTES]
    assert deployment["review_id"] == REVIEW_A and deployment["job_id"] == JOB_A
    assert trust.instance_policy == {
        "provider": "gcp",
        "tee_type": "sev-snp",
        "zone": "us-central1-a",
        "provider_identity_assurance": "google-ak",
    }
    operation, body, headers = website.requests[0]
    assert (operation, body) == ("trust-record", {"endpoint_id": ENDPOINT_ID})
    assert headers["Authorization"] == "Bearer " + TOKEN
    assert "gcp-tdx-provenance/v1" in headers[auth.CAPABILITIES_HEADER]
    assert f"Saved endpoint trust file: {path}" in outcome.output
    # What an isolated owner gives up, as enforced: the machine states it and the client checks.
    assert " ".join(cli.ISOLATED_LINE.split()) in " ".join(outcome.output.split())
    assert "The machine enforces this" in outcome.output
    assert "not attested" not in outcome.output
    assert f"Callers: {CALLER}" in outcome.output
    assert "Every listed caller is trusted as much as the owner's code" in outcome.output
    raw = path.read_bytes()
    # Written once: a second save reads the file back and asks the website nothing.
    again = website.save()
    assert again.exit_code == 0 and "already saved" in again.output
    assert path.read_bytes() == raw and len(website.requests) == 1
    other = website.save("--image-digest", OTHER_DIGEST)
    assert other.exit_code == 2 and "endpoint_trust_exists" in other.output
    assert path.read_bytes() == raw and len(website.requests) == 1


def test_pinned_digests_must_include_the_launch_record_s(website):
    outcome = website.save("--image-digest", OTHER_DIGEST)
    assert outcome.exit_code == 2 and "endpoint_trust_pin_mismatch" in outcome.output
    assert not website.path.exists()
    outcome = website.save("--code-sha256", "0" * 64)
    assert outcome.exit_code == 2 and "endpoint_trust_pin_mismatch" in outcome.output
    outcome = website.save(
        "--image-digest", OTHER_DIGEST, "--image-digest", DIGEST, "--code-sha256", CODE
    )
    assert outcome.exit_code == 0, outcome.output
    assert endpoint_trust.load(website.path).pins["image_digests"] == [OTHER_DIGEST, DIGEST]


def test_a_callers_pin_must_be_exactly_the_endpoint_s_set(website):
    outcome = website.save("--callers", CALLER, "--callers", OTHER)
    assert outcome.exit_code == 2 and "endpoint_trust_pin_mismatch" in outcome.output
    assert "trusted as much as the owner's code" in outcome.output and not website.path.exists()
    outcome = website.save("--callers", OTHER)
    assert outcome.exit_code == 2 and not website.path.exists()
    assert website.save("--callers", "not-a-uuid").exit_code == 1
    outcome = website.save("--callers", CALLER.upper())
    assert outcome.exit_code == 0, outcome.output
    assert endpoint_trust.load(website.path).callers == [CALLER]
    # Written once: another caller set is refused, the same one read back.
    again = website.save("--callers", OTHER)
    assert again.exit_code == 2 and "endpoint_trust_exists" in again.output
    assert website.save("--callers", CALLER).exit_code == 0


def test_an_owner_mode_endpoint_saves_no_callers(website):
    website.view.update(mode="owner", callers=[], role="owner")
    outcome = website.save()
    assert outcome.exit_code == 0, outcome.output
    assert endpoint_trust.load(website.path).callers == []
    assert "Callers: anyone with one of your keys (owner mode)" in outcome.output


@pytest.mark.parametrize("value", ["sha256:ABC", "d" * 64])
def test_a_malformed_pin_is_refused(website, value):
    outcome = website.save("--image-digest", value)
    assert outcome.exit_code == 1 and not website.path.exists()


OTHER = "77777777-7777-4777-8777-777777777777"


@pytest.mark.parametrize(
    "change, code",
    [
        (lambda w: w.view.update(endpoint_id=OTHER), "endpoint_trust_record_inconsistent"),
        (lambda w: w.view.update(owner_id=OTHER), "endpoint_trust_record_inconsistent"),
        (lambda w: w.view.update(mode="public"), "endpoint_trust_record_inconsistent"),
        (
            lambda w: w.view.update(routes=[{"path": "nope", "stream": False}]),
            "endpoint_trust_record_inconsistent",
        ),
        # A caller set the validator's rules refuse: the owner, a repeat, none in isolated mode.
        (lambda w: w.view.update(callers=[OWNER]), "endpoint_trust_record_inconsistent"),
        (lambda w: w.view.update(callers=[CALLER, CALLER]), "endpoint_trust_record_inconsistent"),
        (lambda w: w.view.update(callers=[]), "endpoint_trust_record_inconsistent"),
        (lambda w: w.view.update(callers=None), "endpoint_trust_record_inconsistent"),
        # The validator's grammar is lower case only.
        (
            lambda w: w.view.update(routes=[{"path": "/V1/compress", "stream": False}]),
            "endpoint_trust_record_inconsistent",
        ),
        (lambda w: w.launch.update(job_id=OTHER), "endpoint_trust_record_inconsistent"),
        (lambda w: w.launch.update(owner=OTHER), "endpoint_trust_record_inconsistent"),
        (lambda w: w.launch.update(destination="bare_metal"), "endpoint_trust_record_inconsistent"),
        (
            lambda w: w.launch["catalog_selector"].update(image_version="other"),
            "endpoint_trust_record_inconsistent",
        ),
        (
            lambda w: w.launch["workload"].update(container_root=False),
            "endpoint_trust_record_inconsistent",
        ),
        (
            lambda w: w.launch["platform"].update(measurement_name="other"),
            "trust_record_inconsistent",
        ),
        (lambda w: w.launch["offer"].update(image="other"), "trust_record_inconsistent"),
        (lambda w: setattr(w, "receipts", []), "endpoint_trust_record_inconsistent"),
    ],
)
def test_an_inconsistent_record_writes_nothing(website, change, code):
    change(website)
    outcome = website.save()
    assert outcome.exit_code == 2 and f"({code})" in outcome.output, outcome.output
    assert not website.path.exists()


def test_a_record_of_another_schema_or_without_a_catalog_writes_nothing(website):
    original = website.record
    website.record = lambda: {**original(), "schema": "chutes.endpoint-trust-record.v0"}
    assert website.save().exit_code == 2 and not website.path.exists()
    website.record = lambda: {**original(), "trust_catalog": None}
    outcome = website.save()
    assert outcome.exit_code == 2 and "no signed trust catalog" in outcome.output


def test_a_catalog_not_signed_by_the_built_in_key_writes_nothing(website):
    website.signing_root = ed25519.Ed25519PrivateKey.generate()
    outcome = website.save()
    assert outcome.exit_code == 2 and "trust_record_inconsistent" in outcome.output
    assert "this site's catalog key built into this client" in outcome.output
    assert not website.path.exists()


def test_a_root_container_is_pinned_as_root(website):
    website.launch["workload"]["container_root"] = True
    assert website.save().exit_code == 0
    assert endpoint_trust.load(website.path).pins["container_root"] is True


def test_a_website_refusal_names_its_status_and_code(website):
    website.answers["trust-record"] = FakeResponse(
        404,
        {"detail": "fixed text"},
        headers={"X-Compute-Problem": "endpoint_trust_record_not_found"},
    )
    outcome = website.save()
    assert outcome.exit_code == 5
    assert "HTTP 404, endpoint_trust_record_not_found" in outcome.output
    assert "not deployed through this site" in outcome.output


def test_keys_create_on_your_own_isolated_endpoint_says_why(website):
    """The website refuses keys-create with endpoint_forbidden only to the owner of an
    isolated endpoint; every other operation keeps the general sentence."""
    forbidden = FakeResponse(
        403, {"detail": "fixed text"}, headers={"X-Compute-Problem": "endpoint_forbidden"}
    )
    website.answers["keys-create"] = forbidden
    outcome = website.run("keys", "create", ENDPOINT_ID, "--profile", "vms", "--name", "n")
    assert outcome.exit_code == 4
    assert (
        "You can't call your own isolated endpoint: only the callers you listed create keys."
        in outcome.output
    )
    refusal = cli.WebsiteRefusal("keys-revoke", 403, "endpoint_forbidden")
    assert str(refusal).endswith("This endpoint is not yours to do that with.")


# --- no-profile: the installation's default website -------------------------------------------------


def test_the_commands_take_the_installation_s_default_website(website, monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: {"vms"})
    outcome = website.run("trust", "save", ENDPOINT_ID)
    assert outcome.exit_code == 0, outcome.output
    assert endpoint_trust.load(website.path).profile == "vms"
    assert website.run("keys", "list", ENDPOINT_ID).exit_code == 0
    assert website.run("keys", "create", ENDPOINT_ID, "--name", "n").exit_code == 0
    assert website.run("keys", "revoke", ENDPOINT_ID, "c" * 32, "--yes").exit_code == 0
    assert [operation for operation, _, _ in website.requests] == [
        "trust-record",
        "keys-list",
        "keys-create",
        "keys-revoke",
    ]
    # A refusal of an ended session names the login without --profile under the default.
    website.answers["keys-list"] = FakeResponse(401, {"detail": "ended"})
    outcome = website.run("keys", "list", ENDPOINT_ID)
    assert outcome.exit_code == 3 and "Sign in again: chutes auth login." in outcome.output


def test_without_a_default_website_the_commands_need_profile(website, monkeypatch):
    monkeypatch.setattr(auth, "_installed_profiles", lambda: set())
    for args in (
        ("trust", "save", ENDPOINT_ID),
        ("keys", "list", ENDPOINT_ID),
        ("keys", "create", ENDPOINT_ID, "--name", "n"),
        ("keys", "revoke", ENDPOINT_ID, "c" * 32),
    ):
        outcome = website.run(*args)
        assert outcome.exit_code == 2 and "this client has no default website" in outcome.output
    assert website.requests == []
    website.answers["keys-list"] = FakeResponse(401, {"detail": "ended"})
    outcome = website.run("keys", "list", ENDPOINT_ID, "--profile", "vms")
    assert "Sign in again: chutes auth login --profile vms." in outcome.output


@pytest.mark.parametrize(
    "args", [["not-a-uuid", "--profile", "vms"], [ENDPOINT_ID, "--profile", "other"]]
)
def test_trust_save_arguments(website, args):
    outcome = website.run("trust", "save", *args)
    # An invalid endpoint id is refused (1); an unknown profile is a usage error (2).
    assert outcome.exit_code == (1 if args[0] == "not-a-uuid" else 2) and website.requests == []


def test_the_trust_file_loader_refuses_changed_or_loose_files(website):
    assert website.save().exit_code == 0
    path = website.path
    raw = path.read_bytes()
    os.chmod(path, 0o666)
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="writable by others"):
        endpoint_trust.load(path)
    os.chmod(path, 0o600)
    value = json.loads(raw)
    value["pins"]["image_digests"] = [OTHER_DIGEST]
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="differ from its deployment"):
        endpoint_trust.load(path)
    value = json.loads(raw)
    value["deployment"]["manifest"]["manifest_b64"] = _b64(
        MANIFEST_BYTES.replace(b"Milan", b"Genoa")
    )
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="does not verify"):
        endpoint_trust.load(path)
    value = json.loads(raw)
    value["endpoint"]["callers"] = [CALLER, "00000000-0000-4000-8000-000000000000"]
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="sorted"):
        endpoint_trust.load(path)
    value = json.loads(raw)
    del value["endpoint"]["callers"]
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="exactly the keys"):
        endpoint_trust.load(path)
    value = json.loads(raw)
    value["deployment"]["job_id"] = OTHER
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="uuid5"):
        endpoint_trust.load(path)
    value = json.loads(raw)
    value["deployment"]["extra"] = 1
    path.write_bytes(json.dumps(value).encode())
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="exactly the keys"):
        endpoint_trust.load(path)
    path.write_bytes(raw)
    link = path.with_name("link.json")
    link.symlink_to(path)
    with pytest.raises(endpoint_trust.EndpointTrustRefusal, match="symbolic link"):
        endpoint_trust.load(link)


# --- keys --------------------------------------------------------------------------------------------


def test_keys_create_shows_the_key_once(website, tmp_path):
    outcome = website.run("keys", "create", ENDPOINT_ID, "--profile", "vms", "--name", "inference")
    assert outcome.exit_code == 0, outcome.output
    assert website.requests[0][:2] == (
        "keys-create",
        {"endpoint_id": ENDPOINT_ID, "name": "inference"},
    )
    assert NEW_KEY in outcome.stdout.splitlines()
    out = tmp_path / "key"
    outcome = website.run(
        "keys", "create", ENDPOINT_ID, "--profile", "vms", "--name", "k2", "--out", str(out)
    )
    assert outcome.exit_code == 0, outcome.output
    assert out.read_text() == NEW_KEY + "\n" and out.stat().st_mode & 0o777 == 0o600
    assert "d" * 43 not in outcome.output
    # --out never replaces a file.
    again = website.run(
        "keys", "create", ENDPOINT_ID, "--profile", "vms", "--name", "k3", "--out", str(out)
    )
    assert again.exit_code == 1


@pytest.mark.parametrize(
    "answer",
    [
        {"key_id": "f" * 32, "name": "n", "secret": NEW_KEY},
        {"key_id": "c" * 32, "name": "n"},
        {"key_id": "c" * 32, "name": "n", "secret": "d" * 43},
    ],
)
def test_keys_create_refuses_an_answer_without_the_named_key(website, answer):
    website.answers["keys-create"] = FakeResponse(200, answer)
    outcome = website.run("keys", "create", ENDPOINT_ID, "--profile", "vms", "--name", "n")
    assert outcome.exit_code == 1 and NEW_KEY not in outcome.output


def test_keys_list_and_revoke(website):
    website.keys = [
        {
            "key_id": "c" * 32,
            "name": "a",
            "user_id": OWNER,
            "created_at": "t0",
            "last_used_at": None,
            "revoked_at": None,
        },
        {
            "key_id": "e" * 32,
            "name": "b",
            "user_id": OWNER,
            "created_at": "t1",
            "last_used_at": "t2",
            "revoked_at": "t3",
        },
    ]
    outcome = website.run("keys", "list", ENDPOINT_ID, "--profile", "vms")
    assert outcome.exit_code == 0
    assert outcome.output.splitlines() == [
        f"{'c' * 32}  a  live  created t0  last used never",
        f"{'e' * 32}  b  revoked  created t1  last used t2",
    ]
    assert website.requests[-1][:2] == ("keys-list", {"endpoint_id": ENDPOINT_ID})
    outcome = website.run("keys", "revoke", ENDPOINT_ID, "c" * 32, "--profile", "vms", "--yes")
    assert outcome.exit_code == 0 and website.requests[-1][:2] == (
        "keys-revoke",
        {"endpoint_id": ENDPOINT_ID, "key_id": "c" * 32},
    )
    assert website.run("keys", "revoke", ENDPOINT_ID, "not-hex", "--profile", "vms").exit_code == 2


# --- call ----------------------------------------------------------------------------------------------


@pytest.fixture
def caller(monkeypatch, tmp_path):
    """The caller's computer: the endpoint key in the environment, the paired vms session
    (``site``: the website's CLI routes, whose trust-record answer carries the current view)."""
    site = Website(monkeypatch, tmp_path)
    monkeypatch.setenv(cli.KEY_ENV, KEY)
    _SITE[:] = [site]
    yield site.directory
    _SITE.clear()


# The caller fixture's website (one per test).
_SITE = []


def _sessions(monkeypatch, validator):
    """The validator's routes and the website's behind one fake ``requests.Session``."""
    monkeypatch.setattr(
        "chutes.endpoint.client.requests.Session",
        lambda: validator.session(website=_SITE[0].handle),
    )


def _call(*args):
    return CliRunner().invoke(app, ["endpoint", "call", ENDPOINT_ID, *args])


@pytest.mark.parametrize(
    "data, text",
    [
        ("not json", "--data is not JSON"),
        ("[1]", "must be a JSON object"),
        ("@/nonexistent/x", "No such file"),
    ],
)
def test_call_data_must_be_a_json_object(caller, data, text):
    outcome = _call("/v1/compress", "--data", data)
    assert outcome.exit_code == 2 and text in outcome.output


def test_call_reads_the_key_from_the_environment_or_a_private_file(caller, monkeypatch, tmp_path):
    monkeypatch.delenv(cli.KEY_ENV)
    outcome = _call("/v1/compress", "--data", "{}")
    assert outcome.exit_code == 2 and cli.KEY_ENV in outcome.output
    loose = tmp_path / "key"
    loose.write_text(KEY)
    loose.chmod(0o644)
    outcome = _call("/v1/compress", "--data", "{}", "--key-file", str(loose))
    assert outcome.exit_code == 2 and "mode 0600" in outcome.output
    assert KEY not in outcome.output


def test_call_needs_the_trust_file(caller):
    outcome = _call("/v1/compress", "--data", "{}")
    assert outcome.exit_code == 2 and "endpoint_trust_unreadable" in outcome.output


def test_plain_is_refused_for_an_isolated_endpoint_before_any_request(caller, monkeypatch):
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))

    def no_session():
        raise AssertionError("no request")

    monkeypatch.setattr("chutes.endpoint.client.requests.Session", no_session)
    outcome = _call("/v1/compress", "--data", "{}", "--plain")
    assert outcome.exit_code == 1 and "endpoint_e2e_required" in outcome.output


def test_an_e2e_call_through_the_cli(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    instance = Instance()
    instance.evidence_options = {"dev_flags": ()}
    validator = FakeValidator(attest, instance)
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/compress", "--data", '{"text": "hi"}', "--details")
    assert outcome.exit_code == 0, outcome.output
    # Standard output is the answer only; the checks and the verified line go to standard error.
    assert json.loads(outcome.stdout) == {"path": "/v1/compress", "received": {"text": "hi"}}
    assert "Runtime statement check" in outcome.output and "listing" in outcome.output
    assert f"Callers: {CALLER}" in outcome.output and "callers" in outcome.output
    assert validator.events == ["instances", "evidence", "e2e"]
    # The current view came from the website's CLI routes with the paired session.
    assert [operation for operation, _, _ in _SITE[0].requests] == ["trust-record"]
    # The pinned CA is the vms profile's built-in one.
    assert validator.verify_seen[0][1] == str(endpoint_trust.validator_ca_path("vms"))


def test_a_streaming_call_through_the_cli(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    instance = Instance()
    instance.evidence_options = {"dev_flags": ()}
    validator = FakeValidator(attest, instance)
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/stream", "--data", '{"text": "s"}', "--stream")
    assert outcome.exit_code == 0, outcome.output
    assert outcome.stdout.endswith("data: [DONE]\n\n") and '"got": "s"' in outcome.stdout
    assert validator.received["stream"] is True


def test_the_call_s_own_words_for_a_stream_mismatch_and_an_invalid_key():
    """The command names its own flag and says what a 401 key refusal means; a
    malformed key's local refusal and every other refusal print as they are."""
    from chutes.endpoint import EndpointHTTPError, EndpointRefusal

    mismatch = EndpointRefusal("endpoint_stream_mismatch", "x")
    assert cli.call_problem(mismatch, "/v1/stream", False) == "/v1/stream streams: add --stream."
    assert cli.call_problem(mismatch, "/v1/compress", True) == (
        "/v1/compress doesn't stream: call it without --stream."
    )
    revoked = EndpointHTTPError(401, "endpoint_key_invalid", None)
    assert cli.call_problem(revoked, "/v1/compress", False) == (
        "This key was revoked or isn't a key of this endpoint."
    )
    for other in (
        EndpointRefusal("endpoint_key_invalid", "the endpoint key is not cek_"),
        EndpointHTTPError(503, "endpoint_no_instance", None),
        EndpointRefusal("endpoint_route_undeclared", "x"),
        ValueError("plain"),
    ):
        assert cli.call_problem(other, "/v1/compress", False) is other


def test_a_streaming_route_called_without_stream_names_the_flag(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    instance = Instance()
    instance.evidence_options = {"dev_flags": ()}
    validator = FakeValidator(attest, instance)
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/stream", "--data", '{"text": "s"}')
    assert outcome.exit_code == 2, outcome.output
    assert "/v1/stream streams: add --stream." in outcome.output
    assert "stream=True" not in outcome.output and "e2e" not in validator.events


def test_a_revoked_key_is_named_as_such(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    instance = Instance()
    instance.evidence_options = {"dev_flags": ()}
    validator = FakeValidator(attest, instance)
    validator.answers["instances"] = FakeResponse(401, {"detail": {"code": "endpoint_key_invalid"}})
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/compress", "--data", "{}")
    assert outcome.exit_code == 3
    assert "This key was revoked or isn't a key of this endpoint." in outcome.output


def test_a_failed_check_prints_the_failing_rows_and_exits_1(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    instance = Instance()  # its statement reports a dev flag, which the vms profile refuses
    instance.evidence_options = {"dev_flags": ("CHUTES_SEND_CLIENT_CERT_HEADER",)}
    validator = FakeValidator(attest, instance)
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/compress", "--data", '{"text": "hi"}')
    assert outcome.exit_code == 10 and "endpoint_unverified" in outcome.output
    assert "posture" in outcome.output and "e2e" not in validator.events
    assert outcome.stdout == ""


def test_a_trust_file_stays_bound_to_its_profile(caller, monkeypatch):
    # A second built-in website profile, ``other``, whose trust file this is.
    monkeypatch.setitem(auth.SITES, "other", "https://other.example")
    monkeypatch.setitem(auth.PUBLISHERS, "other", auth.PUBLISHERS["vms"])
    document = gcp_deployment()
    document["saved"].update(profile="other", origin="https://other.example")
    write_endpoint_trust(caller, endpoint_document(document))

    def no_session():
        raise AssertionError("no request")

    monkeypatch.setattr("chutes.endpoint.client.requests.Session", no_session)
    outcome = _call("/v1/compress", "--data", "{}", "--profile", "vms")
    assert outcome.exit_code == 2 and "endpoint_trust_other_profile" in outcome.output
    outcome = _call("/v1/compress", "--data", "{}", "--profile", "production")
    assert outcome.exit_code == 2


def test_a_changed_caller_set_refuses_the_cli_call(caller, monkeypatch, attest):
    pass_hardware(monkeypatch, attest)
    write_endpoint_trust(caller, endpoint_document(gcp_deployment(profile="vms")))
    _SITE[0].view["callers"] = [CALLER, OTHER]
    instance = Instance()
    instance.evidence_options = {"dev_flags": ()}
    validator = FakeValidator(attest, instance)
    _sessions(monkeypatch, validator)
    outcome = _call("/v1/compress", "--data", '{"text": "hi"}')
    assert outcome.exit_code == 1 and "endpoint_callers_changed" in outcome.output
    assert f"added {OTHER}" in outcome.output and validator.events == ["instances"]


def test_the_endpoint_commands_are_in_the_cli():
    outcome = CliRunner().invoke(app, ["endpoint", "--help"])
    assert outcome.exit_code == 0
    for name in ("trust", "keys", "call"):
        assert name in outcome.output
