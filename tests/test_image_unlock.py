"""``chutes image unlock`` (and ``--watch``) and Connect's own key delivery, end to end with the
website, verifier and guest stubbed: the key goes to ``/image-key`` only after the machine verified
with a statement whose ``image_encryption`` is the trust file's pin and whose key state is
``awaiting``, over TLS pinned to the agent certificate; Connect then requires ``applied``."""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import ssl
import threading

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from typer.testing import CliRunner

from chutes.entrypoint import container_image as ci
from chutes.entrypoint import image_unlock
from chutes.entrypoint import ocicrypt_layers as ocl
from chutes.entrypoint import website_auth as auth
from container_image_support import bundle_pin, pin_table
from runtime_statement_support import (  # noqa: F401 - attest_fixture registers "attest"
    DIGEST,
    FAILED_LINE,
    JOB_A,
    PASS_LINE,
    REAL_CLIENT,
    FakeResponse,
    Placement,
    Site,
    as_awaiting,
    attest_fixture,
    awaiting_identity,
    awaiting_statement,
)

pytestmark = pytest.mark.skipif(
    "not __import__('importlib').util.find_spec('chutes_attest') or not "
    "__import__('chutes.entrypoint.runtime_statement_check', fromlist=['x']).attest_reads_image_encryption()",
    reason="needs chutes-attest 0.7.1 or later (workload.image_encryption); a skip is no evidence",
)
PROFILE = "vms"
IMAGE_ID = "77777777-7777-4777-8777-777777777777"
OTHER_JOB = "88888888-8888-4888-8888-888888888888"
KEY = ocl.generate_image_key()
PEM = ocl.private_pem(KEY)
# The upload's local facts the checked final image carries: one encrypted layer and the plaintext
# accounts layer, the uploaded config and the runtime bundle pin.
_DIFF_IDS = ["sha256:" + "1" * 64, "sha256:" + "3" * 64]
LOCAL = {
    "diff_ids": _DIFF_IDS,
    "layers": [
        {
            "mediaType": ocl.ENCRYPTED_LAYER,
            "digest": "sha256:" + "2" * 64,
            "size": 1024,
            "annotations": {name: "x" for name in ocl.ANNOTATIONS},
        },
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + "4" * 64, "size": 300},
    ],
    "owner_config_b64": __import__("base64").b64encode(
        json.dumps({"rootfs": {"type": "layers", "diff_ids": _DIFF_IDS}}).encode()
    ).decode(),
    "runtime_bundle_pin": bundle_pin(),
}


class Unlock:
    """The Site plus an encrypted image: the key in the profile's key store, the trust file's
    pin, a statement whose key state follows the guest (``awaiting`` until ``/image-key``
    accepts), the website's ``awaiting`` list and the guest's answer to ``/image-key``."""

    def __init__(self, monkeypatch, tmp_path, attest):
        self.site = site = Site(monkeypatch, tmp_path, attest)
        pin_table(monkeypatch, tmp_path, pin=LOCAL["runtime_bundle_pin"])
        self.encryption = {
            "scheme": "ocicrypt-jwe/v1",
            "config_digest": "sha256:" + "a" * 64,
            "recipient_spki_sha256": ocl.spki_sha256(KEY.public_key()),
        }
        site.trust["workload"]["image_encryption"] = dict(self.encryption)
        self.state = {"key_state": "awaiting"}
        self.stated = dict(self.encryption)

        def mutate(value):
            value["workload"]["image_encryption"] = {**self.stated, **self.state}

        site.evidence_options["mutate"] = mutate
        self.waiting = [self.item()]
        self.posted, self.answer = [], (202, {"state": "accepted"})
        self.store_calls = []
        self.token_in_image_key = False
        ci.store_key(PROFILE, IMAGE_ID, PEM)
        # This computer checked the final image at upload (its config digest is the launch's).
        # The final manifest is the one the trust file pins (the review's image digest).
        ci.record_checked(
            PROFILE, IMAGE_ID, config_digest=self.encryption["config_digest"],
            final_manifest_digest=DIGEST,
            recipient_spki_sha256=self.encryption["recipient_spki_sha256"], checked="upload",
            **LOCAL,
        )
        self.clear_on_delivery = True
        self.awaiting_shape = True  # False: the image-key evidence is a running statement
        self.evidence_bodies, self.pinned = [], []
        self.relay = None  # a change the relay makes to the image-key evidence envelope
        self.discovery_changes = {}
        original = auth._request
        placement = site.a

        def broker(profile, operation, body, token=None):
            if operation.startswith("container-images/"):
                self.store_calls.append((operation, copy.deepcopy(body)))
                assert operation == "container-images/awaiting" and body == {}
                return copy.deepcopy(self.waiting)  # the website's JSON array
            if operation == "evidence" and body.get("purpose") == "image-key":
                self.evidence_bodies.append(copy.deepcopy(body))
                if self.state["key_state"] != "awaiting":
                    # The route serves only a launch whose key state is awaiting.
                    return site._real(profile, operation, body, token, lambda url, sent: FakeResponse(
                        409, {"code": "image_key_not_awaiting"},
                        {"X-Compute-Problem": "image_key_not_awaiting"},
                    ))
                if not self.awaiting_shape:
                    bundle = placement.evidence(
                        attest, body["nonce"], **{"dev_flags": (), **site.evidence_options}
                    )
                else:
                    bundle = as_awaiting(
                        placement.evidence(
                            attest, body["nonce"], dev_flags=(),
                            mutate=awaiting_statement(placement, self.stated),
                        ),
                        placement,
                    )
                if self.relay is not None:
                    self.relay(bundle)
                return {"runtime": "job", "workload_id": body["workload_id"],
                        "nonce": body["nonce"], "evidence": bundle}
            if operation == "volumes/awaiting":
                # No deployment waits for a volume key or a volume's approval here.
                return {"items": []}
            answer = original(profile, operation, body, token)
            if operation == "connect" and body.get("purpose") == "image-key":
                answer = copy.deepcopy(answer)
                answer["connection"] = self.relayed_connection(answer["connection"])
            return answer

        monkeypatch.setattr(auth, "_request", broker)
        from chutes.entrypoint import confidential

        verifier = confidential._require_verifier()

        def pin(pem):
            self.pinned.append(pem)
            return verifier[2](pem)

        monkeypatch.setattr(
            confidential, "_require_verifier", lambda: (verifier[0], verifier[1], pin, *verifier[3:])
        )

        def guest(request):
            if request.url.path == "/image-key":
                self.posted.append(json.loads(request.content))
                status, body = self.answer
                if status == 202:
                    self.state["key_state"] = "applied"
                    if self.clear_on_delivery:
                        self.waiting.clear()
                return httpx.Response(status, json=body)
            return site.default_guest(request)

        site.guest = guest

    def relayed_connection(self, connect):
        """The Chutes API's ``purpose=image-key`` discovery of a waiting job (no instance:
        top-level ``instance_id`` null, ``placement_identity.instance_id`` the config, the agent's
        SPKI as cert and serving key, the provision port as serving port, a top-level ``job_id``)
        as the website relays it (``connection_keys``: ``job_id`` and the token dropped)."""
        placement = self.site.a
        native = {
            "server_id": placement.server_id,
            "compute_type": "cpu",
            "host": connect["host"],
            "attest_port": 8443,
            "provision_port": 8444,
            "ssh_port": 2202,
            "wg_port": 51820,
            "provision_token": None,
            "placement_binding": None,
            "instance_id": None,
            "cert_spki_sha256": placement.agent_spki,
            "serving_port": 8444,
            "serving_spki_sha256": placement.agent_spki,
            "placement_identity": awaiting_identity(placement),
            "job_id": JOB_A,
            "untrusted_manifest": {},
            "specs": {"cpu": None, "vcpus": 4, "ram_gb": 16},
        }
        native.update(self.discovery_changes)
        keys = ("host", "server_id", "vm_id", "compute_type", "attest_port", "provision_port",
                "ssh_port", "wg_port", "placement_binding", "cert_spki_sha256", "serving_port",
                "serving_spki_sha256", "instance_id", "placement_identity", "model_a_identity")
        if self.token_in_image_key:
            keys += ("provision_token",)
            native["provision_token"] = connect["provision_token"]
        return {key: native[key] for key in keys if key in native}

    def item(self, **changes):
        return {
            "workload_id": JOB_A,
            "runtime": "job",
            "name": "my-image",
            "image_id": IMAGE_ID,
            "image_encryption": dict(self.encryption),
            "deadline": 1792260000,
            **changes,
        }

    def unlock(self, *arguments):
        self.site.write_trust()
        return CliRunner().invoke(self.site.app, ["image", "unlock", *arguments, "--profile", PROFILE])

    def image_key_connects(self):
        return [body for operation, body in self.site.broker_calls if operation == "connect"
                and body.get("purpose") == "image-key"]


@pytest.fixture
def unlock(monkeypatch, tmp_path, attest):
    return Unlock(monkeypatch, tmp_path, attest)


def test_unlock_verifies_the_machine_then_sends_the_key(unlock):
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    assert image_unlock.OUTCOMES["delivered"] in result.output
    assert PASS_LINE in result.output
    assert "the machine waits for your image key" in result.output
    assert unlock.posted == [{"config_id": "cfg-A", "private_key_pem": PEM.decode()}]
    assert PEM.decode() not in result.output and "PRIVATE KEY" not in result.output
    (connect,) = unlock.image_key_connects()
    assert connect["workload_id"] == JOB_A and connect["owner_trust"] is True
    # Verified first, and nothing but the statement and the key: no SSH key, no WireGuard peer.
    assert unlock.site.calls.index("verify") < unlock.site.calls.index("pin")
    assert [path for _, path in unlock.site.requests] == ["/image-key"]
    (capture,) = unlock.site.captures
    assert capture["context"]["purpose"] == "image-key"
    assert capture["context"]["token_placement_claims"] is None
    assert capture["passed"] is True


def test_unlock_by_name(unlock):
    result = unlock.unlock("my-image")
    assert result.exit_code == 0, result.output
    assert len(unlock.posted) == 1


def test_a_machine_that_already_applied_a_key_gets_none(unlock):
    unlock.state["key_state"] = "applied"  # the image-key evidence route answers 409
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 6, result.output
    assert "is not waiting for its image key" in result.output and unlock.posted == []


def test_a_running_statement_from_the_image_key_route_gets_no_key(unlock):
    unlock.awaiting_shape = False
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 10 and FAILED_LINE in result.output and unlock.posted == []
    assert "awaiting_serving_key" in json.dumps(unlock.site.captures[0]["rows"])


def test_the_image_key_evidence_and_the_pin(unlock):
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    (body,) = unlock.evidence_bodies
    assert body["purpose"] == "image-key" and body["workload_id"] == JOB_A
    # The POST is pinned to the agent certificate the awaiting statement names.
    agent = unlock.site.a.pem(unlock.site.a.agent_cert)
    assert unlock.pinned == [agent]


@pytest.mark.parametrize("name", ["config_digest", "recipient_spki_sha256"])
def test_a_statement_naming_another_image_gets_no_key(unlock, name):
    unlock.stated[name] = "sha256:" + "f" * 64 if name == "config_digest" else "f" * 64
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 10 and unlock.posted == []


def test_a_plain_statement_gets_no_key(unlock):
    unlock.awaiting_shape = False
    unlock.site.evidence_options.pop("mutate")
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 10 and unlock.posted == []


def test_without_the_key_nothing_is_contacted(unlock):
    ci.key_path(PROFILE, IMAGE_ID).unlink()
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_key_not_held" in result.output
    assert unlock.image_key_connects() == [] and unlock.posted == []


def test_a_key_that_is_not_the_launchs_recipient_is_not_sent(unlock):
    ci.key_path(PROFILE, IMAGE_ID).unlink()
    ci.store_key(PROFILE, IMAGE_ID, ocl.private_pem(ocl.generate_image_key()))
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "is not the one the launch names" in result.output
    assert unlock.image_key_connects() == []


def test_the_website_naming_another_image_than_the_trust_file_is_refused(unlock):
    unlock.waiting = [unlock.item(image_encryption={**unlock.encryption, "config_digest": "sha256:" + "e" * 64})]
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_encryption_mismatch" in result.output
    assert unlock.image_key_connects() == []


def test_an_image_key_connection_with_a_provisioning_token_is_refused(unlock):
    unlock.token_in_image_key = True
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "carries a provisioning token" in result.output
    assert "verify" not in unlock.site.calls and unlock.posted == []


def test_a_trust_file_is_required(unlock):
    unlock.site.write_trust()
    unlock.site.trust_path.unlink()
    result = CliRunner().invoke(unlock.site.app, ["image", "unlock", JOB_A, "--profile", PROFILE])
    assert result.exit_code == 1 and "trust_file_required" in result.output
    assert unlock.image_key_connects() == []


def test_a_deployment_that_does_not_wait_is_named(unlock):
    unlock.waiting = []
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 6 and "is not waiting for an image or volume key" in result.output


@pytest.mark.parametrize(
    "status, body, exit_code, text",
    [
        (404, {"detail": "no_awaiting_launch"}, 0, image_unlock.OUTCOMES["not_awaiting"]),
        (409, {"detail": "image_key_applied"}, 0, image_unlock.OUTCOMES["already_applied"]),
        (422, {"detail": "image_key_mismatch"}, 1, "image_key_mismatch"),
        (429, {"detail": "image_key_rate_limited"}, 11, "image_key_rate_limited"),
        (500, {"detail": "boom"}, 1, "image_key_delivery_failed"),
    ],
)
def test_the_guests_answers(unlock, status, body, exit_code, text):
    unlock.answer = (status, body)
    result = unlock.unlock(JOB_A)
    assert result.exit_code == exit_code, result.output
    assert text in result.output
    assert len(unlock.posted) == 1


# --- --watch -------------------------------------------------------------------------------------


def test_watch_unlocks_each_waiting_deployment_whose_key_it_holds(unlock, capsys):
    unlock.site.write_trust()
    unlock.waiting.append(unlock.item(workload_id=OTHER_JOB, name="other",
                                      image_id="99999999-9999-4999-8999-999999999999"))
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=2)
    out = capsys.readouterr().out
    assert len(unlock.posted) == 1
    assert "my-image" in out and image_unlock.OUTCOMES["delivered"] in out
    assert out.count("waits for a key this computer does not hold") == 1  # reported once


def test_watch_backs_off_a_refused_deployment(unlock, capsys):
    unlock.site.write_trust()
    unlock.state["key_state"] = "applied"  # the statement refuses: no key goes
    clock = [0.0]
    image_unlock.watch(PROFILE, sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
                       monotonic=lambda: clock[0], passes=3)
    out = capsys.readouterr().out
    assert unlock.posted == []
    # The image-key route answers 409 for a key already applied: a conflict (6), never a pass.
    assert "verification refused (exit 6); no key sent" in out
    # Passes at 0 s, 30 s and 60 s: the first refusal waits 30 s, the second 60 s.
    assert unlock.site.calls.count("verify") == 2


def test_watch_waits_through_a_website_that_does_not_answer(unlock, capsys, monkeypatch):
    calls = []

    def awaiting(profile, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ci.StoreRefusal("awaiting", 503, None)
        return []

    monkeypatch.setattr(image_unlock, "awaiting", awaiting)
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=2)
    assert "Waiting:" in capsys.readouterr().out and len(calls) == 2


# --- Connect -------------------------------------------------------------------------------------


def test_connect_sends_the_key_first_then_requires_it_applied(unlock):
    result = unlock.site.run("connect")
    assert result.exit_code == 0, result.output
    assert len(unlock.posted) == 1
    assert image_unlock.OUTCOMES["delivered"] in result.output
    assert "the machine applied your image key" in result.output
    # The image-key check (awaiting, no token), then Connect's (applied, the token).
    first, second = unlock.site.captures
    assert first["context"]["purpose"] == "image-key" and first["passed"]
    assert "purpose" not in second["context"] and second["passed"]
    assert second["context"]["token_placement_claims"] is not None
    paths = [path for _, path in unlock.site.requests]
    assert paths.index("/image-key") < paths.index("/wg/peer")


def test_connect_to_a_job_whose_key_is_not_applied_is_refused(unlock):
    unlock.waiting = []  # the website does not list it, but the machine still waits
    result = unlock.site.run("connect")
    assert result.exit_code == 10
    assert unlock.posted == [] and "/wg/peer" not in [path for _, path in unlock.site.requests]
    assert "has not applied your image key yet" in json.dumps(unlock.site.captures[0]["rows"])


def test_connect_to_a_running_encrypted_job_passes(unlock):
    unlock.waiting = []
    unlock.state["key_state"] = "applied"
    result = unlock.site.run("connect")
    assert result.exit_code == 0, result.output
    assert unlock.posted == [] and "the machine applied your image key" in result.output


def test_connect_to_a_plain_job_never_asks_about_image_keys(monkeypatch, tmp_path, attest):
    site = Site(monkeypatch, tmp_path, attest)
    asked = []
    original = auth._request
    monkeypatch.setattr(
        auth, "_request",
        lambda profile, operation, body, token=None: asked.append(operation) or original(profile, operation, body, token),
    )
    result = site.run("connect")
    assert result.exit_code == 0, result.output
    assert not [operation for operation in asked if operation.startswith("container-images/")]
    assert "Encrypted image" not in result.output


# --- the checked final image, the website's array, the watcher's resilience ----------------------


def test_a_key_whose_final_image_this_computer_did_not_check_is_not_sent(unlock):
    ci.facts_path(PROFILE, IMAGE_ID).unlink()
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_not_checked" in result.output
    assert unlock.image_key_connects() == [] and unlock.posted == []


def test_a_launch_of_another_final_image_than_the_checked_one_gets_no_key(unlock):
    ci.record_checked(
        PROFILE, IMAGE_ID, config_digest="sha256:" + "5" * 64, final_manifest_digest=DIGEST,
        recipient_spki_sha256=unlock.encryption["recipient_spki_sha256"], checked="upload",
        **LOCAL,
    )
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_config_mismatch" in result.output
    assert unlock.image_key_connects() == []


def test_an_unreadable_waiting_entry_is_left_out_and_a_nameless_one_is_read(unlock):
    unlock.waiting = [
        unlock.item(workload_id=OTHER_JOB, image_id=None),
        unlock.item(name=None, deadline=None),
    ]
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    assert "1 waiting deployment(s) this client cannot read" in result.output
    assert len(unlock.posted) == 1


def test_watch_survives_a_verifier_transport_error(unlock, capsys, monkeypatch):
    unlock.site.write_trust()
    calls = []
    original = image_unlock._verify

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise httpx.ReadTimeout("the quote did not come")
        return original(*args, **kwargs)

    monkeypatch.setattr(image_unlock, "_verify", flaky)
    clock = [0.0]
    image_unlock.watch(PROFILE, sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
                       monotonic=lambda: clock[0], passes=2)
    out = capsys.readouterr().out
    assert "the quote did not come (next try in 30 s)" in out
    assert len(unlock.posted) == 1 and image_unlock.OUTCOMES["delivered"] in out


def test_watch_leaves_a_delivered_launch_alone_while_the_website_still_lists_it(unlock, capsys):
    unlock.site.write_trust()
    unlock.clear_on_delivery = False  # the website lists it until the machine reports applied
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=3)
    out = capsys.readouterr().out
    assert len(unlock.posted) == 1 and unlock.site.calls.count("verify") == 1
    assert "verification refused" not in out


# --- the watcher's note and an ended session -------------------------------------------------------


def test_the_unreadable_entry_note_is_printed_once_by_the_watcher(unlock, capsys):
    unlock.site.write_trust()
    unlock.waiting = [unlock.item(workload_id=OTHER_JOB, image_id=None)]
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=3)
    out = capsys.readouterr()
    assert (out.out + out.err).count("this client cannot read") == 1


def test_an_ended_session_is_named_not_read_as_an_invalid_answer(unlock, monkeypatch):
    def ended(profile):
        raise ValueError(f"The CLI session ended. Run chutes auth login --profile {profile}.")

    monkeypatch.setattr(auth, "_load", ended)
    with pytest.raises(ci.ImageRefusal) as caught:
        image_unlock.awaiting(PROFILE)
    assert caught.value.code == "image_store_session" and "chutes auth login" in caught.value.text


# --- the expected instance is the placement identity's ------------------------------------------


def test_unlock_reads_the_instance_from_the_relayed_placement_identity(unlock):
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    (capture,) = unlock.site.captures
    assert capture["context"]["instance_id"] == "cfg-A" == capture["context"]["placement_identity"]["config_id"]
    (connect,) = [body for operation, body in unlock.site.broker_calls if operation == "connect"]
    assert connect["purpose"] == "image-key"


@pytest.mark.parametrize(
    "changes",
    [
        {"instance_id": "inst-A"},
        {"placement_identity": None},
    ],
    ids=["top-level-instance-other", "no-placement-identity"],
)
def test_a_discovery_naming_no_awaiting_placement_is_refused(unlock, changes):
    unlock.discovery_changes = changes
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "placement_unnamed" in result.output
    assert "verify" not in unlock.site.calls and unlock.posted == []


def test_a_placement_identity_whose_instance_is_not_its_config_is_refused(unlock):
    identity = awaiting_identity(unlock.site.a)
    identity["instance_id"] = "inst-A"
    unlock.discovery_changes = {"placement_identity": identity}
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "placement_unnamed" in result.output
    assert unlock.posted == []


def test_the_top_level_instance_may_name_the_config(unlock):
    unlock.discovery_changes = {"instance_id": "cfg-A"}
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output


# --- the checked manifest and the key POST ---------------------------------------------------------


def test_a_trust_pin_of_another_manifest_than_the_checked_one_gets_no_key(unlock):
    ci.record_checked(
        PROFILE, IMAGE_ID, config_digest=unlock.encryption["config_digest"],
        final_manifest_digest="sha256:" + "7" * 64,
        recipient_spki_sha256=unlock.encryption["recipient_spki_sha256"], checked="upload", **LOCAL,
    )
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_manifest_mismatch" in result.output
    assert unlock.image_key_connects() == [] and unlock.posted == []


def test_the_key_post_reads_no_environment(unlock, monkeypatch):
    seen = []
    client = httpx.Client

    def recording(*args, **kwargs):
        seen.append(dict(kwargs))
        return client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", recording)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    (posting,) = [kwargs for kwargs in seen if "verify" in kwargs]
    assert posting["trust_env"] is False
    assert len(unlock.posted) == 1


# --- no pinned runtime bundle, no key -----------------------------------------------------------


def test_unlock_without_a_pinned_runtime_bundle_sends_no_key(unlock):
    ci.PINS_PATH.write_text(json.dumps({"schema": "chutes.runtime-bundle-pins.v1", "profiles": {}}))
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "runtime_bundle_unpinned" in result.output
    assert unlock.image_key_connects() == [] and unlock.posted == []
    result = unlock.site.run("connect")
    assert result.exit_code == 1 and "runtime_bundle_unpinned" in result.output
    assert unlock.posted == [] and "/wg/peer" not in [path for _, path in unlock.site.requests]


def test_facts_without_the_pin_they_were_checked_against_are_not_checked_facts(unlock):
    path = ci.facts_path(PROFILE, IMAGE_ID)
    value = json.loads(path.read_text())
    del value["runtime_bundle_pin"]
    path.write_text(json.dumps(value))
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "image_not_checked" in result.output
    assert unlock.posted == []


# --- withdrawn runtime pins ------------------------------------------------------------------------


def _withdraw(unlock, monkeypatch, tmp_path, *entries):
    from container_image_support import other_pin

    pin_table(monkeypatch, tmp_path, pin=other_pin(), withdrawn=entries)


@pytest.mark.parametrize("by", ["layer_diff_id", "bundle_sha256"])
def test_no_key_goes_to_an_image_checked_under_a_withdrawn_runtime(unlock, monkeypatch, tmp_path, by):
    _withdraw(unlock, monkeypatch, tmp_path, LOCAL["runtime_bundle_pin"][by])
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "runtime_bundle_withdrawn" in result.output
    assert "this image was checked under a withdrawn runtime; delete it and upload it again" in " ".join(
        result.output.split()
    )
    assert unlock.image_key_connects() == [] and unlock.posted == []
    result = unlock.site.run("connect")  # Connect's delivery
    assert result.exit_code == 1 and "runtime_bundle_withdrawn" in result.output
    assert unlock.posted == [] and "/wg/peer" not in [path for _, path in unlock.site.requests]


def test_the_watcher_sends_no_key_to_an_image_checked_under_a_withdrawn_runtime(
    unlock, monkeypatch, tmp_path, capsys
):
    unlock.site.write_trust()
    _withdraw(unlock, monkeypatch, tmp_path, LOCAL["runtime_bundle_pin"]["layer_diff_id"])
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=2)
    assert unlock.posted == [] and unlock.image_key_connects() == []
    assert "runtime_bundle_withdrawn" in capsys.readouterr().out


def test_an_image_checked_under_an_older_unwithdrawn_pin_still_unlocks(unlock, monkeypatch, tmp_path):
    _withdraw(unlock, monkeypatch, tmp_path)
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    assert len(unlock.posted) == 1


def test_no_key_goes_out_while_this_clients_own_pin_is_withdrawn(unlock, monkeypatch, tmp_path):
    """The image was checked under an older pin that is not withdrawn, but this client's current
    pin is: no key goes out until the client is updated."""
    from container_image_support import other_pin

    current = other_pin()
    pin_table(monkeypatch, tmp_path, pin=current, withdrawn=[current["layer_diff_id"]])
    result = unlock.unlock(JOB_A)
    output = " ".join(result.output.split())
    assert result.exit_code == 1 and "runtime_bundle_withdrawn" in output
    assert "runtime bundle pin for the website" in output and "is withdrawn" in output
    assert "this image was checked under a withdrawn runtime" not in output
    assert unlock.image_key_connects() == [] and unlock.posted == []


def test_an_old_chutes_attest_gets_no_key_sent(unlock, monkeypatch):
    import chutes_attest

    monkeypatch.setattr(chutes_attest, "__version__", "0.7.0")
    result = unlock.unlock(JOB_A)
    assert result.exit_code != 0 and "chutes-attest 0.7.1 or later" in result.output
    assert unlock.posted == []


def test_the_key_post_clears_the_tls_key_log(monkeypatch, tmp_path):
    import ssl

    context = ssl.create_default_context()
    context.keylog_filename = str(tmp_path / "keylog")
    seen = []

    class Client:
        def __init__(self, **kwargs):
            seen.append(kwargs["verify"].keylog_filename)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None):
            return httpx.Response(202, json={"state": "accepted"})

    monkeypatch.setattr(httpx, "Client", Client)
    assert image_unlock.send_key(context, "machine.invalid", 8444, "cfg-A", PEM, 5.0) == "delivered"
    assert seen == [None] and context.keylog_filename is None


# --- the key's TLS pin is exactly one certificate -----------------------------------------------


def _der_sha256(certificate) -> str:
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


def _append(certificate_pem):
    """The relay's change: another certificate after the genuine one in the evidence envelope's
    unsigned ``agent_certificate`` (chutes-attest reads the first block only)."""

    def relay(bundle):
        bundle["agent_certificate"] += certificate_pem

    return relay


def _refused_before_the_pin(unlock, output):
    """No context was built and nothing was sent. A chutes-attest that reads only the first
    certificate of the envelope (0.8.2 and every earlier one) passes every statement check of the
    genuine machine: the refusal is then this client's own, whatever chutes-attest it runs with."""
    assert unlock.pinned == [] and unlock.posted == []
    assert "/image-key" not in [path for _, path in unlock.site.requests]
    (capture,) = unlock.site.captures
    assert capture["evidence"]["agent_certificate"].count("-----BEGIN CERTIFICATE-----") == 2
    if capture["passed"]:
        assert "agent_certificate_unverified" in output


def test_a_certificate_added_to_the_relayed_agent_certificate_gets_no_key(unlock):
    other = Placement("other")
    unlock.relay = _append(other.pem(other.agent_cert))
    result = unlock.unlock(JOB_A)
    assert result.exit_code != 0, result.output
    assert image_unlock.OUTCOMES["delivered"] not in result.output
    _refused_before_the_pin(unlock, result.output)
    if unlock.site.captures[0]["passed"]:
        assert result.exit_code == 1 and PASS_LINE in result.output


def test_the_watcher_sends_no_key_over_an_agent_certificate_with_two_certificates(unlock, capsys):
    unlock.site.write_trust()
    other = Placement("other")
    unlock.relay = _append(other.pem(other.agent_cert))
    image_unlock.watch(PROFILE, sleep=lambda _: None, passes=1)
    out = capsys.readouterr().out
    assert image_unlock.OUTCOMES["delivered"] not in out
    _refused_before_the_pin(unlock, out)


@pytest.mark.parametrize("digest", ["0" * 64, None], ids=["another-certificate", "none"])
def test_a_certificate_the_signed_statement_does_not_name_is_no_pin(unlock, monkeypatch, digest):
    verify = image_unlock._verify

    def other_statement(*args, **kwargs):
        target, result, inputs = verify(*args, **kwargs)
        # The digest the verified statement signs for its serving certificate.
        assert inputs["agent_certificate_sha256"] == _der_sha256(unlock.site.a.agent_cert)
        if digest is None:
            del inputs["agent_certificate_sha256"]
        else:
            inputs["agent_certificate_sha256"] = digest
        return target, result, inputs

    monkeypatch.setattr(image_unlock, "_verify", other_statement)
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "agent_certificate_unverified" in result.output
    assert unlock.pinned == [] and unlock.posted == []


def _public_key_pem(placement) -> str:
    return placement.agent_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


@pytest.mark.parametrize(
    "relayed",
    [
        lambda agent, other: agent + other,
        lambda agent, other: other + agent,
        lambda agent, other: agent + agent,
        lambda agent, other: agent + "trailing",
        lambda agent, other: "leading\n" + agent,
        lambda agent, other: agent + _public_key_pem(Placement("key")),
        lambda agent, other: agent.replace("CERTIFICATE", "TRUSTED CERTIFICATE"),
        lambda agent, other: agent.replace("-----END CERTIFICATE-----", ""),
        lambda agent, other: agent.encode("ascii"),
        lambda agent, other: agent + "\u00a0",
        lambda agent, other: "",
        lambda agent, other: None,
    ],
    ids=[
        "second-certificate", "first-of-two", "twice", "trailing-text", "leading-text",
        "another-block", "another-label", "no-end", "bytes", "not-ascii", "empty", "none",
    ],
)
def test_anything_but_exactly_one_certificate_is_no_pin(relayed):
    agent, other = Placement("A"), Placement("other")
    value = relayed(agent.pem(agent.agent_cert), other.pem(other.agent_cert))
    assert image_unlock._agent_certificate(value) == (None, None, None)


def test_the_pin_is_the_one_certificate_re_encoded():
    agent = Placement("A")
    pem = agent.pem(agent.agent_cert)
    assert image_unlock._agent_certificate("\n  " + pem.replace("\n", "\r\n") + "\n\n") == (
        pem,
        _der_sha256(agent.agent_cert),
        agent.agent_spki,
    )


@pytest.fixture
def key_listener(tmp_path):
    """Loopback TLS listeners that each hold one placement's agent certificate and key, and
    nothing else: ``listen(placement)`` gives its port, ``bodies`` what any of them was sent
    (throwaway certificates)."""
    servers, bodies = [], []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(202)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    def listen(placement):
        certificate, key = tmp_path / f"{len(servers)}.pem", tmp_path / f"{len(servers)}.key"
        certificate.write_text(placement.pem(placement.agent_cert))
        key.write_bytes(
            placement.agent_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    try:
        yield listen, bodies
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def _real_key_channel(unlock, monkeypatch, attest, port):
    """Discovery names ``127.0.0.1:port`` as the machine's key endpoint, the pinned context is
    chutes-attest's own and the key POST goes over httpx's real client (the Site's stubs for
    everything else)."""
    from chutes.entrypoint import confidential

    unlock.discovery_changes = {"host": "127.0.0.1", "provision_port": port}
    verifier = confidential._require_verifier()

    def pin(pem):
        unlock.pinned.append(pem)
        return attest.verifier.pinned_ssl_context(pem)

    monkeypatch.setattr(
        confidential, "_require_verifier", lambda: (verifier[0], verifier[1], pin, *verifier[3:])
    )
    stubbed = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda *args, **kwargs: (
            REAL_CLIENT if isinstance(kwargs.get("verify"), ssl.SSLContext) else stubbed
        )(*args, **kwargs),
    )


def test_a_listener_holding_an_added_certificates_key_is_sent_nothing(
    unlock, monkeypatch, attest, key_listener
):
    """Over real TLS: genuine evidence with the relay's own certificate appended, and discovery
    pointing the key endpoint at the relay's listener."""
    listen, bodies = key_listener
    other = Placement("other")
    _real_key_channel(unlock, monkeypatch, attest, listen(other))
    unlock.relay = _append(other.pem(other.agent_cert))
    result = unlock.unlock(JOB_A)
    assert result.exit_code != 0, result.output
    assert image_unlock.OUTCOMES["delivered"] not in result.output
    assert bodies == []
    _refused_before_the_pin(unlock, result.output)


def test_the_key_goes_only_to_the_holder_of_the_one_pinned_certificate(
    unlock, monkeypatch, attest, key_listener
):
    listen, bodies = key_listener
    agent, other = unlock.site.a, Placement("other")
    # Another certificate's holder at the address discovery names: the handshake is refused.
    _real_key_channel(unlock, monkeypatch, attest, listen(other))
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 1 and "machine_unreachable" in result.output
    assert bodies == []
    # The agent's own listener: the key is delivered over a context with one trust anchor.
    unlock.discovery_changes["provision_port"] = listen(agent)
    result = unlock.unlock(JOB_A)
    assert result.exit_code == 0, result.output
    assert bodies == [{"config_id": "cfg-A", "private_key_pem": PEM.decode()}]
    assert unlock.pinned == [agent.pem(agent.agent_cert)] * 2
    assert attest.verifier.pinned_ssl_context(unlock.pinned[0]).cert_store_stats()["x509"] == 1
