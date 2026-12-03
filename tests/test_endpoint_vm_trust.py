"""The TDX VM endpoint's trust file ``chutes.endpoint-trust.v3``: saved from the website's
``chutes.endpoint-trust-record.v2`` with ``--measurement-key-sha256`` required, the site's signed
customer-VM platform entry verified, the output check; loaded
(v1, v2 and v3) and compared with a view. The website is a fake (``vm_endpoint_support.Site``)
with a test catalog publisher key."""

import base64
import copy
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.endpoint import trust as endpoint_trust
from chutes.entrypoint import owner_trust
from vm_endpoint_support import (
    CALLER,
    ENDPOINT_ID,
    IMAGE_SHA256,
    MEASUREMENT_KEY_SHA256,
    OTHER_CALLER,
    OWNER,
    PROJECT,
    REVIEW_ID,
    Site,
    platform_document,
    save_vm_trust,
)


@pytest.fixture
def site(monkeypatch, tmp_path):
    return Site(monkeypatch, tmp_path)


def build(site, **options):
    return endpoint_trust.vm_document_from_record(
        site.profile,
        ENDPOINT_ID,
        site.record(),
        measurement_key_sha256=options.pop("measurement_key_sha256", MEASUREMENT_KEY_SHA256),
        **options,
    )


def refusal(site, **options):
    with pytest.raises(endpoint_trust.EndpointTrustRefusal) as exc:
        build(site, **options)
    return exc.value.code


# --- save ------------------------------------------------------------------------------------------


def test_save_writes_a_v3_file_once_mode_0600(site):
    trust = save_vm_trust(site)
    assert trust.path.stat().st_mode & 0o777 == 0o600
    value = trust.value
    assert value["schema"] == "chutes.endpoint-trust.v3"
    assert value["endpoint"] == {
        "endpoint_id": ENDPOINT_ID,
        "kind": "tdx-vm",
        "owner": OWNER,
        "mode": "isolated",
        "routes": [{"path": "/v1/compress", "stream": False}],
        "callers": [CALLER],
    }
    assert value["vm"]["image_sha256"] == IMAGE_SHA256
    assert value["vm"]["measurement_key_sha256"] == MEASUREMENT_KEY_SHA256
    assert value["vm"]["platform"]["selector"] == {
        "runtime": "cvm",
        "tee_type": "tdx",
        "provider": "gcp",
    }
    assert value["output_check"] is None
    assert value["deployment"] == {"destination": "gcp-tdx-vm", "review_id": REVIEW_ID}
    assert trust.raw == owner_trust.canonical_bytes(value)
    assert trust.kind == "tdx-vm" and trust.vm_platform == platform_document()
    with pytest.raises(FileExistsError):
        save_vm_trust(site)


def test_the_measurement_key_fingerprint_is_required(site):
    """Saving a VM endpoint's trust file requires the measurement key fingerprint."""
    assert refusal(site, measurement_key_sha256=None) == "endpoint_trust_measurement_key_required"


def test_a_measurement_key_fingerprint_mismatch_is_refused(site):
    """The fingerprint must equal the view's fingerprint and its key's sha256."""
    assert (
        refusal(site, measurement_key_sha256="0" * 64) == "endpoint_trust_measurement_key_mismatch"
    )
    site.view["vm"]["measurement_key_sha256"] = "1" * 64
    site.launch["vm"]["measurement_key_sha256"] = "1" * 64
    assert refusal(site, measurement_key_sha256="1" * 64) == "endpoint_trust_record_inconsistent"


def test_an_image_pin_must_match(site):
    assert refusal(site, image_sha256="f" * 64) == "endpoint_trust_pin_mismatch"
    assert build(site, image_sha256=IMAGE_SHA256)["vm"]["image_sha256"] == IMAGE_SHA256


def test_a_callers_pin_must_be_exactly_the_endpoint_s(site):
    assert refusal(site, callers=[OTHER_CALLER]) == "endpoint_trust_pin_mismatch"
    assert build(site, callers=[CALLER.upper()])["endpoint"]["callers"] == [CALLER]


@pytest.mark.parametrize(
    "change",
    [
        lambda site: site.view.update(chute_id=ENDPOINT_ID),
        lambda site: site.view.update(kind="container"),
        lambda site: site.view.update(port=8081),
        lambda site: site.launch.update(owner=CALLER),
        lambda site: site.launch["vm"].update(region="us-east4"),
        lambda site: site.launch["vm"].update(image_sha256="a" * 64),
        lambda site: site.launch["vm"].update(health_path="/other"),
        lambda site: site.launch.update(destination="gcp"),
        lambda site: site.view["vm"].update(measurement_key=base64.b64encode(b"k" * 31).decode()),
    ],
)
def test_an_inconsistent_record_is_refused(site, change):
    change(site)
    assert refusal(site) == "endpoint_trust_record_inconsistent"


def test_a_container_record_schema_is_not_taken_by_the_v3_path(site):
    record = site.record()
    record["schema"] = "chutes.endpoint-trust-record.v1"
    with pytest.raises(endpoint_trust.EndpointTrustRefusal) as exc:
        endpoint_trust.vm_document_from_record(
            site.profile, ENDPOINT_ID, record, measurement_key_sha256=MEASUREMENT_KEY_SHA256
        )
    assert exc.value.code == "endpoint_trust_record_inconsistent"


# --- the catalog's customer-VM platform entry -------------------------------------------------------


def test_the_catalog_must_verify_under_the_built_in_publisher_key(site):
    original = site.envelope
    site.envelope = lambda: original(signer=ed25519.Ed25519PrivateKey.generate())
    assert refusal(site) == "endpoint_trust_record_inconsistent"


def test_the_platform_entry_s_signature_is_checked(site):
    """A platform entry signed by another key is refused."""
    original = site.platform_entry
    site.platform_entry = lambda document=None: original(
        document, signer=ed25519.Ed25519PrivateKey.generate()
    )
    assert refusal(site) == "endpoint_trust_record_inconsistent"


def test_exactly_one_active_platform_entry(site):
    site.extra_entries = [site.platform_entry()]
    assert refusal(site) == "endpoint_trust_record_inconsistent"
    site.extra_entries = []
    site.platform_status = "revoked"
    assert refusal(site) == "endpoint_trust_record_inconsistent"


@pytest.mark.parametrize(
    "changes",
    [
        {"regions": ["us-east4"]},
        {"machine_types": ["c3-standard-8"]},
        {"provider": "aws"},
        {"project_numbers": []},
        {"project_numbers": [PROJECT, PROJECT]},
        {"firmware_floor": {"min_cl_spec": 1, "min_svn": 1, "denied_builds": []}},
        {"firmware_floor": {"min_cl_spec": 1, "min_svn": 2, "denied_builds": ["A" * 96]}},
        {"extra": True},
    ],
)
def test_the_platform_document_shape_and_offer(site, changes):
    site.platform = {**platform_document(), **changes}
    assert refusal(site) == "endpoint_trust_record_inconsistent"


def test_the_workload_entry_lookup_does_not_take_the_cvm_entry(site):
    from chutes.entrypoint import website_auth as auth

    publisher = auth._bounded(auth._profile("vms")["publisher"])
    catalog = auth.verified_catalog(site.envelope(), profile="vms", public_key=publisher)
    assert [entry["selector"]["runtime"] for entry in catalog["entries"]] == ["cvm"]
    with pytest.raises(ValueError, match="Invalid published workload selector"):
        auth.catalog_entry(
            site.envelope(),
            {"runtime": "cvm", "tee_type": "tdx", "provider": "gcp"},
            profile="vms",
            public_key=publisher,
        )


# --- the output check -------------------------------------------------------------------------------


def test_the_output_check_and_its_markers(site):
    value = build(site, output_check="extractive-v1", markers=("[…]", "<cut>"))
    assert value["output_check"] == {
        "rule": "chutes.extractive-output.v1",
        "markers": ["[…]", "<cut>"],
    }
    for markers in (
        ("two words",),
        ("é" * 65,),
        ("café",),
        ("x", "x"),
        tuple(f"m{n}" for n in range(17)),
    ):
        assert (
            refusal(site, output_check="extractive-v1", markers=markers)
            == "endpoint_output_check_markers"
        )
    with pytest.raises(ValueError):
        build(site, markers=("[…]",))
    with pytest.raises(ValueError):
        build(site, output_check="subword")


def test_the_output_check_refuses_a_streaming_route(site):
    site.view["routes"] = [
        {"path": "/v1/compress", "stream": False},
        {"path": "/v1/stream", "stream": True},
    ]
    assert refusal(site, output_check="extractive-v1") == "endpoint_output_check_stream"


# --- load ------------------------------------------------------------------------------------------


def test_load_reads_v3_and_refuses_a_changed_platform_signature(site):
    trust = save_vm_trust(site)
    assert endpoint_trust.load(trust.path).value == trust.value
    value = copy.deepcopy(trust.value)
    value["vm"]["platform"]["manifest_signature"] = base64.b64encode(b"\x00" * 64).decode()
    os.chmod(trust.path, 0o600)
    trust.path.write_bytes(owner_trust.canonical_bytes(value))
    with pytest.raises(endpoint_trust.EndpointTrustRefusal) as exc:
        endpoint_trust.load(trust.path)
    assert exc.value.code == "endpoint_trust_invalid"


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v["endpoint"].update(kind="container"),
        lambda v: v["endpoint"].pop("kind"),
        lambda v: v.update(pins={}),
        lambda v: v["vm"].update(region="europe-west4"),
        lambda v: v["vm"].update(measurement_key_sha256="0" * 64),
        lambda v: v.update(output_check={"rule": "chutes.extractive-output.v1", "markers": [" "]}),
        lambda v: v.update(deployment={"destination": "gcp", "review_id": REVIEW_ID}),
        lambda v: v["vm"]["platform"].update(selector={"runtime": "job"}),
    ],
)
def test_validate_v3_refuses_a_malformed_file(site, change):
    value = build(site)
    change(value)
    with pytest.raises(endpoint_trust.EndpointTrustRefusal):
        endpoint_trust.validate(value)


def test_v1_files_load_as_container_files(tmp_path, monkeypatch):
    from endpoint_support import endpoint_document, gcp_deployment, write_endpoint_trust

    monkeypatch.setenv("CHUTES_ENDPOINTS_DIR", str(tmp_path / "endpoints"))
    value = endpoint_document(gcp_deployment())
    path = write_endpoint_trust(tmp_path / "v1", value)
    trust = endpoint_trust.load(path)
    assert trust.value["schema"] == "chutes.endpoint-trust.v1"
    assert trust.kind == "container" and trust.vm is None and trust.output_check is None


# --- compare_view ----------------------------------------------------------------------------------


def test_compare_view_names_kind_and_vm(site):
    """compare_view names a changed kind, VM field or caller set; a changed measurement key
    raises."""
    trust = save_vm_trust(site)
    assert endpoint_trust.compare_view(trust, copy.deepcopy(site.view)) == []
    for name, other in (
        ("image_sha256", "f" * 64),
        ("machine_type", "c3-standard-8"),
        ("region", "us-east4"),
    ):
        view = copy.deepcopy(site.view)
        view["vm"][name] = other
        assert endpoint_trust.compare_view(trust, view) == ["vm"], name
    view = copy.deepcopy(site.view)
    view.update(callers=[OTHER_CALLER])
    assert endpoint_trust.compare_view(trust, view) == ["callers"]
    view = copy.deepcopy(site.view)
    view.update(kind="container", chute_id=ENDPOINT_ID)
    assert endpoint_trust.compare_view(trust, view) == ["kind"]
    view = copy.deepcopy(site.view)
    view["vm"]["measurement_key_sha256"] = "e" * 64
    with pytest.raises(ValueError):
        endpoint_trust.compare_view(trust, view)


def test_a_v3_file_round_trips_through_canonical_json(site):
    trust = save_vm_trust(site, output_check="extractive-v1", markers=("[…]",))
    assert json.loads(trust.raw) == trust.value
    assert trust.output_check == {"rule": "chutes.extractive-output.v1", "markers": ["[…]"]}


def test_the_fingerprint_is_normalized_and_its_mismatch_names_no_value(site):
    """The fingerprint is accepted in any case and grouping, and a mismatch refusal names no
    value."""
    grouped = ":".join(MEASUREMENT_KEY_SHA256[i : i + 8].upper() for i in range(0, 64, 8))
    value = build(site, measurement_key_sha256=grouped, image_sha256=IMAGE_SHA256.upper())
    assert value["vm"]["measurement_key_sha256"] == MEASUREMENT_KEY_SHA256
    with pytest.raises(endpoint_trust.EndpointTrustRefusal) as exc:
        build(site, measurement_key_sha256="0" * 64)
    assert exc.value.code == "endpoint_trust_measurement_key_mismatch"
    assert MEASUREMENT_KEY_SHA256 not in str(exc.value)
    with pytest.raises(endpoint_trust.EndpointTrustRefusal) as exc:
        build(site, image_sha256="f" * 64)
    assert IMAGE_SHA256 not in str(exc.value)
    for bad in ("0" * 63, "g" * 64, 7):
        with pytest.raises(ValueError, match="64 hex digits"):
            build(site, measurement_key_sha256=bad)
