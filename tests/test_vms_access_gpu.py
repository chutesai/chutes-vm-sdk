"""``vms exec``, ``cp``, ``logs`` and ``container ssh`` on a GPU machine: the session is made with
chutes-attest's real GPU owner verification against the manifest of the signed catalog. The SSH key
and the tunnel request go to a machine only once every check has passed. ``vms run`` and ``vms
verify`` make the same checks and send the machine nothing."""

import json

import httpx
import pytest
import typer

from chutes import cli_contract
from chutes.entrypoint import confidential, owner_trust, vms_access, vms_verify
from chutes.entrypoint import website_auth as auth
from runtime_statement_support import attest_fixture  # noqa: F401 - registers "attest"
import test_website_gpu_owner_evidence as evidence
from test_website_gpu_owner_evidence import (  # noqa: F401 - consoles is a fixture
    MANIFEST,
    MEASUREMENTS,
    SELECTOR,
    consoles,
    gpu_td,
    leaf_der,
    owner_token,
    placement,
    website,
)

HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
PROBLEM = confidential.gpu_verifier_problem
# A refusal of the verifier's (typer's exit) or of the command line's own.
REFUSALS = (typer.Exit, cli_contract.CliExit, cli_contract.CliError, SystemExit)


@pytest.fixture
def sent(monkeypatch, tmp_path):
    """What the client gave the machine: its SSH key, then the tunnel request."""
    found = []
    (tmp_path / "id").write_text("key")
    monkeypatch.setattr(auth, "profile_ssh_identity", lambda profile: ("ssh-ed25519 AAAA", str(tmp_path / "id")))

    def key(context, host, port, token, public, **kwargs):
        found.append(("key", host, public))
        return [{"public_key": HOST_KEY}]

    def tunnel(host, port, token, context, wg_port, *args, **kwargs):
        found.append(("tunnel", host, wg_port))
        return {
            "private_key": "a" * 43 + "=", "server_pub": "c" * 43 + "=", "listen_port": wg_port,
            "overlay_client_ip": "10.66.0.2", "overlay_server_ip": "10.66.0.1",
            "overlay_cidr": "10.66.0.0/24", "host_keys": [],
        }

    monkeypatch.setattr(confidential, "_provision_and_get_host_keys", key)
    monkeypatch.setattr(confidential, "_establish_wg_tunnel", tunnel)
    return found


def machine(monkeypatch, tmp_path, attest, *, attested=None, manifest=MANIFEST, **edges):
    """A GPU job ``w1`` as the website names it and its machine as chutes-attest sees it."""
    seen = gpu_td(monkeypatch, attest, leaf_der(), **edges)
    binding = placement(seen["spki"])
    seen["document_binding"] = placement(seen["spki"], **(attested or {}))
    website(monkeypatch, tmp_path, binding, owner_token(binding), manifest=manifest)
    return seen, binding


def establish(**options):
    return vms_access.establish(job="w1", profile="vms", trust_file=None, **options)


def test_the_key_goes_out_after_the_machine_and_its_gpus_verified(
    monkeypatch, tmp_path, attest, consoles, sent
):
    seen, _binding = machine(monkeypatch, tmp_path, attest)
    facts = establish(login_user="root")
    assert [item[0] for item in sent] == ["key", "tunnel"]
    assert len(seen["evidence"]) == len(seen["nvidia"]) == 1
    assert facts["ssh"]["host_keys"] == [HOST_KEY] and facts["ssh"]["user"] == "root"
    assert facts["verification"]["verified"] is True and facts["verification"]["tee"] == "tdx"
    # The published reference states no container: only a trust file's statement check does.
    assert facts["verification"]["runtime_statement"] is False


@pytest.mark.parametrize("case", ["other measurements", "another placement", "NVIDIA refuses"])
def test_a_machine_that_does_not_verify_gets_nothing(
    monkeypatch, tmp_path, attest, consoles, sent, case
):
    edges = {
        "other measurements": {"measurements": {**MEASUREMENTS, "rtmr2": "66" * 48}},
        "another placement": {"attested": {"config_id": "00000000-0000-4000-8000-0000000000ff"}},
        "NVIDIA refuses": {"nvidia": ValueError("NVIDIA refuses GPU 0")},
    }[case]
    seen, _binding = machine(monkeypatch, tmp_path, attest, **edges)
    with pytest.raises(REFUSALS) as refused:
        establish()
    assert refused.value.exit_code == cli_contract.EXIT_VERIFICATION
    assert sent == []
    if case == "other measurements":
        # The owner's token isn't presented to it either.
        assert seen["evidence"] == []


def verify(**options):
    return vms_verify.verify_job(job="w1", profile="vms", trust_file=None, **options)


def test_a_container_without_a_trust_file_is_verified_with_its_gpus_and_gets_nothing(
    monkeypatch, tmp_path, attest, consoles, sent
):
    seen, binding = machine(monkeypatch, tmp_path, attest)
    found = verify(server_id=binding["server_id"])
    assert found["verified"] is True and found["tee"] == "tdx" and found["runtime_statement"] is False
    assert found["gpu_count"] == MANIFEST["gpu"]["count"] and found["server_id"] == binding["server_id"]
    assert len(seen["evidence"]) == len(seen["nvidia"]) == 1 and sent == []


@pytest.mark.parametrize("case", ["other measurements", "another placement", "NVIDIA refuses", "another server"])
def test_a_container_whose_machine_does_not_verify_is_never_verified(
    monkeypatch, tmp_path, attest, consoles, sent, case
):
    edges = {
        "other measurements": {"measurements": {**MEASUREMENTS, "rtmr2": "66" * 48}},
        "another placement": {"attested": {"config_id": "00000000-0000-4000-8000-0000000000ff"}},
        "NVIDIA refuses": {"nvidia": ValueError("NVIDIA refuses GPU 0")},
    }.get(case, {})
    seen, binding = machine(monkeypatch, tmp_path, attest, **edges)
    with pytest.raises(REFUSALS) as refused:
        verify(server_id="other" if case == "another server" else binding["server_id"])
    assert refused.value.exit_code == cli_contract.EXIT_VERIFICATION
    if case in ("other measurements", "another server"):
        assert seen["evidence"] == []


@pytest.mark.parametrize("command", ["session", "check"])
def test_a_cpu_machine_is_refused_before_any_contact(
    monkeypatch, tmp_path, attest, consoles, sent, command
):
    """The website names a CPU machine, with a published reference for it, for a container it had
    said was on a GPU machine. Every check of the reference passes: only the missing GPU refuses."""
    selector = {**SELECTOR, "image": "chutes-cpu-tee-cpu"}
    monkeypatch.setattr(evidence, "SELECTOR", selector)
    manifest = {key: value for key, value in MANIFEST.items() if key != "gpu"}
    manifest.update(image=selector["image"], provider="gcp")
    seen, _binding = machine(monkeypatch, tmp_path, attest, manifest=manifest)
    answer = auth._request

    def cpu(profile, path, body, credential):
        value = json.loads(json.dumps(answer(profile, path, body, credential)))
        value["connection"].update(compute_type="cpu", placement_binding=None, provision_token="t")
        return value

    monkeypatch.setattr(auth, "_request", cpu)
    contacts = []
    monkeypatch.setattr(
        attest.verifier, "_fetch_leaf_cert_der", lambda *args: contacts.append(args) or leaf_der()
    )
    with pytest.raises(REFUSALS):
        establish() if command == "session" else verify()
    assert contacts == [] and sent == [] and seen["evidence"] == []
    assert "not on a GPU machine" in consoles[1].getvalue()


def contacts_of(monkeypatch, attest):
    """Every read from the machine: its TLS certificate comes first."""
    found, leaf = [], attest.verifier._fetch_leaf_cert_der

    def fetch(*args):
        found.append(args)
        return leaf(*args)

    monkeypatch.setattr(attest.verifier, "_fetch_leaf_cert_der", fetch)
    return found


@pytest.mark.parametrize(
    "ordered, text",
    [
        (8, "ordered with 8 GPUs, but the website names the reference of a machine with 1"),
        (None, "does not say how many GPUs"),
        ("1", "does not say how many GPUs"),
    ],
)
def test_the_ordered_number_of_gpus_is_compared_before_any_contact(
    monkeypatch, tmp_path, attest, consoles, sent, ordered, text
):
    machine(monkeypatch, tmp_path, attest)
    answer, contacts = auth._request, contacts_of(monkeypatch, attest)

    def order(*args):
        value = json.loads(json.dumps(answer(*args)))
        value["connection"]["gpu_count"] = ordered
        return value

    monkeypatch.setattr(auth, "_request", order)
    with pytest.raises((ValueError, *REFUSALS)) as refused:
        establish()
    assert contacts == [] and sent == []
    assert text in str(refused.value) + consoles[1].getvalue()


@pytest.mark.parametrize("named", ["h200", "", 1])
def test_another_gpu_than_the_ordered_one_is_refused_before_any_contact(
    monkeypatch, tmp_path, attest, consoles, sent, named
):
    """The number is the same: the site names the GPU of the order too, where it rents more than one kind."""
    machine(monkeypatch, tmp_path, attest)
    answer, contacts = auth._request, contacts_of(monkeypatch, attest)

    def order(kind):
        def request(*args):
            value = json.loads(json.dumps(answer(*args)))
            value["connection"]["gpu_identifier"] = kind
            return value

        return request

    monkeypatch.setattr(auth, "_request", order(named))
    with pytest.raises((ValueError, *REFUSALS)) as refused:
        establish()
    assert contacts == [] and sent == []
    assert "another GPU than this container was ordered with" in str(refused.value) + consoles[1].getvalue()
    [ordered] = MANIFEST["gpu"]["identifiers"]
    monkeypatch.setattr(auth, "_request", order(ordered))
    assert establish()["server_id"] == evidence.SERVER


@pytest.mark.parametrize("signed, taken", [("h200", True), ("rtxpro6000", False)])
def test_a_site_that_does_not_name_the_gpu_rents_the_h200(monkeypatch, tmp_path, attest, consoles, sent, signed, taken):
    manifest = {**MANIFEST, "gpu": {**MANIFEST["gpu"], "identifiers": [signed]}}
    machine(monkeypatch, tmp_path, attest, manifest=manifest)
    answer, contacts = auth._request, contacts_of(monkeypatch, attest)

    def unnamed(*args):
        value = json.loads(json.dumps(answer(*args)))
        del value["connection"]["gpu_identifier"]
        return value

    monkeypatch.setattr(auth, "_request", unnamed)
    raised = None
    try:
        establish()
    except (ValueError, *REFUSALS) as exc:
        raised = exc
    said = "another GPU than this container was ordered with" in str(raised) + consoles[1].getvalue()
    # The made-up machine isn't an H200, so its own check may still end it: only what comes before any contact counts here.
    assert said is not taken and bool(contacts) is taken


def test_a_connection_to_another_server_is_refused_before_any_contact(
    monkeypatch, tmp_path, attest, consoles, sent
):
    machine(monkeypatch, tmp_path, attest)
    contacts = contacts_of(monkeypatch, attest)
    with pytest.raises(REFUSALS) as refused:
        establish(server_id="00000000-0000-4000-8000-0000000000ee")
    assert refused.value.exit_code == cli_contract.EXIT_VERIFICATION
    assert contacts == [] and sent == []
    assert establish(server_id=evidence.SERVER)["server_id"] == evidence.SERVER


def test_a_machine_without_evidence_yet_is_asked_again(
    monkeypatch, tmp_path, attest, consoles, sent
):
    machine(monkeypatch, tmp_path, attest)
    read, statuses, slept = attest.verifier._fetch_evidence_json, [503, 503], []

    async def busy(*args, **kwargs):
        if statuses:
            request = httpx.Request("GET", "https://machine")
            response = httpx.Response(statuses.pop(0), request=request)
            raise httpx.HTTPStatusError("busy", request=request, response=response)
        return await read(*args, **kwargs)

    monkeypatch.setattr(attest.verifier, "_fetch_evidence_json", busy)
    monkeypatch.setattr(confidential.time, "sleep", slept.append)
    assert establish()["verification"]["verified"] is True and slept == [10.0, 10.0]
    # Anything else it answers is final.
    sent.clear()
    statuses[:] = [500]
    with pytest.raises(REFUSALS):
        establish()
    assert sent == [] and len(slept) == 2


def test_without_an_answer_from_nvidia_the_command_may_be_run_again(
    monkeypatch, tmp_path, attest, consoles, sent
):
    from chutes_attest.tdx_verify import VerifierUnavailable

    machine(monkeypatch, tmp_path, attest, nvidia=VerifierUnavailable("no answer within 60 s"))
    with pytest.raises(REFUSALS) as refused:
        establish()
    assert refused.value.exit_code == cli_contract.EXIT_PLATFORM and sent == []
    assert "no verdict" in consoles[1].getvalue()


def test_an_older_verifier_checks_no_gpus(monkeypatch, tmp_path, attest, consoles, sent):
    """It would pass eight GPUs without the evidence of their NVSwitches."""
    machine(monkeypatch, tmp_path, attest)
    contacts = contacts_of(monkeypatch, attest)
    monkeypatch.setattr(confidential, "gpu_verifier_problem", PROBLEM)
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    with pytest.raises(REFUSALS):
        establish()
    assert contacts == [] and sent == []
    text = " ".join(consoles[1].getvalue().split())
    assert "cannot check GPUs: that needs 0.13.0 or later" in text and "0.9.0 from" not in text


def test_a_job_with_a_saved_trust_file_is_not_verified_without_it(
    monkeypatch, tmp_path, attest, consoles, sent
):
    seen, _binding = machine(monkeypatch, tmp_path, attest)
    monkeypatch.setattr(owner_trust, "local_file", lambda job: tmp_path / "w1.json")
    with pytest.raises(REFUSALS):
        establish()
    assert sent == [] and seen["evidence"] == []
