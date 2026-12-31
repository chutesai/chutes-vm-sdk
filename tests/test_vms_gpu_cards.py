"""A second rented GPU beside the H200: the site has it in a block of its own (``gpu_rental_more``, ``owner_vm.gpu_more``), and an
order names it. A size has one name for containers and VMs, whatever the signed boot stage calls the GPU. The H200's orders are
what they were, also at a site that knows no other GPU."""

from __future__ import annotations

import pytest

from chutes import cli_contract
from chutes.entrypoint import vms_gpus
from test_vms_api_cli import api, document, error, no_terminal, run  # noqa: F401 - fixtures
from test_vms_gpus import LAUNCH, REVIEWS, VM_REVIEWS, make, order, saved, site  # noqa: F401 - fixtures
from vms_api_support import GPU_IMAGE_ID, PRO_6000


@pytest.fixture
def both(site):  # noqa: F811
    return site.offer_another()


def test_the_list_has_every_gpu_by_one_name_for_containers_and_vms(both):
    outcome = run("offers", "--kind", "gpu", "--profile", "vms", "--json")
    items = document(outcome)["items"]
    assert [(item["workload"], item["id"], item["hourly_usd"]) for item in items] == [
        ("container", "h200:1", 3.95), ("container", "h200:8", 31.6), ("container", "pro_6000:1", 1.2),
        ("vm", "h200:1", 3.95), ("vm", "h200:8", 31.6), ("vm", "pro_6000:1", 1.2),
    ]
    shown = run("offers", "--kind", "gpu", "--profile", "vms").stdout
    assert "pro_6000:1  container  1 × NVIDIA RTX PRO 6000  12 vCPU 89 GiB  $1.20/hr  3 GPUs free now." in shown
    assert "pro_6000:1  vm  1 × NVIDIA RTX PRO 6000  14 vCPU 112 GiB  $1.20/hr  3 GPUs free now." in shown
    # Two GPUs of one place each are no choice of a place.
    assert "--place" not in shown


@pytest.mark.parametrize("more", [None, "x", [None, 7, {}, {"id": "gpu_x", "sizes": [{"gpu_count": "1"}]}]])
def test_a_block_that_cant_be_read_takes_nothing_from_the_others(site, more):  # noqa: F811
    site.offers["gpu_rental_more"] = site.offers["owner_vm"]["gpu_more"] = more
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert [item["id"] for item in items] == ["h200:1", "h200:8"] * 2


def test_it_is_listed_and_ordered_without_the_h200(both, saved):  # noqa: F811
    del both.offers["gpu_rental"], both.offers["owner_vm"]["gpu"]
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert [item["id"] for item in items] == ["pro_6000:1"] * 2
    saved.count, saved.kind = 1, PRO_6000["signed"]
    assert order("pytorch", "--gpu", "pro_6000").exit_code == 0
    said = error(order("pytorch", "--gpu", "h200"))["message"]
    assert said == "The site offers no h200:1 for a container now. Use --gpu pro_6000:1 (1 × NVIDIA RTX PRO 6000), $1.20 an hour."


@pytest.mark.parametrize("name", ["pro_6000", "PRO_6000:1"])
def test_a_container_on_it(both, saved, name):  # noqa: F811
    saved.count, saved.kind = 1, PRO_6000["signed"]
    outcome = order("pytorch", "--gpu", name, "--ttl", "3h")
    assert outcome.exit_code == 0, outcome.output
    (body,) = both.bodies(REVIEWS)
    assert (body["destination"], body["gpu_count"], body["scratch_gb"]) == ("gpu_pro_6000", 1, 90)
    assert body["image_id"] == GPU_IMAGE_ID and both.bodies(LAUNCH) == [{"ttl_seconds": 10800}]
    result = document(outcome)
    assert result["gpu"]["model"] == "NVIDIA RTX PRO 6000" and result["price"]["hourly_usd"] == 1.2
    assert "$1.20/hr for 3 hours: $3.60 at most." in outcome.stderr


@pytest.mark.parametrize("name", ["pro_6000:8", "pro_6000:2", "rtx_pro_6000"])
def test_a_size_that_isnt_there_orders_no_other(both, saved, name):  # noqa: F811
    said = error(order("pytorch", "--gpu", name))
    assert said["code"] == "gpu_size_unavailable"
    assert "--gpu h200:1 (1 × NVIDIA H200), $3.95 an hour" in said["message"]
    assert "--gpu pro_6000:1 (1 × NVIDIA RTX PRO 6000), $1.20 an hour" in said["message"]
    assert both.bodies(REVIEWS) == []


def test_a_review_for_another_gpu_launches_nothing(both, saved, monkeypatch):  # noqa: F811
    reviewed = both.op_container_review

    def other(args, params, body, headers):
        status, answer = reviewed(args, params, body, headers)
        answer["configuration"]["destination"] = "gpu_h200"
        return status, answer

    monkeypatch.setattr(both, "op_container_review", other)
    said = error(order("pytorch", "--gpu", "pro_6000"))
    assert said["code"] == "gpu_mismatch"
    assert said["message"] == "You ordered 1 × NVIDIA RTX PRO 6000, and the site's review is for another GPU (h200). Nothing was launched."
    assert both.bodies(LAUNCH) == []


def test_a_vms_order_names_it_and_an_h200s_does_not(both, make, monkeypatch):  # noqa: F811
    """What the site's review and its trust file say of the GPUs is compared with the signed boot stage's name of them."""
    from chutes.entrypoint import owner_trust

    checked = []

    def check(ordered, review, saved):
        checked.append((ordered, review["gpu"]))
        raise cli_contract.CliError("stop_here", "Enough.", exit_code=1)

    monkeypatch.setattr(owner_trust, "ensure_saved", lambda *_, **__: ({}, False))
    monkeypatch.setattr(owner_trust, "saved_result", lambda *_: {})
    monkeypatch.setattr(vms_gpus, "check_review", check)
    outcome = make("--gpu", "pro_6000", "--ttl", "2h")
    assert error(outcome)["code"] == "stop_here", outcome.output
    assert "1 × NVIDIA RTX PRO 6000, 14 vCPU, 112 GiB, bare-metal, $1.20/hr" in outcome.stderr
    make("--gpu", "h200", "--ttl", "2h")
    first, second = both.bodies(VM_REVIEWS)
    assert (first["destination"], first["gpu_count"], first["memory_mib"]) == ("gpu_pro_6000", 1, 114688)
    assert second["gpu_count"] == 1 and "destination" not in second
    signed = {"identifier": PRO_6000["signed"], "count": 1}
    assert checked == [(signed, signed), ({"identifier": "h200", "count": 1},) * 2]


def test_the_trust_file_has_to_name_the_gpu_that_was_ordered():
    ordered, review = {"identifier": PRO_6000["signed"], "count": 1}, {"rental": {"gpu": {"count": 1}}}
    vms_gpus.check_review(ordered, review, {"gpu": dict(ordered)})
    for saved_gpu, code in ((None, "gpu_count_mismatch"), ({"identifier": "h200", "count": 1}, "gpu_mismatch")):
        with pytest.raises(cli_contract.CliError, match="Nothing was launched") as refused:
            vms_gpus.check_review(ordered, review, {"gpu": saved_gpu})
        assert refused.value.code == code


def test_the_program_keeps_the_names_of_the_gpus_itself(both):
    """A size is an offer only when its GPU is the one of its name; a scripts' filter finds both kinds of a size by one name."""
    items = document(run("offers", "--kind", "gpu", "--profile", "vms", "--json"))["items"]
    assert {(item["id"], item["gpu"]["identifier"]) for item in items} == {
        ("h200:1", "h200"), ("h200:8", "h200"), ("pro_6000:1", PRO_6000["signed"])}


@pytest.mark.parametrize("destination", ["gpu_h200", None])
def test_another_gpu_behind_the_name_h200_is_no_offer(site, make, destination):  # noqa: F811
    """The site's own H200 size says that a signed boot stage calls its GPU something else."""
    block = site.offers["owner_vm"]["gpu"]
    block["destination"] = destination
    for size in block["sizes"]:
        size["gpu"]["identifier"] = PRO_6000["signed"]
    outcome = make("--gpu", "h200", "--ttl", "2h")
    assert error(outcome)["code"] == "gpu_size_unavailable" and "The site offers no h200:1 for a VM now." in error(outcome)["message"]
    assert site.bodies(VM_REVIEWS) == []


def test_a_gpu_that_this_version_does_not_know_is_no_offer(both, make):  # noqa: F811
    both.offers["gpu_rental_more"][0]["id"] = both.offers["owner_vm"]["gpu_more"][0]["destination"] = "gpu_x100"
    outcome = run("offers", "--kind", "gpu", "--profile", "vms", "--json")
    assert [item["id"] for item in document(outcome)["items"]] == ["h200:1", "h200:8"] * 2
    assert document(outcome)["notes"].count(vms_gpus.UNKNOWN) == 1
    # The site offers it, so only the program can be told as the reason; a name it knows is the site's to offer.
    for refused in (order("pytorch", "--gpu", "x100"), make("--gpu", "x100", "--ttl", "2h")):
        assert refused.exit_code == 9 and error(refused)["code"] == "gpu_size_unavailable"
        assert error(refused)["message"] == f"This version of the program doesn't know the GPU x100. {vms_gpus.UNKNOWN}"
    assert "The site offers no pro_6000:1 for a container now." in error(order("pytorch", "--gpu", "pro_6000"))["message"]
    assert both.bodies(REVIEWS) == both.bodies(VM_REVIEWS) == []


@pytest.mark.parametrize("signed, said", [([PRO_6000["signed"]], PRO_6000["signed"]), (["h200", "x"], "h200 and x"), (None, "no GPU")])
def test_a_verified_machine_with_another_gpu_is_not_the_ordered_one(site, saved, monkeypatch, signed, said):  # noqa: F811
    from chutes.entrypoint import vms_verify

    monkeypatch.setattr(vms_verify, "verify_job", lambda job, **_: {
        "verified": True, "job_id": job, "tee": "tdx", "gpu_count": 1, "gpu_identifiers": signed, "checks": []})
    outcome = order("pytorch", "--gpu", "h200")
    assert outcome.exit_code == 10 and error(outcome)["code"] == "verification_failed"
    assert f"You ordered 1 × NVIDIA H200, and the verified machine's signed reference names {said}." in error(outcome)["message"]


def test_other_limits_and_images_are_said_for_each_gpu(both):
    for block in (*both.offers["gpu_rental_more"], *both.offers["owner_vm"]["gpu_more"]):
        block["limits"] = {**block["limits"], "max_seconds": 43200, "default_seconds": 43200}
    both.offers["gpu_rental_more"][0]["os_templates"] = ["ubuntu-24.04"]
    shown = run("offers", "--kind", "gpu", "--profile", "vms").stdout.splitlines()
    assert ("h200:1 and h200:8: by the hour, for 1 to 24 hours at a time (--ttl; 24 without it): vms run IMAGE or vms vm create "
            "with --gpu h200:1.") in shown
    assert ("pro_6000:1: by the hour, for 1 to 12 hours at a time (--ttl; 12 without it): vms run IMAGE or vms vm create "
            "with --gpu pro_6000:1.") in shown
    assert len([line for line in shown if line.startswith("Images for a container on ")]) == 2
    assert [line for line in shown if line.startswith("Images for a container on pro_6000:1: ") and line.endswith("ubuntu-24.04.")]


def test_an_agent_is_told_the_price_of_the_gpu_it_named(both, monkeypatch):
    monkeypatch.setattr(cli_contract, "interactive", lambda: False)
    size = vms_gpus.choose(vms_gpus.container_offers(both.offers), "pro_6000:1", "container")
    said = vms_gpus.quote(vms_gpus.gpus_at(size["gpu"], size["place"]), size["hourly_usd"], 7200, size["start_seconds"])
    assert said["text"].startswith("1 × NVIDIA RTX PRO 6000: $1.20/hr for 2 hours: $2.40 at most.")
