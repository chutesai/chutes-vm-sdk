"""`chutes volume` against a mocked website: local input is checked before any request, every
answer is validated before anything is printed and printed inert, and refusals print fixed text
for the known codes.
"""

import copy
import uuid

import pytest
from typer.testing import CliRunner

from chutes.entrypoint import volume_broker as broker
from chutes.entrypoint import website_auth as auth
from owner_vm_support import TOKEN, pair
from runtime_statement_support import FakeResponse, fake_session

JOB = "77777777-7777-4777-8777-777777777777"


def _view(name="data-1", *, state="available", zone="us-central1-a", size=20, job=None):
    """The website's view of one volume."""
    return {
        "id": str(uuid.uuid4()),
        "name": name,
        "location": "gcp",
        "zone": zone,
        "size_gb": size,
        "state": state,
        "created_at": "2026-10-21T22:00:00Z",
        "attached": None
        if job is None
        else {"job_id": job, "deployment_id": "dep-1", "name": "my-ubuntu", "state": "running"},
        "actions": ["delete"] if state == "available" else ["detach"] if state == "attached" else [],
    }


class Website:
    def __init__(self):
        self.volumes = {}
        self.requests = []
        self.enabled = True
        self.refusal = None  # (status, code) for the next request
        self.mutate = None  # a callable(answer) changing the next answer

    def add(self, **options):
        volume = _view(**options)
        self.volumes[volume["id"]] = volume
        return volume

    def handle(self, url, body, headers):
        prefix = auth.SITES["vms"] + "/api/compute/cli/volumes/"
        assert url.startswith(prefix), url
        operation = url[len(prefix):]
        assert headers["Authorization"] == "Bearer " + TOKEN
        self.requests.append((operation, copy.deepcopy(body)))
        if self.refusal is not None:
            status, code = self.refusal
            self.refusal = None
            return FakeResponse(
                status, {"detail": "refused"}, {"X-Compute-Problem": code} if code else {}
            )
        if operation == "detach" and self.volumes[body["volume_id"]]["state"] == "attached":
            # Stop detaches; a running container's volume is refused.
            return FakeResponse(409, {"detail": "refused"}, {"X-Compute-Problem": "volume_in_use"})
        answer = getattr(self, "op_" + operation)(body)
        if self.mutate is not None:
            self.mutate(answer)
            self.mutate = None
        return FakeResponse(200, answer)

    def op_create(self, body):
        volume = _view(body["name"], state="creating", zone=body["zone"], size=body["size_gb"])
        self.volumes[volume["id"]] = volume
        return copy.deepcopy(volume)

    def op_list(self, body):
        if not self.enabled:
            return {"enabled": False, "reason": broker.CLOSED, "items": []}
        return {
            "enabled": True,
            "reason": None,
            "items": [copy.deepcopy(item) for item in self.volumes.values()],
        }

    def op_get(self, body):
        return copy.deepcopy(self.volumes[body["volume_id"]])

    def op_detach(self, body):
        # Any volume that is not attached is answered unchanged (releasing until its machine is
        # gone, then available).
        return copy.deepcopy(self.volumes[body["volume_id"]])

    def op_delete(self, body):
        volume = self.volumes[body["volume_id"]]
        volume.update(state="deleting", actions=[])
        return copy.deepcopy(volume)


@pytest.fixture
def website(monkeypatch, tmp_path):
    pair(monkeypatch, tmp_path)
    site = Website()

    class Session(fake_session(None)):
        def post(self, url, json=None, headers=None, **kwargs):
            return site.handle(url, json, headers)

    monkeypatch.setattr(auth.requests, "Session", Session)
    return site


def _run(*arguments, input=None):
    from chutes.cli import app

    return CliRunner().invoke(app, ["volume", *arguments], input=input)


def _profile():
    return ["--profile", "vms"]


# --- create, list, get --------------------------------------------------------------------------


def test_create_sends_the_website_s_body_and_prints_custody_and_where_to_attach(website):
    outcome = _run(
        "create", *_profile(), "--name", "data-1", "--size", "20", "--zone", "us-central1-a",
        "--key", "owner",
    )
    assert outcome.exit_code == 0, outcome.output
    assert website.requests == [
        ("create", {"name": "data-1", "size_gb": 20, "zone": "us-central1-a", "key_holder": "owner"})
    ]
    (volume,) = website.volumes.values()
    lines = outcome.output.splitlines()
    # A view without custody fields: Chutes holds the key.
    assert lines[:5] == [
        f"Volume data-1 ({volume['id']})",
        "  State creating · 20 GiB · Google Cloud zone us-central1-a",
        "  Not attached to a container",
        "  Key (the site's statement): Chutes holds this volume's key (escrow custody).",
        "  Created 2026-10-21T22:00:00Z",
    ]
    assert broker.CUSTODY_LINE in lines and "Chutes holds this volume's key" in broker.CUSTODY_LINE
    assert lines[-1] == (
        "Attach it in the website's Container review: choose an existing volume on a machine in "
        "us-central1-a."
    )


def test_without_key_create_uses_a_chutes_managed_key_where_the_service_is_pinned(website, monkeypatch):
    from chutes.entrypoint import volume_approval as va

    checked = []

    def check_catalog(profile):
        checked.append(profile)
        raise broker.VolumeRefusal("the key service's catalog is checked first", None, "key_vault_catalog")

    monkeypatch.setattr(va, "check_catalog", check_catalog)
    outcome = _run("create", *_profile(), "--name", "data-1", "--size", "20", "--zone", "us-central1-a")
    assert outcome.exit_code == 1 and checked == ["vms"]
    assert "checked first" in outcome.output and website.requests == []


@pytest.mark.parametrize(
    ("option", "value", "text"),
    [
        ("--size", "9", "10-1024 GiB"),
        ("--size", "1025", "10-1024 GiB"),
        ("--zone", "us-central1", "Google Cloud zone"),
        ("--zone", "US-CENTRAL1-A", "Google Cloud zone"),
        ("--name", "Data", "lowercase letters"),
        ("--name", "ab", "3-63 characters"),
        ("--name", "1data", "starting with a letter"),
        ("--name", "x" * 64, "3-63 characters"),
        ("--name", "da\x1bta", "lowercase letters"),
    ],
)
def test_create_refuses_bad_input_before_any_request(website, option, value, text):
    values = {"--name": "data-1", "--size": "20", "--zone": "us-central1-a", option: value}
    arguments = [item for pair_ in values.items() for item in pair_]
    outcome = _run("create", *_profile(), *arguments)
    assert outcome.exit_code == 1, outcome.output
    assert text in outcome.output
    assert website.requests == []


@pytest.mark.parametrize(
    "change",
    [
        lambda answer: answer.update(size_gb=21),
        lambda answer: answer.update(zone="us-east1-b"),
        lambda answer: answer.update(state="deleting"),
    ],
)
def test_create_refuses_an_answer_that_is_not_the_volume_asked_for(website, change):
    website.mutate = change
    outcome = _run(
        "create", *_profile(), "--name", "data-1", "--size", "20", "--zone", "us-central1-a",
        "--key", "owner",
    )
    assert outcome.exit_code == 1
    assert "volumes/create answer is invalid" in outcome.output


def test_list_prints_one_line_per_volume_sorted_by_name(website):
    b = website.add(name="b-vol", state="attached", job=JOB)
    a = website.add(name="a-vol")
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output.splitlines() == [
        f"{a['id']}  a-vol  available  20 GiB  us-central1-a  key: chutes (the site's statement)  "
        "attached: -",
        f"{b['id']}  b-vol  attached  20 GiB  us-central1-a  key: chutes (the site's statement)  "
        f"attached: {JOB}",
    ]
    assert website.requests == [("list", {})]


def test_an_empty_list_says_so_and_volumes_off_prints_the_reason(website):
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 0 and outcome.output == "No volumes.\n"
    website.enabled = False
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 0 and outcome.output == broker.CLOSED + "\n"


@pytest.mark.parametrize(
    "change",
    [
        lambda answer: answer["items"][0].update(location="bare-metal"),
        lambda answer: answer["items"][0].update(state="mounted"),
        lambda answer: answer["items"][0].update(size_gb="20"),
        lambda answer: answer["items"][0].update(size_gb=2048),
        lambda answer: answer["items"][0].update(name="Secret Name"),
        lambda answer: answer["items"][0].update(actions=["resize"]),
        lambda answer: answer["items"][0].update(extra=1),
        lambda answer: answer["items"][0].pop("zone"),
        # A held volume names its container, and only a held one does.
        lambda answer: answer["items"][0].update(state="attached"),
        lambda answer: answer["items"][0].update(
            attached={"job_id": JOB, "deployment_id": None, "name": None, "state": None}
        ),
        lambda answer: answer["items"].append(copy.deepcopy(answer["items"][0])),
        lambda answer: answer.pop("items"),
        lambda answer: answer.update(enabled=False),
        lambda answer: answer.update(enabled="true"),
    ],
)
def test_an_invalid_list_answer_prints_nothing_of_it(website, change):
    website.add(name="secret-name")
    website.mutate = change
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 1
    assert "secret-name" not in outcome.output
    assert "volumes/list answer is invalid" in outcome.output


@pytest.mark.parametrize(
    ("holder", "line", "short"),
    [
        ({"job_id": None, "deployment_id": "dep-1", "name": "my-ubuntu", "state": "starting"},
         "  Attached to my-ubuntu (its job is not created yet)", "my-ubuntu"),
        ({"job_id": None, "deployment_id": None, "name": None, "state": None},
         "  Attached to a container on Google Cloud (its job is not created yet)", "a container"),
        ({"job_id": JOB, "deployment_id": None, "name": None, "state": None},
         f"  Attached to a container on Google Cloud (job {JOB})", JOB),
    ],
    ids=["named-before-its-job", "unknown-before-its-job", "unknown-with-a-job"],
)
@pytest.mark.parametrize("state", ["attached", "releasing"])
def test_a_held_volume_before_its_job_or_of_an_unknown_container_is_shown(
    website, holder, line, short, state
):
    """A volume is attached when its machine is created, before the container's job exists, so
    ``attached.job_id`` is null while it is held; the website names the container by its
    deployment when it knows it, else nothing."""
    volume = website.add(state=state, job=JOB)
    volume["attached"] = dict(holder)
    outcome = _run("get", volume["id"], *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert line in outcome.output.splitlines()
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert outcome.output.strip().endswith(f"attached: {short}")
    if state == "releasing":
        outcome = _run("detach", volume["id"], *_profile())
        assert outcome.exit_code == 0, outcome.output


def test_an_attached_volume_with_a_bad_holder_is_invalid(website):
    volume = website.add(state="attached", job=JOB)
    website.mutate = lambda answer: answer["attached"].update(job_id="not-a-uuid")
    outcome = _run("get", volume["id"], *_profile())
    assert outcome.exit_code == 1 and "invalid" in outcome.output


def test_get_sends_the_canonical_id_and_needs_that_volume_back(website):
    volume = website.add(state="attached", job=JOB)
    spelled = volume["id"].upper().replace("-", "")
    outcome = _run("get", spelled, *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert website.requests == [("get", {"volume_id": volume["id"]})]
    assert f"  Attached to my-ubuntu (job {JOB})" in outcome.output.splitlines()
    other = website.add(name="other")
    website.mutate = lambda answer: answer.update(id=other["id"])
    outcome = _run("get", volume["id"], *_profile())
    assert outcome.exit_code == 1 and "invalid" in outcome.output
    outcome = _run("get", "not-a-uuid", *_profile())
    assert outcome.exit_code == 1 and "A volume id is a UUID." in outcome.output


def test_served_text_is_printed_inert(website):
    volume = website.add(state="attached", job=JOB)
    website.volumes[volume["id"]]["attached"]["name"] = "evil\x1b[31m‮name"
    website.volumes[volume["id"]]["created_at"] = "2026-10-21T22:00:00Z\r"
    outcome = _run("get", volume["id"], *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert "\x1b" not in outcome.output and "‮" not in outcome.output and "\r" not in outcome.output
    assert "\\x1b[31m\\u202ename" in outcome.output


@pytest.mark.parametrize(
    ("status", "code", "text"),
    [
        (409, "volume_name_taken", "You already have a volume with this name."),
        (409, "volume_quota_exceeded", "You have reached your volume limit."),
        (422, "volume_zone_invalid", "Choose a zone where volumes are offered."),
        (503, "volumes_closed", "Volumes are not available right now."),
        # The API's create refusals the website relays by code.
        (409, "custody_mode_conflict", "Your account uses sealed custody, and a volume's key is "
         "held by Chutes, so volumes are not available to it."),
        (422, "container_volume_zone_ambiguous", "This zone cannot take a volume right now. "
         "Choose another zone."),
        (429, "container_volume_provider_capacity_exceeded", "Chutes has no room for another "
         "volume in this region right now. Try a smaller volume, another zone or later."),
    ],
)
def test_create_refusals_print_their_fixed_text(website, status, code, text):
    website.refusal = (status, code)
    outcome = _run(
        "create", *_profile(), "--name", "data-1", "--size", "20", "--zone", "us-central1-a",
        "--key", "owner",
    )
    # Conflict, usage, platform; the provider's capacity refusal is "no capacity" (9).
    assert outcome.exit_code == {409: 6, 422: 2, 503: 12, 429: 9}[status]
    assert outcome.output.strip() == text


# --- detach, delete ----------------------------------------------------------------------------


def test_detach_of_a_running_container_s_volume_says_stop_it_first(website):
    volume = website.add(state="attached", job=JOB)
    outcome = _run("detach", volume["id"], *_profile())
    assert outcome.exit_code == 6
    assert outcome.output.strip() == (
        "This volume is attached to a running container. Stop that container first (HTTP 409)."
    )
    # Stop releases it: releasing until the machine is gone, then available.
    volume.update(state="releasing", actions=[])
    outcome = _run("detach", volume["id"], *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert "  State releasing · 20 GiB · Google Cloud zone us-central1-a" in outcome.output
    volume.update(state="available", attached=None, actions=["delete"])
    outcome = _run("detach", volume["id"], *_profile())
    assert outcome.exit_code == 0, outcome.output
    assert "  Not attached to a container" in outcome.output.splitlines()
    assert website.requests == [("detach", {"volume_id": volume["id"]})] * 3


def test_a_detach_answer_that_is_not_released_is_invalid(website):
    volume = website.add(state="releasing", job=JOB)
    website.mutate = lambda answer: answer.update(
        state="attached", attached={"job_id": JOB, "deployment_id": None, "name": None,
                                    "state": None}, actions=["detach"]
    )
    outcome = _run("detach", volume["id"], *_profile())
    assert outcome.exit_code == 1 and "invalid" in outcome.output


def test_delete_asks_for_the_name_and_a_wrong_name_deletes_nothing(website):
    volume = website.add(name="keep-me")
    outcome = _run("delete", volume["id"], *_profile(), input="other\n")
    assert outcome.exit_code == 1
    assert "nothing was deleted" in outcome.output
    assert website.requests == [("get", {"volume_id": volume["id"]})]
    outcome = _run("delete", volume["id"], *_profile(), input="keep-me\n")
    assert outcome.exit_code == 0, outcome.output
    assert website.requests[-1] == ("delete", {"volume_id": volume["id"]})
    assert "erases the volume's key and its disk" in outcome.output


def test_delete_yes_skips_the_question_and_an_attached_volume_is_refused(website):
    volume = website.add(state="attached", job=JOB)
    website.refusal = (409, "volume_in_use")
    outcome = _run("delete", volume["id"], *_profile(), "--yes")
    assert outcome.exit_code == 6 and "Stop that container first" in outcome.output
    assert website.requests == [("delete", {"volume_id": volume["id"]})]
    website.volumes[volume["id"]].update(state="available", attached=None, actions=["delete"])
    outcome = _run("delete", volume["id"], *_profile(), "--yes")
    assert outcome.exit_code == 0, outcome.output
    assert "  State deleting" in outcome.output


def test_a_delete_answer_that_is_not_deleting_is_invalid(website):
    volume = website.add()
    website.mutate = lambda answer: answer.update(state="available")
    outcome = _run("delete", volume["id"], *_profile(), "--yes")
    assert outcome.exit_code == 1 and "invalid" in outcome.output


def test_an_unknown_refusal_names_its_status_and_code(website):
    website.refusal = (500, "weird_code")
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 12
    assert outcome.output.strip() == (
        "CLI volumes/list refused (HTTP 500, weird_code). Sign in again if the session ended."
    )
    website.refusal = (404, "volume_not_found")
    outcome = _run("get", str(uuid.uuid4()), *_profile())
    assert outcome.output.strip() == "This volume was not found for your account (HTTP 404)."


def test_an_unpaired_cli_is_refused_before_any_request(monkeypatch, tmp_path):
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(tmp_path / "empty-profiles"))
    calls = []
    monkeypatch.setattr(
        auth.requests, "Session", fake_session(lambda url, body: calls.append(url))
    )
    outcome = _run("list", *_profile())
    assert outcome.exit_code == 3 and calls == []


def test_an_unknown_profile_is_refused(website):
    outcome = _run("list", "--profile", "prod")
    assert outcome.exit_code == 2 and "Unknown profile" in outcome.output
    assert website.requests == []


# --- the transport -----------------------------------------------------------------------------


def test_the_volume_paths_are_exactly_these_operations():
    # Owner-held keys add key_check and awaiting; Chutes-managed keys add approve and ssh_keys.
    assert broker.PATHS == (
        "volumes/create", "volumes/list", "volumes/get", "volumes/detach", "volumes/delete",
        "volumes/key_check", "volumes/awaiting", "volumes/approve", "volumes/ssh_keys",
    )
    for path in ("volumes/attach", "volumes/resize"):
        with pytest.raises(ValueError, match="Unsupported website CLI operation"):
            auth._request("vms", path, {})
    for operation in ("attach", "resize"):
        with pytest.raises(ValueError, match="Unsupported volume operation"):
            auth.volume_request("vms", operation, {})


def test_the_cli_has_volume_and_chutefs_volumes_but_no_volumes():
    from chutes.cli import app

    runner = CliRunner()
    volume_help = runner.invoke(app, ["volume", "--help"])
    assert volume_help.exit_code == 0
    for command in ("create", "list", "get", "detach", "delete"):
        assert command in volume_help.output
    # Attach is browser-only: a volume is chosen in the website's Container review.
    assert runner.invoke(app, ["volume", "attach", "--help"]).exit_code == 2
    chutefs = runner.invoke(app, ["chutefs-volumes", "--help"])
    assert chutefs.exit_code == 0 and "create-private" in chutefs.output
    assert runner.invoke(app, ["volumes", "--help"]).exit_code == 2
    help_text = runner.invoke(app, ["--help"]).output
    assert "chutefs-volumes" in help_text and "volume " in help_text


def test_the_rules_are_the_website_s():
    """The local name and size rules equal the website's."""
    assert broker.NAME.pattern == "[a-z][a-z0-9-]{2,62}"
    assert (broker.MIN_SIZE_GB, broker.MAX_SIZE_GB) == (10, 1024)
