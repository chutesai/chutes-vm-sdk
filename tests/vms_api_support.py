"""A mock of vms.chutes.ai's public API (``/api/v1``), built from its OpenAPI document
(``fixtures/vms-api-v1-openapi.json``, the live document): every request the client sends must be
an operation of the document, carry the credential its security names and, for a JSON body, the
schema's required fields and no others; refusals use the document's ``Error`` schema with the code
also in ``X-Compute-Problem``. The answers are the site's handlers' shapes, from small in-memory
state a test arranges.

A hotkey's request (btauth/1) is checked as the site checks one: the receiver, the signature over
the method, the target and the body exactly as received, and a single-use nonce; ``gamma`` names
the hotkey this mock admits (its address -> whether its account is gamma-only)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import requests

OPENAPI = json.loads((Path(__file__).parent / "fixtures" / "vms-api-v1-openapi.json").read_text())
ORIGIN = "https://vms.chutes.ai"
USER = "0b6f2a0e-6f3b-4a51-9a7d-2f3c4e5d6a7b"
USERNAME = "agent-test"
KEY_ID = "0123456789abcdef"
KEY = f"cvk_{KEY_ID}_" + "A" * 43
OTHER_KEY = "cvk_fedcba9876543210_" + "B" * 43
POLICY = "4e4dd2b63be921672dd0b512b77bf359d0721b5ffa4565882f142f21fc33bf09"
TDX_POLICY = "4812f0567e4373eebc968dd0a7f1650cf895fd17374f8f7903c6e86a7b5a4f6f"
IMAGE_ID = "cf97175f-48c3-5b0d-bcd0-7f2f964661ea"
# Throwaway development seeds (the golden vectors' own): no wallet, no funds.
VECTORS = json.loads((Path(__file__).parent / "fixtures" / "btauth1-vectors.json").read_text())
GAMMA_SEED = VECTORS["sender_seed"]
GAMMA_HOTKEY = VECTORS["sender_ss58"]
RECEIVER = VECTORS["receiver_ss58"]
OTHER_RECEIVER = VECTORS["other_receiver_ss58"]
GAMMA_HEADERS = ("X-Bittensor-Version", "X-Bittensor-Hotkey", "X-Bittensor-Receiver",
                 "X-Bittensor-Nonce", "X-Bittensor-Signature")
# api.chutes.ai's gamma service hotkey the site names for the whoami (a throwaway address here).
WHOAMI_RECEIVER = "5CS3g6nVJM6ouns8n9buN9CzFf2C1YDHVcVGRcxoirKs2xbV"
WHOAMI_HEADERS = ("X-Gamma-Whoami-Receiver", "X-Gamma-Whoami-Nonce", "X-Gamma-Whoami-Signature")


def gamma_keyfile(directory, wallet="ci-wallet", hotkey="ci-hotkey", *, seed=GAMMA_SEED, address=GAMMA_HOTKEY,
                  **extra):
    """A btcli-shaped hotkey file from the throwaway seed under the wallets ``directory`` (``extra``
    adds fields; a None value leaves its field out)."""
    path = directory / wallet / "hotkeys" / hotkey
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"accountId": "0x00", "publicKey": "0x00", "secretSeed": seed, "ss58Address": address, **extra}
    path.write_text(json.dumps({k: v for k, v in document.items() if v is not None}))
    return path


def btauth_payload(method, target, body, nonce, hotkey, receiver):
    """The btauth/1 payload, written out here independently of the client's own."""
    return "\n".join(["btauth/1", "sr25519", method.upper(), target, hashlib.sha256(body).hexdigest(),
                      str(nonce), hotkey, receiver]).encode()
GCP_TERMINAL = {"retired", "cancelled", "refused"}


def _operations(document=OPENAPI):
    table = []
    for path, item in document["paths"].items():
        pattern = re.compile("^" + re.sub(r"\{[^/]+\}", r"([^/]+)", path) + "$")
        names = re.findall(r"\{([^/]+)\}", path)
        for method, operation in item.items():
            table.append((method.upper(), path, pattern, names, operation))
    return table


OPERATIONS = _operations()


def _schema(reference, document=OPENAPI):
    if "$ref" in reference:
        return document["components"]["schemas"][reference["$ref"].rsplit("/", 1)[1]]
    return reference


def check_body(operation, body, document=OPENAPI):
    """The request body against the operation's JSON schema: required fields, and no others where
    the schema closes it. An operation that takes no body gets none."""
    content = (operation.get("requestBody") or {}).get("content") or {}
    if "application/json" not in content:
        assert body is None, f"{operation['operationId']} takes no body: {body}"
        return
    schema = _schema(content["application/json"]["schema"], document)
    if schema.get("type") != "object" or "properties" not in schema:
        return
    assert isinstance(body, dict), f"{operation['operationId']}: the body is not a JSON object"
    missing = set(schema.get("required") or ()) - set(body)
    assert not missing, f"{operation['operationId']}: missing {sorted(missing)}"
    if schema.get("additionalProperties") is False:
        extra = set(body) - set(schema["properties"])
        assert not extra, f"{operation['operationId']}: fields the API refuses {sorted(extra)}"


class Response:
    """A ``requests`` response the client reads (status, headers, streamed body)."""

    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        self._raw = b"" if body is None else json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_content(self, size):
        yield self._raw

    def close(self):
        pass


class Refusal(Exception):
    def __init__(self, status, code, message="refused", headers=None, details=None):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.headers, self.details = headers or {}, details


def bm_container(job_id, name, *, state="pending", chute_id=None, tee="tdx"):
    return {
        "id": job_id, "name": name, "kind": "container", "runtime": "job",
        "chute_id": chute_id or str(uuid.uuid5(uuid.UUID(job_id), "chute")), "method": "container",
        "artifact_id": None, "image_id": IMAGE_ID, "tee_type": tee, "state": state,
        "desired_state": "running", "vcpus": 2, "memory_mib": 2048, "scratch_gb": 10,
        "provider": None, "created_at": "2026-12-13T08:00:00", "launch_generation": 0,
        "failure_code": None, "server_id": None, "ssh": True,
        "ports": [{"name": "ssh", "port": 2202, "default": False, "proto": "tcp", "target_port": None}],
        "actions": ["stop"],
        "definition": {"chute_id": chute_id, "state": "present", "deletable": False, "endpoint": None,
                       "erasing": False, "pinned": False},
    }


def gcp_container(fleet_id, review_id, job_id, name, offer, *, state="queued"):
    return {
        "id": fleet_id, "runtime": "gcp", "provider": "gcp", "kind": "container", "name": name,
        "operation_id": review_id, "state": state, "desired_state": "running", "message": None,
        "failure_code": None, "end_reason": None, "created_at": 1797062562.0, "updated_at": 1797062562.0,
        "tee_type": offer["tee_type"], "vcpus": offer["vcpus"], "memory_mib": offer["memory_mib"],
        "scratch_gb": 10, "offer": copy.deepcopy(offer),
        "job": {"id": job_id, "chute_id": str(uuid.uuid5(uuid.UUID(job_id), "chute")), "method": "container",
                "state": "created", "status": "pending", "finished_at": None, "server_id": None,
                "delete_state": None},
        "machine": {"state": "creating"}, "persistence": {"mode": "scratch", "saved": False, "message": ""},
        "connect": None, "actions": ["stop"],
    }


def offers():
    """The bare-metal catalog (``/offers``), in the live shape."""
    return {
        "configured": True, "available": True, "reason": None,
        "pricing": {"currency": "USD", "amount": 0, "label": "Metered per minute"},
        "pool": {"capacity": None, "tee_types": ["sev-snp", "tdx"], "snp_families": ["genoa"],
                 "tdx_families": [{"family": "sgp", "location": "Singapore (Asia)"}],
                 "pending_timeout_seconds": 2700},
        "kinds": [], "templates": [], "artifacts": [], "artifact_notices": [], "images": [],
        "os_templates": [
            {"id": "ubuntu-24-04", "name": "Ubuntu 24.04", "reference": "docker.io/library/ubuntu:24.04",
             "pinned_reference": "docker.io/library/ubuntu@sha256:" + "a2" * 32, "command": ["sleep", "infinity"],
             "destinations": {"bare_metal": {"supported": True, "ready": True, "label": "Tested"},
                              "gcp": {"supported": True, "ready": True, "label": "Tested"}},
             "available": True, "reason": None},
            {"id": "debian-13", "name": "Debian 13", "reference": "docker.io/library/debian:13",
             "pinned_reference": "docker.io/library/debian@sha256:" + "15" * 32, "command": ["sleep", "infinity"],
             "destinations": {"bare_metal": {"supported": False, "ready": False, "label": None},
                              "gcp": {"supported": True, "ready": True, "label": "Tested"}},
             "available": True, "reason": None},
        ],
        "container_root": True, "container_root_destinations": ["gcp", "bare_metal"],
        "owner_vm": {
            "enabled": True, "seed": {"name": "Ubuntu 26.04", "os": "ubuntu-26.04"},
            "os_volume_gb": {"min": 20, "max": 512, "default": 64},
            "destinations": {
                "bare_metal": {"available": True, "reason": None, "sizes": [
                    {"id": "a7926ccf-36c7-4008-ad4b-c832597d5a57:4:16384",
                     "artifact_id": "a7926ccf-36c7-4008-ad4b-c832597d5a57", "family": None, "tee_type": "tdx",
                     "vcpus": 4, "memory_mib": 16384, "release": "s0-2604.1", "os": "ubuntu-26.04",
                     "available": True, "reason": None, "data_volumes": False},
                ]},
                "gcp": {"available": False, "reason": "Closed for this test.", "sizes": []},
            },
        },
    }


def cloud_offer(offer_id="vms-gcp-snp-4-vms13", tee="sev-snp", zone="us-central1-a", machine="n2d-standard-4",
                vcpus=4, memory=16384, policy=POLICY):
    return {"id": offer_id, "name": "Deploy machine", "tee_type": tee, "zone": zone, "machine_type": machine,
            "vcpus": vcpus, "memory_mib": memory, "image_version": "1.14.0+vms13", "policy_sha256": policy,
            "boot_disk_gb": 82}


def traditional_cloud():
    offers_ = [
        cloud_offer(),
        cloud_offer("vms-gcp-tdx-4-vms13", "tdx", machine="c3-standard-4", policy=TDX_POLICY),
        cloud_offer("vms-gcp-snp-4-vms13-euw4a", "sev-snp", zone="europe-west4-a"),
    ]
    return {"enabled": True, "reason": None, "blockers": [], "offers": offers_, "volume_offers": offers_[:1],
            "pricing": {"currency": "USD", "amount": 0, "label": "Metered per minute"}}


def pricing():
    families = {"c3": {"vcpu_hour": 0.0380482, "memory_gib_hour": 0.0043935},
                "n2d": {"vcpu_hour": 0.0302522, "memory_gib_hour": 0.0040546}}
    return {
        "currency": "USD", "region": "us-central1", "as_of": "2026-12-07", "source": "List price",
        "hours_per_month": 730, "families": families, "disk": {"pd-balanced": {"gib_month": 0.1}},
        "regions": [
            {"region": "us-central1", "families": families, "disk": {"pd-balanced": {"gib_month": 0.1}}},
            {"region": "europe-west4", "families": {"n2d": {"vcpu_hour": 0.0330282, "memory_gib_hour": 0.0044266}},
             "disk": {"pd-balanced": {"gib_month": 0.11}}},
        ],
        "external_ip_hour": 0.005,
        "bare_metal": {"factor": 0.5, "families": {"tdx": {"vcpu_hour": 0.0190241, "memory_gib_hour": 0.00219675},
                                                   "sev-snp": {"vcpu_hour": 0.0151261, "memory_gib_hour": 0.0020273}},
                       "disk_gib_month": 0.025},
        "boot_disk_gb": {"container": 82, "owner_vm": 18},
    }


GPU_IMAGE_ID = "00000000-0000-4000-8000-0000000000b1"
GPU_STAGE = "5e000000-0000-4000-8000-0000000000a%d"
FREE = {1: {"state": "free", "available": True, "free": 3, "until": None, "text": "3 GPUs free now."},
        8: {"state": "free", "available": True, "free": None, "until": None, "text": "Free now."}}
GPU_LIMITS = {"min_seconds": 3600, "max_seconds": 86400, "default_seconds": 86400, "start_seconds": 1500,
              "start_max_seconds": 12600, "start_limit_seconds": 18000, "early_end_wait_seconds": 3600}
START_SECONDS = {1: 300, 8: 1500}


def gpu_price(count, hour=3.95):
    return {"currency": "USD", "hourly": round(hour * count, 2), "per_gpu_hour": hour,
            "full_day": round(24 * hour * count, 2), "label": f"${hour * count:.2f}/hr"}


def gpu_model(count):
    return {"count": count, "model": "NVIDIA H200", "vram_gb": 141}


# A GPU beside the H200, one in a rental (``FakeSite.offer_another``): its price, and its name in a signed boot stage.
PRO_6000 = {"id": "gpu_pro_6000", "hour": 1.2, "signed": "rtxpro6000", "model": {"count": 1, "model": "NVIDIA RTX PRO 6000", "vram_gb": 96}}


def another_gpu():
    """``gpu_rental_more`` and ``owner_vm.gpu_more``, in the site's shape: a block each, as the H200's."""
    containers, vms = gpu_rental(), owner_vm_gpu()
    said = {"price": gpu_price(1, PRO_6000["hour"]), "balance_needed": 6.2}
    [one, _], [vm, _] = containers["sizes"], vms["sizes"]
    one.update(said, id=PRO_6000["id"], label="1x NVIDIA RTX PRO 6000", gpu=dict(PRO_6000["model"]),
               machine={"vcpus": 12, "memory_gib": 89, "cache_gib": 100}, disk_gb={"min": 10, "max": 90, "default": 90})
    vm.update(said, model=dict(PRO_6000["model"]), gpu={"identifier": PRO_6000["signed"], "count": 1}, memory_mib=114688)
    containers.update(id=PRO_6000["id"], label="NVIDIA RTX PRO 6000", sizes=[one])
    vms.update(destination=PRO_6000["id"], label="NVIDIA RTX PRO 6000", sizes=[vm])
    return [containers], [vms]


# Invented, like the sentences: a test's own amounts and hours.
START_CHARGES = {("container", 1): 1.0, ("container", 8): 10.0, ("vm", 1): 2.0, ("vm", 8): 12.0}
BACK_HOURS = 4


def start_charge(count, workload):
    """What a start costs, in the site's shape (``start_charge`` of a size, a review or a VM)."""
    amount = START_CHARGES[workload, count]
    return {
        "amount": amount, "back_hours": BACK_HOURS,
        "lines": [f"A start costs ${amount:.2f}.", f"You get it back after {BACK_HOURS} paid hours.", "The site's third sentence."],
    }


def paid_start(count, workload, **changes):
    """The same of a rental, with what became of it."""
    offer = start_charge(count, workload)
    return {
        **{name: offer[name] for name in ("amount", "back_hours")}, "outcome": "open", "returned": False, "returned_at": None,
        "back_at": None, "back_in_time": False, "has_machine": False, "text": None, **changes,
    }


def gpu_rental():
    """The catalog's sizes with GPUs for a container (``/offers``: ``gpu_rental``), in the site's shape."""
    machines = {1: {"vcpus": 12, "memory_gib": 200, "cache_gib": 192}, 8: {"vcpus": 116, "memory_gib": 1684, "cache_gib": 1536}}
    return {
        "id": "gpu_h200", "label": "NVIDIA H200", "available": True, "reason": None, "images_partial": False,
        "images": [{"id": GPU_IMAGE_ID, "name": "ready", "tag": "1", "status": "built and pushed", "compute_type": "gpu",
                    "public": True, "ready_made": True, "title": "Ubuntu with PyTorch and CUDA"}],
        "os_templates": ["ubuntu-24-04"], "supports": {"container": True, "vm": False, "root": True},
        "limits": {**GPU_LIMITS, "account_gpus": 8},
        "sizes": [
            {"id": "gpu_h200", "gpu_count": count, "whole_machine": count == 8, "label": f"{count}x NVIDIA H200",
             "tee_type": "tdx", "provider": "bare-metal", "gpu": gpu_model(count), "price": gpu_price(count),
             "start_seconds": START_SECONDS[count], "machine": machines[count],
             "disk_gb": {"min": 10, "max": 100 if count == 1 else 400, "default": 100 if count == 1 else 400},
             "balance_needed": round(3.95 * count + 5, 2), "availability": dict(FREE[count])}
            for count in (1, 8)
        ],
    }


def owner_vm_gpu():
    """The catalog's sizes with GPUs for an owner VM (``owner_vm.gpu``), in the site's shape."""
    shapes = {1: (14, 229376), 8: (120, 1835008)}
    return {
        "destination": "gpu_h200", "label": "NVIDIA H200", "account_gpus": 8, "limits": dict(GPU_LIMITS),
        "format_seconds_per_gb": 1, "disk_day_per_100_gb": 0.08,
        "sizes": [
            {"id": f"{GPU_STAGE % count}:{shapes[count][0]}:{shapes[count][1]}", "artifact_id": GPU_STAGE % count,
             "family": None, "tee_type": "tdx", "vcpus": shapes[count][0], "memory_mib": shapes[count][1],
             "release": "s0-2604.1", "os": "ubuntu-26.04", "available": True, "reason": None, "data_volumes": False,
             "gpu": {"identifier": "h200", "count": count}, "model": gpu_model(count), "price": gpu_price(count),
             "balance_needed": round(3.95 * count + 5, 2), "availability": dict(FREE[count]),
             "start_seconds": START_SECONDS[count], "disk_gb": {"min": 20, "max": 600, "default": 100},
             "disk_keep_hours": 24}
            for count in (1, 8)
        ],
    }


def container_rental(count, seconds, *, running=False, **changes):
    """A container's ``rental`` facts, in the site's shape."""
    return {
        "launched_at": "2026-12-25T13:46:40Z", "running_at": "2026-12-25T13:50:00Z" if running else None, "seconds": seconds,
        "ends_at": "2026-12-25T16:50:00Z", "ends_at_estimated": not running,
        "latest_end": "2026-12-26T13:50:00Z" if running else None, "start_seconds": START_SECONDS[count],
        "start_max_seconds": 12600, "early_end_wait_seconds": 3600, "ready_image": True, "machine_unreachable": False,
        "low_balance": False, "hourly": gpu_price(count)["hourly"], "per_gpu_hour": 3.95, "end_reason": None,
        "message": None, **changes,
    }


def vm_rental(count, disk_gb, phase, *, erased_at=None, **run):
    """A VM's ``rental``, in the site's shape: its next start's price, its disk and its last run."""
    return {
        "gpu": gpu_model(count), "price": gpu_price(count), "limits": dict(GPU_LIMITS),
        "balance_needed": round(3.95 * count + 5, 2),
        "disk": {"size_gb": disk_gb, "keep_hours": 24, "erased_at": erased_at, "day": 0.1},
        "run": {
            "phase": phase, "launched_at": "2026-12-25T13:46:41Z", "charged_from": None, "charged_now": False,
            "ended_at": None, "seconds": 7200, "ends_at": "2026-12-25T16:13:21Z", "ends_at_estimated": True,
            "latest_end": None, "wait_until": "2026-12-25T14:46:41Z", "free_until": None, "new_disk": True,
            "start_seconds": START_SECONDS[count], "format_seconds": disk_gb, "hourly": gpu_price(count)["hourly"],
            "per_gpu_hour": 3.95, "low_balance": False, "end_reason": None, "message": None, **run,
        },
    }


def _options(body):
    """A launch's ``ttl_seconds`` and ``labels`` as the resource views carry them."""
    body = body or {}
    options = {"labels": dict(body.get("labels") or {})}
    if body.get("ttl_seconds") is not None:
        options["ttl"] = {"seconds": body["ttl_seconds"], "set_at": "2026-12-13T10:00:00Z",
                          "expires_at": "2026-12-13T12:00:00Z", "phase": "scheduled"}
    return options


def _labelled(item, params):
    """``?label=k=v`` / ``?label=k`` (repeatable): all must match."""
    selectors = params.get("label") or []
    selectors = [selectors] if isinstance(selectors, str) else selectors
    labels = item.get("labels") or {}
    for selector in selectors:
        key, separator, value = selector.partition("=")
        if key not in labels or (separator and labels[key] != value):
            return False
    return True


def with_launch_options(document):
    """The document with the optional launch fields: ``ttl_seconds`` and ``labels`` on the
    two launch routes, ``label`` filters on the three lists and ``budget_usd`` on device login."""
    document = copy.deepcopy(document)
    schemas = document["components"]["schemas"]
    schemas["LaunchOptions"] = {
        "type": "object", "additionalProperties": False, "title": "LaunchOptions",
        "properties": {"ttl_seconds": {"anyOf": [{"type": "integer", "minimum": 60, "maximum": 7776000}, {"type": "null"}]},
                       "labels": {"anyOf": [{"type": "object"}, {"type": "null"}]}},
    }
    for path in ("/api/v1/containers/reviews/{review_id}/launch", "/api/v1/vms/reviews/{review_id}/launch"):
        document["paths"][path]["post"]["requestBody"] = {
            "content": {"application/json": {"schema": {"anyOf": [{"$ref": "#/components/schemas/LaunchOptions"},
                                                                   {"type": "null"}]}}}}
    for path in ("/api/v1/containers", "/api/v1/traditional-cloud/containers", "/api/v1/vms"):
        document["paths"][path]["get"].setdefault("parameters", []).append(
            {"name": "label", "in": "query", "required": False, "schema": {"type": "array", "items": {"type": "string"}}})
    schemas["DeviceInput"]["properties"]["budget_usd"] = {"anyOf": [{"type": "number"}, {"type": "null"}]}
    return document


def with_gpus(document):
    """The document of a site that offers GPUs: ``gpu_count`` on both reviews, ``compute_type`` on an
    import, how long a VM's Start lasts, and a TTL that can be moved."""
    document = with_launch_options(document)
    schemas = document["components"]["schemas"]
    schemas["Configuration"]["properties"]["gpu_count"] = {"anyOf": [{"type": "integer", "enum": [1, 8]}, {"type": "null"}]}
    schemas["Configuration"]["properties"]["destination"] = {
        "anyOf": [{"type": "string", "enum": ["gpu_tdx", "gpu_h200"]}, {"type": "null"}]}
    schemas["ReviewInput"]["properties"]["gpu_count"] = {"anyOf": [{"type": "integer", "enum": [1, 8]}, {"type": "null"}]}
    schemas["ImageImport"]["properties"]["compute_type"] = {"type": "string", "enum": ["cpu", "gpu"], "default": "cpu"}
    seconds = {"anyOf": [{"type": "integer"}, {"type": "null"}]}
    schemas["StartOptions"] = {"type": "object", "additionalProperties": False, "properties": {"ttl_seconds": seconds}}
    schemas["TtlInput"] = {"type": "object", "additionalProperties": False, "required": ["ttl_seconds"],
                           "properties": {"ttl_seconds": {"type": "integer"}}}
    paths = document["paths"]
    paths["/api/v1/vms/{vm_id}/{action}"]["post"]["requestBody"] = {
        "content": {"application/json": {"schema": {"anyOf": [{"$ref": "#/components/schemas/StartOptions"}, {"type": "null"}]}}}}
    for path, name in (("/api/v1/containers/{resource_id}/ttl", "container"), ("/api/v1/vms/{resource_id}/ttl", "vm"),
                       ("/api/v1/traditional-cloud/containers/{resource_id}/ttl", "traditional_cloud")):
        paths[path] = {"put": {
            "operationId": f"{name}_ttl_set_api_v1_{name}", "x-scope": "compute", "security": [{"apiKey": []}],
            "requestBody": {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/TtlInput"}}}}}}
    return document


class ApiV1:
    """The vms API's state and handlers. ``answers`` is a queue of ``(method, path_template,
    Refusal)`` answered before the handler (``path_template`` as the document names it, or None
    for any)."""

    def __init__(self, user=USER, keys=(KEY,), gamma=None):
        self.user, self.keys = user, set(keys)
        # Hotkeys this site admits, its receiver, the nonces it has seen, each signed request as
        # received (method, target, body bytes, nonce) and each whoami (receiver, nonce).
        self.gamma = dict(gamma or {})
        self.receiver = RECEIVER
        self.whoami_receiver = WHOAMI_RECEIVER
        self.nonces = set()
        self.signed = []
        self.whoamis = []
        self.scopes = {KEY: ["compute"]}
        self.requests = []  # (method, path template, body, headers)
        self.params = []
        self.document = copy.deepcopy(OPENAPI)
        self.answers = []
        self.idempotency = {}  # key -> (fingerprint, status, body)
        self.offers, self.cloud, self.pricing = offers(), traditional_cloud(), pricing()
        self.usage: list = []
        self.reviews, self.containers, self.gcp = {}, {}, {}
        self.definitions = {}
        self.images = []
        self.ssh_keys = []
        self.endpoints = {}
        self.vm_reviews, self.vms = {}, {}
        self.reads_until_running = 1
        self.reads = {}
        self.definition_busy = 0
        self.device = None
        self.revoked = set()
        self.broker = None  # (method, path, body, headers) -> Response for /connect, /trust..., /cli/...
        self.balance = 19.13
        self.operations = OPERATIONS
        # A plain container on GPUs; an encrypted image's review names a trust file's mode.
        self.gpu_trust_mode = "catalog-manifest"
        # Whether a start of rented GPUs costs something (``charge_starts``).
        self.starts_charged = False
        # Where GPUs are, by place: USD per GPU and hour (``name_places``). None: a site that says nothing of places.
        self.places = None

    def offer_gpus(self):
        """This account may order GPUs: the catalog lists them and the document takes them."""
        self.document = with_gpus(self.document)
        self.operations = _operations(self.document)
        self.offers["gpu_rental"], self.offers["owner_vm"]["gpu"] = gpu_rental(), owner_vm_gpu()
        return self

    def offer_another(self):
        """And a second GPU, which an order names by its ``destination``."""
        self.offers["gpu_rental_more"], self.offers["owner_vm"]["gpu_more"] = another_gpu()
        schemas, ids = self.document["components"]["schemas"], ["gpu_h200", PRO_6000["id"]]
        schemas["Configuration"]["properties"]["destination"]["anyOf"][0]["enum"] = ["gpu_tdx", *ids]
        schemas["ReviewInput"]["properties"]["destination"] = {"anyOf": [{"type": "string", "enum": ids}, {"type": "null"}]}
        self.operations = _operations(self.document)
        return self

    def charge_starts(self):
        """From now on each start of rented GPUs costs something, and nobody has to wait after an early stop."""
        self.starts_charged = True
        containers, vms = self.offers["gpu_rental"], self.offers["owner_vm"]["gpu"]
        for block in (containers, vms):
            block["limits"]["early_end_wait_seconds"] = 0
        for size in containers["sizes"]:
            count = size["gpu_count"]
            size["start_charge"] = {workload: start_charge(count, workload) for workload in ("container", "vm")}
            size["balance_needed"] = round(5 + gpu_price(count)["hourly"] + size["start_charge"]["container"]["amount"], 2)
        for size in vms["sizes"]:
            size["start_charge"] = start_charge(size["gpu"]["count"], "vm")
            size["balance_needed"] = round(5 + size["price"]["hourly"] + size["start_charge"]["amount"], 2)
        self.document["components"]["schemas"]["StartOptions"]["properties"]["start_charge_usd"] = {
            "anyOf": [{"type": "number"}, {"type": "null"}]}
        self.operations = _operations(self.document)
        return self

    def name_places(self, **hours):
        """From now on GPUs are rented at these places, each at its price per GPU and hour: the catalog has a row for each, the
        cheapest first. Reviews take a place, and a Start the price that was shown. Without any: a site that knows of places and
        has no names for them yet."""
        self.places = dict(hours)
        schemas, name = self.document["components"]["schemas"], {"anyOf": [{"type": "string"}, {"type": "null"}]}
        schemas["Configuration"]["properties"]["gpu_place"] = schemas["ReviewInput"]["properties"]["gpu_place"] = name
        schemas["StartOptions"]["properties"]["hourly_usd"] = {"anyOf": [{"type": "number"}, {"type": "null"}]}
        self.operations = _operations(self.document)
        for block in (self.offers["gpu_rental"], self.offers["owner_vm"]["gpu"]):
            rows = {self._count(row): row for row in block["sizes"]}
            block["sizes"] = [
                {**copy.deepcopy(row), "place": self.place(name), "price": gpu_price(count, hour), "available": True,
                 "balance_needed": round(5 + hour * count, 2), "availability": dict(FREE[count])}
                for count, row in rows.items()
                for name, hour in sorted((hours or {None: 3.95}).items(), key=lambda item: item[1])
            ]
        return self

    @staticmethod
    def place(name):
        return name and {"id": name, "label": name.replace("_", " ").capitalize()}

    @staticmethod
    def _count(row):
        return row["gpu_count"] if "gpu_count" in row else row["gpu"]["count"]

    def row(self, workload, count, place):
        """The catalog's row of a size at a place."""
        block = self.offers["gpu_rental"] if workload == "container" else self.offers["owner_vm"]["gpu"]
        return next(row for row in block["sizes"] if self._count(row) == count and row["place"] == self.place(place))

    def _ordered_at(self, workload, count, name):
        """The row that a review is for: at the place it names, else the cheapest, and of several of those one that is free."""
        block = self.offers["gpu_rental"] if workload == "container" else self.offers["owner_vm"]["gpu"]
        rows = [row for row in block["sizes"] if self._count(row) == count]
        if name is not None:
            rows = [row for row in rows if (row["place"] or {}).get("id") == name]
            if not rows:
                raise Refusal(409, "gpu_place_unknown", "This number of GPUs isn't rented at that place.")
        least = min(row["price"]["hourly"] for row in rows)
        rows = [row for row in rows if row["price"]["hourly"] == least]
        row = next((row for row in rows if row["availability"]["available"]), rows[0])
        if not row["availability"]["available"]:
            raise Refusal(409, "gpu_machine_taken", row["availability"]["text"])
        return row

    def _hold(self, workload, count, place, price):
        """A launch holds the place and the price of its review."""
        row = self._ordered_at(workload, count, (place or {}).get("id"))
        if row["price"]["hourly"] != price["hourly"]:
            raise Refusal(409, "gpu_price_changed", f"The price changed since your review: it is ${row['price']['hourly']:.2f} an hour.")

    def _priced(self, vm):
        """The VM with the place and the price of its next Start, as they are now."""
        if self.places is not None and vm.get("rental"):
            name = vm.get("gpu_place")
            vm["rental"].update(place=self.place(name), price=gpu_price(vm["gpu"]["count"], self.places.get(name, 3.95)))
        return vm

    def _vm_rental(self, count, disk_gb, phase, **run):
        rental = vm_rental(count, disk_gb, phase, **run)
        if self.starts_charged:
            offer = start_charge(count, "vm")
            rental.update(start_charge=offer, notice=" ".join(offer["lines"]), limits={**GPU_LIMITS, "early_end_wait_seconds": 0})
            rental["run"].update(start_charge=paid_start(count, "vm"), balance_until=None)
        return rental

    # -- transport ---------------------------------------------------------------------------

    def session(self):
        api = self

        class Session:
            trust_env = True

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def request(self, method, url, json=None, params=None, headers=None, data=None, **kwargs):
                return api.handle(method, url, json, params or {}, headers or {}, data)

            def post(self, url, json=None, headers=None, data=None, **kwargs):
                return api.handle("POST", url, json, {}, headers or {}, data)

            def get(self, url, **kwargs):
                return api.handle("GET", url, None, {}, kwargs.get("headers") or {})

        return Session

    def install(self, monkeypatch):
        from chutes import vms_gamma

        monkeypatch.setattr(requests, "Session", self.session())
        # api.chutes.ai's gamma service hotkeys: the whoami's receiver, none of this site's.
        monkeypatch.setattr(vms_gamma, "production_publishers", lambda: frozenset({WHOAMI_RECEIVER}))
        return self

    def handle(self, method, url, body, params, headers, data=None):
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == ORIGIN, url
        path = parts.path
        if data is not None:
            assert body is None, "a request sends its body once"
            raw = bytes(data)
            body = json.loads(raw) if raw else None
        else:
            raw = json.dumps(body).encode() if body is not None else b""
        params = {**dict(parse_qsl(parts.query)), **{k: v for k, v in params.items() if v is not None}}
        self.params.append(dict(params))
        assert path.startswith("/api/v1/"), f"not the public API: {url}"
        if method == "GET" and path == "/api/v1/openapi.json":
            assert "Authorization" not in headers, "the document is public"
            return Response(200, self.document)
        if method == "GET" and path == "/api/v1/gamma":
            assert "Authorization" not in headers and "X-Bittensor-Signature" not in headers
            self.requests.append((method, "/api/v1/gamma", None, dict(headers)))
            return Response(200, {"kind": "gamma", "protocol": "btauth/1", "receiver": self.receiver,
                                  "max_age_seconds": 10, "allowed_skew_seconds": 2,
                                  "schemes": ["sr25519", "ed25519", "hashed", "hashed-ed25519"],
                                  "whoami": {
                                      "method": "GET", "url": "https://api.chutes.ai/users/me",
                                      "receiver": self.whoami_receiver,
                                      "headers": {"receiver": "X-Gamma-Whoami-Receiver",
                                                  "nonce": "X-Gamma-Whoami-Nonce",
                                                  "signature": "X-Gamma-Whoami-Signature",
                                                  "crypto": "X-Gamma-Whoami-Crypto"},
                                  },
                                  "services": "https://api.chutes.ai/gamma/services.json",
                                  "balance": "https://api.chutes.ai/gamma/balance"})
        found = [
            (template, pattern.match(path), names, operation)
            for verb, template, pattern, names, operation in self.operations
            if verb == method and pattern.match(path)
        ]
        assert found, f"{method} {path} is not an operation of the vms API"
        # A literal segment wins over a parameter (/keys/current before /keys/{key_id}).
        template, match, names, operation = sorted(found, key=lambda item: item[0].count("{"))[0]
        arguments = dict(zip(names, match.groups()))
        self.requests.append((method, template, copy.deepcopy(body), dict(headers)))
        request_id = f"v1-{len(self.requests):04d}"
        try:
            if "X-Bittensor-Signature" in headers:
                self._verify_gamma(operation, method, url, raw, headers)
            else:
                self._authorize(operation, headers)
            check_body(self.document["paths"][template][method.lower()], body, self.document)
            idem = headers.get("Idempotency-Key")
            if idem is not None:
                assert re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", idem), idem
            for index, (verb, where, refusal) in enumerate(self.answers):
                if verb in (None, method) and where in (None, template):
                    del self.answers[index]
                    raise refusal
            if template.endswith(("/connect", "/evidence", "/trust", "/trust-saved")) or "/cli/" in template:
                assert self.broker is not None, f"no broker for {template}"
                return self.broker(method, path, body, headers)
            if idem is not None and method in ("POST", "PUT", "DELETE"):
                fingerprint = json.dumps([method, path, sorted(params.items()), body], sort_keys=True)
                stored = self.idempotency.get(idem)
                if stored is not None:
                    if stored[0] != fingerprint:
                        raise Refusal(409, "idempotency_key_reused", "This Idempotency-Key was used for a different request.")
                    return Response(stored[1], stored[2], {"Idempotent-Replayed": "true", "X-Request-Id": request_id})
            handler = getattr(self, "op_" + operation["operationId"].split("_api_v1_")[0])
            status, answer = handler(arguments, params, body, headers)
            if idem is not None and method in ("POST", "PUT", "DELETE") and 200 <= status < 300:
                self.idempotency[idem] = (fingerprint, status, copy.deepcopy(answer))
            return Response(status, answer, {"X-Request-Id": request_id})
        except Refusal as exc:
            error = {"code": exc.code, "message": exc.message, "retryable": exc.status >= 500 or exc.status == 429
                     or exc.code in ("authorization_pending", "slow_down", "idempotency_in_progress"),
                     "request_id": request_id}
            if exc.details is not None:
                error["details"] = exc.details
            return Response(exc.status, {"error": error},
                            {"X-Compute-Problem": exc.code, "X-Request-Id": request_id, **exc.headers})

    def _verify_gamma(self, operation, method, url, raw, headers):
        """A hotkey's request, as the site checks it (btauth/1)."""
        from bittensor_wallet import Keypair

        assert "Cookie" not in headers and "Origin" not in headers, "a native request sends no browser headers"
        if "Authorization" in headers:
            raise Refusal(401, "gamma_credential_mixed", "A signed request carries no other credential.")
        security = operation.get("security") or []
        if not security or security == [{"session": []}]:
            raise AssertionError(f"{operation['operationId']} takes no hotkey")
        if any(headers.get(name) is None for name in GAMMA_HEADERS) or headers["X-Bittensor-Version"] != "1":
            raise Refusal(401, "gamma_malformed", "Malformed btauth/1 request.")
        assert headers.get("X-Bittensor-Crypto") in (None, "sr25519")
        hotkey, receiver = headers["X-Bittensor-Hotkey"], headers["X-Bittensor-Receiver"]
        if receiver != self.receiver:
            raise Refusal(401, "gamma_receiver", "btauth/1 receiver must be this site's.")
        nonce = int(headers["X-Bittensor-Nonce"])
        target = url[len(ORIGIN):]
        payload = btauth_payload(method, target, raw, nonce, hotkey, receiver)
        signature = bytes.fromhex(headers["X-Bittensor-Signature"].removeprefix("0x"))
        if not Keypair(ss58_address=hotkey).verify(payload, signature):
            raise Refusal(401, "gamma_signature_invalid", "Invalid btauth/1 signature.")
        if (hotkey, nonce) in self.nonces:
            raise Refusal(401, "gamma_replayed", "Replayed btauth/1 request.")
        self.nonces.add((hotkey, nonce))
        self.signed.append((method, target, raw, nonce))
        # The hotkey's own GET https://api.chutes.ai/users/me, which the site relays there.
        if any(headers.get(name) is None for name in WHOAMI_HEADERS):
            raise Refusal(401, "gamma_whoami_required", "Update the vms client.")
        whoami_receiver = headers["X-Gamma-Whoami-Receiver"]
        whoami_nonce = int(headers["X-Gamma-Whoami-Nonce"])
        whoami_payload = btauth_payload("GET", "/users/me", b"", whoami_nonce, hotkey, whoami_receiver)
        whoami_signature = bytes.fromhex(headers["X-Gamma-Whoami-Signature"].removeprefix("0x"))
        if whoami_receiver != self.whoami_receiver or not Keypair(ss58_address=hotkey).verify(
            whoami_payload, whoami_signature
        ):
            raise Refusal(401, "gamma_whoami_invalid", "Invalid whoami.")
        self.whoamis.append((whoami_receiver, whoami_nonce))
        if hotkey not in self.gamma:
            raise Refusal(402, "insufficient_balance", "Spend gamma at a Chutes service hotkey first.")

    def _authorize(self, operation, headers):
        assert "Cookie" not in headers and "Origin" not in headers, "a native request sends no browser headers"
        security = operation.get("security") or []
        authorization = headers.get("Authorization")
        if not security:
            assert authorization is None, f"{operation['operationId']} takes no credential"
            return
        if security == [{"session": []}]:
            raise AssertionError(f"{operation['operationId']} is for a browser session only")
        if authorization is None:
            raise Refusal(401, "unauthenticated", "Sign in to continue.")
        token = authorization.removeprefix("Bearer ")
        if token in self.revoked:
            raise Refusal(401, "key_revoked", "This API key was revoked. Make a new one.")
        if token not in self.keys:
            raise Refusal(401, "key_invalid", "This API key is not valid.")
        scope = operation.get("x-scope")
        chosen = set(self.scopes.get(token, ["compute"]))
        held = chosen | ({"connect", "read"} if "compute" in chosen else set())
        if scope not in ("any", None) and scope not in held:
            raise Refusal(403, "key_scope_missing", f"This API key doesn't have the {scope} scope.")

    # -- account -----------------------------------------------------------------------------

    def op_whoami(self, args, params, body, headers):
        if "X-Bittensor-Hotkey" in headers:
            hotkey = headers["X-Bittensor-Hotkey"]
            return 200, {"kind": "whoami", "id": self.user, "user_id": self.user, "username": USERNAME,
                         "credential": "gamma", "key": None,
                         "gamma": {"hotkey": hotkey},
                         "access": {"compute": True, "sandboxes": True, "staff": False},
                         "balance": {"available_usd": self.balance, "launch_minimum_usd": None}}
        token = headers["Authorization"].removeprefix("Bearer ")
        return 200, {"kind": "whoami", "id": self.user, "user_id": self.user, "username": USERNAME,
                     "credential": "api_key",
                     "key": {"id": token[4:20], "label": "test", "scopes": self.scopes.get(token, ["compute"]),
                             "chutes_models": False, "expires_at": "2027-01-12T00:00:00Z"},
                     "access": {"compute": True, "sandboxes": True, "staff": False},
                     "balance": {"available_usd": self.balance, "launch_minimum_usd": None}}

    def op_billing(self, args, params, body, headers):
        return 200, {"mode": "charged", "balance": self.balance, "available": self.balance,
                     "min_launch_balance": 5.0, "add_credits_url": "https://chutes.ai/account/billing/"}

    def op_usage(self, args, params, body, headers):
        month = params.get("month") or "2026-12"
        items = [item for item in self.usage if params.get("all") == "true" or item["unit"] is None]
        return 200, {"currency": "USD", "month": month, "as_of": 1798313335.6,
                     "hourly_now": sum(item["hourly"] for item in self.usage if item["ended_at"] is None),
                     "month_to_date": round(sum(item["cost"] for item in self.usage), 4), "items": copy.deepcopy(items)}

    def op_pricing(self, args, params, body, headers):
        return 200, copy.deepcopy(self.pricing)

    def op_offers(self, args, params, body, headers):
        return 200, copy.deepcopy(self.offers)

    def op_offers_traditional_cloud(self, args, params, body, headers):
        return 200, copy.deepcopy(self.cloud)

    # -- containers ----------------------------------------------------------------------------

    def op_container_review(self, args, params, body, headers):
        review_id = str(uuid.uuid4())
        config = copy.deepcopy(body)
        config["name"] = body["name"][:47] + "-" + uuid.uuid4().hex[:16]
        answer = {"review_id": review_id, "expires_at": 4102444800.0, "configuration": config,
                  "pricing": {"currency": "USD", "amount": 0, "label": "Metered per minute"},
                  "warnings": ["Launch acceptance does not prove a running or verified guest."]}
        if body.get("provider") == "gcp":
            offer = next(o for o in self.cloud["offers"] + self.cloud["volume_offers"] if o["id"] == body["offer_id"])
            if body.get("accepted_policy_sha256") != offer["policy_sha256"]:
                raise Refusal(409, "gcp_policy_changed", "The offer's policy changed.")
            answer["placement"] = {"provider": "gcp", "offer": copy.deepcopy(offer), "custody_check": None}
        elif body.get("gpu_count") is not None:
            count = body["gpu_count"]
            assert body["destination"] in ("gpu_h200", PRO_6000["id"]) and body["tee_type"] == "tdx" and body["provider"] == "automatic"
            answer.update(
                pricing={"currency": "USD", "amount": gpu_price(count)["hourly"], "label": gpu_price(count)["label"]},
                trust={"mode": self.gpu_trust_mode},
                rental={**GPU_LIMITS, "balance_needed": round(3.95 * count + 5, 2)},
                warnings=["The rental ends by itself after the time you choose."],
            )
            if body["destination"] == PRO_6000["id"]:
                answer["pricing"].update(amount=PRO_6000["hour"], label=f"${PRO_6000['hour']:.2f}/hr")
            if self.starts_charged:
                answer["rental"].update(start_charge=start_charge(count, "container"), early_end_wait_seconds=0)
                answer["warnings"] = [*answer["rental"]["start_charge"]["lines"], *answer["warnings"]]
            if self.places is not None:
                row = self._ordered_at("container", count, body.get("gpu_place"))
                answer.update(destination=copy.deepcopy(row), pricing={"currency": "USD", "amount": row["price"]["hourly"], "label": ""})
        else:
            if body.get("tee_type") == "automatic" and len(self.offers["pool"]["tee_types"]) > 1:
                raise Refusal(422, "pool_tee_ambiguous", "More than one bare-metal pool is offered. Choose one by "
                              "its TEE: tee_type sev-snp or tdx.")
            answer["trust"] = {"mode": "bare-metal-receipt-statement"}
        self.reviews[review_id] = {"body": copy.deepcopy(body), "answer": answer, "launched": False}
        return 200, answer

    def op_container_launch(self, args, params, body, headers):
        review_id = args["review_id"]
        key = headers.get("Idempotency-Key")
        if key is None:
            raise Refusal(400, "idempotency_key_required", "This route needs an Idempotency-Key header.")
        assert key == review_id, "a container launch is keyed by its review id"
        review = self.reviews[review_id]
        placed = review["answer"].get("destination") or {}
        if placed:
            self._hold("container", review["body"]["gpu_count"], placed["place"], placed["price"])
        review["launched"] = True
        job_id = str(uuid.uuid5(uuid.UUID(self.user), review_id))
        name = review["answer"]["configuration"]["name"]
        options = _options(body)
        if review["body"].get("provider") == "gcp":
            fleet = str(uuid.uuid5(uuid.UUID(review_id), "gcp-deploy:" + self.user))
            self.gcp[fleet] = {**gcp_container(fleet, review_id, job_id, name, review["answer"]["placement"]["offer"]),
                               **options}
            return 200, {"operation_id": review_id, "state": "pending", "deployment": None, "message": None}
        tee = review["body"]["tee_type"] if review["body"]["tee_type"] != "automatic" else "tdx"
        container = {**bm_container(job_id, name, tee=tee), **options}
        count = review["body"].get("gpu_count")
        if count is not None:
            container.update(gpu=gpu_model(count), vcpus=None, memory_mib=None, phase_label="Getting a GPU",
                             rental=container_rental(count, (body or {}).get("ttl_seconds") or 86400))
            if review["body"]["destination"] == PRO_6000["id"]:
                container["gpu"] = dict(PRO_6000["model"])
                container["rental"].update(hourly=PRO_6000["hour"], per_gpu_hour=PRO_6000["hour"])
            if self.starts_charged:
                container["rental"].update(start_charge=paid_start(count, "container"), balance_until=None, early_end_wait_seconds=0)
            if placed:
                container["rental"].update(place=placed["place"], hourly=placed["price"]["hourly"])
        self.containers[job_id] = container
        return 200, {"operation_id": review_id, "state": "completed", "deployment": copy.deepcopy(container),
                     "message": None}

    def _advance(self, table, identifier):
        item = table[identifier]
        self.reads[identifier] = self.reads.get(identifier, 0) + 1
        if self.reads[identifier] >= self.reads_until_running and item["state"] in ("pending", "queued", "starting"):
            item["state"] = "running"
            if table is self.gcp:
                item["connect"] = {"runtime": "job", "workload_id": item["job"]["id"]}
                item["job"]["server_id"] = "gcp-1"
            else:
                item["server_id"] = "chute-1"
                if item.get("rental"):
                    kept = {name: item["rental"][name] for name in ("start_charge", "balance_until", "early_end_wait_seconds", "place", "hourly")
                            if name in item["rental"]}
                    item["rental"] = {**container_rental(item["gpu"]["count"], item["rental"]["seconds"], running=True), **kept}
        return item

    def op_containers(self, args, params, body, headers):
        return 200, {"items": [copy.deepcopy(item) for item in self.containers.values() if _labelled(item, params)],
                     "unavailable": [], "unresolved": []}

    def op_container(self, args, params, body, headers):
        identifier = args["deployment_id"]
        if identifier not in self.containers:
            raise Refusal(404, "not_found", "This job was not found for your account.")
        return 200, copy.deepcopy(self._advance(self.containers, identifier))

    def op_container_action(self, args, params, body, headers):
        identifier, action = args["deployment_id"], args["action"]
        key = headers.get("Idempotency-Key")
        if key is None:
            raise Refusal(400, "idempotency_key_required", "This route needs an Idempotency-Key header.")
        uuid.UUID(key)  # the site keys a lifecycle operation by a UUID
        item = self.containers[identifier]
        if action not in item["actions"]:
            raise Refusal(409, "conflict", "This action is not available in the current workload state.")
        item.update(state="deleted", desired_state="stopped", actions=[])
        return 200, {"operation_id": key, "state": "completed", "deployment": copy.deepcopy(item), "message": None}

    def _moved(self, table, args, body):
        if args["resource_id"] not in table:
            raise Refusal(404, "not_found", "This resource was not found.")
        timer = {"seconds": body["ttl_seconds"], "set_at": "2026-12-25T14:00:00Z", "expires_at": "2026-12-25T15:00:00Z",
                 "phase": "scheduled", "error": None}
        table[args["resource_id"]]["ttl"] = timer
        return 200, {"kind": "ttl", "resource": "container", "id": args["resource_id"], "ttl": dict(timer)}

    def op_container_ttl_set(self, args, params, body, headers):
        return self._moved(self.containers, args, body)

    def op_traditional_cloud_ttl_set(self, args, params, body, headers):
        return self._moved(self.gcp, args, body)

    def op_vm_ttl_set(self, args, params, body, headers):
        return self._moved(self.vms, args, body)

    def op_gcp_containers(self, args, params, body, headers):
        return 200, {"items": [copy.deepcopy(item) for item in self.gcp.values() if _labelled(item, params)]}

    def op_gcp_container(self, args, params, body, headers):
        identifier = args["deployment_id"]
        if identifier not in self.gcp:
            raise Refusal(404, "not_found", "This deployment was not found for this development account.")
        return 200, copy.deepcopy(self._advance(self.gcp, identifier))

    def op_gcp_container_stop(self, args, params, body, headers):
        key = headers.get("Idempotency-Key")
        if key is None:
            raise Refusal(400, "idempotency_key_required", "This route needs an Idempotency-Key header.")
        uuid.UUID(key)
        item = self.gcp[args["deployment_id"]]
        item.update(state="retired", desired_state="stopped", end_reason="stopped", actions=[], connect=None)
        return 200, {"operation_id": key, "state": "completed", "deployment": None, "message": None}

    def op_definitions(self, args, params, body, headers):
        return 200, {"items": [], "truncated": False}

    def op_definition_delete(self, args, params, body, headers):
        if self.definition_busy:
            self.definition_busy -= 1
            raise Refusal(409, "definition_stopping", "Its machine still holds it.")
        self.definitions[args["chute_id"]] = "deleted"
        for item in self.containers.values():
            if item["chute_id"] == args["chute_id"]:
                item["definition"] = {**(item.get("definition") or {}), "state": "deleted"}
        return 200, {"chute_id": args["chute_id"], "state": "deleted"}

    # -- images, SSH keys, endpoints -------------------------------------------------------------

    def op_images(self, args, params, body, headers):
        return 200, {"items": copy.deepcopy(self.images), "uploads": [], "uploads_unavailable": None}

    def op_image_import(self, args, params, body, headers):
        key = headers.get("Idempotency-Key")
        if key is None:
            raise Refusal(400, "idempotency_key_required", "This route needs an Idempotency-Key header.")
        uuid.UUID(key)
        record = {"import_id": key, "reference": body["reference"], "image_id": None, "state": "submitting",
                  "created_at": 1.0}
        self.images.append(record)
        return 200, copy.deepcopy(record)

    def op_image(self, args, params, body, headers):
        record = next((item for item in self.images if item["import_id"] == args["import_id"]), None)
        if record is None:
            raise Refusal(404, "not_found", "This image import was not found.")
        record.update(state="ready", image_id=IMAGE_ID)
        return 200, copy.deepcopy(record)

    def op_image_delete(self, args, params, body, headers):
        self.images = [item for item in self.images if item["import_id"] != args["identifier"]]
        return 200, {"import_id": args["identifier"], "state": "deleted"}

    def op_ssh_keys(self, args, params, body, headers):
        return 200, {"items": copy.deepcopy(self.ssh_keys)}

    def op_ssh_key_save(self, args, params, body, headers):
        row = {"id": str(uuid.uuid4()), "name": body["name"], "public_key": body["public_key"],
               "fingerprint": "SHA256:test", "algorithm": "ssh-ed25519", "created_at": 1.0}
        self.ssh_keys.append(row)
        return 201, copy.deepcopy(row)

    def op_ssh_key_delete(self, args, params, body, headers):
        before = len(self.ssh_keys)
        self.ssh_keys = [row for row in self.ssh_keys if row["id"] != args["key_id"]]
        if len(self.ssh_keys) == before:
            raise Refusal(404, "not_found", "This SSH key was not found.")
        return 200, {"deleted": True, "message": None}

    def op_endpoints(self, args, params, body, headers):
        return 200, {"items": [copy.deepcopy(item) for item in self.endpoints.values()]}

    def op_endpoint(self, args, params, body, headers):
        if args["endpoint_id"] not in self.endpoints:
            raise Refusal(404, "not_found", "This endpoint was not found.")
        return 200, copy.deepcopy(self.endpoints[args["endpoint_id"]])

    def op_endpoint_disable(self, args, params, body, headers):
        self.endpoints[args["endpoint_id"]]["state"] = "disabled"
        return 200, copy.deepcopy(self.endpoints[args["endpoint_id"]])

    def op_endpoint_enable(self, args, params, body, headers):
        self.endpoints[args["endpoint_id"]]["state"] = "enabled"
        return 200, copy.deepcopy(self.endpoints[args["endpoint_id"]])

    def op_endpoint_delete(self, args, params, body, headers):
        self.endpoints.pop(args["endpoint_id"])
        return 200, {"deleted": True}

    def op_endpoint_usage(self, args, params, body, headers):
        return 200, {"month": params.get("month"), "requests": 3, "bytes": 42}

    # -- VMs ------------------------------------------------------------------------------------

    def op_vm_review(self, args, params, body, headers):
        review_id = str(uuid.uuid4())
        vm_id = str(uuid.uuid5(uuid.UUID(self.user), review_id))
        answer = {"review_id": review_id, "vm_id": vm_id, "expires_at": 4102444800.0, "name": body["name"],
                  "backend": body["backend"], "tee_type": body["tee_type"], "release": body["release"],
                  "vcpus": body["vcpus"], "memory_mib": body["memory_mib"], "os_volume_gb": body["os_volume_gb"],
                  "source": body["source"], "trust": {"mode": "owner-vm", "saved": False}}
        if body.get("gpu_count") is not None:
            count = body["gpu_count"]
            answer["gpu"] = {"identifier": "h200", "count": count}
            answer["rental"] = {"gpu": gpu_model(count), "price": gpu_price(count), "limits": dict(GPU_LIMITS),
                                "balance_needed": round(3.95 * count + 5, 2), "start_seconds": START_SECONDS[count],
                                "format_seconds": body["os_volume_gb"], "disk_day": 0.1, "disk_keep_hours": 24}
            if body.get("destination") == PRO_6000["id"]:
                answer["gpu"] = {"identifier": PRO_6000["signed"], "count": count}
                answer["rental"].update(gpu=dict(PRO_6000["model"]), price=gpu_price(count, PRO_6000["hour"]))
            if self.starts_charged:
                offer = start_charge(count, "vm")
                answer["rental"].update(start_charge=offer, limits={**GPU_LIMITS, "early_end_wait_seconds": 0}, notice=" ".join(
                    [*offer["lines"], "The site's sentence on a new disk."]))
            if self.places is not None:
                row = self._ordered_at("vm", count, body.get("gpu_place"))
                answer["rental"].update(place=row["place"], price=dict(row["price"]))
        self.vm_reviews[review_id] = answer
        return 200, answer

    def op_vm_launch(self, args, params, body, headers):
        review = self.vm_reviews[args["review_id"]]
        if review.get("gpu") and self.places is not None:
            self._hold("vm", review["gpu"]["count"], review["rental"]["place"], review["rental"]["price"])
        vm = {"vm_id": review["vm_id"], "name": review["name"], "backend": review["backend"],
              "tee_type": review["tee_type"], "vcpus": review["vcpus"], "memory_mib": review["memory_mib"],
              "os_volume_gb": review["os_volume_gb"], "release": review["release"], "state": "creating",
              "actions": ["stop"], **_options(body)}
        if review.get("gpu"):
            vm.update(gpu=dict(review["gpu"]), rental=self._vm_rental(review["gpu"]["count"], review["os_volume_gb"], "waiting_for_gpu"),
                      gpu_place=(review["rental"].get("place") or {}).get("id"))
            vm["rental"]["run"]["hourly"] = review["rental"]["price"]["hourly"]
        self.vms[review["vm_id"]] = vm
        return 200, {"vm": copy.deepcopy(self._priced(vm))}

    def op_vms(self, args, params, body, headers):
        return 200, {"items": [copy.deepcopy(self._priced(vm)) for vm in self.vms.values() if _labelled(vm, params)],
                     "unavailable": []}

    def op_vm(self, args, params, body, headers):
        vm = self.vms.get(args["vm_id"])
        if vm is None:
            raise Refusal(404, "not_found", "This VM was not found.")
        if vm["state"] == "creating":
            vm["state"] = "waiting_for_unlock"
        return 200, copy.deepcopy(self._priced(vm))

    def op_vm_action(self, args, params, body, headers):
        vm = self.vms.get(args["vm_id"])
        if vm is None:
            raise Refusal(404, "not_found", "This VM was not found.")
        assert args["action"] == "start", "the program stops and deletes through its broker"
        hourly = self._priced(vm)["rental"]["price"]["hourly"]
        if self.places is not None and (body or {}).get("hourly_usd", vm["rental"]["run"]["hourly"]) != hourly:
            raise Refusal(409, "gpu_price_changed", f"This VM costs ${hourly:.2f} an hour now. Start it again to accept that.")
        vm.update(state="starting", rental=self._vm_rental(
            vm["gpu"]["count"], vm["os_volume_gb"], "waiting_for_gpu", new_disk=False, hourly=hourly))
        return 200, copy.deepcopy(self._priced(vm))

    # -- keys and device login --------------------------------------------------------------------

    def op_device_start(self, args, params, body, headers):
        assert headers.get("Content-Type") == "application/json"
        self.device = {"body": copy.deepcopy(body), "polls": 0, "approve_after": 2, "outcome": "approved"}
        return 200, {"device_code": "d" * 43, "user_code": "WXYZ-2345",
                     "verification_uri": ORIGIN + "/account/api-keys/approve/", "expires_in": 600, "interval": 5}

    def op_device_token(self, args, params, body, headers):
        import base64
        import hashlib

        device = self.device
        challenge = base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if body["device_code"] != "d" * 43 or challenge != device["body"]["code_challenge"]:
            raise Refusal(400, "invalid_grant", "This device code is not valid.")
        device["polls"] += 1
        if device["polls"] < device["approve_after"]:
            raise Refusal(400, "authorization_pending", "Waiting for approval in the browser.", {"Retry-After": "5"})
        if device["outcome"] != "approved":
            raise Refusal(400, device["outcome"], "The device login ended.")
        scopes = device["body"]["scopes"]
        self.keys.add(OTHER_KEY)
        self.scopes[OTHER_KEY] = scopes
        return 200, {"status": "approved", "token_type": "Bearer", "api_key": OTHER_KEY,
                     "key": {"kind": "api_key", "id": OTHER_KEY[4:20], "label": device["body"].get("label") or "laptop",
                             "scopes": scopes, "chutes_models": False, "source": "device",
                             "created_at": "2026-12-13T00:00:00Z", "expires_at": "2027-01-12T00:00:00Z",
                             "last_used_at": None, "revoked_at": None, "state": "active"},
                     "user_id": self.user, "username": USERNAME}

    def op_revoke_current(self, args, params, body, headers):
        token = headers["Authorization"].removeprefix("Bearer ")
        self.revoked.add(token)
        return 200, {"kind": "api_key", "id": token[4:20], "revoked_at": "2026-12-13T00:00:00Z"}

    # -- reading the log -------------------------------------------------------------------------

    def calls(self):
        return [(method, template) for method, template, _, _ in self.requests]

    def bodies(self, template):
        return [body for _, path, body, _ in self.requests if path == template]

    def headers(self, template):
        return [headers for _, path, _, headers in self.requests if path == template]
