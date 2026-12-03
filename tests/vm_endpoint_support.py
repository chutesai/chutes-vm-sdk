"""Synthetic inputs for TDX VM endpoints (no network, no hardware): the shared vectors
(``tests/fixtures/cvm``), :class:`Vm` (a GCE TDX VM running a gate), :class:`VmValidator` and
:class:`Site` (the validator's and the website's routes), and :func:`install_verifiers` (the quote,
provenance and firmware hooks of ``vm_verify``).
"""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
import secrets
import struct
import time
from pathlib import Path
from types import SimpleNamespace

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.endpoint import trust as endpoint_trust
from chutes.endpoint import vm_verify
from chutes.entrypoint import cpu_e2e, endpoint_e2e, website_auth as auth
from chutes.entrypoint.cpu_e2e import CpuE2EHandle

FIXTURES = Path(__file__).parent / "fixtures" / "cvm"


def load_vector(name):
    return json.loads((FIXTURES / name).read_bytes())


VECTORS = {
    name: load_vector(name)
    for name in (
        "reportdata.json",
        "quote.json",
        "measurements.json",
        "rtmr0_template.json",
        "extractive.json",
        "archive.json",
        "trust_v3.json",
        "e2e_v2.json",
    )
}
MEASUREMENTS = VECTORS["measurements.json"]
QUOTES = VECTORS["quote.json"]

ENDPOINT_ID = "6b1c0e7e-4d0b-4f2a-9a57-1f3d2c8b9e40"
OWNER = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"
CALLER = "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f5"
OTHER_CALLER = "2d3e4f5a-6b7c-4d8e-9fa0-b1c2d3e4f5a6"
KEY = "cek_" + "a" * 32 + "_" + "b" * 43
TOKEN = "cwc_" + "t" * 43
PROJECT = "487213596071"
OTHER_PROJECT = "487213596072"
ZONE = "us-central1-a"
REGION = "us-central1"
MACHINE = "c3-standard-4"
INSTANCE = "5813945712345678901"
INSTANCE_2 = "5813945712345678902"
IMAGE_ID = "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"
REVIEW_ID = "7e6d5c4b-3a29-4180-9f8e-7d6c5b4a3928"
IMAGE_SHA256 = MEASUREMENTS["image_sha256"]
REGISTERS = {name: value for name, value in QUOTES["registers_hex"].items()}
CFV_A, CFV_B = MEASUREMENTS["build_cfvs"]["A"], MEASUREMENTS["build_cfvs"]["B"]
TEMPLATE = MEASUREMENTS["rtmr0_template"]
ROUTES = [{"path": "/v1/compress", "stream": False}]
STREAM_ROUTES = [{"path": "/v1/compress", "stream": False}, {"path": "/v1/stream", "stream": True}]
# TD_ATTRIBUTES: SEPT_VE_DISABLE (bit 28, a production TD); DEBUG is bit 0.
SEPT_VE_DISABLE = 1 << 28
DEBUG = 1
QE_VENDOR_ID = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
SITE_ORIGIN = "https://vms.chutes.ai"
VALIDATOR = endpoint_trust.VALIDATOR_ORIGINS["vms"]


def b64(raw) -> str:
    return base64.b64encode(raw).decode("ascii")


def measurement_key(label="measurement-key-1"):
    seed = bytes.fromhex(MEASUREMENTS["keys"][label]["ed25519_private_seed_hex"])
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def public_b64(key) -> str:
    return b64(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


MEASUREMENT_KEY = measurement_key()
MEASUREMENT_KEY_B64 = public_b64(MEASUREMENT_KEY)
MEASUREMENT_KEY_SHA256 = hashlib.sha256(base64.b64decode(MEASUREMENT_KEY_B64)).hexdigest()


def document(entries, *, image_sha256=IMAGE_SHA256, signer=MEASUREMENT_KEY):
    """``(document bytes, signature b64)`` of a measurement document."""
    raw = (
        json.dumps(
            {"type": vm_verify.DOCUMENT_TYPE, "image_sha256": image_sha256, "accept": entries},
            indent=2,
        )
        + "\n"
    ).encode()
    return raw, b64(signer.sign(raw))


def exact_entry(**changes):
    return {"machine_type": MACHINE, **REGISTERS, **changes}


def follow_entry(**changes):
    return {
        "machine_type": MACHINE,
        "mrtd": "gce-endorsed",
        "rtmr0_template": TEMPLATE,
        "rtmr1": REGISTERS["rtmr1"],
        "rtmr2": REGISTERS["rtmr2"],
        "rtmr3": None,
        **changes,
    }


def pzid_mr_owner(project=PROJECT, zone=ZONE, instance_id=INSTANCE) -> bytes:
    payload = (
        '{"instanceId":%d,"numericalProjectId":%d,"zone":"%s"}'
        % (int(instance_id), int(project), zone)
    ).encode()
    return hashlib.sha384(payload).digest()


def quote_bytes(
    *,
    report_data: bytes,
    registers=None,
    attributes=SEPT_VE_DISABLE,
    owner=None,
    config_id=bytes(48),
    owner_config=bytes(48),
    version=4,
) -> bytes:
    """A synthetic, unsigned TDX v4 quote (the vectors' layout): header, TD body, signature data."""
    regs = {name: bytes.fromhex(value) for name, value in (registers or REGISTERS).items()}
    body = bytearray(584)
    body[120:128] = struct.pack("<Q", attributes)
    body[128:136] = bytes.fromhex("e71a060000000000")
    body[136:184] = regs["mrtd"]
    body[184:232] = config_id
    body[232:280] = owner if owner is not None else pzid_mr_owner()
    body[280:328] = owner_config
    for index, name in enumerate(("rtmr0", "rtmr1", "rtmr2", "rtmr3")):
        body[328 + 48 * index : 376 + 48 * index] = regs[name]
    body[520:584] = report_data
    header = struct.pack("<HHIHH", version, 2, 0x81, 0, 0) + QE_VENDOR_ID + bytes(20)
    return header + bytes(body) + struct.pack("<I", 4) + bytes(4)


class FakeResponse:
    def __init__(self, status, body=b"", headers=None, chunks=None):
        self.status_code = status
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            self.headers.setdefault("Content-Type", "application/json")
        self._chunks = chunks if chunks is not None else [body]
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True
        return False

    def iter_content(self, size=None):
        yield from self._chunks


def compress_app(path, body):
    """The application behind ``/v1/compress``: drops every other word of each message."""
    messages = [
        (
            {**message, "content": " ".join(message["content"].split()[::2])}
            if isinstance(message.get("content"), str)
            else message
        )
        for message in body.get("messages", [])
    ]
    return {"messages": messages, "metrics": {"kept": len(messages)}}


def sse(name, raw):
    value = json.dumps({name: b64(raw)}, separators=(",", ":"))
    return f"data: {value}\n\n".encode()


class Vm:
    """One GCE TDX VM with a gate (module docstring). ``mutate_attest`` changes the ``/attest``
    answer (a function of its value), ``quote_options`` the quote."""

    def __init__(self, instance_id=INSTANCE, *, routes=STREAM_ROUTES, project=PROJECT, zone=ZONE):
        self.instance_id, self.project, self.zone = instance_id, project, zone
        self.handle = CpuE2EHandle()
        self.e2e_pubkey = self.handle.e2e_init()
        self.replay = endpoint_e2e.ReplayCache()
        self.routes = {(route["path"], "POST", route["stream"]): route["path"] for route in routes}
        self.quote_options = {}
        self.mutate_attest = None
        self.attest_calls = []

    @property
    def key_bytes(self) -> bytes:
        return base64.b64decode(self.e2e_pubkey)

    def attest(self, nonce_hex: str) -> bytes:
        self.attest_calls.append(nonce_hex)
        nonce = bytes.fromhex(nonce_hex)
        options = {
            "owner": pzid_mr_owner(self.project, self.zone, self.instance_id),
            **self.quote_options,
        }
        quote = quote_bytes(report_data=vm_verify.reportdata(nonce, self.key_bytes), **options)
        value = {"quote": b64(quote), "public_key": self.e2e_pubkey}
        if self.mutate_attest is not None:
            value = self.mutate_attest(value)
            if isinstance(value, bytes):
                return value
        return json.dumps(value, separators=(",", ":")).encode()

    def entry(self, **changes):
        value = {
            "instance_id": self.instance_id,
            "gce": {
                "project_number": self.project,
                "zone": self.zone,
                "instance_id": self.instance_id,
            },
            "e2e_pubkey": self.e2e_pubkey,
            "nonces": [secrets.token_urlsafe(24) for _ in range(4)],
        }
        value.update(changes)
        return value

    def serve(self, presented_path, blob, app):
        """The gate's E2E v2 (open, check, admit; then seal the application's answer) in the relay's
        forms: a sealed answer as the blob alone with its status, a stream's SSE, a refusal's JSON.
        """
        handle, ctx = self.handle, self.handle.e2e_new_ctx()
        own = endpoint_e2e.Identity(
            required=True, endpoint_id=ENDPOINT_ID, instance_id=self.instance_id
        )
        try:
            opened = endpoint_e2e.open_request(
                handle,
                ctx,
                blob,
                presented_path=presented_path,
                method="POST",
                routes=self.routes,
                cache=self.replay,
                own=own,
            )
        except endpoint_e2e.Refusal as exc:
            return FakeResponse(exc.status, endpoint_e2e.refusal_body(exc)), None
        answer = app(opened.path, opened.body)
        if isinstance(answer, list):
            lines = [sse("e2e_init", handle.e2e_stream_begin_v2(ctx))]
            sealed = [(cpu_e2e.CHUNK_HEAD, cpu_e2e.status_header(200))]
            sealed += [(cpu_e2e.CHUNK_DATA, piece) for piece in answer]
            sealed.append((cpu_e2e.CHUNK_END, b""))
            lines += [
                sse("e2e", handle.e2e_stream_chunk_v2(ctx, kind, payload))
                for kind, payload in sealed
            ]
            return (
                FakeResponse(200, headers={"Content-Type": "text/event-stream"}, chunks=lines),
                opened.body,
            )
        status, value = answer if isinstance(answer, tuple) else (200, answer)
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        blob = handle.e2e_encrypt_response_v2(
            ctx, gzip.compress(cpu_e2e.encode_answer(status, raw))
        )
        return (
            FakeResponse(status, blob, headers={"Content-Type": "application/octet-stream"}),
            opened.body,
        )


class VmValidator:
    """The validator's endpoint routes for a VM row: ``/instances``, ``/evidence``, ``/e2e``."""

    def __init__(
        self,
        vms,
        *,
        documents=None,
        routes=ROUTES,
        callers=(CALLER,),
        mode="isolated",
        app=compress_app,
    ):
        self.vms = {vm.instance_id: vm for vm in vms}
        self.documents = documents if documents is not None else [document([exact_entry()])]
        self.app = app
        self.listing = {
            "endpoint_id": ENDPOINT_ID,
            "kind": "tdx_vm",
            "owner_id": OWNER,
            "mode": mode,
            "routes": copy.deepcopy(routes),
            "callers": list(callers),
            "vm": {
                "image_sha256": IMAGE_SHA256,
                "measurement_key_sha256": MEASUREMENT_KEY_SHA256,
                "machine_type": MACHINE,
                "region": REGION,
            },
        }
        self.listing_changes = {}
        self.entry_changes = {}
        self.events, self.requests, self.issued = [], [], set()
        self.answers = {}

    def listing_value(self):
        entries = []
        for vm in self.vms.values():
            entry = vm.entry(**self.entry_changes.get(vm.instance_id, {}))
            self.issued.update(entry["nonces"])
            entries.append(entry)
        value = {
            **copy.deepcopy(self.listing),
            "measurements": [
                {
                    "document_b64": b64(raw),
                    "signature_b64": signature,
                    "document_sha256": hashlib.sha256(raw).hexdigest(),
                }
                for raw, signature in self.documents
            ],
            "instances": entries,
            "nonce_expires_in": 60,
            "nonce_expires_at": int(time.time()) + 60,
        }
        value.update(self.listing_changes)
        return value

    def session(self):
        validator = self

        class Session:
            trust_env = True
            verify = True

            def request(
                self, method, url, params=None, headers=None, data=None, json=None, **kwargs
            ):
                return validator.handle(method, url, params or {}, headers or {}, data)

            def close(self):
                pass

        return Session()

    def handle(self, method, url, params, headers, data):
        prefix = f"{VALIDATOR}/endpoints/{ENDPOINT_ID}"
        assert url.startswith(prefix), url
        route = url[len(prefix) :]
        name = route.split("/")[1]
        self.events.append(name)
        self.requests.append(
            {"method": method, "route": route, "params": params, "headers": dict(headers)}
        )
        assert headers.get("X-Chutes-Endpoint-Key") == KEY
        once = self.answers.pop(name, None)
        if once is not None:
            return once(self.requests[-1]) if callable(once) else once
        if method == "GET" and route == "/instances":
            return FakeResponse(200, self.listing_value())
        if method == "GET" and route == "/evidence":
            vm = self.vms[params["instance_id"]]
            return FakeResponse(
                200, vm.attest(params["nonce"]), headers={"Content-Type": "application/json"}
            )
        if method == "POST" and route == "/e2e":
            nonce = headers["X-E2E-Nonce"]
            if nonce not in self.issued:
                return FakeResponse(403, {"detail": {"code": "endpoint_nonce_invalid"}})
            self.issued.discard(nonce)
            vm = self.vms[headers["X-Instance-Id"]]
            response, received = vm.serve(headers["X-E2E-Path"], data, self.app)
            self.received = received
            return response
        raise AssertionError(f"unexpected {method} {route}")


# --- the verifiers ---------------------------------------------------------------------------------


def install_verifiers(monkeypatch, *, admitted=(CFV_A,)):
    """Substitute ``vm_verify``'s hooks; returns their settings and calls (``state``)."""
    from chutes_attest import gcp_tdx_provenance, tdx_policy, tdx_verify

    state = SimpleNamespace(
        admitted=list(admitted),
        quote_error=None,
        provenance_error=None,
        admission_error=None,
        status="UpToDate",
        quotes=[],
        provenance=[],
        admits=[],
    )

    async def verify_quote(raw, now):
        state.quotes.append(raw)
        if state.quote_error is not None:
            raise state.quote_error
        attributes = raw[168:176].hex()
        report = {
            "status": state.status,
            "advisory_ids": [],
            "report": {"TD10": {"td_attributes": attributes}},
        }
        return SimpleNamespace(checks=tdx_policy.evaluate_tdx_verdict(report), status=state.status)

    async def verify_provenance(raw, project_number, zone, instance_id, now):
        state.provenance.append((project_number, zone, instance_id))
        if state.provenance_error is not None:
            raise state.provenance_error
        named = gcp_tdx_provenance.instance(project_number, zone, instance_id)
        if gcp_tdx_provenance.quote_mr_owner(raw) != gcp_tdx_provenance.pzid_mr_owner(named):
            raise gcp_tdx_provenance.ProvenanceRefused(
                "pzid_mismatch", "MR_OWNER is another instance's"
            )
        return SimpleNamespace(detail=lambda: f"Google TDX provenance of {named.text()}")

    def admit(mrtd, floor, now):
        state.admits.append((mrtd, floor))
        if state.admission_error is not None:
            raise state.admission_error
        return list(state.admitted)

    monkeypatch.setattr(vm_verify, "_verify_quote", verify_quote)
    monkeypatch.setattr(vm_verify, "_verify_provenance", verify_provenance)
    monkeypatch.setattr(vm_verify, "_admit", admit)
    state.unavailable = tdx_verify.VerifierUnavailable
    state.rejected = tdx_verify.TdxQuoteRejected
    state.provenance_refused = gcp_tdx_provenance.ProvenanceRefused
    state.provenance_unavailable = gcp_tdx_provenance.ProvenanceUnavailable
    return state


# --- the website -----------------------------------------------------------------------------------


def _pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def platform_document(**changes):
    value = {
        "schema": "chutes.cvm-platform.v1",
        "provider": "gcp",
        "tee_type": "tdx",
        "project_numbers": [PROJECT],
        "regions": [REGION, "us-east4"],
        "machine_types": [MACHINE],
        "firmware_floor": {"min_cl_spec": 957008435, "min_svn": 2, "denied_builds": []},
    }
    value.update(changes)
    return value


def canon(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Site:
    """The website's CLI routes for a paired caller (``vms``), with a test catalog publisher."""

    def __init__(self, monkeypatch, tmp_path, profile="vms", user_id=CALLER):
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
                "username": "someone",
                "owner_id": user_id,
            },
        )
        self.view = {
            "endpoint_id": ENDPOINT_ID,
            "chute_id": None,
            "owner_id": OWNER,
            "name": None,
            "mode": "isolated",
            "port": 8080,
            "routes": copy.deepcopy(ROUTES),
            "callers": [CALLER],
            "role": "caller",
            "state": "active",
            "disabled_reason": None,
            "created_at": "2026-11-16T00:00:00Z",
            "instance_ids": [INSTANCE],
            "limits": {},
            "e2e_required": True,
            "live": True,
            "usage_view": "exact",
            "kind": "tdx_vm",
            "instance_count": None,
            "vm": {
                "image_id": IMAGE_ID,
                "image_sha256": IMAGE_SHA256,
                "measurement_key": MEASUREMENT_KEY_B64,
                "measurement_key_sha256": MEASUREMENT_KEY_SHA256,
                "machine_type": MACHINE,
                "region": REGION,
                "replicas": 2,
                "held_instances": 2,
                "health_path": "/health",
                "key_window": None,
            },
        }
        self.launch = {
            "destination": "gcp-tdx-vm",
            "review_id": REVIEW_ID,
            "owner": OWNER,
            "vm": {
                "image_id": IMAGE_ID,
                "image_sha256": IMAGE_SHA256,
                "measurement_key": MEASUREMENT_KEY_B64,
                "measurement_key_sha256": MEASUREMENT_KEY_SHA256,
                "machine_type": MACHINE,
                "region": REGION,
                "port": 8080,
                "health_path": "/health",
            },
        }
        self.platform = platform_document()
        self.extra_entries = []
        self.platform_status = "active"
        self.requests = []
        self.answers = {}
        self.handlers = {}

    def platform_entry(self, document=None, *, signer=None):
        raw = canon(document if document is not None else self.platform)
        return {
            "selector": {"runtime": "cvm", "tee_type": "tdx", "provider": "gcp"},
            "manifest": b64(raw),
            "manifest_signature": b64((signer or self.manifest_key).sign(raw)),
            "manifest_key": _pem(self.manifest_key).decode(),
            "status": self.platform_status,
        }

    def envelope(self, *, signer=None):
        now = time.time()
        catalog = {
            "schema": "chutes.connection-trust-catalog.v1",
            "environment": self.profile,
            "audience": auth.SITES[self.profile],
            "issued_at": now - 10,
            "expires_at": now + 600,
            "entries": [self.platform_entry(), *self.extra_entries],
        }
        raw = json.dumps(catalog).encode()
        return {"payload": b64(raw), "signature": b64((signer or self.root).sign(raw))}

    def record(self):
        return {
            "schema": "chutes.endpoint-trust-record.v2",
            "endpoint": copy.deepcopy(self.view),
            "launch": copy.deepcopy(self.launch),
            "trust_catalog": self.envelope(),
        }

    def session_class(self):
        site = self

        class Session:
            trust_env = True

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def request(self, method, url, json=None, headers=None, **kwargs):
                assert self.trust_env is False
                return site.handle(method, url, json, headers, **kwargs)

            def post(self, url, json=None, headers=None, **kwargs):
                return self.request("POST", url, json=json, headers=headers, **kwargs)

        return Session

    def handle(self, method, url, json=None, headers=None, **kwargs):
        base = auth.SITES[self.profile] + "/api/compute/cli/"
        assert url.startswith(base), url
        assert method == "POST" and kwargs.get("allow_redirects") is False
        path = url[len(base) :]
        self.requests.append((path, copy.deepcopy(json), dict(headers or {})))
        if path in self.answers:
            answer = self.answers.pop(path)
            return answer(json) if callable(answer) else answer
        if path in self.handlers:
            return self.handlers[path](json)
        if path == "endpoints/trust-record":
            return FakeResponse(200, self.record())
        raise AssertionError(path)

    def install(self, monkeypatch):
        """Route every website request of the client (both request helpers) to this site."""
        from chutes.entrypoint import endpoint as cli

        monkeypatch.setattr(cli.requests, "Session", self.session_class())
        monkeypatch.setattr(auth.requests, "Session", self.session_class())

    @property
    def path(self):
        return self.directory / f"{ENDPOINT_ID}.json"


def save_vm_trust(site, **options):
    """A v3 trust file saved through ``vm_document_from_record`` (the save path)."""
    value = endpoint_trust.vm_document_from_record(
        site.profile,
        ENDPOINT_ID,
        site.record(),
        measurement_key_sha256=options.pop("measurement_key_sha256", MEASUREMENT_KEY_SHA256),
        **options,
    )
    return endpoint_trust.write_once(ENDPOINT_ID, value)
