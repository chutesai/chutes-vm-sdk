"""Synthetic inputs for the endpoint client (``chutes.endpoint``; no network, no real hardware):
:func:`endpoint_document` (a ``chutes.endpoint-trust.v1`` document), :class:`Instance` (an
endpoint instance whose ``serve`` runs the SDK's real E2E v2 instance side) and
:class:`FakeValidator` (the site validator's endpoint routes, every request recorded).
"""

from __future__ import annotations

import base64
import copy
import gzip
import json
import secrets
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import ed25519

from chutes.endpoint import trust as endpoint_trust
from chutes.entrypoint import cpu_e2e, endpoint_e2e, owner_trust
from chutes.entrypoint.cpu_e2e import CpuE2EHandle
from runtime_statement_support import (
    CHUTE_ID,
    CODE,
    DIGEST,
    IDENTITY,
    JOB_A,
    MANIFEST_BYTES,
    OWNER,
    TDX_DEPLOY_MANIFEST_BYTES,
    Placement,
    tdx_placement,
    trust_document,
)

ENDPOINT_ID = CHUTE_ID
KEY = "cek_" + "a" * 32 + "_" + "b" * 43
# The isolated endpoint's caller account (the one holding KEY).
CALLER = "12121212-1212-4212-8212-121212121212"
OTHER_CALLER = "13131313-1313-4313-8313-131313131313"
PUBLISHER = ed25519.Ed25519PrivateKey.generate()
ROUTES = [{"path": "/v1/compress", "stream": False}, {"path": "/v1/stream", "stream": True}]
# The runtime's E2E path map for ROUTES, as the endpoint's generated cords declare them.
ROUTE_MAP = {
    (route["path"], "POST", route["stream"]): f"/endpoint_{index}"
    for index, route in enumerate(ROUTES)
}
# The validator's listing ``gcp_identity`` for a GCP SEV-SNP member: its five names, the ids as
# integers.
LISTED_GCP_IDENTITY = {
    **IDENTITY,
    "expected_project_number": 100000000001,
    "expected_instance_name": "chutes-run-snp-4-a",
}
VMS_ORIGIN = "https://vms.chutes.ai"


def gcp_deployment(tee="sev-snp", *, profile="vms"):
    value = trust_document(
        job_id=JOB_A,
        tee=tee,
        manifest=TDX_DEPLOY_MANIFEST_BYTES if tee == "tdx" else MANIFEST_BYTES,
        publisher=PUBLISHER,
    )
    if profile == "vms":
        value["saved"].update(profile="vms", origin=VMS_ORIGIN)
    return value


def deployment_block(document):
    """The endpoint file's ``deployment`` block of a ``chutes.owner-trust.v2`` document (GCP or
    bare-metal pool): its platform, instance policy, manifest and anchors blocks, and its review,
    job and workload."""
    bare_metal = document["mode"] == owner_trust.BARE_METAL_MODE
    workload = document["workload"]
    return {
        "destination": "bare_metal" if bare_metal else "gcp",
        "review_id": document["review"]["review_id"],
        "job_id": document["review"]["job_id"],
        "workload": {
            "image_id": workload["image_id"],
            "container_manifest_digest": workload["container_manifest_digest"],
            "code_sha256": workload["code_sha256"],
        },
        "platform": copy.deepcopy(document["platform"]),
        "instance_policy": copy.deepcopy(document["instance_policy"]),
        "manifest": copy.deepcopy(document["manifest"]),
        "anchors": copy.deepcopy(document["anchors"]),
    }


def endpoint_document(
    document, *, mode="isolated", routes=None, digests=None, codes=None, callers=None
):
    """A ``chutes.endpoint-trust.v1`` document around a deployment's v2 trust document, saved under
    that document's profile; an isolated endpoint's callers default to :data:`CALLER`."""
    saved = document["saved"]
    deployment = deployment_block(document)
    return {
        "schema": endpoint_trust.SCHEMA,
        "saved": {
            "at": 1792250005.0,
            "client": "test",
            "profile": saved["profile"],
            "origin": saved["origin"],
            "validator_origin": endpoint_trust.VALIDATOR_ORIGINS.get(saved["profile"]),
        },
        "endpoint": {
            "endpoint_id": ENDPOINT_ID,
            "owner": document["owner"],
            "mode": mode,
            "routes": copy.deepcopy(routes or ROUTES),
            "callers": sorted(
                callers if callers is not None else ([CALLER] if mode == "isolated" else [])
            ),
        },
        "pins": {
            "image_digests": list(digests or [deployment["workload"]["container_manifest_digest"]]),
            "code_sha256s": list(codes or [deployment["workload"]["code_sha256"]]),
            "container_root": False,
        },
        "deployment": deployment,
    }


def endpoint_view(value, **changes):
    """The validator's view of the endpoint a ``chutes.endpoint-trust.v1`` document names (as the
    website relays it to a caller)."""
    endpoint = value["endpoint"]
    view = {
        "endpoint_id": endpoint["endpoint_id"],
        "chute_id": endpoint["endpoint_id"],
        "owner_id": endpoint["owner"],
        "name": None,
        "mode": endpoint["mode"],
        "port": 8080,
        "routes": copy.deepcopy(endpoint["routes"]),
        "callers": list(endpoint["callers"]),
        "role": "caller",
        "state": "active",
        "disabled_reason": None,
        "created_at": "2026-11-06T00:00:00Z",
        "instance_ids": [],
        "limits": {},
        "e2e_required": endpoint["mode"] == "isolated",
        "live": True,
    }
    view.update(changes)
    return view


def endpoint_trust_object(value, path="/nonexistent/endpoint.json"):
    endpoint_trust.validate(value)
    return endpoint_trust.EndpointTrust(path, owner_trust.canonical_bytes(value), value)


def write_endpoint_trust(directory, value):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    path = directory / f"{value['endpoint']['endpoint_id']}.json"
    path.write_bytes(owner_trust.canonical_bytes(value))
    path.chmod(0o600)
    return path


def isolation_statement(attest, callers, **changes):
    """``workload.endpoint_isolation`` as the measured agent states it for ``callers``."""
    module = attest.statement
    return {
        "mode": "isolated",
        "callers_sha256": module.endpoint_callers_sha256(sorted(callers)),
        "enforced": list(module.ENDPOINT_ISOLATION_ENFORCED),
        **changes,
    }


class Instance:
    """One endpoint instance: a placement whose statements name the endpoint and the E2E key of
    ``handle`` (a real ``CpuE2EHandle``). ``isolation_callers``: the caller set whose guest-enforced
    isolation the statements state (``workload.endpoint_isolation``), by default an isolated
    endpoint's :data:`CALLER`; None states none (owner mode, or a guest that states no
    isolation)."""

    def __init__(self, tee="sev-snp", *, placement=None, isolation_callers=(CALLER,)):
        self.tee = tee
        self.placement = placement or (tdx_placement("A") if tee == "tdx" else Placement("A"))
        self.handle = CpuE2EHandle()
        self.e2e_pubkey = self.handle.e2e_init()
        self.mutate = None  # a function of the statement value, applied after the defaults
        self.evidence_options = {}
        self.replay = endpoint_e2e.ReplayCache()
        # A function of a stream's SSE event lines (bytes, sealed), applied before they are sent.
        self.stream_mutate = None
        self.isolation_callers = None if isolation_callers is None else sorted(isolation_callers)

    @property
    def instance_id(self):
        return self.placement.instance_id

    @property
    def own(self):
        """The runtime's own identity: a job's (v2 required), this endpoint, this instance."""
        return endpoint_e2e.Identity(
            required=True, endpoint_id=ENDPOINT_ID, instance_id=self.instance_id
        )

    def serve(self, presented_path, blob, app):
        """``(response, received)``: the runtime opens, checks and admits the v2 request (a
        refusal is the relay's plaintext JSON), calls ``app`` with the bound path and body, and
        seals its answer; the response is in the relay's forms (a sealed answer as the blob
        alone with its status, a stream's SSE lines split across network chunks)."""
        handle = self.handle
        ctx = handle.e2e_new_ctx()
        try:
            opened = endpoint_e2e.open_request(
                handle,
                ctx,
                blob,
                presented_path=presented_path,
                method="POST",
                routes=ROUTE_MAP,
                cache=self.replay,
                own=self.own,
            )
        except endpoint_e2e.Refusal as exc:
            return FakeResponse(exc.status, endpoint_e2e.refusal_body(exc)), None
        body = opened.body
        if opened.stream:
            body["stream_options"] = {"include_usage": True, "continuous_usage_stats": True}
        answer = app(opened.path, body)
        if isinstance(answer, list):
            lines = [sse("e2e_init", handle.e2e_stream_begin_v2(ctx))]
            sealed = [(cpu_e2e.CHUNK_HEAD, cpu_e2e.status_header(200))]
            sealed += [(cpu_e2e.CHUNK_DATA, piece) for piece in answer]
            sealed.append((cpu_e2e.CHUNK_END, b""))
            for kind, payload in sealed:
                lines.append(sse("e2e", handle.e2e_stream_chunk_v2(ctx, kind, payload)))
            if self.stream_mutate is not None:
                lines = self.stream_mutate(lines)
            # Split across chunk boundaries as a network would.
            joined = b"".join(lines)
            return (
                FakeResponse(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    chunks=[joined[i : i + 97] for i in range(0, len(joined), 97)],
                ),
                body,
            )
        status, value = answer if isinstance(answer, tuple) else (200, answer)
        plain = cpu_e2e.encode_answer(status, json.dumps(value).encode())
        blob = handle.e2e_encrypt_response_v2(ctx, gzip.compress(plain))
        return (
            FakeResponse(status, blob, headers={"Content-Type": "application/octet-stream"}),
            body,
        )

    def entry(self, **changes):
        """A listing entry in the validator's shape: both identity inputs always present, null
        where they do not apply (the token on GCP TDX, the GCE identity on GCP SEV-SNP, neither
        on bare metal)."""
        value = {
            "instance_id": self.instance_id,
            "e2e_pubkey": self.e2e_pubkey,
            "serving_spki_sha256": self.placement.serving_spki,
            "model_a_identity": self.placement.model_a_token() if self.tee == "tdx" else None,
            "gcp_identity": dict(LISTED_GCP_IDENTITY) if self.tee == "sev-snp" else None,
            "nonces": [secrets.token_urlsafe(24) for _ in range(10)],
        }
        value.update(changes)
        return value

    def evidence(self, attest, nonce, **options):
        def change(value):
            value["keys"]["e2e_pubkey"] = self.e2e_pubkey
            value["workload"].update(owner=OWNER, chute_id=ENDPOINT_ID, kind="job")
            if self.isolation_callers is not None:
                value["workload"]["endpoint_isolation"] = isolation_statement(
                    attest, self.isolation_callers
                )
            if self.mutate is not None:
                self.mutate(value)

        # The vms profile accepts no ``dev_flags``: the statement states none unless a test
        # names one.
        return self.placement.evidence(
            attest, nonce, mutate=change, **{"dev_flags": (), **self.evidence_options, **options}
        )


def sse(name, raw):
    """One SSE event line as the runtime writes it (orjson's compact form)."""
    value = json.dumps({name: base64.b64encode(raw).decode()}, separators=(",", ":"))
    return f"data: {value}\n\n".encode()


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
        for chunk in self._chunks:
            if callable(chunk):
                chunk = chunk()
            yield chunk


def echo_app(path, body):
    """The application behind the routes: its answer names what it received."""
    if path == "/v1/stream":
        return [
            f"data: {json.dumps({'n': n, 'got': body.get('text')})}\n\n".encode() for n in range(3)
        ] + [b"data: [DONE]\n\n"]
    return {"path": path, "received": body}


class FakeValidator:
    """The endpoint routes of the site validator for one instance."""

    def __init__(self, attest, instance, *, app=echo_app):
        self.attest, self.instance, self.app = attest, instance, app
        self.events = []
        self.requests = []
        self.issued_nonces = set()
        self.entry_changes = {}
        self.answers = {}  # route -> FakeResponse or callable(request) -> FakeResponse, once
        self.verify_seen = []
        self.blobs = []  # every E2E request blob relayed, in order

    def session(self, website=None):
        """A fake ``requests.Session``: the site validator's endpoint routes, and with ``website``
        (a function of method, url, json and headers) the website's routes too."""
        validator = self

        class Session:
            trust_env = True
            verify = True

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def request(
                self, method, url, params=None, headers=None, data=None, json=None, **kwargs
            ):
                if website is not None and not url.startswith(endpoint_trust.VALIDATOR_ORIGINS["vms"] + "/"):
                    return website(method, url, json, headers or {}, **kwargs)
                validator.verify_seen.append((self.trust_env, kwargs.get("verify"), self.verify))
                return validator.handle(method, url, params or {}, headers or {}, data, json)

            def close(self):
                pass

        return Session()

    def _route(self, url):
        path = urlsplit(url).path
        prefix = f"/endpoints/{ENDPOINT_ID}"
        assert path.startswith(prefix), path
        return path[len(prefix) :]

    def handle(self, method, url, params, headers, data, json_body):
        route = self._route(url)
        name = route.split("/")[1]
        self.events.append(name)
        self.requests.append(
            {
                "method": method,
                "route": route,
                "params": params,
                "headers": dict(headers),
                "data": data,
                "json": json_body,
            }
        )
        assert headers.get("X-Chutes-Endpoint-Key") == KEY
        once = self.answers.pop(name, None)
        if once is not None:
            return once(self.requests[-1]) if callable(once) else once
        if method == "GET" and route == "/instances":
            entry = self.instance.entry(**self.entry_changes)
            self.issued_nonces.update(entry["nonces"])
            return FakeResponse(
                200,
                {
                    "endpoint_id": ENDPOINT_ID,
                    "instances": [entry],
                    "nonce_expires_in": 60,
                    "nonce_expires_at": 0,
                },
            )
        if method == "GET" and route == "/evidence":
            assert params["instance_id"] == self.instance.instance_id
            return FakeResponse(200, self.instance.evidence(self.attest, params["nonce"]))
        if method == "POST" and route == "/e2e":
            return self._e2e(headers, data)
        if method == "POST" and route.startswith("/call/"):
            path = route[len("/call") :]
            answer = self.app(path, json_body)
            if isinstance(answer, list):
                return FakeResponse(
                    200, headers={"Content-Type": "text/event-stream"}, chunks=answer
                )
            return FakeResponse(200, answer)
        raise AssertionError(f"unexpected {method} {route}")

    def _e2e(self, headers, data):
        assert headers["X-Instance-Id"] == self.instance.instance_id
        nonce = headers["X-E2E-Nonce"]
        if nonce not in self.issued_nonces:
            return FakeResponse(403, {"detail": {"code": "endpoint_nonce_invalid"}})
        self.issued_nonces.discard(nonce)
        self.blobs.append(data)
        # The relay passes the blob on unchanged, with the route path as its own header; an
        # error after the request opened is the instance's sealed answer, relayed as the blob alone
        # with the upstream status; a refusal as its JSON.
        response, received = self.instance.serve(headers["X-E2E-Path"], data, self.app)
        if received is not None:
            self.received = received
        return response


__all__ = [
    "CALLER",
    "CODE",
    "DIGEST",
    "ENDPOINT_ID",
    "FakeResponse",
    "FakeValidator",
    "Instance",
    "KEY",
    "LISTED_GCP_IDENTITY",
    "OTHER_CALLER",
    "OWNER",
    "ROUTES",
    "endpoint_document",
    "endpoint_trust_object",
    "endpoint_view",
    "gcp_deployment",
    "isolation_statement",
    "write_endpoint_trust",
]
