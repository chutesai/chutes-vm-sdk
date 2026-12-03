"""Call a vms.chutes.ai endpoint: verify the instance's runtime statement, then encrypt to it.

``EndpointClient(base_url, endpoint_id, key, trust_file).call(path, body, stream=False)``; see
``chutes.endpoint.client``. The trust file is the one ``chutes endpoint trust save`` writes
(``chutes.endpoint.trust``); the checks are ``chutes.endpoint.verify``'s and the envelope is
``chutes.endpoint.crypto``'s. An endpoint that runs its owner's own Intel TDX VM (trust file v3)
is checked by ``chutes.endpoint.vm_verify``, and a trust file may turn on the extractive-output
check (``chutes.endpoint.extractive``).
"""

from chutes.endpoint.client import (
    EndpointClient,
    EndpointError,
    EndpointHTTPError,
    EndpointOutputRefused,
    EndpointRefusal,
    EndpointVerificationFailed,
    website_view,
)

__all__ = [
    "EndpointClient",
    "EndpointError",
    "EndpointHTTPError",
    "EndpointOutputRefused",
    "EndpointRefusal",
    "EndpointVerificationFailed",
    "website_view",
]
