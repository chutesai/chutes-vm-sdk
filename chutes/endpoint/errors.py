"""The endpoint client's base error, shared by ``chutes.endpoint.client`` and
``chutes.endpoint.crypto`` so that every failure of an endpoint call, an answer that does not open
or bind included, is an :class:`EndpointError`."""


class EndpointError(Exception):
    """Every failure of an endpoint call."""
