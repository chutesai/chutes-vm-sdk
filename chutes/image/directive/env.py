import re
from chutes.image.directive import BaseDirective, DirectiveType

ENV_KEY_RE = re.compile(r"^([a-z_][a-z0-9_]*)$", re.I)


class ENV(BaseDirective):
    def __init__(self, key: str, value: str):
        """An ENV directive setting ``key`` to ``value``."""
        assert ENV_KEY_RE.match(key), f"Invalid variable name: {key}"
        self._type = DirectiveType.ENV
        self._args = f"{key}={value}"
        self._build_context = []
