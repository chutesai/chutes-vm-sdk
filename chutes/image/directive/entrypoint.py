import json
from typing import List
from chutes.image.directive import BaseDirective, DirectiveType


class ENTRYPOINT(BaseDirective):
    def __init__(self, args: str | List[str]):
        """An ENTRYPOINT directive from a string or a list of strings."""
        self._type = DirectiveType.ENTRYPOINT
        command = [args] if isinstance(args, str) else args
        self._args = json.dumps(command)
        self._build_context = []
