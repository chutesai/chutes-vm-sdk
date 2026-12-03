from chutes.image.directive import BaseDirective, DirectiveType


class RUN(BaseDirective):
    def __init__(self, command: str):
        """An arbitrary RUN command."""
        self._type = DirectiveType.RUN
        self._args = command
        self._build_context = []
