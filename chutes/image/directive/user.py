from chutes.image.directive import BaseDirective, DirectiveType


class USER(BaseDirective):
    def __init__(self, user: str):
        """A USER directive."""
        self._type = DirectiveType.USER
        self._args = user
        self._build_context = []
