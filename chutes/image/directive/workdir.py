from chutes.image.directive import BaseDirective, DirectiveType


class WORKDIR(BaseDirective):
    def __init__(self, workdir: str):
        """A WORKDIR directive."""
        self._type = DirectiveType.WORKDIR
        self._args = workdir
        self._build_context = []
