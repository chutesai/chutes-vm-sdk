from chutes.image.directive import BaseDirective, DirectiveType


class MAINTAINER(BaseDirective):
    def __init__(self, maintainer: str):
        """A MAINTAINER directive."""
        self._type = DirectiveType.MAINTAINER
        self._args = maintainer
        self._build_context = []
