import glob
import os
import re
from typing import List
from urllib.parse import urlparse
from chutes.image.directive import BaseDirective, DirectiveType

CHECKSUM_RE = re.compile(r"^(?:sha(?:256|384|512)):[a-f0-9]+$")
CHOWN_RE = re.compile(r"^([a-z_][a-z0-9_-]{0,31}|\d+)(:([a-z_][a-z0-9_-]{0,31}|\d+))?$", re.I)
CHMOD_RE = re.compile(r"^([0-7]{3})$")


class ADD(BaseDirective):
    def __init__(
        self,
        source: str,
        dest: str,
        keep_git_dir: bool = False,
        checksum: str = None,
        chown: str = None,
        chmod: str = None,
        exclude: List[str] = None,
        build_dir: str = None,
    ):
        """An ADD directive copying ``source`` (a local glob pattern or a remote URL) to ``dest``.

        ``keep_git_dir`` and ``checksum`` apply to a remote source only; ``exclude`` holds glob
        patterns left out of a local source, and local paths outside ``build_dir`` (default: the
        current directory) are not added. Options are validated by assertion.
        """
        self._build_context = []
        self._type = DirectiveType.ADD
        self._args = ""

        is_url = False
        arguments = []
        if "://" in source:
            try:
                _ = urlparse(source)
                is_url = True
            except ValueError:
                ...

        if is_url:
            if keep_git_dir:
                arguments.append("--keep-git-dir=true")
            if checksum:
                assert CHECKSUM_RE.match(checksum), f"Invalid checksum option: {checksum}"
                arguments.append(f"--checksum={checksum}")
        if chown:
            assert CHOWN_RE.match(chown), f"Invalid chown option: {chown}"
            arguments.append(f"--chown={chown}")
        if chmod:
            assert CHMOD_RE.match(chmod), f"Invalid chmod option: {chmod}"
            arguments.append(f"--chmod={chmod}")

        arguments.append(source)

        if not is_url:
            positive_patterns = list(map(str, glob.glob(source, recursive=True)))
            negative_patterns = set([])
            for pattern in exclude or []:
                for path in glob.glob(pattern, recursive=True):
                    negative_patterns.add(path)
            if not build_dir:
                build_dir = os.getcwd()

            # Update the build context here, since we actually remotely sync the
            # build context and only want to include files that will actually be
            # included in the docker image.
            self._build_context = [
                path
                for path in positive_patterns
                if path not in negative_patterns and os.path.abspath(path).startswith(build_dir)
            ]
            assert self._build_context, (
                f"No (accessible) source paths matched provided pattern '{positive_patterns}' trying to add {source}"
            )

        arguments.append(dest)
        self._args = " ".join(arguments)
