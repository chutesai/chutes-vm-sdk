import re
import uuid
from typing import List, Literal
from chutes.image.directive.base_image import FROM
from chutes.image.directive.apt import APT
from chutes.image.directive.add import ADD
from chutes.image.directive.generic_run import RUN
from chutes.image.directive.workdir import WORKDIR
from chutes.image.directive.env import ENV
from chutes.image.directive.user import USER
from chutes.image.directive.maintainer import MAINTAINER
from chutes.image.directive.entrypoint import ENTRYPOINT
from chutes.util.context import is_remote


ComputeType = Literal["cpu", "gpu"]


def image_id_for(username: str, name: str, tag: str, compute_type: str) -> str:
    """Canonical image identity, in exact parity with the validator."""
    normalized_compute = str(compute_type).lower()
    if normalized_compute not in {"cpu", "gpu"}:
        raise ValueError("compute_type must be 'cpu' or 'gpu'")
    identity = f"{username.lower()}/{name}:{tag}:{normalized_compute}".lower()
    return str(uuid.uuid5(uuid.NAMESPACE_OID, identity))


class Image:
    default_base_image = "parachutes/python:3.12"

    def __init__(self, username: str, name: str, tag: str, readme: str = ""):
        """
        Name the image; build its contents with the methods below (``from_base``,
        ``run_command`` and the rest).
        """
        self._name = None
        self._tag = None
        self.name = name
        self.tag = tag
        self.readme = readme
        self.username = username
        self._directives = [
            FROM(self.default_base_image),
        ]

    @property
    def uid(self):
        """GPU image UID; callers with a selected class use :meth:`uid_for`."""
        return self.uid_for("gpu")

    def uid_for(self, compute_type: ComputeType) -> str:
        """Return the deterministic identity for one selected compute class."""
        return image_id_for(self.username, self.name, self.tag, compute_type)

    @property
    def name(self):
        return self._name

    @name.setter
    def name(self, name: str):
        """Name setter with basic validation."""
        if not re.match(r"^[a-z0-9][a-z0-9-_\.]*$", name, re.I):
            raise ValueError(f"Invalid image name: '{name}'")
        self._name = name

    @property
    def tag(self):
        return self._tag

    @tag.setter
    def tag(self, tag: str):
        """Tag setter with basic validation."""
        if not re.match(r"^[a-z0-9][a-z0-9-_\.]*$", tag, re.I):
            raise ValueError(f"Invalid image tag: '{tag}'")
        self._tag = tag

    def __str__(self):
        return "\n".join(list(map(str, self._directives)))

    def from_base(self, base_image: str):
        """Replace the FROM directive with ``base_image``."""
        self._directives = [FROM(base_image)] + [
            directive for directive in self._directives if not isinstance(directive, FROM)
        ]
        return self

    def with_maintainer(self, maintainer: str):
        self._directives += [
            MAINTAINER(maintainer),
        ]
        return self

    def set_user(self, user: str):
        self._directives += [
            USER(user),
        ]
        return self

    def set_workdir(self, directory: str):
        self._directives += [
            WORKDIR(directory),
        ]
        return self

    def with_python(self, version: str = "3.10.15"):
        """Install a particular version of Python."""
        bin_suffix = ".".join(version.split(".")[:2])
        current_workdir = (
            [directive._args for directive in self._directives if isinstance(directive, WORKDIR)]
            or ["/root"]
        )[-1]
        self._directives += [
            APT.update(),
            APT.install(
                [
                    "build-essential",
                    "zlib1g-dev",
                    "libncurses5-dev",
                    "libgdbm-dev",
                    "libnss3-dev",
                    "libssl-dev",
                    "libreadline-dev",
                    "libffi-dev",
                    "libsqlite3-dev",
                    "wget",
                    "libbz2-dev",
                    "libexpat1-dev",
                    "liblzma-dev",
                ]
            ),
            WORKDIR("/usr/src"),
            RUN(f"wget https://www.python.org/ftp/python/{version}/Python-{version}.tgz"),
            RUN(f"tar -xzf Python-{version}.tgz"),
            WORKDIR(f"/usr/src/Python-{version}"),
            RUN(
                "./configure --enable-optimizations --enable-shared --with-system-expat --with-ensurepip=install --prefix=/opt/python"
            ),
            RUN("make -j"),
            RUN("make altinstall"),
            WORKDIR(current_workdir),
            RUN(f"ln -s /opt/python/bin/pip{bin_suffix} /opt/python/bin/pip"),
            RUN(f"ln -s /opt/python/bin/python{bin_suffix} /opt/python/bin/python"),
            RUN("echo /opt/python/lib >> /etc/ld.so.conf && ldconfig"),
            RUN("rm -rf /usr/src/Python*"),
        ]
        return self

    def apt_install(self, package: str | List[str]):
        self._directives += [
            APT.install(package),
        ]
        return self

    def apt_remove(self, package: str | List[str]):
        self._directives += [APT.remove(package)]
        return self

    def with_env(self, key: str, value: str):
        self._directives += [
            ENV(key, value),
        ]
        return self

    def run_command(self, command: str):
        self._directives += [
            RUN(command),
        ]
        return self

    def add(self, *args, **kwargs):
        if is_remote():
            return self
        self._directives += [
            ADD(*args, **kwargs),
        ]
        return self

    def with_entrypoint(self, *args):
        self._directives = [
            directive for directive in self._directives if not isinstance(directive, ENTRYPOINT)
        ] + [ENTRYPOINT(*args)]
        return self
