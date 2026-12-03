"""Pure functions of the Chutes validator's runtime-bundle layer and image import code, for
``chutes image upload`` (encrypted container images).

The image builder cannot read encrypted layers, so the client computes from the plaintext ones
what the builder would: ``scan_base`` (sent as ``base_scan``), ``merge_accounts`` and
``container_configuration`` (sent as ``container_config``); before the key is released it also
recomputes the builder's final configuration (``bundle_config``) and requires the image's to match.

The functions are the validator's code, copied unchanged apart from the imports and two local
references; change both together.
"""

from __future__ import annotations

import gzip
import re
import tarfile
from pathlib import Path

RUNTIME_UID = 1000
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MAX_ACCOUNT_FILE = 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
WATCHED = frozenset(
    {
        "etc",
        "etc/passwd",
        "etc/group",
        "app",
        "app/chutes_container_entry.py",
        "cache",
        "home",
        "bin/bash",
        "usr/bin/bash",
    }
)
LABEL_SHA256 = "ai.chutes.runtime-bundle.sha256"
LABEL_VERSION = "ai.chutes.runtime-bundle.version"
LABEL_SDK = "ai.chutes.runtime-bundle.sdk"
# What the bundle launcher removes from its environment before starting Python (launcher.c); the
# image's own values are kept in container_config["scrubbed_env"] for the job wrapper to give back
# to the application. LD_PRELOAD is cleared in the image config itself.
LAUNCHER_SCRUBBED_PREFIXES = ("LD_", "PYTHON")
LAUNCHER_SCRUBBED_NAMES = frozenset(
    {"GCONV_PATH", "GLIBC_TUNABLES", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"}
)
MAX_SCRUBBED_ENV = 64 * 1024


class BundleError(ValueError):
    """A refusal; the message is a stable ``runtime_bundle_*`` code."""


def scrubbed_image_env(env) -> dict:
    """The image's own values of the variables the launcher removes (LD_PRELOAD excepted)."""
    scrubbed, total = {}, 0
    for item in env or []:
        name, separator, value = item.partition("=")
        if (
            separator
            and name != "LD_PRELOAD"
            and (name.startswith(LAUNCHER_SCRUBBED_PREFIXES) or name in LAUNCHER_SCRUBBED_NAMES)
        ):
            scrubbed[name] = value
            total += len(item)
    if total > MAX_SCRUBBED_ENV:
        raise ValueError("The OCI image environment is invalid")
    return scrubbed


def _member_name(name: str) -> str:
    """The canonical in-image path of a layer member: no leading ``/`` or ``./``; ``..`` refused."""
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise BundleError("runtime_bundle_layer_path_invalid")
    return "/".join(parts)


def _blob_path(layout: Path, digest: str) -> Path:
    algorithm, _, value = digest.partition(":")
    if algorithm != "sha256" or not SHA256.fullmatch(value):
        raise BundleError("runtime_bundle_layout_invalid")
    return Path(layout) / "blobs" / "sha256" / value


def _layer_stream(path: Path):
    with open(path, "rb") as probe:
        magic = probe.read(4)
    if magic[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if magic == b"\x28\xb5\x2f\xfd":
        raise BundleError("runtime_bundle_layer_compression_unsupported")
    return open(path, "rb")


def scan_base(layout, manifest: dict) -> dict:
    """Apply the base layers' headers in order and return the final state of the watched paths.

    Each value is ``{"type": "file" | "dir" | "symlink" | "link" | "other", "data": bytes,
    "target": str}``; whiteouts and opaque directories remove earlier entries. Only
    ``etc/passwd`` and ``etc/group`` contents are kept (bounded).
    """
    state: dict[str, dict] = {}
    for descriptor in manifest["layers"]:
        path = _blob_path(Path(layout), descriptor["digest"])
        with _layer_stream(path) as stream, tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                name = _member_name(member.name)
                directory, _, base = name.rpartition("/")
                if base == ".wh..wh..opq":
                    prefix = directory + "/" if directory else ""
                    for key in [
                        key for key in state if key.startswith(prefix) and key != directory
                    ]:
                        del state[key]
                    continue
                if base.startswith(".wh."):
                    removed = (directory + "/" if directory else "") + base[4:]
                    for key in [
                        key for key in state if key == removed or key.startswith(removed + "/")
                    ]:
                        del state[key]
                    continue
                if name not in WATCHED:
                    continue
                if not member.isdir():
                    # A non-directory hides everything a lower layer had below it.
                    for key in [key for key in state if key.startswith(name + "/")]:
                        del state[key]
                if member.isdir():
                    entry = {"type": "dir"}
                elif member.issym():
                    entry = {"type": "symlink", "target": member.linkname}
                elif member.islnk():
                    entry = {"type": "link", "target": member.linkname}
                elif member.isreg():
                    entry = {"type": "file"}
                    if name in ("etc/passwd", "etc/group"):
                        if member.size > MAX_ACCOUNT_FILE:
                            raise BundleError("runtime_bundle_account_file_invalid")
                        entry["data"] = archive.extractfile(member).read()
                else:
                    entry = {"type": "other"}
                if member.isdir() and state.get(name, {}).get("type") == "dir":
                    continue
                state[name] = entry
                archive.members.clear()
    return state


def _rows(text: str, width: int) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != width or not fields[0]:
            raise BundleError("runtime_bundle_account_file_invalid")
        rows.append(fields)
    return rows


def _account_text(state: dict, name: str) -> str:
    entry = state.get(name)
    if entry is None:
        return ""
    if entry["type"] != "file":
        raise BundleError("runtime_bundle_account_file_invalid")
    try:
        return entry["data"].decode("utf-8")
    except UnicodeDecodeError:
        raise BundleError("runtime_bundle_account_file_invalid") from None


def merge_accounts(passwd: str, group: str, *, shell: str, home: str) -> tuple[str, str, list[str]]:
    """Return (passwd, group, added) with chutes 1000:1000, root and nobody present.

    An existing ``chutes`` account or group must already be ID 1000; any other ID is refused.
    Other accounts are kept byte for byte.
    """
    users = _rows(passwd, 7)
    groups = _rows(group, 4)
    # getpwnam returns the first row of a name and a dict the last; never let them disagree.
    for rows, names in ((users, ("root", "chutes", "nobody")), (groups, ("root", "chutes"))):
        for name in names:
            if sum(row[0] == name for row in rows) > 1:
                raise BundleError("runtime_bundle_account_file_invalid")
    added = []
    user_names = {row[0]: row for row in users}
    group_names = {row[0]: row for row in groups}
    group_ids = {row[2] for row in groups}
    chutes_group = group_names.get("chutes")
    if chutes_group is not None and chutes_group[2] != str(RUNTIME_UID):
        raise BundleError("runtime_bundle_chutes_account_conflict")
    chutes_user = user_names.get("chutes")
    if chutes_user is not None and (chutes_user[2], chutes_user[3]) != (str(RUNTIME_UID),) * 2:
        raise BundleError("runtime_bundle_chutes_account_conflict")
    new_users, new_groups = [], []
    if "root" not in user_names:
        new_users.append("root:x:0:0:root:/root:/bin/sh")
        added.append("user root")
    if "root" not in group_names and "0" not in group_ids:
        new_groups.append("root:x:0:")
        added.append("group root")
    if chutes_group is None:
        new_groups.append(f"chutes:x:{RUNTIME_UID}:")
        added.append("group chutes" + (" (non-unique)" if str(RUNTIME_UID) in group_ids else ""))
    if chutes_user is None:
        taken = any(row[2] == str(RUNTIME_UID) for row in users)
        new_users.append(f"chutes:x:{RUNTIME_UID}:{RUNTIME_UID}:Chutes:{home}:{shell}")
        added.append("user chutes" + (" (non-unique)" if taken else ""))
    if "nobody" not in user_names:
        new_users.append("nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin")
        added.append("user nobody")
    if "65534" not in group_ids and "nogroup" not in group_names and "nobody" not in group_names:
        new_groups.append("nogroup:x:65534:")
        added.append("group nogroup")

    def join(text, lines):
        if not lines:
            return text
        prefix = text if not text or text.endswith("\n") else text + "\n"
        return prefix + "".join(line + "\n" for line in lines)

    return join(passwd, new_users), join(group, new_groups), added


def _login_shell(state: dict) -> str:
    for path in ("bin/bash", "usr/bin/bash"):
        if path in state and state[path]["type"] in ("file", "symlink", "link"):
            return "/" + path
    return "/bin/sh"


def _path_with_bundle(env: list) -> list:
    """/chutes/bin first on PATH, and LD_PRELOAD cleared (the image builder's ENV LD_PRELOAD="")."""
    result, seen = [], False
    for item in env:
        if isinstance(item, str) and item.startswith("LD_PRELOAD="):
            continue
        if isinstance(item, str) and item.startswith("PATH="):
            if seen:
                continue
            seen = True
            value = item[5:] or DEFAULT_PATH
            parts = [part for part in value.split(":") if part != "/chutes/bin"]
            result.append("PATH=" + ":".join(["/chutes/bin", *parts]))
        else:
            result.append(item)
    if not seen:
        result.append("PATH=/chutes/bin:" + DEFAULT_PATH)
    result.append("LD_PRELOAD=")
    return result


def bundle_config(config, bundle, bundle_sha256, layer) -> dict:
    """The image builder's final config for ``config`` (its image writer's config transform):
    ``bundle`` is the bundle manifest's ``bundle_version`` and ``sdk.version``, ``layer`` the
    image's ``diff_ids`` and the bundle layer's ``diff_id``."""
    image_config = dict(config.get("config") or {})
    image_config["Env"] = _path_with_bundle(list(image_config.get("Env") or []))
    image_config["User"] = f"{RUNTIME_UID}:{RUNTIME_UID}"
    image_config["WorkingDir"] = "/app"
    image_config.pop("Entrypoint", None)
    image_config.pop("Cmd", None)
    labels = dict(image_config.get("Labels") or {})
    labels.update(
        {
            LABEL_SHA256: bundle_sha256,
            LABEL_VERSION: str(bundle.get("bundle_version", "")),
            LABEL_SDK: str((bundle.get("sdk") or {}).get("version", "")),
        }
    )
    image_config["Labels"] = labels
    new_config = dict(config)
    new_config["config"] = image_config
    new_config["rootfs"] = {"type": "layers", "diff_ids": [*layer["diff_ids"], layer["diff_id"]]}
    history = list(config.get("history") or [])
    history.append(
        {
            "created_by": f"chutes runtime bundle {bundle.get('bundle_version')} sha256:{bundle_sha256}",
            "comment": "added by the Chutes forge without running image code",
        }
    )
    new_config["history"] = history
    return new_config


# --- Image import configuration ------------------------------------------------------------------


def container_configuration(document, *, allow_missing_command=False):
    if (
        not isinstance(document, dict)
        or document.get("os") != "linux"
        or document.get("architecture") != "amd64"
    ):
        raise ValueError("OCI imports require one Linux amd64 image")
    config = document.get("config")
    if not isinstance(config, dict):
        raise ValueError("The OCI image has no process configuration")
    result = {}
    for wire, source in (("entrypoint", "Entrypoint"), ("cmd", "Cmd")):
        value = config.get(source) or []
        if (
            not isinstance(value, list)
            or len(value) > 128
            or any(not isinstance(arg, str) or len(arg) > 4096 or "\0" in arg for arg in value)
        ):
            raise ValueError("The OCI image process must use bounded argument arrays")
        result[wire] = value
    if not allow_missing_command and not result["entrypoint"] and not result["cmd"]:
        raise ValueError("The OCI image must declare an entrypoint or command")
    workdir = config.get("WorkingDir") or "/"
    if (
        not isinstance(workdir, str)
        or not workdir.startswith("/")
        or len(workdir) > 1024
        or any(ord(c) < 32 for c in workdir)
    ):
        raise ValueError("The OCI image working directory is invalid")
    result["working_dir"] = workdir
    user = config.get("User") or "root"
    if not isinstance(user, str) or len(user) > 128 or any(ord(c) < 32 for c in user):
        raise ValueError("The OCI image user is invalid")
    result["original_user"] = user
    env = config.get("Env") or []
    if not isinstance(env, list) or any(not isinstance(item, str) for item in env):
        raise ValueError("The OCI image environment is invalid")
    paths = [item[5:] for item in env if item.startswith("PATH=")]
    original_path = (
        paths[-1] if paths else "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    if len(original_path) > 4096 or any(ord(c) < 32 for c in original_path):
        raise ValueError("The OCI image executable path is invalid")
    result["original_path"] = original_path
    # The bundle launcher clears these for its own Python; the job wrapper gives the image's
    # values back to the application.
    result["scrubbed_env"] = scrubbed_image_env(env)
    exposed = config.get("ExposedPorts") or {}
    if not isinstance(exposed, dict) or len(exposed) > 128:
        raise ValueError("The OCI exposed port declaration is invalid")
    result["exposed_ports"] = sorted(
        {
            int(port.split("/")[0])
            for port in exposed
            if isinstance(port, str)
            and re.fullmatch(r"[1-9][0-9]{0,4}/tcp", port)
            and 1 <= int(port.split("/")[0]) <= 65535
            and int(port.split("/")[0]) not in {2202, 8001, 8002}
        }
    )
    if allow_missing_command:
        if any(
            not isinstance(port, str) or len(port) > 128 or any(ord(c) < 32 for c in port)
            for port in exposed
        ):
            raise ValueError("The OCI exposed port declaration is invalid")
        # Retain unsupported declarations so preparation asks instead of silently
        # dropping UDP/reserved ports or truncating a service's declared ports.
        result["declared_ports"] = sorted(exposed)
    return result
