#!/usr/bin/env python3
"""Build the chutes wheel deterministically from this checkout.

    python scripts/build_wheel.py --output out/wheel [--runtime] [--source-date-epoch N]

Run it with an interpreter whose only build dependency is the pinned setuptools (the Makefile's
build environment). The script copies the package inputs (setup.py, LICENSE, NOTICE,
MANIFEST.in and the files under chutes/) into the output directory, sets every mtime and mode,
and runs ``setup.py bdist_wheel`` there with SOURCE_DATE_EPOCH, so the same checkout gives the
same wheel bytes. It then checks that every module and data file of chutes/ is in the wheel
unchanged. In a git checkout only the files git tracks under chutes/ are copied (from the work
tree), so an untracked file does not reach the wheel; a source tree without .git (an archive) is
copied whole.

``--runtime`` builds the wheel the runtime bundle installs. It is the same source with one
difference: chutes/entrypoint/runtime_bundle_pins.json is an empty pin table. The client reads
that table to check the runtime layer the Chutes validator adds to an encrypted image; code in
the container never reads it, and a bundle cannot contain its own pin. With the table emptied,
the runtime bundle does not depend on the pin, so one commit can carry both the runtime bundle
and its pin.

The default epoch is the ``source_date_epoch`` of runtime-bundle/lock.json. The output directory
must not exist. Prints the wheel's name and sha256 and writes receipt.json beside it.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOP_FILES = ("setup.py", "LICENSE", "NOTICE", "MANIFEST.in")
PINS = "chutes/entrypoint/runtime_bundle_pins.json"
EMPTY_PINS = (
    json.dumps({"schema": "chutes.runtime-bundle-pins.v1", "profiles": {}, "withdrawn": {}}, indent=2)
    + "\n"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def lock_epoch() -> int:
    return int(json.loads((ROOT / "runtime-bundle" / "lock.json").read_text())["source_date_epoch"])


def setup_version(source: Path) -> str:
    output = subprocess.run(
        [sys.executable, "setup.py", "--version"],
        cwd=source,
        env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return output.strip().splitlines()[-1]


def package_files(source: Path) -> list[Path]:
    """The files under chutes/: the tracked ones in a git checkout, otherwise all of them."""
    if not (source / ".git").exists():
        return sorted((source / "chutes").rglob("*"))
    listed = subprocess.run(
        ["git", "-C", str(source), "ls-files", "-z", "--", "chutes"],
        capture_output=True,
        check=True,
    ).stdout
    paths = sorted(source / os.fsdecode(name) for name in listed.split(b"\0") if name)
    missing = [path for path in paths if not os.path.lexists(path)]
    if missing:
        raise SystemExit(f"tracked files are missing from the work tree: {missing[0]}")
    return paths


def stage(source: Path, staged: Path, epoch: int, runtime: bool) -> dict:
    """Copy the package inputs into ``staged`` with fixed modes and mtimes; return their sha256s."""
    paths = [source / name for name in TOP_FILES]
    paths += package_files(source)
    records = {}
    for path in paths:
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise SystemExit(f"package inputs must be regular files: {path}")
        relative = path.relative_to(source).as_posix()
        target = staged / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if runtime and relative == PINS:
            target.write_text(EMPTY_PINS)
        else:
            shutil.copyfile(path, target)
        target.chmod(0o644)
        os.utime(target, (epoch, epoch))
        records[relative] = sha256_file(target)
    return records


def build(source: Path, output: Path, epoch: int, runtime: bool) -> dict:
    if epoch < 315532800:
        raise SystemExit("SOURCE_DATE_EPOCH must be 1980 or later to fit a ZIP timestamp")
    output.mkdir(parents=True, exist_ok=False)
    staged = output / "source"
    staged.mkdir()
    records = stage(source.resolve(strict=True), staged, epoch, runtime)
    version = setup_version(staged)
    wheel_dir = output / "dist"
    wheel_dir.mkdir()
    environment = os.environ | {"SOURCE_DATE_EPOCH": str(epoch), "PYTHONDONTWRITEBYTECODE": "1"}
    with (output / "build.log").open("xb") as log:
        subprocess.run(
            [sys.executable, "setup.py", "bdist_wheel", "--dist-dir", str(wheel_dir.resolve())],
            cwd=staged,
            env=environment,
            umask=0o022,  # the wheel records the modes of the files setuptools writes
            stdout=log,
            stderr=subprocess.STDOUT,
            check=True,
        )
    wheels = list(wheel_dir.glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit("the build did not produce exactly one wheel")
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as archive:
        metadata = BytesParser().parsebytes(archive.read(f"chutes-{version}.dist-info/METADATA"))
        if metadata["Name"] != "chutes" or metadata["Version"] != version:
            raise SystemExit("the wheel's METADATA does not name chutes " + version)
        members = set(archive.namelist())
        for relative, expected in records.items():
            if relative.startswith("chutes/") and (
                relative not in members or sha256_bytes(archive.read(relative)) != expected
            ):
                raise SystemExit(f"the wheel omits or changes {relative}")
    shutil.move(str(wheel), output / wheel.name)
    shutil.rmtree(wheel_dir)
    shutil.rmtree(staged)
    receipt = {
        "schema": "chutes.sdk-wheel-build.v1",
        "variant": "runtime" if runtime else "client",
        "version": version,
        "source_date_epoch": epoch,
        "python": sys.version.split()[0],
        "setuptools": importlib.metadata.version("setuptools"),
        "source_files": records,
        "wheel": wheel.name,
        "wheel_sha256": sha256_file(output / wheel.name),
    }
    (output / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-date-epoch", type=int)
    parser.add_argument("--runtime", action="store_true")
    args = parser.parse_args()
    epoch = args.source_date_epoch if args.source_date_epoch is not None else lock_epoch()
    receipt = build(args.source, args.output, epoch, args.runtime)
    print(f"{receipt['wheel_sha256']}  {receipt['wheel']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
