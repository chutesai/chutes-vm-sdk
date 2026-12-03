#!/usr/bin/env python3
"""Build the Chutes runtime bundle and compute its layer pin.

    # The runtime wheel first (make runtime-wheel), then two builds that must give the same bytes.
    python3 runtime-bundle/make-bundle.py build --output out/runtime-bundle --twice

    # The pin chutes/entrypoint/runtime_bundle_pins.json holds for this bundle.
    python3 runtime-bundle/make-bundle.py pin --bundle out/runtime-bundle/chutes-runtime.tar

    # The build context alone (what the Containerfile sees).
    python3 runtime-bundle/make-bundle.py context --output out/runtime-context

``build`` writes the context (this recipe, lock.json, the runtime wheel lock.json pins, and
debian.sources and packages.txt generated from lock.json) and runs ``buildah build`` (or
``--builder podman`` or ``docker``) with a local output. The build needs network access for the
inputs lock.json pins by digest: docker.io, snapshot.debian.org, files.pythonhosted.org,
github.com and cdn.openbsd.org. It prints ``RUNTIME_BUNDLE_SHA256=<sha256 of chutes-runtime.tar>``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from layer_pin import bundle_layer_pin, sha256_file, verify_bundle  # noqa: E402

RECIPE_FILES = ("Containerfile", "build.py", "selftest.py", "launcher.c", "lock.json")
DEFAULT_WHEEL_DIR = ROOT / "out" / "runtime-wheel"


def debian_sources(snapshot: str) -> str:
    stanza = (
        "Types: deb\nURIs: http://snapshot.debian.org/archive/{archive}/{snapshot}\nSuites: {suites}\n"
        "Components: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n"
    )
    return (
        stanza.format(archive="debian", snapshot=snapshot, suites="trixie trixie-updates")
        + "\n"
        + stanza.format(archive="debian-security", snapshot=snapshot, suites="trixie-security")
    )


def write_context(output: Path, sdk_wheel: Path | None) -> dict:
    lock = json.loads((HERE / "lock.json").read_text())
    wheel = sdk_wheel or DEFAULT_WHEEL_DIR
    if wheel.is_dir():
        wheel = wheel / lock["sdk_wheel"]["filename"]
    if not wheel.is_file():
        raise SystemExit(f"{wheel} is missing: build it with `make runtime-wheel`")
    if (
        wheel.name != lock["sdk_wheel"]["filename"]
        or sha256_file(wheel) != lock["sdk_wheel"]["sha256"]
    ):
        raise SystemExit(f"{wheel} is not the SDK wheel lock.json pins")
    output.mkdir(parents=True)
    for name in RECIPE_FILES:
        shutil.copyfile(HERE / name, output / name)
    shutil.copyfile(wheel, output / wheel.name)
    (output / "debian.sources").write_text(debian_sources(lock["debian"]["snapshot"]))
    (output / "packages.txt").write_text(
        "".join(
            f"{name}={version}\n"
            for name, version in sorted(lock["debian"]["build_packages"].items())
        )
    )
    return lock


def run_builder(builder: str, lock: dict, context: Path, output: Path) -> None:
    """Run the Containerfile and put the final stage's files (the bundle tar, its sha256 and
    MANIFEST.json) in ``output``."""
    image = f"DEBIAN_IMAGE={lock['debian']['image']}"
    containerfile = str(context / "Containerfile")
    if builder != "docker":
        subprocess.run(
            [builder, "build", "--layers=false", "--pull=missing", "--network=host",
             "--build-arg", image, "--output", f"type=local,dest={output}",
             "-f", containerfile, str(context)],
            check=True,
        )
        return
    # docker: build the build stage, then copy /out from a stopped container. This needs no
    # BuildKit exporter, so it works with docker's default builder.
    iidfile = context.parent / f"{output.name}.iid"
    subprocess.run(
        ["docker", "build", "--no-cache", "--target", "build", "--iidfile", str(iidfile),
         "--build-arg", image, "-f", containerfile, str(context)],
        check=True,
    )
    image_id = iidfile.read_text().strip()
    container = subprocess.run(
        ["docker", "create", image_id], check=True, capture_output=True, text=True
    ).stdout.strip()
    try:
        output.mkdir(parents=True, exist_ok=True)
        subprocess.run(["docker", "cp", f"{container}:/out/.", str(output)], check=True)
    finally:
        subprocess.run(["docker", "rm", container], check=False, capture_output=True)
        subprocess.run(["docker", "rmi", image_id], check=False, capture_output=True)


def build_once(builder: str, lock: dict, context: Path, output: Path) -> str:
    run_builder(builder, lock, context, output)
    tar = output / "chutes-runtime.tar"
    digest = sha256_file(tar)
    recorded = (output / "chutes-runtime.tar.sha256").read_text().split()[0]
    if digest != recorded:
        raise SystemExit("the built tar differs from the digest the build recorded")
    with open(tar, "rb") as stream:
        verify_bundle(stream, digest)
    return digest


def command_build(args) -> None:
    with tempfile.TemporaryDirectory(prefix="runtime-bundle-") as work:
        context = Path(work) / "context"
        lock = write_context(context, args.sdk_wheel)
        digest = build_once(args.builder, lock, context, args.output)
        print(f"build 1: chutes-runtime.tar sha256 {digest}")
        if args.twice:
            again = build_once(args.builder, lock, context, Path(work) / "second")
            print(f"build 2: chutes-runtime.tar sha256 {again}")
            if again != digest:
                raise SystemExit("the two builds differ; the bundle is not reproducible")
    print(f"RUNTIME_BUNDLE_SHA256={digest}")


def command_pin(args) -> None:
    pin = bundle_layer_pin(args.bundle, args.sha256)
    print(json.dumps(pin, sort_keys=True, separators=(",", ":")))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    context = commands.add_parser("context", help="write the build context")
    context.add_argument("--output", type=Path, required=True)
    context.add_argument("--sdk-wheel", type=Path)
    build = commands.add_parser("build", help="build chutes-runtime.tar")
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--sdk-wheel", type=Path, help="the wheel, or the directory holding it")
    build.add_argument("--builder", choices=("buildah", "podman", "docker"), default="buildah")
    build.add_argument("--twice", action="store_true")
    pin = commands.add_parser("pin", help="print the layer pin of a built bundle")
    pin.add_argument("--bundle", type=Path, required=True)
    pin.add_argument("--sha256")
    args = parser.parse_args()
    if args.command == "context":
        write_context(args.output, args.sdk_wheel)
    elif args.command == "build":
        command_build(args)
    else:
        command_pin(args)


if __name__ == "__main__":
    main()
