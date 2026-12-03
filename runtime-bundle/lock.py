"""Refresh the wheel section of lock.json for a new SDK wheel (needs uv and network access).

    python3 runtime-bundle/lock.py --sdk-wheel out/runtime-wheel/chutes-<version>-py3-none-any.whl \
        [--constraints FILE] [--exclude-newer YYYY-MM-DD]

The SDK's dependencies are resolved for CPython 3.13 on manylinux x86_64 (binary wheels only),
constrained to the versions lock.json already records (and to --constraints, a pip constraints
file, when given), so an SDK change moves only what it must. To move a recorded package, delete
its entry from lock.json's ``wheels`` first (a --constraints pin that differs from a recorded
version cannot be satisfied). Each package's single best cp313/abi3/py3 manylinux wheel is
recorded with its PyPI URL and sha256. Every other lock.json field (sources, Debian snapshot and
packages, source_date_epoch, bundle_version) is edited by hand and checked by the build. The tool
writes only lock.json; it installs and runs nothing it downloads.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

try:
    from packaging import tags, utils
except ImportError:  # pip vendors packaging
    from pip._vendor.packaging import tags, utils  # type: ignore

HERE = Path(__file__).resolve().parent
GLIBC_MINOR = 41  # Debian 13's glibc, which the bundle ships


def target_tags():
    platforms = [f"manylinux_2_{minor}_x86_64" for minor in range(GLIBC_MINOR, 4, -1)]
    platforms += ["manylinux2014_x86_64", "manylinux2010_x86_64", "manylinux1_x86_64"]
    ordered = list(tags.cpython_tags(python_version=(3, 13), abis=["cp313"], platforms=platforms))
    ordered += list(
        tags.compatible_tags(python_version=(3, 13), interpreter="cp313", platforms=platforms)
    )
    return {tag: index for index, tag in enumerate(ordered)}


def resolve(sdk_wheel, exclude_newer, lock, extra_constraints):
    with tempfile.TemporaryDirectory() as work:
        constraints = Path(work) / "constraints.txt"
        recorded = []
        for wheel in lock.get("wheels", []):
            name, version = utils.parse_wheel_filename(wheel["filename"])[:2]
            recorded.append(f"{name}=={version}")
        if extra_constraints:
            recorded += [
                line.split(" ;")[0].strip()
                for line in Path(extra_constraints).read_text().splitlines()
                if re.match(r"^[A-Za-z0-9_.-]+==", line.strip())
            ]
        constraints.write_text("\n".join(recorded) + "\n")
        requirements = Path(work) / "requirements.in"
        requirements.write_text(str(Path(sdk_wheel).resolve()) + "\n")
        argv = [
            "uv",
            "pip",
            "compile",
            str(requirements),
            "-c",
            str(constraints),
            "--python-version",
            "3.13",
            "--python-platform",
            # uv's newest x86_64 manylinux target; best_wheel then ranks wheels up to glibc 2.41.
            "x86_64-manylinux_2_40",
            "--only-binary",
            ":all:",
            "--no-header",
            "--no-annotate",
        ]
        if exclude_newer:
            argv += ["--exclude-newer", exclude_newer]
        resolved = subprocess.run(argv, check=True, capture_output=True, text=True).stdout
    pins = []
    for line in resolved.splitlines():
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)", line.strip())
        if match:
            pins.append((match[1], match[2]))
    return pins


def best_wheel(name, version, priorities):
    with urllib.request.urlopen(
        f"https://pypi.org/pypi/{name}/{version}/json", timeout=60
    ) as response:
        release = json.load(response)
    candidates = []
    for item in release["urls"]:
        if item["packagetype"] != "bdist_wheel" or item.get("yanked"):
            continue
        _name, _version, _build, wheel_tags = utils.parse_wheel_filename(item["filename"])
        ranks = [priorities[tag] for tag in wheel_tags if tag in priorities]
        if ranks:
            candidates.append(
                (min(ranks), item["filename"], item["url"], item["digests"]["sha256"])
            )
    if not candidates:
        raise SystemExit(f"{name}=={version} has no cp313 manylinux x86_64 wheel")
    _rank, filename, url, sha256 = min(candidates)
    return {"filename": filename, "url": url, "sha256": sha256}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk-wheel", required=True)
    parser.add_argument("--exclude-newer", default="")
    parser.add_argument("--constraints")
    parser.add_argument("--lock", type=Path, default=HERE / "lock.json")
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text())
    priorities = target_tags()
    wheels = [
        best_wheel(name, version, priorities)
        for name, version in resolve(args.sdk_wheel, args.exclude_newer, lock, args.constraints)
    ]
    sdk = Path(args.sdk_wheel)
    lock["sdk_wheel"] = {
        "filename": sdk.name,
        "sha256": hashlib.sha256(sdk.read_bytes()).hexdigest(),
    }
    lock["wheels"] = sorted(wheels, key=lambda wheel: wheel["filename"].lower())
    args.lock.write_text(json.dumps(lock, indent=2) + "\n")
    print(f"locked {len(wheels)} wheels for {sdk.name}")


if __name__ == "__main__":
    sys.exit(main())
