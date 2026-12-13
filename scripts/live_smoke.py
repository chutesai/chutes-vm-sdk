#!/usr/bin/env python3
"""Opt-in live smoke of the vms commands against vms.chutes.ai, with a vms API key read from a file.

    CHUTES_VMS_LIVE_SMOKE=1 python3 scripts/live_smoke.py --key-file PATH [--cli vms] [--keep-state]

It runs, each with --json, and reads every result and exit code:

    doctor, auth status, whoami, offers, billing, ssh-key add/list/rm, image imports, vm list,
    run (the cheapest bare-metal container: 2 vCPU, 2 GiB, an OS card; waits and verifies),
    ps, get, verify, stop --wait, rm --yes, ps --all

and removes what it made (the container and the SSH key) in a final step whatever happened. The
key goes to the commands only through CHUTES_VMS_API_KEY; it is never printed or written. Trust
files and keys the commands make go to a new temporary directory (removed at the end unless
--keep-state). It prints one JSON summary: each step's command, exit code and the result fields it
checked. Exit 0 when every step passed."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

KEY = re.compile(r"cvk_[0-9a-f]{16}_[A-Za-z0-9_-]{43}")


def read_key(path: str) -> str:
    with open(path, "r", encoding="utf-8") as stream:
        value = stream.read(4096).strip()
    if not KEY.fullmatch(value):
        raise SystemExit(f"{path} does not hold a vms API key (cvk_...).")
    return value


class Smoke:
    def __init__(self, cli, key, state, os_card, timeout):
        self.cli, self.os_card, self.timeout = cli, os_card, timeout
        self.env = {
            **{name: value for name, value in os.environ.items() if not name.startswith("CHUTES_")},
            "CHUTES_VMS_API_KEY": key,
            "CHUTES_PROFILE_DIR": os.path.join(state, "profiles"),
            "CHUTES_TRUST_DIR": os.path.join(state, "trust"),
            "CHUTES_OWNER_VM_DIR": os.path.join(state, "owner-vm"),
            "NO_COLOR": "1",
        }
        os.makedirs(self.env["CHUTES_PROFILE_DIR"], mode=0o700, exist_ok=True)
        self.steps, self.container, self.ssh_key = [], None, None

    def run(self, name, *arguments, expect=(0,), check=None):
        started = time.time()
        completed = subprocess.run(  # noqa: S603 - fixed argv
            [*self.cli, *arguments, "--json"], env=self.env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=self.timeout + 600,
        )
        document = None
        lines = completed.stdout.strip().splitlines()
        if lines:
            try:
                document = json.loads(lines[-1])
            except ValueError:
                document = None
        error = None
        if completed.returncode != 0 and completed.stderr.strip():
            try:
                error = json.loads(completed.stderr.strip().splitlines()[-1]).get("error")
            except ValueError:
                error = {"text": completed.stderr.strip().splitlines()[-1][:500]}
        step = {
            "step": name,
            "command": " ".join(["vms", *arguments, "--json"]),
            "exit_code": completed.returncode,
            "seconds": round(time.time() - started, 1),
            "passed": completed.returncode in expect,
            "error": error,
        }
        if document is not None and check is not None and step["passed"]:
            try:
                step["checked"] = check(document)
            except (AssertionError, KeyError, TypeError) as exc:
                step["passed"], step["checked"] = False, f"check failed: {exc}"
        self.steps.append(step)
        print(json.dumps({"step": name, "exit_code": completed.returncode, "passed": step["passed"]}),
              file=sys.stderr, flush=True)
        return document if step["passed"] else None

    def main(self, keep_container=False):
        self.run("doctor", "doctor", expect=(0, 1), check=lambda d: {"passed": d["passed"]})
        self.run("auth status", "auth", "status", check=lambda d: {"credential": d["credential"], "scopes": d["scopes"]})
        who = self.run("whoami", "whoami", check=lambda d: {"username": d["username"], "scopes": d["key"]["scopes"],
                                                            "available_usd": d["balance"].get("available_usd")})
        if who is None:
            return
        offers = self.run("offers", "offers", "--where", "bare-metal",
                          check=lambda d: {"cheapest": d["items"][0]["id"], "hourly_usd": d["items"][0]["hourly_usd"]})
        self.run("billing", "billing", check=lambda d: {"available": d.get("available")})
        key = self.run("ssh-key add", "ssh-key", "add", f"smoke-{uuid.uuid4().hex[:8]}",
                       check=lambda d: {"id": d["id"], "fingerprint": d["fingerprint"]})
        if key is not None:
            self.ssh_key = key["id"]
        self.run("ssh-key list", "ssh-key", "list", check=lambda d: {"count": len(d["items"])})
        self.run("image imports", "image", "imports", check=lambda d: {"count": len(d["items"])})
        self.run("vm list", "vm", "list", check=lambda d: {"count": len(d["items"])})
        if offers is None:
            return

        def created(d):
            assert d["verified"] is True and d["phase"] == "running", d.get("phase")
            assert d["policy"]["accepted"] is True
            return {"id": d["id"], "where": d["where"], "tee": d["tee"], "verified": d["verified"],
                    "trust_mode": d["policy"]["trust_mode"], "hourly_usd": d["price"]["hourly_usd"],
                    "account_price": d["price"]["account"], "checks": len((d["verification"] or {}).get("checks") or [])}

        key = f"smoke-{uuid.uuid4()}"
        container = self.run(
            "run", "run", self.os_card, "--where", "bare-metal", "--vcpus", "2", "--memory", "2",
            "--name", "cli-smoke", "--timeout", f"{self.timeout}s", "--idempotency-key", key, check=created,
        )
        if container is None:
            # A failed or timed-out run still names what it made: remove it below.
            last = self.steps[-1].get("error") or {}
            resource = ((last.get("details") or {}).get("resource") or {})
            self.container = resource.get("id")
            return
        self.container = container["id"]
        self.run("ps", "ps", check=lambda d: {"listed": any(item["id"] == self.container for item in d["items"])})
        self.run("get", "get", self.container, check=lambda d: {"phase": d["phase"], "trust_file": bool(d["trust_file"])})
        self.run("verify", "verify", self.container, check=lambda d: {"verified": d["verified"]})
        if keep_container:
            return
        self.run("stop", "stop", self.container, "--wait", check=lambda d: {"phase": d["phase"]})

    def cleanup(self, keep_container=False):
        if self.container is not None and not keep_container:
            self.run("rm", "rm", self.container, "--yes", "--timeout", "30m",
                     check=lambda d: {"removed": d["removed"], "phase": d["phase"]})
            self.run("ps --all", "ps", "--all",
                     check=lambda d: {"still_listed": any(item["id"] == self.container for item in d["items"])})
        if self.ssh_key is not None:
            self.run("ssh-key rm", "ssh-key", "rm", self.ssh_key, "--yes", check=lambda d: {"removed": d["removed"]})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--key-file", required=True, help="A file holding the vms API key (compute scope).")
    parser.add_argument("--cli", default="vms", help="The client command (default: vms on PATH).")
    parser.add_argument("--os", default="alpine-3.24", dest="os_card", help="The OS card to run (default alpine-3.24).")
    parser.add_argument("--timeout", type=int, default=2700, help="How long run waits, in seconds.")
    parser.add_argument("--keep-state", action="store_true", help="Keep the temporary state directory.")
    arguments = parser.parse_args()
    if os.environ.get("CHUTES_VMS_LIVE_SMOKE") != "1":
        print("Set CHUTES_VMS_LIVE_SMOKE=1: this smoke creates, verifies and removes a billed container.",
              file=sys.stderr)
        return 2
    key = read_key(arguments.key_file)
    state = tempfile.mkdtemp(prefix="vms-smoke-")
    os.chmod(state, 0o700)
    cli = arguments.cli.split()
    if shutil.which(cli[0]) is None and not os.path.exists(cli[0]):
        print(f"{cli[0]} is not on PATH", file=sys.stderr)
        return 2
    smoke = Smoke(cli, key, state, arguments.os_card, arguments.timeout)
    try:
        smoke.main()
    finally:
        smoke.cleanup()
        if not arguments.keep_state:
            shutil.rmtree(state, ignore_errors=True)
    passed = all(step["passed"] for step in smoke.steps)
    print(json.dumps({"schema": "chutes.vms-live-smoke.v1", "passed": passed, "container": smoke.container,
                      "steps": smoke.steps}, indent=1))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
