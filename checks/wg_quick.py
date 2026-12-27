#!/usr/bin/env python3
"""``--wg-quick`` against the real wg-quick, on Linux and macOS.

    python checks/wg_quick.py --on-this-computer

It makes and ends network interfaces as root (sudo without a password), so it is for a computer that is thrown away
afterwards. It needs wg-quick and, on macOS, wireguard-go. Exit status 1: a case failed.

What is real: wg-quick, wg, the interfaces and their keys, sudo, and the folders of this system. No tunnel leads anywhere.
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chutes.entrypoint import confidential as c  # noqa: E402
from chutes.entrypoint import owner_vm  # noqa: E402

NAME = "wgcheck0"
THEIRS = Path("/etc/wireguard") / f"{NAME}.conf"
MAC = not c.INTERFACES.is_dir()


def root(line: str, given: str = "") -> str:
    done = subprocess.run(["sudo", "-n", "sh", "-c", line], input=given, capture_output=True, text=True, check=False)
    return done.stdout.strip()


def wg(*argv: str, given: str = "") -> str:
    return subprocess.run(["wg", *argv], input=given, capture_output=True, text=True, check=True).stdout.strip()


def config(address: str) -> tuple:
    """A tunnel file, and its interface's public key."""
    private = wg("genkey")
    return (f"[Interface]\nPrivateKey = {private}\nAddress = {address}/32\nMTU = 1280\n\n[Peer]\nPublicKey = {PEER}\n"
            "AllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n"), wg("pubkey", given=private + "\n")


def up() -> str:
    """The public key of the interface that is up under the name; empty when none is."""
    real = root(f"cat {c.MAC_NAMES}/{NAME}.name 2>/dev/null") if MAC else NAME
    return root(f"wg show {real} public-key 2>/dev/null") if real else ""


def in_the_way(file: Path, text: str) -> bool:
    """Whether a plain ``vms vm connect``, without root, takes the interface for the VM's own: then it refuses beside it."""
    owner_vm.WG_IFACE, owner_vm.wireguard_config_path = NAME, lambda: file
    return owner_vm.interface_up({"keys": {"wireguard_private_key": text.split("PrivateKey = ")[1].split()[0]}})


def attempt(function) -> tuple:
    try:
        return "done", function()
    except c.TunnelNameTaken as exc:
        return "refused", str(exc)
    except RuntimeError as exc:
        return "failed", str(exc)


def main() -> int:
    global PEER
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--on-this-computer", action="store_true", required=True, help="It may change this computer's network interfaces.")
    parser.parse_args()
    PEER = wg("pubkey", given=wg("genkey") + "\n")
    home = Path(tempfile.mkdtemp(prefix="wg-check-")) / "a home"
    home.mkdir()
    ours, bad = home / f"{NAME}.conf", []

    def clean() -> None:
        for file in (THEIRS, ours):
            if root(f"[ -e '{file}' ] && echo there"):
                subprocess.run(["sudo", "-n", "wg-quick", "down", str(file)], capture_output=True, check=False)
        root(f"ip link delete {NAME} 2>/dev/null; rm -f {THEIRS} {c.MAC_NAMES}/{NAME}.name")
        ours.unlink(missing_ok=True)

    def check(what: str, good, said="") -> None:
        print("ok     " if good else "FAILED ", what, "|", str(said)[:200], flush=True)
        bad.extend([] if good else [what])

    clean()
    first, first_key = config("10.66.0.2")
    said = attempt(lambda: c.interface_start(ours, first, True))
    check("a start", said[0] == "done" and up() == first_key, said)
    check("a plain connect sees it, and one to another VM doesn't mind", in_the_way(ours, first) and not in_the_way(ours, config("10.66.0.2")[0]))
    second, second_key = config("10.66.0.2")
    said = attempt(lambda: c.interface_start(ours, second, True))
    check("a start in place of our own", said[0] == "done" and up() == second_key, said)
    said = attempt(lambda: c.interface_stop(ours, True))
    check("the end", said == ("done", 0) and not up(), said)
    said = attempt(lambda: c.interface_stop(ours, True))
    check("the end, with nothing up", said == ("done", None), said)

    # As a crash leaves it: the interface is gone without wg-quick. On macOS its name stays.
    attempt(lambda: c.interface_start(ours, first, True))
    root(f"rm -f {c.MAC_NAMES}/$(cat {c.MAC_NAMES}/{NAME}.name).sock" if MAC else f"ip link delete {NAME}")
    time.sleep(2)
    left = not MAC or root(f"[ -s {c.MAC_NAMES}/{NAME}.name ] && echo there") == "there"
    check("a crash: the interface is gone" + (", its name is left" if MAC else ""), left and not up())
    said = attempt(lambda: c.interface_start(ours, second, True))
    check("a start after it", said[0] == "done" and up() == second_key, said)

    for before in ("no file of ours", "an old file of ours"):
        for address in ("192.168.77.2", "10.66.0.2"):
            clean()
            text, key = config(address)
            root(f"mkdir -p {THEIRS.parent} && umask 077 && cat >{THEIRS}", text)
            subprocess.run(["sudo", "-n", "wg-quick", "up", str(THEIRS)], capture_output=True, check=True)
            if before != "no file of ours":
                ours.write_text(first)
            where = f"the user's own VPN ({address}, {before})"
            for name, function in (("start", lambda: c.interface_start(ours, second, True)), ("a look", lambda: c.wgquick_look(ours, True)),
                                   ("end", lambda: c.interface_stop(ours, True))):
                said = attempt(function)
                kept = root(f"cat {THEIRS}") == text.strip() and (ours.read_text() == first if ours.exists() else before == "no file of ours")
                check(f"{where}: {name}", said[0] == "refused" and up() == key and kept, said)
            if address != "10.66.0.2" or before == "no file of ours":  # with our address beside our file, only root can tell
                check(f"{where}: a plain connect goes on beside it", not in_the_way(ours, first))
    subprocess.run(["sudo", "-n", "wg-quick", "down", str(THEIRS)], capture_output=True, check=True)
    said = attempt(lambda: c.interface_start(ours, second, True))
    check("the user's own VPN is down, its file is there", said[0] == "refused" and str(THEIRS) in said[1] and not up(), said)
    clean()
    print(f"{len(bad)} failed" + (f": {', '.join(bad)}" if bad else ""), "on", sys.platform, wg("--version"))
    return 1 if bad else 0


if __name__ == "__main__":
    os.environ.setdefault("LC_ALL", "C")
    sys.exit(main())
