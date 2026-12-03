"""Chutes runtime bundle self-test: `/chutes/bin/chutes selftest [--uid N] [--writable DIR]...`.

The launcher runs this file with `python -I -B -S`, so no site-packages code (including .pth
files) runs before step 1 has proved that /chutes holds exactly the files MANIFEST.json lists.
Then it checks, in order:

  2. isolation: the launcher cleared every loader, Python, glibc and OpenSSL variable the image
     could set and pointed OPENSSL_CONF at the bundle; Python runs isolated; the image ships no
     /etc/ld.so.preload (the bundle layer whites it out);
  3. the SDK: every chutes.* module imports, plus the modules the confidential runtime needs
     (pqcrypto ML-KEM-768, cpu_e2e, util.hf, NativeRuntimeState);
  4. the C library against the image's /etc files: the current UID and GID resolve, localhost
     resolves when /etc/hosts lists it, and the TLS defaults load;
  5. OpenSSH: ssh-keygen makes rsa, ecdsa and ed25519 host keys, and `sshd -t` accepts a
     configuration shaped like the SDK's job sshd configuration;
  6. no image library is resident: every executable mapping of this process is a /chutes file
     (a library that is loaded and unloaded again leaves no mapping, so only libraries that stay
     loaded are seen);
  7. optional: the expected UID/GID, writable directories, the application's working directory
     and its command (`--executable`: found on the image PATH, a regular file with an execute bit,
     an x86-64 ELF whose interpreter exists or a script whose interpreter exists; nothing is run).

It prints one line per check and exits 0 only when every check passes. From the image it reads
only data (/etc/passwd, group, hosts, resolv.conf, CA certificates, the command's file header)
and it runs only bundle programs.
"""

import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = "/chutes"
SSHD = ROOT + "/sbin/sshd"
SSH_KEYGEN = ROOT + "/bin/ssh-keygen"
SFTP_SERVER = ROOT + "/libexec/sftp-server"
REQUIRED_IMPORTS = (
    "pqcrypto.kem.ml_kem_768",
    "chutes.entrypoint.cpu_e2e",
    "chutes.util.hf",
    "chutes.entrypoint.native_runtime",
)
FAILURES = []
# The values the launcher sets; the two directories must not exist (no module or engine loads).
PINNED = {
    "OPENSSL_CONF": ROOT + "/etc/ssl/openssl.cnf",
    "OPENSSL_MODULES": ROOT + "/lib/no-openssl-modules",
    "OPENSSL_ENGINES": ROOT + "/lib/no-openssl-engines",
}
SCRUBBED_PREFIXES = ("LD_", "PYTHON")
SCRUBBED_NAMES = {"GCONV_PATH", "GLIBC_TUNABLES"}


def report(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (": " + detail if detail else ""), flush=True)
    if not ok:
        FAILURES.append(name)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb", buffering=0) as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def verify_files():
    """/chutes must equal MANIFEST.json: same entries, types, modes, digests and link targets."""
    info = os.lstat(ROOT)
    if not stat.S_ISDIR(info.st_mode):
        report("files", False, "/chutes is not a real directory")
        return None
    with open(ROOT + "/MANIFEST.json", "rb") as stream:
        manifest = json.load(stream)
    expected = manifest["files"]
    seen = {}
    for directory, dirnames, filenames in os.walk(ROOT, followlinks=False):
        for name in dirnames + filenames:
            path = os.path.join(directory, name)
            seen[os.path.relpath(path, "/")] = os.lstat(path)
    seen.pop("chutes/MANIFEST.json", None)
    problems = sorted(set(seen) ^ set(expected))
    for path in sorted(set(seen) & set(expected)):
        entry, info = expected[path], seen[path]
        kind = stat.S_IFMT(info.st_mode)
        mode = stat.S_IMODE(info.st_mode)
        if entry["type"] == "dir":
            good = kind == stat.S_IFDIR and mode == entry["mode"]
        elif entry["type"] == "symlink":
            good = kind == stat.S_IFLNK and os.readlink("/" + path) == entry["target"]
        else:
            good = (
                kind == stat.S_IFREG
                and mode == entry["mode"]
                and info.st_size == entry["size"]
                and _sha256("/" + path) == entry["sha256"]
            )
        if not good:
            problems.append(path)
    report(
        "files",
        not problems,
        f"{len(expected)} entries match MANIFEST.json"
        if not problems
        else "differs from MANIFEST.json: " + ", ".join(problems[:8]),
    )
    return manifest


def check_isolation():
    leaked = sorted(
        name for name in os.environ if name.startswith(SCRUBBED_PREFIXES) or name in SCRUBBED_NAMES
    )
    problems = []
    if leaked:
        problems.append("the launcher left " + ", ".join(leaked))
    for name, value in PINNED.items():
        if os.environ.get(name) != value:
            problems.append(f"{name} is {os.environ.get(name)!r}")
    for name in ("OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if os.path.lexists(PINNED[name]):
            problems.append(f"{PINNED[name]} exists")
    if not (sys.flags.isolated and sys.flags.no_user_site and sys.flags.ignore_environment):
        problems.append("Python is not isolated (-I)")
    if os.path.lexists("/etc/ld.so.preload"):
        problems.append("the image has /etc/ld.so.preload")
    if not os.path.isfile(ROOT + "/nss"):
        problems.append("the bundle's NSS configuration /chutes/nss is missing")
    report(
        "isolation",
        not problems,
        "environment cleared, -I, OpenSSL config/modules/engines and NSS config from /chutes, "
        "no ld.so.preload"
        if not problems
        else "; ".join(problems),
    )


def check_sdk():
    import importlib
    import pkgutil
    import site

    site.main()
    failed = []
    for name in REQUIRED_IMPORTS:
        try:
            importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001 - reported
            failed.append(f"{name} ({type(exc).__name__}: {exc})")
    try:
        from chutes.entrypoint.native_runtime import NativeRuntimeState  # noqa: F401
    except Exception as exc:  # noqa: BLE001 - reported
        failed.append(f"NativeRuntimeState ({type(exc).__name__})")
    import chutes

    count = 0
    for module in pkgutil.walk_packages(chutes.__path__, "chutes."):
        count += 1
        try:
            importlib.import_module(module.name)
        except Exception as exc:  # noqa: BLE001 - reported
            failed.append(f"{module.name} ({type(exc).__name__}: {exc})")
    report(
        "sdk", not failed, f"{count} chutes modules import" if not failed else "; ".join(failed[:6])
    )


def _hosts_name_localhost():
    try:
        with open("/etc/hosts") as stream:
            for line in stream:
                fields = line.split("#", 1)[0].split()
                if len(fields) > 1 and "localhost" in fields[1:]:
                    return True
    except OSError:
        pass
    return False


def check_libc():
    import grp
    import pwd
    import socket
    import ssl

    problems = []
    try:
        pwd.getpwuid(os.getuid())
        grp.getgrgid(os.getgid())
    except KeyError:
        problems.append(
            f"uid {os.getuid()} or gid {os.getgid()} has no /etc/passwd or /etc/group entry"
        )
    if _hosts_name_localhost():
        # Engines supply /etc/hosts; an image's own may be empty (Ubuntu's), and with no network
        # nothing else can answer, so the files source is checked only when it has the entry.
        try:
            socket.getaddrinfo("localhost", 2202, type=socket.SOCK_STREAM)
        except OSError as exc:
            problems.append(f"localhost does not resolve ({exc})")
    try:
        ssl.create_default_context()
    except Exception as exc:  # noqa: BLE001 - reported
        problems.append(f"TLS defaults ({exc})")
    try:
        import chutes.util.cache_fs  # noqa: F401 - binds renameat2 through ctypes at import
    except Exception as exc:  # noqa: BLE001 - reported
        problems.append(f"renameat2 ({exc})")
    report(
        "libc",
        not problems,
        "passwd, group, hosts, TLS, renameat2" if not problems else "; ".join(problems),
    )


def check_openssh():
    env = {"PATH": "/usr/bin:/bin"}
    with tempfile.TemporaryDirectory(prefix="chutes-selftest-") as work:
        try:
            for kind in ("rsa", "ecdsa", "ed25519"):
                subprocess.run(
                    [SSH_KEYGEN, "-q", "-t", kind, "-N", "", "-f", f"{work}/ssh_host_{kind}_key"],
                    check=True,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=120,
                )
            open(f"{work}/authorized_keys", "a").close()
            config = (
                "Port 2202\nListenAddress 0.0.0.0\n"
                + "".join(
                    f"HostKey {work}/ssh_host_{kind}_key\n" for kind in ("rsa", "ecdsa", "ed25519")
                )
                + f"AuthorizedKeysFile {work}/authorized_keys\n"
                "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                "X11Forwarding no\nPrintMotd no\nAcceptEnv LANG LC_*\n"
                f"Subsystem sftp {SFTP_SERVER}\nPidFile {work}/sshd.pid\nStrictModes no\n"
                + ("PermitRootLogin prohibit-password\n" if os.getuid() == 0 else "")
            )
            with open(f"{work}/sshd_config", "w") as stream:
                stream.write(config)
            result = subprocess.run(
                [SSHD, "-t", "-f", f"{work}/sshd_config"],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
            )
            ok = result.returncode == 0
            detail = (
                "ssh-keygen rsa/ecdsa/ed25519, sshd -t"
                if ok
                else result.stderr.decode(errors="replace")[-400:]
            )
        except (OSError, subprocess.SubprocessError) as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
    report("openssh", ok, detail)


def _rbcl_sodium(path):
    """rbcl (an SDK dependency) writes the libsodium its wheel embeds to a temporary file and
    loads it from there; that file is the bundle's own code when its bytes are the embedded ones."""
    module = sys.modules.get("rbcl._sodium")
    if module is None or getattr(module, "lib_path", None) != path:
        return False
    try:
        with open(path, "rb") as stream:
            return (
                hashlib.sha256(stream.read()).digest() == hashlib.sha256(module.sodium_bs).digest()
            )
    except OSError:
        return False


def check_mappings():
    """Every executable mapping is a bundle file: no image library is resident in this Python."""
    foreign = set()
    with open("/proc/self/maps") as stream:
        for line in stream:
            fields = line.split(None, 5)
            if len(fields) == 6 and "x" in fields[1] and fields[5].startswith("/"):
                path = fields[5].strip()
                if not path.startswith(ROOT + "/") and not _rbcl_sodium(path):
                    foreign.add(path)
    report(
        "mappings",
        not foreign,
        "every executable mapping is a bundle file" if not foreign else ", ".join(sorted(foreign)),
    )


def _elf_interpreter(data):
    """(is x86-64 ELF, PT_INTERP or None) from an ELF header and program headers."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return False, None
    if struct.unpack_from("<H", data, 18)[0] != 62:
        return False, None
    phoff, phentsize, phnum = (
        struct.unpack_from("<Q", data, 32)[0],
        *struct.unpack_from("<HH", data, 54),
    )
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + 40 > len(data):
            break
        p_type, _flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, offset
        )
        if p_type == 3:
            return True, data[p_offset : p_offset + p_filesz].rstrip(b"\0").decode(errors="replace")
    return True, None


def _resolve(name, directory, path):
    if "/" in name:
        return os.path.join(directory, name)
    for entry in path.split(":"):
        candidate = os.path.join(entry or ".", name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):  # as execvp skips it
            return candidate
    return None


def check_executable(name, directory):
    """The image's command exists and can start (never run here)."""
    path = ":".join(part for part in os.environ.get("PATH", "").split(":") if part != ROOT + "/bin")
    target = _resolve(name, directory, path)
    problem = None
    if target is None or not os.path.isfile(target):
        problem = f"{name!r} is not a file on the image PATH"
    elif not os.stat(target).st_mode & 0o111:
        problem = f"{target} has no execute bit"
    else:
        try:
            with open(target, "rb") as stream:
                head = stream.read(64 * 1024)
        except OSError:
            # Readable only by another user (root mode runs it as root); the header is not checked.
            report("executable " + name, True, f"{target} (not readable as UID {os.getuid()})")
            return
        is_elf, interpreter = _elf_interpreter(head)
        if head[:4] == b"\x7fELF" and not is_elf:
            problem = f"{target} is not an x86-64 ELF"
        elif is_elf and interpreter and not os.path.exists(interpreter):
            problem = f"{target} needs the missing loader {interpreter}"
        elif not is_elf and head[:2] == b"#!":
            words = head[2:].split(b"\n", 1)[0].split()
            if not words or not os.path.isfile(words[0].decode(errors="replace")):
                problem = f"{target} names a missing interpreter"
            elif words[0].endswith(b"/env") and len(words) > 1:
                program = next((w for w in words[1:] if not w.startswith(b"-")), words[1])  # env -S
                if _resolve(program.decode(errors="replace"), directory, path) is None:
                    problem = f"{target} runs {program.decode(errors='replace')!r}, not on PATH"
        elif not is_elf:
            problem = f"{target} is neither an ELF nor a #! script"
    report("executable " + name, problem is None, target if problem is None else problem)


def check_expectations(argv):
    expected_uid, writable, enterable, executables = None, [], [], []
    arguments = list(argv)
    while arguments:
        flag = arguments.pop(0)
        if flag == "--uid" and arguments:
            expected_uid = int(arguments.pop(0))
        elif flag == "--writable" and arguments:
            writable.append(arguments.pop(0))
        elif flag == "--enterable" and arguments:
            enterable.append(arguments.pop(0))
        elif flag == "--executable" and arguments:
            executables.append(arguments.pop(0))
        else:
            report("arguments", False, f"unknown argument {flag!r}")
            return
    if expected_uid is not None:
        report(
            "identity",
            os.getuid() == expected_uid and os.getgid() == expected_uid,
            f"uid {os.getuid()} gid {os.getgid()}",
        )
    for path in writable:
        report(
            "writable " + path,
            os.path.isdir(path) and not os.path.islink(path) and os.access(path, os.W_OK),
        )
    for path in enterable:
        # The application's working directory: the job wrapper starts it there as this user.
        report("enterable " + path, os.path.isdir(path) and os.access(path, os.R_OK | os.X_OK))
    for name in executables:
        check_executable(name, enterable[0] if enterable else "/")


def main(argv):
    manifest = verify_files()
    if manifest is None or FAILURES:
        return 1
    check_isolation()
    check_sdk()
    check_libc()
    check_openssh()
    check_mappings()
    check_expectations(argv)
    import ssl

    sdk = manifest.get("sdk", {})
    paths = ssl.get_default_verify_paths()
    print(
        "bundle "
        + json.dumps(
            {
                "bundle": manifest.get("bundle_version"),
                "sdk": sdk.get("version"),
                "python": sys.version.split()[0],
                "openssl": ssl.OPENSSL_VERSION,
                "ca": [paths.openssl_cafile, paths.openssl_capath],
                "result": "pass" if not FAILURES else "fail",
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
