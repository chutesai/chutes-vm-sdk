"""Build the Chutes runtime bundle (/chutes) inside the digest-pinned Debian build stage.

The Containerfile runs it as root in the digest-pinned Debian image (lock.json debian.image)
after installing the locked snapshot packages:

    python3 build.py --recipe /recipe --work /work --output /out

Every input comes from lock.json and is digest-checked before use; nothing is resolved at build
time. The output is /out/chutes-runtime.tar (a deterministic tar of /chutes: sorted entries, owner
0:0, mtime SOURCE_DATE_EPOCH), its sha256 (the bundle sha256 the Chutes validator pins) and a copy
of MANIFEST.json.

Layout:
  /chutes/python/                CPython 3.13, python-build-standalone gnu install_only_stripped
  /chutes/python/lib/python3.13/site-packages   the SDK wheel and its locked wheels
  /chutes/lib/                   glibc loader and libraries, libcrypt, libgcc_s, libstdc++, zlib
                                 (Debian 13); libc's nsswitch and gconv paths point into /chutes
  /chutes/nss                    the bundle's NSS configuration (built-in files and dns only)
  /chutes/etc/ssl/openssl.cnf    the bundle's OpenSSL configuration (loads nothing)
  /chutes/sbin/sshd, /chutes/libexec/{sshd-session,sshd-auth,sftp-server}, /chutes/bin/ssh-keygen
                                 OpenSSH portable, static-PIE against musl and a static libcrypto
  /chutes/bin/chutes, /chutes/libexec/chutes-python   the static-PIE launcher
  /chutes/libexec/selftest.py    `chutes selftest`
  /chutes/var/empty              the sshd privilege-separation directory
  /chutes/MANIFEST.json          versions, inputs and the sha256 of every file
"""

import argparse
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

PREFIX = Path("/chutes")
LOADER = "/chutes/lib/ld-linux-x86-64.so.2"
SYSTEM_LIBRARIES = (
    # (soname, Debian package): the libraries manylinux wheels and CPython need from the system;
    # check_closure() fails the build if any bundled ELF needs one that is not here.
    ("ld-linux-x86-64.so.2", "libc6"),
    ("libc.so.6", "libc6"),
    ("libm.so.6", "libc6"),
    ("libdl.so.2", "libc6"),
    ("libpthread.so.0", "libc6"),
    ("librt.so.1", "libc6"),
    ("libutil.so.1", "libc6"),
    ("libresolv.so.2", "libc6"),
    ("libanl.so.1", "libc6"),
    ("libcrypt.so.1", "libcrypt1"),
    ("libgcc_s.so.1", "libgcc-s1"),
    ("libstdc++.so.6", "libstdc++6"),
    ("libz.so.1", "zlib1g"),
)
SYSTEM_LIBDIR = Path("/usr/lib/x86_64-linux-gnu")
# Paths compiled into Debian's libc that would let an image file choose what the bundle's glibc
# loads (NSS and gconv modules). Each is patched in place and must match exactly once; the copies
# the count cannot see are in __nss_disable_nscd, which is never reached here.
NSS_CONFIG = "/chutes/nss"
NO_GCONV = "/chutes/lib/no-image-gconv-mods"
LIBC_PATCHES = (
    (b"/etc/nsswitch.conf\0", NSS_CONFIG.encode() + b"\0\0.conf\0"),
    (b"/usr/lib/x86_64-linux-gnu/gconv\0", NO_GCONV.encode() + b"\0"),
    (
        b"/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache\0",
        NO_GCONV.encode() + b"/gconv-modules.cache\0",
    ),
)
NSSWITCH = """\
# The Chutes runtime bundle's NSS configuration (its libc reads this, not /etc/nsswitch.conf):
# only the sources built into libc, so no NSS module the image ships is ever loaded. The files
# sources read the image's /etc/passwd, /etc/group and /etc/hosts; dns reads /etc/resolv.conf.
passwd: files
group: files
shadow: files
hosts: files dns
networks: files
protocols: files
services: files
ethers: files
rpc: files
"""
OPENSSL_CNF = """\
# The Chutes runtime bundle's OpenSSL configuration. The launcher points OPENSSL_CONF here, so the
# image's openssl.cnf (which may load providers or engines) is never read; nothing is loaded.
"""
STATIC_PIE = (
    "bin/chutes",
    "libexec/chutes-python",
    "sbin/sshd",
    "libexec/sshd-session",
    "libexec/sshd-auth",
    "libexec/sftp-server",
    "bin/ssh-keygen",
)


def log(message):
    print(f"[runtime-bundle] {message}", flush=True)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def run(argv, *, cwd=None, env=None):
    log("$ " + " ".join(str(arg) for arg in argv))
    subprocess.run([str(arg) for arg in argv], cwd=cwd, env=env, check=True)


def fetch(url, sha256, target):
    """Download once into the work directory; refuse any byte difference from the lock."""
    if target.exists() and sha256_file(target) == sha256:
        return target
    partial = target.with_name(target.name + ".partial")
    with urllib.request.urlopen(url, timeout=600) as response, open(partial, "wb") as stream:
        shutil.copyfileobj(response, stream, 1 << 20)
    actual = sha256_file(partial)
    if actual != sha256:
        partial.unlink()
        raise SystemExit(f"digest mismatch for {url}: {actual} != {sha256}")
    partial.rename(target)
    return target


def build_env(lock):
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "LC_ALL": "C",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": str(lock["source_date_epoch"]),
        "PYTHONHASHSEED": "0",
    }


def check_packages(lock):
    """The build stage must hold exactly the locked Debian package versions."""
    output = subprocess.run(
        ["dpkg-query", "-W", "-f", "${Package}=${Version}\n"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    installed = dict(line.split("=", 1) for line in output.splitlines() if line)
    wanted = {**lock["debian"]["build_packages"], **lock["debian"]["runtime_packages"]}
    drift = {
        name: (version, installed.get(name))
        for name, version in wanted.items()
        if installed.get(name) != version
    }
    if drift:
        raise SystemExit(f"Debian package versions differ from lock.json: {drift}")
    return {name: installed[name] for name in lock["debian"]["runtime_packages"]}


def kernel_headers(work):
    """musl-gcc sees only musl's headers; expose the kernel UAPI headers OpenSSH's sandbox needs."""
    include = work / "kernel-include"
    include.mkdir(exist_ok=True)
    for name, source in (
        ("linux", "/usr/include/linux"),
        ("asm-generic", "/usr/include/asm-generic"),
        ("asm", "/usr/include/x86_64-linux-gnu/asm"),
    ):
        if not (include / name).exists():
            (include / name).symlink_to(source)
    return include


def build_openssl(lock, work, env):
    source = work / "openssl"
    if source.exists():
        shutil.rmtree(source)
    source.mkdir()
    run(
        [
            "tar",
            "--no-same-owner",
            "-xzf",
            work / "dl" / "openssl.tar.gz",
            "-C",
            source,
            "--strip-components=1",
        ]
    )
    prefix = work / "openssl-static"
    # -fPIE: libcrypto.a is linked into static-PIE OpenSSH programs.
    cc_env = dict(env, CC="musl-gcc", CFLAGS=f"-Os -fPIE -idirafter {kernel_headers(work)}")
    run(
        [
            "./Configure",
            "linux-x86_64",
            "no-shared",
            "no-module",
            "no-dso",
            "no-engine",
            "no-afalgeng",
            "no-tests",
            "no-docs",
            "no-apps",
            "no-legacy",
            "--libdir=lib",
            f"--prefix={prefix}",
            "--openssldir=/chutes/etc/ssl",
            "-static",
        ],
        cwd=source,
        env=cc_env,
    )
    run(["make", f"-j{os.cpu_count() or 2}", "build_libs"], cwd=source, env=cc_env)
    run(["make", "install_dev"], cwd=source, env=cc_env)
    return prefix


def build_openssh(lock, work, env, openssl):
    source = work / "openssh"
    if source.exists():
        shutil.rmtree(source)
    source.mkdir()
    run(
        [
            "tar",
            "--no-same-owner",
            "-xzf",
            work / "dl" / "openssh.tar.gz",
            "-C",
            source,
            "--strip-components=1",
        ]
    )
    # Static PIE: position-independent, so the kernel randomizes the code base (ASLR).
    cc_env = dict(
        env,
        CC="musl-gcc",
        CFLAGS=f"-Os -fPIE -idirafter {kernel_headers(work)}",
        LDFLAGS="-static-pie",
    )
    run(
        [
            "./configure",
            "--prefix=/chutes",
            "--bindir=/chutes/bin",
            "--sbindir=/chutes/sbin",
            "--libexecdir=/chutes/libexec",
            "--sysconfdir=/chutes/etc/ssh",
            "--with-privsep-user=nobody",
            "--with-privsep-path=/chutes/var/empty",
            "--with-pid-dir=/tmp",
            "--with-default-path=/usr/local/bin:/usr/bin:/bin",
            "--with-superuser-path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            f"--with-ssl-dir={openssl}",
            "--with-sandbox=seccomp_filter",
            "--without-pam",
            "--without-shadow",
            "--without-selinux",
            "--without-zlib",
            "--disable-security-key",
            "--disable-lastlog",
            "--disable-utmp",
            "--disable-utmpx",
            "--disable-wtmp",
            "--disable-wtmpx",
        ],
        cwd=source,
        env=cc_env,
    )
    programs = ("sshd", "sshd-session", "sshd-auth", "sftp-server", "ssh-keygen")
    # configure appends -pie for its hardening, which links a dynamic PIE against musl's loader
    # (absent from glibc images); LDFLAGS_NOPIE is the same set with only -static-pie.
    run(
        ["make", f"-j{os.cpu_count() or 2}", "LDFLAGS=$(LDFLAGS_NOPIE)", *programs],
        cwd=source,
        env=cc_env,
    )
    for program, directory in (
        ("sshd", "sbin"),
        ("sshd-session", "libexec"),
        ("sshd-auth", "libexec"),
        ("sftp-server", "libexec"),
        ("ssh-keygen", "bin"),
    ):
        target = PREFIX / directory / program
        shutil.copyfile(source / program, target)
        run(["strip", "--strip-all", target])
        target.chmod(0o755)


def build_launchers(recipe, work, env):
    for target, defines in (
        (PREFIX / "bin" / "chutes", ["-DCHUTES_CLI"]),
        (PREFIX / "libexec" / "chutes-python", []),
    ):
        run(
            [
                "musl-gcc",
                "-static-pie",
                "-fPIE",
                "-Os",
                "-Wall",
                "-Werror",
                *defines,
                "-o",
                target,
                recipe / "launcher.c",
            ],
            env=env,
        )
        run(["strip", "--strip-all", target])
        target.chmod(0o755)


def install_glibc():
    for soname, _package in SYSTEM_LIBRARIES:
        source = (SYSTEM_LIBDIR / soname).resolve(strict=True)
        target = PREFIX / "lib" / soname
        shutil.copyfile(source, target)
        target.chmod(0o755)
    libc = PREFIX / "lib" / "libc.so.6"
    data = libc.read_bytes()
    original = hashlib.sha256(data).hexdigest()
    for old, new in LIBC_PATCHES:
        if len(old) != len(new) or data.count(old) != 1:
            raise SystemExit(f"libc path patch does not apply exactly once: {old!r}")
        data = data.replace(old, new)
    libc.write_bytes(data)
    (PREFIX / NSS_CONFIG.removeprefix("/chutes/")).write_text(NSSWITCH)
    (PREFIX / "etc" / "ssl").mkdir(parents=True)
    (PREFIX / "etc" / "ssl" / "openssl.cnf").write_text(OPENSSL_CNF)
    return {
        "file": "chutes/lib/libc.so.6",
        "debian_sha256": original,
        # After the three path patches only; MANIFEST adds the shipped (relocated) sha256.
        "path_patched_sha256": hashlib.sha256(data).hexdigest(),
        # The path each string now names: libc reads up to the first NUL.
        "replaced": [
            [old.split(b"\0")[0].decode(), new.split(b"\0")[0].decode()]
            for old, new in LIBC_PATCHES
        ],
    }


# Licence texts of the third-party code the bundle ships, copied into /chutes/share/licenses: the
# Debian packages' copyright files (the C libraries, and musl, which the static launcher and
# OpenSSH link) and the OpenSSL and OpenSSH source licences. CPython and the Python wheels carry
# their own licence files in the bundle.
LICENSE_PACKAGES = ("libc6", "libcrypt1", "libgcc-s1", "libstdc++6", "zlib1g", "musl-dev")
LICENSES_README = """\
Licences of the third-party code in this bundle.

debian/<package>/copyright: the Debian packages the bundle's C libraries come from (lock.json
pins each version, from the snapshot.debian.org archive it names; the source packages are in the
same archive). chutes/lib/libc.so.6 is modified: MANIFEST.json's libc_patch lists the changes.
musl-dev is linked into the static programs (bin/chutes, libexec/chutes-python and OpenSSH).
openssl/LICENSE.txt: OpenSSL, linked statically into OpenSSH.
openssh/LICENCE: OpenSSH.
CPython's licence is python/lib/python3.13/LICENSE.txt; each Python package's licence is in its
dist-info directory under python/lib/python3.13/site-packages.
"""


def install_licenses(work):
    target = PREFIX / "share" / "licenses"
    for package in LICENSE_PACKAGES:
        source = Path("/usr/share/doc") / package / "copyright"
        if not source.is_file():
            raise SystemExit(f"{source} is missing: the bundle needs the package's licence")
        (target / "debian" / package).mkdir(parents=True)
        shutil.copyfile(source, target / "debian" / package / "copyright")
    for name, file in (("openssl", "LICENSE.txt"), ("openssh", "LICENCE")):
        (target / name).mkdir(parents=True)
        shutil.copyfile(work / name / file, target / name / file)
    (target / "README").write_text(LICENSES_README)


def assert_static_pie():
    """The launchers and OpenSSH programs are static-PIE: ET_DYN, no PT_INTERP, no DT_NEEDED."""
    for relative in STATIC_PIE:
        path = PREFIX / relative
        data = path.read_bytes()
        e_type = struct.unpack_from("<H", data, 16)[0]
        info = elf_dynamic(path)
        if e_type != 3 or info is None or info[0] is not None or info[1]:
            raise SystemExit(f"{path} is not a static-PIE executable")


def install_python(lock, work, recipe, env):
    run(["tar", "--no-same-owner", "-xzf", work / "dl" / "cpython.tar.gz", "-C", PREFIX])
    python = PREFIX / "python" / "bin" / "python3.13"
    wheels = []
    for wheel in lock["wheels"]:
        wheels.append(fetch(wheel["url"], wheel["sha256"], work / "wheels" / wheel["filename"]))
    sdk = recipe / lock["sdk_wheel"]["filename"]
    if sha256_file(sdk) != lock["sdk_wheel"]["sha256"]:
        raise SystemExit("the SDK wheel differs from lock.json")
    run(
        [
            python,
            "-I",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--no-compile",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--no-warn-script-location",
            "--root-user-action=ignore",
            *wheels,
            sdk,
        ],
        env=env,
    )
    run([python, "-I", "-m", "pip", "check", "--disable-pip-version-check"], env=env)
    for cache in list(PREFIX.rglob("__pycache__")):
        shutil.rmtree(cache)
    # Unchecked-hash bytecode: no mtimes, so the bytes depend only on the sources (PYTHONHASHSEED=0
    # fixes set ordering); -B in the launcher means the runtime never rewrites them. -S keeps .pth
    # imports (setuptools' _distutils_hack) from writing a timestamp .pyc first, and -f recompiles
    # every file regardless of what is already there.
    run(
        [
            python,
            "-S",
            "-B",
            "-m",
            "compileall",
            "-f",
            "-q",
            "-j",
            "1",
            "--invalidation-mode",
            "unchecked-hash",
            PREFIX / "python" / "lib",
        ],
        env=env,
    )


# --- ELF relocation -------------------------------------------------------------------------

PT_INTERP, PT_DYNAMIC, PT_LOAD = 3, 2, 1
DT_NEEDED, DT_STRTAB, DT_RPATH, DT_RUNPATH = 1, 5, 15, 29
DT_FLAGS_1, DF_1_NODEFLIB = 0x6FFFFFFB, 0x800


def elf_flags_1(path):
    """DT_FLAGS_1 of an x86-64 ELF with a PT_DYNAMIC (0 when absent), or None if not dynamic."""
    data = path.read_bytes()
    phoff, phentsize, phnum = (
        struct.unpack_from("<Q", data, 32)[0],
        *struct.unpack_from("<HH", data, 54),
    )
    for index in range(phnum):
        p_type, _flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, phoff + index * phentsize
        )
        if p_type == PT_DYNAMIC:
            for offset in range(p_offset, p_offset + p_filesz, 16):
                tag, value = struct.unpack_from("<qQ", data, offset)
                if tag == 0:
                    return 0
                if tag == DT_FLAGS_1:
                    return value
            return 0
    return None


def elf_dynamic(path):
    """Return (interpreter, needed, rpath, runpath) for an x86-64 ELF, or None if not dynamic."""
    data = path.read_bytes()
    if (
        data[:4] != b"\x7fELF"
        or data[4] != 2
        or data[5] != 1
        or struct.unpack_from("<H", data, 18)[0] != 62
    ):
        return None
    phoff, phentsize, phnum = (
        struct.unpack_from("<Q", data, 32)[0],
        *struct.unpack_from("<HH", data, 54),
    )
    interp, dynamic, loads = None, None, []
    for index in range(phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, phoff + index * phentsize
        )
        if p_type == PT_INTERP:
            interp = data[p_offset : p_offset + p_filesz].rstrip(b"\0").decode()
        elif p_type == PT_DYNAMIC:
            dynamic = (p_offset, p_filesz)
        elif p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
    if dynamic is None:
        return None
    entries = []
    for offset in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        tag, value = struct.unpack_from("<qQ", data, offset)
        if tag == 0:
            break
        entries.append((tag, value))
    strtab_address = next(value for tag, value in entries if tag == DT_STRTAB)
    strtab = next(
        offset + strtab_address - vaddr
        for vaddr, offset, size in loads
        if vaddr <= strtab_address < vaddr + size
    )

    def string(index):
        end = data.index(b"\0", strtab + index)
        return data[strtab + index : end].decode()

    needed = [string(value) for tag, value in entries if tag == DT_NEEDED]
    rpath = next((string(value) for tag, value in entries if tag == DT_RPATH), None)
    runpath = next((string(value) for tag, value in entries if tag == DT_RUNPATH), None)
    return interp, needed, rpath, runpath


def relocate():
    """Point every bundled executable at the bundled glibc, so a direct exec works as well.

    Executables (CPython) get PT_INTERP /chutes/lib/ld-linux-x86-64.so.2 and /chutes/lib at the end
    of their DT_RPATH, kept as DT_RPATH because glibc consults an executable's DT_RPATH for every
    library loaded without a DT_RUNPATH of its own (auditwheel's vendored libraries rely on that
    chain). Libraries that carry a DT_RUNPATH do not inherit it, so /chutes/lib is appended there.
    Debian's libc.so.6 has a PT_INTERP too, so it is relocated like an executable (after its three
    path patches, install_glibc); no_default_lib then marks every glibc ELF. The launcher also
    passes --library-path /chutes/lib, so the RPATH matters only when Python re-executes
    sys.executable.
    """
    changed = []
    for path in sorted(PREFIX.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        info = elf_dynamic(path)
        if info is None:
            continue
        interp, _needed, rpath, runpath = info
        if interp is None and runpath is None:
            continue
        argv = ["patchelf"]
        if interp is not None:
            argv += ["--set-interpreter", LOADER]
        current = runpath if runpath is not None else rpath
        paths = [item for item in (current or "").split(":") if item]
        if "/chutes/lib" not in paths:
            argv += ["--set-rpath", ":".join([*paths, "/chutes/lib"])]
            if runpath is None:
                argv.append("--force-rpath")
        if len(argv) > 1:
            run([*argv, path])
            changed.append(str(path))
    return changed


def no_default_lib():
    """Mark every bundled glibc ELF DF_1_NODEFLIB, so no lookup falls back to the image's libraries.

    glibc's dlopen of a bare soname, and the loading of a DT_NEEDED, end with the loader's built-in
    directories (/lib/x86_64-linux-gnu, /usr/lib/x86_64-linux-gnu, /lib, /usr/lib) unless the
    object asking (dlopen's caller, or the object whose DT_NEEDED it is) carries DF_1_NODEFLIB.
    Every bundled object is such a caller: libpython (ctypes), extension modules (cffi), libc (NSS,
    gconv, libidn2). The loader itself and the static-PIE musl programs (which never dlopen) are
    left alone. Patching the loader's directory strings instead is not possible in place: two of
    them are 5 and 9 bytes long and their offsets and lengths are compiled into ld.so.

    Returns {path: sha256 before} for MANIFEST; the shipped sha256 is in MANIFEST files.
    """
    before = {}
    for path in sorted(PREFIX.rglob("*")):
        relative = str(path.relative_to(PREFIX))
        if path.is_symlink() or not path.is_file():
            continue
        if relative in STATIC_PIE or path == PREFIX / "lib" / "ld-linux-x86-64.so.2":
            continue
        flags = elf_flags_1(path) if path.read_bytes()[:4] == b"\x7fELF" else None
        if flags is None:
            continue
        before["chutes/" + relative] = sha256_file(path)
        if not flags & DF_1_NODEFLIB:
            run(["patchelf", "--no-default-lib", path])
        if not (elf_flags_1(path) or 0) & DF_1_NODEFLIB:
            raise SystemExit(f"{path} did not take DF_1_NODEFLIB")
    return before


def check_closure():
    """Every DT_NEEDED of every bundled ELF must be satisfied inside /chutes.

    A soname the bundle lacks would otherwise be looked up in the image's own library directories
    (and on Alpine load a musl library into the glibc process). A library may use its own search
    path, its directory (auditwheel's vendored siblings, reached through the loading extension's
    $ORIGIN path), CPython's lib directory and /chutes/lib.
    """
    missing = []
    for path in sorted(PREFIX.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        info = elf_dynamic(path)
        if info is None:
            continue
        _interp, needed, rpath, runpath = info
        directories = [path.parent, PREFIX / "lib", PREFIX / "python" / "lib"]
        for item in f"{rpath or ''}:{runpath or ''}".split(":"):
            if item:
                directories.append(Path(item.replace("$ORIGIN", str(path.parent))))
        for soname in needed:
            if "/" in soname:
                found = Path(soname.replace("$ORIGIN", str(path.parent))).exists()
            else:
                found = any((directory / soname).exists() for directory in directories)
            if not found:
                missing.append(f"{path}: {soname}")
    if missing:
        raise SystemExit(
            "bundled ELF files need libraries the bundle lacks:\n" + "\n".join(missing)
        )


# --- manifest and tar ---------------------------------------------------------------------------


def normalize(epoch):
    for path in [PREFIX, *sorted(PREFIX.rglob("*"))]:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            os.utime(path, (epoch, epoch), follow_symlinks=False)
            continue
        if stat.S_ISDIR(info.st_mode):
            path.chmod(0o755)
        elif stat.S_ISREG(info.st_mode):
            path.chmod(0o755 if info.st_mode & 0o111 else 0o644)
        else:
            raise SystemExit(f"unexpected file type in the bundle: {path}")
        os.utime(path, (epoch, epoch))


def manifest_entries():
    entries = {}
    for path in sorted(PREFIX.rglob("*")):
        relative = str(path.relative_to("/"))
        info = path.lstat()
        if relative == "chutes/MANIFEST.json":
            continue
        if stat.S_ISLNK(info.st_mode):
            entries[relative] = {"type": "symlink", "target": os.readlink(path)}
        elif stat.S_ISDIR(info.st_mode):
            entries[relative] = {"type": "dir", "mode": stat.S_IMODE(info.st_mode)}
        else:
            entries[relative] = {
                "type": "file",
                "mode": stat.S_IMODE(info.st_mode),
                "size": info.st_size,
                "sha256": sha256_file(path),
            }
    return entries


def write_tar(target, epoch):
    """Deterministic PAX tar of /chutes: sorted names, 0:0, fixed mtime, no hard links."""
    with (
        open(target, "wb") as stream,
        tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        for path in [PREFIX, *sorted(PREFIX.rglob("*"))]:
            info = path.lstat()
            member = tarfile.TarInfo(str(path.relative_to("/")))
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            member.mtime = epoch
            member.mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                member.type = tarfile.SYMTYPE
                member.linkname = os.readlink(path)
                archive.addfile(member)
            elif stat.S_ISDIR(info.st_mode):
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            else:
                member.size = info.st_size
                with open(path, "rb") as source:
                    archive.addfile(member, source)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    lock = json.loads((args.recipe / "lock.json").read_text())
    if lock.get("schema") != "chutes.runtime-bundle-lock.v1":
        raise SystemExit("unsupported lock.json schema")
    env = build_env(lock)
    epoch = int(lock["source_date_epoch"])
    runtime_packages = check_packages(lock)
    if PREFIX.exists() or PREFIX.is_symlink():
        raise SystemExit("/chutes already exists in the build stage")
    (args.work / "dl").mkdir(parents=True, exist_ok=True)
    (args.work / "wheels").mkdir(parents=True, exist_ok=True)
    for name in ("cpython", "openssl", "openssh"):
        source = lock["sources"][name]
        fetch(source["url"], source["sha256"], args.work / "dl" / f"{name}.tar.gz")
    for directory in ("bin", "sbin", "lib", "libexec", "var/empty"):
        (PREFIX / directory).mkdir(parents=True)
    libc_patch = install_glibc()
    install_python(lock, args.work, args.recipe, env)
    openssl = build_openssl(lock, args.work, env)
    build_openssh(lock, args.work, env, openssl)
    build_launchers(args.recipe, args.work, env)
    install_licenses(args.work)
    assert_static_pie()
    shutil.copyfile(args.recipe / "selftest.py", PREFIX / "libexec" / "selftest.py")
    relocated = relocate()
    log(f"relocated {len(relocated)} ELF files")
    no_default_lib_before = no_default_lib()
    log(f"marked {len(no_default_lib_before)} ELF files DF_1_NODEFLIB")
    check_closure()
    normalize(epoch)
    sdk_version = lock["sdk_wheel"]["filename"].split("-")[1]
    manifest = {
        "schema": "chutes.runtime-bundle.v1",
        "bundle_version": lock["bundle_version"],
        "platform": "linux/amd64",
        "sdk": {
            "name": "chutes",
            "version": sdk_version,
            "wheel_sha256": lock["sdk_wheel"]["sha256"],
        },
        "python": {
            "version": lock["sources"]["cpython"]["version"],
            "archive_sha256": lock["sources"]["cpython"]["sha256"],
        },
        "openssh": {
            "version": lock["sources"]["openssh"]["version"],
            "archive_sha256": lock["sources"]["openssh"]["sha256"],
        },
        "openssl": {
            "version": lock["sources"]["openssl"]["version"],
            "archive_sha256": lock["sources"]["openssl"]["sha256"],
        },
        "glibc_packages": runtime_packages,
        # libc as shipped: Debian's file, the three path patches, relocate() and DF_1_NODEFLIB.
        "libc_patch": dict(libc_patch, shipped_sha256=sha256_file(PREFIX / "lib" / "libc.so.6")),
        "no_default_lib": {
            "method": "DF_1_NODEFLIB (patchelf --no-default-lib) on every bundled glibc ELF",
            "unchanged": ["chutes/lib/ld-linux-x86-64.so.2", *("chutes/" + p for p in STATIC_PIE)],
            "before_sha256": no_default_lib_before,
        },
        "wheels": {wheel["filename"]: wheel["sha256"] for wheel in lock["wheels"]},
        "lock_sha256": sha256_file(args.recipe / "lock.json"),
        "source_date_epoch": epoch,
        "files": manifest_entries(),
    }
    manifest_path = PREFIX / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    manifest_path.chmod(0o644)
    os.utime(manifest_path, (epoch, epoch))
    # The bundle must pass its own self-test in the build stage before it is written out, with
    # hostile loader, Python and OpenSSL variables set: the launcher must clear them.
    run(
        [PREFIX / "bin" / "chutes", "selftest"],
        env={
            "PATH": "/usr/bin:/bin",
            "LD_PRELOAD": "/nonexistent/preload.so",
            "LD_AUDIT": "/nonexistent/audit.so",
            "LD_LIBRARY_PATH": "/nonexistent",
            "PYTHONPATH": "/nonexistent",
            "PYTHONSTARTUP": "/nonexistent.py",
            "OPENSSL_CONF": "/nonexistent.cnf",
            "OPENSSL_MODULES": "/nonexistent",
            "GCONV_PATH": "/nonexistent",
            "GLIBC_TUNABLES": "glibc.malloc.check=3",
        },
    )
    args.output.mkdir(parents=True, exist_ok=True)
    tar_path = args.output / "chutes-runtime.tar"
    write_tar(tar_path, epoch)
    digest = sha256_file(tar_path)
    (args.output / "chutes-runtime.tar.sha256").write_text(f"{digest}  chutes-runtime.tar\n")
    shutil.copyfile(manifest_path, args.output / "MANIFEST.json")
    log(f"chutes-runtime.tar sha256 {digest} ({tar_path.stat().st_size} bytes)")


if __name__ == "__main__":
    sys.exit(main())
