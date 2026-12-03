# Chutes runtime bundle

The runtime bundle is the `/chutes` directory the Chutes validator adds to every Container-kind
image (an image imported by digest, built from a Dockerfile or uploaded with `chutes image upload`):
CPython, the `chutes` package of this repository with its dependencies, OpenSSH and a launcher, all
self-contained. The validator adds it as one layer without running any program from the image, so
the base can be any linux/amd64 distribution, glibc or musl, with or without a shell or package
manager, and it pins the bundle's sha256. Chute images are different: they run the SDK from the
image's own Python.

This directory is the recipe: [Containerfile](Containerfile), [build.py](build.py),
[launcher.c](launcher.c), [selftest.py](selftest.py), [lock.json](lock.json), and the tools
[make-bundle.py](make-bundle.py), [layer_pin.py](layer_pin.py) and [lock.py](lock.py).

## Contents

| Path | Content |
|---|---|
| `/chutes/python/` | CPython 3.13 from python-build-standalone (gnu, `install_only_stripped`) |
| `/chutes/python/lib/python3.13/site-packages/` | The runtime wheel and the wheels lock.json lists (cp313, manylinux x86_64) |
| `/chutes/lib/` | Debian 13 glibc 2.41 (loader, libc, libm, libdl, libpthread, librt, libutil, libresolv, libanl), libcrypt, libgcc_s, libstdc++ and zlib; the build fails if any bundled ELF needs a library outside the bundle ([Isolation](#isolation)) |
| `/chutes/nss` | The bundle's NSS configuration: only libc's built-in `files` and `dns` sources |
| `/chutes/etc/ssl/openssl.cnf` | The bundle's OpenSSL configuration, which loads nothing |
| `/chutes/sbin/sshd`, `/chutes/libexec/{sshd-session,sshd-auth,sftp-server}`, `/chutes/bin/ssh-keygen` | OpenSSH, static-PIE against musl and a static OpenSSL libcrypto; no PAM, no shadow, privilege-separation user `nobody` and path `/chutes/var/empty`, seccomp sandbox |
| `/chutes/bin/chutes` | The static-PIE launcher (below); `chutes selftest` runs `libexec/selftest.py` |
| `/chutes/libexec/chutes-python` | The same launcher, running Python without `-m chutes.cli` |
| `/chutes/MANIFEST.json` | Versions, input digests, and the sha256 and mode of every file |

The launcher clears `LD_*`, `PYTHON*`, `GCONV_PATH`, `GLIBC_TUNABLES`, `OPENSSL_CONF`,
`OPENSSL_MODULES` and `OPENSSL_ENGINES`, sets `OPENSSL_CONF=/chutes/etc/ssl/openssl.cnf`,
`OPENSSL_MODULES=/chutes/lib/no-openssl-modules` and `OPENSSL_ENGINES=/chutes/lib/no-openssl-engines`
(directories that do not exist: left unset, each OpenSSL copy would fall back to its compiled
directory, an image path), then runs
`/chutes/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path /chutes/lib /chutes/python/bin/python3.13 -I -B -m chutes.cli`.

One bundle serves glibc and musl images. CPython's PT_INTERP is `/chutes/lib/ld-linux-x86-64.so.2`
and its DT_RPATH ends in `/chutes/lib`, so a re-exec of `sys.executable` also stays inside the
bundle. Nothing sets `LD_LIBRARY_PATH`: programs the job starts (apt, apk, dnf, the application)
keep the image's own C library.

## Isolation

No code from the image runs inside the bundle's Python:

- The bundle layer whites out `/etc/ld.so.preload`, `/etc/chutesfs.index` and
  `/etc/bytecode.manifest`, and the image configuration the validator writes clears `LD_PRELOAD`.
- The launcher clears every loader, Python, glibc and OpenSSL variable and points OpenSSL's
  configuration, module and engine directories into `/chutes`.
- libc's compiled nsswitch and gconv paths are rewritten in place (same length, each matched
  once) to point into `/chutes`: libc reads `/chutes/nss`, never the image's `nsswitch.conf`, so no
  NSS module the image ships is loaded, and it has no gconv modules.
- Every bundled glibc ELF except the loader carries `DF_1_NODEFLIB`, so a `dlopen` of a soname the
  bundle lacks never reaches the image's library directories.

From the image the bundle reads only data: `/etc/passwd`, `group`, `hosts`, `resolv.conf`, locale
data and CA certificates. bittensor_wallet's vendored CentOS 7 libssl pulls in Kerberos and GSS
libraries that would read the image's `/etc/krb5.conf` and `/etc/gss/mech`, which name plugins, if
a Kerberos or GSS call were made; no wallet or SDK code path makes one.

## Self-test

`/chutes/bin/chutes selftest` runs with `python -I -B -S`, so no site-packages code runs before it
has checked that `/chutes` holds exactly the files MANIFEST.json lists. It then checks that the
environment is clean and the OpenSSL settings are pinned, that every `chutes` module imports, that
the C library resolves the current user and group and loads the TLS defaults, that OpenSSH makes
host keys and accepts an sshd configuration, and that no image library is resident: every
executable mapping of the process is a bundle file. (rbcl's libsodium, which rbcl writes from its
own wheel to a temporary file, is checked byte for byte.) A library loaded and unloaded again
leaves no mapping, so the mapping check covers the libraries that stay loaded. Options check the
expected UID and GID, writable and working directories, and the image's command without running
it. The build runs the self-test with hostile loader, Python and OpenSSL variables set and refuses
a bundle that fails it.

## Inputs

[lock.json](lock.json) pins every input by digest:

- the Debian 13 build image (`debian.image`, by digest) and the snapshot.debian.org snapshot its
  build and runtime packages come from, with every package version;
- the CPython (python-build-standalone), OpenSSL and OpenSSH source archives, by URL and sha256;
- the PyPI wheels the runtime installs, by URL and sha256;
- the runtime wheel (`sdk_wheel`), by filename and sha256;
- `source_date_epoch`, the timestamp of every file, and `bundle_version`.

The runtime wheel is this tree's wheel with an empty runtime-bundle pin table
(`make runtime-wheel`, which runs `scripts/build_wheel.py --runtime`). The client reads that table
to check the layer the validator adds; code in the container never reads it, and a bundle cannot
contain its own pin. With the table emptied, the bundle does not depend on the pin, so one commit
holds both the bundle and its pin.

## Build

```bash
make runtime-bundle BUILDER=buildah   # or podman, docker
```

This builds the runtime wheel, writes the build context (this recipe, lock.json, the runtime
wheel, and `debian.sources` and `packages.txt` generated from lock.json) and builds it twice; the
two `chutes-runtime.tar` files must be byte-identical. The output is
`out/runtime-bundle/chutes-runtime.tar` with its sha256 and a copy of MANIFEST.json, and the
command prints the tar's sha256. Builds with docker and with buildah give the same bytes.

The build needs network access for the pinned inputs: docker.io, snapshot.debian.org,
files.pythonhosted.org, github.com and cdn.openbsd.org. It refuses an input whose sha256 differs
from lock.json, a runtime wheel other than the one lock.json pins, Debian packages other than the
locked versions, and a bundle that fails its self-test.

## Layer pin

The client does not pin the bundle tar itself but the layer the validator adds to a container
image, which does not depend on the image. [layer_pin.py](layer_pin.py) computes it:

- the directories `/app` and `/cache`, owned by 1000:1000;
- the members of `chutes-runtime.tar` in their order, with an opaque whiteout
  (`chutes/.wh..wh..opq`) right after `chutes`, so nothing the image had under `/chutes` stays
  visible;
- whiteouts for `/etc/bytecode.manifest`, `/etc/chutesfs.index` and `/etc/ld.so.preload`.

The layer is a PAX tar, compressed with gzip level 6 and mtime 0. `layer_diff_id` is the sha256 of
the tar, and `layer_digest` and `layer_size` are the sha256 and size of the gzip blob. The pin
also names the bundle's sha256, its `bundle_version`, the runtime wheel's version and
`source_date_epoch`.

```bash
make -s runtime-pin
# the same as
python3 runtime-bundle/layer_pin.py out/runtime-bundle/chutes-runtime.tar
```

`layer_diff_id` depends only on the bundle and the tar format; `layer_digest` and `layer_size`
also depend on the output of the host Python's zlib.

## Reproducibility

The bundle tar is built inside the digest-pinned Debian image, so it does not depend on the host.
Two things do: the runtime wheel, a zip whose members are deflated by the host Python's zlib (its
sha256 is `sdk_wheel` in lock.json), and the pin's `layer_digest` and `layer_size`, which describe
a gzip blob. The pinned values were made with CPython 3.12 and 3.14 on stock zlib 1.3.x: Ubuntu
24.04's python3.12, python-build-standalone 3.12.14 and CPython 3.14.4 with zlib 1.3.1 give the
same bytes. zlib-ng, as on Fedora 40 and later, gives other bytes. `make runtime-wheel` runs with
`PATH=/usr/bin:/bin`, so it needs `/usr/bin/python3.12` or `PYTHON=/path/to/python3.12`.

## Compare with the client's pin

The client carries the pin in `chutes/entrypoint/runtime_bundle_pins.json` (in the wheel too),
under `profiles.vms`; [README.md](../README.md#runtime-bundle) shows the comparison.

## Update the lock

After a change to the runtime wheel:

```bash
make runtime-wheel
python3 runtime-bundle/lock.py --sdk-wheel out/runtime-wheel/<wheel>
```

lock.py (it needs uv and network access) resolves the wheel's dependencies for CPython 3.13 on
manylinux x86_64, constrained to the versions lock.json already records, and writes the wheels and
the runtime wheel's sha256 into lock.json. It keeps every recorded package at its version: to move
one, delete its entry from lock.json's `wheels` first, then run lock.py (with `--constraints FILE`
to choose the new version). The sources, the Debian image digest, its snapshot, the package
versions, `bundle_version` and `source_date_epoch` are edited by hand; the build checks every one.
