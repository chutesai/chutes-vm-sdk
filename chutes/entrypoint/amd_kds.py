"""Reuse one AMD KDS fetch of a chip's VCEK and certificate chain per connection.

One Connect verifies an SEV-SNP report twice, and AMD KDS answers a third request with 429.
:func:`reuse` wraps chutes-attest's ``verify_snp_report`` to take the VCEK and chain from a cache
(memory and ``~/.chutes/cache/amd-kds``: 0700, files 0600, symlinks never followed). The cache
adds no trust: the library authenticates the bytes and checks the CRL on every use, and a failure
on cached bytes is final.
"""

from __future__ import annotations

import asyncio
import contextlib
import email.utils
import hashlib
import inspect
import os
import secrets
import stat
import threading
import warnings
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

MAX_ENTRY_BYTES = 16 * 1024
RETRY_AFTER_DEFAULT = 10.0
RETRY_AFTER_MAX = 15.0
# The cache directory's components below the home directory.
_COMPONENTS = (".chutes", "cache", "amd-kds")
_PASS_THROUGH = ("cert_chain", "vcek_der", "ca_pem")
_MARK = "_chutes_amd_kds_wrapper"
# One substitution of the two verify_snp_report names at a time.
_SUBSTITUTION = threading.Lock()
# URL -> the verified bytes (a VCEK DER or a PEM chain), for this process.
_MEMORY: dict = {}
# Replaced by tests (no real waiting).
_sleep = asyncio.sleep


class KdsReuseRefused(RuntimeError):
    """The KDS reuse could not be installed; the command refuses before any verification."""


def cache_dir() -> Path:
    """``~/.chutes/cache/amd-kds``."""
    return Path.home().joinpath(*_COMPONENTS)


# --- the certificates ------------------------------------------------------------------------


def _time_valid(certificate, now) -> bool:
    try:
        not_before, not_after = certificate.not_valid_before_utc, certificate.not_valid_after_utc
    except AttributeError:  # cryptography < 42: naive UTC datetimes
        not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
    return not_before <= now <= not_after


def usable(kind: str, data) -> bool:
    """``data`` is a well-formed, currently time-valid entry of ``kind``: ``"vcek"`` one DER
    certificate, ``"chain"`` a PEM chain of exactly two certificates; at most 16 KiB. Anything
    that cannot be read as such (a validity date out of range included) is not usable."""
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_ENTRY_BYTES:
        return False
    try:
        with warnings.catch_warnings():
            # A real VCEK's serial is 0; only this parse is silenced, chutes-attest's still warns.
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            if kind == "vcek":
                certificates = [x509.load_der_x509_certificate(data)]
            else:
                certificates = x509.load_pem_x509_certificates(data)
            if len(certificates) != (1 if kind == "vcek" else 2):
                return False
            now = datetime.now(timezone.utc)
            # cryptography parses lazily: a date it cannot represent raises only here.
            return all(_time_valid(certificate, now) for certificate in certificates)
    except Exception:  # noqa: BLE001 - an unreadable entry is a miss, never an error
        return False


# --- the disk cache --------------------------------------------------------------------------


def _entry_name(url: str, kind: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest() + (".der" if kind == "vcek" else ".pem")


def _safe(info, kind) -> bool:
    """The cache directory or an entry: of ``kind``, this user's, not writable by group or
    others."""
    return (
        kind(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    )


def _ancestor(info, owners) -> bool:
    """An ancestor of the cache directory: a directory owned by one of ``owners``."""
    return stat.S_ISDIR(info.st_mode) and info.st_uid in owners


def _disk_supported() -> bool:
    return (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "getuid")
        and os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
    )


def _open_cache_dir(create: bool):
    """Open ``~/.chutes/cache/amd-kds`` one component at a time from the home directory's
    descriptor (``create``: making a missing component 0700), never following a symlink: the home
    directory must be this user's or root's, ``.chutes`` and ``cache`` this user's, and
    ``amd-kds`` a directory of this user's that group and others cannot write. Returns the
    descriptor, or None when a component is unsafe; raises ``OSError`` when one is absent."""
    descriptor = os.open(Path.home(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not _ancestor(os.fstat(descriptor), (os.getuid(), 0)):
            return None
        for name in _COMPONENTS:
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=descriptor)
            parent, descriptor = descriptor, None
            try:
                descriptor = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent
                )
            finally:
                os.close(parent)
            info = os.fstat(descriptor)
            if name == _COMPONENTS[-1]:
                if not _safe(info, stat.S_ISDIR):
                    return None
            elif not _ancestor(info, (os.getuid(),)):
                return None
        if create and stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(descriptor, 0o700)
        opened, descriptor = descriptor, None
        return opened
    finally:
        if descriptor is not None:
            os.close(descriptor)


@contextlib.contextmanager
def _directory(create: bool):
    """The cache directory's descriptor (:func:`_open_cache_dir`), or None when it is absent or
    unsafe, there is no home directory, or the platform cannot open it safely."""
    descriptor = None
    try:
        if _disk_supported():
            descriptor = _open_cache_dir(create)
    except (OSError, RuntimeError, KeyError):  # RuntimeError, KeyError: no home directory
        descriptor = None
    try:
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read_disk(url: str, kind: str) -> bytes | None:
    with _directory(create=False) as directory:
        if directory is None:
            return None
        descriptor = None
        try:
            descriptor = os.open(
                _entry_name(url, kind),
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                dir_fd=directory,
            )
            info = os.fstat(descriptor)
            if not _safe(info, stat.S_ISREG) or info.st_size > MAX_ENTRY_BYTES:
                return None
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = None
                data = stream.read(MAX_ENTRY_BYTES + 1)
        except OSError:
            return None
        finally:
            if descriptor is not None:
                os.close(descriptor)
    return data if usable(kind, data) else None


def _write_disk(url: str, kind: str, data: bytes) -> None:
    with _directory(create=True) as directory:
        if directory is None:
            return
        name = _entry_name(url, kind)
        temporary = f".{name}.{secrets.token_hex(8)}.tmp"
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=directory)


def _lookup(url: str, kind: str) -> bytes | None:
    data = _MEMORY.get(url)
    if data is not None and usable(kind, data):
        return data
    _MEMORY.pop(url, None)
    return _read_disk(url, kind)


# --- AMD KDS ---------------------------------------------------------------------------------


def retry_after(value) -> float:
    """The wait before the one retry of a 429: the ``Retry-After`` delay (whole seconds, or until
    an HTTP date; a past date is 0), at most 15 s; 10 s when the header is absent or invalid."""
    text = value.strip() if isinstance(value, str) else ""
    if text.isascii() and text.isdigit():
        # Capped before conversion: any number of digits is a wait of at most 15 s.
        seconds = text.lstrip("0") or "0"
        return RETRY_AFTER_MAX if len(seconds) > 2 else min(float(seconds), RETRY_AFTER_MAX)
    try:
        when = email.utils.parsedate_to_datetime(text)
        if when.tzinfo is None:
            return RETRY_AFTER_DEFAULT
        delay = (when - datetime.now(timezone.utc)).total_seconds()
    except (TypeError, ValueError, IndexError, OverflowError):
        return RETRY_AFTER_DEFAULT
    return min(max(delay, 0.0), RETRY_AFTER_MAX)


async def _get(client, url: str) -> bytes:
    response = await client.get(url)
    if response.status_code == 429:
        await _sleep(retry_after(response.headers.get("retry-after")))
        response = await client.get(url)
    response.raise_for_status()
    return response.content


async def _fetch(urls, timeout) -> dict:
    """GET each ``(kind, url)`` in order with one httpx client (the library's timeout)."""
    import httpx

    fetched = {}
    async with httpx.AsyncClient(timeout=timeout) as client:
        for kind, url in urls:
            fetched[kind] = await _get(client, url)
    return fetched


# --- the substitution ------------------------------------------------------------------------


def _library_function(value, module) -> bool:
    return (
        inspect.iscoroutinefunction(value)
        and not hasattr(value, _MARK)
        and getattr(value, "__globals__", None) is vars(module)
        and getattr(value, "__qualname__", None) == "verify_snp_report"
    )


def wrapper(original, snp_verify):
    """The stand-in for chutes-attest's ``verify_snp_report``: a call that brings its own chain or
    VCEK goes to the library unchanged; otherwise the library verifies the cached or fetched bytes
    (``vcek_der``, ``ca_pem``). ``original`` is the library's function, ``snp_verify`` its
    module."""
    signature = inspect.signature(original)

    async def verify_snp_report(*args, **kwargs):
        try:
            bound = signature.bind(*args, **kwargs)
        except TypeError:
            return await original(*args, **kwargs)
        if any(bound.arguments.get(name) is not None for name in _PASS_THROUGH):
            return await original(*args, **kwargs)
        bound.apply_defaults()
        arguments = dict(bound.arguments)
        report, model = arguments.pop("report", None), arguments.get("model")
        if not isinstance(model, str) or model not in snp_verify.ARK_PUBKEY_SHA384:
            return await original(*args, **kwargs)
        try:
            vcek_url = snp_verify._build_vcek_url(report, model)
        except Exception:  # noqa: BLE001 - the library refuses this report itself
            return await original(*args, **kwargs)
        # The chain of the model's AMD KDS product: chutes-attest 0.5.0 maps Siena to Genoa
        # (``kds_product_name``, the product its ``_build_vcek_url`` names); before 0.5.0 every
        # pinned model was its own product.
        kds_product = getattr(snp_verify, "kds_product_name", None)
        product = kds_product(model) if kds_product is not None else model
        urls = {"vcek": vcek_url, "chain": f"{snp_verify.KDS_BASE}/vcek/v1/{product}/cert_chain"}
        for name in _PASS_THROUGH:
            arguments.pop(name, None)

        timeout = arguments.get("timeout")

        async def verify(held):
            return await original(
                report, **arguments, vcek_der=held["vcek"], ca_pem=held["chain"]
            )

        def keep(held, result, fetched):
            """A passing verification's bytes join the memory, the ``fetched`` ones also the
            disk."""
            if getattr(result, "valid", False) is True:
                for kind, url in urls.items():
                    if usable(kind, held[kind]):
                        _MEMORY[url] = held[kind]
                        if kind in fetched:
                            _write_disk(url, kind, held[kind])
            return result

        held = {kind: _lookup(url, kind) for kind, url in urls.items()}
        missing = [kind for kind in urls if held[kind] is None]
        if missing:
            try:
                held.update(await _fetch([(kind, urls[kind]) for kind in missing], timeout))
            except Exception as exc:  # noqa: BLE001 - the library's own failed result
                failed = snp_verify.SnpVerifyResult(valid=False)
                failed.errors.append(str(exc))
                return failed
        # A refusal, on cached or fetched bytes, is the answer as it is: nothing is fetched again.
        return keep(held, await verify(held), missing)

    setattr(verify_snp_report, _MARK, True)
    return verify_snp_report


@contextlib.contextmanager
def reuse():
    """Within the block, both ``chutes_attest.snp_verify.verify_snp_report`` and
    ``chutes_attest.verifier.verify_snp_report`` are :func:`wrapper`; both are restored on exit.
    No effect without an importable chutes-attest (nothing then verifies SNP evidence; the
    command's verifier check reports it). Raises :class:`KdsReuseRefused` when another block is
    active or either name is not the library's function."""
    try:
        from chutes_attest import snp_verify, verifier
    except Exception:  # noqa: BLE001 - _require_verifier reports an unusable verifier
        snp_verify = verifier = None
    if snp_verify is None:
        yield
        return
    if not _SUBSTITUTION.acquire(blocking=False):
        raise KdsReuseRefused(
            "another AMD KDS certificate reuse is active in this process; refusing before "
            "verification"
        )
    try:
        original = snp_verify.verify_snp_report
        if not _library_function(original, snp_verify) or verifier.verify_snp_report is not original:
            raise KdsReuseRefused(
                "chutes-attest's verify_snp_report is not the library's own function; refusing "
                "before verification"
            )
        stand_in = wrapper(original, snp_verify)
        snp_verify.verify_snp_report = verifier.verify_snp_report = stand_in
        try:
            yield
        finally:
            snp_verify.verify_snp_report = verifier.verify_snp_report = original
    finally:
        _SUBSTITUTION.release()
