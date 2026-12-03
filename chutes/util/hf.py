"""
HuggingFace cache verification utility.
"""

import os
import re
import asyncio
import aiohttp
import hashlib
import time
from collections import OrderedDict
from pathlib import Path
from typing import Optional
from loguru import logger

from chutes.util.cache_fs import (
    CachePathError,
    CacheRevisionLock,
    acquire_revision_lock_async,
    ensure_repo_layout,
    inspect_snapshot,
    purge_entire_repo,
    purge_revision,
    release_revision_lock_async,
    run_blocking_cancellation_safe,
    safe_relative_parts,
    write_ref_atomic,
)

PROXY_URL = "https://proxy.chutes.ai/misc/hf_repo_info"
_IMMUTABLE_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
# Off by default. When truthy, verified_model_download refuses the HuggingFace fallback whenever
# the ChuteFS peer fetch reports ``unavailable``, so a run can show that model bytes came from
# ChuteFS. Nothing sets it by default.
REQUIRE_PEER_FETCH_ENV = "CHUTES_CHUTEFS_REQUIRE_PEER_FETCH"
_LAST_MODEL_FETCH_OUTCOMES_MAX = 32
# (repo_id, commit_hash) -> ModelFetchOutcome of the most recent verified_model_download; bounded
# (oldest evicted) so it can never grow without limit in a long-lived process.
LAST_MODEL_FETCH_OUTCOMES: "OrderedDict[tuple[str, str], object]" = OrderedDict()
_MANIFEST_CACHE_MAX_ENTRIES = 256
_REF_COMMIT_CACHE_TTL_SECONDS = 300
_manifest_cache: "OrderedDict[tuple[str, str, str, str], dict]" = OrderedDict()
_ref_commit_cache: "OrderedDict[tuple[str, str, str, str], tuple[str, float]]" = (
    OrderedDict()
)
_manifest_cache_lock = asyncio.Lock()


def require_peer_fetch() -> bool:
    """CHUTES_CHUTEFS_REQUIRE_PEER_FETCH is on only for the exact truthy spellings true/1."""
    return (os.environ.get(REQUIRE_PEER_FETCH_ENV) or "").strip().lower() in {"true", "1"}


def _record_model_fetch_outcome(repo_id: str, commit_hash: str, outcome) -> None:
    key = (repo_id, commit_hash)
    LAST_MODEL_FETCH_OUTCOMES.pop(key, None)
    LAST_MODEL_FETCH_OUTCOMES[key] = outcome
    while len(LAST_MODEL_FETCH_OUTCOMES) > _LAST_MODEL_FETCH_OUTCOMES_MAX:
        LAST_MODEL_FETCH_OUTCOMES.popitem(last=False)


def _immutable_revision(value: str) -> str:
    normalized = (value or "").strip().lower()
    if not _IMMUTABLE_REVISION_RE.fullmatch(normalized):
        raise CacheVerificationError(
            "Validator did not return an immutable 40-hex revision.",
            reason="invalid_manifest",
            revision=value,
        )
    return normalized


def _manifest_target() -> tuple[str, Optional[aiohttp.TCPConnector]]:
    """Choose the content-integrity origin independently of miner-selected routing.

    TD-native workloads use their measured validator CA and attestation-bound mTLS identity; other
    workloads always use the fixed public proxy under WebPKI, never CHUTES_API_URL, which miners
    select for routing.
    """
    from chutes.entrypoint._shared import (
        cpu_tee_client_ssl_context,
        is_cpu_tee_env,
        is_td_native_env,
        pinned_validator_ssl_context,
    )

    if not (is_cpu_tee_env() or is_td_native_env()):
        return PROXY_URL, None

    base = (os.environ.get("CHUTES_API_URL") or "").strip().rstrip("/")
    if not base:
        raise CacheVerificationError(
            "CHUTES_API_URL is required for model verification in an attested TD.",
            reason="pinned_channel_unavailable",
        )
    if not base.lower().startswith("https://"):
        raise CacheVerificationError(
            "TD-native model verification requires an HTTPS validator mTLS channel.",
            reason="pinned_channel_unavailable",
        )
    client_ctx = cpu_tee_client_ssl_context()
    if client_ctx is None:
        raise CacheVerificationError(
            "An attestation-bound mTLS identity is required for TD-native model verification.",
            reason="pinned_channel_unavailable",
        )
    if pinned_validator_ssl_context() is None:
        raise CacheVerificationError(
            "Pinned validator CA is required for HTTPS model verification in an attested TD.",
            reason="pinned_channel_unavailable",
        )
    connector = aiohttp.TCPConnector(ssl=client_ctx) if client_ctx is not None else None
    return f"{base}/misc/hf_repo_info", connector


async def fetch_repo_manifest(repo_id: str, revision: str) -> dict:
    """Resolve a ref and return a validated immutable manifest.

    Mutable ref mappings expire and are revalidated. Immutable commit manifests have no time expiry,
    but both caches are bounded. Any transport, TLS, status, or schema failure raises.
    """
    requested_revision = (revision or "").strip()
    if not requested_revision:
        raise CacheVerificationError(
            "A model revision is required.",
            reason="invalid_revision",
            repo_id=repo_id,
            revision=revision,
        )
    url, connector = _manifest_target()
    token = _get_hf_token()
    token_scope = hashlib.sha256(token.encode()).hexdigest() if token else ""
    immutable_requested = _IMMUTABLE_REVISION_RE.fullmatch(requested_revision.lower())
    base_key = (url, repo_id, requested_revision, token_scope)
    now = time.monotonic()
    async with _manifest_cache_lock:
        commit = requested_revision.lower() if immutable_requested else None
        if commit is None:
            cached_ref = _ref_commit_cache.get(base_key)
            if cached_ref is not None:
                if cached_ref[1] > now:
                    commit = cached_ref[0]
                    _ref_commit_cache.move_to_end(base_key)
                else:
                    _ref_commit_cache.pop(base_key, None)
        if commit is not None:
            manifest_key = (url, repo_id, commit, token_scope)
            cached_manifest = _manifest_cache.get(manifest_key)
            if cached_manifest is not None:
                _manifest_cache.move_to_end(manifest_key)
                return {**cached_manifest, "requested_revision": requested_revision}

    query_revision = commit or requested_revision
    params = {
        "repo_id": repo_id,
        "repo_type": "model",
        "revision": query_revision,
    }
    headers = {"X-HF-Token": token} if token else {}
    try:
        async with aiohttp.ClientSession(connector=connector) as session:
            async with session.get(
                url,
                params=params,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                if resp.status == 404:
                    raise CacheVerificationError(
                        f"Repository or revision not found: {repo_id}@{requested_revision}",
                        reason="not_found",
                        repo_id=repo_id,
                        revision=requested_revision,
                    )
                if resp.status in (401, 403):
                    raise CacheVerificationError(
                        f"Access denied to {repo_id}.",
                        reason="access_denied",
                        repo_id=repo_id,
                        revision=requested_revision,
                    )
                if resp.status != 200:
                    raise CacheVerificationError(
                        f"Validator manifest request returned HTTP {resp.status}.",
                        reason="manifest_api_error",
                        repo_id=repo_id,
                        revision=requested_revision,
                    )
                repo_info = await resp.json()
    except CacheVerificationError:
        raise
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        raise CacheVerificationError(
            "Validator manifest request failed.",
            reason="manifest_api_error",
            repo_id=repo_id,
            revision=requested_revision,
            errors=[type(exc).__name__],
        ) from exc
    except Exception as exc:
        raise CacheVerificationError(
            "Validator manifest response was invalid.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=requested_revision,
            errors=[type(exc).__name__],
        ) from exc

    if not isinstance(repo_info, dict) or not isinstance(repo_info.get("files"), list):
        raise CacheVerificationError(
            "Validator manifest has an invalid shape.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=requested_revision,
        )
    commit_hash = _immutable_revision(str(repo_info.get("commit_hash") or ""))
    if immutable_requested and commit_hash != requested_revision.lower():
        raise CacheVerificationError(
            "Validator resolved an immutable commit to different content.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=requested_revision,
        )
    for item in repo_info["files"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("path"), str)
            or not item["path"]
        ):
            raise CacheVerificationError(
                "Validator manifest contains an invalid file entry.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=requested_revision,
            )
    canonical = {
        **repo_info,
        "revision": commit_hash,
        "commit_hash": commit_hash,
    }
    canonical.pop("requested_revision", None)
    manifest_key = (url, repo_id, commit_hash, token_scope)
    async with _manifest_cache_lock:
        _manifest_cache[manifest_key] = canonical
        _manifest_cache.move_to_end(manifest_key)
        while len(_manifest_cache) > _MANIFEST_CACHE_MAX_ENTRIES:
            _manifest_cache.popitem(last=False)
        if not immutable_requested:
            _ref_commit_cache[base_key] = (
                commit_hash,
                time.monotonic() + _REF_COMMIT_CACHE_TTL_SECONDS,
            )
            _ref_commit_cache.move_to_end(base_key)
            while len(_ref_commit_cache) > _MANIFEST_CACHE_MAX_ENTRIES:
                _ref_commit_cache.popitem(last=False)
    return {**canonical, "requested_revision": requested_revision}


def _model_repo_root(cache_dir: str, repo_id: str) -> Path:
    repo_parts = safe_relative_parts(repo_id, "repo_id")
    if len(repo_parts) != 2:
        raise CachePathError("repo_id must be in namespace/name form")
    return (
        Path(cache_dir)
        / "hub"
        / f"models--{repo_parts[0]}--{repo_parts[1]}"
    )


def purge_model_cache(repo_id: str, cache_dir: str = "/cache") -> bool:
    """Safely remove one entire model cache under a repo-wide filesystem lock."""
    repo_root = _model_repo_root(cache_dir, repo_id)
    removed = purge_entire_repo(repo_root)
    if removed:
        logger.warning(f"Purged corrupted cache at {repo_root}")
    return removed


class CacheVerificationError(Exception):
    """Raised when cache verification fails."""

    def __init__(
        self,
        message: str,
        reason: str = "verification_failed",
        repo_id: str | None = None,
        revision: str | None = None,
        mismatches: list[str] | None = None,
        missing: list[str] | None = None,
        extra: list[str] | None = None,
        errors: list[str] | None = None,
    ):
        super().__init__(message)
        self.reason = reason
        self.repo_id = repo_id
        self.revision = revision
        self.mismatches = mismatches or []
        self.missing = missing or []
        self.extra = extra or []
        self.errors = errors or []

    def to_dict(self) -> dict:
        return {
            "error": True,
            "reason": self.reason,
            "message": str(self),
            "repo_id": self.repo_id,
            "revision": self.revision,
            "mismatches": self.mismatches,
            "missing": self.missing,
            "extra": self.extra,
            "errors": self.errors,
        }


def _get_hf_token() -> str | None:
    return os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")


def git_blob_hash(filepath: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    """
    Compute git blob SHA-1 for a file using streaming (memory efficient).
    Git blob format: "blob {size}\0{content}"
    """
    size = filepath.stat().st_size
    sha1 = hashlib.sha1(
        usedforsecurity=False
    )  # nosec B324 - Git content identifier, not a security primitive
    sha1.update(f"blob {size}\0".encode())
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            sha1.update(chunk)
    return sha1.hexdigest()


def compute_sha256(filepath: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    """
    Compute SHA256 hash of a file using streaming (memory efficient).
    """
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            sha256.update(chunk)
    return sha256.hexdigest()


def _validated_manifest_files(
    repo_info: dict,
    *,
    repo_id: str,
    revision: str,
) -> tuple[list[dict], Optional[list[str]]]:
    files = repo_info.get("files")
    if not isinstance(files, list):
        raise CacheVerificationError(
            "Manifest has no file list.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=revision,
        )
    validated = []
    for item in files:
        if not isinstance(item, dict):
            raise CacheVerificationError(
                "Manifest contains an invalid file entry.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=revision,
            )
        try:
            safe_relative_parts(item.get("path"), "manifest path")
        except CachePathError as exc:
            raise CacheVerificationError(
                "Manifest contains an unsafe file path.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=revision,
            ) from exc
        is_lfs = item.get("is_lfs") is True
        expected_hash = item.get("sha256") if is_lfs else item.get("blob_id")
        expected_size = item.get("size")
        expected_length = 64 if is_lfs else 40
        if (
            not isinstance(expected_hash, str)
            or len(expected_hash) != expected_length
            or any(character not in "0123456789abcdef" for character in expected_hash)
            or type(expected_size) is not int
            or expected_size < 0
        ):
            raise CacheVerificationError(
                f"Manifest lacks exact content identity for {item.get('path')!r}.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=revision,
            )
        validated.append(item)

    directories = repo_info.get("directories")
    if directories is not None:
        if not isinstance(directories, list):
            raise CacheVerificationError(
                "Manifest directories must be a list.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=revision,
            )
        try:
            for directory in directories:
                safe_relative_parts(directory, "manifest directory")
        except CachePathError as exc:
            raise CacheVerificationError(
                "Manifest contains an unsafe directory path.",
                reason="invalid_manifest",
                repo_id=repo_id,
                revision=revision,
            ) from exc
    return validated, directories


def purge_model_revision(
    repo_id: str,
    commit_hash: str,
    requested_revision: str,
    *,
    cache_dir: str = "/cache",
    manifest: Optional[dict] = None,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> bool:
    """Remove only an inspected failed revision under its owned cache locks."""
    commit_hash = _immutable_revision(commit_hash)
    if manifest is None:
        logger.warning(
            f"Refusing to purge {repo_id}@{commit_hash} without an exact manifest."
        )
        return False
    files, directories = _validated_manifest_files(
        manifest,
        repo_id=repo_id,
        revision=commit_hash,
    )
    repo_root = _model_repo_root(cache_dir, repo_id)
    try:
        removed = purge_revision(
            repo_root,
            commit_hash,
            requested_revision,
            manifest_files=files,
            manifest_directories=directories,
            cache_lock=_cache_lock,
        )
    except FileNotFoundError:
        return False
    if removed:
        logger.warning(
            f"Purged failed model revision {repo_id}@{commit_hash} without "
            "removing unrelated cached revisions"
        )
    return removed


async def verify_cache(
    repo_id: str,
    revision: str,
    cache_dir: str = "/cache",
    full_hash_check: bool = False,
    max_workers: int = 4,
    manifest: Optional[dict] = None,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> dict:
    """Verify an exact snapshot without following cache-controlled symlinks."""
    del full_hash_check, max_workers
    repo_info = manifest or await fetch_repo_manifest(repo_id, revision)
    commit_hash = _immutable_revision(str(repo_info.get("commit_hash") or ""))
    requested_revision = str(
        repo_info.get("requested_revision") or revision
    ).strip()
    files, directories = _validated_manifest_files(
        repo_info,
        repo_id=repo_id,
        revision=revision,
    )
    repo_root = _model_repo_root(cache_dir, repo_id)

    cache_lock = _cache_lock
    own_lock = cache_lock is None
    if cache_lock is None:
        cache_lock = await acquire_revision_lock_async(
            repo_root,
            commit_hash,
            requested_revision,
        )
    else:
        await run_blocking_cancellation_safe(
            cache_lock.assert_matches,
            repo_root,
            commit_hash,
            requested_revision,
        )
    try:
        try:
            inspection = await run_blocking_cancellation_safe(
                inspect_snapshot,
                repo_root,
                commit_hash,
                files,
                directories,
            )
        except FileNotFoundError as exc:
            raise CacheVerificationError(
                f"Cache directory not found for {repo_id}@{commit_hash}.",
                reason="cache_not_found",
                repo_id=repo_id,
                revision=commit_hash,
            ) from exc
        except CachePathError as exc:
            raise CacheVerificationError(
                f"Cache path failed safe traversal for {repo_id}@{commit_hash}: {exc}",
                reason="integrity_mismatch",
                repo_id=repo_id,
                revision=commit_hash,
                errors=[str(exc)],
            ) from exc

        if not inspection["valid"]:
            message_parts = [f"Cache verification failed for {repo_id}@{revision}"]
            for label, key in (
                ("Mismatches", "mismatches"),
                ("Missing", "missing"),
                ("Extra", "extra"),
                ("Errors", "errors"),
            ):
                values = inspection[key]
                if values:
                    message_parts.append(
                        f"{label} ({len(values)}): " + "; ".join(values)
                    )
            raise CacheVerificationError(
                "\n".join(message_parts),
                reason="integrity_mismatch",
                repo_id=repo_id,
                revision=revision,
                mismatches=inspection["mismatches"],
                missing=inspection["missing"],
                extra=inspection["extra"],
                errors=inspection["errors"],
            )

        logger.success(f"Successfully verified HF cache for {repo_id=} {revision=}")
        return {
            "verified": inspection["verified"],
            "skipped": inspection["skipped"],
            "total": inspection["total"],
            "commit_hash": commit_hash,
        }
    finally:
        if own_lock:
            await release_revision_lock_async(cache_lock)


async def _purge_failed_revision(
    repo_id: str,
    commit_hash: str,
    requested_revision: str,
    *,
    cache_dir: str,
    manifest: dict,
    _cache_lock: CacheRevisionLock,
) -> bool:
    """Run cleanup off-loop without letting cleanup corruption mask the attempt."""
    try:
        return await run_blocking_cancellation_safe(
            purge_model_revision,
            repo_id,
            commit_hash,
            requested_revision,
            cache_dir=cache_dir,
            manifest=manifest,
            _cache_lock=_cache_lock,
        )
    except Exception as exc:  # noqa: BLE001 - cleanup is best effort and fail closed
        logger.warning(
            f"Could not clean failed model revision {repo_id}@{commit_hash} "
            f"without leaving the cache boundary: {exc}"
        )
        return False


async def verified_model_download(
    repo_id: str,
    revision: str,
    *,
    cache_dir: str = "/cache",
    attempts: int = 5,
    retry_delay: float = 60,
) -> str:
    """Resolve, publish, verify, and clean one revision under one owned lock."""
    if attempts < 1:
        raise ValueError("attempts must be at least one")

    from huggingface_hub import snapshot_download

    last_error: Optional[BaseException] = None
    for attempt in range(attempts):
        manifest: Optional[dict] = None
        commit_hash: Optional[str] = None
        requested_revision: Optional[str] = None
        cache_lock: Optional[CacheRevisionLock] = None
        try:
            manifest = await fetch_repo_manifest(repo_id, revision)
            commit_hash = _immutable_revision(manifest["commit_hash"])
            requested_revision = str(
                manifest.get("requested_revision") or revision
            ).strip()
            repo_root = _model_repo_root(cache_dir, repo_id)
            cache_lock = await acquire_revision_lock_async(
                repo_root,
                commit_hash,
                requested_revision,
            )
            await run_blocking_cancellation_safe(
                ensure_repo_layout,
                repo_root,
                commit_hash,
                requested_revision,
                cache_lock=cache_lock,
            )

            # Import lazily to avoid the module cycle: chutefs uses verify_cache.
            from chutes.util.chutefs import fetch_model_outcome

            outcome = await fetch_model_outcome(
                repo_id,
                revision,
                cache_dir=cache_dir,
                manifest=manifest,
                _cache_lock=cache_lock,
            )
            _record_model_fetch_outcome(repo_id, commit_hash, outcome)
            prefetched = outcome.fetched
            if not prefetched and require_peer_fetch():
                # Never a silent HuggingFace download while the switch is on. The bounded retry
                # loop below treats this like any other verification failure and finally raises.
                raise CacheVerificationError(
                    "ChuteFS peer fetch is required by "
                    f"{REQUIRE_PEER_FETCH_ENV} but the storage fetch was unavailable "
                    f"({outcome.reason}); refusing the HuggingFace fallback.",
                    reason="chutefs_required",
                    repo_id=repo_id,
                    revision=commit_hash,
                )
            download_kwargs = {
                "repo_id": repo_id,
                "revision": commit_hash,
                "cache_dir": str(Path(cache_dir) / "hub"),
            }
            download_path = None
            if prefetched:
                try:
                    download_path = await run_blocking_cancellation_safe(
                        snapshot_download,
                        **download_kwargs,
                        local_files_only=True,
                    )
                except Exception as exc:
                    logger.warning(
                        f"Peer snapshot for {repo_id}@{commit_hash} could not resolve "
                        f"locally ({exc}); retaining any fully valid publication "
                        "before HuggingFace fallback."
                    )
                    await _purge_failed_revision(
                        repo_id,
                        commit_hash,
                        requested_revision,
                        cache_dir=cache_dir,
                        manifest=manifest,
                        _cache_lock=cache_lock,
                    )

            peer_snapshot_resolved = download_path is not None
            if download_path is None:
                if require_peer_fetch():
                    raise CacheVerificationError(
                        "ChuteFS peer fetch is required by "
                        f"{REQUIRE_PEER_FETCH_ENV} but the peer snapshot did not resolve "
                        "locally; refusing the HuggingFace fallback.",
                        reason="chutefs_required",
                        repo_id=repo_id,
                        revision=commit_hash,
                    )
                download_path = await run_blocking_cancellation_safe(
                    snapshot_download,
                    **download_kwargs,
                )

            await verify_cache(
                repo_id,
                commit_hash,
                cache_dir=cache_dir,
                full_hash_check=True,
                manifest=manifest,
                _cache_lock=cache_lock,
            )
            if requested_revision != commit_hash:
                await run_blocking_cancellation_safe(
                    write_ref_atomic,
                    repo_root,
                    requested_revision,
                    commit_hash,
                    cache_lock=cache_lock,
                )
            # The peer outcome names the source only when ITS snapshot resolved; a fallback
            # download after an unresolvable peer snapshot is HuggingFace bytes.
            model_source = outcome.served_by if peer_snapshot_resolved else "huggingface"
            logger.info(
                f"model_source={model_source} repo={repo_id} commit={commit_hash} "
                f"reason={outcome.reason}"
            )
            logger.success(f"Downloaded and content-verified {repo_id}@{commit_hash}.")
            return str(download_path)
        except CacheVerificationError as exc:
            last_error = exc
            if exc.reason in {"not_found", "access_denied", "invalid_revision"}:
                raise
            if (
                cache_lock is not None
                and commit_hash is not None
                and requested_revision is not None
                and manifest is not None
            ):
                await _purge_failed_revision(
                    repo_id,
                    commit_hash,
                    requested_revision,
                    cache_dir=cache_dir,
                    manifest=manifest,
                    _cache_lock=cache_lock,
                )
            logger.warning(
                f"Verified model download attempt {attempt + 1}/{attempts} failed "
                f"for {repo_id}@{revision}: {exc}"
            )
        except Exception as exc:  # noqa: BLE001 - bounded, fail-closed retry
            last_error = exc
            if (
                cache_lock is not None
                and commit_hash is not None
                and requested_revision is not None
                and manifest is not None
            ):
                await _purge_failed_revision(
                    repo_id,
                    commit_hash,
                    requested_revision,
                    cache_dir=cache_dir,
                    manifest=manifest,
                    _cache_lock=cache_lock,
                )
            logger.warning(
                f"Model download attempt {attempt + 1}/{attempts} failed "
                f"for {repo_id}@{revision}: {exc}"
            )
        finally:
            if cache_lock is not None:
                await release_revision_lock_async(cache_lock)
        if attempt + 1 < attempts and retry_delay > 0:
            await asyncio.sleep(retry_delay)

    raise RuntimeError(
        f"Failed to download and verify {repo_id}@{revision} after {attempts} attempts."
    ) from last_error


if __name__ == "__main__":
    import argparse
    import sys
    from huggingface_hub.constants import HF_HUB_CACHE

    parser = argparse.ArgumentParser(description="Verify HuggingFace cache integrity")
    parser.add_argument(
        "--repo-id",
        required=True,
        help="Repository ID (e.g. deepseek-ai/DeepSeek-V3.2)",
    )
    parser.add_argument(
        "--revision", required=True, help="Git revision (commit hash, branch, or tag)"
    )
    parser.add_argument(
        "--cache-dir",
        default=str(Path(HF_HUB_CACHE).parent),
        help="Cache directory (default: ~/.cache/huggingface)",
    )
    parser.add_argument(
        "--full-hash-check",
        action="store_true",
        help="Compute full file hashes (slower but verifies actual content integrity)",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=4,
        help="Number of parallel workers for hash computation (default: 4)",
    )
    args = parser.parse_args()

    try:
        result = asyncio.run(
            verify_cache(
                args.repo_id,
                args.revision,
                args.cache_dir,
                full_hash_check=args.full_hash_check,
                max_workers=args.max_workers,
            )
        )
        print(
            f"✅ Verified {result['verified']}/{result['total']} files "
            f"(skipped {result['skipped']} without hash)"
        )
    except CacheVerificationError as e:
        print(f"❌ {e}")
        sys.exit(1)
