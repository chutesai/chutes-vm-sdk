"""The encrypted checkpoint envelope (v1), in two profiles.

The construction is the agent runtime's checkpoint format; only the profile's labels, key prefix
and object prefix differ:

- profile ``agent``: ``cas1:`` keys, labels ``chutes-agent-state/v1/{part,
  manifest,commit}``, objects ``v1/<sid>/<seq:012d>/``. The agent runtime keeps
  its own copy; this one exists to prove the shared envelope matches it (it
  reproduces ``tests/fixtures/agent_state_format_vector.json`` byte for byte).
- profile ``workspace``: ``cws1:`` keys, labels ``chutes-workspace/v1/{part,
  manifest,commit}``, objects ``w1/<sid>/<seq:012d>/``. The only one a job uses.

Integers are unsigned big-endian. ``info(L) = L || 0x00 || sid(16) || seq(8)``.

- ``K``: 32 bytes; the key value is ``<prefix>`` + base64url(K).
- ``K_part = HKDF-SHA256(K, salt, info(part))`` and ``K_man`` with
  ``info(manifest)``; a fresh 32-byte salt per attempt.
- ``K_sign``: Ed25519 from ``HKDF-SHA256(K, None, commit label)``.
- Part ``i``: AES-256-GCM records of 1 MiB plaintext (the part's last holds
  1 B to 1 MiB) under ``K_part``, nonce ``i(4) || counter(7) || last(1)``, AAD
  ``info(part) || i(4)``.
- ``m = header || AES-256-GCM(K_man, 0^12, AAD=header, JCS(body))``, header
  ``"CAS1" || 0x01 || sid || seq(8) || salt(32) || parent_seq(8; 0 none) ||
  parent_statement_sha256(32; zeros none)`` (101 bytes, both profiles).
- ``c = JCS({"statement": S, "signature": base64url(Ed25519(K_sign,
  commit label || 0x00 || JCS(S)))})``. ``statement_sha256`` is the SHA-256 of
  ``c``'s bytes.

Nothing here logs; every error carries a fixed reason code only.
"""

import base64
import hashlib
import io
import json
import tarfile
import zlib
from dataclasses import dataclass

import cryptography
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"CAS1"
VERSION = 1
RECORD_BYTES = 1024 * 1024
TAG_BYTES = 16
RECORD_CIPHER = RECORD_BYTES + TAG_BYTES
PART_RECORDS = 256  # the most records in one part
MAX_PARTS = 256
HEADER_BYTES = 101
MANIFEST_MAX_BYTES = 64 * 1024
STATEMENT_MAX_BYTES = 64 * 1024
MAX_SEQ = MAX_GENERATION = 2**63 - 1
MAX_INCARNATION = 2**31 - 1
DECODE_BYTES = 4 * 1024 * 1024
STATEMENT_KEYS = frozenset(
    {
        "v",
        "sid",
        "seq",
        "parent_seq",
        "parent_statement_sha256",
        "manifest",
        "parts",
        "incarnation",
        "created_at",
    }
)


@dataclass(frozen=True)
class Profile:
    """What separates the two products' checkpoints; the envelope is shared."""

    name: str
    key_prefix: str
    part: bytes
    manifest: bytes
    commit: bytes
    objects: str

    def prefix(self, sid_hex, seq):
        """The object name prefix of attempt ``seq``."""
        return f"{self.objects}/{sid_hex}/{seq:012d}/"


AGENT = Profile(
    "agent",
    "cas1:",
    b"chutes-agent-state/v1/part",
    b"chutes-agent-state/v1/manifest",
    b"chutes-agent-state/v1/commit",
    "v1",
)
WORKSPACE = Profile(
    "workspace",
    "cws1:",
    b"chutes-workspace/v1/part",
    b"chutes-workspace/v1/manifest",
    b"chutes-workspace/v1/commit",
    "w1",
)
PROFILES = {profile.name: profile for profile in (AGENT, WORKSPACE)}


class StateFailure(Exception):
    """A fixed, credential-free reason code, safe to print and report."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class RestoreFailed(StateFailure):
    """A refused restore; ``reason`` is one of the fixed restore codes."""


class Transport(StateFailure):
    """The website or Cloud Storage could not be reached, or answered oddly."""

    def __init__(self, reason="transport"):
        super().__init__(reason)


class Rejected(Transport):
    """Cloud Storage refused an upload (412 or 400): begin a new attempt."""


# --- Keys and encodings ------------------------------------------------------


def b64url(data):
    return base64.urlsafe_b64encode(data).decode()


def unb64url(text):
    if not isinstance(text, str) or not text.isascii():
        raise ValueError("not base64url")
    stripped = text.rstrip("=")
    if len(text) - len(stripped) > 2 or any(
        not (character.isalnum() or character in "-_") for character in stripped
    ):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
    if b64url(raw).rstrip("=") != stripped:
        raise ValueError("not canonical base64url")
    return raw


def key_value(profile, key):
    """The canonical key value of 32 raw bytes (padded base64url)."""
    return profile.key_prefix + b64url(key)


def parse_key(profile, value):
    """The 32-byte key of a canonical value of ``profile``; raises key_invalid."""
    if not isinstance(value, str) or not value.startswith(profile.key_prefix):
        raise StateFailure("key_invalid")
    text = value[len(profile.key_prefix) :]
    if len(text) not in (43, 44) or (len(text) == 44 and text[-1] != "="):
        raise StateFailure("key_invalid")
    try:
        raw = unb64url(text)
    except ValueError:
        raise StateFailure("key_invalid") from None
    if len(raw) != 32:
        raise StateFailure("key_invalid")
    return raw


def jcs(value):
    """RFC 8785 canonical JSON for the shapes used here.

    Only ASCII keys, integers within I-JSON's exact range, strings, booleans,
    null, lists and objects occur; for those Python's sorted, compact,
    non-ASCII-preserving encoding is exactly JCS. Anything else is refused.
    """

    def check(item):
        if item is None or isinstance(item, (bool, str)):
            return
        if isinstance(item, int):
            if abs(item) > 2**53:
                raise ValueError("integer outside I-JSON")
        elif isinstance(item, list):
            for element in item:
                check(element)
        elif isinstance(item, dict):
            for key, element in item.items():
                if not isinstance(key, str) or not key.isascii():
                    raise ValueError("object keys are ASCII text")
                check(element)
        else:
            raise ValueError("unsupported JSON value")

    check(value)
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def _info(label, sid, seq):
    return label + b"\x00" + sid + seq.to_bytes(8, "big")


def _hkdf(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def attempt_keys(profile, key, salt, sid, seq):
    """(K_part, K_man) of one attempt; HKDF info separates the two."""
    return (
        _hkdf(key, salt, _info(profile.part, sid, seq)),
        _hkdf(key, salt, _info(profile.manifest, sid, seq)),
    )


def signing_key(profile, key):
    return Ed25519PrivateKey.from_private_bytes(_hkdf(key, None, profile.commit))


def verify_key(profile, key):
    """The raw Ed25519 public key the escrow returns and the website pins."""
    return (
        signing_key(profile, key)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def nonce(index, counter, last):
    return index.to_bytes(4, "big") + counter.to_bytes(7, "big") + bytes([last])


def part_aad(profile, sid, seq, index):
    return _info(profile.part, sid, seq) + index.to_bytes(4, "big")


class Sealer:
    """AES-256-GCM under one key (one place to enumerate every nonce used)."""

    def __init__(self, key):
        self.aead = AESGCM(key)

    def seal(self, nonce_bytes, data, aad):
        return self.aead.encrypt(nonce_bytes, data, aad)

    def open(self, nonce_bytes, data, aad):
        return self.aead.decrypt(nonce_bytes, data, aad)


def framing(plaintext):
    """The exact ciphertext length of a part holding ``plaintext`` bytes."""
    full, rest = divmod(plaintext, RECORD_BYTES)
    return full * RECORD_CIPHER + (rest + TAG_BYTES if rest else 0)


def record_sizes(size):
    """Each record's ciphertext length in a part of ``size`` bytes, or None."""
    full, last = divmod(size, RECORD_CIPHER)
    if last == 0:
        valid = 1 <= full <= PART_RECORDS
        return [RECORD_CIPHER] * full if valid else None
    if last <= TAG_BYTES or full >= PART_RECORDS:
        return None
    return [RECORD_CIPHER] * full + [last]


def header(sid, seq, salt, parent):
    parent_seq, parent_sha = parent or (0, None)
    return (
        MAGIC
        + bytes([VERSION])
        + sid
        + seq.to_bytes(8, "big")
        + salt
        + parent_seq.to_bytes(8, "big")
        + (bytes.fromhex(parent_sha) if parent_sha else bytes(32))
    )


def seal_manifest(k_man, head_bytes, body):
    return head_bytes + Sealer(k_man).seal(bytes(12), jcs(body), head_bytes)


def open_manifest(profile, key, m, sid, seq, parent):
    """The authenticated manifest body and the attempt's K_part; RestoreFailed."""
    if len(m) < HEADER_BYTES + TAG_BYTES:
        raise RestoreFailed("format_invalid")
    head_bytes = m[:HEADER_BYTES]
    parent_seq, parent_sha = parent
    if not (
        head_bytes[:4] == MAGIC
        and head_bytes[4] == VERSION
        and head_bytes[5:21] == sid
        and int.from_bytes(head_bytes[21:29], "big") == seq
        and int.from_bytes(head_bytes[61:69], "big") == (parent_seq or 0)
        and head_bytes[69:101]
        == (bytes.fromhex(parent_sha) if parent_sha else bytes(32))
    ):
        raise RestoreFailed("format_invalid")
    k_part, k_man = attempt_keys(profile, key, head_bytes[29:61], sid, seq)
    try:
        body = json.loads(Sealer(k_man).open(bytes(12), m[HEADER_BYTES:], head_bytes))
    except InvalidTag:
        raise RestoreFailed("authentication_failed") from None
    except ValueError:
        raise RestoreFailed("format_invalid") from None
    if not isinstance(body, dict):
        raise RestoreFailed("format_invalid")
    return body, k_part


def sign_statement(profile, key, statement):
    message = profile.commit + b"\x00" + jcs(statement)
    signature = signing_key(profile, key).sign(message)
    return jcs({"statement": statement, "signature": b64url(signature)})


def open_statement(profile, public, data):
    """The verified statement of a ``c`` object; raises RestoreFailed."""
    try:
        value = json.loads(data)
        statement, signature = value["statement"], unb64url(value["signature"])
        if set(value) != {"statement", "signature"} or jcs(value) != data:
            raise ValueError("not canonical")
        message = profile.commit + b"\x00" + jcs(statement)
    except (ValueError, KeyError, TypeError):
        raise RestoreFailed("format_invalid") from None
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        raise RestoreFailed("authentication_failed") from None
    if not isinstance(statement, dict) or set(statement) != STATEMENT_KEYS:
        raise RestoreFailed("format_invalid")
    return statement


# --- The plaintext stream ----------------------------------------------------


class Encoder:
    """Tar bytes in; zlib, then STREAM records, then exactly ``count`` parts out.

    ``emit(index, data)`` uploads one finished part and returns its generation. The website
    commits only a statement naming every part declared at ``begin``, so all ``count`` parts are
    always written: the stream's last ``count`` bytes stay unsealed until ``close``, which gives
    every part still to come at least one. A record is sealed only once more plaintext follows it.
    """

    def __init__(self, profile, k_part, sid, seq, records, count, emit, check=None):
        self.profile = profile
        self.sealer, self.sid, self.seq = Sealer(k_part), sid, seq
        self.records, self.count = records, count
        self.emit, self.check = emit, check
        self.compressor = zlib.compressobj(6)
        self.pending, self.part = bytearray(), bytearray()
        self.index = self.counter = self.part_plain = 0
        self.tar, self.tar_bytes, self.parts = hashlib.sha256(), 0, []

    def write(self, data):
        if self.check is not None:
            self.check()
        self.tar.update(data)
        self.tar_bytes += len(data)
        self._feed(self.compressor.compress(data))
        return len(data)

    def _feed(self, data):
        self.pending += data
        while len(self.pending) > RECORD_BYTES + self.count:
            record = bytes(self.pending[:RECORD_BYTES])
            del self.pending[:RECORD_BYTES]
            self._seal(record, final=False)

    def _seal(self, plain, final):
        last = final or self.counter == self.records - 1
        self.part += self.sealer.seal(
            nonce(self.index, self.counter, last),
            plain,
            part_aad(self.profile, self.sid, self.seq, self.index),
        )
        self.part_plain += len(plain)
        self.counter += 1
        if last:
            data, self.part = self.part, bytearray()
            generation = self.emit(self.index, data)
            self.parts.append(
                {
                    "index": self.index,
                    "plaintext_bytes": self.part_plain,
                    "ciphertext_bytes": len(data),
                    "ciphertext_sha256": hashlib.sha256(data).hexdigest(),
                    "generation": generation,
                }
            )
            self.index += 1
            self.counter = self.part_plain = 0

    def close(self):
        """Seal the rest across the declared parts still to be written."""
        self._feed(self.compressor.flush())
        data, self.pending = bytes(self.pending), bytearray()
        later = self.count - self.index  # parts to write, the open one included
        if later < 1:
            raise Transport("declared_size_exceeded")
        if len(data) < later:
            # The saved paths shrank far below their bound since the walk.
            raise StateFailure("declared_parts_unfilled")
        offset = 0
        while later:
            later -= 1
            # Fill this part, keeping one byte for each part after it.
            room = (self.records - self.counter) * RECORD_BYTES
            end = offset + min(room, len(data) - offset - later)
            for start in range(offset, end, RECORD_BYTES):
                stop = min(start + RECORD_BYTES, end)
                self._seal(data[start:stop], final=stop == end)
            offset = end
        if offset != len(data):
            raise Transport("declared_size_exceeded")


class Decoder:
    """Authenticated plaintext records in; the tar stream out (file-like).

    Each step inflates at most DECODE_BYTES, so a highly compressible record
    never expands in memory at once.
    """

    def __init__(self, records, limit):
        self.records, self.limit = records, limit
        self.decompressor = zlib.decompressobj()
        self.buffer, self.done, self.tail = bytearray(), False, b""
        self.tar, self.tar_bytes = hashlib.sha256(), 0

    def _more(self):
        chunk, self.tail = (self.tail, b"") if self.tail else (None, b"")
        if chunk is None:
            chunk = next(self.records, None)
        if chunk is None:
            out = self.decompressor.flush()
            self.done = True
            if not self.decompressor.eof:
                raise RestoreFailed("format_invalid")
        else:
            if self.decompressor.eof:
                raise RestoreFailed("format_invalid")
            try:
                out = self.decompressor.decompress(chunk, DECODE_BYTES)
            except zlib.error:
                raise RestoreFailed("format_invalid") from None
            self.tail = self.decompressor.unconsumed_tail
            if self.decompressor.unused_data:
                raise RestoreFailed("format_invalid")
        self.tar.update(out)
        self.tar_bytes += len(out)
        if self.tar_bytes > self.limit:
            raise RestoreFailed("format_invalid")
        self.buffer += out

    def read(self, size=-1):
        while not self.done and (size < 0 or len(self.buffer) < size):
            self._more()
        if size < 0:
            size = len(self.buffer)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def drain(self):
        while not self.done:
            self._more()
            self.buffer.clear()
        self.buffer.clear()


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        try:
            chunk = stream.read(min(size - len(data), 1024 * 1024))
        except (OSError, ValueError):
            raise Transport() from None
        if not chunk:
            raise RestoreFailed("digest_mismatch")
        data += chunk
    return bytes(data)


def part_records(profile, stream, index, size, sealer, sid, seq, digest):
    """Decrypt one part's records in order; the digest covers its ciphertext."""
    sizes = record_sizes(size)
    if sizes is None:
        raise RestoreFailed("format_invalid")
    aad = part_aad(profile, sid, seq, index)
    for counter, length in enumerate(sizes):
        data = read_exact(stream, length)
        digest.update(data)
        try:
            yield sealer.open(nonce(index, counter, counter == len(sizes) - 1), data, aad)
        except InvalidTag:
            raise RestoreFailed("authentication_failed") from None
    try:
        extra = stream.read(1)
    except (OSError, ValueError):
        raise Transport() from None
    if extra:
        raise RestoreFailed("digest_mismatch")


# --- Self-test ---------------------------------------------------------------

# Published known answers: McGrew-Viega GCM test cases 14 and 16 (AES-256),
# RFC 5869 A.1 and A.3 (HKDF-SHA256, A.3 without salt), RFC 8032 §7.1 tests 1
# and 2 (Ed25519). The agent runtime checks the same set.
_GCM = (
    (
        "00" * 32,
        "00" * 12,
        "00" * 16,
        "",
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
    ),
    (
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ),
)
_HKDF = (
    (
        "0b" * 22,
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865",
    ),
    (
        "0b" * 22,
        None,
        "",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8",
    ),
)
_ED25519 = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
)

# The agent profile's full-format vector; also
# tests/fixtures/agent_state_format_vector.json.
AGENT_VECTOR = {
    "k_state": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "salt": "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "sid": "00112233445566778899aabbccddeeff",
    "seq": 1,
    "m_generation": 1792000000000001,
    "p_generation": 1792000000000002,
    "plaintext": (
        "eJzt1t1KwzAcBfDc6MWeIux+XZq0DfgKu/ENJNZoa7MmNCmK4rvbuouxiRakHwzP"
        "7yaUFHLg3xNa6Gav/eZe5VXrorfSkfGxTsZYv8YyPVkPeEbilGdCJv0TYbGQXBDK"
        "JsjyTeuDarooedEG7X9+b2j/Qt3urq6XzgDLebFN5Z3K9Xa6M/pSy9/63+2d9p8n"
        "iSQ0nS7S0T/v/3H+hTbGRuE1jH7G4P0vzuefCJbh/p/D19TpY2P3VNG80HnlbFmH"
        "1dK5YB7R4bveqCddh23XhaCjZ2/rMc8Y/v+TZ/1PY8HR/zm8r5VzptQPd75QPM3W"
        "N3VrzMfSsQAAAAAAAAAAAAAAAADgDz4BSyZzAA=="
    ),
    "body": {
        "tar_sha256": (
            "2a560ddd9ad8c5f2d8a8e02f86f5707fd96b5b7cbfdeae815142635a21f23703"
        ),
        "tar_bytes": 10240,
        "restore_space_bytes": 268435502,
        "hermes_zip": {
            "bytes": 22,
            "members": 0,
            "members_sha256": (
                "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
            ),
        },
        "workspace": {"files": 1, "bytes": 24, "special": 0},
        "incarnation": 1,
        "created_at": 1792000000,
    },
    "members": [
        "hermes-backup.zip",
        "workspace",
        "workspace/hello.txt",
        ".chutes-agent/state.json",
    ],
    "verify_key": "bc5e3d0a94770a0c240069e9883b64f771b3e17fdc2601a1f053e673c4f2c882",
    "part": (
        "hPqMncwS5K2bE+hLCUo86zNojVflrkKftV80DzFLTja8y+g1+43V853p6G1eNgCV"
        "HFxx7XZmHtM9oPj3RfiUHPKFINTRAyNbMZovjW52yZuvV4Qy+S2yzSqwwnQ0ITAd"
        "4OQD1glXnUDGXd15zNBx10T9FZ+WDWeaGGzflSoISOCVYinq3/Y0+l+fET8b2fck"
        "IXhYxNbPBSRawkiWwLUg6wZL5z0kKoKnyVgefbU6bmknoy+T90PoE3ZOicepoHn3"
        "65XG9ClJxKewAl/Q0CIPJhkjqFt2t12PCHrtsoesLYywnM4FmvQP1P6pcmPtQryK"
        "r9pPeB0sT9jCaD2MOAWN5dl/tF2IIxUXhxJVhlOWBr8KcOf5OIKmFs4H3Bs="
    ),
    "m": (
        "Q0FTMQEAESIzRFVmd4iZqrvM3e7/AAAAAAAAAAEgISIjJCUmJygpKissLS4vMDEy"
        "MzQ1Njc4OTo7PD0+PwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAADMdmGotBNi5qKb5x9L9EtBb0ZWzydwmLUQD3D/KMVUGUrswMQ0omAxbt/J"
        "lR9Yc3Md1NVQJrdST8nbw40WcbD+cIJoYjpQzEUaogAOr0MW1shXX5QqZP85Hrv/"
        "jmhF9mxj9GYvIj+gNWyAZObpbOrREv4LgOKJAMVIjFld+jfSdM2bp8bmXjqqc7Cy"
        "Wpp5XjLgreX1r+uxhVYwdjDVT/YsIc53jhRcTNdQZqrb3I7U2Ym+xY0dW74gKagk"
        "PZIyojMlRHniXN2qjU1+ABoTjS82xKiFeivdBDkOaEY7co5U/KuueoiyQw3YI7Pf"
        "eU5Fv/KKOUPaadmhHxGs19779xrMM3/fRwirSAyIRo5/BJZ07VFeJHVwzttChM+g"
        "lGiSPZhR5HEw1E/XBH9IEzILCd5rZE9DvKCsGdfU7spykibxvPownWDCnCpCWwao"
        "VHRQgPZK9dJ4zbvPXxLPbwMRICXEp8yAPvJDlpogBkVxnU3EY50H49CC7tP/mWVo"
        "ijNQaZ4AuXILM9tE1OnLjeQ8atxBVMeR5cw3Q+viLAlyWsusxSs0N2HCtB8OF+y1"
        "+DH+MobSHzECnUFw+OQstEusVKz+9AqaOF7Hhhtj/flyY05T7fUcxscToDt1hUZl"
        "frUAC069CaqMTxUUYUfVoF0QIhwmVgkz8rakvKkf4wzD0Jc="
    ),
    "c": (
        "eyJzaWduYXR1cmUiOiJtaGxSQnFzcGpIRUdTa3FidmFkbkp0dEZmMDBKaE9sX1dp"
        "bW9hR2plNHQ2YXVqd3lZeHFNTXZrUFgzRmFOZlQzU2Y0M2xfdWRkd1NBOWlkM3Nk"
        "UENCQT09Iiwic3RhdGVtZW50Ijp7ImNyZWF0ZWRfYXQiOjE3OTIwMDAwMDAsImlu"
        "Y2FybmF0aW9uIjoxLCJtYW5pZmVzdCI6eyJieXRlcyI6NjExLCJnZW5lcmF0aW9u"
        "IjoxNzkyMDAwMDAwMDAwMDAxLCJzaGEyNTYiOiJlOTM4YmM3NDI5MzNkNDFjYzY5"
        "MzgyNGRiZjFkM2QyZDZjNWI2YmRkZWQxMjdjYTliZGM2NWUwY2I5OWU3M2YzIn0s"
        "InBhcmVudF9zZXEiOm51bGwsInBhcmVudF9zdGF0ZW1lbnRfc2hhMjU2IjpudWxs"
        "LCJwYXJ0cyI6W3siYnl0ZXMiOjI4NCwiZ2VuZXJhdGlvbiI6MTc5MjAwMDAwMDAw"
        "MDAwMiwiaW5kZXgiOjAsInNoYTI1NiI6ImRmNDJiYzU4OWQ0NmQ4MTFhZWExYmI3"
        "Zjc2OThhYzIwZGFiZDFjOTFjYTI0MmM1OWQ2OTM4ZGFiZGM1ZjZiMWYifV0sInNl"
        "cSI6MSwic2lkIjoiMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYiLCJ2"
        "IjoxfX0="
    ),
    "statement_sha256": (
        "98ca574be306a9d433e67a3c50a9909c9cc30c5d6ffd0bca7962049d4ad6b6de"
    ),
}

# The workspace profile's full-format vector; also
# tests/fixtures/workspace_format_vector.json, which the website checks too.
WORKSPACE_VECTOR = {
    "key_hex": "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "salt": "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "sid": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "seq": 1,
    "m_generation": 1792000000000101,
    "p_generation": 1792000000000102,
    "plaintext": (
        "eJzt1V2OwiAUBeA+uwo2MBZaKOvBkRkbK20A47h7kTQ20Uz8SamT6fleaPpyCYd7"
        "ObR26zr1qfMsGRpISuNKb9f4zURRlZL3/6WsREZEui0N9s4rG0pOUesPOlzyXyuv"
        "0lyCmL8Qj+fPqGQU+U9hyH+jm6Zd+h8/eo1zqBXnv+fPi6v8WfjOyCSZzDz/mDr5"
        "su2OKNJp62rntfHkci8W794hpDT0f6O8duM3f9bPfymfmP8lFaH/i3QjaTDz/r96"
        "/+OJf6hvVZvxzv3u/L/JX/IqvP9sisdp5vk3tdm6vDv6TWtS1Xih/0vBQv/ne2fz"
        "VW36/ZUpNjfz/AEAAAAAAAAAAAAAAOB/OQHVHpBb"
    ),
    "body": {
        "tar_sha256": "dd8ca32c3ed4cf0db0706276cc260978c0f889563cc1f96b98a4ce166f236df5",
        "tar_bytes": 10240,
        "restore_space_bytes": 34,
        "workspace": {
            "files": 1,
            "bytes": 34,
            "special": 0,
        },
        "incarnation": 1,
        "created_at": 1792000000,
    },
    "members": [
        "workspace",
        "workspace/data",
        "workspace/hello.txt",
        "workspace/latest",
        "workspace/data/hello-again.txt",
        "links/python",
    ],
    "verify_key": "de5d104628628d9e63cbf79835a7e7e8fa001c7514de241f3e876940e439af9a",
    "part": (
        "KWCJRYHlP99MPPzjx9qWnjZpliK50H3ssXTSMcuwRNGAwGsh6sXIyc0AAyYNUWFv"
        "ccEAoD5GGV8JLxGnj2CNJ2Y46m6w4fdyTYAvoghFuG1Dk6A7jkXxUveNoHjBmnr0"
        "yUFcudAgFpCRfilJ0TLO52+OdoQX34NtBDzowjJwZ63ZIiPgOx1k2OXzjnYNQa7c"
        "uBJVvoarClL/RnpaE0vHJUcuJzzVd4P6B8aJsKdwIC1uN+qXl8SwRfiF420UkFeX"
        "OQROJIqwHBAzGxVg+8PnfWX8g7JK0WmoJQXXAh15V4hVsZE97LX+nycsc2py3hHO"
        "YJv0EvkEZ38AFhNxWB1ZcJzm8b9134SG5qTmMc6DzJhc7ZionfK36cpGwMXBrg=="
    ),
    "m": (
        "Q0FTMQEPHi08S1ppeIeWpbTD0uHwAAAAAAAAAAHAwcLDxMXGx8jJysvMzc7P0NHS"
        "09TV1tfY2drb3N3e3wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAADrm/E8RDQ+3YAFvaF872EDZoQj+BiZtN+frB2L7tunRi3ebkvAtVPhluiN"
        "Z9oHDCH3rUdBDBuA9qlGmRlhapwma5WHXfAljzVZhuiUIxmTTqqUSdK5eAyqKXZJ"
        "wjgmjN8Gx3yaK/vmlcV7OeiPKkL527F/ddvsSmtaJmOme2mnC+kBt+MpNkAikRas"
        "RBTOgCwTUUQu7KWLk7jzWl78Q+xmVRKSW30f059c/doNouTvuJJHgOnjyetKwLvn"
        "gwlW2jsKUlM7xizdylGAwRmZRfilpmaqh9Eo0XVaApS0n2/FRQhwSoxespM1DUfL"
        "uGryDH4SnxelRxLsxvJwOnFHnghb+eJ2ap8G+nZjUW4OFDxMuqm/OUKhr62VSjYp"
        "v49BrwsIMH+s7nf2QfxXRbKOVbIILYNkFdI6nYW8W9k9vtnEPlLpb3S0J+xxVmkJ"
        "KcB0vqvjotZwLEyJvG3zv/iviKHkPN/fEJ7wl/STx5jSTZDkbdd//g24ToP1aZZm"
        "4v8="
    ),
    "c": (
        "eyJzaWduYXR1cmUiOiIwRjhPRGkxeDNERkh1aVVKWm5nTVYyWkpGZW95Q21fZHZj"
        "dWJncTVVTVJ4cTdLMWZxNVB4MHN5RjRMM1dQYjRjRDdqX2JDSHBHQjQ3X0JuUGZ4"
        "MTRCUT09Iiwic3RhdGVtZW50Ijp7ImNyZWF0ZWRfYXQiOjE3OTIwMDAwMDAsImlu"
        "Y2FybmF0aW9uIjoxLCJtYW5pZmVzdCI6eyJieXRlcyI6NDgyLCJnZW5lcmF0aW9u"
        "IjoxNzkyMDAwMDAwMDAwMTAxLCJzaGEyNTYiOiI0ODllNGI2ZjBiOTA2OGJlY2Y0"
        "ZmZjNzk2NTU3NThmNzVkMzEzOGNhMjYxODU0Y2I5YWIyZDUwMTFmNDEzNmVjIn0s"
        "InBhcmVudF9zZXEiOm51bGwsInBhcmVudF9zdGF0ZW1lbnRfc2hhMjU2IjpudWxs"
        "LCJwYXJ0cyI6W3siYnl0ZXMiOjI4NiwiZ2VuZXJhdGlvbiI6MTc5MjAwMDAwMDAw"
        "MDEwMiwiaW5kZXgiOjAsInNoYTI1NiI6IjZhNDI1ODBmZjcwMTA5NmI5MzQ2YWQ0"
        "ODgwODVkMjkwNmJlYjlhZmMxMjdjMzY0NDcwMzA4ODcyODE0ZjI0MDkifV0sInNl"
        "cSI6MSwic2lkIjoiMGYxZTJkM2M0YjVhNjk3ODg3OTZhNWI0YzNkMmUxZjAiLCJ2"
        "IjoxfX0="
    ),
    "statement_sha256": "4ff0d642c8f65c9edec92527ef0b5bb98c3cbfbfdff7aeb41bd6b0c28dd03350",
}


def _known_answers():
    h = bytes.fromhex
    for key, nonce_hex, plain, aad, sealed in _GCM:
        if AESGCM(h(key)).encrypt(h(nonce_hex), h(plain), h(aad) or None) != h(sealed):
            return False
    for ikm, salt, info, okm in _HKDF:
        derived = HKDF(hashes.SHA256(), 42, salt and h(salt), h(info)).derive(h(ikm))
        if derived != h(okm):
            return False
    for seed, public, message, signature in _ED25519:
        key = Ed25519PrivateKey.from_private_bytes(h(seed))
        raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if raw != h(public) or key.sign(h(message)) != h(signature):
            return False
    return True


def _vector_key(vector):
    return bytes.fromhex(vector["k_state"] if "k_state" in vector else vector["key_hex"])


def encode_vector(profile, vector):
    """Encode the vector's compressed tar exactly as a checkpoint would."""
    h = bytes.fromhex
    key, salt, sid = _vector_key(vector), h(vector["salt"]), h(vector["sid"])
    seq, plain = vector["seq"], base64.b64decode(vector["plaintext"])
    k_part, k_man = attempt_keys(profile, key, salt, sid, seq)
    sealer, aad, part = Sealer(k_part), part_aad(profile, sid, seq, 0), bytearray()
    chunks = [plain[i : i + RECORD_BYTES] for i in range(0, len(plain), RECORD_BYTES)]
    for counter, chunk in enumerate(chunks):
        part += sealer.seal(nonce(0, counter, counter == len(chunks) - 1), chunk, aad)
    body = dict(vector["body"])
    body["parts"] = [
        {
            "index": 0,
            "plaintext_bytes": len(plain),
            "ciphertext_bytes": len(part),
            "ciphertext_sha256": hashlib.sha256(part).hexdigest(),
        }
    ]
    manifest = seal_manifest(k_man, header(sid, seq, salt, None), body)
    statement = {
        "v": 1,
        "sid": sid.hex(),
        "seq": seq,
        "parent_seq": None,
        "parent_statement_sha256": None,
        "manifest": {
            "sha256": hashlib.sha256(manifest).hexdigest(),
            "bytes": len(manifest),
            "generation": vector["m_generation"],
        },
        "parts": [
            {
                "index": 0,
                "sha256": hashlib.sha256(part).hexdigest(),
                "bytes": len(part),
                "generation": vector["p_generation"],
            }
        ],
        "incarnation": body["incarnation"],
        "created_at": body["created_at"],
    }
    return bytes(part), manifest, sign_statement(profile, key, statement)


def decode_vector(profile, vector):
    """Decode the vector's published objects to the tar's member names."""
    h = bytes.fromhex
    key, sid, seq = _vector_key(vector), h(vector["sid"]), vector["seq"]
    part, m, c = (base64.b64decode(vector[name]) for name in ("part", "m", "c"))
    statement = open_statement(profile, verify_key(profile, key), c)
    if statement["manifest"]["sha256"] != hashlib.sha256(m).hexdigest():
        return None
    body, k_part = open_manifest(profile, key, m, sid, seq, (None, None))
    digest = hashlib.sha256()
    records = part_records(profile, io.BytesIO(part), 0, len(part), Sealer(k_part), sid, seq, digest)
    decoder = Decoder(records, body["tar_bytes"])
    with tarfile.open(fileobj=decoder, mode="r|") as archive:
        names = [member.name for member in archive]
    decoder.drain()
    if (
        decoder.tar.hexdigest() != body["tar_sha256"]
        or digest.hexdigest() != statement["parts"][0]["sha256"]
    ):
        return None
    return names


def _vector_holds(profile, vector):
    part, m, c = encode_vector(profile, vector)
    published = tuple(base64.b64decode(vector[name]) for name in ("part", "m", "c"))
    return (
        verify_key(profile, _vector_key(vector)).hex() == vector["verify_key"]
        and (part, m, c) == published
        and hashlib.sha256(c).hexdigest() == vector["statement_sha256"]
        and decode_vector(profile, vector) == vector["members"]
    )


def selftest():
    """In-process known answers and both profiles' full-format vectors.

    Runs under this interpreter's own ``cryptography``, before any restore.
    """
    version = str(getattr(cryptography, "__version__", "unknown"))[:32]
    result = {"passed": False, "cryptography": version}
    try:
        result["passed"] = bool(
            _known_answers()
            and _vector_holds(AGENT, AGENT_VECTOR)
            and _vector_holds(WORKSPACE, WORKSPACE_VECTOR)
        )
    except Exception:  # Any failure is a failed self-test, never a crash.
        result["passed"] = False
    return result
