"""Customer images: the owner-key AEAD stream exactly as specified (truncation, reorder, wrong key,
a flipped last flag, trailing data, over-length, the header digest before any write), the root
selection and checks on a real ext4 disk (e2fsprogs), the shrink, and the upload through the
presigned multipart protocol (a fake API)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from chutes.entrypoint import owner_vm_image as img
from chutes.entrypoint import owner_vm_state as st

KEY = b"k" * 32
MIB = 1024 * 1024


def _records(stream: bytes):
    """Split a stream into its header record and chunk records (test helper)."""
    (length,) = struct.unpack(">I", stream[:4])
    header = stream[: 4 + length]
    position, records = 4 + length, []
    while position < len(stream):
        flag, size = struct.unpack(">BI", stream[position : position + 5])
        records.append(stream[position : position + 5 + size])
        position += 5 + size
    return header, records


@pytest.fixture
def sealed(tmp_path):
    source = tmp_path / "root.ext4"
    source.write_bytes(os.urandom(9 * MIB + 123))
    result = img.encrypt_file(source, tmp_path / "image.stream", KEY, "ubuntu-26.04")
    return source, (tmp_path / "image.stream").read_bytes(), result


def decrypt(stream: bytes, key=KEY, *, expected=None, limit=10**12):
    out = bytearray()
    header = img.decrypt_stream(io.BytesIO(stream), key, expected_header_sha256=expected,
                                max_plaintext_bytes=limit, write=out.extend)
    return header, bytes(out)


def refused(code, *args, **kwargs):
    with pytest.raises(img.ImageRefusal) as caught:
        decrypt(*args, **kwargs)
    assert caught.value.code == code, caught.value


def test_the_stream_round_trips_with_derived_nonces_and_a_bound_header(sealed):
    source, stream, result = sealed
    header, plain = decrypt(stream, expected=result["header_sha256"])
    assert plain == source.read_bytes()
    assert header["chunk_bytes"] == 4194304 and len(bytes.fromhex(header["nonce_prefix"])) == 8
    assert header == result["header"]
    assert result["header_sha256"] == hashlib.sha256(st.canonical(header)).hexdigest()
    assert result["ciphertext_sha256"] == hashlib.sha256(stream).hexdigest()
    _, records = _records(stream)
    assert [record[0] for record in records] == [0, 0, 1]
    # No nonce is in the stream: each record is flag, length and ciphertext only.
    assert all(len(record) == 5 + struct.unpack(">I", record[1:5])[0] for record in records)


def test_a_truncated_stream_is_refused(sealed):
    _, stream, result = sealed
    header, records = _records(stream)
    refused("image_truncated", header + records[0] + records[1], expected=result["header_sha256"])
    refused("image_truncated", stream[:-7], expected=result["header_sha256"])


def test_reordered_chunks_are_refused(sealed):
    _, stream, result = sealed
    header, records = _records(stream)
    refused("image_chunk_invalid", header + records[1] + records[0] + records[2],
            expected=result["header_sha256"])


def test_a_wrong_key_is_refused(sealed):
    _, stream, result = sealed
    refused("image_chunk_invalid", stream, b"x" * 32, expected=result["header_sha256"])


def test_a_flipped_last_flag_is_refused(sealed):
    _, stream, result = sealed
    header, records = _records(stream)
    early_last = bytes([1]) + records[1][1:]
    refused("image_chunk_invalid", header + records[0] + early_last, expected=result["header_sha256"])
    never_last = bytes([0]) + records[2][1:]
    refused("image_chunk_invalid", header + records[0] + records[1] + never_last,
            expected=result["header_sha256"])


def test_data_after_the_last_chunk_is_refused(sealed):
    _, stream, result = sealed
    header, records = _records(stream)
    refused("image_trailing_data", stream + records[2], expected=result["header_sha256"])
    refused("image_trailing_data", stream + b"\0", expected=result["header_sha256"])


def test_the_header_must_hash_to_the_keys_message_value_before_any_write(sealed):
    _, stream, result = sealed
    writes = []
    with pytest.raises(img.ImageRefusal) as caught:
        img.decrypt_stream(io.BytesIO(stream), KEY, expected_header_sha256="0" * 64,
                           max_plaintext_bytes=10**12, write=writes.append)
    assert caught.value.code == "image_header_mismatch" and writes == []


def test_a_stream_longer_than_plaintext_bytes_is_refused(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    prefix = b"\1" * 8
    header = img.make_header(5 * MIB, "0" * 64, prefix, "ubuntu-26.04")
    raw = st.canonical(header)
    digest = hashlib.sha256(raw).digest()
    records = b""
    for index, last in ((0, False), (1, True)):
        aad = digest + struct.pack(">QB", index, int(last))
        ciphertext = AESGCM(KEY).encrypt(prefix + struct.pack(">I", index), b"z" * (4 * MIB), aad)
        records += struct.pack(">BI", int(last), len(ciphertext)) + ciphertext
    stream = struct.pack(">I", len(raw)) + raw + records
    refused("image_too_long", stream, expected=hashlib.sha256(raw).hexdigest())


def test_a_wrong_plaintext_digest_is_refused_at_the_end(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    prefix = b"\2" * 8
    header = img.make_header(10, "0" * 64, prefix, "debian-13")
    raw = st.canonical(header)
    digest = hashlib.sha256(raw).digest()
    ciphertext = AESGCM(KEY).encrypt(prefix + struct.pack(">I", 0), b"0123456789",
                                     digest + struct.pack(">QB", 0, 1))
    stream = struct.pack(">I", len(raw)) + raw + struct.pack(">BI", 1, len(ciphertext)) + ciphertext
    refused("image_digest_mismatch", stream, expected=hashlib.sha256(raw).hexdigest())


def test_an_image_larger_than_the_volume_is_refused(sealed):
    _, stream, result = sealed
    refused("image_too_large", stream, expected=result["header_sha256"], limit=1024)


# --- the root on a real disk (e2fsprogs) ----------------------------------------------------------

E2FS = all(shutil.which(tool) or os.path.exists(f"/usr/sbin/{tool}") for tool in ("mke2fs", "debugfs", "e2fsck", "resize2fs", "sfdisk"))
needs_e2fs = pytest.mark.skipif(not E2FS, reason="not run: e2fsprogs/sfdisk are not installed")


def _tool(name):
    return shutil.which(name) or f"/usr/sbin/{name}"


ELF_X86_64 = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, 0x3E) + b"\0" * 44
ELF_ARM64 = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, 0xB7) + b"\0" * 44


def _tree(root: Path, *, elf=ELF_X86_64, sshd=True, os_release='ID=ubuntu\nVERSION_ID="26.04"\n', logind=True,
          release_link=None, library_dir="usr/lib/systemd", library="libsystemd-shared-255.so"):
    """A root tree. ``release_link``: /etc/os-release is that symlink and the file is
    /usr/lib/os-release (Ubuntu's and Debian's layout); ``library_dir``: where
    libsystemd-shared lives (Debian and Ubuntu: usr/lib/x86_64-linux-gnu/systemd)."""
    (root / "etc").mkdir(parents=True)
    if release_link is None:
        (root / "etc" / "os-release").write_text(os_release)
    else:
        (root / "usr" / "lib").mkdir(parents=True)
        (root / "usr" / "lib" / "os-release").write_text(os_release)
        (root / "etc" / "os-release").symlink_to(release_link)
    systemd = root / "usr" / "lib" / "systemd"
    systemd.mkdir(parents=True)
    (systemd / "systemd").write_bytes(elf)
    (systemd / "systemd-networkd").write_bytes(elf)
    (root / library_dir).mkdir(parents=True, exist_ok=True)
    (root / library_dir / library).write_bytes(b"\0")
    if logind:
        (systemd / "systemd-logind").write_bytes(elf)
    (root / "usr" / "sbin").mkdir(parents=True)
    if sshd:
        (root / "usr" / "sbin" / "sshd").write_bytes(elf)
    (root / "var").mkdir()
    (root / "var" / "data").write_bytes(os.urandom(256 * 1024))
    return root


def _ext4(path: Path, tree: Path, size_mib=32):
    subprocess.run([_tool("mke2fs"), "-q", "-F", "-t", "ext4", "-d", str(tree), str(path), f"{size_mib}M"],
                   check=True, capture_output=True)


def _gpt(path: Path, filesystems):
    """A GPT disk with one partition per filesystem image, 1 MiB aligned."""
    sizes = [fs.stat().st_size for fs in filesystems]
    total = MIB + sum(sizes) + len(sizes) * MIB + MIB
    with open(path, "wb") as stream:
        stream.truncate(total)
    script = "label: gpt\n" + "".join(f"size={size // 512}\n" for size in sizes)
    subprocess.run([_tool("sfdisk"), "-q", str(path)], input=script.encode(), check=True, capture_output=True)
    for (start, _), fs in zip(img.partitions(path), filesystems):
        with open(path, "r+b") as out, open(fs, "rb") as source:
            out.seek(start)
            shutil.copyfileobj(source, out)


@needs_e2fs
def test_the_single_root_is_selected_and_a_separate_boot_is_ignored(tmp_path):
    root_fs, boot_fs = tmp_path / "root.ext4", tmp_path / "boot.ext4"
    _ext4(root_fs, _tree(tmp_path / "root"))
    boot = tmp_path / "boot"
    boot.mkdir()
    (boot / "vmlinuz").write_bytes(b"kernel")
    _ext4(boot_fs, boot, 8)
    disk = tmp_path / "disk.raw"
    _gpt(disk, [root_fs, boot_fs])
    work = tmp_path / "work"
    work.mkdir()
    chosen, info = img.select_root(disk, work)
    assert info["os"] == "ubuntu-26.04" and info["systemd"] == 255 and info["notes"] == []
    assert chosen.read_bytes() == root_fs.read_bytes()
    size = img.shrink(chosen)
    assert size == chosen.stat().st_size and size < root_fs.stat().st_size
    subprocess.run([_tool("e2fsck"), "-fn", str(chosen)], check=True, capture_output=True)


@needs_e2fs
def test_two_roots_are_refused(tmp_path):
    first, second = tmp_path / "a.ext4", tmp_path / "b.ext4"
    _ext4(first, _tree(tmp_path / "a"))
    _ext4(second, _tree(tmp_path / "b"))
    disk = tmp_path / "disk.raw"
    _gpt(disk, [first, second])
    (tmp_path / "work").mkdir()
    with pytest.raises(img.ImageRefusal) as caught:
        img.select_root(disk, tmp_path / "work")
    assert caught.value.code == "image_multiple_roots"


@needs_e2fs
@pytest.mark.parametrize(
    "options,code",
    [({"elf": ELF_ARM64}, "image_not_x86_64"), ({"sshd": False}, "image_no_sshd")],
)
def test_incompatible_roots_are_refused(tmp_path, options, code):
    fs = tmp_path / "root.ext4"
    _ext4(fs, _tree(tmp_path / "root", **options))
    with pytest.raises(img.ImageRefusal) as caught:
        img.check_root(fs)
    assert caught.value.code == code


@needs_e2fs
def test_an_untested_os_is_named_not_refused(tmp_path):
    fs = tmp_path / "root.ext4"
    _ext4(fs, _tree(tmp_path / "root", os_release="ID=fedora\nVERSION_ID=42\n"))
    info = img.check_root(fs)
    assert info["os"] == "fedora-42" and any("untested" in note for note in info["notes"])


# Ubuntu noble and Debian 13 cloud images: /etc/os-release -> ../usr/lib/os-release, merged /usr
# (/lib -> usr/lib) and libsystemd-shared in the multiarch directory, as fixture trees.
DISTRO_LAYOUTS = {
    "ubuntu-24.04": ('PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n'
                     "ID_LIKE=debian\nVERSION_CODENAME=noble\n", "libsystemd-shared-255.so", 255),
    "debian-13": ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\n'
                  "VERSION_CODENAME=trixie\nID=debian\n", "libsystemd-shared-257.so", 257),
}


@needs_e2fs
@pytest.mark.parametrize("label", sorted(DISTRO_LAYOUTS))
def test_debian_and_ubuntu_roots_are_named_through_the_os_release_link(tmp_path, label):
    release, library, version = DISTRO_LAYOUTS[label]
    tree = _tree(tmp_path / "root", os_release=release, release_link="../usr/lib/os-release",
                 library_dir="usr/lib/x86_64-linux-gnu/systemd", library=library)
    (tree / "lib").symlink_to("usr/lib")
    fs = tmp_path / "root.ext4"
    _ext4(fs, tree)
    assert img.fs_resolve(fs, "/etc/os-release") == "/etc/../usr/lib/os-release"
    info = img.check_root(fs)
    assert info == {"os": label, "systemd": version, "notes": []}


@needs_e2fs
def test_the_newest_libsystemd_shared_of_either_directory_counts(tmp_path):
    tree = _tree(tmp_path / "root", library_dir="usr/lib/x86_64-linux-gnu/systemd", library="libsystemd-shared-257.so")
    (tree / "usr" / "lib" / "systemd" / "libsystemd-shared-249.so").write_bytes(b"\0")
    fs = tmp_path / "root.ext4"
    _ext4(fs, tree)
    assert img.check_root(fs)["systemd"] == 257


def _linked_root(tmp_path, link, *, extra=None):
    tree = _tree(tmp_path / "root", os_release="ID=debian\nVERSION_ID=13\n", release_link=link)
    for path, target in (extra or {}).items():
        (tree / path).symlink_to(target)
    fs = tmp_path / "root.ext4"
    _ext4(fs, tree)
    return fs


@needs_e2fs
@pytest.mark.parametrize(
    "link",
    [
        "/usr/lib/os-release",  # absolute: the image's /
        "../../../../../../usr/lib/os-release",  # .. above the image's / stays at its /
        "../usr/lib/" + "./" * 40 + "os-release",  # a slow symlink (its target is in a data block)
        "os-release.d",  # a chain of links
    ],
    ids=["absolute", "above-the-root", "slow-symlink", "chain"],
)
def test_os_release_links_resolve_inside_the_image(tmp_path, link):
    fs = _linked_root(tmp_path, link, extra={"etc/os-release.d": "../usr/lib/os-release"})
    assert img.os_release(fs) == {"ID": "debian", "VERSION_ID": "13"}


@needs_e2fs
def test_an_os_release_link_never_reads_the_host(tmp_path):
    host = tmp_path / "host-os-release"
    host.write_text("ID=host\nVERSION_ID=1\n")
    # /etc/os-release names a host path that is absent in the image: os-release(5)'s fallback,
    # the image's own /usr/lib/os-release, is read, and the host file never is.
    fs = _linked_root(tmp_path, str(host))
    assert img.fs_resolve(fs, "/etc/os-release") is None
    assert img.os_release(fs) == {"ID": "debian", "VERSION_ID": "13"}


@needs_e2fs
@pytest.mark.parametrize(
    "link,extra",
    [
        ("loop-a", {"etc/loop-a": "loop-b", "etc/loop-b": "loop-a"}),  # a loop
        ("../usr/lib/os release", {}),  # a target a debugfs request cannot carry
        ("../usr/lib", {}),  # a directory
        ("a", {f"etc/{chr(97 + i)}": chr(98 + i) for i in range(9)} | {"etc/j": "../usr/lib/os-release"}),
    ],
    ids=["loop", "space", "directory", "too-deep"],
)
def test_an_unresolvable_os_release_link_falls_back_to_usr_lib(tmp_path, link, extra):
    fs = _linked_root(tmp_path, link, extra=extra)
    assert img.fs_resolve(fs, "/etc/os-release") is None
    assert img.os_release(fs) == {"ID": "debian", "VERSION_ID": "13"}


@needs_e2fs
def test_a_root_without_any_os_release_file_is_linux(tmp_path):
    tree = _tree(tmp_path / "root", release_link="../usr/lib/os-release")
    (tree / "usr" / "lib" / "os-release").unlink()
    fs = tmp_path / "root.ext4"
    _ext4(fs, tree)
    info = img.check_root(fs)
    assert info["os"] == "linux" and any("linux  is untested" in note for note in info["notes"])


# --- import and upload (the presigned protocol, a fake API) ----------------------------------------


@pytest.fixture
def disk(tmp_path, monkeypatch):
    """A one-root GPT disk; ``qemu-img`` is replaced by a copy; part PUTs are recorded."""
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    fs = tmp_path / "root.ext4"
    _ext4(fs, _tree(tmp_path / "root"))
    path = tmp_path / "disk.raw"
    _gpt(path, [fs])
    monkeypatch.setattr(img, "convert_to_raw", lambda source, destination: shutil.copyfile(source, destination))
    return path


def _puts(monkeypatch, store):
    from chutes.entrypoint import vm_upload

    async def upload_part(http, url, path, offset, count):
        assert url.startswith("https://objects.example/")
        store.uploaded[url] = Path(path).read_bytes()[offset : offset + count]
        return f'"etag-{len(store.uploaded)}"'

    monkeypatch.setattr(vm_upload, "upload_part", upload_part)


def _check_upload(store, record):
    ciphertext = b"".join(store.uploaded[url] for url in sorted(store.uploaded, key=lambda u: int(u.rsplit("=", 1)[1])))
    assert hashlib.sha256(ciphertext).hexdigest() == record["ciphertext_sha256"]
    _, plain = decrypt(ciphertext, st.unb64(record["image_key"], "k", 32), expected=record["header_sha256"])
    assert len(plain) == record["header"]["plaintext_bytes"]
    assert store.images[record["image_id"]]["state"] == "ready"


@needs_e2fs
def test_import_through_the_chutes_api_without_a_profile(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from owner_vm_support import FakeStore

    store = FakeStore()
    monkeypatch.setattr(vm, "_request_async", store.request)
    _puts(monkeypatch, store)
    record = img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path)
    image_id = record["image_id"]
    assert img.record_path(image_id).stat().st_mode & 0o777 == 0o600
    saved = img.load_record(image_id)
    assert saved["image_key"] == record["image_key"] and saved["header"]["os"] == "ubuntu-26.04"
    assert saved["store"] == "api" and saved["import_id"] == record["import_id"]
    created = store.calls[0]
    assert created[:2] == ("POST", "/vm-images")
    assert "image_key" not in json.dumps(created) and "import_id" not in created[2]  # the API has no import id
    assert created[2]["header_sha256"] == record["header_sha256"]
    _check_upload(store, record)
    assert not (img.images_dir() / f"{image_id}.upload.json").exists()
    source = img.source_for(image_id)
    img.check_api_record(source, store.images[image_id])
    with pytest.raises(img.ImageRefusal) as caught:
        img.check_api_record(source, {**source, "ciphertext_sha256": "0" * 64})
    assert caught.value.code == "image_digest_mismatch"


@needs_e2fs
def test_import_through_the_website_with_a_profile(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from chutes.entrypoint import website_auth as auth
    from owner_vm_support import FakeStore, pair
    from runtime_statement_support import fake_session

    async def no_api(*args, **kwargs):
        raise AssertionError("a website pairing never calls the Chutes API directly")

    store = FakeStore()
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(vm, "_request_async", no_api)
    monkeypatch.setattr(auth.requests, "Session", fake_session(store.broker))
    _puts(monkeypatch, store)
    record = img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path, profile="vms")
    operations = [op for op, _ in store.broker_calls]
    assert operations[:2] == ["register", "upload-session"] and operations[-2:] == ["complete", "get"]
    register = store.broker_calls[0][1]
    assert register["import_id"] == record["import_id"] == img.load_record(record["image_id"])["import_id"]
    assert set(register) == {"import_id", "name", "os", "plaintext_bytes", "plaintext_sha256",
                             "ciphertext_bytes", "ciphertext_sha256", "header_sha256"}
    assert "image_key" not in json.dumps(store.broker_calls)
    assert img.load_record(record["image_id"])["store"] == "website:vms"
    _check_upload(store, record)


@needs_e2fs
def test_an_import_waits_out_the_signing_limit_on_a_part_page_and_the_ready_read(tmp_path, monkeypatch, disk):
    """The API's image signing budget (429 ``vm_image_signing_rate_limited``, relayed by a website
    that names the code): a part page and the read of the ready image both sign, so both are
    waited out (Retry-After 1 s) and asked again; the import completes."""
    from chutes.entrypoint import vm
    from chutes.entrypoint import website_auth as auth
    from owner_vm_support import FakeStore, pair
    from runtime_statement_support import FakeResponse, fake_session

    async def no_api(*args, **kwargs):
        raise AssertionError("a website pairing never calls the Chutes API directly")

    store, refused = FakeStore(), []

    def answer(url, body):
        operation = url.rsplit("/", 1)[1]
        if operation in ("parts", "get") and operation not in refused:
            refused.append(operation)
            return FakeResponse(429, {"detail": "limited"}, headers={
                "X-Compute-Problem": "vm_image_signing_rate_limited", "Retry-After": "1"})
        return store.broker(url, body)

    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(vm, "_request_async", no_api)
    monkeypatch.setattr(auth.requests, "Session", fake_session(answer))
    _puts(monkeypatch, store)
    record = img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path, profile="vms")
    assert refused == ["parts", "get"]
    assert [op for op, _ in store.broker_calls][-2:] == ["complete", "get"]
    _check_upload(store, record)


def test_import_needs_e2fsprogs_1_47(tmp_path, monkeypatch):
    monkeypatch.setenv("CHUTES_OWNER_VM_DIR", str(tmp_path / "owner-vm"))
    monkeypatch.setattr(img, "e2fsprogs_version", lambda: (1, 46))
    with pytest.raises(img.ImageRefusal) as caught:
        img.import_image(tmp_path / "disk.img")
    assert caught.value.code == "image_tool_missing"


def test_a_missing_qemu_img_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(img, "_which", lambda name: None)
    monkeypatch.setattr(img.os, "access", lambda path, mode: False)
    with pytest.raises(img.ImageRefusal) as caught:
        img.convert_to_raw(tmp_path / "a", tmp_path / "b")
    assert caught.value.code == "image_tool_missing"


# --- a failed upload: nothing is kept, the import runs again ----------------------------------------


def _sessions(monkeypatch):
    """vm_upload.store_session, recorded (the import's part requests use it)."""
    from chutes.entrypoint import vm_upload

    made = []

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    def store_session():
        made.append(Session())
        return made[-1]

    monkeypatch.setattr(vm_upload, "store_session", store_session)
    return made


@needs_e2fs
def test_the_import_sends_its_parts_through_the_store_session(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from chutes.entrypoint import vm_upload
    from owner_vm_support import FakeStore

    store = FakeStore()
    monkeypatch.setattr(vm, "_request_async", store.request)
    made = _sessions(monkeypatch)
    sessions = []

    async def upload_part(http, url, path, offset, count):
        sessions.append(http)
        store.uploaded[url] = Path(path).read_bytes()[offset : offset + count]
        return f'"etag-{len(store.uploaded)}"'

    monkeypatch.setattr(vm_upload, "upload_part", upload_part)
    record = img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path)
    assert len(made) == 1 and sessions and all(http is made[0] for http in sessions)
    _check_upload(store, record)


def _failing_parts(monkeypatch, store, text):
    from chutes.entrypoint import vm_upload

    async def upload_part(http, url, path, offset, count):
        raise RuntimeError(text)

    monkeypatch.setattr(vm_upload, "upload_part", upload_part)


TLS_TEXT = ("the object store's TLS certificate is not trusted (storage.googleapis.com:443: unable to get local "
            "issuer certificate); only public certificate authorities are trusted")


@needs_e2fs
def test_a_failed_upload_through_the_website_deletes_the_record_and_the_local_key(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from chutes.entrypoint import website_auth as auth
    from owner_vm_support import FakeStore, pair
    from runtime_statement_support import fake_session

    async def no_api(*args, **kwargs):
        raise AssertionError("a website pairing never calls the Chutes API directly")

    store = FakeStore()
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(vm, "_request_async", no_api)
    monkeypatch.setattr(auth.requests, "Session", fake_session(store.broker))
    _sessions(monkeypatch)
    _failing_parts(monkeypatch, store, TLS_TEXT)
    with pytest.raises(img.ImageRefusal) as caught:
        img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path, profile="vms")
    assert caught.value.code == "image_upload_failed"
    assert caught.value.text == f"{TLS_TEXT}. Nothing was kept; run the import again."
    assert "resume" not in str(caught.value)
    (image_id,) = store.images
    assert store.images[image_id]["state"] == "deleted"
    assert [op for op, _ in store.broker_calls] == ["register", "upload-session", "parts", "delete"]
    assert not img.record_path(image_id).exists() and not img.checkpoint_path(image_id).exists()
    assert list(img.images_dir().iterdir()) == []


@needs_e2fs
def test_a_failed_upload_through_the_chutes_api_deletes_the_record_too(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from owner_vm_support import FakeStore

    store = FakeStore()
    monkeypatch.setattr(vm, "_request_async", store.request)
    _sessions(monkeypatch)
    _failing_parts(monkeypatch, store, "VM artifact part transfer interrupted")
    with pytest.raises(img.ImageRefusal) as caught:
        img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path)
    assert caught.value.text == "VM artifact part transfer interrupted. Nothing was kept; run the import again."
    (image_id,) = store.images
    assert store.images[image_id]["state"] == "deleted" and store.calls[-1][:2] == ("DELETE", f"/vm-images/{image_id}")
    assert list(img.images_dir().iterdir()) == []


@needs_e2fs
def test_when_the_cleanup_delete_fails_the_refusal_names_the_delete_command(tmp_path, monkeypatch, disk):
    from chutes.entrypoint import vm
    from chutes.entrypoint import website_auth as auth
    from owner_vm_support import FakeStore, pair
    from runtime_statement_support import fake_session

    store = FakeStore()
    pair(monkeypatch, tmp_path)
    monkeypatch.setattr(vm, "_request_async", lambda *args, **kwargs: None)
    monkeypatch.setattr(auth.requests, "Session", fake_session(store.broker))
    _sessions(monkeypatch)
    _failing_parts(monkeypatch, store, TLS_TEXT)

    async def unreachable(self, image_id):
        raise img.StoreRefusal(None, None, "the website did not answer images/delete", unreachable=True)

    monkeypatch.setattr(img.BrokerImageStore, "delete", unreachable)
    with pytest.raises(img.ImageRefusal) as caught:
        img.import_image(disk, name="noble", echo=lambda text: None, work_dir=tmp_path, profile="vms")
    (image_id,) = store.images
    assert caught.value.code == "image_upload_failed"
    assert caught.value.text == (
        f"{TLS_TEXT}. The local key was removed, but the store still holds image {image_id}: delete it with "
        f"`chutes vm image delete {image_id} --profile vms`, then run the import again."
    )
    assert "resume" not in str(caught.value) and store.images[image_id]["state"] == "uploading"
    assert list(img.images_dir().iterdir()) == []
