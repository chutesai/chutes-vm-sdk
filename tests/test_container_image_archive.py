"""Encrypted container images: the archive scanner, the plaintext reads (DiffIDs, uncompressed
bytes, entries, ``base_scan``, ``container_config``), the encrypted archive and its self-check. Synthetic archives (``container_image_support``); no network."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import tarfile
import uuid

import pytest

from chutes.entrypoint import container_image as ci
from chutes.entrypoint import oci_archive
from chutes.entrypoint import ocicrypt_layers as ocl
from chutes.entrypoint import runtime_bundle_scan as rbs
from container_image_support import (
    GROUP,
    PASSWD,
    app_layer,
    base_layer,
    bundle_pin,
    config_document,
    digest,
    layer,
    write_oci_archive,
)


def _build(tmp_path, archive, **kwargs):
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700, exist_ok=True)
    return ci.build(
        archive, staging, import_id=str(uuid.uuid4()), name=kwargs.pop("name", "demo-app"),
        tag=kwargs.pop("tag", "v1"), pin=kwargs.pop("pin", None) or bundle_pin(), echo=lambda line: None,
        **kwargs,
    ), staging


def _scan_refusal(path):
    with pytest.raises(oci_archive.ArchiveRefusal) as caught:
        oci_archive.image(oci_archive.scan(path))
    return caught.value


# --- the scanner ---------------------------------------------------------------------------------


@pytest.mark.parametrize("gzip_layers", [True, False], ids=["gzip", "uncompressed"])
@pytest.mark.parametrize("docker_files", [False, True], ids=["oci", "docker-save"])
def test_the_scanner_reads_one_linux_amd64_image(tmp_path, gzip_layers, docker_files):
    path = tmp_path / "in.tar"
    info = write_oci_archive(path, [base_layer(), app_layer()], gzip_layers=gzip_layers,
                             docker_files=docker_files)
    scanned = oci_archive.scan(path)
    image = oci_archive.image(scanned)
    assert image.manifest["layers"] == info["layers"]
    assert image.config["rootfs"]["diff_ids"] == info["diff_ids"]
    assert scanned.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert scanned.size == path.stat().st_size


def test_a_nested_index_selects_its_one_amd64_manifest_but_not_for_the_upload(tmp_path):
    path = tmp_path / "in.tar"
    info = write_oci_archive(path, [base_layer()], nested=True)
    scanned = oci_archive.scan(path)
    assert oci_archive.image(scanned).manifest["layers"] == info["layers"]
    with pytest.raises(oci_archive.ArchiveRefusal, match="directly"):
        oci_archive.image(scanned, direct_only=True)


def test_a_compressed_archive_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()])
    packed = tmp_path / "in.tar.gz"
    packed.write_bytes(gzip.compress(path.read_bytes()))
    assert _scan_refusal(packed).code == "unsupported_archive"


@pytest.mark.parametrize(
    "member, data, match",
    [
        ("etc/passwd", b"x", "member path"),
        ("blobs/sha256/../../x", b"x", "member path"),
        ("index.json.bak", b"x", "member path"),
    ],
)
def test_members_outside_the_layout_are_refused(tmp_path, member, data, match):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()], extra_members=[(member, data)])
    refusal = _scan_refusal(path)
    assert refusal.code == "unsupported_archive" and match in refusal.text


def test_a_link_member_and_a_duplicate_are_refused(tmp_path):
    linked = tmp_path / "linked.tar"
    write_oci_archive(linked, [base_layer()], extra_members=[("manifest.json", ("symlink", "index.json"))])
    assert "links are refused" in _scan_refusal(linked).text
    twice = tmp_path / "twice.tar"
    write_oci_archive(twice, [base_layer()], extra_members=[("oci-layout", b"{}")])
    assert "appears twice" in _scan_refusal(twice).text


def _dot_slash(path, out, *, root=True, extra=()):
    """``out``: ``path``'s members as ``tar -C LAYOUT -cf out .`` names them (``./`` first, each
    name with one leading ``./``), plus ``extra`` (name, data) members as given."""
    with tarfile.open(path) as source, tarfile.open(out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        if root:
            info = tarfile.TarInfo("./")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        for member in source.getmembers():
            data = source.extractfile(member) if member.isfile() else None
            member.name = "./" + member.name
            archive.addfile(member, data)
        for name, data in extra:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def test_a_layout_tarred_from_its_directory_with_dot_slash_is_read(tmp_path):
    """``tar -C LAYOUT -cf ARCHIVE .`` (a ``./`` root and ``./`` names) is the same
    image; only that one prefix is accepted."""
    plain = tmp_path / "plain.tar"
    info = write_oci_archive(plain, [base_layer(), app_layer()])
    dotted = tmp_path / "dotted.tar"
    _dot_slash(plain, dotted)
    image = oci_archive.image(oci_archive.scan(dotted))
    assert image.manifest["layers"] == info["layers"]
    assert image.config["rootfs"]["diff_ids"] == info["diff_ids"]
    without_root = tmp_path / "noroot.tar"
    _dot_slash(plain, without_root, root=False)
    assert oci_archive.image(oci_archive.scan(without_root)).manifest["layers"] == info["layers"]


@pytest.mark.parametrize(
    "name, match",
    [
        ("././oci-layout", "member path"),
        (".//index.json", "member path"),
        ("./oci-layout", "appears twice"),
        ("../oci-layout", "member path"),
    ],
)
def test_only_one_leading_dot_slash_is_accepted(tmp_path, name, match):
    plain = tmp_path / "plain.tar"
    write_oci_archive(plain, [base_layer()], extra_members=[(name, b"{}")])
    refusal = _scan_refusal(plain)
    assert refusal.code == "unsupported_archive" and match in refusal.text


def test_a_blob_whose_bytes_differ_from_its_name_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    info = write_oci_archive(path, [base_layer(), app_layer()])
    data = bytearray(path.read_bytes())
    # Flip one byte of the first layer blob's member data (just after its 512-byte header).
    name = b"blobs/sha256/" + info["layers"][0]["digest"].split(":")[1].encode()
    offset = bytes(data).find(name)
    assert offset >= 0
    data[offset + 512 + 20] ^= 0xFF
    tampered = tmp_path / "tampered.tar"
    tampered.write_bytes(bytes(data))
    assert _scan_refusal(tampered).code == "digest_mismatch"


def test_a_docker_v1_archive_is_refused(tmp_path):
    path = tmp_path / "v1.tar"
    with tarfile.open(path, mode="w") as archive:
        for name, data in (("manifest.json", b"[]"), ("a" * 64 + "/layer.tar", b"")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    refusal = _scan_refusal(path)
    assert "Docker v1 docker-archive" in refusal.text


def test_a_non_amd64_image_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    config = config_document([digest(base_layer())])
    config["architecture"] = "arm64"
    write_oci_archive(path, [base_layer()], config=config)
    assert _scan_refusal(path).code == "platform_not_amd64"


def test_an_index_naming_two_images_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()])
    scanned = oci_archive.scan(path)
    index = json.loads(scanned.index)
    index["manifests"].append(index["manifests"][0])
    scanned.index = json.dumps(index).encode()
    with pytest.raises(oci_archive.ArchiveRefusal, match="exactly one image"):
        oci_archive.image(scanned)


# --- the plaintext reads -------------------------------------------------------------------------


@pytest.mark.parametrize("gzip_layers", [True, False], ids=["gzip", "uncompressed"])
def test_the_registration_body_is_computed_from_the_plaintext(tmp_path, gzip_layers):
    path = tmp_path / "in.tar"
    raw = [base_layer(), app_layer()]
    info = write_oci_archive(path, raw, gzip_layers=gzip_layers, docker_files=not gzip_layers)
    state, staging = _build(tmp_path, path)
    body, local = state["body"], state["local"]
    assert set(body) == {
        "name", "tag", "idempotency_key", "archive_bytes", "archive_sha256", "manifest_digest",
        "owner_config_digest", "recipient_spki_sha256", "uncompressed_layer_bytes",
        "layer_entries", "base_scan", "container_config",
    }
    assert body["idempotency_key"] == state["import_id"]
    # The accounts layer is the last layer, counted like the others.
    accounts = ci.accounts_layer(rbs.scan_base(*_plain_layout(tmp_path, raw)))
    assert local["diff_ids"] == [*info["diff_ids"], accounts["diff_id"]]
    assert body["uncompressed_layer_bytes"] == [*(len(item) for item in raw), accounts["uncompressed_bytes"]]
    assert body["layer_entries"] == [5, 1, 3]
    assert local["runtime_bundle_pin"] == bundle_pin()
    # base_scan: scan_base's state, the account files' bytes as data_b64 only.
    assert body["base_scan"] == {
        "etc": {"type": "dir"},
        "etc/group": {"type": "file", "data_b64": base64.b64encode(GROUP).decode()},
        "etc/passwd": {"type": "file", "data_b64": base64.b64encode(PASSWD).decode()},
    }
    assert set(body["base_scan"]) <= rbs.WATCHED
    stripped = {key: value for key, value in info["config"].items() if key != "history"}
    assert body["container_config"] == rbs.container_configuration(stripped)
    assert body["container_config"]["scrubbed_env"] == {"PYTHONPATH": "/opt/app"}
    # The archive, its sha256 and size, and the key.
    archive = staging / "archive.oci.tar"
    assert body["archive_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert body["archive_bytes"] == archive.stat().st_size
    key = ocl.load_private_key((staging / "key.pem").read_bytes())
    assert (staging / "key.pem").stat().st_mode & 0o777 == 0o600
    assert key.key_size == 3072
    assert body["recipient_spki_sha256"] == ocl.spki_sha256(key.public_key())


@pytest.mark.parametrize("gzip_layers", [True, False], ids=["gzip", "uncompressed"])
def test_the_encrypted_archive_follows_the_upload_rules(tmp_path, gzip_layers):
    path = tmp_path / "in.tar"
    raw = [base_layer(), app_layer()]
    info = write_oci_archive(path, raw, gzip_layers=gzip_layers)
    state, staging = _build(tmp_path, path)
    scanned = oci_archive.scan(staging / "archive.oci.tar")
    image = oci_archive.image(scanned, direct_only=True)
    assert image.media_type == oci_archive.OCI_MANIFEST
    assert image.manifest_digest == state["local"]["manifest_digest"] == state["body"]["manifest_digest"]
    assert image.manifest["config"]["digest"] == state["body"]["owner_config_digest"]
    assert "history" not in image.config
    *owner, accounts = image.manifest["layers"]
    assert accounts == state["local"]["layers"][-1]
    assert list(accounts) == ["mediaType", "digest", "size"]
    assert accounts["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip"
    accounts_raw = gzip.decompress(scanned.read(accounts["digest"]))
    assert image.config["rootfs"]["diff_ids"] == [*info["diff_ids"], digest(accounts_raw)]
    assert {key: value for key, value in image.config.items() if key != "rootfs"} == {
        key: value for key, value in info["config"].items() if key not in ("history", "rootfs")
    }
    assert base64.b64decode(state["local"]["owner_config_b64"]) == scanned.read(image.manifest["config"]["digest"])
    key = ocl.load_private_key((staging / "key.pem").read_bytes())
    for index, descriptor in enumerate(owner):
        assert list(descriptor) == ["mediaType", "digest", "size", "annotations"]
        assert descriptor["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip+encrypted"
        assert list(descriptor["annotations"]) == [
            "org.opencontainers.image.enc.keys.jwe", "org.opencontainers.image.enc.pubopts",
        ]
        out = io.BytesIO()
        ocl.decrypt(key, descriptor, io.BytesIO(scanned.read(descriptor["digest"])), out.write)
        assert gzip.decompress(out.getvalue()) == raw[index]
        if not gzip_layers:
            # An uncompressed layer is gzip-compressed (mtime 0) before it is encrypted.
            assert out.getvalue()[:2] == b"\x1f\x8b"
    # The members are the accepted ones only, in a plain ustar stream.
    with tarfile.open(staging / "archive.oci.tar") as archive:
        names = archive.getnames()
    assert names[:3] == ["oci-layout", "blobs", "blobs/sha256"] and names[-1] == "index.json"
    index = json.loads(scanned.index)
    assert index["manifests"][0]["annotations"] == {"org.opencontainers.image.ref.name": "v1"}


def test_an_empty_layer_counts_no_entries(tmp_path):
    path = tmp_path / "in.tar"
    empty = b"\0" * 1024
    write_oci_archive(path, [base_layer(), empty, app_layer()])
    state, _ = _build(tmp_path, path)
    assert state["body"]["layer_entries"] == [5, 0, 1, 3]
    assert state["body"]["uncompressed_layer_bytes"][1] == 1024


def test_base_scan_applies_whiteouts_in_layer_order(tmp_path):
    path = tmp_path / "in.tar"
    upper = layer([("etc/.wh.group", b""), ("app", None), ("bin/bash", ("symlink", "/bin/sh"))])
    write_oci_archive(path, [base_layer(), upper])
    state, _ = _build(tmp_path, path)
    scan = state["body"]["base_scan"]
    assert "etc/group" not in scan and "etc/passwd" in scan
    assert scan["app"] == {"type": "dir"}
    assert scan["bin/bash"] == {"type": "symlink", "target": "/bin/sh"}


# --- refusals before anything is written ---------------------------------------------------------


def test_a_layer_that_is_not_its_config_diff_id_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    config = config_document([digest(base_layer()), digest(b"another layer")])
    write_oci_archive(path, [base_layer(), app_layer()], config=config)
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path)
    assert caught.value.code == "config_mismatch"
    assert not (tmp_path / "staging" / "archive.oci.tar").exists()


@pytest.mark.parametrize(
    "media_type",
    [
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.oci.image.layer.v1.tar+gzip+encrypted",
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
    ],
)
def test_zstd_encrypted_and_foreign_layers_are_refused(tmp_path, media_type):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()], layer_media_types=[media_type])
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path)
    assert caught.value.code == "unsupported_archive"


@pytest.mark.parametrize(
    "bound, value, message",
    [
        ("MAX_LAYERS", 1, "1 to 1 layers"),
        ("MAX_UNCOMPRESSED_BYTES", 4096, "8 GiB uncompressed"),
        ("MAX_LAYER_ENTRIES", 2, "more than 2 tar entries"),
        ("MAX_ARCHIVE_BYTES", 1024, "over 4 GiB"),
    ],
)
def test_the_bounds_are_refused_locally(tmp_path, monkeypatch, bound, value, message):
    monkeypatch.setattr(ci, bound, value)
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer(), app_layer()])
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path)
    assert caught.value.code == "bounds" and message in caught.value.text


@pytest.mark.parametrize(
    "entries, code",
    [
        ([("etc", None), ("etc/passwd", b"chutes:x:1001:1001::/home/chutes:/bin/sh\n")],
         "runtime_bundle_chutes_account_conflict"),
        ([("app", b"a file, not a directory")], "runtime_bundle_app_not_directory"),
        ([("app", None), ("app/chutes_container_entry.py", b"")], "runtime_bundle_app_entry_reserved"),
    ],
)
def test_an_image_the_image_builder_would_refuse_is_refused_before_encryption(tmp_path, entries, code):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [layer(entries)])
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path)
    assert caught.value.code == "base_scan_refused" and code in caught.value.text
    assert not (tmp_path / "staging" / "key.pem").exists()


def test_an_image_without_a_command_is_refused(tmp_path):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()], config_overrides={"Cmd": None})
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path)
    assert caught.value.code == "config_invalid"


@pytest.mark.parametrize("name, tag", [("ab", "v1"), ("Demo", "v1"), ("demo-app", "1"), ("demo-app", "-x")])
def test_names_and_tags_follow_the_import_patterns(tmp_path, name, tag):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer()])
    with pytest.raises(ci.ImageRefusal) as caught:
        _build(tmp_path, path, name=name, tag=tag)
    assert caught.value.code == "image_name_invalid"


def test_the_self_check_refuses_an_archive_that_does_not_decrypt_to_its_diff_ids(tmp_path):
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer(), app_layer()])
    state, staging = _build(tmp_path, path)
    other = ocl.generate_image_key()
    with pytest.raises(ci.ImageRefusal) as caught:
        ci.verify_upload_archive(staging / "archive.oci.tar", other, state["local"])
    assert caught.value.code == "image_self_check_failed"
    changed = dict(state["local"], diff_ids=list(reversed(state["local"]["diff_ids"])))
    key = ocl.load_private_key((staging / "key.pem").read_bytes())
    with pytest.raises(ci.ImageRefusal):
        ci.verify_upload_archive(staging / "archive.oci.tar", key, changed)
    other_accounts = [*state["local"]["diff_ids"][:-1], "sha256:" + "9" * 64]
    with pytest.raises(ci.ImageRefusal):
        ci.verify_upload_archive(staging / "archive.oci.tar", key, dict(state["local"], diff_ids=other_accounts))


# --- the accounts layer --------------------------------------------------------------------------


def _plain_layout(tmp_path, raw_layers):
    """An OCI layout of ``raw_layers`` (gzip) for ``scan_base``: ``(layout, manifest)``."""
    layout = tmp_path / "plain-layout"
    blobs = layout / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    layers = []
    for raw in raw_layers:
        data = gzip.compress(raw, mtime=0)
        (blobs / digest(data).split(":")[1]).write_bytes(data)
        layers.append({"digest": digest(data)})
    return layout, {"layers": layers}


def _members(accounts):
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(accounts["data"])), mode="r:") as layer:
        return [
            (m.name, m.type, m.mode, m.uid, m.gid, m.mtime, m.uname, m.gname,
             layer.extractfile(m).read() if m.isreg() else None)
            for m in layer.getmembers()
        ]


def test_the_accounts_layer_bytes_and_diff_id_are_deterministic(tmp_path):
    state = rbs.scan_base(*_plain_layout(tmp_path, [base_layer(), app_layer()]))
    first, second = ci.accounts_layer(state), ci.accounts_layer(dict(state))
    assert first == second
    data = first["data"]
    assert data[:2] == b"\x1f\x8b" and data[4:8] == b"\0\0\0\0"  # gzip, mtime 0
    raw = gzip.decompress(data)
    assert first["diff_id"] == digest(raw) and first["uncompressed_bytes"] == len(raw)
    assert first["descriptor"] == {
        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest(data), "size": len(data),
    }
    passwd, group, added = rbs.merge_accounts(
        PASSWD.decode(), GROUP.decode(), shell="/bin/sh", home="/home/chutes"
    )
    assert "user chutes" in added
    assert _members(first) == [
        ("etc/group", tarfile.REGTYPE, 0o644, 0, 0, 0, "", "", group.encode()),
        ("etc/passwd", tarfile.REGTYPE, 0o644, 0, 0, 0, "", "", passwd.encode()),
        ("home/chutes", tarfile.DIRTYPE, 0o755, 1000, 1000, 0, "", "", None),
    ]
    assert first["entries"] == 3
    # Two builds of one archive upload the same accounts layer (only the encrypted layers differ).
    path = tmp_path / "in.tar"
    write_oci_archive(path, [base_layer(), app_layer()])
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    one, _ = _build(tmp_path / "a", path)
    two, _ = _build(tmp_path / "b", path)
    assert one["local"]["layers"][-1] == two["local"]["layers"][-1] == first["descriptor"]
    assert one["local"]["diff_ids"][-1] == two["local"]["diff_ids"][-1] == first["diff_id"]
    assert one["local"]["layers"][0] != two["local"]["layers"][0]


@pytest.mark.parametrize(
    "entries, home_directory",
    [
        ([("etc", None), ("etc/passwd", PASSWD + b"chutes:x:1000:1000::/home/chutes:/bin/sh\n"),
          ("etc/group", GROUP + b"chutes:x:1000:\n")], False),
        ([("etc", None), ("etc/passwd", PASSWD), ("etc/group", GROUP), ("home", b"a file")], False),
        ([("etc", None), ("etc/passwd", PASSWD), ("etc/group", GROUP), ("home", None)], True),
    ],
    ids=["chutes-present", "home-not-a-directory", "home-directory"],
)
def test_the_accounts_layer_holds_the_home_only_when_the_merge_adds_chutes_there(
    tmp_path, entries, home_directory
):
    state = rbs.scan_base(*_plain_layout(tmp_path, [layer(entries)]))
    accounts = ci.accounts_layer(state)
    names = [member[0] for member in _members(accounts)]
    assert names == ["etc/group", "etc/passwd", *(["home/chutes"] if home_directory else [])]
    if entries[3:] and entries[3][1] == b"a file":
        passwd = dict((m[0], m[8]) for m in _members(accounts))["etc/passwd"].decode()
        assert ":/app:" in passwd  # the Chutes image builder's home rule: /app when /home is not a directory
