"""The /app/workspace path rules: capture and safe restore.

These tests drive the archive layer directly with a plain (unencrypted) tar;
test_workspace_session.py runs the same trees through the encrypted envelope,
the fake website and Cloud Storage.
"""

import errno
import io
import os
import stat
import tarfile

import pytest

from chutes.workspace import archive
from chutes.workspace.envelope import RestoreFailed

from workspace_fakes import MTIME, build_deep_file, build_names_tree, build_tree, snapshot


def make_layout(tmp_path, **changes):
    root = tmp_path / "app"
    root.mkdir(exist_ok=True)
    options = {"uid": os.geteuid(), "gid": os.getegid(), **changes}
    return archive.Layout(root, **options)


def archive_bytes(workspace, stats=None, longest=None):
    stats = stats if stats is not None else {"files": 0, "bytes": 0, "special": 0}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        archive.add_tree(
            tar, workspace, stats, link_entry=archive.place_link(str(workspace)), longest=longest
        )
    return buffer.getvalue()


def extract_bytes(data, staging):
    staging.mkdir(exist_ok=True)
    return archive.extract(io.BytesIO(data), staging)


def test_round_trip_keeps_files_folders_modes_times_and_links(tmp_path):
    source = tmp_path / "source"
    build_tree(source)
    stats = {"files": 0, "bytes": 0, "special": 0}
    data = archive_bytes(source, stats)
    names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
    assert names[0] == "workspace"
    # Escaping links are filed under links/, in-tree ones stay in place.
    assert {"links/venv-python", "links/deep/escape"} <= set(names)
    assert {"workspace/latest", "workspace/deep/up", "workspace/dangling"} <= set(names)
    assert "workspace/pipe" not in names and "workspace/sock" not in names
    assert stats["special"] == 2
    assert stats["files"] == 5  # the hard link's second name is not a second file
    restored_stats = extract_bytes(data, tmp_path / "staging")
    assert restored_stats == {"files": stats["files"], "bytes": stats["bytes"]}
    restored = tmp_path / "staging" / "workspace"
    before, after = snapshot(source), snapshot(restored)
    del before["pipe"], before["sock"]
    assert set(after) == set(before)
    for name, entry in before.items():
        if entry[0] == "file":
            mode = entry[1] & 0o777
            assert after[name][:4] == ("file", mode, entry[2], entry[3]), name
        else:
            assert after[name] == entry, name
    # Hard links stay one file; the root is 0700.
    assert after["notes.txt"][4] == after["deep/notes-link.txt"][4]
    assert stat.S_IMODE(os.lstat(restored).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(restored / "setuid").st_mode) == 0o755
    assert os.readlink(restored / "venv-python") == "/usr/bin/python3"
    assert os.readlink(restored / "deep" / "escape") == "../../outside"


def test_escaping_links_keep_their_mtimes(tmp_path):
    source = tmp_path / "source"
    build_tree(source)
    extract_bytes(archive_bytes(source), tmp_path / "staging")
    restored = tmp_path / "staging" / "workspace"
    for name in ("venv-python", "deep/escape", "latest", "deep/up"):  # links/ and in place
        assert os.lstat(restored / name).st_mtime == MTIME + 3, name


def test_every_posix_name_round_trips(tmp_path):
    """A name the capture takes is one the restore takes: backslashes, non-UTF-8 bytes and all."""
    source = tmp_path / "source"
    build_names_tree(source)
    layout = make_layout(tmp_path)
    os.rename(source, layout.workspace)
    assert archive.fingerprint(layout) is not None
    stats = {"files": 0, "bytes": 0, "special": 0}
    data = archive_bytes(layout.workspace, stats)
    assert len(data) <= archive.tar_bound(layout.workspace)
    names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
    assert "workspace/dir\\with\\backslashes/inner\\file" in names
    assert "links/link\\out" in names and "workspace/link\\in" in names
    assert extract_bytes(data, tmp_path / "staging") == {"files": stats["files"], "bytes": stats["bytes"]}
    restored = tmp_path / "staging" / "workspace"
    before, after = snapshot(layout.workspace), snapshot(restored)
    assert set(after) == set(before) and len(before) == 16
    for name, entry in before.items():
        if entry[0] == "file":
            assert after[name][:4] == entry[:4], name
        else:
            assert after[name] == entry, name
    assert os.readlink(restored / "link\\out") == "/opt/some\\where"
    folder = restored / "dir\\with\\backslashes"
    assert os.lstat(folder / "hard\\link").st_ino == os.lstat(restored / "a\\b.txt").st_ino


def test_the_longest_name_the_restore_can_create_is_the_capture_bound(tmp_path):
    """The staging prefix is longer than the capture's: a longer name is refused at capture."""
    assert archive.longest_name(archive.Layout()) == 4095 - len("/app/.chutes-restore/workspace/")
    layout = make_layout(tmp_path)
    layout.workspace.mkdir()
    longest = archive.longest_name(layout)
    assert len(os.fsencode(str(layout.restore / "workspace"))) + 1 + longest == archive.PATH_MAX - 1
    name = build_deep_file(layout.workspace, longest)
    assert len(name) == longest
    stats = {"files": 0, "bytes": 0, "special": 0}
    data = archive_bytes(layout.workspace, stats, longest=longest)
    # At the bound: the round trip through the real staging folder.
    assert extract_bytes(data, layout.restore) == {"files": 1, "bytes": 5}
    assert (layout.restore / "workspace" / name).read_text() == "deep\n"
    archive.clear(layout.restore)
    # One byte more: the capture can read it, but no restore could create it...
    longer = build_deep_file(layout.workspace, longest + 1)
    assert (layout.workspace / longer).read_text() == "deep\n"
    with pytest.raises(OSError) as too_long:
        extract_bytes(archive_bytes(layout.workspace), layout.restore)
    assert too_long.value.errno == errno.ENAMETOOLONG
    archive.clear(layout.restore)
    # ...so the capture refuses it, as an unreadable file (the save is skipped).
    with pytest.raises(archive.ArchiveFailure) as refused:
        archive_bytes(layout.workspace, longest=longest)
    assert refused.value.code == "unreadable_files"


def test_ownership_is_never_saved(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a").write_text("a")
    with tarfile.open(fileobj=io.BytesIO(archive_bytes(source))) as tar:
        assert {(m.uid, m.gid, m.uname, m.gname) for m in tar.getmembers()} == {(0, 0, "", "")}


def test_place_link_files_only_links_leaving_the_tree(tmp_path):
    workspace = tmp_path / "w"
    workspace.mkdir()
    place = archive.place_link(str(workspace))

    def entry(target, name="workspace/x/link"):
        member = tarfile.TarInfo(name)
        member.type, member.linkname = tarfile.SYMTYPE, target
        return place(member).name

    assert entry("y") == "workspace/x/link"
    assert entry("../y") == "workspace/x/link"
    assert entry("../../y") == "links/x/link"
    assert entry("/etc/passwd") == "links/x/link"
    (workspace / "out").symlink_to("/etc")
    # A target reached through an escaping link leaves the tree too.
    assert entry("out/passwd", name="workspace/link") == "links/link"


def tar_with(*members):
    """A tar of (name, type, extra) members; regular files carry b'data'."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, extra in members:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
            for key, value in extra.items():
                setattr(member, key, value)
            if kind == tarfile.REGTYPE:
                member.size = 4
                tar.addfile(member, io.BytesIO(b"data"))
            else:
                tar.addfile(member)
    return buffer.getvalue()


ROOT = ("workspace", tarfile.DIRTYPE, {})


@pytest.mark.parametrize(
    "members",
    [
        [ROOT, ("/workspace/abs", tarfile.REGTYPE, {})],
        [ROOT, ("workspace/../escape", tarfile.REGTYPE, {})],
        [ROOT, ("workspace/./x", tarfile.REGTYPE, {})],
        [ROOT, ("other/file", tarfile.REGTYPE, {})],
        [("workspace/before-root", tarfile.REGTYPE, {}), ROOT],
        [ROOT, ("workspace/a", tarfile.REGTYPE, {}), ("workspace/a", tarfile.REGTYPE, {})],
        [ROOT, ("workspace/dev", tarfile.CHRTYPE, {"devmajor": 1, "devminor": 3})],
        [ROOT, ("workspace/fifo", tarfile.FIFOTYPE, {})],
        [ROOT, ("workspace/hard", tarfile.LNKTYPE, {"linkname": "/etc/passwd"})],
        [ROOT, ("workspace/hard", tarfile.LNKTYPE, {"linkname": "workspace/missing"})],
        [ROOT, ("workspace/up", tarfile.SYMTYPE, {"linkname": "../../etc"})],
        [ROOT, ("workspace/abs", tarfile.SYMTYPE, {"linkname": "/etc"})],
        [ROOT, ("links/x", tarfile.REGTYPE, {})],
        [ROOT, ("links/a/b", tarfile.SYMTYPE, {"linkname": "/etc"})],
        [ROOT, ("workspace/sub/file", tarfile.REGTYPE, {})],
        [
            ROOT,
            ("workspace/in", tarfile.SYMTYPE, {"linkname": "."}),
            ("workspace/in/file", tarfile.REGTYPE, {}),
        ],
        [ROOT, ("workspace/a", tarfile.REGTYPE, {}), ("links/a", tarfile.SYMTYPE, {"linkname": "/x"})],
    ],
    ids=[
        "absolute_name",
        "dotdot",
        "dot",
        "unknown_top_level",
        "member_before_root",
        "duplicate",
        "device",
        "fifo",
        "hard_link_outside",
        "hard_link_unknown",
        "in_place_link_escaping",
        "in_place_link_absolute",
        "links_not_a_link",
        "links_into_missing_folder",
        "missing_parent",
        "written_through_a_link",
        "link_replacing_an_entry",
    ],
)
def test_unsafe_members_are_refused(tmp_path, members):
    with pytest.raises(RestoreFailed, match="unsafe_archive"):
        extract_bytes(tar_with(*members), tmp_path / "staging")
    assert not (tmp_path / "etc").exists()


def test_an_archive_without_its_root_is_not_a_workspace(tmp_path):
    with pytest.raises(RestoreFailed, match="format_invalid"):
        extract_bytes(tar_with(), tmp_path / "staging")


def test_a_root_that_is_not_a_folder_is_refused(tmp_path):
    with pytest.raises(RestoreFailed, match="unsafe_archive"):
        extract_bytes(tar_with(("workspace", tarfile.REGTYPE, {})), tmp_path / "staging")


# --- The path rules ---------------------------------------------------------------


def test_the_path_contract_holds_for_an_image_workspace_or_none(tmp_path):
    layout = make_layout(tmp_path)
    environ = {"CHUTES_WORKSPACE": str(layout.workspace)}
    assert archive.unusable(layout, environ) is None  # absent: genesis creates it
    layout.workspace.mkdir(mode=0o755)
    assert archive.unusable(layout, environ) is None
    archive.ensure_workspace(layout)
    assert stat.S_IMODE(os.lstat(layout.workspace).st_mode) == 0o700


def _image_workspace_with_seed(layout):
    layout.workspace.mkdir()
    (layout.workspace / "IMAGE-SEED").write_text("from the image\n")
    (layout.workspace / "seed-dir").mkdir()
    (layout.workspace / "seed-dir" / "deep.txt").write_text("deep\n")
    os.symlink("/etc/hostname", layout.workspace / "seed-link")
    os.chmod(layout.workspace / "seed-dir", 0o500)
    os.chmod(layout.workspace, 0o555)
    os.mkdir(layout.restore, 0o700)
    restored = layout.restore / "workspace"
    restored.mkdir()
    (restored / "saved.txt").write_text("saved\n")
    return restored


def test_the_switch_replaces_an_image_workspace_without_owner_write_access(tmp_path):
    """The image's folder (and a read-only folder in it) is removed, its links never followed."""
    layout = make_layout(tmp_path)
    restored = _image_workspace_with_seed(layout)
    archive.switch(layout, restored)
    assert sorted(os.listdir(layout.workspace)) == ["saved.txt"]
    assert not restored.exists() and not (layout.restore / "image-workspace").exists()


def test_the_switch_never_renames_the_image_workspace(tmp_path, monkeypatch):
    """Overlayfs without redirect_dir refuses rename(2) of an image (lower) folder with EXDEV:
    the switch removes it and renames only the restored tree."""
    layout = make_layout(tmp_path)
    restored = _image_workspace_with_seed(layout)
    real_rename = os.rename
    renamed = []

    def overlay_rename(source, target, *args, **kwargs):
        if os.fspath(source) == os.fspath(layout.workspace):
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        renamed.append((os.fspath(source), os.fspath(target)))
        return real_rename(source, target, *args, **kwargs)

    monkeypatch.setattr(archive.os, "rename", overlay_rename)
    archive.switch(layout, restored)
    assert renamed == [(os.fspath(restored), os.fspath(layout.workspace))]
    assert (layout.workspace / "saved.txt").read_text() == "saved\n"


def test_a_failed_removal_raises_before_the_rename(tmp_path, monkeypatch):
    """The switch never renames the restored tree over a folder it could not remove."""
    layout = make_layout(tmp_path)
    restored = _image_workspace_with_seed(layout)

    def rmtree(path, ignore_errors=False):
        assert not ignore_errors
        raise PermissionError(errno.EACCES, "rmtree")

    monkeypatch.setattr(archive.shutil, "rmtree", rmtree)
    with pytest.raises(PermissionError):
        archive.switch(layout, restored)
    assert restored.is_dir() and (layout.workspace / "IMAGE-SEED").exists()


def test_production_paths_are_app_workspace_for_1000():
    layout = archive.Layout()
    assert (str(layout.workspace), str(layout.restore)) == ("/app/workspace", "/app/.chutes-restore")
    assert (layout.uid, layout.gid) == (1000, 1000)


@pytest.mark.parametrize(
    "case",
    ["unset", "other_value", "link", "file", "wrong_group", "wrong_process_uid", "root_is_link"],
)
def test_an_unusable_path_fails_closed(tmp_path, case):
    layout = make_layout(tmp_path)
    environ = {"CHUTES_WORKSPACE": str(layout.workspace)}
    if case == "unset":
        environ = {}
    elif case == "other_value":
        environ = {"CHUTES_WORKSPACE": "/app/workspace/"}
    elif case == "link":
        (tmp_path / "elsewhere").mkdir()
        layout.workspace.symlink_to(tmp_path / "elsewhere")
    elif case == "file":
        layout.workspace.write_text("not a folder")
    elif case == "wrong_group":
        layout.workspace.mkdir()
        layout = archive.Layout(layout.root, uid=os.geteuid(), gid=os.getegid() + 1)
    elif case == "wrong_process_uid":
        layout = archive.Layout(layout.root, uid=os.geteuid() + 1, gid=os.getegid())
    elif case == "root_is_link":
        real = tmp_path / "real-app"
        real.mkdir()
        link = tmp_path / "linked-app"
        link.symlink_to(real)
        layout = archive.Layout(link, uid=os.geteuid(), gid=os.getegid())
        environ = {"CHUTES_WORKSPACE": str(layout.workspace)}
    assert archive.unusable(layout, environ) == "workspace_unusable"


# --- Change detection and sizes -----------------------------------------------------


def test_the_fingerprint_follows_names_types_modes_sizes_times_and_targets(tmp_path):
    layout = make_layout(tmp_path)
    build_tree(layout.workspace)
    first = archive.fingerprint(layout)
    assert first == archive.fingerprint(layout)
    changes = [
        lambda: (layout.workspace / "notes.txt").write_text("changed\n"),
        lambda: os.chmod(layout.workspace / "bin" / "run.sh", 0o700),
        lambda: (layout.workspace / "latest").unlink() or (layout.workspace / "latest").symlink_to("bin"),
        lambda: (layout.workspace / "empty" / "new").mkdir(),
        lambda: os.utime(layout.workspace / "readonly.txt", (1, 2)),
    ]
    seen = {first}
    for change in changes:
        change()
        current = archive.fingerprint(layout)
        assert current not in seen
        seen.add(current)


def _same_entry_new_inode(workspace, name, make):
    """Replace ``name`` by an equal entry (type, mode, mtime, target) with a new inode.

    The new entry exists before the old one goes, so its inode differs; the
    root's times are put back, so only the inode changed.
    """
    root = os.lstat(workspace)
    old = os.lstat(workspace / name)
    make(workspace / "replacement")
    os.utime(workspace / "replacement", ns=(old.st_atime_ns, old.st_mtime_ns), follow_symlinks=False)
    if stat.S_ISDIR(old.st_mode):
        os.rmdir(workspace / name)
    os.rename(workspace / "replacement", workspace / name)
    os.utime(workspace, ns=(root.st_atime_ns, root.st_mtime_ns))
    new = os.lstat(workspace / name)
    assert new.st_ino != old.st_ino
    assert (new.st_mode, new.st_mtime_ns) == (old.st_mode, old.st_mtime_ns)


def _new_folder(path):
    path.mkdir()
    os.chmod(path, 0o711)


@pytest.mark.parametrize(
    "change",
    [
        lambda w: os.utime(w / "empty", (1, 2)),
        lambda w: os.utime(w / "deep" / "er", (1, 3)),
        lambda w: os.utime(w, (1, 4)),
        lambda w: os.utime(w / "latest", (1, 5), follow_symlinks=False),
        lambda w: os.utime(w / "venv-python", (1, 6), follow_symlinks=False),
        lambda w: _same_entry_new_inode(w, "latest", lambda path: path.symlink_to("notes.txt")),
        lambda w: _same_entry_new_inode(w, "empty", _new_folder),
    ],
    ids=[
        "folder_mtime",
        "inner_folder_mtime",
        "root_mtime",
        "link_mtime",
        "escaping_link_mtime",
        "link_inode",
        "folder_inode",
    ],
)
def test_metadata_alone_changes_the_fingerprint(tmp_path, change):
    """Folders and links count their mtime and inode too, as files do."""
    layout = make_layout(tmp_path)
    build_tree(layout.workspace)
    first = archive.fingerprint(layout)
    change(layout.workspace)
    assert archive.fingerprint(layout) != first


def test_the_tar_bound_covers_the_archive(tmp_path):
    source = tmp_path / "source"
    build_tree(source)
    assert len(archive_bytes(source)) <= archive.tar_bound(source)


def test_declared_part_sizes_are_valid_contract_sizes():
    from chutes.workspace.envelope import RECORD_BYTES, TAG_BYTES, MAX_PARTS, record_sizes

    mib = 1024 * 1024
    for plaintext in (1, RECORD_BYTES, 3 * mib + 5, 64 * mib, 64 * mib + 1, 9 * 1024**3):
        records, sizes = archive.layout_parts(plaintext)
        assert 1 <= len(sizes) <= MAX_PARTS
        assert all(record_sizes(size) is not None for size in sizes)
        assert sum(size - TAG_BYTES * len(record_sizes(size)) for size in sizes) >= plaintext
    assert archive.layout_parts(10**15)[1] is None
