"""Safe-extraction tests: traversal, symlinks, overwrite policy."""

import zipfile
from pathlib import Path

import pytest

from conftest import build_manual, make_zipfile_archive
from ziplens.errors import UnsafePathError
from ziplens.extract import extract_entry, safe_target
from ziplens.parser import ZipArchive


def test_extract_roundtrip(sample_archive, tmp_path):
    dest = tmp_path / "out"
    for entry in sample_archive.entries:
        extract_entry(sample_archive, entry, dest)
    assert (dest / "hello.txt").read_bytes() == b"Hello, ZipLens!\n"
    assert (dest / "docs" / "readme.md").read_bytes() == b"# Sample\n\nSome text.\n" * 20
    assert (dest / "empty.txt").read_bytes() == b""
    assert (dest / "docs").is_dir()


def test_dotdot_rejected(tmp_path):
    data = build_manual([{"name": "../evil.txt", "data": b"pwn", "method": 0}])
    archive = ZipArchive(data)
    with pytest.raises(UnsafePathError):
        extract_entry(archive, archive.entries[0], tmp_path)


def test_nested_dotdot_rejected(tmp_path):
    data = build_manual([{"name": "a/../../evil.txt", "data": b"pwn", "method": 0}])
    archive = ZipArchive(data)
    with pytest.raises(UnsafePathError):
        extract_entry(archive, archive.entries[0], tmp_path)


def test_absolute_path_rejected(tmp_path):
    data = build_manual([{"name": "/tmp/evil.txt", "data": b"pwn", "method": 0}])
    archive = ZipArchive(data)
    with pytest.raises(UnsafePathError):
        extract_entry(archive, archive.entries[0], tmp_path)


def test_drive_letter_rejected(tmp_path):
    data = build_manual([{"name": "C:/evil.txt", "data": b"pwn", "method": 0}])
    archive = ZipArchive(data)
    with pytest.raises(UnsafePathError):
        extract_entry(archive, archive.entries[0], tmp_path)


def test_safe_target_allows_nested(tmp_path):
    target = safe_target(tmp_path, "a/b/c.txt")
    assert str(target).startswith(str(tmp_path.resolve()))


def test_symlink_not_extracted(tmp_path):
    buf_data = make_zipfile_archive({"link": b"target.txt"})
    # Rebuild with symlink mode via the manual builder instead.
    data = build_manual(
        [{"name": "link", "data": b"target.txt", "method": 0,
          "external_attr": 0o120777 << 16}]
    )
    archive = ZipArchive(data)
    assert archive.entries[0].is_symlink
    with pytest.raises(UnsafePathError):
        extract_entry(archive, archive.entries[0], tmp_path)
    assert not (tmp_path / "link").exists()


def test_no_overwrite_by_default(sample_archive, tmp_path):
    dest = tmp_path / "out"
    entry = sample_archive.find("hello.txt")
    extract_entry(sample_archive, entry, dest)
    with pytest.raises(UnsafePathError):
        extract_entry(sample_archive, entry, dest)


def test_overwrite_flag(sample_archive, tmp_path):
    dest = tmp_path / "out"
    entry = sample_archive.find("hello.txt")
    extract_entry(sample_archive, entry, dest)
    target = dest / "hello.txt"
    target.write_bytes(b"stale")
    extract_entry(sample_archive, entry, dest, overwrite=True)
    assert target.read_bytes() == b"Hello, ZipLens!\n"


def test_unix_mode_preserved(tmp_path):
    data = build_manual(
        [{"name": "run.sh", "data": b"#!/bin/sh\n", "method": 0,
          "external_attr": 0o100755 << 16}]
    )
    archive = ZipArchive(data)
    target = extract_entry(archive, archive.entries[0], tmp_path)
    assert target.stat().st_mode & 0o777 == 0o755
