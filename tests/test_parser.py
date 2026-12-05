"""Parser tests: structure, reading, corruption, ZIP64, descriptors."""

import binascii
import struct
import zipfile
from io import BytesIO

import pytest

from conftest import build_manual, make_zipfile_archive
from ziplens.errors import (
    CorruptArchiveError,
    NotAZipError,
    UnsupportedEntryError,
    ZipLensError,
)
from ziplens.parser import ZipArchive


def test_parse_zipfile_archive(sample_archive):
    names = [e.name for e in sample_archive.entries]
    assert names == ["hello.txt", "docs/readme.md", "empty.txt", "docs/"]
    hello = sample_archive.find("hello.txt")
    assert hello.method_name == "stored"
    assert hello.size == 16
    assert sample_archive.read(hello) == b"Hello, ZipLens!\n"
    readme = sample_archive.find("docs/readme.md")
    assert readme.method_name == "deflate"
    assert sample_archive.read(readme) == b"# Sample\n\nSome text.\n" * 20
    assert sample_archive.read(sample_archive.find("empty.txt")) == b""
    assert sample_archive.find("docs/").is_dir
    assert sample_archive.read(sample_archive.find("docs/")) == b""


def test_archive_info_totals(sample_archive):
    info = sample_archive.info
    assert info.total_entries == 4
    assert info.file_count == 3
    assert info.dir_count == 1
    assert info.total_uncompressed == 16 + 21 * 20 + 0
    assert not info.is_zip64
    assert info.comment == ""


def test_dos_datetime_parsed():
    data = build_manual([{"name": "a.txt", "data": b"x", "method": 0}])
    entry = ZipArchive(data).entries[0]
    assert entry.modified is not None
    assert (entry.modified.year, entry.modified.month, entry.modified.day) == (
        2024, 5, 6)
    assert (entry.modified.hour, entry.modified.minute, entry.modified.second) == (
        7, 8, 10)


def test_not_a_zip():
    with pytest.raises(NotAZipError):
        ZipArchive(b"this is definitely not a zip archive" * 4)


def test_truncated_archive():
    data = make_zipfile_archive({"a.txt": b"hello"})
    with pytest.raises(ZipLensError):
        ZipArchive(data[: len(data) // 2])


def test_empty_bytes():
    with pytest.raises(NotAZipError):
        ZipArchive(b"")


def test_archive_comment():
    data = build_manual(
        [{"name": "a.txt", "data": b"x", "method": 0}],
        comment=b"PK\x05\x06 looks like a signature",
    )
    archive = ZipArchive(data)
    assert archive.comment == "PK\x05\x06 looks like a signature"
    assert len(archive.entries) == 1


def test_prepended_junk_tolerated():
    data = build_manual(
        [{"name": "a.txt", "data": b"data", "method": 0}],
        prepend=b"#!/bin/sh\necho self-extracting\n",
    )
    assert ZipArchive(data).read(ZipArchive(data).entries[0]) == b"data"


def test_data_descriptor_entries():
    data = build_manual(
        [{"name": "streamed.txt", "data": b"streamed " * 100, "flags": 0x08}]
    )
    archive = ZipArchive(data)
    entry = archive.entries[0]
    assert entry.has_data_descriptor
    assert archive.read(entry) == b"streamed " * 100
    assert archive.verify(entry)[0] is True


def test_zip64_extra_field():
    data = build_manual(
        [{"name": "big.txt", "data": b"z" * 500, "zip64": True}]
    )
    archive = ZipArchive(data)
    assert not archive.info.is_zip64  # plain EOCD; only the entry is ZIP64
    entry = archive.entries[0]
    assert entry.size == 500
    assert archive.read(entry) == b"z" * 500


def test_zip64_eocd_record():
    # Archive whose EOCD uses 0xFFFF placeholders + a real ZIP64 EOCD record.
    dos_time, dos_date = 0, 0x0021
    name = b"a.txt"
    payload = b"hello zip64"
    comp = payload  # stored
    crc = binascii.crc32(payload) & 0xFFFFFFFF
    out = bytearray()
    out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0,
                       dos_time, dos_date, crc, len(comp), len(payload),
                       len(name), 0)
    out += name + comp
    cd_offset = len(out)
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0,
                          dos_time, dos_date, crc, len(comp), len(payload),
                          len(name), 0, 0, 0, 0, 0, 0) + name
    out += central
    cd_size = len(central)
    zip64_offset = len(out)
    out += struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1,
                       cd_size, cd_offset)
    out += struct.pack("<IIQI", 0x07064B50, 0, zip64_offset, 1)
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF,
                       0xFFFFFFFF, 0xFFFFFFFF, 0)
    archive = ZipArchive(bytes(out))
    assert archive.info.is_zip64
    assert archive.read(archive.entries[0]) == payload


def test_crc_mismatch_detected():
    data = bytearray(make_zipfile_archive({"a.txt": (b"payload", zipfile.ZIP_STORED)}))
    # Local header at 0: 30 bytes, then name "a.txt", then the payload.
    data[30 + 5] ^= 0xFF
    archive = ZipArchive(bytes(data))
    ok, reason = archive.verify(archive.entries[0])
    assert not ok
    assert "CRC" in reason
    with pytest.raises(CorruptArchiveError):
        archive.read(archive.entries[0])


def test_deflate_corruption_detected():
    data = bytearray(make_zipfile_archive({"a.txt": b"A" * 1000}))
    # Flip a byte deep inside the deflate stream (after local header + name).
    data[30 + 5 + 10] ^= 0xFF
    archive = ZipArchive(bytes(data))
    ok, _reason = archive.verify(archive.entries[0])
    assert not ok


def test_encrypted_entry():
    data = build_manual([{"name": "secret.txt", "data": b"x", "flags": 0x0001}])
    archive = ZipArchive(data)
    assert archive.entries[0].encrypted
    with pytest.raises(UnsupportedEntryError):
        archive.read(archive.entries[0])
    ok, reason = archive.verify(archive.entries[0])
    assert not ok and "encrypted" in reason


def test_unsupported_method_bzip2():
    data = make_zipfile_archive({"a.txt": (b"hello bzip2", zipfile.ZIP_BZIP2)})
    archive = ZipArchive(data)
    assert archive.entries[0].method_name == "bzip2"
    with pytest.raises(UnsupportedEntryError):
        archive.read(archive.entries[0])


def test_multi_disk_rejected():
    data = build_manual([{"name": "a.txt", "data": b"x"}], eocd_disk=1)
    with pytest.raises(UnsupportedEntryError):
        ZipArchive(data)


def test_central_count_mismatch():
    data = build_manual(
        [{"name": "a.txt", "data": b"x"}, {"name": "b.txt", "data": b"y"}],
        eocd_entries=3,
    )
    with pytest.raises(CorruptArchiveError):
        ZipArchive(data)


def test_bad_central_signature():
    data = bytearray(build_manual([{"name": "a.txt", "data": b"x", "method": 0}]))
    # Central directory starts right after the local header + name + data.
    cd_start = 30 + 5 + 1
    data[cd_start] ^= 0xFF
    with pytest.raises(CorruptArchiveError):
        ZipArchive(bytes(data))


def test_symlink_detection():
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (0o120777 << 16)  # symlink, rwxrwxrwx
        zf.writestr(info, "target.txt")
    archive = ZipArchive(buf.getvalue())
    assert archive.entries[0].is_symlink
    assert archive.entries[0].unix_mode == 0o777


def test_find_missing_returns_none(sample_archive):
    assert sample_archive.find("nope.txt") is None


def test_verify_all_mixed():
    good = make_zipfile_archive({"good.txt": b"fine"})
    bad = bytearray(good)
    bad[30 + 8] ^= 0xFF  # corrupt "good.txt" payload byte
    archive = ZipArchive(bytes(bad))
    rows = archive.verify_all()
    assert len(rows) == 1
    assert rows[0][1] is False
