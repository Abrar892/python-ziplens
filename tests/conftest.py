"""Shared fixtures: archives built with the stdlib ``zipfile`` module (test
code only — the library itself never imports it) and a hand-rolled builder
for malformed, ZIP64 and data-descriptor archives.
"""

from __future__ import annotations

import binascii
import struct
import zipfile
import zlib
from io import BytesIO
from pathlib import Path

import pytest

from ziplens.parser import ZipArchive


def make_zipfile_archive(entries: dict[str, bytes | tuple[bytes, int]]) -> bytes:
    """Build an archive with stdlib zipfile. Values are bytes (deflate) or
    (bytes, compression-method) tuples."""
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, value in entries.items():
            if isinstance(value, tuple):
                data, method = value
            else:
                data, method = value, zipfile.ZIP_DEFLATED
            zf.writestr(name, data, compress_type=method)
    return buf.getvalue()


def _dos_time_date() -> tuple[int, int]:
    # 2024-05-06 07:08:10
    dos_time = (7 << 11) | (8 << 5) | (10 // 2)
    dos_date = ((2024 - 1980) << 9) | (5 << 5) | 6
    return dos_time, dos_date


def build_manual(
    entries: list[dict],
    comment: bytes = b"",
    prepend: bytes = b"",
    eocd_entries: int | None = None,
    eocd_disk: int = 0,
) -> bytes:
    """Hand-build a ZIP archive from entry dicts.

    Keys: name, data, method (default 8), flags (default 0), crc (default
    computed), extra (central-dir extra, default b""), local_extra (default
    b""), entry_comment (default b""), zip64 (default False).
    """
    dos_time, dos_date = _dos_time_date()
    out = bytearray(prepend)
    central = bytearray()
    for e in entries:
        name = e["name"].encode("utf-8")
        data: bytes = e["data"]
        method = e.get("method", 8)
        flags = e.get("flags", 0)
        if method == 8:
            comp = zlib.compress(data)[2:-4]  # raw deflate stream
        else:
            comp = data
        crc = e.get("crc", binascii.crc32(data) & 0xFFFFFFFF)
        local_extra = e.get("local_extra", b"")
        entry_comment = e.get("entry_comment", b"")
        offset = len(out)
        has_descriptor = bool(flags & 0x08)
        if e.get("zip64"):
            extra = struct.pack("<HHQQQ", 0x0001, 24, len(data), len(comp), offset)
        else:
            extra = e.get("extra", b"")
        out += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            flags,
            method,
            dos_time,
            dos_date,
            0 if has_descriptor else crc,
            0 if has_descriptor else len(comp),
            0 if has_descriptor else len(data),
            len(name),
            len(local_extra),
        )
        out += name + local_extra + comp
        if has_descriptor:
            out += struct.pack("<IIII", 0x08074B50, crc, len(comp), len(data))
        if e.get("zip64"):
            c_size = c_comp = c_offset = 0xFFFFFFFF
        else:
            c_size, c_comp, c_offset = len(data), len(comp), offset
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            flags,
            method,
            dos_time,
            dos_date,
            crc,
            c_comp,
            c_size,
            len(name),
            len(extra),
            len(entry_comment),
            0,
            0,
            e.get("external_attr", 0),
            c_offset,
        )
        central += name + extra + entry_comment
    cd_offset = len(out)
    out += central
    total = len(entries) if eocd_entries is None else eocd_entries
    out += struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        eocd_disk,
        eocd_disk,
        total,
        total,
        len(central),
        cd_offset,
        len(comment),
    )
    out += comment
    return bytes(out)


@pytest.fixture
def sample_zip(tmp_path: Path) -> Path:
    """A small archive on disk: stored + deflate + empty + directory."""
    data = make_zipfile_archive(
        {
            "hello.txt": (b"Hello, ZipLens!\n", zipfile.ZIP_STORED),
            "docs/readme.md": b"# Sample\n\nSome text.\n" * 20,
            "empty.txt": b"",
            "docs/": b"",
        }
    )
    path = tmp_path / "sample.zip"
    path.write_bytes(data)
    return path


@pytest.fixture
def sample_archive(sample_zip: Path) -> ZipArchive:
    return ZipArchive.from_path(sample_zip)
