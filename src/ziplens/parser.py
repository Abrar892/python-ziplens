"""Hand-rolled ZIP parser.

Locates the End of Central Directory record (scanning the last 64 KiB so
prepended data — e.g. self-extracting archives — is tolerated), walks the
central directory, and decodes entries on demand. Only stored and deflate
entries can be read; anything else is reported, never silently skipped.

The parser reads the whole archive into memory. That is a deliberate
trade-off for a CLI inspector: archives it inspects are normally small, and
holding the bytes makes random access to local headers trivial. Streaming
extraction of gigabyte archives is out of scope.
"""

from __future__ import annotations

import struct
import zlib
from binascii import crc32
from datetime import datetime
from pathlib import Path

from ziplens.errors import (
    CorruptArchiveError,
    NotAZipError,
    UnsupportedEntryError,
)
from ziplens.model import (
    FLAG_DATA_DESCRIPTOR,
    FLAG_ENCRYPTED,
    FLAG_UTF8,
    METHOD_DEFLATE,
    METHOD_STORED,
    ZipArchiveInfo,
    ZipEntry,
)

EOCD_SIG = 0x06054B50
EOCD_LEN = 22
EOCD_STRUCT = struct.Struct("<IHHHHIIH")

ZIP64_EOCD_LOCATOR_SIG = 0x07064B50
ZIP64_EOCD_LOCATOR_LEN = 20
ZIP64_EOCD_LOCATOR_STRUCT = struct.Struct("<IIQI")

ZIP64_EOCD_SIG = 0x06064B50
ZIP64_EOCD_STRUCT = struct.Struct("<IQHHIIQQQQ")

CENTRAL_SIG = 0x02014B50
CENTRAL_LEN = 46
CENTRAL_STRUCT = struct.Struct("<IHHHHHHIIIHHHHHII")

LOCAL_SIG = 0x04034B50
LOCAL_LEN = 30
LOCAL_STRUCT = struct.Struct("<IHHHHHIIIHH")

DATA_DESCRIPTOR_SIG = 0x08074B50

EXTRA_ZIP64 = 0x0001

# An EOCD comment is at most 64 KiB, so the record can only live in the
# last 64 KiB + 22 bytes of the file.
EOCD_SEARCH_WINDOW = 65535 + EOCD_LEN

U32_MAX = 0xFFFFFFFF
U16_MAX = 0xFFFF


def _decode_dos_datetime(dos_time: int, dos_date: int) -> datetime | None:
    second = (dos_time & 0x1F) * 2
    minute = (dos_time >> 5) & 0x3F
    hour = (dos_time >> 11) & 0x1F
    day = dos_date & 0x1F
    month = (dos_date >> 5) & 0x0F
    year = ((dos_date >> 9) & 0x7F) + 1980
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None


def _parse_zip64_extra(extra: bytes, entry: dict) -> None:
    """Apply ZIP64 extra field (0x0001) values to a central-directory dict.

    Values appear in a fixed order, only for fields holding the 0xFFFF...F
    placeholder: uncompressed size, compressed size, local header offset,
    then starting disk number.
    """
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + size > len(extra):
            break
        body = extra[pos : pos + size]
        pos += size
        if tag != EXTRA_ZIP64:
            continue
        cursor = 0
        if entry["size"] == U32_MAX and cursor + 8 <= size:
            entry["size"] = struct.unpack_from("<Q", body, cursor)[0]
            cursor += 8
        if entry["compressed_size"] == U32_MAX and cursor + 8 <= size:
            entry["compressed_size"] = struct.unpack_from("<Q", body, cursor)[0]
            cursor += 8
        if entry["local_header_offset"] == U32_MAX and cursor + 8 <= size:
            entry["local_header_offset"] = struct.unpack_from("<Q", body, cursor)[0]
            cursor += 8
        if entry["disk_start"] == U16_MAX and cursor + 4 <= size:
            entry["disk_start"] = struct.unpack_from("<I", body, cursor)[0]
            cursor += 4


class ZipArchive:
    """A parsed ZIP archive backed by its raw bytes."""

    def __init__(self, data: bytes):
        self._data = data
        self.info = self._parse()

    # -- constructors ----------------------------------------------------
    @classmethod
    def from_path(cls, path: str | Path) -> "ZipArchive":
        return cls(Path(path).read_bytes())

    @classmethod
    def from_fileobj(cls, fileobj) -> "ZipArchive":
        return cls(fileobj.read())

    # -- accessors -------------------------------------------------------
    @property
    def entries(self) -> list[ZipEntry]:
        return self.info.entries

    @property
    def comment(self) -> str:
        return self.info.comment

    def find(self, name: str) -> ZipEntry | None:
        for entry in self.entries:
            if entry.name == name:
                return entry
        return None

    # -- reading ---------------------------------------------------------
    def read(self, entry: ZipEntry) -> bytes:
        """Return the decompressed bytes of *entry*, verifying size and CRC."""
        if entry.encrypted:
            raise UnsupportedEntryError(f"entry {entry.name!r} is encrypted")
        if entry.method not in (METHOD_STORED, METHOD_DEFLATE):
            raise UnsupportedEntryError(
                f"entry {entry.name!r} uses unsupported method "
                f"{entry.method} ({entry.method_name})"
            )
        if entry.is_dir:
            return b""

        raw = self._read_compressed(entry)
        if entry.method == METHOD_STORED:
            data = raw
        else:
            try:
                data = zlib.decompressobj(-15).decompress(raw)
            except zlib.error as exc:
                raise CorruptArchiveError(
                    f"entry {entry.name!r}: deflate stream is corrupt ({exc})"
                ) from exc
        if len(data) != entry.size:
            raise CorruptArchiveError(
                f"entry {entry.name!r}: decompressed size {len(data)} "
                f"!= central directory size {entry.size}"
            )
        if crc32(data) & 0xFFFFFFFF != entry.crc32:
            raise CorruptArchiveError(
                f"entry {entry.name!r}: CRC-32 mismatch "
                f"(computed {crc32(data) & 0xFFFFFFFF:08x}, "
                f"expected {entry.crc32:08x})"
            )
        return data

    def verify(self, entry: ZipEntry) -> tuple[bool, str]:
        """Check one entry's integrity; returns (ok, reason)."""
        try:
            self.read(entry)
        except UnsupportedEntryError as exc:
            return False, f"unsupported: {exc}"
        except (CorruptArchiveError, struct.error, IndexError) as exc:
            return False, str(exc)
        return True, "ok"

    def verify_all(self) -> list[tuple[ZipEntry, bool, str]]:
        return [(e, *self.verify(e)) for e in self.entries]

    # -- parsing ---------------------------------------------------------
    def _parse(self) -> ZipArchiveInfo:
        eocd_offset, eocd = self._find_eocd()
        is_zip64 = False
        total_entries = eocd["entries_total"]
        cd_offset = eocd["cd_offset"]
        cd_size = eocd["cd_size"]

        if (
            total_entries == U16_MAX
            or cd_offset == U32_MAX
            or cd_size == U32_MAX
        ):
            total_entries, cd_offset, cd_size = self._parse_zip64_eocd(eocd_offset)
            is_zip64 = True

        entries = self._parse_central_directory(cd_offset, cd_size, total_entries)
        return ZipArchiveInfo(
            entries=entries,
            comment=eocd["comment"],
            is_zip64=is_zip64,
            total_entries=total_entries,
        )

    def _find_eocd(self) -> tuple[int, dict]:
        data = self._data
        start = max(0, len(data) - EOCD_SEARCH_WINDOW)
        # A comment may itself contain the EOCD signature bytes, so scan
        # backwards from the end and accept the first candidate whose
        # declared comment length lands exactly on the end of the file.
        search_from = len(data)
        while True:
            offset = data.rfind(b"PK\x05\x06", start, search_from)
            if offset < 0 or offset + EOCD_LEN > len(data):
                raise NotAZipError(
                    "no End of Central Directory record found "
                    "(not a ZIP archive, or truncated)"
                )
            fields = EOCD_STRUCT.unpack_from(data, offset)
            (
                _sig,
                disk,
                cd_disk,
                entries_disk,
                entries_total,
                cd_size,
                cd_offset,
                comment_len,
            ) = fields
            if offset + EOCD_LEN + comment_len == len(data):
                break
            search_from = offset  # keep scanning for an earlier candidate
        if disk != 0 or cd_disk != 0:
            raise UnsupportedEntryError(
                "multi-disk archives are not supported "
                f"(disk {disk}, central directory on disk {cd_disk})"
            )
        comment_start = offset + EOCD_LEN
        comment = data[comment_start : comment_start + comment_len].decode(
            "utf-8", errors="replace"
        )
        return offset, {
            "entries_total": entries_total,
            "cd_size": cd_size,
            "cd_offset": cd_offset,
            "comment": comment,
            "entries_disk": entries_disk,
        }

    def _parse_zip64_eocd(self, eocd_offset: int) -> tuple[int, int, int]:
        locator_offset = eocd_offset - ZIP64_EOCD_LOCATOR_LEN
        if locator_offset < 0:
            raise CorruptArchiveError("ZIP64 locator missing before EOCD")
        fields = ZIP64_EOCD_LOCATOR_STRUCT.unpack_from(self._data, locator_offset)
        sig, _disk, zip64_offset, _total_disks = fields
        if sig != ZIP64_EOCD_LOCATOR_SIG:
            raise CorruptArchiveError(
                "ZIP64 locator signature missing before EOCD "
                "(central directory counts use 0xFFFF placeholders)"
            )
        if zip64_offset + ZIP64_EOCD_STRUCT.size > len(self._data):
            raise CorruptArchiveError("ZIP64 End of Central Directory is truncated")
        zfields = ZIP64_EOCD_STRUCT.unpack_from(self._data, zip64_offset)
        if zfields[0] != ZIP64_EOCD_SIG:
            raise CorruptArchiveError("ZIP64 End of Central Directory signature mismatch")
        (
            _sig,
            _size,
            _ver_made,
            _ver_needed,
            _disk,
            _cd_disk,
            _entries_disk,
            entries_total,
            cd_size,
            cd_offset,
        ) = zfields
        return entries_total, cd_offset, cd_size

    def _parse_central_directory(
        self, cd_offset: int, cd_size: int, total_entries: int
    ) -> list[ZipEntry]:
        data = self._data
        if cd_offset + cd_size > len(data):
            raise CorruptArchiveError(
                "central directory runs past end of file "
                f"(offset {cd_offset}, size {cd_size}, file {len(data)} bytes)"
            )
        entries: list[ZipEntry] = []
        pos = cd_offset
        end = cd_offset + cd_size
        while pos < end:
            if pos + CENTRAL_LEN > len(data):
                raise CorruptArchiveError("central directory entry is truncated")
            fields = CENTRAL_STRUCT.unpack_from(data, pos)
            if fields[0] != CENTRAL_SIG:
                raise CorruptArchiveError(
                    f"bad central directory signature at offset {pos} "
                    f"(expected PK\\x01\\x02)"
                )
            (
                _sig,
                _ver_made,
                version_needed,
                flags,
                method,
                mod_time,
                mod_date,
                crc,
                comp_size,
                size,
                name_len,
                extra_len,
                comment_len,
                disk_start,
                _int_attr,
                ext_attr,
                local_offset,
            ) = fields
            body_start = pos + CENTRAL_LEN
            body_end = body_start + name_len + extra_len + comment_len
            if body_end > len(data):
                raise CorruptArchiveError("central directory entry body is truncated")
            raw_name = data[body_start : body_start + name_len]
            extra = data[body_start + name_len : body_start + name_len + extra_len]
            raw_comment = data[body_start + name_len + extra_len : body_end]
            encoding = "utf-8" if flags & FLAG_UTF8 else "cp437"
            name = raw_name.decode(encoding, errors="replace")
            comment = raw_comment.decode(encoding, errors="replace")

            entry_dict = {
                "size": size,
                "compressed_size": comp_size,
                "local_header_offset": local_offset,
                "disk_start": disk_start,
            }
            _parse_zip64_extra(extra, entry_dict)

            entries.append(
                ZipEntry(
                    name=name,
                    method=method,
                    compressed_size=entry_dict["compressed_size"],
                    size=entry_dict["size"],
                    crc32=crc,
                    modified=_decode_dos_datetime(mod_time, mod_date),
                    external_attr=ext_attr,
                    comment=comment,
                    is_dir=name.endswith("/"),
                    encrypted=bool(flags & FLAG_ENCRYPTED),
                    has_data_descriptor=bool(flags & FLAG_DATA_DESCRIPTOR),
                    local_header_offset=entry_dict["local_header_offset"],
                    version_needed=version_needed,
                )
            )
            pos = body_end

        if len(entries) != total_entries:
            raise CorruptArchiveError(
                f"central directory holds {len(entries)} entries "
                f"but EOCD declares {total_entries}"
            )
        return entries

    def _read_compressed(self, entry: ZipEntry) -> bytes:
        offset = entry.local_header_offset
        if offset + LOCAL_LEN > len(self._data):
            raise CorruptArchiveError(
                f"entry {entry.name!r}: local header offset {offset} "
                "is past end of file"
            )
        fields = LOCAL_STRUCT.unpack_from(self._data, offset)
        if fields[0] != LOCAL_SIG:
            raise CorruptArchiveError(
                f"entry {entry.name!r}: bad local header signature at {offset}"
            )
        name_len, extra_len = fields[9], fields[10]
        data_start = offset + LOCAL_LEN + name_len + extra_len
        data_end = data_start + entry.compressed_size
        if data_end > len(self._data):
            raise CorruptArchiveError(
                f"entry {entry.name!r}: compressed data runs past end of file"
            )
        return self._data[data_start:data_end]
