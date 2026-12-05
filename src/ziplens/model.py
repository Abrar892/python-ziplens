"""Data model for a parsed ZIP archive: one entry per file in the central
directory, plus archive-level metadata from the End of Central Directory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

#: Compression method numbers from the ZIP APPNOTE.
METHOD_STORED = 0
METHOD_DEFLATE = 8
METHOD_BZIP2 = 12
METHOD_LZMA = 14

METHOD_NAMES = {
    METHOD_STORED: "stored",
    METHOD_DEFLATE: "deflate",
    METHOD_BZIP2: "bzip2",
    METHOD_LZMA: "lzma",
}

#: General-purpose bit flags (APPNOTE section 4.4.4).
FLAG_ENCRYPTED = 0x0001
FLAG_DATA_DESCRIPTOR = 0x0008
FLAG_UTF8 = 0x0800


@dataclass(frozen=True)
class ZipEntry:
    """One file (or directory) from the central directory."""

    name: str
    method: int
    compressed_size: int
    size: int
    crc32: int
    modified: datetime | None
    external_attr: int
    comment: str
    is_dir: bool
    encrypted: bool
    has_data_descriptor: bool
    local_header_offset: int
    version_needed: int

    @property
    def method_name(self) -> str:
        return METHOD_NAMES.get(self.method, f"method-{self.method}")

    @property
    def compression_ratio(self) -> float:
        """Fraction of the original size saved by compression (0 for stored)."""
        if self.size == 0:
            return 0.0
        return 1.0 - self.compressed_size / self.size

    @property
    def is_symlink(self) -> bool:
        """Unix symlink bit in the external attributes (creator Unix only)."""
        mode = (self.external_attr >> 16) & 0o170000
        return mode == 0o120000

    @property
    def unix_mode(self) -> int | None:
        mode = (self.external_attr >> 16) & 0o7777
        return mode if mode else None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "method": self.method_name,
            "compressed_size": self.compressed_size,
            "size": self.size,
            "crc32": f"{self.crc32:08x}",
            "modified": self.modified.isoformat() if self.modified else None,
            "is_dir": self.is_dir,
            "encrypted": self.encrypted,
            "comment": self.comment,
            "unix_mode": f"{self.unix_mode:04o}" if self.unix_mode else None,
        }


@dataclass
class ZipArchiveInfo:
    """Archive-level metadata from the End of Central Directory record."""

    entries: list[ZipEntry] = field(default_factory=list)
    comment: str = ""
    is_zip64: bool = False
    total_entries: int = 0

    @property
    def total_compressed(self) -> int:
        return sum(e.compressed_size for e in self.entries)

    @property
    def total_uncompressed(self) -> int:
        return sum(e.size for e in self.entries)

    @property
    def file_count(self) -> int:
        return sum(1 for e in self.entries if not e.is_dir)

    @property
    def dir_count(self) -> int:
        return sum(1 for e in self.entries if e.is_dir)
