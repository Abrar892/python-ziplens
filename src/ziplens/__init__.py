"""ZipLens — zero-dependency ZIP archive inspector CLI.

A hand-rolled ZIP parser: no ``zipfile`` module, just ``struct`` and ``zlib``.
Reads the End of Central Directory record, walks the central directory, and
decodes entries (stored and deflate) with CRC-32 verification.
"""

from ziplens.parser import ZipArchive
from ziplens.model import ZipEntry
from ziplens.errors import ZipLensError, NotAZipError, CorruptArchiveError

__all__ = [
    "ZipArchive",
    "ZipEntry",
    "ZipLensError",
    "NotAZipError",
    "CorruptArchiveError",
]

__version__ = "1.0.0"
