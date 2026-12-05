"""Error types for ZipLens. All archive problems raise a ZipLensError so the
CLI can report a clean message and a CI-friendly exit code.
"""


class ZipLensError(Exception):
    """Base class for every ZipLens failure."""


class NotAZipError(ZipLensError):
    """No End of Central Directory record could be found."""


class CorruptArchiveError(ZipLensError):
    """The archive structure is present but internally inconsistent."""


class UnsupportedEntryError(ZipLensError):
    """An entry uses a feature ZipLens deliberately does not implement
    (encryption, an unknown compression method, multi-disk archives)."""


class UnsafePathError(ZipLensError):
    """An entry name would escape the extraction directory."""
