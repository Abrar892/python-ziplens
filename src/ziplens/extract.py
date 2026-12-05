"""Path-traversal-safe extraction.

ZIP entry names are untrusted input: a crafted archive can contain
``../../etc/passwd``, absolute paths, or Windows drive letters. Every name
is resolved against the destination directory and rejected unless the final
path stays inside it. Symlink entries are never materialised as links —
following them would let a later entry write outside the destination — so
they are skipped with a warning (or an error under ``--strict``).
"""

from __future__ import annotations

from pathlib import Path

from ziplens.errors import UnsafePathError
from ziplens.model import ZipEntry
from ziplens.parser import ZipArchive


def safe_target(destination: Path, name: str) -> Path:
    """Resolve *name* inside *destination*, rejecting escapes."""
    if name.startswith(("/", "\\")):
        raise UnsafePathError(f"absolute path in entry {name!r}")
    # A Windows drive letter such as C:/x or C:\\x.
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise UnsafePathError(f"drive-letter path in entry {name!r}")
    target = (destination / name).resolve()
    dest_resolved = destination.resolve()
    if target != dest_resolved and dest_resolved not in target.parents:
        raise UnsafePathError(f"entry {name!r} escapes the destination directory")
    return target


def extract_entry(
    archive: ZipArchive,
    entry: ZipEntry,
    destination: Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Extract one entry, creating parent directories as needed.

    Directories are created, regular files are written, and symlinks raise
    UnsafePathError (the caller decides whether that is fatal). Returns the
    path written.
    """
    target = safe_target(destination, entry.name)
    if entry.is_dir:
        target.mkdir(parents=True, exist_ok=True)
        return target
    if entry.is_symlink:
        raise UnsafePathError(
            f"symlink entry {entry.name!r} not extracted (would escape sandbox)"
        )
    data = archive.read(entry)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not overwrite:
        raise UnsafePathError(
            f"refusing to overwrite existing file {target} (use --overwrite)"
        )
    target.write_bytes(data)
    if entry.unix_mode is not None:
        try:
            target.chmod(entry.unix_mode)
        except (OSError, NotImplementedError):
            pass
    return target
