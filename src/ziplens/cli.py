"""Command-line interface for ZipLens.

Commands
--------
list      table of entries (name, method, sizes, CRC, modified)
info      archive summary: counts, totals, comment, ZIP64 flag
extract   extract entries into a directory (traversal-safe)
verify    CRC + size check of every entry, one line per entry
check     CI gate: exit 2 when any entry fails verification

``-`` as the archive path reads the archive from stdin. ``--json`` switches
list/info/verify output to machine-readable JSON.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ziplens import __version__
from ziplens.errors import UnsafePathError, UnsupportedEntryError, ZipLensError
from ziplens.extract import extract_entry
from ziplens.model import ZipEntry
from ziplens.parser import ZipArchive

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_ERROR = 1


def _load_archive(path: str) -> ZipArchive:
    if path == "-":
        return ZipArchive.from_fileobj(sys.stdin.buffer)
    return ZipArchive.from_path(path)


def _read_archive(path: str) -> ZipArchive:
    try:
        return _load_archive(path)
    except FileNotFoundError:
        print(f"ziplens: no such file: {path}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    except ZipLensError as exc:
        print(f"ziplens: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)


def _print_json(payload) -> None:
    print(json.dumps(payload, indent=2))


# -- list -----------------------------------------------------------------
def cmd_list(args: argparse.Namespace) -> int:
    archive = _read_archive(args.archive)
    entries = archive.entries
    if args.json:
        _print_json([e.to_dict() for e in entries])
        return EXIT_OK
    if not entries:
        print("(empty archive)")
        return EXIT_OK
    name_w = max(len(e.name) for e in entries)
    print(f"{'NAME':<{name_w}}  {'METHOD':<8}  {'SIZE':>10}  {'PACKED':>10}  {'CRC32':<8}  MODIFIED")
    for e in entries:
        modified = e.modified.strftime("%Y-%m-%d %H:%M") if e.modified else "-"
        print(
            f"{e.name:<{name_w}}  {e.method_name:<8}  "
            f"{e.size:>10}  {e.compressed_size:>10}  "
            f"{e.crc32:08x}  {modified}"
        )
    return EXIT_OK


# -- info -----------------------------------------------------------------
def cmd_info(args: argparse.Namespace) -> int:
    archive = _read_archive(args.archive)
    info = archive.info
    if args.json:
        _print_json(
            {
                "comment": info.comment,
                "is_zip64": info.is_zip64,
                "total_entries": info.total_entries,
                "files": info.file_count,
                "directories": info.dir_count,
                "total_uncompressed": info.total_uncompressed,
                "total_compressed": info.total_compressed,
            }
        )
        return EXIT_OK
    print(f"Entries:      {info.total_entries} "
          f"({info.file_count} files, {info.dir_count} directories)")
    print(f"Uncompressed: {info.total_uncompressed} bytes")
    print(f"Compressed:   {info.total_compressed} bytes")
    print(f"ZIP64:        {'yes' if info.is_zip64 else 'no'}")
    print(f"Comment:      {info.comment or '(none)'}")
    return EXIT_OK


# -- extract --------------------------------------------------------------
def cmd_extract(args: argparse.Namespace) -> int:
    archive = _read_archive(args.archive)
    destination = Path(args.dest)
    destination.mkdir(parents=True, exist_ok=True)
    wanted = set(args.entries) if args.entries else None
    extracted = 0
    warnings: list[str] = []
    errors: list[str] = []
    for entry in archive.entries:
        if wanted is not None and entry.name not in wanted:
            continue
        try:
            target = extract_entry(
                archive, entry, destination, overwrite=args.overwrite
            )
        except UnsafePathError as exc:
            message = str(exc)
            if args.strict:
                errors.append(message)
            else:
                warnings.append(message)
            continue
        except ZipLensError as exc:
            errors.append(f"{entry.name}: {exc}")
            continue
        extracted += 1
        if not args.quiet:
            print(f"extracted {target}")
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return EXIT_ERROR
    if not args.quiet:
        print(f"{extracted} entr{'y' if extracted == 1 else 'ies'} extracted")
    return EXIT_OK


# -- verify / check -------------------------------------------------------
def _verify_rows(archive: ZipArchive) -> list[tuple[ZipEntry, bool, str]]:
    return archive.verify_all()


def cmd_verify(args: argparse.Namespace) -> int:
    archive = _read_archive(args.archive)
    rows = _verify_rows(archive)
    bad = sum(1 for _e, ok, _r in rows if not ok)
    if args.json:
        _print_json(
            [
                {"name": e.name, "ok": ok, "detail": reason}
                for e, ok, reason in rows
            ]
        )
    else:
        for entry, ok, reason in rows:
            print(f"{'OK  ' if ok else 'FAIL'} {entry.name}  {reason}")
    if bad:
        print(f"{bad} of {len(rows)} entries failed verification", file=sys.stderr)
        return EXIT_ERROR
    if not args.json:
        print(f"all {len(rows)} entries verified OK")
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    """CI gate: quiet unless something fails; exit 2 on any failure."""
    archive = _read_archive(args.archive)
    rows = _verify_rows(archive)
    bad = [(e, r) for e, ok, r in rows if not ok]
    if bad:
        for entry, reason in bad:
            print(f"FAIL {entry.name}: {reason}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


# -- argument parsing -----------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ziplens",
        description="Inspect and safely extract ZIP archives (zero dependencies).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list entries in the archive")
    p_list.add_argument("archive", help="path to a .zip file, or - for stdin")
    p_list.add_argument("--json", action="store_true", help="JSON output")
    p_list.set_defaults(func=cmd_list)

    p_info = sub.add_parser("info", help="show archive summary")
    p_info.add_argument("archive", help="path to a .zip file, or - for stdin")
    p_info.add_argument("--json", action="store_true", help="JSON output")
    p_info.set_defaults(func=cmd_info)

    p_extract = sub.add_parser("extract", help="extract entries (traversal-safe)")
    p_extract.add_argument("archive", help="path to a .zip file")
    p_extract.add_argument("dest", help="destination directory")
    p_extract.add_argument("entries", nargs="*", help="only extract these entries")
    p_extract.add_argument("--overwrite", action="store_true")
    p_extract.add_argument("--strict", action="store_true",
                           help="treat skipped unsafe entries as errors")
    p_extract.add_argument("--quiet", "-q", action="store_true")
    p_extract.set_defaults(func=cmd_extract)

    p_verify = sub.add_parser("verify", help="verify CRC-32 and sizes of all entries")
    p_verify.add_argument("archive", help="path to a .zip file, or - for stdin")
    p_verify.add_argument("--json", action="store_true", help="JSON output")
    p_verify.set_defaults(func=cmd_verify)

    p_check = sub.add_parser("check", help="CI gate: exit 2 if any entry fails")
    p_check.add_argument("archive", help="path to a .zip file, or - for stdin")
    p_check.set_defaults(func=cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except UnsupportedEntryError as exc:
        print(f"ziplens: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
