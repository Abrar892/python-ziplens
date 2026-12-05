# ZipLens — ZIP Archive Inspector CLI

A zero-dependency ZIP inspector written in pure Python. It parses the ZIP
format by hand — no `zipfile` module anywhere in the library — so it can
tell you exactly what is inside an archive, whether every entry is intact,
and extract it without letting a crafted archive write outside the target
directory.

## Why this exists

Every language ships a ZIP library, so most people never look at the format.
ZipLens exists to show the format itself: the End of Central Directory
record, the central directory, local file headers, data descriptors, ZIP64
extra fields, and CRC-32 verification — implemented from the APPNOTE spec
with `struct` and `zlib` and nothing else.

## Features

- **List** entries with method, sizes, CRC-32 and modification time
- **Inspect** archive metadata: entry counts, totals, comment, ZIP64 flag
- **Verify** every entry's CRC-32 and decompressed size
- **Extract** with path-traversal protection (`../`, absolute paths, drive
  letters, and symlinks are refused, never followed)
- **CI gate** (`check`): silent on success, exit code 2 on any failure
- **JSON output** on `list`, `info` and `verify`
- **stdin support**: pass `-` as the archive path
- Handles stored and deflate entries, data descriptors (bit 3), ZIP64
  extra fields and ZIP64 EOCD records, and archives with prepended data
  (e.g. self-extracting archives)

## Installation

```bash
pip install .
```

Requires Python 3.9+ and nothing else. The `ziplens` command is installed
on your PATH; `python -m ziplens` works too.

## Usage

```bash
# List what's inside
ziplens list release.zip
ziplens list --json release.zip

# Archive summary
ziplens info release.zip

# Check integrity (CRC-32 + sizes, one line per entry)
ziplens verify release.zip

# CI gate: exit 0 if clean, exit 2 if anything fails
ziplens check release.zip

# Extract safely into ./out (unsafe entries are skipped with a warning)
ziplens extract release.zip ./out
ziplens extract --strict release.zip ./out   # unsafe entries are errors
ziplens extract release.zip ./out docs/guide.txt   # only named entries

# Read an archive from a pipe
cat release.zip | ziplens list -
```

## Design decisions

1. **Parse from the End of Central Directory, not the local headers.**
   The central directory is the archive's index of record; walking it
   forward from the first local header would trust data that a trailing
   garbage or a second archive could forge.
2. **Trust the central directory for sizes, verify against the data.**
   When the data-descriptor flag (bit 3) is set, local-header sizes are
   zero by design, so the central directory is the only source of truth.
   Every read then checks decompressed length and CRC-32 independently.
3. **The whole archive is read into memory.** A CLI inspector normally
   handles small archives, and holding the bytes makes random access to
   local headers trivial. Streaming extraction of multi-gigabyte archives
   is deliberately out of scope.
4. **Extraction never follows a name out of the destination.** Entry
   names are untrusted input. Each resolved target must stay inside the
   destination directory, and symlink entries are refused outright —
   materialising one would let a later entry write through it.
5. **Unsupported is an error, not a silent skip.** Encrypted entries,
   unknown compression methods and multi-disk archives are reported as
   such by `verify` instead of being quietly ignored.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success (for `check`: archive is clean) |
| 1 | Runtime error — unreadable archive, corrupt entry, failed extraction |
| 2 | Usage error, or `check` found a failing entry |

## Running the tests

```bash
pip install pytest
python -m pytest
```

The suite (50+ tests) builds fixtures with the stdlib `zipfile` module
and with a hand-rolled builder for malformed archives, CRC corruption,
data descriptors, ZIP64 records, and traversal attacks. The library under
test never imports `zipfile`.

## Project layout

```
src/ziplens/
  __init__.py   public API
  model.py      ZipEntry / ZipArchiveInfo dataclasses
  parser.py     EOCD + central directory parser, entry reader
  extract.py    traversal-safe extraction
  cli.py        argparse interface (list/info/extract/verify/check)
tests/
  conftest.py       zipfile fixtures + hand-rolled archive builder
  test_parser.py    parsing, corruption, ZIP64, descriptors
  test_extract.py   traversal, symlinks, overwrite policy
  test_cli.py       end-to-end CLI behaviour
```

## License

MIT — see [LICENSE](LICENSE).
