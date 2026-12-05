"""CLI tests: exercise main() in-process with capsys."""

import json
import sys
from io import BytesIO

import pytest

from conftest import build_manual, make_zipfile_archive
from ziplens.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, main


def run_cli(argv, capsys):
    try:
        code = main(argv)
    except SystemExit as exc:
        code = exc.code
    out = capsys.readouterr()
    return code, out.out, out.err


def test_list_text(sample_zip, capsys):
    code, out, _err = run_cli(["list", str(sample_zip)], capsys)
    assert code == EXIT_OK
    assert "hello.txt" in out
    assert "docs/readme.md" in out
    assert "stored" in out and "deflate" in out


def test_list_json(sample_zip, capsys):
    code, out, _err = run_cli(["list", "--json", str(sample_zip)], capsys)
    assert code == EXIT_OK
    rows = json.loads(out)
    assert [r["name"] for r in rows] == [
        "hello.txt", "docs/readme.md", "empty.txt", "docs/"]
    assert rows[0]["crc32"] == f"{__import__('binascii').crc32(b'Hello, ZipLens!\n') & 0xFFFFFFFF:08x}"


def test_info_text(sample_zip, capsys):
    code, out, _err = run_cli(["info", str(sample_zip)], capsys)
    assert code == EXIT_OK
    assert "Entries:      4 (3 files, 1 directories)" in out
    assert "ZIP64:        no" in out


def test_info_json(sample_zip, capsys):
    code, out, _err = run_cli(["info", "--json", str(sample_zip)], capsys)
    payload = json.loads(out)
    assert payload["files"] == 3 and payload["directories"] == 1
    assert payload["total_uncompressed"] == 16 + 21 * 20


def test_verify_ok(sample_zip, capsys):
    code, out, _err = run_cli(["verify", str(sample_zip)], capsys)
    assert code == EXIT_OK
    assert "all 4 entries verified OK" in out


def test_verify_fail(tmp_path, capsys):
    data = bytearray(make_zipfile_archive({"a.txt": b"payload"}))
    data[30 + 5] ^= 0xFF
    path = tmp_path / "bad.zip"
    path.write_bytes(bytes(data))
    code, out, err = run_cli(["verify", str(path)], capsys)
    assert code == EXIT_ERROR
    assert "FAIL a.txt" in out
    assert "failed verification" in err


def test_check_ok(sample_zip, capsys):
    code, out, _err = run_cli(["check", str(sample_zip)], capsys)
    assert code == EXIT_OK
    assert out == ""


def test_check_fail(tmp_path, capsys):
    data = bytearray(make_zipfile_archive({"a.txt": b"payload"}))
    data[30 + 5] ^= 0xFF
    path = tmp_path / "bad.zip"
    path.write_bytes(bytes(data))
    code, _out, err = run_cli(["check", str(path)], capsys)
    assert code == EXIT_USAGE
    assert "FAIL a.txt" in err


def test_extract_cli(sample_zip, tmp_path, capsys):
    dest = tmp_path / "out"
    code, out, _err = run_cli(["extract", str(sample_zip), str(dest)], capsys)
    assert code == EXIT_OK
    assert (dest / "hello.txt").read_bytes() == b"Hello, ZipLens!\n"
    assert "4 entries extracted" in out


def test_extract_only_named(sample_zip, tmp_path, capsys):
    dest = tmp_path / "out"
    code, _out, _err = run_cli(
        ["extract", str(sample_zip), str(dest), "hello.txt"], capsys)
    assert code == EXIT_OK
    assert (dest / "hello.txt").exists()
    assert not (dest / "docs").exists()


def test_extract_traversal_warning(tmp_path, capsys):
    data = build_manual([
        {"name": "ok.txt", "data": b"ok", "method": 0},
        {"name": "../evil.txt", "data": b"pwn", "method": 0},
    ])
    path = tmp_path / "evil.zip"
    path.write_bytes(data)
    dest = tmp_path / "out"
    code, out, err = run_cli(["extract", str(path), str(dest)], capsys)
    assert code == EXIT_OK  # non-strict: warn and continue
    assert (dest / "ok.txt").exists()
    assert not (tmp_path / "evil.txt").exists()
    assert "warning" in err
    # Strict mode turns the skip into a failure.
    code, _out, _err = run_cli(
        ["extract", "--strict", str(path), str(tmp_path / "out2")], capsys)
    assert code == EXIT_ERROR


def test_missing_file(capsys):
    code, _out, err = run_cli(["list", "/nonexistent/nope.zip"], capsys)
    assert code == EXIT_USAGE
    assert "no such file" in err


def test_not_a_zip_cli(tmp_path, capsys):
    path = tmp_path / "junk.zip"
    path.write_bytes(b"garbage" * 10)
    code, _out, err = run_cli(["list", str(path)], capsys)
    assert code == EXIT_ERROR
    assert "End of Central Directory" in err


def test_stdin_list(monkeypatch, capsys):
    import types

    data = make_zipfile_archive({"a.txt": b"from stdin"})
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=BytesIO(data)))
    code, out, _err = run_cli(["list", "-"], capsys)
    assert code == EXIT_OK
    assert "a.txt" in out
