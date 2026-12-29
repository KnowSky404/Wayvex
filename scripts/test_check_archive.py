"""Offline D5 archive CLI checks using only inert, disposable payloads."""

import contextlib
import gzip
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from package_alpha import archive, digest


SCRIPT = Path(__file__).resolve().with_name("check_archive.py")
NAME = "wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu"
FILES = Path(__file__).with_name("alpha4-files.txt").read_text().splitlines()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "PRIVATE.tar.gz"
        self.raw = self.bundle(dict.fromkeys(FILES, b"x"))
        self.tar = gzip.decompress(self.raw)
        with tarfile.open(fileobj=io.BytesIO(self.tar)) as bundle:
            self.entries = {entry.name.removeprefix(NAME + "/"): entry for entry in bundle}
            self.end = bundle.offset

    def bundle(self, files):
        with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()):
            archive(Path(out), NAME, files)
            return (Path(out) / (NAME + ".tar.gz")).read_bytes()

    def cli(self, *args, status=1):
        result = subprocess.run([sys.executable, "-B", SCRIPT, *args], cwd=self.root,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stdout, b"" if status else b"Alpha archive matches\n")
        if status == 2:
            self.assertTrue(result.stderr)
            for token in (b"PRIVATE", digest(self.raw).encode()):
                self.assertNotIn(token, result.stderr)
        else:
            self.assertEqual(result.stderr, b"Alpha archive mismatch\n" if status else b"")

    def check(self, raw, status=1):
        self.path.write_bytes(raw)
        self.cli(self.path, digest(raw), status=status)

    def test_exact_digest_and_usage(self):
        self.assertEqual(len(FILES), 126)
        self.assertEqual(FILES, sorted(set(FILES)))
        self.check(self.raw, 0)
        self.assertEqual(list(self.root.iterdir()), [self.path])
        sha = digest(self.raw)
        for invalid in (sha[:-1], sha.upper(), "0" * 64, "PRIVATE"):
            self.cli(self.path, invalid)
        self.cli(self.path, status=2)
        self.cli(self.path, sha, "PRIVATE", status=2)

    def test_regular_unlinked_input_only(self):
        self.path.write_bytes(self.raw)
        link = self.root / "link"
        link.symlink_to(self.path)
        indirect = self.root / ".." / self.root.name / self.path.name
        for path in (link, self.root, self.root / "missing", indirect):
            self.cli(path, digest(self.raw))
        link.unlink()
        link.hardlink_to(self.path)
        self.cli(self.path, digest(self.raw))

    def test_even_self_consistent_inventory_changes_fail(self):
        files = dict.fromkeys(FILES, b"x")
        self.check(self.bundle({**files, "PRIVATE": b"extra"}))
        del files["README.md"]
        self.check(self.bundle(files))

    def test_canonical_headers_order_and_types(self):
        for field, value in (("mode", 0o644), ("uid", 1), ("gid", 1), ("mtime", 1),
                             ("type", tarfile.SYMTYPE), ("type", tarfile.LNKTYPE),
                             ("type", tarfile.XHDTYPE), ("name", "../PRIVATE")):
            with self.subTest(field=field):
                entry = tarfile.TarInfo(NAME + "/wayvex")
                entry.mode, entry.size = 0o755, 1
                setattr(entry, field, value)
                start = self.entries["wayvex"].offset
                self.check(gzip.compress(self.tar[:start] + entry.tobuf(tarfile.USTAR_FORMAT)
                                         + self.tar[start + 512:]))
        # The first two members each occupy a header and one data block.
        self.check(gzip.compress(self.tar[1024:2048] + self.tar[:1024] + self.tar[2048:]))
        self.check(gzip.compress(self.tar[:1024] + self.tar))

    def test_checksums_payload_padding_and_record_end(self):
        for offset in (0, self.entries["SHA256SUMS"].offset_data, 512, 513, self.end, -1):
            damaged = bytearray(self.tar)
            damaged[offset] ^= 1
            self.check(gzip.compress(damaged))
        self.check(gzip.compress(self.tar[:self.end]))
        self.check(gzip.compress(self.tar + bytes(tarfile.RECORDSIZE)))

    def test_one_complete_gzip_stream(self):
        for raw in (b"PRIVATE", self.raw[:-1], self.raw + b"\0", self.raw + gzip.compress(b""),
                    self.raw[:-8] + bytes(8)):
            self.check(raw)

    def test_size_boundaries(self):
        # A gzip comment changes the raw size without changing the tar bytes.
        prefix = self.raw[:3] + b"\x10" + self.raw[4:10]
        for extra in (0, 1):
            comment = b"x" * ((4 << 20) - len(self.raw) - 1 + extra)
            self.check(prefix + comment + b"\0" + self.raw[10:], status=extra)

        # Fill the last complete tar record below 16 MiB, including two end blocks.
        limit = (16 << 20) // tarfile.RECORDSIZE * tarfile.RECORDSIZE
        size = limit - self.entries["wayvex"].offset_data - 1024
        files = dict.fromkeys(FILES, b"x")
        for extra in (0, 1):
            files["wayvex"] = bytes(size + extra)
            self.check(self.bundle(files), status=extra)


if __name__ == "__main__":
    unittest.main()
