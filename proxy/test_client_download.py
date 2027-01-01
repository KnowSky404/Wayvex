"""Offline E5 download checks on synthetic files."""

from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from client_download import DownloadError, LIMIT, digest, inspect_file


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        self.root = self.home / "output"
        self.root.mkdir(mode=0o700)
        self.file = self.root / "partial"
        self.file.write_bytes(b"abc")
        self.file.chmod(0o600)

    def inspect(self, size=3, check=lambda: None):
        return inspect_file(self.file, size, check)

    def rejected(self, stage="output"):
        return self.assertRaisesRegex(DownloadError, f"^{stage}$")

    def test_digest_is_exact_ascii_hex(self):
        value = "aBcDef0123456789" * 4
        self.assertEqual(digest(value), value.lower())
        for wrong in (None, True, value.encode(), "", value[:-1], value + "f",
                      value + "\n", " " + value[1:], "g" * 64, "９" * 64):
            with self.rejected("digest"):
                digest(wrong)

    def test_metadata_and_content_across_reads_and_rename(self):
        os.utime(self.file, (1, 2))
        before = self.file.stat()
        item = self.inspect()
        self.assertEqual(item.sha256, sha256(b"abc").hexdigest())
        for key in ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns"):
            self.assertEqual(getattr(item, key), getattr(before, "st_" + key))
        self.assertEqual(self.inspect(), item)
        with self.assertRaises(FrozenInstanceError):
            item.size = 9
        self.file = self.file.rename(self.root / "file.bin")
        final = self.inspect()
        self.assertEqual(final, replace(item, ctime_ns=final.ctime_ns))
        self.file.write_bytes(b"xyz")
        self.assertNotEqual(self.inspect(), final)

    def test_lengths_and_inclusive_maximum(self):
        self.assertEqual(LIMIT, 64 * 1024 * 1024)
        for size in (None, False, 3.0, -1, 2, 4, LIMIT + 1):
            with self.rejected("length"):
                self.inspect(size)
        self.file.write_bytes(b"")
        self.assertEqual(self.inspect(0).sha256, sha256(b"").hexdigest())
        os.truncate(self.file, LIMIT)
        expected = sha256()
        for _ in range(64):
            expected.update(bytes(1024 * 1024))
        self.assertEqual(self.inspect(LIMIT).sha256, expected.hexdigest())
        os.truncate(self.file, LIMIT + 1)
        with self.rejected("length"):
            self.inspect(LIMIT + 1)

    def test_unsafe_permissions_parent_and_ancestor_links(self):
        for path, normal, modes in ((self.file, 0o600, (0o400, 0o700, 0o640, 0o4600)),
                                    (self.root, 0o700, (0o750, 0o770)),
                                    (self.home, 0o700, (0o720,))):
            for mode in modes:
                path.chmod(mode)
                with self.rejected():
                    self.inspect()
                path.chmod(normal)
        other = self.root.rename(self.home / "other")
        self.root.symlink_to(other)
        with self.rejected():
            self.inspect()

    def test_missing_linked_or_special_entry_never_read(self):
        other = self.root / "other"
        os.link(self.file, other)
        with patch("os.read", side_effect=AssertionError):
            with self.rejected():
                self.inspect()
            self.file.unlink()
            with self.rejected():
                self.inspect()
            self.file.symlink_to(other)
            with self.rejected():
                self.inspect()
            other.unlink()
            with self.rejected():
                self.inspect()
            self.file.unlink()
            os.mkfifo(self.file, 0o600)
            with self.rejected():
                self.inspect()
            self.file.unlink()
            self.file.mkdir()
            with self.rejected():
                self.inspect()

    def test_foreign_owner_and_failed_open(self):
        lstat = os.lstat

        def foreign(name, **kwargs):
            info = lstat(name, **kwargs)
            if name != self.file.name:
                return info
            fields = list(info)
            fields[stat.ST_UID] += 1
            return os.stat_result(fields)

        with patch("os.lstat", foreign), patch("os.read", side_effect=AssertionError), self.rejected():
            self.inspect()

        original = os.open

        def deny(path, flags, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/self/fd/"):
                raise PermissionError("private")
            return original(path, flags, **kwargs)

        before = set(os.listdir("/proc/self/fd"))
        with patch("os.open", deny), self.rejected():
            self.inspect()
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_substitution_between_lstat_and_open(self):
        original = os.open

        def swap(path, flags, **kwargs):
            if path == self.file.name:
                self.file.unlink()
                self.file.symlink_to("absent")
            return original(path, flags, **kwargs)

        with patch("os.open", swap), patch("os.read", side_effect=AssertionError), self.rejected():
            self.inspect()

    def test_size_change_during_inspection(self):
        for changed in (b"xy", b"wxyz"):
            self.file.write_bytes(b"abc")
            with self.rejected("length"):
                self.inspect(check=lambda: self.file.write_bytes(changed))

    def test_changed_content_name_or_directory_after_read(self):
        def replace_file():
            self.file.rename(self.root / "saved")
            self.file.write_bytes(b"abc")
            self.file.chmod(0o600)

        def replace_directory():
            old = self.root.rename(self.home / "old")
            self.root.mkdir(mode=0o700)
            (old / self.file.name).rename(self.file)

        read = os.read
        for mutate in (lambda: self.file.write_bytes(b"xyz"), replace_file,
                       lambda: self.root.chmod(0o750), replace_directory, self.file.unlink):
            self.root.chmod(0o700)
            self.file.write_bytes(b"abc")
            os.utime(self.file, (1, 2))

            def change(fd, count):
                data = read(fd, count)
                if data:
                    mutate()
                return data

            with patch("os.read", change), self.rejected():
                self.inspect()

    def test_change_during_read_descriptor_close(self):
        original = os.close
        for swap in (False, True):
            self.file.write_bytes(b"abc")
            self.file.chmod(0o600)
            os.utime(self.file, (1, 2))
            changed = False

            def closing(fd):
                nonlocal changed
                regular = stat.S_ISREG(os.fstat(fd).st_mode)
                original(fd)
                if regular and not changed:
                    changed = True
                    if swap:
                        self.file.unlink()
                    self.file.write_bytes(b"xyz")

            with patch("os.close", closing), self.rejected():
                self.inspect()
            self.assertTrue(changed)

    def test_cancellation_between_chunks_and_io_errors_close_fds(self):
        size = 1024 * 1024
        os.truncate(self.file, size)
        seen = []

        def cancel():
            if seen:
                raise TimeoutError("cancelled")

        read = os.read

        def observe(fd, count):
            seen.append(count)
            return read(fd, count)

        before = set(os.listdir("/proc/self/fd"))
        with patch("os.read", observe), self.assertRaisesRegex(TimeoutError, "^cancelled$"):
            self.inspect(size, cancel)
        self.assertEqual(len(seen), 1)
        self.assertLess(seen[0], size)
        with patch("os.read", side_effect=OSError("private")), self.rejected():
            self.inspect(size)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
