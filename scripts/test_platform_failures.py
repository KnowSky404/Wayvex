"""Offline Beta.2 install guards using disposable files, never running Wayvex."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_platform_install import activate, install, verify, verify_contents


BINARIES = ("wayvex", "offline/wayvex")


class PlatformGuards(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.current = self.root / "current"
        self.installed = {}
        for name in ("alpha3", "alpha4"):
            self.installed[name] = {}
            (self.root / name / "offline").mkdir(parents=True)
            for binary in BINARIES:
                path = self.root / name / binary
                path.write_text(f"{name}/{binary}")
                path.chmod(0o700)
                self.installed[name][binary] = hashlib.sha256(path.read_bytes()).hexdigest()

    def activate(self, name):
        activate(self.root, name, self.installed)

    def assert_current(self, name):
        self.assertEqual(self.current.readlink(), Path(name))
        for binary in BINARIES:
            self.assertEqual((self.current / binary).read_text(), f"{name}/{binary}")

    def reject_switch(self, name="alpha4"):
        previous = self.current.readlink().name
        before = self.current.lstat()
        with self.assertRaises(ValueError):
            self.activate(name)
        self.assertEqual(self.current.lstat().st_ino, before.st_ino)
        self.assert_current(previous)

    def test_rollback_requires_a_complete_install_record(self):
        self.activate("alpha4")
        record = self.installed.pop("alpha3")
        self.reject_switch("alpha3")
        self.installed["alpha3"] = {"wayvex": record["wayvex"]}
        self.reject_switch("alpha3")

    def test_rollback_rechecks_both_retained_binaries_despite_rewritten_checksums(self):
        self.activate("alpha3")
        self.activate("alpha4")
        slot = self.root / "alpha3"
        proxy, offline = (slot / name for name in BINARIES)
        a, b = proxy.read_bytes(), offline.read_bytes()
        for left, right in ((a[:-1] + b"!", b), (a, b[:-1] + b"!"), (b, a)):
            with self.subTest(left=left, right=right):
                proxy.write_bytes(left)
                offline.write_bytes(right)
                (slot / "SHA256SUMS").write_text("".join(
                    f"{hashlib.sha256((slot / name).read_bytes()).hexdigest()}  {name}\n"
                    for name in BINARIES
                ))
                self.reject_switch("alpha3")

    def test_bad_checksum_line_fails_even_with_a_valid_entry(self):
        self.activate("alpha3")
        candidate = self.root / "alpha4"
        manifest = candidate / "SHA256SUMS"
        valid = "".join(f"{digest}  {name}\n" for name, digest in self.installed["alpha4"].items())
        manifest.write_text(valid)
        verify_contents(candidate)
        manifest.write_text(valid + "malformed\n")
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            verify_contents(candidate)
        self.assertEqual(failure.exception.returncode, 1)
        self.assert_current("alpha3")

    def test_archive_digest_must_match_all_bytes(self):
        archive = self.root / "candidate.tar.gz"
        data = b"synthetic archive"
        digest = hashlib.sha256(data).hexdigest()
        archive.write_bytes(data)
        verify(archive, digest)
        with self.assertRaises(ValueError):
            verify(archive, digest[:-1])
        archive.write_bytes(data[:-1] + b"X")
        with self.assertRaises(ValueError):
            verify(archive, digest)

    def test_unverified_archive_never_reaches_extraction(self):
        self.activate("alpha3")
        inputs = (self.root / "alpha4").rename(self.root / "inputs")
        archive = inputs / "wayvex-0.2.0-alpha.4-x86_64-unknown-linux-gnu.tar.gz"
        archive.write_bytes(b"unverified")
        before = set(self.root.iterdir())
        with patch("subprocess.run") as run:
            with self.assertRaises(ValueError):
                install(self.root, inputs, "alpha4")
            run.assert_not_called()
        self.assert_current("alpha3")
        self.assertEqual(set(self.root.iterdir()), before)

    def test_install_upgrade_and_rollback_switch_both_binaries(self):
        for name in ("alpha3", "alpha4", "alpha3"):
            self.activate(name)
            self.assert_current(name)
            self.assertEqual(set(self.root.iterdir()),
                             {self.current, self.root / "alpha3", self.root / "alpha4"})

    def test_failed_atomic_replace_keeps_old_link_and_cleans_up(self):
        self.activate("alpha3")
        before = set(self.root.iterdir())

        def fail(source, destination):
            self.assert_current("alpha3")
            self.assertEqual(Path(source).readlink(), Path("alpha4"))
            self.assertEqual(Path(destination), self.current)
            raise OSError("simulated replacement failure")

        with patch("os.replace", side_effect=fail) as replace:
            with self.assertRaises(OSError):
                self.activate("alpha4")
            replace.assert_called_once()
        self.assert_current("alpha3")
        self.assertEqual(set(self.root.iterdir()), before)

    def test_only_exact_generation_names_are_allowed(self):
        self.activate("alpha3")
        for name in ("alpha5", "alpha4/.", "alpha3/../alpha4", str(self.root / "alpha4")):
            with self.subTest(name=name):
                self.reject_switch(name)

    def test_both_binaries_must_be_executable_regular_files(self):
        self.activate("alpha3")
        for binary in BINARIES:
            with self.subTest(binary=binary):
                path = self.root / "alpha4" / binary
                saved = path.rename(path.with_name("saved"))
                self.reject_switch()
                path.mkdir()
                self.reject_switch()
                path.rmdir()
                path.symlink_to(saved.name)
                self.reject_switch()
                path.unlink()
                saved.rename(path)
                path.chmod(0o600)
                self.reject_switch()
                path.chmod(0o700)

    def test_linked_generation_or_offline_directory_is_rejected(self):
        self.activate("alpha3")
        for folder in ("alpha4", "alpha4/offline"):
            with self.subTest(folder=folder):
                path = self.root / folder
                saved = path.rename(path.with_name("saved"))
                path.symlink_to(saved.name)
                self.reject_switch()
                path.unlink()
                saved.rename(path)

    def test_current_never_replaces_a_file_or_directory(self):
        self.current.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            self.activate("alpha4")
        self.assertEqual(self.current.read_bytes(), b"keep")
        self.current.unlink()
        self.current.mkdir()
        marker = self.current / "keep"
        marker.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            self.activate("alpha4")
        self.assertEqual(marker.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
