"""Offline fixtures only. No repository refs are created or changed."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_release as release


class SemVerTests(unittest.TestCase):
    def test_valid(self):
        for version in (
            "0.0.0", "1.2.3-0", "1.0.0-01a.3.-", "2.1.3+000.01",
            "12.23.34-alpha-A.0+build.004", "1.0.0--+--",
        ):
            with self.subTest(version=version):
                release.precedence(version)

    def test_invalid_without_coercion(self):
        for version in (
            None, 1, "", "v1.2.3", "=1.2.3", "1", "1.2", "1.2.3.4",
            " 1.2.3", "1.2.3 ", "1.2.3\n", "1.2.3-rc.2\r\n", "1.2.3-rc 2",
            "01.2.3", "1.02.3", "1.2.03", "-1.2.3", "1.2.3-rc.00",
            "1.2.3-01", "1.2.3-01+build", "1.2.3-01.1", "1.2.3-",
            "1.2.3+", "1.2.3-+a", "1.2.3-rc.", "1.2.3-.rc", "1.2.3-a..b",
            "1.2.3+build..1", "1.2.3+.a", "1.2.3+a.", "1.2.3+a+b",
            "１.2.3", "1.2.3-α", "1.2.3+٣", "1.2.3-x_y", "1.2.3+b/c",
        ):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.precedence(version)

    def test_precedence(self):
        large = "9" * 5000
        larger = "1" + "0" * 5000
        ordered = [
            "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
            "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.2", "1.0.0-rc.10",
            "1.0.0-rc." + large, "1.0.0-rc." + larger, "1.0.0-rc.A",
            "1.0.0-rc.a", "1.0.0", "1.0.2", "1.0.10", "1.2.0", "1.10.0",
            "2.0.0", "10.0.0", large + ".0.0", larger + ".0.0",
        ]
        for left, right in zip(ordered, ordered[1:]):
            with self.subTest(left=left):
                self.assertLess(release.precedence(left), release.precedence(right))
        for version in ("1.2.3-rc.1", "1.2.3"):
            self.assertEqual(release.precedence(version), release.precedence(version + "+01"))

    def test_one_line_all_tags_even_when_unsorted(self):
        release.check_history("1.0.0", ["v1.0.0", "v0.9.0"], candidate=False)
        release.check_history("1.0.0", ["v1.0.0-rc.10"], candidate=True)
        for tag in ("v1.0.0", "v1.0.0+rebuild", "v1.0.1-rc.1", "v2.0.0", "v01.0.0", "old"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.check_history("1.0.0", [tag, "v0.1.0"], candidate=True)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "Cargo.toml"
        self.lock = self.root / "Cargo.lock"
        self.changes = self.root / "CHANGELOG.md"
        self.version = "1.2.3-rc.10+004"
        self.tag = "v" + self.version
        self.manifest.write_text(
            f'[package]\nname = "wayvex"\nversion = "{self.version}"\npublish = false\n'
        )
        self.entry = f'[[package]]\nname = "wayvex"\nversion = "{self.version}"\n'
        self.lock.write_text("version = 4\n" + self.entry)
        self.git = self.enterContext(patch("check_release.git"))
        self.repo = [str(self.root) + "\n", "false\n"]

    def test_exact_identity_and_precedence(self):
        self.git.side_effect = [*self.repo, "v1.2.3-rc.2\n"]
        self.changes.write_text(f"# Changes\n## [Unreleased]\n## [{self.version}]\n")
        self.assertEqual(release.check(self.root, self.tag, self.version), (self.version, True))
        self.git.side_effect = [*self.repo, "v1.2.3-rc.10+003\n"]
        with self.assertRaisesRegex(ValueError, "exceed"):
            release.check(self.root, self.tag)

    def test_mismatched_identity(self):
        for tag, artifact in (
            ("1.2.3", None), ("v1.2.3-rc.10", None), (self.tag + ".1", None),
            (self.tag, "1.2.3-rc.10+005"), (None, self.version),
        ):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.check(self.root, tag, artifact)
        for text in ("", "## [1.2.3]", f"## [1.0.0]\n## [{self.version}]"):
            self.changes.write_text(text)
            with self.assertRaisesRegex(ValueError, "heading"):
                release.check(self.root, self.tag)

    def test_lock_and_publish_policy(self):
        for data in (
            "", self.entry * 2, self.entry + 'source = "registry"\n',
            self.entry.replace("+004", "+005"), self.entry.replace("wayvex", "other"),
        ):
            self.lock.write_text(data)
            with self.assertRaisesRegex(ValueError, "Cargo.lock"):
                release.check(self.root)
        self.lock.write_text(self.entry)
        self.manifest.write_text(self.manifest.read_text().replace("false", "true"))
        with self.assertRaisesRegex(ValueError, "publish"):
            release.check(self.root)

    def test_ci_marks_only_version_changes_as_candidates(self):
        base = "f" * 64
        manifest = self.manifest.read_text()
        self.git.side_effect = [manifest, *self.repo, self.tag + "\n"]
        self.assertEqual(release.check(self.root, base=base), (self.version, False))
        old = manifest.replace(self.version, "1.2.2")
        self.git.side_effect = [old, *self.repo, ""]
        self.assertEqual(release.check(self.root, base=base), (self.version, True))
        self.git.side_effect = [old, *self.repo, self.tag + "\n"]
        with self.assertRaisesRegex(ValueError, "exceed"):
            release.check(self.root, base=base)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            release.check(self.root, base="--help")

    def test_changed_source_must_advance_before_the_first_tag(self):
        for previous in ("1.2.3", "2.0.0", "1.2.3-rc.10+003", "1.2.3-rc.10"):
            self.git.side_effect = [
                self.manifest.read_text().replace(self.version, previous), *self.repo, ""
            ]
            with self.subTest(previous=previous), self.assertRaisesRegex(ValueError, "base version"):
                release.check(self.root, base="f" * 64)

    def test_source_rejects_invalid_versions_even_when_lock_agrees(self):
        for path in (self.manifest, self.lock):
            path.write_text(path.read_text().replace(self.version, "v1.2.3"))
        with self.assertRaisesRegex(ValueError, "invalid SemVer"):
            release.check(self.root)

    def test_incomplete_history(self):
        self.git.side_effect = [self.repo[0], "true\n"]
        with self.assertRaisesRegex(ValueError, "full checkout"):
            release.check(self.root, self.tag)


class ArgumentTests(unittest.TestCase):
    def test_duplicate_options_are_ambiguous(self):
        for flag in ("--tag", "--base", "--artifact-version"):
            result = subprocess.run(
                [sys.executable, "-B", release.__file__, flag, "bad", flag, "v0.1.0"],
                capture_output=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"only once", result.stderr)


if __name__ == "__main__":
    unittest.main()
