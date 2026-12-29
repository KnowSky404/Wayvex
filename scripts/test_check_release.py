"""Offline fixtures only. Only disposable repositories receive test refs."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_release as release


def write_proxy(root, version):
    proxy = root / "proxy"
    proxy.mkdir(exist_ok=True)
    (proxy / "Cargo.toml").write_text(
        f'[package]\nname = "wayvex-proxy"\nversion = "{version}"\npublish = false\n'
        '[dependencies]\nwayvex = { path = ".." }\n'
    )
    (proxy / "Cargo.lock").write_text(
        (root / "Cargo.lock").read_text()
        + f'[[package]]\nname = "wayvex-proxy"\nversion = "{version}"\n'
    )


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
        write_proxy(self.root, self.version)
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

    def test_proxy_requires_both_source_files(self):
        for name in ("Cargo.toml", "Cargo.lock"):
            (self.root / "proxy" / name).unlink()
            with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                release.source_version(self.root)
            write_proxy(self.root, self.version)

    def test_proxy_manifest_identity_publish_and_local_dependency(self):
        path = self.root / "proxy/Cargo.toml"
        manifest = path.read_text()
        for old, new in (
            ("wayvex-proxy", "other"), ("+004", "+005"), (self.version, "2.0.0"),
            ("false", "true"), ("publish = false", ""),
            ('path = ".."', 'path = "."'), ('path = ".."', 'version = "1"'),
            ('path = ".."', 'path = "..", package = "other"'),
            ('wayvex = { path = ".." }', 'wayvex = "1"'),
            ('wayvex = { path = ".." }', ''),
        ):
            path.write_text(manifest.replace(old, new))
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                release.source_version(self.root)

    def test_proxy_lock_requires_exactly_both_local_packages(self):
        path = self.root / "proxy/Cargo.lock"
        proxy = self.entry.replace("wayvex", "wayvex-proxy")
        other = self.entry.replace("wayvex", "other")
        sourced = 'source = "registry"\n'
        for invalid in ("", 'package = ["bad"]', self.entry + proxy.replace('name = "wayvex-proxy"', 'name = []')):
            path.write_text(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                release.source_version(self.root)
        path.write_text(self.entry + proxy + other + sourced)
        self.assertEqual(release.source_version(self.root), self.version)
        for first, second in ((self.entry, proxy), (proxy, self.entry)):
            for extra in ("", second * 2, second + other, second + sourced,
                          second.replace("+004", "+005")):
                path.write_text(first + extra)
                with self.subTest(first=first, extra=extra), self.assertRaises(ValueError):
                    release.source_version(self.root)

    def test_ci_marks_only_version_changes_as_candidates(self):
        base = "f" * 64
        manifest = self.manifest.read_text()
        self.git.side_effect = ["commit\n", manifest, *self.repo, self.tag + "\n"]
        self.assertEqual(release.check(self.root, base=base), (self.version, False))
        old = manifest.replace(self.version, "1.2.2")
        self.git.side_effect = ["commit\n", old, *self.repo, ""]
        self.assertEqual(release.check(self.root, base=base), (self.version, True))
        self.git.side_effect = ["commit\n", old, *self.repo, self.tag + "\n"]
        with self.assertRaisesRegex(ValueError, "exceed"):
            release.check(self.root, base=base)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            release.check(self.root, base="--help")

    def test_changed_source_must_advance_before_the_first_tag(self):
        for previous in ("1.2.3", "2.0.0", "1.2.3-rc.10+003", "1.2.3-rc.10"):
            self.git.side_effect = [
                "commit\n", self.manifest.read_text().replace(self.version, previous), *self.repo, ""
            ]
            with self.subTest(previous=previous), self.assertRaisesRegex(ValueError, "base version"):
                release.check(self.root, base="f" * 64)

    def test_source_rejects_invalid_versions_even_when_lock_agrees(self):
        for path in (self.manifest, self.lock):
            path.write_text(path.read_text().replace(self.version, "v1.2.3"))
        write_proxy(self.root, "v1.2.3")
        with self.assertRaisesRegex(ValueError, "invalid SemVer"):
            release.check(self.root)

    def test_incomplete_history(self):
        self.git.side_effect = [self.repo[0], "true\n"]
        with self.assertRaisesRegex(ValueError, "full checkout"):
            release.check(self.root, self.tag)


class GitPreflightTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        # The repository is disposable. Ignore the caller's Git overrides and
        # prevent fixture refs or configuration from touching any user checkout.
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_AUTHOR_NAME="Wayvex fixture",
            GIT_AUTHOR_EMAIL="wayvex@example.invalid",
            GIT_COMMITTER_NAME="Wayvex fixture",
            GIT_COMMITTER_EMAIL="wayvex@example.invalid",
        )
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.git("init", "--quiet", "--object-format=sha256", "--template=")
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.checker = scripts / "check_release.py"
        self.checker.write_bytes(Path(release.__file__).read_bytes())

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.root, capture_output=True, text=True, check=True
        ).stdout.strip()

    def commit_version(self, version):
        (self.root / "Cargo.toml").write_text(
            f'[package]\nname = "wayvex"\nversion = "{version}"\npublish = false\n',
            encoding="utf-8",
        )
        (self.root / "Cargo.lock").write_text(
            f'version = 4\n[[package]]\nname = "wayvex"\nversion = "{version}"\n',
            encoding="utf-8",
        )
        write_proxy(self.root, version)
        self.git("add", "Cargo.toml", "Cargo.lock", "proxy/Cargo.toml", "proxy/Cargo.lock")
        self.git("commit", "--quiet", "-m", f"fixture version {version}")
        return self.git("rev-parse", "HEAD")

    def check_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(self.checker), *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_proxy_drift_blocks_source_and_candidate_cli(self):
        base = self.commit_version("0.2.0+one")
        lock = self.root / "proxy/Cargo.lock"
        lock.write_text(lock.read_text().replace("+one", "+two"))
        for args in ((), ("--base", base), ("--tag", "v0.2.0+one", "--artifact-version", "0.2.0+one")):
            with self.subTest(args=args):
                result = self.check_cli(*args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("Cargo.lock", result.stderr)

    def test_real_base_and_history_require_strictly_new_precedence(self):
        base = self.commit_version("0.2.0-alpha.2")
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        self.git("tag", "-a", "v0.2.0-alpha.2", "-m", "synthetic historical tag")
        for version, mode in (("0.2.0-alpha.2", "source"), ("0.2.0-alpha.10", "candidate")):
            with self.subTest(version=version):
                if mode == "candidate":
                    self.commit_version(version)
                result = self.check_cli("--base", base)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"wayvex {version} {mode} checks passed\n")
                self.assertEqual(result.stderr, "")

        # A higher historical tag must block the candidate even when the
        # candidate is newer than the base commit.
        self.git("tag", "v0.2.0-alpha.11", base)
        result = self.check_cli("--base", base)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("exceed all previous Wayvex releases", result.stderr)

    def check_mixed_history(self, extra_tag, reason):
        base = self.commit_version("0.1.0")
        self.git("tag", "v0.1.0")
        self.git("commit", "--quiet", "--allow-empty", "-m", "unchanged version")
        unchanged = self.git("rev-parse", "HEAD")
        self.assertNotEqual(unchanged, base)
        result = self.check_cli("--base", base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "wayvex 0.1.0 source checks passed\n")
        self.assertEqual(result.stderr, "")

        # An exact version match may be skipped, but must not end the scan.
        self.git("tag", extra_tag, base)
        self.assertEqual(self.git("tag", "--list").splitlines(), ["v0.1.0", extra_tag])

        def assert_blocked(previous):
            result = self.check_cli("--base", previous)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, f"release check failed: {reason}\n")

        assert_blocked(base)
        self.commit_version("0.1.1")
        assert_blocked(unchanged)

    def test_malformed_tag_after_valid_release(self):
        self.check_mixed_history("v0.1.01", "invalid historical tag requires review")

    def test_unclassified_tag_after_valid_release(self):
        self.check_mixed_history("zz-archive", "unclassified historical tag requires review")

    def test_shallow_checkout_requires_complete_history_even_with_visible_base(self):
        self.git("add", "scripts/check_release.py")
        oldest = self.commit_version("0.1.0")
        self.git("tag", "v0.1.0")
        base = self.commit_version("0.2.0")
        head = self.commit_version("0.3.0")

        # Local path clones can ignore --depth. Only allow the file transport.
        self.enterContext(patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file"))
        clone = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.git("clone", "--template=", "--depth=2", self.root.as_uri(), clone)
        self.root = clone
        self.checker = clone / "scripts" / "check_release.py"
        self.assertEqual(self.git("rev-parse", "--is-shallow-repository"), "true")
        self.assertEqual(self.git("rev-list", "HEAD").splitlines(), [head, base])
        self.assertEqual(self.git("tag", "--list"), "")

        for args in ((), ("--base", base), ("--tag", "v0.3.0")):
            with self.subTest(args=args):
                result = self.check_cli(*args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(
                    result.stderr,
                    "release check failed: use a full checkout with all release tags\n",
                )

        self.git("fetch", "--unshallow", "--tags", "origin")
        self.assertEqual(self.git("rev-parse", "--is-shallow-repository"), "false")
        self.assertEqual(self.git("rev-list", "HEAD").splitlines(), [head, base, oldest])
        self.assertEqual(self.git("rev-parse", "refs/tags/v0.1.0"), oldest)
        result = self.check_cli("--base", base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "wayvex 0.3.0 candidate checks passed\n")
        self.assertEqual(result.stderr, "")

    def test_base_must_identify_a_commit_directly(self):
        base = self.commit_version("0.1.0")
        self.git("tag", "-a", "v0.1.0", "-m", "synthetic release")
        for name in ("HEAD^{tree}", "HEAD:Cargo.toml", "refs/tags/v0.1.0"):
            with self.subTest(name=name):
                result = self.check_cli("--base", self.git("rev-parse", name))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("base object must be a commit", result.stderr)
        self.assertEqual(self.check_cli("--base", base).returncode, 0)
        self.assertEqual(self.check_cli("--base", "0" * 64).returncode, 1)

    def test_base_reads_original_commit_even_with_a_local_replacement(self):
        base = self.commit_version("0.2.0")
        replacement = self.commit_version("0.1.0")
        self.git("replace", base, replacement)
        result = self.check_cli("--base", base)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("changed version must exceed the base version", result.stderr)

    def test_real_untagged_base_rejects_metadata_only_change(self):
        base = self.commit_version("0.2.0-alpha.2+one")
        self.commit_version("0.2.0-alpha.2+two")
        result = self.check_cli("--base", base)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("changed version must exceed the base version", result.stderr)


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
