"""Local package guards. Never invoke Cargo or open network sockets."""

import contextlib
import gzip
import hashlib
import io
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import alpha_rustc
import package_alpha as package


class Alpha(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_unreadable_head_stops_before_output(self):
        out = self.directory / "out"
        for failure in (FileNotFoundError("private"), ValueError("private"),
                        subprocess.CalledProcessError(129, ["git"], stderr=b"private")):
            with (patch("sys.argv", ["package_alpha.py", "cache", str(out)]),
                  patch.object(package, "git", side_effect=failure) as git,
                  contextlib.redirect_stderr(io.StringIO()) as err,
                  self.assertRaises(SystemExit) as exit):
                package.main()
            git.assert_called_once_with("rev-parse", "HEAD^{tree}")
            self.assertEqual(exit.exception.code, 1)
            self.assertIn("git --no-lazy-fetch --version", err.getvalue())
            self.assertNotIn("private", err.getvalue())
            self.assertFalse(out.exists())

    def test_deterministic_archive_and_inventory(self):
        items = {"wayvex": b"a", "offline/wayvex": b"b", "source/src/main.rs": b"c"}
        outputs = []
        for index, files in enumerate((items, items, dict(reversed(items.items())))):
            folder = self.directory / str(index)
            folder.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                package.archive(folder, "unit", files)
            self.assertNotIn("SHA256SUMS", files)
            outputs.append((folder / "unit.tar.gz").read_bytes())
        self.assertEqual(len(set(outputs)), 1)
        with tarfile.open(fileobj=io.BytesIO(outputs[0])) as tar:
            self.assertEqual(set(tar.getnames()), {"unit/" + f for f in [*items, "SHA256SUMS"]})
            expected = []
            for name, content in sorted(items.items()):
                item = tar.getmember("unit/" + name)
                self.assertTrue(item.isfile())
                self.assertEqual(tar.extractfile(item).read(), content)
                self.assertEqual(item.mode, 0o755 if name in package.BINARIES else 0o644)
                expected.append(f"{hashlib.sha256(content).hexdigest()}  {name}\n")
            self.assertEqual(tar.extractfile("unit/SHA256SUMS").read(), "".join(expected).encode())

    def test_only_local_crate_identity_is_stabilized(self):
        args = ["rustc", "--crate-name", "wayvex", "-C", "metadata=0123456789abcdef",
                "--forbid=unsafe_code", "-C", "opt-level=3"]
        self.assertEqual(alpha_rustc.arguments(args, {}), args)
        env = dict(CARGO_PKG_NAME="wayvex", CARGO_PKG_VERSION="1",
                   CARGO_MANIFEST_DIR=str(self.directory))
        self.assertEqual(alpha_rustc.arguments(args, env), args)
        for path, name in [(package.ROOT, "wayvex"), (package.ROOT / "proxy", "wayvex-proxy")]:
            env.update(CARGO_MANIFEST_DIR=str(path), CARGO_PKG_NAME=name)
            self.assertEqual(alpha_rustc.arguments(args, env),
                             args[:4] + ["metadata=" + name + "-1"] + args[5:])
            for invalid in [args[:3], args + args[3:5], ["rustc", "--version"]]:
                with self.assertRaises(ValueError):
                    alpha_rustc.arguments(invalid, env)

    def test_archive_name_is_one_component(self):
        for name in ("", ".", "..", "nested/name", "name\n", "a\\b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                package.archive(self.directory, name, {"wayvex": b"a"})
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_invalid_inventory_leaves_no_archive(self):
        for path in ("", "-", ".", "../escape", "/absolute", "a//b", "a/./b", "a/",
                     "a\\b", "a\nb", "a\rb", "a\0b", "wayvex/sub",
                     "SHA256SUMS", "SHA256SUMS/sub"):
            with self.subTest(path=path):
                files = {"wayvex": b"binary", path: b"invalid"}
                with self.assertRaises(ValueError):
                    package.archive(self.directory, "unit", files)
                self.assertFalse((self.directory / "unit.tar.gz").exists())

    def assert_unpublished(self, files, error=ValueError):
        before = set(self.directory.iterdir())
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(error):
            package.archive(self.directory, "unit", files)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(set(self.directory.iterdir()), before)

    def test_ustar_failure_after_binary_leaves_no_stage_or_archive(self):
        self.assert_unpublished({"wayvex": b"binary", "z" * 101: b"too long"})

    def test_existing_archive_is_never_replaced(self):
        output = self.directory / "unit.tar.gz"
        output.write_bytes(b"original")
        self.assert_unpublished({"wayvex": b"new"}, FileExistsError)
        self.assertEqual(output.read_bytes(), b"original")

    def test_damaged_archive_end_blocks_publication(self):
        write = package.write_archive

        def damage(output, name, files):
            write(output, name, files)
            if fault == "gzip":
                output.write_bytes(output.read_bytes()[:-8])
                return
            data = gzip.decompress(output.read_bytes())
            with tarfile.open(fileobj=io.BytesIO(data)) as bundle:
                bundle.getmembers()
                end = bundle.offset
            damaged = data[:end] if fault == "missing" else data[:end] + b"!" + data[end+1:]
            output.write_bytes(gzip.compress(damaged))

        for fault in ("gzip", "missing", "corrupt"):
            with self.subTest(fault=fault), patch.object(package, "write_archive", damage):
                self.assert_unpublished({"wayvex": b"binary"}, EOFError if fault == "gzip" else ValueError)

    def test_equal_size_corruption_blocks_publication(self):
        add = tarfile.TarFile.addfile

        def corrupt(bundle, entry, fileobj):
            if entry.name == target:
                fileobj = io.BytesIO(b"!" * entry.size)
            add(bundle, entry, fileobj)

        for target in ("unit/wayvex", "unit/SHA256SUMS"):
            with self.subTest(target=target), patch.object(tarfile.TarFile, "addfile", corrupt):
                self.assert_unpublished({"wayvex": b"binary"})

    def test_corrupt_cache_stops_before_build(self):
        cache = self.directory / "registry"
        (cache / "index" / package.INDEX).mkdir(parents=True)
        folder = cache / "cache" / package.INDEX
        folder.mkdir(parents=True)
        first = package.manifest("proxy/Cargo.lock")["package"][0]
        (folder / (first["name"] + "-" + first["version"] + ".crate")).write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            package.prepare_cache(self.directory, self.directory / "out", "0.2.0-alpha.4")

    def test_registry_entries_are_unique_with_full_checksums(self):
        packages = package.manifest("proxy/Cargo.lock")["package"]
        crate = next(item for item in packages if "source" in item)
        with self.assertRaisesRegex(ValueError, "duplicate registry package"):
            package.registry_checksums([*packages, crate], "0.2.0-alpha.4")
        crate["checksum"] = "a" * 63
        with self.assertRaisesRegex(ValueError, "invalid registry checksum"):
            package.registry_checksums(packages, "0.2.0-alpha.4")

    def test_proxy_version_must_match(self):
        with self.assertRaisesRegex(ValueError, "proxy lock mismatch"):
            package.prepare_cache(self.directory, self.directory / "out", "0.1.0")


if __name__ == "__main__":
    unittest.main()
