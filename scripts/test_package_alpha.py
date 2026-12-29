"""Local package guards. Never invoke Cargo or open network sockets."""

import contextlib
import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import alpha_rustc
import package_alpha as package


class Alpha(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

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

    def test_corrupt_cache_stops_before_build(self):
        cache = self.directory / "registry"
        (cache / "index" / package.INDEX).mkdir(parents=True)
        folder = cache / "cache" / package.INDEX
        folder.mkdir(parents=True)
        first = package.manifest("proxy/Cargo.lock")["package"][0]
        (folder / (first["name"] + "-" + first["version"] + ".crate")).write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            package.prepare_cache(self.directory, self.directory / "out", "0.2.0-alpha.4")

    def test_proxy_version_must_match(self):
        with self.assertRaisesRegex(ValueError, "proxy lock mismatch"):
            package.prepare_cache(self.directory, self.directory / "out", "0.1.0")


if __name__ == "__main__":
    unittest.main()
