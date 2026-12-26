"""B1 CLI acceptance with inert bytes in disposable SHA-256 repositories."""

import json
import os
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_report_build as baseline


ARGS = baseline.ARGS
ARM = ("release", "aarch64-unknown-linux-gnu", ARGS[2])
MANIFEST = f'[package]\nname = "wayvex"\nversion = "{ARGS[2]}"\npublish = false\n'
LOCAL = f'[[package]]\nname = "wayvex"\nversion = "{ARGS[2]}"\n'


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def inert(machine=62, kind=2, offset=64, count=1):
    # Only the header is meaningful. The table is zero-filled and never executed.
    data = bytearray(offset + 56 * count)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, kind, machine, 1)
    struct.pack_into("<Q", data, 32, offset)
    struct.pack_into("<HHH", data, 52, 64, 56, count)
    return data


class RecheckTests(unittest.TestCase):
    git = baseline.ReportTests.git
    report = baseline.ReportTests.invoke

    def setUp(self):
        baseline.ReportTests.setUp(self)
        self.manifest = self.root / "Cargo.toml"
        self.commit(MANIFEST, LOCAL)
        self.output.write_bytes(inert())

    def commit(self, manifest, packages):
        self.manifest.write_text(manifest, encoding="utf-8")
        self.lock.write_text("version = 4\n" + packages, encoding="utf-8")
        self.git("add", "Cargo.toml", "Cargo.lock")
        self.git("commit", "-m", "synthetic inputs")

    def snapshot(self):
        # Include Git metadata, without reading a sparse file or following links.
        state = {}
        for path in self.root.rglob("*"):
            info = path.lstat()
            state[path] = (info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return state

    def recheck(self, data, args=ARGS, expected=None, *, prefix=()):
        before = self.snapshot()
        result = subprocess.run(
            [sys.executable, "-B", baseline.SCRIPT, *prefix, "--recheck", *args],
            cwd=self.root, env=self.env, input=data, capture_output=True, timeout=10,
        )
        self.assertEqual(before, self.snapshot())
        want = (1, b"", b"build evidence rejected\n") if expected is None else (0, expected, b"")
        self.assertEqual((result.returncode, result.stdout, result.stderr), want)

    def accepts(self, args, machine):
        record = self.report(args=args)
        obj = json.loads(record)
        self.assertEqual(record, canonical(obj))
        self.assertIs(obj["build_provenance_verified"], False)
        obj["comparison"] = {
            "record_matches": True, "elf_machine": machine, "committed_version": args[2],
            "artifact_version_verified": False, "target_abi_verified": False,
            "signature_verified": False, "release_approved": False,
        }
        self.recheck(record, args, canonical(obj))

    def test_both_profiles_use_committed_inputs_and_exact_comparison_bytes(self):
        self.commit(MANIFEST, LOCAL + LOCAL + 'source = "synthetic"\n')
        self.manifest.unlink()
        self.lock.write_bytes(b"uncommitted")
        self.git("add", "-u")
        self.accepts(ARGS, 62)
        release = self.root / "target/release/wayvex"
        release.parent.mkdir()
        release.write_bytes(inert(machine=183, kind=3, offset=72, count=65534))
        self.accepts(ARM, 183)
        self.recheck(self.report(), ARM)

    def test_claims_and_syntax_fail_with_fixed_diagnostic(self):
        record = self.report()
        for args in [(), ARGS[:-1], (*ARGS, "extra"), ("--help",), ("../debug", *ARGS[1:]),
                     (*ARGS[:2], "private-marker"), (ARGS[0], "bad/target", ARGS[2])]:
            with self.subTest(args=args):
                self.recheck(record, args)
        self.recheck(record, ARGS[1:], prefix=("debug",))
        self.recheck(record, prefix=("--help",))
        # The old mode may record these labels. They still cannot pass comparison.
        for args in [(*ARGS[:2], ARGS[2] + ".other"), (ARGS[0], ARM[1], ARGS[2]),
                     (ARGS[0], "x86_64-unknown-linux-musl", ARGS[2])]:
            with self.subTest(args=args):
                self.recheck(self.report(args=args), args)

    def test_fresh_report_cannot_bless_invalid_committed_manifest_or_lock(self):
        for manifest, packages in [
            (MANIFEST.replace("wayvex", "other"), LOCAL),
            (MANIFEST.replace("false", "0"), LOCAL),
            (MANIFEST, LOCAL.replace("+example", "+drift")),
            (MANIFEST, LOCAL + LOCAL),
            (MANIFEST, LOCAL + 'source = "synthetic"\n'),
            (MANIFEST, "package = [false]\n"),
        ]:
            with self.subTest(manifest=manifest, packages=packages):
                self.commit(manifest, packages)
                self.recheck(self.report())

    def test_only_exact_bytes_match_even_for_json_equivalent_values(self):
        record = self.report()
        obj = json.loads(record)
        del obj["build_provenance_verified"]
        for index, data in enumerate([
            b"", b"\xff", b" " * 4096, b" " * 4097, record[:-1], record + record,
            record[:-1] + b"\r\n", b"\xef\xbb\xbf" + record, record + b"\x00",
            canonical(obj), record.replace(b"false", b"true"), record.replace(b"false", b"0"),
            record.replace(b":120,", b":120.0,"), record.replace(b"wayvex", b"wayve\\u0078"),
            b'{"build_provenance_verified":false,' + record[1:],
            b'{"extra":false,' + record[1:],
            b'{' + canonical(obj)[1:-2] + b',"build_provenance_verified":false}\n',
        ]):
            with self.subTest(case=index):
                self.assertNotEqual(data, record)
                self.recheck(data)

    def test_source_and_same_size_file_replacement_invalidate_prior_observations(self):
        old = self.report()
        self.git("commit", "--allow-empty", "-m", "different commit, same tree")
        self.recheck(old)
        fresh = self.report()
        replacement = self.root / "replacement"
        replacement.write_bytes(inert()[:-1] + b"!")
        replacement.replace(self.output)
        self.recheck(fresh)
        self.accepts(ARGS, 62)

    def test_each_header_constraint_independently_with_fresh_digest(self):
        for offset, fmt, value in [
            (0, "B", 0), (4, "B", 1), (5, "B", 2), (6, "B", 0),
            (16, "H", 1), (18, "H", 3), (20, "I", 257), (52, "H", 63),
            (54, "H", 55), (56, "H", 0), (32, "Q", 63), (32, "Q", 2**64 - 1),
        ]:
            with self.subTest(offset=offset, value=value):
                data = inert()
                struct.pack_into("<" + fmt, data, offset, value)
                self.output.write_bytes(data)
                self.recheck(self.report())
        for data in [inert()[:63], inert()[:-1], inert(count=65535)]:
            self.output.write_bytes(data)
            self.recheck(self.report())

    def test_nonregular_and_oversized_artifacts(self):
        record = self.report()
        with self.output.open("r+b") as sparse:
            sparse.truncate((256 << 20) + 1)
        # A stale digest alone would reject. Also prove the size guard precedes open.
        with patch.object(os, "open", side_effect=AssertionError("opened oversized file")):
            with self.assertRaises(ValueError):
                baseline.report.artifact(self.output, 62)
        self.recheck(record)
        self.output.unlink()
        self.recheck(record)
        sibling = self.root / "same"
        sibling.write_bytes(inert())
        self.output.symlink_to(sibling)
        self.recheck(record)
        self.output.unlink()
        os.mkfifo(self.output)
        self.recheck(record)


if __name__ == "__main__":
    unittest.main()
