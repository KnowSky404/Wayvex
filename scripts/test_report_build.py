"""Offline evidence CLI checks using disposable Git repositories and inert bytes."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import report_build as report


SCRIPT = Path(report.__file__).resolve()
ARGS = ("debug", "x86_64-unknown-linux-gnu", "0.2.0-alpha.1+example")
LOCK = b"version = 4\n"
PIN = b'[toolchain]\nchannel = "1.100.1"\n'


class ReportTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(
            # A background maintenance lock from setup can outlive the commit.
            ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
            cwd=self.root, env=self.env, input="", text=True,
            capture_output=True, check=True,
        ).stdout.strip()

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="",
            GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
            GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
        )
        self.git("init", "--template=", "--object-format=sha256", "-b", "fixture")
        self.pin = self.root / "rust-toolchain.toml"
        self.lock = self.root / "Cargo.lock"
        self.pin.write_bytes(PIN)
        self.lock.write_bytes(LOCK)
        self.git("add", "Cargo.lock", "rust-toolchain.toml")
        self.git("commit", "-m", "source")
        self.output = self.root / "target/debug/wayvex"
        self.output.parent.mkdir(parents=True)
        self.output.write_bytes(b"\x00\xff" * 600_000)

    def snapshot(self):
        return {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).digest())
                for p in self.root.rglob("*") if p.is_file()}

    def invoke(self, code=0, args=ARGS, cwd=None):
        before = self.snapshot()
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, *args], cwd=cwd or self.root,
            env=self.env, capture_output=True, timeout=10,
        )
        self.assertEqual(before, self.snapshot())
        self.assertEqual(result.returncode, code, result.stderr)
        if code:
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(os.fsencode(self.root), result.stderr)
        else:
            self.assertEqual(result.stderr, b"")
            return result.stdout

    def test_deterministic_separate_observations(self):
        expected = {
            "committed_source": {
                "commit": self.git("rev-parse", "HEAD"),
                "tree": self.git("rev-parse", "HEAD^{tree}"),
                "rust_channel_pin": "1.100.1",
                "cargo_lock_sha256": hashlib.sha256(LOCK).hexdigest(),
            },
            "local_file": {
                "path": "target/debug/wayvex", "bytes": 1_200_000,
                "sha256": hashlib.sha256(self.output.read_bytes()).hexdigest(),
            },
            "unverified_claims": {"target": ARGS[1], "version": ARGS[2]},
            "build_provenance_verified": False,
        }
        self.git("update-index", "--split-index")
        result = self.invoke()
        self.assertEqual(json.loads(result), expected)
        self.lock.write_bytes(b"uncommitted")
        self.pin.unlink()
        self.git("add", "-u")
        self.assertEqual(self.invoke(), result)

    def test_file_and_claims_change_independently(self):
        initial = json.loads(self.invoke())
        self.output.write_bytes(b"abc")
        changed = json.loads(self.invoke())
        self.assertEqual(changed["committed_source"], initial["committed_source"])
        self.assertEqual(changed["local_file"]["bytes"], 3)
        self.assertEqual(changed["local_file"]["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        changed["unverified_claims"] = {"target": "aarch64-unknown-linux-gnu", "version": "1.0.0"}
        self.assertEqual(json.loads(self.invoke(args=("debug", "aarch64-unknown-linux-gnu", "1.0.0"))),
                         changed)

    def test_executable_is_only_read(self):
        output = self.root / "target/release/wayvex"
        output.parent.mkdir()
        output.write_bytes(b"#!/bin/sh\ntouch should-not-exist\n")
        output.chmod(0o755)
        data = json.loads(self.invoke(args=("release", *ARGS[1:])))
        self.assertEqual(data["local_file"]["path"], "target/release/wayvex")
        self.assertFalse((self.root / "should-not-exist").exists())

    def test_invalid_arguments_or_root(self):
        for args in (("../", *ARGS[1:]), ("debug", "a/b", "1.0.0"),
                     (*ARGS[:2], "v1.0.0"), ARGS[:-1], (*ARGS, "extra")):
            with self.subTest(args=args):
                self.invoke(2, args)
        self.invoke(1, cwd=self.output.parent)

    def test_missing_or_invalid_committed_inputs(self):
        self.pin.write_bytes(b'[toolchain]\nchannel = "stable"\n')
        self.git("commit", "-am", "unpinned")
        self.invoke(1)
        self.pin.write_bytes(PIN)
        self.lock.unlink()
        self.git("commit", "-am", "missing lock")
        self.invoke(1)

    def test_absent_empty_fifo_and_symlinks(self):
        self.output.unlink()
        self.invoke(1)
        self.output.touch()
        self.invoke(1)
        self.output.unlink()
        os.mkfifo(self.output)
        self.invoke(1)
        self.output.unlink()
        self.output.symlink_to(self.lock)
        self.invoke(1)
        self.output.unlink()
        self.output.write_bytes(b"data")
        moved = self.output.parent.rename(self.root / "moved")
        self.output.parent.symlink_to(moved, target_is_directory=True)
        self.invoke(1)

    def test_same_size_replacement_while_reading(self):
        original = os.fstat

        def replace_after_open(fd):
            if not (self.root / "old").exists():
                self.output.rename(self.root / "old")
                self.output.write_bytes(b"z" * 1_200_000)
            return original(fd)

        with patch.object(os, "fstat", side_effect=replace_after_open):
            with self.assertRaises(ValueError):
                report.artifact(self.output)

    def test_head_movement_suppresses_output(self):
        with patch.object(sys, "argv", [str(SCRIPT), *ARGS]), \
                patch.object(report, "git", return_value=os.fsencode(Path.cwd()) + b"\n"), \
                patch.object(report, "head", side_effect=["a" * 64, "b" * 64]), \
                patch.object(report, "source", return_value={}), \
                patch.object(report, "artifact", return_value={}), \
                patch("builtins.print") as output:
            self.assertEqual(report.main(), 1)
            output.assert_called_once()
            self.assertIs(output.call_args.kwargs["file"], sys.stderr)


if __name__ == "__main__":
    unittest.main()
