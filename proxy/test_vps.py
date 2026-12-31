"""Offline tests for the VPS preparer. Synthetic addresses, no binds or dials."""

import hashlib
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import unittest
from unittest.mock import patch

from trial_material import decode, verify_key
import trial_state
import vps

TOOL = Path(vps.__file__).resolve()
LAUNCH = [TOOL.with_name("two-host"), "vps"]
PYTHON = [sys.executable, "-E", "-s", "-B", "-W", "error"]
ANSWERS = b"private\n10.0.0.2\n10.0.0.3\n"


def prepare_command(root):
    try:
        vps.port_permission()
    except vps.SetupError:
        # Exercise only offline preparation on hosts with a privileged 443.
        return PYTHON + ["-c", (
            "import sys,vps;from unittest.mock import patch\n"
            "with patch.object(vps, 'port_permission'):\n"
            "    sys.exit(vps.cli(vps.main, ['prepare', sys.argv[1]]))"), root]
    return LAUNCH + ["prepare", root]


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "origin"
        self.cmd = prepare_command(self.root)

    def invoke(self, cmd, data, code, *, home=True):
        # Inspect even unsuccessful invocations. Socket metadata goes to stderr.
        trace = ["strace", "-f", "-qq", "--kill-on-exit", "-e",
                 "trace=socket,socketpair,bind,connect,listen", "-e", "signal=none"]
        env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin"}
        if home:
            env["HOME"] = str(self.base)
        result = subprocess.run(trace + cmd, input=data, capture_output=True, timeout=8,
                                cwd=TOOL.parent, env=env)
        self.assertEqual(result.returncode, code)
        if code == 3:
            self.assertRegex(result.stderr, rb"\AHOLD stage=[a-z0-9.-]+\n\Z")
        elif code == 2:
            self.assertEqual(result.stderr, (vps.USAGE + "\n").encode())
        else:
            self.assertFalse(result.stderr)
        self.assertFalse(code and result.stdout)
        return result.stdout

    def test_check_and_bad_arguments(self):
        cmd = LAUNCH
        self.invoke(cmd + ["--check"], b"", 3, home=False)
        try:
            vps.port_permission()
        except vps.SetupError:
            self.invoke(cmd + ["--check"], b"", 3)
        else:
            self.assertEqual(self.invoke(cmd + ["--check"], b"", 0),
                             b"Offline prerequisites OK bind=unknown live=HOLD\n")
        self.invoke(cmd + ["prepare", self.root, "extra-private-value"], ANSWERS, 2)
        self.assertFalse(self.root.exists())

    def test_permissions_and_identity(self):
        result = self.invoke(self.cmd, ANSWERS, 0)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in self.root.iterdir()},
                         {"handoff.txt", "origin.key", "handoff.sha256"})
        for path in self.root.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_nlink, 1)
        data = (self.root / "handoff.txt").read_bytes()
        key = (self.root / "origin.key").read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(result, f"Prepared offline handoff_sha256={digest} live=HOLD\n".encode())
        self.assertEqual((self.root / "handoff.sha256").read_bytes(), (digest + "\n").encode())
        material = decode(data, digest)
        self.assertEqual(len(material.body), 65536)
        verify_key(material, key)
        self.assertNotIn(b"PRIVATE KEY", data)
        self.invoke(self.cmd, ANSWERS, 3)
        self.assertTrue(key == (self.root / "origin.key").read_bytes())

    def test_serve_requires_current_independently_confirmed_decision(self):
        from test_trial_decision import record

        self.invoke(self.cmd, ANSWERS, 0)
        data = (self.root / "handoff.txt").read_bytes()
        expired = record(handoff=hashlib.sha256(data).hexdigest())
        digest = hashlib.sha256(expired).hexdigest().encode() + b"\n"
        cmd = LAUNCH + ["serve", self.root]
        self.invoke(cmd, digest, 3)
        path = self.root / "decision.txt"
        path.write_bytes(expired)
        path.chmod(0o600)
        self.invoke(cmd, digest, 3)
        self.invoke(cmd, b"0" * 64 + b"\n", 3)
        self.invoke(cmd + ["extra"], digest, 2)
        self.assertTrue((self.root / "origin.key").exists())
        self.assertFalse((self.root / "used").exists())

    def test_reject_malformed_input_and_redact(self):
        for data in (b"", ANSWERS[:-1], ANSWERS + b"extra\n", ANSWERS.replace(b"\n", b"\r\n"),
                     ANSWERS.replace(b"private", b"public"), b"x" * 205, b"\xff\none\ntwo\n",
                     b"loopback\n127.0.0.1\n127.0.0.1\n", b"private\nsecret value\n10.1.1.1\n"):
            self.invoke(self.cmd, data, 3)
            self.assertFalse(self.root.exists())

    def test_concurrent_preparation_has_one_winner(self):
        with tempfile.TemporaryFile(dir=self.base) as first, tempfile.TemporaryFile(dir=self.base) as second:
            # Each process gets its own anonymous input pipe.
            with subprocess.Popen(self.cmd, cwd=TOOL.parent, stdin=subprocess.PIPE,
                                  stdout=first, stderr=first) as a, subprocess.Popen(
                    self.cmd, cwd=TOOL.parent, stdin=subprocess.PIPE, stdout=second, stderr=second) as b:
                for proc in (a, b):
                    proc.stdin.write(ANSWERS)
                    proc.stdin.close()
                self.assertEqual(sorted(proc.wait(timeout=5) for proc in (a, b)), [0, 3])
                digest = hashlib.sha256((self.root / "handoff.txt").read_bytes()).hexdigest()
                for proc, stream in [(a, first), (b, second)]:
                    stream.seek(0)
                    expected = ("HOLD stage=already-exists\n" if proc.returncode else
                                f"Prepared offline handoff_sha256={digest} live=HOLD\n")
                    self.assertTrue(stream.read() == expected.encode())

    def test_cancel_private_prompt_restores_terminal(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        before = termios.tcgetattr(slave)
        with subprocess.Popen(self.cmd, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True, cwd=TOOL.parent,
                              env={"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
                                   "HOME": str(self.base)}) as child:
            try:
                self.assertTrue(select.select([child.stderr], [], [], 5)[0])
                self.assertTrue(os.read(child.stderr.fileno(), 100).endswith(b" > "))
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                child.terminate()
                self.assertEqual(child.communicate(timeout=4), (b"", b"HOLD stage=interrupted\n"))
                self.assertEqual(child.returncode, 130)
            finally:
                if child.poll() is None:
                    child.kill()
        self.assertEqual(termios.tcgetattr(slave), before)
        self.assertFalse(self.root.exists())

    def test_threshold_and_existing_capability(self):
        for threshold, effective, ok in [(0, 0, True), (443, 0, True), (444, 0, False),
                                         (1024, 1, False), (1024, 1 << 10, True), (-1, 0, False)]:
            with patch.object(Path, "read_text", side_effect=[str(threshold), f"CapEff:\t{effective:x}"]):
                if ok:
                    vps.port_permission()
                else:
                    with self.assertRaisesRegex(vps.SetupError, "port-443-permission"):
                        vps.port_permission()

    def test_reject_root_and_missing_capabilities(self):
        for target, value in (("os.getuid", 0), ("os.getpid", 1),
                              ("ssl.HAS_TLSv1_3", False), ("cryptography.__version__", "42.0")):
            with patch(target, return_value=value) if target.startswith("os.") else patch(target, value):
                with self.assertRaises(vps.SetupError):
                    trial_state.host_check()

    def test_protect_parent_and_destination(self):
        unsafe = self.base / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o777)
        private = self.base / "safe"
        private.mkdir()
        link = self.base / "link"
        link.symlink_to(private)
        checkout = self.base / "checkout"
        checkout.mkdir()
        (checkout / ".git").touch()
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        broken = self.base / "broken"
        broken.symlink_to(self.root)
        for path in (unsafe / "new", private, link, link / "new", checkout / "new", broken, fifo,
                     private / ".." / "new", self.base / "bad name", TOOL.parent / "new",
                     Path("/" + str(TOOL.parent)) / "new"):
            with self.assertRaises((OSError, vps.SetupError)):
                trial_state.create_state(path, {"file": b"x"})
        self.assertEqual(list(private.iterdir()), [])
        self.assertTrue(broken.is_symlink())
        self.assertTrue(fifo.is_fifo())

    def test_failure_and_signal_at_each_write(self):
        sync = os.fsync
        for interrupt in (False, True):
            for index in range(1, 5):
                calls = []

                def fault(fd):
                    calls.append(fd)
                    if len(calls) == index:
                        if interrupt:
                            os.kill(os.getpid(), signal.SIGINT)
                        else:
                            raise OSError
                    sync(fd)

                with patch("os.fsync", side_effect=fault):
                    with self.assertRaises(KeyboardInterrupt if interrupt else OSError):
                        trial_state.create_state(self.root, {"a": b"1", "b": b"2", "c": b"3"})
                self.assertFalse(self.root.exists())

    def test_reject_late_material_changes(self):
        def tamper(_):
            (self.root / "key").write_bytes(b"z")

        with patch.object(trial_state, "sync_directory", side_effect=tamper):
            with self.assertRaises(vps.SetupError):
                trial_state.create_state(self.root, {"key": b"x", "second": b"y"})
        self.assertFalse(self.root.exists())

    def test_abort_preserves_replacement(self):
        def replace(_):
            original = self.root / "key"
            original.unlink()
            original.write_bytes(b"other")
            raise KeyboardInterrupt

        with patch.object(trial_state, "sync_directory", side_effect=replace):
            with self.assertRaises(KeyboardInterrupt):
                trial_state.create_state(self.root, {"key": b"x", "second": b"y"})
        self.assertEqual((self.root / "key").read_bytes(), b"other")
        self.assertFalse((self.root / "second").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
