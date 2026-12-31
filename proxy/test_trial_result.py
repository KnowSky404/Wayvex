"""NET-F offline receipt publication, comparison and interruption handling."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from prepare_client import SetupError
from test_trial_decision import START, record
from trial_gate import authorize, consume
from trial_material import issue
import trial_receipt
import trial_result as result
from trial_state import create_state, sha

CLIENT = ("https", "socks5")
ORIGIN = (2, 2, 2, 2)
TOOL = Path(__file__).with_name("two-host").resolve()


class Publication(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(dir="/tmp"))
        self.home = Path(temp)
        self.material, _ = issue("private", "10.0.0.2", "10.0.0.3")
        data = self.material.encode()
        self.handoff = sha(data)
        self.approval = record(handoff=self.handoff)
        self.digest = sha(self.approval)
        self.files = {"handoff.txt": data, "handoff.sha256": (self.handoff + "\n").encode(),
                      "decision.txt": self.approval}
        self.root = create_state(self.home / "client", self.files)
        self.clock = self.enterContext(patch("time.time", return_value=START + 15))
        self.decision = authorize(self.root, self.material, self.digest)
        self.window = consume(self.root, self.decision)
        self.marker = self.root / "used"
        self.client = self.root / "client.receipt"
        self.origin = self.home / "origin.receipt"

    def publish(self, counters=CLIENT):
        result.publish(self.root, "client", self.decision, self.material, counters,
                       (177, 2048), self.window)

    def used(self):
        self.assertTrue(self.marker.read_bytes() == (self.digest + "\n").encode())
        self.assertFalse(self.client.exists())

    def test_private_file_exact_binding_no_overwrite(self):
        self.publish()
        wanted = trial_receipt.encode("client", self.handoff, self.digest, self.material.sha,
                                      CLIENT, 177, 2048)
        self.assertTrue(self.client.read_bytes() == wanted)
        self.assertEqual(self.client.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.material.origin.encode() not in wanted)
        self.assertTrue(self.material.client.encode() not in wanted)
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertTrue(self.client.read_bytes() == wanted)

    def test_no_follow_replacement_or_success_on_incomplete_evidence(self):
        for bad in ((), ("https",), ("socks5", "https")):
            with self.assertRaisesRegex(SetupError, "^receipt-format$"):
                self.publish(bad)
            self.used()
        for path in self.root.iterdir():
            saved = path.read_bytes()
            path.write_bytes(b"bad\n")
            with self.assertRaises(SetupError):
                self.publish()
            path.write_bytes(saved)
            self.used()
        self.client.symlink_to(self.marker)
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertTrue(self.client.is_symlink())
        self.assertTrue(self.marker.read_bytes() == (self.digest + "\n").encode())

    def test_unlink_only_own_inode_after_failed_sync(self):
        for failure in (KeyboardInterrupt(), OSError()):
            with patch("os.fsync", side_effect=[failure, None]), self.assertRaises(type(failure)):
                self.publish()
            self.used()

        def replace(directory):
            self.client.unlink()
            self.client.write_bytes(b"preserve")

        with patch.object(result, "sync_directory", side_effect=replace), self.assertRaises(SetupError):
            self.publish()
        self.assertEqual(self.client.read_bytes(), b"preserve")

    def close_fault(self, action, failure):
        create, close = result.exclusive, os.close
        tracked = []

        def remember(path, data, entries):
            create(path, data, entries)
            tracked.append(entries[path])

        def inject(fd):
            close(fd)
            if tracked == [fd]:
                tracked.clear()
                action()

        with (patch.object(result, "exclusive", remember), patch.object(os, "close", inject),
              self.assertRaises(failure)):
            self.publish()
        self.assertEqual(tracked, [])

    def test_interruption_at_final_close_removes_only_this_receipt(self):
        self.close_fault(lambda: os.kill(os.getpid(), signal.SIGINT), KeyboardInterrupt)
        self.used()

    def test_cutoff_at_final_close_prevents_success(self):
        def expire():
            self.clock.return_value = START + 300

        self.close_fault(expire, SetupError)
        self.used()

    def test_replacement_after_final_close_survives(self):
        def replace():
            self.client.unlink()
            self.client.write_bytes(b"preserve replacement")

        self.close_fault(replace, SetupError)
        self.assertEqual(self.client.read_bytes(), b"preserve replacement")

    def test_stop_or_expiry_during_publication(self):
        def expire(_):
            self.clock.return_value = START + 300

        def stop(_):
            os.kill(os.getpid(), signal.SIGINT)

        for action, failure in ((stop, KeyboardInterrupt), (expire, SetupError)):
            sync = result.sync_directory
            calls = []

            def interrupt(root):
                sync(root)
                calls.append(None)
                if len(calls) == 1:
                    action(root)

            with patch.object(result, "sync_directory", side_effect=interrupt), self.assertRaises(failure):
                self.publish()
            self.used()

    def compare(self, code=3, *, argv=None, expected=None):
        if argv is None:
            argv = [self.client, self.origin]
        if expected is None:
            expected = self.handoff, self.digest
        env = {"HOME": str(self.home), "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
        command = ["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=%network", "-e", "signal=none",
                   TOOL, "compare", *argv]
        check = subprocess.run(command, env=env, cwd=self.home, capture_output=True,
                               timeout=8, input=("\n".join(expected) + "\n").encode())
        self.assertEqual(check.returncode, code)
        if code == 2:
            self.assertTrue(check.stderr == (result.USAGE + "\n").encode())
        elif code:
            self.assertRegex(check.stderr, rb"\AHOLD stage=[a-z0-9.-]+\n\Z")
        else:
            self.assertFalse(check.stderr)
            self.assertTrue(check.stdout == ("Receipts match https=1 socks5=1 writes=2 verified_bytes=131072 "
                                             f"content_sha256={self.material.sha} live=HOLD\n").encode())
        if code:
            self.assertFalse(check.stdout)

    def test_compare_after_expiry_requires_only_receipts_and_both_confirmations(self):
        self.publish()
        self.origin.write_bytes(trial_receipt.encode("origin", self.handoff, self.digest, self.material.sha,
                                                      ORIGIN, 20688, 80432))
        self.origin.chmod(0o400)
        self.clock.return_value = START + 3600
        self.compare(0)
        self.compare(expected=(self.handoff, "a" * 64))
        self.compare(expected=("b" * 64, self.digest))
        self.compare(expected=(self.digest,))
        self.compare(argv=[self.origin, self.client])
        self.compare(argv=[self.client, self.client])
        self.compare(2, argv=[self.client])
        self.compare(2, argv=[self.client, self.origin, "forbidden"])
        self.assertTrue(self.marker.read_bytes() == (self.digest + "\n").encode())

    def test_unsafe_inputs_are_rejected_without_reading_special_files(self):
        self.publish()
        self.compare()
        self.origin.symlink_to(self.client)
        self.compare()
        self.origin.unlink()
        os.mkfifo(self.origin, 0o600)
        self.compare()
        self.origin.unlink()
        self.origin.write_bytes(trial_receipt.encode("origin", self.handoff, self.digest, self.material.sha,
                                                      ORIGIN, 1000, 2000))
        self.origin.chmod(0o644)
        self.compare()
        self.origin.chmod(0o600)
        os.link(self.origin, self.home / "second")
        self.compare()
        (self.home / "second").unlink()
        self.origin.write_bytes(b"x" * (trial_receipt.LIMIT + 1))
        self.compare()


class TwoRoles(unittest.TestCase):
    """Private labels and expired decisions. Both network operations are mocked."""

    def setUp(self):
        import trial_download
        import trial_profile
        import vps

        self.client = trial_download
        self.vps = vps
        home = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        material, key = issue("private", "10.0.0.2", "10.0.0.3")
        self.material = material
        self.handoff = sha(material.encode())
        with trial_profile.pilot() as binary:
            digest = binary.digest
        approval = record(handoff=self.handoff, binary=digest)
        self.digest = sha(approval)
        common = {"handoff.txt": material.encode(), "handoff.sha256": (self.handoff + "\n").encode(),
                  "decision.txt": approval}
        self.origin = create_state(home / "vps", {**common, "origin.key": key})
        self.test = create_state(home / "client", {
            **common, "binary.sha256": (digest + "\n").encode(),
            "listeners.txt": trial_download.listener_record(material)})
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch("time.time", return_value=START + 15))
        self.enterContext(patch.object(vps, "local_answers", return_value=[self.digest]))
        self.enterContext(patch.object(trial_download, "local_answers", return_value=[self.digest]))
        self.start = self.enterContext(patch("subprocess.Popen", side_effect=AssertionError))
        self.bind = self.enterContext(patch("socket.socket"))
        self.bind.return_value.__enter__.return_value.getsockname.return_value = (material.origin, 443)
        self.enterContext(patch("select.select", return_value=([], [1], [])))
        self.origin_transfer = self.enterContext(patch.object(vps.trial_origin, "serve"))
        self.pair = self.enterContext(patch.object(trial_download, "pair"))

    def test_paired_local_observations(self):
        def origin(_listener, _context, material, window, counts):
            self.assertTrue((self.origin / "used").is_file())
            self.assertFalse((self.origin / "origin.key").exists())
            self.assertEqual(material, self.material)
            window.remaining()
            counts.tcp = counts.tls = counts.requests = counts.writes = 2

        def client(_binary, material, port, check, verify, completed):
            self.assertTrue((self.test / "used").is_file())
            self.assertEqual(material, self.material)
            self.assertEqual(port, 443)
            verify()
            check()
            completed.extend(CLIENT)

        self.origin_transfer.side_effect = origin
        self.pair.side_effect = client
        self.vps.serve(self.origin)
        self.client.run(self.test)
        self.start.assert_not_called()
        self.assertEqual(self.bind.call_count, 1)
        first = result.protected(self.test / "client.receipt")
        second = result.protected(self.origin / "origin.receipt")
        self.assertTrue(trial_receipt.compare(first, second, self.handoff, self.digest) == self.material.sha)
        output = self.output.getvalue()
        self.assertTrue(output.count(f"handoff_sha256={self.handoff} decision_sha256={self.digest}") == 2)
        self.assertEqual(output.count("result=OK"), 2)
        self.assertFalse(self.material.origin in output or self.material.client in output)
        for path, call in ((self.test, self.client.run), (self.origin, self.vps.serve)):
            with self.assertRaisesRegex(SetupError, "^already-used$"):
                call(path)

    def test_existing_receipt_blocks_new_attempt_without_replacement(self):
        for root, call, name in ((self.test, self.client.run, "client"), (self.origin, self.vps.serve, "origin")):
            file = root / f"{name}.receipt"
            file.write_bytes(b"retain")
            with self.assertRaises(SetupError):
                call(root)
            self.assertFalse((root / "used").exists())
            self.assertEqual(file.read_bytes(), b"retain")
        self.bind.assert_not_called()
        self.pair.assert_not_called()

    def test_incomplete_roles_leave_markers_but_no_receipts(self):
        for root, call in ((self.test, self.client.run), (self.origin, self.vps.serve)):
            with self.assertRaises(SetupError):
                call(root)
            self.assertTrue((root / "used").is_file())
            self.assertFalse(list(root.glob("*.receipt")))
        self.assertEqual(self.output.getvalue().count("result=HOLD"), 2)
        self.assertNotIn("result=OK", self.output.getvalue())
        self.start.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
