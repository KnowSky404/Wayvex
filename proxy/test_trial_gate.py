"""Synthetic NET-F clock and consumption tests. No live binds or requests."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import signal
import tempfile
import threading
import unittest
from unittest.mock import patch

from prepare_client import SetupError
from test_trial_decision import record, START
import trial_gate as gate
from trial_material import issue
from trial_state import create_state, sha
import vps


class Clocks(unittest.TestCase):
    def test_end_inclusive_stop_and_not_before(self):
        for now in (99, 200, 201):
            with patch("time.time", return_value=now), self.assertRaisesRegex(SetupError, "window"):
                gate.Window(100, 200)

    def test_neither_wall_adjustment_nor_suspend_extends_access(self):
        with patch("time.time", return_value=120) as utc, patch.object(gate, "_elapsed", return_value=2) as boot:
            active = gate.Window(100, 200)
            self.assertEqual(active.remaining(), 80)
            utc.return_value = 110
            boot.return_value = 20
            self.assertEqual(active.remaining(), 62)
            boot.return_value = 82
            with self.assertRaises(SetupError):
                active.remaining()

    def test_recheck_utc_after_activation(self):
        with patch("time.time", return_value=120) as utc:
            active = gate.Window(100, 200)
            for utc.return_value in (200, 99):
                with self.assertRaises(SetupError):
                    active.remaining()


class Gate(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(area.cleanup)
        self.material, key = issue("private", "10.0.0.2", "10.0.0.3")
        self.data = self.material.encode()
        self.approval = record(handoff=sha(self.data))
        self.digest = sha(self.approval)
        self.root = create_state(Path(area.name) / "state", {
            "origin.key": key, "handoff.txt": self.data, "decision.txt": self.approval,
            "handoff.sha256": (sha(self.data) + "\n").encode("ascii")})
        self.marker = self.root / "used"
        self.private = self.root / "origin.key"
        # Only the in-process test clock accepts this fixed, expired decision.
        clock = patch("time.time", return_value=START + 30)
        clock.start()
        self.addCleanup(clock.stop)
        self.decision = gate.authorize(self.root, self.material, self.digest)

    def test_change_after_initial_approval(self):
        for name in ("handoff.txt", "handoff.sha256", "decision.txt"):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.assertRaises(SetupError):
                gate.consume(self.root, self.decision)
            self.assertFalse(self.marker.exists())
            path.write_bytes(original)

    def test_protected_decision_and_input(self):
        with self.assertRaises(SetupError):
            gate.authorize(self.root, self.material, "f" * 64)
        for name in ("decision.txt", "handoff.sha256", "handoff.txt"):
            path = self.root / name
            path.chmod(0o644)
            with self.assertRaises(SetupError):
                gate.consume(self.root, self.decision)
            path.chmod(0o600)
            backup = path.with_suffix(".old")
            path.rename(backup)
            path.symlink_to(backup)
            with self.assertRaises(SetupError):
                gate.consume(self.root, self.decision)
            path.unlink()
            backup.rename(path)
        self.assertFalse(self.marker.exists())

    def test_one_local_winner(self):
        barrier = threading.Barrier(8, timeout=4)

        def compete(_):
            barrier.wait()
            try:
                gate.consume(self.root, self.decision, retire=self.private.unlink)
            except (FileExistsError, SetupError):
                return False
            return True

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(compete, range(8))), 1)
        self.assertTrue(self.marker.read_bytes() == (self.digest + "\n").encode())
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.private.exists())
        with self.assertRaises(SetupError):
            gate.consume(self.root, self.decision)

    def test_marker_is_not_followed_or_overwritten(self):
        self.marker.symlink_to(self.private)
        with self.assertRaises(SetupError):
            gate.consume(self.root, self.decision, retire=self.private.unlink)
        self.assertTrue(self.marker.is_symlink())
        self.assertTrue(self.private.is_file())

    def test_sync_failure_consumes_but_never_binds(self):
        with (patch("os.fsync", side_effect=OSError),
              patch.object(vps, "local_answers", return_value=[self.digest]),
              patch("socket.socket") as create, redirect_stdout(io.StringIO()),
              self.assertRaises(OSError)):
            vps.serve(self.root)
        create.assert_not_called()
        self.assertFalse(self.private.exists())
        self.assertTrue(self.marker.is_file())

    def test_interrupt_during_sync_still_retires_key(self):
        sync = os.fsync
        interrupted = False

        def stop(fd):
            nonlocal interrupted
            if not interrupted:
                interrupted = True
                os.kill(os.getpid(), signal.SIGINT)
            sync(fd)

        with (patch("os.fsync", side_effect=stop), patch("socket.socket") as create,
              patch.object(vps, "local_answers", return_value=[self.digest]),
              redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt)):
            vps.serve(self.root)
        create.assert_not_called()
        self.assertFalse(self.private.exists())
        self.assertTrue(self.marker.is_file())

    def test_bind_failure_after_durable_marker_and_no_retry(self):
        sync = os.fsync
        flushed = []
        output = io.StringIO()

        def track(fd):
            sync(fd)
            flushed.append(os.fstat(fd).st_ino)

        def refuse(endpoint):
            self.assertEqual(endpoint, (self.material.origin, 443))
            self.assertIn(self.marker.stat().st_ino, flushed)
            self.assertIn(self.root.stat().st_ino, flushed)
            self.assertFalse(self.private.exists())
            raise PermissionError

        with (patch("os.fsync", side_effect=track), patch("socket.socket") as create,
              patch.object(vps, "local_answers", return_value=[self.digest]), redirect_stdout(output)):
            listener = create.return_value.__enter__.return_value
            listener.bind.side_effect = refuse
            with self.assertRaisesRegex(SetupError, "origin-bind"):
                vps.serve(self.root)
            with self.assertRaisesRegex(SetupError, "already-used"):
                vps.serve(self.root)
            create.assert_called_once()
            listener.bind.assert_called_once()
            listener.listen.assert_not_called()
        self.assertNotIn("ready", output.getvalue())
        self.assertNotIn(self.material.origin, output.getvalue())
        self.assertIn("result=HOLD tcp=0 tls=0 requests=0 writes=0", output.getvalue())

    def test_blocked_readiness_output_closes_listener(self):
        with (patch("socket.socket") as create, patch.object(vps, "local_answers", return_value=[self.digest]),
              patch("select.select", return_value=([], [], [])), redirect_stdout(io.StringIO()),
              patch.object(vps.trial_origin, "serve") as responder):
            listener = create.return_value.__enter__.return_value
            listener.getsockname.return_value = (self.material.origin, 443)
            with self.assertRaisesRegex(SetupError, "origin-ready"):
                vps.serve(self.root)
            responder.assert_not_called()
            create.return_value.__exit__.assert_called_once()
        self.assertTrue(self.marker.exists())

    def test_foreground_uses_exact_endpoint_and_rejects_missing_counts(self):
        output = io.StringIO()
        with (patch("socket.socket") as create, patch.object(vps, "local_answers", return_value=[self.digest]),
              patch.object(vps.trial_origin, "serve") as responder, redirect_stdout(output)):
            listener = create.return_value.__enter__.return_value
            listener.getsockname.return_value = (self.material.origin, 443)
            with self.assertRaisesRegex(SetupError, "origin-counts"):
                vps.serve(self.root)
            listener.bind.assert_called_once_with((self.material.origin, 443))
            listener.listen.assert_called_once_with(1)
            responder.assert_called_once()
            self.assertEqual(responder.call_args.args[2], self.material)
            self.assertIn("VPS ready\nOrigin result=HOLD", output.getvalue())
            self.assertTrue(self.marker.exists())
            self.assertFalse(self.private.exists())

    def test_key_mismatch_or_expiry_before_consumption(self):
        with (patch.object(vps, "local_answers", return_value=[self.digest]), patch("socket.socket") as create):
            with patch("time.time", return_value=START + 300), self.assertRaises(SetupError):
                vps.serve(self.root)
            self.private.write_bytes(b"invalid")
            with self.assertRaises(ValueError):
                vps.serve(self.root)
            create.assert_not_called()
            self.assertFalse(self.marker.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
