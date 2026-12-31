"""Linux supervision tests. Private pipes, owned synthetic children and no network."""

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from trial_gate import Window
from trial_process import SetupError, Traced, phase, supervision, traced
from trial_state import STOP


def active():
    return Window(time.time() - 1, time.time() + 10)


@contextmanager
def worker(code):
    # The test program only reads synthetic bytes and has no listener.
    with subprocess.Popen([sys.executable, "-E", "-s", "-B", "-c", code],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, bufsize=0) as proc:
        try:
            with os.fdopen(os.memfd_create("wv-test"), "rb") as metadata:
                yield Traced(proc, metadata.fileno())
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


class Supervisor(unittest.TestCase):
    def test_owned_child_bounded_output_and_errors(self):
        with supervision(active()) as check:
            with worker("import os;os.write(1,os.read(0,256))") as child:
                child.send(b"test")
                self.assertEqual(child.finish(check, "curl", 4), b"test")
            for code in ("import sys;sys.exit(17)", "print('tiny')", "import os;os.write(2,b'x')",
                         "import os;os.write(1,b'y'*1000000)"):
                with self.subTest(code=code), worker(code) as child, self.assertRaisesRegex(SetupError, "^curl$"):
                    child.finish(check, "curl", 4)

    def test_known_curl_errors_only_report_fixed_stages(self):
        for code, stage in ((7, "client-connect"), (28, "client-timeout"), (35, "client-tls"),
                            (60, "client-trust"), (90, "client-pin"), (97, "client-socks"), (77, "client-transfer")):
            with worker(f"import sys;sys.exit({code})") as child, self.assertRaisesRegex(SetupError, f"^{stage}$"):
                child.finish(active().remaining, "client-transfer")

    def test_missing_and_malformed_acknowledgement(self):
        with supervision(active()) as check:
            for code in ("pass", "print('proxy ready')", "import os;os.write(2,b'proxy ready\\nextra')"):
                with self.subTest(code=code), worker(code) as child, self.assertRaisesRegex(SetupError, "^listener-ready$"):
                    child.ready(check, None, 31876)

    def test_bounded_wait_for_early_pipe_close_and_wedged_child(self):
        with supervision(active()) as check:
            for actions in ("", "import os;os.close(1);os.close(2);"):
                with worker(actions + "import time;time.sleep(12)") as child:
                    with self.assertRaisesRegex(SetupError, "^cutoff$"):
                        child.finish(phase(check, 0.2, "cutoff"), "curl")

    def test_pause_charged_to_phase_even_if_wall_clock_recovers(self):
        with patch("trial_process.time.clock_gettime", side_effect=[10, 15]):
            wait = phase(lambda: 60, 5, "expired")
            with self.assertRaisesRegex(SetupError, "^expired$"):
                wait()

    def test_no_ignored_children_or_blocked_stop(self):
        with patch("trial_process.signal.getsignal", return_value=signal.SIG_IGN):
            with self.assertRaisesRegex(SetupError, "^child-supervision$"), supervision(active()):
                self.fail()
        old = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM])
        try:
            with self.assertRaisesRegex(SetupError, "^child-supervision$"), supervision(active()):
                self.fail()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)

    def test_reap_owned_group_on_each_handled_interrupt(self):
        for sig in STOP:
            handler = signal.getsignal(sig)
            with self.subTest(sig=sig), tempfile.TemporaryDirectory(dir="/tmp") as temp:
                with self.assertRaises(KeyboardInterrupt), supervision(active()) as check:
                    with traced(check, Path(temp)) as child:
                        # curl waits for its config. No URL or credentials are sent.
                        leader = child.proc
                        time.sleep(0.05)
                        self.assertIsNone(leader.poll())
                        os.kill(os.getpid(), sig)
                        check()
                self.assertEqual(signal.getsignal(sig), handler)
                self.assertIsNotNone(leader.returncode)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(-leader.pid, os.WNOHANG)

    def test_no_spawn_after_window_and_no_oversize_input(self):
        with patch("trial_process.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(SetupError, "^expired$"):
                with traced(phase(lambda: 0, 3, "expired"), Path(".")):
                    self.fail()
            spawn.assert_not_called()
        with worker("import os;os.read(0,1)") as child, self.assertRaisesRegex(SetupError, "^client-input$"):
            child.send(b"x" * 2049)


if __name__ == "__main__":
    unittest.main(verbosity=2)
