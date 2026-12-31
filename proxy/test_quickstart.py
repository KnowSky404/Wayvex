"""Offline quickstart regressions. Real subprocesses here never open sockets."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import quickstart as q


class Quickstart(unittest.TestCase):
    def setUp(self):
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.errors = self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(patch.dict(os.environ, {"ALL_PROXY": "do-not-forward", "GIT_DIR": "private"}))
        self.check = self.enterContext(patch.object(q, "probe", return_value=[]))
        self.enterContext(patch.object(q, "native_tools", return_value=("/tools/rustc", "/tools/cargo")))
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binary = self.home / "wayvex"
        self.binary.write_bytes(b"local")
        self.enterContext(patch.object(q, "PILOT", self.binary))
        self.events = []
        self.runner = self.enterContext(patch.object(q, "run", side_effect=self.fake))

    def artifact(self, *, name="wayvex", features=("network-pilot",)):
        return json.dumps({"reason": "compiler-artifact", "target": {"name": name, "kind": ["bin"]},
                           "features": features, "executable": str(self.binary)}).encode() + b"\n"

    def fake(self, stage, command, env, seconds):
        self.events.append(stage)
        if stage == "fetch":
            self.assertNotIn("CARGO_NET_OFFLINE", env)
            self.assertEqual(command, ["/tools/cargo", "fetch", "--locked", "--manifest-path", "proxy/Cargo.toml"])
            return b""
        if stage == "build":
            self.assertEqual(command[:2], ["/tools/cargo", "build"])
            self.assertIn("--frozen", command)
            self.assertEqual(command[command.index("--features") + 1], "network-pilot")
            self.assertEqual(command[command.index("--target-dir") + 1], q.TARGET)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")
            return self.artifact()
        self.assertNotIn("ALL_PROXY", env)
        self.assertNotIn("GIT_DIR", env)
        self.assertEqual(env["PATH"], q.CLIENT_PATH)
        self.assertEqual(env["HOME"], env["TMPDIR"])
        self.assertEqual(Path(env["HOME"]).stat().st_mode & 0o777, 0o700)
        self.assertEqual(command[-3:], [f"proxy/{stage}.py", self.binary, "-f"])
        count = dict(q.TCP + q.DAILY + q.REPEAT)[stage]
        return f"---\nRan {count} tests in 1.123s\n\nOK\n".encode()

    def test_bad_options_do_not_start_tools(self):
        for args in [["--live"], ["--fetch", "--check"], ["--tcp-only", "--repeat"],
                     ["--repeat", "--repeat"], ["https://private.test"]]:
            self.assertEqual(q.main(args), 2)
        self.assertNotIn("private.test", self.errors.getvalue())
        self.check.assert_not_called()
        self.runner.assert_not_called()

    def test_check_stops_before_build_and_fetch(self):
        q.verify({"--check", "--tcp-only"})
        self.assertEqual(self.check.call_args.kwargs, {"git": False})
        self.check.return_value = ["git", "strace"]
        with self.assertRaisesRegex(q.Failed, "host"):
            q.verify({"--fetch"})
        self.assertIn("git", self.errors.getvalue())
        self.assertIn("strace", self.errors.getvalue())
        self.runner.assert_not_called()

    def test_exact_suites_and_isolation(self):
        q.verify(set())
        self.assertEqual(self.events, ["build", "pilot_origin", "pilot_socks", "pilot_clients",
                                       "pilot_site_clients", "test_prepare_client", "test_use_client"])
        self.assertIn("83 tests", self.output.getvalue())
        for call in self.runner.call_args_list[1:]:
            self.assertFalse(Path(call.args[2]["HOME"]).exists())

    def test_preselected_compiler_replaces_cargo_overrides(self):
        with patch.dict(os.environ, {"RUSTC": "/wrong", "RUSTC_WRAPPER": "/wrapper",
                                     "RUSTC_WORKSPACE_WRAPPER": "/another",
                                     "CARGO_BUILD_RUSTC": "/wrong"}):
            q.verify(set())
        env = self.runner.call_args_list[0].args[2]
        self.assertEqual(env["RUSTC"], "/tools/rustc")
        self.assertEqual((env["RUSTC_WRAPPER"], env["RUSTC_WORKSPACE_WRAPPER"]), ("", ""))
        self.assertNotIn("CARGO_BUILD_RUSTC", env)
        self.assertEqual(self.check.call_args.args[0], env)

    def test_opt_in_only(self):
        q.verify({"--tcp-only", "--fetch"})
        self.assertEqual(self.events, ["fetch", "build", "pilot_origin", "pilot_socks"])
        self.events.clear()
        q.verify({"--repeat"})
        self.assertEqual(self.events[-1], "pilot_repeat")
        self.assertNotIn("fetch", self.events)
        self.assertFalse(any("public" in stage for stage in self.events))

    def test_stale_wrong_or_ambiguous_output(self):
        for data in (b"", self.artifact(name="another"), self.artifact(features=()),
                     self.artifact() * 2, self.artifact().replace(b"wayvex\"", b"other\"")):
            with self.assertRaises(q.Failed):
                q.artifact(data)
        self.binary.unlink()
        with self.assertRaises(q.Failed):
            q.artifact(self.artifact())

    def test_aborted_skipped_or_miscounted_suite_stops_run(self):
        for result in (b"", b"\nRan 4 tests in 0.3s\n\nOK (skipped=1)\n",
                       b"\nRan 3 tests in 0.3s\n\nOK\n", q.Failed("pilot_origin")):
            self.runner.reset_mock()
            self.runner.side_effect = [self.artifact(), result]
            with self.assertRaisesRegex(q.Failed, "pilot_origin"):
                q.verify(set())
            self.assertEqual(self.runner.call_count, 2)
            self.assertNotIn("Loopback OK", self.output.getvalue())

    def test_changed_binary_stops_run(self):
        with patch.object(q, "digest", side_effect=["first", "second"]):
            with self.assertRaisesRegex(q.Failed, "changed-binary"):
                q.verify(set())
        self.assertEqual(self.events, ["build", "pilot_origin"])


class Processes(unittest.TestCase):
    def test_late_success_rejected_after_poll(self):
        with patch.object(q.time, "monotonic", side_effect=[4, 4.1]), \
                patch.object(q.subprocess, "Popen") as spawn, patch.object(q, "collect", return_value=False):
            spawn.return_value.poll.return_value = 0
            spawn.return_value.returncode = 0
            with self.assertRaises(q.Failed):
                q.run("fixture", [], {}, 0.02)

    def test_check_reaps_a_probe_that_outlives_its_tool(self):
        # Try a real misbehaving compiler probe in an independent CLI.
        # The detached helper inherits no pipe that would delay the result.
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt), tempfile.TemporaryDirectory() as temp:
                home = Path(temp)
                fake = home / "cc"
                fake.write_text(f"""#!{sys.executable}
import os, subprocess, sys, time
p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'],
                     start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with open({str(home / 'ready')!r}, 'w') as out:
    out.write(str(p.pid))
print("probe")
time.sleep({5 if interrupt else 0})
""")
                fake.chmod(0o700)
                env = dict(os.environ, PATH=temp + ":" + os.environ["PATH"])
                # No requirement for installed Rust tools or real build here.
                with subprocess.Popen([sys.executable, "-B", q.ROOT / "proxy/quickstart.py",
                                       "--check", "--tcp-only"], env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as runner:
                    deadline = time.monotonic() + 10
                    ready = home / "ready"
                    while (not ready.exists() or not ready.stat().st_size) and time.monotonic() < deadline:
                        if runner.poll() is not None:
                            break
                        time.sleep(0.02)
                    self.assertTrue(ready.exists())
                    if interrupt:
                        runner.send_signal(signal.SIGINT)
                    out, err = runner.communicate(timeout=12)
                self.assertEqual(runner.returncode, 130 if interrupt else 3)
                self.assertNotIn(b"Host prerequisites OK", out)
                self.assertNotIn(b"probe", err)
                self.assertFalse((Path("/proc") / ready.read_text()).exists())

    def test_failure_is_redacted(self):
        output = StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(q.Failed, "^fixture$"):
            q.run("fixture", [sys.executable, "-c", "print('secret'); exit(9)"], {}, 5)
        self.assertNotIn("secret", output.getvalue())

    def test_timeout_and_interrupt_reap_detached_grandchild(self):
        child = """
import subprocess, sys, time
p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)
with open(sys.argv[1], 'w') as out:
    print(p.pid, file=out)
time.sleep(60)
"""
        runner = """
import ctypes, os, signal, sys
import quickstart as q
if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0): sys.exit(9)
signal.signal(signal.SIGINT, q.cancel)
try:
    q.run("fixture", [sys.executable, "-c", sys.argv[1], sys.argv[2]], {}, float(sys.argv[3]))
except q.Failed:
    try: os.waitpid(-1, os.WNOHANG)
    except ChildProcessError: sys.exit(130 if q.interrupted else 3)
sys.exit(1)
"""
        for interrupt in (False, True):
            with self.subTest(interrupt=interrupt), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "pid"
                cmd = [sys.executable, "-B", "-c", runner, child, str(path), "30" if interrupt else "2"]
                with subprocess.Popen(cmd, cwd=Path(__file__).parent, stdout=subprocess.DEVNULL) as proc:
                    deadline = time.monotonic() + 5
                    while not path.exists() and time.monotonic() < deadline and proc.poll() is None:
                        time.sleep(0.02)
                    self.assertTrue(path.exists())
                    if interrupt:
                        proc.send_signal(signal.SIGINT)
                    self.assertEqual(proc.wait(10), 130 if interrupt else 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
