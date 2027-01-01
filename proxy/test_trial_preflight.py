"""Synthetic NET-F plans only. Deny network syscalls even on a CLI regression."""

from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from prepare_client import SetupError, write_private
from test_trial_decision import record
import trial_client
import trial_download
from trial_material import issue
from trial_profile import PILOT
from trial_state import create_state, sha
import vps

TOOL = Path(__file__).with_name("two-host").resolve()
ROLES = ("vps", "client")
TRACE = ["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=%network",
         "-e", "inject=%network:error=EPERM", "-e", "signal=none"]


def snapshot(root):
    # Detect even a temporary entry or a rewrite of identical bytes. Ignore atime.
    entries = {}
    for path in (root, *root.iterdir()):
        info = path.lstat()
        contents = sha(path.read_bytes()) if stat.S_ISREG(info.st_mode) else None
        entries[path] = (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                         info.st_mtime_ns, info.st_ctime_ns, contents)
    return entries


class Preflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with PILOT.open("rb") as binary:
            cls.build = hashlib.file_digest(binary, "sha256").hexdigest()

    def plan(self, *, scope="private", offset=600, **changes):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        pair = ("10.0.0.2", "10.0.0.3") if scope == "private" else ("172.15.255.254", "172.32.0.1")
        material, key = issue(scope, *pair)
        data = material.encode()
        start = int(time.time()) + offset

        def utc(seconds):
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))

        fields = dict(handoff=sha(data), binary=self.build, start=utc(start), end=utc(start + 300))
        fields.update(changes)
        approval = record(scope, **fields)
        self.confirm = sha(approval)
        files = {"handoff.txt": data, "handoff.sha256": (sha(data) + "\n").encode(),
                 "decision.txt": approval}
        create_state(self.home / "vps", {**files, "origin.key": key})
        create_state(self.home / "client", {
            **files, "binary.sha256": (fields["binary"] + "\n").encode(),
            "listeners.txt": trial_download.listener_record(material)})

    def verify(self, role, window=None, *, answer=None, extra=False):
        root = self.home / role
        before = snapshot(root)
        args = ["verify", root] + (["forbidden"] if extra else [])
        env = {"HOME": str(self.home), "LC_ALL": "C",
               "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
        if answer is None:
            answer = (self.confirm + "\n").encode()

        def invoke(cmd):
            result = subprocess.run(TRACE + cmd, cwd=TOOL.parent, env=env, timeout=15,
                                    capture_output=True, input=answer)
            self.assertTrue(snapshot(root) == before)
            return result

        def held(result):
            self.assertEqual(result.returncode, 3)
            self.assertFalse(result.stdout)
            self.assertTrue(re.fullmatch(rb"HOLD stage=[a-z0-9.-]+\n", result.stderr))

        result = invoke([TOOL, role, *args])
        if role == "vps" and not extra:
            try:
                vps.port_permission()
            except SetupError:
                # On a privileged 443 host, also exercise the offline checks in isolation.
                held(result)
                result = invoke([sys.executable, "-E", "-s", "-B", "-c", (
                    "import sys,vps;from unittest.mock import patch\n"
                    "with patch.object(vps, 'port_permission'):\n"
                    "    sys.exit(vps.cli(vps.main, sys.argv[1:]))"), *args])
        if extra:
            self.assertEqual(result.returncode, 2)
            usage = vps.USAGE if role == "vps" else trial_client.USAGE
            self.assertTrue(result.stderr == (usage + "\n").encode())
            self.assertFalse(result.stdout)
        elif window:
            self.assertEqual(result.returncode, 0)
            self.assertFalse(result.stderr)
            expected = f"Offline role={role} plan=matched window={window} live=HOLD\n"
            self.assertTrue(result.stdout == expected.encode())
        else:
            held(result)

    def test_both_roles_repeat_without_consuming_or_retiring(self):
        for offset, window in ((600, "future"), (-30, "active")):
            self.plan(offset=offset)
            for role in ROLES:
                self.verify(role, window)
                self.verify(role, window)

    def test_private_pipe_confirmation_only(self):
        self.plan()
        for role in ROLES:
            self.verify(role, extra=True)
            for answer in (b"f" * 64 + b"\n", self.confirm.encode(), (self.confirm + "\n\n").encode()):
                self.verify(role, answer=answer)

    def test_hold_expiry_certificate_cutoff_and_binding(self):
        for changes in (dict(decision="HOLD"), dict(offset=-600), dict(offset=86400),
                        dict(handoff="a" * 64), dict(security="HOLD")):
            self.plan(**changes)
            for role in ROLES:
                self.verify(role)

    def test_public_requires_prior_private_acceptance(self):
        self.plan(scope="public")
        for role in ROLES:
            self.verify(role, "future")
        self.plan(scope="public", private_acceptance="NA")
        for role in ROLES:
            self.verify(role)

    def test_wrong_origin_key_and_actual_executable_binding(self):
        self.plan()
        _, different = issue("private", "10.0.0.2", "10.0.0.3")
        (self.home / "vps/origin.key").write_bytes(different)
        self.verify("vps")
        # Both the decision and local record agree, but the actual build differs.
        self.plan(binary="b" * 64)
        self.verify("client")

    def test_unsafe_changed_or_consumed_state(self):
        self.plan()
        for role in ROLES:
            root = self.home / role
            for name in ("extra", "used"):
                write_private(root / name, b"retain")
                self.verify(role)
                (root / name).unlink()
            decision = root / "decision.txt"
            decision.chmod(0o644)
            self.verify(role)
            decision.chmod(0o600)
            for name in (("origin.key",) if role == "vps" else ("binary.sha256", "listeners.txt")):
                path = root / name
                saved = path.read_bytes()
                path.write_bytes(b"changed\n")
                self.verify(role)
                path.write_bytes(saved)
            (root / "handoff.txt").unlink()
            self.verify(role)

    def test_future_still_cannot_run_or_serve(self):
        self.plan()
        with (patch("socket.socket", side_effect=AssertionError) as bind,
              patch("subprocess.Popen", side_effect=AssertionError) as launch,
              redirect_stdout(io.StringIO())):
            for role, module, action in (("vps", vps, vps.serve), ("client", trial_download, trial_download.run)):
                root = self.home / role
                before = snapshot(root)
                with (patch.object(module, "local_answers", return_value=[self.confirm]),
                      self.assertRaisesRegex(SetupError, "^decision-window$")):
                    action(root)
                self.assertTrue(snapshot(root) == before)
            bind.assert_not_called()
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
