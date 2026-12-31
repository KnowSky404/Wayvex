"""Test-machine preparation on synthetic input. No network or real decisions."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from prepare_client import SetupError, write_private
import trial_client as client
from trial_decision import hold
from trial_material import issue
from trial_profile import PILOT, ports
from trial_state import sha

LAUNCH = [Path(client.__file__).with_name("two-host").resolve(), "client"]


class Offline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.source = self.base / "handoff.txt"
        self.state = self.base / "client"
        self.material, _ = issue("private", "10.1.1.2", "10.1.1.3")
        self.data = self.material.encode()
        self.confirm = sha(self.data)
        write_private(self.source, self.data)

    def test_authenticate_before_consuming_any_field(self):
        with (patch.object(client, "local_answers", return_value=["a" * 64]),
              patch("trial_material.x509.load_der_x509_certificate") as decode,
              self.assertRaisesRegex(SetupError, "handoff")):
            client.handoff(self.source)
        decode.assert_not_called()

    def test_reject_wrong_location_permissions_and_link(self):
        with patch.object(client, "local_answers", return_value=[self.confirm]):
            self.assertEqual(client.handoff(self.source), self.material)
            self.source.chmod(0o644)
            with self.assertRaises(SetupError):
                client.handoff(self.source)
            self.source.chmod(0o600)
            link = self.base / "link"
            link.symlink_to(self.source)
            with self.assertRaises(SetupError):
                client.handoff(link)
            link.unlink()
            os.link(self.source, link)
            with self.assertRaises(SetupError):
                client.handoff(self.source)
            link.unlink()
            self.base.chmod(0o755)
            with self.assertRaises(SetupError):
                client.handoff(self.source)

    def test_missing_tools_fail_without_being_executed(self):
        for tool in ("CURL", "STRACE"):
            with (patch.object(client, tool, self.base / "missing"), patch("subprocess.Popen") as start,
                  self.assertRaisesRegex(SetupError, tool.lower())):
                client.prerequisites()
            start.assert_not_called()

    def test_changed_transfer_during_checks_and_missing_build(self):
        def change(*_):
            self.source.write_bytes(b"x")

        with patch.object(client, "local_answers", return_value=[self.confirm]):
            with patch("trial_profile.PILOT", self.base / "absent"):
                with self.assertRaisesRegex(SetupError, "pilot-build"):
                    client.prepare(self.state, self.source)
            with patch.object(client, "validate", side_effect=change):
                with self.assertRaisesRegex(SetupError, "handoff-changed"):
                    client.prepare(self.state, self.source)
        self.assertFalse(self.state.exists())

    def invoke(self, *argv, code=0, confirmation=None):
        trace = ["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=%network", "-e", "signal=none"]
        env = {"HOME": str(self.base), "LC_ALL": "C",
               "PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
               "PYTHONPATH": "/nonexistent", "CURL_HOME": "/nonexistent"}
        source = self.confirm if confirmation is None else confirmation
        result = subprocess.run(trace + LAUNCH + list(argv), env=env, cwd=self.base,
                                input=(source + "\n").encode(), capture_output=True, timeout=15)
        self.assertEqual(result.returncode, code)
        self.assertFalse(code and result.stdout)
        if code == 2:
            self.assertEqual(result.stderr, (client.USAGE + "\n").encode())
        elif code:
            self.assertRegex(result.stderr, rb"\AHOLD stage=[a-z0-9.-]+\n\Z")
        else:
            self.assertFalse(result.stderr)
        return result.stdout

    def test_real_setup_and_hold(self):
        with PILOT.open("rb") as binary:
            build = hashlib.file_digest(binary, "sha256").hexdigest()
        self.assertEqual(self.invoke("--check"),
                         f"Profiles OK binary_sha256={build} bind=unknown trace=unknown live=HOLD\n".encode())
        output = self.invoke("prepare", self.state, self.source)
        self.assertTrue(output == (f"Prepared offline profiles=2 handoff_sha256={self.confirm} "
                                   f"binary_sha256={build} live=HOLD\n").encode())
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        https, socks = ports(self.material)
        contents = {
            "handoff.txt": self.data,
            "handoff.sha256": (self.confirm + "\n").encode(),
            "binary.sha256": (build + "\n").encode(),
            "listeners.txt": f"https {https}\nsocks5 {socks}\n".encode(),
            "decision.txt": hold("private", self.confirm, build),
        }
        self.assertEqual({entry.name for entry in self.state.iterdir()}, set(contents))
        for name, data in contents.items():
            path = self.state / name
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertTrue(path.read_bytes() == data)
        self.assertTrue(contents["decision.txt"].endswith(b"decision HOLD\n"))
        self.invoke("prepare", self.state, self.source, code=3)
        self.assertTrue((self.state / "decision.txt").read_bytes() == contents["decision.txt"])

    def test_refuse_changed_input_and_bad_arguments_without_state(self):
        self.invoke("prepare", self.state, self.source, "forbidden", code=2)
        self.invoke("prepare", self.state, self.source, code=3, confirmation="0" * 64)
        self.source.write_bytes(self.data.replace(b"private", b"public"))
        self.invoke("prepare", self.state, self.source, code=3)
        self.invoke("prepare", self.state, self.source, code=3, confirmation=sha(self.source.read_bytes()))
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
