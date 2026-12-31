"""Offline tests. The reviewed network-pilot build must already be in place."""

from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from prepare_client import SetupError
import trial_material
import trial_profile as trial


class BinaryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        self.path = self.root / "wayvex"
        # Synthetic file for descriptor tests only. Never execute this file.
        self.path.write_bytes(b"fixture")
        self.path.chmod(0o700)
        self.enterContext(patch.object(trial, "PILOT", self.path))

    def test_cargo_hardlink_and_first_read_atime_change(self):
        os.link(self.path, self.root / "cargo-link")
        os.utime(self.path, (1, 2))
        digest = sha256(b"fixture").hexdigest()
        with trial.pilot(digest) as pilot:
            self.assertEqual(pilot.digest, digest)
            self.assertEqual(pilot.path, f"/proc/self/fd/{pilot.fd}")
            self.assertTrue(os.path.samestat(os.fstat(pilot.fd), self.path.stat()))
            self.assertFalse(os.get_inheritable(pilot.fd))
            pilot.check()
        with self.assertRaises(OSError):
            os.fstat(pilot.fd)

    def test_wrong_digest_rejected_before_use(self):
        for expected in ("", "0" * 64, sha256(b"fixture").hexdigest().upper()):
            with self.assertRaisesRegex(SetupError, "^pilot-digest$"), trial.pilot(expected):
                self.fail("unverified executable")

    def test_unsafe_binary_or_parent(self):
        def rejected():
            with self.assertRaises(SetupError), trial.pilot():
                self.fail("unsafe executable")

        for mode in (0o600, 0o720, 0o702, 0o4700, 0o2700):
            self.path.chmod(mode)
            rejected()
        self.path.chmod(0o700)
        self.root.chmod(0o720)
        rejected()
        self.root.chmod(0o700)
        other = self.path.rename(self.root / "other")
        self.path.symlink_to(other)
        rejected()
        self.path.unlink()
        os.mkfifo(self.path)
        rejected()

    def test_changed_content_permissions_and_replacement(self):
        with trial.pilot() as pilot:
            self.path.write_bytes(b"changed")
            with self.assertRaises(SetupError):
                pilot.check()
        with trial.pilot() as pilot:
            self.path.chmod(0o777)
            with self.assertRaises(SetupError):
                pilot.check()
        self.path.chmod(0o700)
        with trial.pilot() as pilot:
            self.path.unlink()
            self.path.write_bytes(b"changed")
            self.path.chmod(0o700)
            with self.assertRaises(SetupError):
                pilot.check()

    def test_recheck_after_inspect(self):
        material, _ = trial_material.fixture()
        roots = []

        def check(args, *, cwd, **kwargs):
            roots.append(cwd)
            if args[1] == "pilot-check":
                return subprocess.CompletedProcess(args, 0, b"valid pilot configuration\n", b"")
            self.path.write_bytes(b"changed")
            report = b"grant=1 protocol=socks5 decision=direct dns=off runtime=unknown\n"
            return subprocess.CompletedProcess(args, 0, report, b"")

        with trial.pilot() as pilot, patch.object(subprocess, "run", check):
            with self.assertRaisesRegex(SetupError, "^pilot-changed$"):
                with trial.profile(pilot, material, "socks5", origin_port=19443):
                    self.fail("changed binary")
        self.assertEqual(len(roots), 2)
        self.assertFalse(roots[0].exists())


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.local, _ = trial_material.fixture()
        self.live, _ = trial_material.issue("private", "10.0.0.1", "10.0.0.2")
        self.pilot = self.enterContext(trial.pilot())

    def test_offline_distinct_ports_and_scope(self):
        for material, port in ((self.local, 19443), (self.live, 443)):
            pair = trial.ports(material, port)
            self.assertEqual(pair, trial.ports(material, port))
            self.assertNotEqual(*pair)
            self.assertTrue(61440 <= pair[0] < 63488 <= pair[1] <= 65535)
            self.assertNotIn(port, pair)
        for port in trial.ports(self.local, 19443):
            self.assertNotIn(port, trial.ports(self.local, port))
        for material, port in ((self.live, 444), (self.live, 443.0), (self.local, 443),
                               (self.local, 1023), (self.local, 65536), (None, 443)):
            with self.assertRaises(SetupError):
                trial.ports(material, port)
        with self.assertRaises(SetupError), trial.profile(self.pilot, self.live, "socks5h"):
            self.fail("unexpected protocol")

    def test_real_pilot_both_profiles_and_scopes(self):
        pairs = set()
        for material, port in ((self.local, 19443), (self.live, 443)):
            for index, protocol in enumerate(("https", "socks5")):
                with patch.object(subprocess, "run", wraps=subprocess.run) as run, \
                        trial.profile(self.pilot, material, protocol, origin_port=port) as item:
                    item.check()
                    root = item.root
                    self.assertEqual(root.parent, Path("/tmp"))
                    self.assertTrue(root.name.startswith("wv-pair-"))
                    self.assertEqual(item.port, trial.ports(material, port)[index])
                    self.assertEqual(item.protocol, protocol)
                    self.assertTrue(item.credential not in pairs and item.credential not in repr(item).encode())
                    pairs.add(item.credential)
                    self.assertTrue((root / "client.auth").read_bytes() == item.credential)
                    self.assertTrue((root / "origin.pem").read_bytes() == material.leaf_pem)
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE((root / "empty").stat().st_mode), 0o700)
                    self.assertFalse(list((root / "empty").iterdir()))
                    files = {"pilot.conf", "policy.wvx", "client.auth", "origin.pem"}
                    if protocol == "https":
                        files.update(("local.key", "local.der", "listener-ca.pem"))
                        self.assertTrue((root / "listener-ca.pem").read_bytes() != material.leaf_pem)
                    self.assertEqual(set(os.listdir(root)), files | {"empty"})
                    for name in files:
                        self.assertEqual(stat.S_IMODE((root / name).stat().st_mode), 0o600)
                    lines = (root / "pilot.conf").read_text().splitlines()
                    self.assertEqual(len(lines), 4)
                    self.assertEqual(lines[0], f"pilot {index + 1}")
                    self.assertIn(f"{protocol} 127.0.0.1:{item.port} ", lines[1])
                    self.assertEqual(lines[2], f"origin {material.scope} {material.origin}:{port}")
                    policy = (root / "policy.wvx").read_text()
                    self.assertIn(f"rule exact ip {material.origin} yes\n", policy)
                    self.assertTrue(policy.endswith("default no\n"))
                    self.assertEqual(run.call_count, 2)
                    for call, command in zip(run.call_args_list, ("pilot-check", "pilot-inspect")):
                        self.assertTrue(call.args[0] == [self.pilot.path, command, "pilot.conf"])
                        self.assertTrue(call.kwargs["env"] == {})
                        self.assertEqual(call.kwargs["pass_fds"], (self.pilot.fd,))
                self.assertFalse(root.exists())

    def test_tamper_detection(self):
        with trial.profile(self.pilot, self.live, "socks5") as item:
            root = item.root
            policy = root / "policy.wvx"
            original = policy.read_bytes()
            policy.write_bytes(original.replace(b"default no", b"default go"))
            with self.assertRaises(SetupError):
                item.check()
            policy.write_bytes(original)
            policy.chmod(0o400)
            with self.assertRaises(SetupError):
                item.check()
            policy.chmod(0o600)
            extra = root / "empty" / "extra"
            extra.touch()
            with self.assertRaises(SetupError):
                item.check()
            extra.unlink()
            saved = policy.rename(root / "saved")
            policy.symlink_to(saved)
            with self.assertRaises(SetupError):
                item.check()
            policy.unlink()
            saved.rename(policy)
            item.check()
        self.assertFalse(root.exists())

    def test_changed_root_keeps_replacement_and_cleans_owned_files(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            original = Path(directory) / "moved"
            with self.assertRaisesRegex(SetupError, "^profile-cleanup$"):
                with trial.profile(self.pilot, self.live, "socks5") as item:
                    item.root.rename(original)
                    item.root.mkdir(mode=0o700)
                    self.addCleanup(item.root.rmdir)
                    with self.assertRaises(SetupError):
                        item.check()
            self.assertTrue(item.root.is_dir())
            self.assertFalse(list(original.iterdir()))

    def test_partial_setup_cleanup(self):
        roots = []
        original = trial.exclusive

        def interrupt(path, data, created):
            roots.append(path.parent.resolve())
            original(path, data, created)
            if len(created) == 2:
                raise KeyboardInterrupt

        with patch.object(trial, "exclusive", interrupt):
            with self.assertRaises(KeyboardInterrupt):
                with trial.profile(self.pilot, self.live, "https"):
                    self.fail("interrupted setup")
        self.assertEqual(len(roots), 2)
        self.assertFalse(roots[0].exists())

    def test_failed_and_interrupted_checks_clean_up(self):
        for result in (subprocess.CompletedProcess([], 3, b"", b""),
                       subprocess.CompletedProcess([], 0, b"valid pilot configuration\n", b"unexpected"),
                       subprocess.CompletedProcess([], 0, b"unexpected", b""),
                       subprocess.TimeoutExpired("pilot-check", 5), KeyboardInterrupt()):
            with patch.object(subprocess, "run", side_effect=[result]) as run:
                with self.assertRaises((SetupError, subprocess.TimeoutExpired, KeyboardInterrupt)):
                    with trial.profile(self.pilot, self.live, "https"):
                        self.fail("invalid checks")
                self.assertFalse(run.call_args.kwargs["cwd"].exists())


if __name__ == "__main__":
    unittest.main()
