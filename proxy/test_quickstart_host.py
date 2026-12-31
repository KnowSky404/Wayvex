"""Offline negative cases for the client prerequisite checks."""

import os
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import quickstart_host as host


class HostTests(unittest.TestCase):
    def test_isolated_clients_and_no_automatic_install(self):
        with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": "/private", "RUSTUP_AUTO_INSTALL": "1"}), \
                patch.object(subprocess, "check_output") as invoke:
            host._output("git", "--no-lazy-fetch", "--exec-path")
            kwargs = invoke.call_args.kwargs
            self.assertEqual(kwargs["cwd"], "/")
            self.assertEqual(kwargs["env"], {"LC_ALL": "C", "PATH": "/usr/local/bin:/usr/bin:/bin",
                                             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
            host._output("cargo", "-vV", build=True)
            kwargs = invoke.call_args.kwargs
            self.assertEqual(kwargs["cwd"], host.ROOT)
            self.assertEqual(kwargs["env"]["RUSTUP_AUTO_INSTALL"], "0")
            self.assertEqual(kwargs["env"]["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(os.environ["RUSTUP_AUTO_INSTALL"], "1")

    def test_base_check_restores_build_path(self):
        def probe():
            yield os.environ["PATH"]

        with patch.dict(os.environ, {"PATH": "/toolchain"}), \
                patch.object(host.check_prerequisites, "missing", probe):
            self.assertEqual(host._base(), [host.CLIENT_PATH])
            self.assertEqual(os.environ["PATH"], "/toolchain")
            del os.environ["PATH"]
            self.assertEqual(host._base(), [host.CLIENT_PATH])
            self.assertNotIn("PATH", os.environ)

    def test_require_git_capabilities_and_https_helper(self):
        config = b"http.maxRetries\nhttp.proxySSLCAInfo\n"
        for capabilities, present, ok in ((config, True, True), (config, False, False),
                                          (b"http.proxySSLCAInfo", True, False),
                                          (b"http.maxRetries", True, False)):
            with patch.object(host, "_output", side_effect=[capabilities, b"/tools\n"]) as command, \
                    patch.object(os.path, "isfile", return_value=present), patch.object(os, "access", return_value=True):
                self.assertEqual(host._git_ready(), ok)
                self.assertEqual(command.call_args_list[0].args, ("git", "--no-lazy-fetch", "help", "--config"))

    def test_require_both_pinned_versions_and_gnu_hosts(self):
        good = b"release: 1.2.3\nhost: x86_64-unknown-linux-gnu\n"
        wrong = good.replace(b"1.2.3", b"1.2.30")
        foreign = good.replace(b"gnu", b"musl")
        for rust, cargo, ok in ((good, good, True), (wrong, good, False),
                                 (good, wrong, False), (good, foreign, False)):
            with patch.object(host.Path, "read_text", return_value='[toolchain]\nchannel="1.2.3"'), \
                    patch.object(host, "native_tools", return_value=("/tools/rustc", "/tools/cargo")), \
                    patch.object(host, "_output", side_effect=[rust, cargo]):
                self.assertEqual(host._rust_ready(), ok)

    def test_never_execute_a_rustup_shim_even_to_probe_the_version(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"PATH": root, "RUSTUP_HOME": root}):
            directory = host.Path(root)
            shim = directory / "rustup"
            shim.write_text("#!/bin/sh\nexit 1\n")
            shim.chmod(0o700)
            os.link(shim, directory / "cargo")
            (directory / "rustc").symlink_to(shim)
            with patch.object(host, "_output") as launch:
                self.assertFalse(host._rust_ready())
                launch.assert_not_called()
            folder = directory / "toolchains" / f"{host._channel()}-x86_64-unknown-linux-gnu" / "bin"
            folder.mkdir(parents=True)
            for name in ("rustc", "cargo"):
                (folder / name).write_text("#!/bin/sh\nexit 1\n")
                (folder / name).chmod(0o700)
            self.assertEqual(host.native_tools(), (str(folder / "rustc"), str(folder / "cargo")))
            (folder / "rustc").unlink()
            os.link(shim, folder / "rustc")
            self.assertIsNone(host.native_tools())

    def test_pidfd_denial_closes_descriptor(self):
        with patch.object(os, "pidfd_open", return_value=123), \
                patch.object(signal, "pidfd_send_signal", side_effect=PermissionError), \
                patch.object(os, "close") as close:
            self.assertFalse(host._pidfd_ready())
            close.assert_called_once_with(123)

    def test_waitid_requires_kernel_pidfd_support(self):
        with patch.object(os, "pidfd_open", return_value=123), \
                patch.object(signal, "pidfd_send_signal"), patch.object(os, "close"), \
                patch.object(os, "waitid", side_effect=[ChildProcessError, OSError]):
            self.assertTrue(host._pidfd_ready())
            self.assertFalse(host._pidfd_ready())

    def test_missing_or_failing_tools_never_echo_errors(self):
        for error in (FileNotFoundError("/private"), subprocess.TimeoutExpired("/private", 5),
                      subprocess.CalledProcessError(1, "/private", output=b"secret")):
            with patch.object(subprocess, "check_output", side_effect=error), \
                    patch.object(host.check_prerequisites, "missing", return_value=["base"]), \
                    patch.object(host, "_pidfd_ready", return_value=False):
                failures = list(host.missing())
                for marker in ("base", "cryptography", "pidfd", "subreaper", "strace", "curl",
                               "Git", "compiler", "rustc"):
                    self.assertTrue(any(marker in issue for issue in failures))
                self.assertNotIn("private", str(failures))
                self.assertNotIn("secret", str(failures))

    def test_tcp_only_skips_just_git(self):
        with patch.object(host, "_output", return_value=b""), \
                patch.object(host.check_prerequisites, "missing", return_value=[]), \
                patch.object(host, "_git_ready", return_value=False) as git:
            failures = list(host.missing(git=False))
            git.assert_not_called()
            full = list(host.missing())
            git.assert_called_once()
            self.assertEqual(failures, [item for item in full if "Git" not in item])

    def test_certificate_needs_trustout_and_addtrust(self):
        with patch.object(host, "_output", side_effect=[b"leaf", b"-----BEGIN CERTIFICATE-----"]):
            self.assertIn("OpenSSL", next(host._certificates()))


if __name__ == "__main__":
    unittest.main()
