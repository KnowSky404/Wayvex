"""Real one-task clients, confined to two owned loopback listeners and synthetic data."""

import hashlib
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from git_origin import GitOrigin
from loopback import BINARY, listen
from pilot_client_tools import _check_calls
from test_prepare_client import PATH, PreparedFixture
import use_client

TOOL = Path(use_client.__file__).resolve()
FILE_URL = "https://origin.test:443/file"
GIT_URL = "https://origin.test/repo.git"
BODY = b"Private synthetic contents.\x00\n" * 8192


def response(body=BODY, status=b"200 OK", extra=b""):
    return (b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n" + extra
            + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def send_short_reply(tls, packet, *, rejected_download=False):
    # Queue the HEAD or short error reply together with close_notify. A
    # second write can race curl closing the tunnel after reading headers.
    # Only a deliberately rejected download can omit its reciprocal alert.
    timeout = tls.gettimeout()
    tls.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
    try:
        tls.sendall(packet)
        tls.setblocking(False)
        try:
            raw = tls.unwrap()
        except ssl.SSLWantReadError:
            raw = None
        except ssl.SSLEOFError:
            if not rejected_download:
                raise
            return
    finally:
        tls.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
        tls.settimeout(timeout)
    if raw is None:
        try:
            raw = tls.unwrap()
        except ssl.SSLEOFError:
            if not rejected_download:
                raise
            return
    raw.close()


def request(tls):
    data = b""
    while b"\r\n\r\n" not in data:
        part = tls.recv(4096)
        if not part or len(data) > 16384:
            raise AssertionError("incomplete application request")
        data += part
    head, _, body = data.partition(b"\r\n\r\n")
    if re.search(rb"(?im)^(?:proxy-authorization|authorization|cookie):", head):
        raise AssertionError("credential reached origin")
    length = re.search(rb"(?im)^content-length: ([0-9]+)\r?$", head)
    size = int(length[1]) if length else 0
    if size > 65536 or len(body) > size:
        raise AssertionError("invalid body length")
    while len(body) < size:
        part = tls.recv(size - len(body))
        if not part:
            raise AssertionError("short application request")
        body += part
    return head + b"\r\n\r\n" + body


class DownloadClose(unittest.TestCase):
    def test_waits_for_peer_with_original_timeout(self):
        for rejected in (False, True):
            tls, raw = Mock(), Mock()
            tls.gettimeout.return_value = 5
            tls.unwrap.side_effect = [ssl.SSLWantReadError(), raw]
            send_short_reply(tls, b"short", rejected_download=rejected)
            self.assertEqual(tls.method_calls, [
                call.gettimeout(), call.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1),
                call.sendall(b"short"), call.setblocking(False), call.unwrap(),
                call.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0),
                call.settimeout(5), call.unwrap(),
            ])
            raw.close.assert_called_once_with()

    def test_only_rejected_download_allows_unwrap_eof(self):
        for rejected in (False, True):
            for error in (ssl.SSLEOFError, BrokenPipeError, ConnectionResetError):
                tls = Mock()
                tls.sendall.side_effect = error
                with self.assertRaises(error):
                    send_short_reply(tls, b"short", rejected_download=rejected)
                tls.unwrap.assert_not_called()
                tls.setsockopt.assert_called_with(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
            for error in (ssl.SSLEOFError, ssl.SSLWantWriteError, BrokenPipeError,
                          ConnectionResetError, TimeoutError):
                for steps in ([error], [ssl.SSLWantReadError, error]):
                    tls = Mock()
                    tls.unwrap.side_effect = steps
                    if rejected and error is ssl.SSLEOFError:
                        send_short_reply(tls, b"short", rejected_download=True)
                    else:
                        with self.assertRaises(error):
                            send_short_reply(tls, b"short", rejected_download=rejected)
                    tls.setsockopt.assert_called_with(socket.IPPROTO_TCP, socket.TCP_CORK, 0)


class OutputChecks(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.parent / "private"
        self.root.mkdir(mode=0o700)
        self.item = self.root / "entry"
        self.outside = self.parent / "outside"
        self.outside.write_bytes(b"unchanged")

    def size(self, running):
        return use_client.directory_size(self.root, git_running=running)

    def test_git_probe_must_actually_disappear(self):
        other = self.root / "kept"
        other.write_bytes(b"kept")
        real = os.lstat
        for kind in ("link", "unlinked", "renamed"):
            if kind == "link":
                self.item.symlink_to(self.outside)
            else:
                self.item.write_bytes(b"temporary")
            seen = []

            def snapshot(name, *, dir_fd=None):
                if name == self.item.name and not seen:
                    seen.append(kind)
                    if kind == "link":
                        info = real(name, dir_fd=dir_fd)
                        self.item.unlink()
                        return info
                    if kind == "unlinked":
                        with self.item.open("rb") as handle:
                            self.item.unlink()
                            return os.fstat(handle.fileno())
                    self.item.rename(self.parent / "moved")
                return real(name, dir_fd=dir_fd)

            with patch.object(os, "lstat", side_effect=snapshot):
                self.assertEqual(self.size(True), 4)
            self.assertEqual(seen, [kind])
            self.assertEqual(self.size(False), 4)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_replaced_probe_and_disappearing_final_entry_are_rejected(self):
        real = os.lstat
        for running in (True, False):
            self.item.symlink_to(self.outside)
            seen = []

            def replace(name, *, dir_fd=None):
                info = real(name, dir_fd=dir_fd)
                if name == self.item.name and not seen:
                    self.item.unlink()
                    seen.append(True)
                    if running:
                        self.item.write_bytes(b"replacement")
                return info

            with patch.object(os, "lstat", side_effect=replace):
                with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                    self.size(running)
            self.assertTrue(seen)
            if running:
                self.item.unlink()

    def test_pack_install_recounts_the_new_listing_exactly_once(self):
        folder = self.root / "partial/.git/objects/pack"
        folder.mkdir(parents=True)
        temporary = folder / "tmp_pack_abcdef"
        final = folder / ("pack-" + "a" * 40 + ".pack")
        real = os.lstat
        for first, second in ((temporary, final), (final, temporary)):
            for budget in (5, 4):
                first.write_bytes(b"bytes")
                seen = False

                def installing(name, *, dir_fd=None):
                    nonlocal seen
                    if name == first.name and not seen:
                        seen = True
                        second.hardlink_to(first)
                    return real(name, dir_fd=dir_fd)

                with (patch.object(os, "lstat", side_effect=installing),
                      patch.object(use_client.time, "sleep", side_effect=lambda _: temporary.unlink()) as wait,
                      patch.object(use_client, "LIMIT", budget)):
                    if budget == 5:
                        self.assertEqual(self.size(True), 5)
                    else:
                        with self.assertRaisesRegex(use_client.Rejected, "^size$"):
                            self.size(True)
                wait.assert_called_once()
                self.assertEqual(self.size(False), 5)
                final.unlink()

    def test_pack_recount_handles_vanishing_locks_only_while_git_runs(self):
        folder = self.root / "partial/.git/objects/pack"
        folder.mkdir(parents=True)
        temporary = folder / "tmp_pack_abcdef"
        final = folder / ("pack-" + "d" * 40 + ".pack")
        lock = self.root / "partial/.git/config.lock"
        temporary.write_bytes(b"bytes")
        final.hardlink_to(temporary)
        real = os.lstat

        def install(_):
            temporary.unlink()
            lock.touch()

        def release(name, *, dir_fd=None):
            if name == lock.name:
                lock.unlink()
            return real(name, dir_fd=dir_fd)

        with patch.object(os, "lstat", side_effect=release):
            with patch.object(use_client.time, "sleep", side_effect=install) as wait:
                self.assertEqual(self.size(True), 5)
            wait.assert_called_once_with(0.02)
            self.assertFalse(lock.exists())
            lock.touch()
            with self.assertRaises(FileNotFoundError):
                self.size(False)
        self.assertEqual(self.size(False), 5)

    def test_pack_recount_cannot_wait_again_or_accept_another_link(self):
        folder = self.root / "partial/.git/objects/pack"
        folder.mkdir(parents=True)
        temporary = folder / "tmp_idx_abcdef"
        final = folder / ("pack-" + "d" * 40 + ".idx")
        temporary.write_bytes(b"bytes")
        final.hardlink_to(temporary)

        def install(_):
            temporary.unlink()
            (folder / "tmp_rev_abcdef").hardlink_to(self.outside)

        with patch.object(use_client.time, "sleep", side_effect=install) as wait:
            with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                self.size(True)
        wait.assert_called_once_with(0.02)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_pack_link_must_resolve_to_the_same_file_or_disappear(self):
        folder = self.root / "partial/.git/objects/pack"
        folder.mkdir(parents=True)
        final = folder / ("pack-" + "b" * 64 + ".idx")
        for path in (self.root / final.name, folder / "unrelated", final):
            path.hardlink_to(self.outside)
            for running in (False, True):
                with patch.object(use_client.time, "sleep") as wait:
                    with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                        self.size(running)
                self.assertEqual(wait.called, running and path == final)
            path.unlink()

        def replace(_):
            final.unlink()
            final.write_bytes(b"replacement")

        final.hardlink_to(self.outside)
        with patch.object(use_client.time, "sleep", side_effect=replace):
            with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                self.size(True)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_only_active_git_counts_regular_replacements_of_unlinked_files(self):
        real = os.lstat
        for running, mode, error in ((True, "regular", None), (True, "large", "size"),
                                     (False, "regular", "output"), (True, "link", "output"),
                                     (True, "hardlink", "output"), (True, "fifo", "output")):
            self.item.write_bytes(b"old")
            seen = False

            def snapshot(name, *, dir_fd=None):
                nonlocal seen
                if name != self.item.name or seen:
                    return real(name, dir_fd=dir_fd)
                seen = True
                with self.item.open("rb") as old:
                    self.item.unlink()
                    if mode == "link":
                        self.item.symlink_to(self.outside)
                    elif mode == "hardlink":
                        self.item.hardlink_to(self.outside)
                    elif mode == "fifo":
                        os.mkfifo(self.item)
                    else:
                        self.item.write_bytes(b"newer" if mode == "regular" else b"too large")
                    return os.fstat(old.fileno())

            with patch.object(os, "lstat", side_effect=snapshot), patch.object(use_client, "LIMIT", 5):
                if error:
                    with self.assertRaisesRegex(use_client.Rejected, f"^{error}$"):
                        self.size(running)
                else:
                    self.assertEqual(self.size(running), 5)
            self.assertTrue(seen)
            self.item.unlink()
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_one_wait_per_scan_with_deadline_and_cancellation(self):
        self.item.symlink_to(self.outside)
        another = self.root / "another"
        another.symlink_to(self.outside)
        real = os.lstat

        def transient(name, *, dir_fd=None):
            info = real(name, dir_fd=dir_fd)
            os.unlink(name, dir_fd=dir_fd)
            return info

        with (patch.object(use_client.time, "sleep") as wait,
              patch.object(os, "lstat", side_effect=transient)):
            self.assertEqual(self.size(True), 0)
        wait.assert_called_once_with(0.02)
        self.item.symlink_to(self.outside)
        with (patch.object(use_client.time, "monotonic", return_value=0),
              patch.object(use_client.time, "sleep", side_effect=use_client.cancel) as wait,
              patch.object(use_client, "cancelled", False)):
            with self.assertRaisesRegex(use_client.Rejected, "^interrupted$"):
                use_client.directory_size(self.root, git_running=True, deadline=0.005)
        wait.assert_called_once_with(0.005)

    def test_cancellation_deadline_and_listener_exit_interrupt_checks(self):
        for running in (True, False):
            with self.assertRaisesRegex(use_client.Rejected, "^deadline$"):
                use_client.directory_size(self.root, git_running=running, deadline=0)
            with patch.object(use_client, "cancelled", True):
                with self.assertRaisesRegex(use_client.Rejected, "^interrupted$"):
                    self.size(running)
            with self.assertRaisesRegex(use_client.Rejected, "^listener$"):
                use_client.directory_size(self.root, git_running=running, proxy=Mock())

    def test_only_running_git_gets_temporary_entry_handling(self):
        original = select.select
        for args, git in (([*use_client.GIT, "--version"], True), (["curl", "-q", "--version"], False)):
            def poll(*params):
                # Force one progress check even if --version already exited.
                return ([], [], []) if not scan.called else original(*params)

            with patch.object(use_client, "directory_size", wraps=use_client.directory_size) as scan:
                with patch.object(select, "select", side_effect=poll):
                    use_client.execute(args, self.parent, time.monotonic() + 5, output=self.root)
                phases = [call.kwargs.get("git_running", False) for call in scan.call_args_list]
                self.assertGreaterEqual(len(phases), 2)
                self.assertEqual(phases, [git] * (len(phases) - 1) + [False])

    def test_reject_live_and_dangling_links_hardlinks_and_fifo(self):
        for create in (lambda: self.item.symlink_to(self.outside),
                       lambda: self.item.symlink_to("absent"),
                       lambda: self.item.hardlink_to(self.outside),
                       lambda: os.mkfifo(self.item)):
            create()
            for running in (True, False):
                with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                    self.size(running)
            self.item.unlink()
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_entry_and_byte_budgets_apply_at_both_stages(self):
        self.item.mkdir()
        (self.item / "one").write_bytes(b"1234")
        (self.root / "two").write_bytes(b"56")
        for running in (True, False):
            with patch.object(use_client, "LIMIT", 6):
                self.assertEqual(self.size(running), 6)
            with patch.object(use_client, "LIMIT", 5):
                with self.assertRaisesRegex(use_client.Rejected, "^size$"):
                    self.size(running)
        for index in range(4093):
            (self.item / str(index)).touch()
        for running in (True, False):
            self.assertEqual(self.size(running), 6)
        (self.item / "extra").touch()
        for running in (True, False):
            with self.assertRaisesRegex(use_client.Rejected, "^size$"):
                self.size(running)

    def test_directory_replaced_by_link_is_never_opened(self):
        target = self.parent / "target"
        target.mkdir()
        original = os.open
        for running in (True, False):
            self.item.mkdir()
            swapped = False

            def replace(name, flags, *args, **kwargs):
                nonlocal swapped
                if Path(os.fsdecode(name)).name == self.item.name and not swapped:
                    self.item.rmdir()
                    self.item.symlink_to(target, target_is_directory=True)
                    swapped = True
                    self.assertTrue(flags & os.O_NOFOLLOW)
                    self.assertTrue(flags & os.O_DIRECTORY)
                return original(name, flags, *args, **kwargs)

            with patch.object(os, "open", side_effect=replace):
                with self.assertRaises((OSError, use_client.Rejected)):
                    self.size(running)
            self.assertTrue(swapped)
            self.item.unlink()


class Tasks(PreparedFixture):
    def setUp(self):
        super().setUp()
        self.output = self.root / "result"
        self.sha256 = None
        self.trap = self.enterContext(listen())
        hostile = "http://127.0.0.1:" + str(self.trap.getsockname()[1])
        (self.root / ".curlrc").write_text(f"proxy = {hostile}\n")
        (self.root / ".gitconfig").write_text(f"[http]\n\tproxy = {hostile}\n")
        self.env = {"HOME": str(self.root), "PATH": PATH, "LC_ALL": "C",
                    "GIT_CONFIG_GLOBAL": str(self.root / ".gitconfig"),
                    "GIT_CURL_VERBOSE": "1", "GIT_TRACE": "1", "GIT_SSL_NO_VERIFY": "1",
                    "CURL_HOME": str(self.root), "HTTPS_PROXY": hostile, "ALL_PROXY": hostile,
                    "NO_PROXY": "*", "no_proxy": "*"}
        self.before = {p.name: p.read_bytes() for p in self.source.iterdir()}

    def socks(self):
        self.settings.write_text(self.settings_text.replace("listen https", "listen socks5"))
        self.before["settings"] = self.settings.read_bytes()

    def command(self, action, url=None, *, change=""):
        if url is None:
            url = GIT_URL if action in ("ref", "clone") else FILE_URL
        command = [sys.executable, "-B", "-W", "error"]
        if change:
            command.extend(["-c", "import use_client as u, sys\n" + change
                            + "\nsys.exit(u.main(sys.argv[1:]))"])
        else:
            command.append(TOOL)
        command.extend([BINARY, self.source, action, url])
        if action in ("clone", "download"):
            command.append(self.output)
        if action == "download" and self.sha256 is not None:
            command.extend(["--sha256", self.sha256])
        return command

    def completed(self, result, code, keep=False):
        stage = re.fullmatch(rb"task rejected stage=([a-z-]+)\n", result.stderr)
        self.assertEqual(result.returncode, code, stage[1].decode() if stage else "unexpected command status")
        self.assertTrue(all(value not in result.stdout + result.stderr for value in (
            self.remote, b"origin.test", b"gateway.test", b"Private synthetic", b"Authorization:",
            str(self.root).encode())), "unsafe client diagnostic")
        if code:
            self.assertTrue(not result.stdout and
                            re.fullmatch(rb"task rejected stage=[a-z-]+\n", result.stderr) is not None,
                            "unexpected failure diagnostic")
        else:
            self.assertTrue(not result.stderr, "unexpected client error")
        if not keep:
            self.assertFalse(self.output.exists())
        self.assertEqual(set(self.before), {p.name for p in self.source.iterdir()})
        self.assertTrue(all((self.source / name).read_bytes() == data for name, data in self.before.items()))
        self.quiet(self.trap)
        return result.stdout

    def invoke_task(self, action, url=None, *, change=""):
        with tempfile.TemporaryDirectory(dir=self.root) as home:
            command = ["strace", "-ff", "-qq", "--kill-on-exit", "-e", "trace=socket,connect",
                       "-o", str(Path(home) / "calls"), *self.command(action, url, change=change)]
            result = subprocess.run(command, cwd=TOOL.parent, env=self.env, capture_output=True, timeout=15)
            clients = gateways = 0
            for path in Path(home).glob("calls.*"):
                trace = path.read_bytes()
                if f"sin_port=htons({self.gateway_addr[1]})".encode() in trace:
                    gateways += _check_calls(trace, self.gateway_addr[1])
                else:
                    clients += _check_calls(trace, self.listen[1])
            return result, clients, gateways

    def task(self, action, reply=None, *, expected=0, stage=None, url=None, change="", untrusted=False,
             keep=False, received=False):
        self.reservation.close()
        future = self.pool.submit(self.invoke_task, action, url, change=change)
        count = 0
        while not future.done():
            if not select.select([self.proxy], [], [], 0.03)[0]:
                continue
            count += 1
            self.assertIsNotNone(reply, "unexpected gateway attempt")
            self.assertLessEqual(count, 4)
            with self.tunnel(failed_handshake=untrusted, check_success=expected == 0 or received):
                with self.target.accept()[0] as raw:
                    raw.settimeout(5)
                    if untrusted:
                        with self.assertRaises(ssl.SSLError):
                            with self.context.wrap_socket(raw, server_side=True):
                                self.fail("unexpected TLS success")
                        continue
                    with self.context.wrap_socket(raw, server_side=True) as tls:
                        data = request(tls)
                        if callable(reply):
                            packet = reply(data)
                        else:
                            method = b"HEAD" if action == "head" else b"GET"
                            self.assertTrue(data.startswith(method + b" /file HTTP/1.1\r\n"))
                            self.assertTrue(b"\r\nHost: origin.test\r\n" in data, "wrong origin Host")
                            packet = reply
                        if action == "head":
                            send_short_reply(tls, packet)
                        elif action == "download" and expected == 3 and not received:
                            send_short_reply(tls, packet, rejected_download=True)
                        else:
                            tls.sendall(packet)
                            tls.unwrap().close()
        result, clients, gateways = future.result()
        data = self.completed(result, expected, keep=keep)
        if stage is not None:
            self.assertTrue(result.stderr == f"task rejected stage={stage}\n".encode(), "wrong rejection stage")
        self.assertEqual((clients, gateways), (count, count))
        if reply is not None:
            if action == "clone" and callable(reply):
                self.assertGreater(count, 0)
            else:
                self.assertEqual(count, 1)
        return data

    def successful(self):
        origin = GitOrigin(self.root)
        self.assertTrue(self.task("head", response(b"")) == b"status=200\n")
        status = self.task("download", response(), keep=True)
        digest = hashlib.sha256(BODY).hexdigest()
        self.assertTrue(status == f"status=200 bytes={len(BODY)} sha256={digest}\n".encode())
        path = self.output / "file.bin"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertTrue(path.read_bytes() == BODY)
        self.output = self.root / "clone"
        expected = f"head={origin.oid}\n".encode()
        self.assertTrue(self.task("ref", origin.reply) == expected)
        self.assertEqual((origin.gets, origin.posts), (1, 0))
        self.assertTrue(self.task("clone", origin.reply, keep=True) == expected)
        self.assertEqual(origin.gets, 2)
        self.assertGreater(origin.posts, 0)
        repo = self.output / "repo"
        self.assertEqual(list(repo.iterdir()), [repo / ".git"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        env = {"PATH": PATH, "HOME": str(self.output), "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": ""}
        def offline(*args):
            result = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            return result.stdout
        self.assertTrue(offline("show", "HEAD:sample.txt") == origin.blob)
        self.assertTrue(offline("for-each-ref", "--format=%(refname)") == b"refs/heads/main\n")
        self.assertTrue(offline("rev-list", "--count", "HEAD") == b"1\n")
        self.assertTrue(not offline("remote"))
        self.assertTrue(not offline("fsck", "--strict", "--full"))
        self.assertTrue(not any(s in (repo / ".git/config").read_bytes()
                                for s in (self.remote, b"proxy", b"origin.test")))

    def test_https_download_ref_and_clone(self):
        self.successful()

    def test_socks5h_download_ref_and_clone(self):
        self.socks()
        self.successful()

    def test_expected_digest_per_listener_failure_and_recovery(self):
        digest = hashlib.sha256(BODY).hexdigest()
        for index in range(2):
            if index:
                self.socks()
            self.output = self.root / f"verified-{index}"
            self.sha256 = "0" * 64
            self.task("download", response(), received=True, expected=3, stage="digest")
            self.sha256 = digest.upper()
            data = self.task("download", response(), keep=True)
            self.assertEqual(data, f"status=200 bytes={len(BODY)} sha256={digest}\n".encode())
            self.assertTrue((self.output / "file.bin").read_bytes() == BODY)

    def test_invalid_confirmation_before_any_dial(self):
        for action in ("download", "clone"):
            base = self.command(action, change="u.run = lambda *args: sys.exit(91)")[:-1]
            for tail in (["--sha256"], [self.output, "--sha256"], ["--sha256", "a" * 64],
                         ["--sha256", "--sha256", "a" * 64]):
                result = subprocess.run(base + tail, cwd=TOOL.parent, env=self.env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr.startswith(b"Usage: ") and not result.stdout)
        for invalid in ("", "z" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n", "--insecure"):
            self.sha256 = invalid
            self.task("download", expected=3, stage="digest")
        for action in ("head", "ref", "clone"):
            command = self.command(action) + ["--sha256", "0" * 64]
            result = subprocess.run(command, cwd=TOOL.parent, env=self.env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"origin.test", result.stderr)

    def test_change_across_listener_shutdown_is_not_published(self):
        shutdown = """
original = u.listener
@u.contextmanager
def replace(*args):
    with original(*args) as proxy:
        yield proxy
    path = u.Path(sys.argv[-1]) / "partial"
"""
        changes = (
            '    with path.open("r+b") as data:\n        data.write(b"X")',
            '    copy = path.with_name("copy")\n    copy.write_bytes(path.read_bytes())\n    copy.replace(path)',
        )
        for index, change in enumerate(changes):
            if index:
                self.socks()
            self.task("download", response(), received=True, expected=3, stage="output",
                      change=shutdown + change + "\nu.listener = replace", keep=bool(index))
            if index:
                self.assertEqual(list(self.output.iterdir()), [self.output / "partial"])
                self.assertTrue((self.output / "partial").read_bytes() == BODY)

    def test_recheck_after_publish_and_interrupt(self):
        committed = """
original = u.promote
def inject(fd):
    original(fd)
"""
        damage = '    with (u.Path(sys.argv[-1]) / "file.bin").open("r+b") as out: out.write(b"X")'
        self.task("download", response(), received=True, expected=3, stage="output",
                  change=committed + damage + "\nu.promote = inject")
        self.socks()
        self.task("download", response(), received=True, expected=130, stage="interrupted",
                  change=committed + "    u.os.kill(u.os.getpid(), u.signal.SIGTERM)\nu.promote = inject")

        close_pin = """
import fcntl
original_close = u.os.close
def closing(fd):
    mode = fcntl.fcntl(fd, fcntl.F_GETFL) & u.os.O_ACCMODE
    is_pin = mode == u.os.O_WRONLY and u.os.readlink(f"/proc/self/fd/{fd}").endswith("/file.bin")
    original_close(fd)
    if is_pin:
        u.os.kill(u.os.getpid(), u.signal.SIGTERM)
u.os.close = closing
"""
        self.task("download", response(), received=True, expected=130, stage="interrupted", change=close_pin)

        close_directory = """
import fcntl
original_close = u.os.close
target = u.Path(sys.argv[-3])
def closing(fd):
    folder = (not fcntl.fcntl(fd, fcntl.F_GETFL) & u.os.O_PATH
              and u.os.readlink(f"/proc/self/fd/{fd}") == str(target))
    original_close(fd)
    if folder and (target / "file.bin").is_file():
        (target / "file.bin").write_bytes(b"wrong")
u.os.close = closing
"""
        self.sha256 = hashlib.sha256(BODY).hexdigest()
        self.task("download", response(), received=True, expected=3, stage="output", change=close_directory)

    def test_cannot_replace_existing_name(self):
        private = self.root / "private-output"
        private.mkdir(mode=0o700)
        (private / "partial").write_bytes(b"new")
        (private / "file.bin").write_bytes(b"old")
        fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaisesRegex(use_client.Rejected, "^output$"):
                use_client.promote(fd)
        finally:
            os.close(fd)
        self.assertEqual((private / "partial").read_bytes(), b"new")
        self.assertEqual((private / "file.bin").read_bytes(), b"old")

        collision = """
original = u.promote
def inject(fd):
    (u.Path(sys.argv[-1]) / "file.bin").write_bytes(b"keep this")
    original(fd)
u.promote = inject
"""
        self.task("download", response(), received=True, expected=3, stage="output", change=collision, keep=True)
        self.assertEqual(list(self.output.iterdir()), [self.output / "file.bin"])
        self.assertEqual((self.output / "file.bin").read_bytes(), b"keep this")

        replace_before_curl = """
execute = u.execute
def exchange(*args, **kwargs):
    path = u.Path(sys.argv[-1]) / "partial"
    path.unlink()
    path.write_bytes(b"unrelated")
    return execute(*args, **kwargs)
u.execute = exchange
"""
        self.socks()
        self.output = self.root / "replaced"
        self.task("download", response(), received=True, expected=3, keep=True, change=replace_before_curl)
        self.assertEqual(list(self.output.iterdir()), [self.output / "partial"])
        self.assertTrue((self.output / "partial").read_bytes() == b"unrelated")

    def test_gateway_shutdown_cannot_mask_a_client_failure(self):
        forward = self.forward_site

        def late_reset(failed_handshake):
            forward(failed_handshake)
            return ConnectionResetError()

        with patch.object(self, "forward_site", side_effect=late_reset):
            self.assertEqual(self.task("head", response(b"")), b"status=200\n")
            redirect = response(b"", status=b"302 Found")
            with self.assertRaisesRegex(AssertionError, "status"):
                self.task("head", redirect)
            with self.assertRaises(ConnectionResetError):
                self.task("head", redirect, expected=3)

    def test_bad_requests_fail_closed(self):
        for url in ("https://other.test/", "https://user:pw@origin.test/", "http://origin.test/",
                    "https://origin.test:444/", "https://origin.test?x", "https://origin.test/file#x",
                    "https://origin.test/{a,b}", "https://origin.test/%2f", "https://origin.test/../x",
                    "https://origin.test//x", "https://origin.test\\@other.test/", "https://127.0.0.1/",
                    "https://origin.test/\r\n", "--help"):
            self.task("head", expected=3, url=url)

    def test_occupied_port_never_gets_credentials(self):
        self.reservation.listen()
        for action in ("head", "clone"):
            if action == "clone":
                self.socks()
            result, clients, gateways = self.invoke_task(action)
            self.completed(result, 3)
            self.assertEqual((clients, gateways), (0, 0))
            self.quiet(self.reservation)

    def test_existing_output_including_links_is_unchanged(self):
        self.output.mkdir()
        saved = self.output / "prior"
        saved.write_bytes(b"important")
        for action in ("clone", "download"):
            self.task(action, expected=3, keep=True)
        self.assertTrue(saved.read_bytes() == b"important")
        alias = self.root / "link"
        alias.symlink_to(self.output, target_is_directory=True)
        self.output = alias
        self.task("download", expected=3, keep=True)
        self.assertTrue(alias.is_symlink() and saved.read_bytes() == b"important")

    def test_untrusted_origin_no_retry(self):
        wrong_ca = (self.root / "ca.pem").read_bytes()
        (self.source / "origins.pem").write_bytes(wrong_ca)
        self.before["origins.pem"] = wrong_ca
        self.task("download", b"", expected=3, untrusted=True)
        self.socks()
        self.task("clone", b"", expected=3, untrusted=True)

    def test_refuse_partial_ambiguous_and_oversized_downloads(self):
        for stage, packet in (
                ("status", response(b"short", status=b"206 Partial Content")),
                ("length", response(b"short", extra=b"Content-Range: bytes 0-4/30\r\n")),
                ("client", response(b"short")[:-1]),
                ("length", response(b"short", extra=b"Content-Length: 5\r\n")),
                ("length", b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nshort"),
                ("length", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n0\r\n\r\n"),
                ("status", response(b"", status=b"302 Found", extra=b"Location: https://second.test/\r\n")),
                ("status", b"HTTP/1.1 100 Continue\r\n\r\n" + response(b"short")),
                ("client", b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n")):
            self.task("download", packet, expected=3, stage=stage)
        self.task("download", response(b"z" * 8000), expected=3, stage="client", change="u.LIMIT = 4096")
        self.task("head", response(b"", status=b"302 Found",
                                   extra=b"Location: https://origin.test/new\r\n"), expected=3, stage="status")

    def test_empty_remote_or_missing_head_is_not_a_clone(self):
        advertisement = b"001e# service=git-upload-pack\n00000000"
        empty = response(advertisement, extra=b"Content-Type: application/x-git-upload-pack-advertisement\r\n")
        for action in ("clone", "ref"):
            self.task(action, lambda _: empty, expected=3)

    def test_git_refuses_redirects_retries_and_dumb_clones(self):
        for packet in (
                response(b"", status=b"301 Moved", extra=b"Location: https://second.test/\r\n"),
                response(b"", status=b"401 Unauthorized", extra=b'WWW-Authenticate: Basic realm="origin"\r\n'),
                response(b"", status=b"429 Slow", extra=b"Retry-After: 0\r\n"),
                response(b"", status=b"503 Busy", extra=b"Retry-After: 0\r\n"),
                response(b"a" * 40 + b"\trefs/heads/main\n", extra=b"Content-Type: text/plain\r\n")):
            attempts = []
            def refused(data):
                path = data.split(b" ", 2)[1]
                attempts.append("refs" if path.endswith(b"?service=git-upload-pack") else
                                "head" if path == b"/repo.git/HEAD" else "other")
                if attempts[-1] == "head":
                    return response(b"ref: refs/heads/main\n", extra=b"Content-Type: text/plain\r\n")
                return packet
            self.task("clone", refused, expected=3)
            # On a non-smart response Git can request HEAD on the same
            # authority before rejecting the required shallow transport.
            expected = ["refs", "head"] if packet.startswith(b"HTTP/1.1 200") else ["refs"]
            self.assertEqual(attempts, expected)

    def test_missing_default_in_nonempty_repository(self):
        origin = GitOrigin(self.root)
        origin.missing_head()
        self.task("clone", origin.reply, expected=3)
        self.assertEqual(origin.gets, 1)

    def test_missing_or_changed_client_config_blocks_launch(self):
        for action, damage in (("clone", '("git.conf").unlink()'),
                               ("head", '("curl.conf").write_bytes(b"")'),
                               ("ref", '("git.conf").write_bytes(b"[http]\\n")')):
            change = """
original = u.restrict
def damaged(binary, profile, name):
    original(binary, profile, name)
    profile.root.joinpath""" + damage + """
u.restrict = damaged
"""
            self.task(action, expected=3, change=change)

    def test_head_rejects_bad_framing(self):
        for headers in (response(b"", extra=b"Transfer-Encoding: chunked\r\n"),
                        response(b"", status=b"204 No Content"),
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"):
            with self.assertRaises(use_client.Rejected):
                use_client.response(headers, False)

    def test_unsafe_clone_is_removed_before_verification_and_publication(self):
        origin = GitOrigin(self.root)
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"unchanged")
        before_checks = """
original_scan = u.directory_size
def inject(output, **kwargs):
    if not kwargs.get("git_running", False):
        (output / "partial/.git/unexpected").symlink_to(output.parent / "sentinel")
    return original_scan(output, **kwargs)
def unexpected(*args):
    raise AssertionError("unsafe output reached Git verification")
u.directory_size = inject
u.verified_clone = unexpected
"""
        after_checks = """
verify = u.verified_clone
def inject(output, *args):
    result = verify(output, *args)
    (output / "partial/.git/unexpected").symlink_to(output.parent / "sentinel")
    return result
u.verified_clone = inject
"""
        for change in (before_checks, after_checks):
            previous = origin.posts
            self.task("clone", origin.reply, expected=3, stage="output", change=change)
            self.assertGreater(origin.posts, previous)
            self.assertEqual(sentinel.read_bytes(), b"unchanged")

    def test_clone_size_limit(self):
        origin = GitOrigin(self.root)
        self.task("clone", origin.reply, expected=3, change="u.LIMIT = 1024")
        self.assertGreater(origin.posts, 0)

    def interrupted(self, action, *, stop_proxy=False, expire=False):
        origin = GitOrigin(self.root) if action == "clone" else None
        self.reservation.close()
        # Record only the two supervised session IDs. Do not trace arguments,
        # file data, environment contents or unrelated processes.
        change = '''
popen = u.subprocess.Popen
def observed(*args, **kwargs):
    child = popen(*args, **kwargs)
    if kwargs.get("start_new_session"):
        with (u.Path(sys.argv[2]).parent / "sessions").open("a") as log:
            print(child.pid, file=log)
    return child
u.subprocess.Popen = observed
'''
        if expire:
            change += "u.DEADLINE = 3"
        command = self.command(action, change=change)
        with subprocess.Popen(command, env=self.env, cwd=TOOL.parent, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                if origin:
                    with self.tunnel(), self.target.accept()[0] as raw:
                        raw.settimeout(5)
                        with self.context.wrap_socket(raw, server_side=True) as tls:
                            tls.sendall(origin.reply(request(tls)))
                            tls.unwrap().close()
                with self.tunnel(failed_handshake=True), self.target.accept()[0] as raw:
                    raw.settimeout(5)
                    with self.context.wrap_socket(raw, server_side=True) as tls:
                        data = request(tls)
                        if origin:
                            self.assertTrue(data.startswith(b"POST /repo.git/git-upload-pack "))
                        else:
                            tls.sendall(response()[:1024])
                        profile, = self.source.glob("wv-*/profile")
                        self.assertTrue(b"second.test" not in (profile / "policy.wvx").read_bytes())
                        sessions = (self.root / "sessions").read_text().splitlines()
                        self.assertEqual(len(sessions), 2)
                        server, client = [Path("/proc") / value for value in sessions]
                        self.assertTrue((server / "exe").samefile(BINARY))
                        self.assertEqual(os.getpgid(int(client.name)), int(client.name))
                        if stop_proxy:
                            handle = os.pidfd_open(int(server.name))
                            try:
                                self.assertIn(f"PPid:\t{process.pid}", (server / "status").read_text().splitlines())
                                self.assertTrue((server / "exe").samefile(BINARY))
                                signal.pidfd_send_signal(handle, signal.SIGTERM)
                            finally:
                                os.close(handle)
                        elif not expire:
                            process.terminate()
                        out, err = process.communicate(timeout=6)
                self.completed(subprocess.CompletedProcess([], process.returncode, out, err),
                               3 if stop_proxy or expire else 130)
                for group in sessions:
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(int(group), 0)
                if expire:
                    self.assertTrue(err == b"task rejected stage=deadline\n")
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(self.listen)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)

    def test_inherited_child_ignore_cannot_mask_failure(self):
        # Emulate a launcher that ignores SIGCHLD. Observe a known nonzero
        # exit without ever signaling a group whose leader was auto-reaped.
        code = """
import signal, subprocess, sys, use_client as u
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
def observe(*_):
    child = subprocess.Popen([sys.executable, "-B", "-c", "raise SystemExit(42)"], env={})
    if child.wait() == 42 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL:
        raise u.Rejected("child-failed")
    return "unexpected"
u.run = observe
sys.exit(u.main(sys.argv[1:]))
"""
        result = subprocess.run([sys.executable, "-B", "-c", code, BINARY, self.source, "head", FILE_URL],
                                cwd=TOOL.parent, capture_output=True, env=self.env, timeout=5)
        self.completed(result, 3)
        self.assertTrue(result.stderr == b"task rejected stage=child-failed\n")

    def test_interrupt_during_file(self):
        self.interrupted("download")

    def test_interrupt_during_clone(self):
        self.socks()
        self.interrupted("clone")

    def test_listener_exit_stops_git_helpers(self):
        self.interrupted("clone", stop_proxy=True)

    def test_total_deadline(self):
        self.socks()
        self.interrupted("download", expire=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
