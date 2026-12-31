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
import unittest
from unittest.mock import patch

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


class Tasks(PreparedFixture):
    def setUp(self):
        super().setUp()
        self.output = self.root / "result"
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

    def task(self, action, reply=None, *, expected=0, url=None, change="", untrusted=False, keep=False):
        self.reservation.close()
        future = self.pool.submit(self.invoke_task, action, url, change=change)
        count = 0
        while not future.done():
            if not select.select([self.proxy], [], [], 0.03)[0]:
                continue
            count += 1
            self.assertIsNotNone(reply, "unexpected gateway attempt")
            self.assertLessEqual(count, 4)
            with self.tunnel(failed_handshake=untrusted, check_success=expected == 0):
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
                        tls.sendall(packet)
                        try:
                            tls.unwrap().close()
                        except ssl.SSLEOFError:
                            # curl can abort a truncated or oversized download.
                            if action != "download" or expected != 3:
                                raise
        result, clients, gateways = future.result()
        data = self.completed(result, expected, keep=keep)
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
        for packet in (
                response(b"short", status=b"206 Partial Content"),
                response(b"short", extra=b"Content-Range: bytes 0-4/30\r\n"),
                response(b"short")[:-1],
                response(b"short", extra=b"Content-Length: 5\r\n"),
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nshort",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n0\r\n\r\n",
                response(b"", status=b"302 Found", extra=b"Location: https://second.test/\r\n"),
                b"HTTP/1.1 100 Continue\r\n\r\n" + response(b"short"),
                b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n"):
            self.task("download", packet, expected=3)
        self.task("download", response(b"z" * 8000), expected=3, change="u.LIMIT = 4096")
        self.task("head", response(b"", status=b"302 Found",
                                   extra=b"Location: https://origin.test/new\r\n"), expected=3)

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
