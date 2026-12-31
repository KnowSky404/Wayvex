"""Real clients and one or two pilot instances. No public network or existing user state."""

import ctypes
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from auth_loopback import basic
from https_loopback import issue
from loopback import BINARY, Fixture, authority, listen, receive
from pilot_client_tools import _check_calls, run_client
from pilot_dns import NamedFixture

BODY = bytes(range(256)) * 23
DENY = "wayvex 1 100 10\ncandidate block reject\ngroup no block\ndefault no\n"
DIRECT = ("wayvex 1 100 10\ncandidate pass direct\ncandidate block reject\n"
          "group yes pass\ngroup no block\nrule n host origin.test yes\n"
          "rule i ip 127.0.0.1 yes\ndefault no\n")
VIA = DIRECT.replace("candidate pass direct", "candidate gateway route 100 up").replace(
    "group yes pass", "group yes gateway")


def advertisement(root):
    """Create a genuine repository and advertise its refs as a read-only Git HTTP server."""
    repo = root / "repo.git"
    env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CEILING_DIRECTORIES": str(root.parent),
           "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C"}

    def git(*args):
        return subprocess.run(["git", *args], cwd=root, env=env, check=True,
                              input=b"", capture_output=True, timeout=5).stdout

    git("init", "--bare", "--initial-branch=main", "--template=", str(repo))
    tree = git("--git-dir", str(repo), "mktree").strip().decode()
    oid = git("--git-dir", str(repo), "-c", "user.name=Fixture", "-c", "user.email=git@origin.test",
              "commit-tree", tree, "-m", "Synthetic").strip()
    git("--git-dir", str(repo), "update-ref", "refs/heads/main", oid.decode())
    refs = git("upload-pack", "--stateless-rpc", "--advertise-refs", str(repo))
    return b"001e# service=git-upload-pack\n0000" + refs, oid + b"\trefs/heads/main\n"


class ClientGuards(unittest.TestCase):
    def test_ignored_child_status_blocks_git_before_launch(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("pilot_client_tools.signal.getsignal", return_value=signal.SIG_IGN),
              patch("pilot_client_tools.subprocess.Popen") as launch):
            root = Path(directory)
            with self.assertRaisesRegex(AssertionError, "client launch failed or timed out"):
                run_client(root, "git", ("127.0.0.1", 18443), True, b"a:b",
                           "https://origin.test:443/repo.git", root / "unused", root / "unused")
            launch.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def run_observer(self):
        # A separate observer can detect even an already-dead orphan, without
        # changing the test runner's child handling or relying on PID 1.
        command = [sys.executable, "-B", "-W", "error", "-c",
                   "from pilot_clients import ClientGuards; ClientGuards().observe_git()", BINARY]
        deadline = time.monotonic() + 18
        interrupted = False
        # Keep the scratch directory under the runner's ownership even if
        # the observer fails to finish within the hard limit.
        with (tempfile.TemporaryDirectory() as scratch,
              subprocess.Popen(command, cwd=Path(__file__).parent, start_new_session=True,
                               env={"TMPDIR": scratch, "PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"},
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer):
            while True:
                try:
                    out, err = observer.communicate(timeout=deadline - time.monotonic())
                    break
                except KeyboardInterrupt:
                    # Give the observer its original window to reap its own
                    # children and remove their private files before exiting.
                    interrupted = True
                except subprocess.TimeoutExpired:
                    observer.kill()
                    observer.wait()
                    self.fail("isolated Git cleanup check timed out")
            if interrupted:
                raise KeyboardInterrupt
            self.assertTrue(observer.returncode == 0 and not out and not err,
                            "isolated Git cleanup check failed")
            self.assertFalse(any(Path(scratch).iterdir()), "observer left temporary files")

    def test_observer_keeps_its_deadline_across_interrupts(self):
        with (patch.object(subprocess, "Popen") as launch,
              patch.object(time, "monotonic", side_effect=[0, 1, 2, 3])):
            observer = launch.return_value.__enter__.return_value
            observer.communicate.side_effect = [KeyboardInterrupt, KeyboardInterrupt, (b"", b"")]
            with self.assertRaises(KeyboardInterrupt):
                self.run_observer()
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            waits = [call.kwargs["timeout"] for call in observer.communicate.call_args_list]
            self.assertEqual(waits, [17, 16, 15])
            observer.kill.assert_not_called()

    def test_failed_git_and_timeout_leave_no_helpers(self):
        self.run_observer()

    def observe_git(self):
        self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)  # PR_SET_CHILD_SUBREAPER
        with tempfile.TemporaryDirectory() as directory, socket.socket() as closed, listen() as stalled:
            root = Path(directory)
            closed.bind(("127.0.0.1", 0))

            def query(peer):
                return run_client(root, "git", peer.getsockname(), True, b"a:b",
                                  "https://origin.test:443/repo.git", root / "unused", root / "unused")

            sentinel = [sys.executable, "-B", "-c", "import sys; sys.stdin.read(); sys.exit(23)"]
            with subprocess.Popen(sentinel, stdin=subprocess.PIPE) as other:
                try:
                    with (patch("pilot_client_tools._GIT_TIMEOUT", 2),
                          ThreadPoolExecutor(max_workers=2) as workers):
                        stuck = workers.submit(query, stalled)
                        with stalled.accept()[0] as peer:
                            peer.settimeout(5)
                            greeting = receive(peer, 2)
                            self.assertEqual(len(greeting), 2)
                            self.assertEqual(greeting[0], 5)
                            self.assertIn(2, receive(peer, greeting[1]))
                            rejected = workers.submit(query, closed)
                            self.assertEqual(rejected.result(timeout=5), (128, b""))
                            with self.assertRaisesRegex(AssertionError, "client launch failed or timed out"):
                                stuck.result(timeout=5)
                            self.assertEqual(peer.recv(1), b"")
                    self.assertIsNone(other.poll())
                finally:
                    other.communicate(timeout=3)
                self.assertEqual(other.returncode, 23)
            self.assertEqual(list(root.iterdir()), [])
            with self.assertRaises(ChildProcessError):
                os.waitpid(-1, os.WNOHANG)

    def test_socket_audit_rejects_unknown_or_non_listener_activity(self):
        stream = b"socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP) = 3\n"
        connect = (b'connect(3, {sa_family=AF_INET, sin_port=htons(18443), '
                   b'sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS (In progress)\n')
        self.assertEqual(_check_calls(stream + connect, 18443), 1)
        for trace in (connect, stream + connect.replace(b"18443", b"443"),
                      stream + connect.replace(b"127.0.0.1", b"192.0.2.1"),
                      b"socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 4\n",
                      b"socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) = 4\n",
                      b"connect(3, <unfinished ...>\n", b"truncated\n"):
            with self.assertRaises(AssertionError):
                _check_calls(trace, 18443)

    def test_reject_unsafe_client_parameters_before_launch(self):
        url = "https://origin.test:19443/file"
        local = ("127.0.0.1", 18443)
        for tool, listener, credential, target in (
                ("curl", ("192.0.2.1", 18443), b"a:b", url),
                ("curl", local, b"a:b\ninsecure", url),
                ("curl", local, b"a:b", url.replace("19443", "18443")),
                ("curl", local, b"a:b", url.replace("origin.test", "other.test")),
                ("git", local, b"a:b", url), ("other", local, b"a:b", url)):
            with self.assertRaises(ValueError):
                run_client(None, tool, listener, False, credential, target, None, None)


class ClientFixture(NamedFixture):
    def setUp(self):
        super().setUp()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.num_tickets = 0
        self.context.set_alpn_protocols(["http/1.1"])
        root = issue(self.root, "origin-ca", "Private origin CA", ca=True)
        self.proxy_ca = self.root / "ca.pem"
        self.origin_ca = self.root / "origin-ca.pem"
        self.origin_ca.write_text(ssl.DER_cert_to_PEM_cert((self.root / "origin-ca").read_bytes()))
        issue(self.root, "origin", "origin.test", root)
        self.context.load_cert_chain(self.root / "origin.pem")
        self.refs, self.expected = advertisement(self.root)
        self.pool = self.enterContext(ThreadPoolExecutor(max_workers=1))
        self.gateway = None
        self.gateway_addr = self.proxy.getsockname()
        self.hop_trace = self.root / "hop.trace"
        self.arrivals = 0

    def quiet(self, *extra):
        self.assertFalse(select.select([self.target, self.udp, self.tcp, *extra], [], [], 0.02)[0])

    def start(self, socks, via, named=True):
        self.is_socks = socks
        self.host = "origin.test" if named else "127.0.0.1"
        self.text = self.text if named else self.numeric
        if socks:
            line = f"listen socks5 {authority(self.listen)} auth rfc1929 local"
            self.text = self.text.replace(self.text.splitlines()[1], line).replace("pilot 1", "pilot 2")
        self.allow = VIA if via else DIRECT
        self.policy.write_text(self.allow)
        if via:
            # A separate pilot instance accepts only the numeric CONNECT,
            # verifies its own independent credential and enforces its IP rule.
            gateway = authority(self.gateway_addr)
            (self.root / "final").write_text(DIRECT)
            conf = self.root / "gateway.conf"
            conf.write_text(f"pilot 1\nlisten https {gateway} proxy.key proxy issuer auth basic remote\n"
                            f"origin loopback {self.addr}\npolicy final\n")
            self.gateway = Fixture()
            self.gateway.reservation = self.proxy
            self.addCleanup(self.gateway.stop)
            self.gateway.launch(conf, self.hop_trace, command="pilot-serve")
            line = f"upstream https {gateway} proxy.test pin=proxy ca auth basic remote"
            self.text = ("pilot 3\n" + self.text.split("\n", 1)[1]).replace(
                "policy policy", line + "\npolicy policy")
        # The reservation owns the port but does not listen. Require failure
        # here, then success on the very same port once the proxy is ready.
        self.rejected(7)
        self.launch_pilot()

    def client_run(self, tool):
        path = "file" if tool == "curl" else "repo.git"
        url = f"https://{self.host}:{self.dest[1]}/{path}"
        return run_client(self.root, tool, self.listen, self.is_socks, self.local, url,
                          self.proxy_ca, self.origin_ca)

    def origin(self, tool, process):
        deadline = time.monotonic() + 8
        while not select.select([self.target], [], [], 0.05)[0]:
            if process.done():
                code, _ = process.result()
                self.fail(f"{tool} exited before origin, code {code}")
            self.assertLess(time.monotonic(), deadline, "origin timeout")
        with self.target.accept()[0] as raw:
            raw.settimeout(5)
            with self.context.wrap_socket(raw, server_side=True) as tls:
                self.arrivals += 1
                head = bytearray()
                while b"\r\n\r\n" not in head:
                    part = tls.recv(4096)
                    self.assertTrue(bool(part))
                    head += part
                    self.assertLessEqual(len(head), 16384)
                self.assertTrue(head.endswith(b"\r\n\r\n"))
                first, *headers = head.split(b"\r\n")
                headers = [line.lower() for line in headers]
                port = "" if self.dest[1] == 443 else f":{self.dest[1]}"
                expected_host = f"host: {self.host}{port}".encode()
                self.assertTrue([h for h in headers if h.startswith(b"host:")] == [expected_host],
                                "missing, unexpected or duplicate Host")
                self.assertFalse(any(line.startswith((b"authorization:", b"proxy-authorization:",
                                                       b"cookie:")) for line in headers))
                for secret in (self.local, self.remote):
                    self.assertTrue(secret not in head and basic(secret).split()[-1] not in head)
                if tool == "git":
                    self.assertTrue(first == b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1")
                    kind = "application/x-git-upload-pack-advertisement"
                    content = self.refs
                else:
                    self.assertTrue(first == b"GET /file HTTP/1.1")
                    kind = "application/octet-stream"
                    content = BODY
                tls.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n"
                             f"Content-Length: {len(content)}\r\nConnection: close\r\n\r\n").encode()
                            + content)
                # Finish the inner TLS exchange before the gateway sees TCP EOF.
                # Otherwise the client's alert can race the outer TLS shutdown.
                tls.unwrap().close()

    def allowed(self, tool, query=False):
        process = self.pool.submit(self.client_run, tool)
        if query:
            self.answer([("127.0.0.1", 60)])
        self.origin(tool, process)
        code, data = process.result(timeout=12)
        self.assertEqual(code, 0)
        if tool == "git":
            self.assertTrue(data == self.expected, "Git ref mismatch")
        else:
            self.assertEqual(hashlib.sha256(data).digest(), hashlib.sha256(BODY).digest(),
                             "download digest mismatch")
        self.quiet()

    def rejected(self, curl_exit):
        for tool in ("curl", "git"):
            code, data = self.client_run(tool)
            self.assertEqual(code, curl_exit if tool == "curl" else 128)
            self.assertFalse(bool(data))
            self.quiet()

    def check_dials(self, trace, peers):
        calls = [line for line in trace.read_text().splitlines() if "connect(" in line]
        self.assertEqual(len(calls), len(peers))
        for host, port in peers:
            found = next((line for line in calls if f'inet_addr("{host}")' in line
                          and f"htons({port})" in line), None)
            self.assertIsNotNone(found)
            calls.remove(found)

    def exercise(self, socks, via):
        self.start(socks, via)
        self.check_recovery(socks)
        origin = self.target.getsockname()
        if via:
            self.gateway.stop()
            self.check_dials(self.hop_trace, [origin] * 4)
        self.check_dials(self.trace, [self.udp.getsockname()] * 2
                         + [self.gateway_addr if via else origin] * 4)
        self.assertEqual(self.arrivals, 4)

    def check_recovery(self, socks, query=True):
        self.allowed("curl", query=query)
        self.allowed("git")
        self.policy.write_text(DENY)
        self.reload(self.text, 2)
        self.rejected(97 if socks else 22)
        self.stats(generation=2, admitted=4, closed=4, pending=0, active=0)
        self.policy.write_text(self.allow)
        self.reload(self.text, 3)
        self.allowed("git", query=query)
        self.allowed("curl")
        self.stop()
        # Keep the closed port reserved without a listening process.
        with socket.socket() as offline:
            offline.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            offline.bind(self.listen)
            self.rejected(7)


class Clients(ClientFixture):
    def test_https_direct(self):
        self.exercise(False, False)

    def test_https_gateway(self):
        self.exercise(False, True)

    def test_socks_direct(self):
        self.exercise(True, False)

    def test_socks_gateway(self):
        self.exercise(True, True)

    def test_untrusted_proxy_ca_denies_before_destination(self):
        self.start(False, False)
        self.proxy_ca = self.origin_ca
        self.rejected(60)
        self.stop()
        self.check_dials(self.trace, [])

    def test_untrusted_origin_ca_stops_before_http(self):
        self.start(False, False, named=False)
        self.origin_ca = self.proxy_ca
        for tool in ("curl", "git"):
            process = self.pool.submit(self.client_run, tool)
            with self.target.accept()[0] as raw:
                raw.settimeout(5)
                with self.assertRaises(ssl.SSLError) as failed:
                    self.context.wrap_socket(raw, server_side=True)
                self.assertEqual(failed.exception.reason, "TLSV1_ALERT_UNKNOWN_CA")
            code, data = process.result(timeout=12)
            # libcurl may report the inner TLS alert as a handshake failure.
            self.assertIn(code, (35, 60) if tool == "curl" else (128,))
            self.assertFalse(bool(data))
            self.quiet()
        self.stop()
        self.check_dials(self.trace, [self.target.getsockname()] * 2)

    def test_numeric_control(self):
        self.start(False, False, named=False)
        self.allowed("curl")
        self.allowed("git")
        self.stop()
        self.check_dials(self.trace, [self.target.getsockname()] * 2)
        self.assertEqual(self.arrivals, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
