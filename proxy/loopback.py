"""Opt-in Linux acceptance using only owned loopback TCP peers and synthetic bytes."""

import concurrent.futures
import ipaddress
import os
import pathlib
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()
OK = b"HTTP/1.1 200 Connection Established\r\n\r\n"


def authority(address):
    host, port = address[:2]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def listen(host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, 0))
    sock.listen()
    sock.settimeout(5)
    return sock


def receive(sock, count=None):
    data = bytearray()
    while count is None or len(data) < count:
        block = sock.recv(65536 if count is None else count - len(data))
        if not block:
            break
        data.extend(block)
    return bytes(data)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target = self.enterContext(listen())
        self.addr = "127.0.0.1:%d" % self.target.getsockname()[1]
        self.head = f"CONNECT {self.addr} HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
        self.reserve_listener("127.0.0.1")

    def reserve_listener(self, host):
        # Keep the port out of the ephemeral pool while peers and TLS files are set up.
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.reservation = self.enterContext(socket.socket(family))
        self.reservation.bind((host, 0))
        self.listen = self.reservation.getsockname()

    def start(self, action=None, mode="http", allowed=None):
        selection = "default direct"
        if action:
            selection = "policy policy.wvx"
            (self.root / "policy.wvx").write_text(
                f"wayvex 1 100 10\ncandidate a {action}\ngroup g a\ndefault g\n"
            )
        conf = self.root / "proxy.conf"
        host, port = self.listen[:2]
        bind = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        conf.write_text(
            f"proxy 1\nlisten {mode} {bind}\nallow {allowed or self.addr}\n{selection}\n"
        )
        self.launch(conf)

    def launch(self, conf, trace=None, *, command="serve"):
        # Keep strace attached as the parent so we can wait for both processes
        # and the completed trace, even on hosts whose PID 1 does not reap.
        prefix = () if trace is None else (
            "strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=socket,connect,accept4", "-o", trace)
        self.tracee = None
        self.reservation.close()
        self.process = subprocess.Popen(
            [*prefix, BINARY, command, conf], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.addCleanup(self.stop)
        self.assertTrue(select.select([self.process.stderr], [], [], 5)[0])
        self.assertTrue(self.process.stderr.readline() == b"proxy ready\n")

        self.pid = self.process.pid
        if trace is not None:
            # The first traced socket is the listener. Verify parentage
            # and keep a stable handle to signal only this owned tracee.
            self.pid = int(trace.read_text().split()[0])
            handle = os.pidfd_open(self.pid)
            try:
                status = pathlib.Path(f"/proc/{self.pid}/status").read_text().splitlines()
                self.assertIn(f"PPid:\t{self.process.pid}", status)
            except BaseException:
                os.close(handle)
                raise
            self.tracee = handle

    def stop(self):
        if self.process is None:
            return
        proc = self.process
        self.process = None
        try:
            if self.tracee is None:
                proc.terminate()
            else:
                try:
                    signal.pidfd_send_signal(self.tracee, signal.SIGTERM)
                finally:
                    os.close(self.tracee)
            self.assertEqual(proc.wait(4), 0)
            self.assertFalse(bool(proc.stderr.read()))
            self.assertFalse(bool(proc.stdout.read()))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stderr.close()
            proc.stdout.close()

    def client(self):
        family = socket.AF_INET6 if ":" in self.listen[0] else socket.AF_INET
        sock = self.enterContext(socket.socket(family))
        sock.settimeout(8)
        sock.connect(self.listen)
        return sock

    def establish(self, early=b""):
        client = self.client()
        client.sendall(self.head + b"\r\n" + early)
        self.assertEqual(receive(client, len(OK)), OK)
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(8)
        return client, peer

    def reject(self, request, code):
        with self.client() as client:
            client.sendall(request)
            reply = receive(client)
            self.assertTrue(reply.startswith(f"HTTP/1.1 {code} ".encode()))
            self.assertNotIn(b"sensitive", reply)
            self.assertNotIn(self.addr.encode(), reply)

    def no_dial(self):
        self.assertFalse(select.select([self.target], [], [], 0.1)[0])


class Connect(Fixture):
    def test_framing_and_no_dial(self):
        self.start()
        for field in (b"Host: sensitive", b"Content-Length: 0", b"Transfer-Encoding: chunked",
                      b"Connection: Host", b"Expect: 100-continue", b"Upgrade: websocket",
                      b"Proxy-Authorization: sensitive", b" X: sensitive", b"X: a\x00b"):
            self.reject(self.head + field + b"\r\n\r\n", 400)
        self.reject(self.head.replace(b"\r\n", b"\n") + b"\n", 400)
        self.reject(self.head.split(b"Host:")[0] + b"\r\n", 400)
        self.reject(self.head.replace(b"CONNECT", b"GET") + b"\r\n", 400)
        self.reject(self.head.replace(b"CONNECT", b"DELETE") + b"\r\n", 405)
        self.reject(self.head.replace(self.addr.encode(), b"127.0.0.1:0") + b"\r\n", 400)
        self.reject(self.head.replace(self.addr.encode(), b"[::1]:8") + b"\r\n", 403)
        self.reject(self.head + b"X: z\r\n" * 64 + b"\r\n", 431)
        self.reject((self.head + b"X: ").ljust(16384, b"x"), 431)
        self.no_dial()

    def test_invalid_config_never_starts(self):
        config = self.root / "invalid"
        for line in ("listen mixed 0.0.0.0:1000", "listen http 0.0.0.0:1000",
                     "listen http 127.0.0.1:1000 sensitive", "listen socks5 [::]:1000",
                     "listen https [::1]:1000", "sensitive" * 8192):
            config.write_text(f"proxy 1\n{line}\nallow {self.addr}\ndefault direct\n")
            run = subprocess.run([BINARY, "serve", config], capture_output=True, timeout=3)
            self.assertEqual((run.returncode, run.stdout, run.stderr),
                             (3, b"", b"invalid proxy configuration\n"))
        self.no_dial()

    def test_policy(self):
        for action in ("reject", "route 90 up"):
            self.start(action)
            self.reject(self.head + b"\r\nsensitive", 403)
            self.stop()
            self.no_dial()

    def test_unavailable_match_does_not_use_direct_default(self):
        conf = self.root / "proxy.conf"
        conf.write_text(
            f"proxy 1\nlisten http 127.0.0.1:{self.listen[1]}\nallow {self.addr}\npolicy policy.wvx\n"
        )
        (self.root / "policy.wvx").write_text(
            "wayvex 1 100 10\ncandidate a route 100 down\ncandidate b direct\n"
            "group g a\ngroup fallback b\nrule closed ip 127.0.0.1 g\ndefault fallback\n"
        )
        self.launch(conf)
        self.reject(self.head + b"\r\n", 403)
        self.no_dial()

    def test_connect_failure(self):
        # Keep the port reserved but do not listen on it.
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            self.addr = "127.0.0.1:%d" % reserved.getsockname()[1]
            self.start()
            self.reject(f"CONNECT {self.addr} HTTP/1.1\r\nHost: {self.addr}\r\n\r\n".encode(), 502)

    def test_duplex(self):
        self.start("direct")
        early = b"\x00\xff\r\n"
        client, peer = self.establish(early)
        forward = bytes(range(256)) * 8193
        backward = forward[::-1]

        def send(sock, data):
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            writers = [pool.submit(send, client, forward), pool.submit(send, peer, backward)]
            time.sleep(0.1)
            readers = [pool.submit(receive, peer), pool.submit(receive, client)]
            for task in writers:
                task.result()
            self.assertEqual(readers[0].result(), early + forward)
            self.assertEqual(readers[1].result(), backward)
        self.no_dial()

    def test_fragmented_half_close(self):
        self.start()
        client = self.client()
        for byte in self.head + b"\r":
            client.sendall(bytes([byte]))
        self.no_dial()
        client.sendall(b"\n")
        self.assertEqual(receive(client, len(OK)), OK)
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(5)
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        client.sendall(b"still open")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(peer), b"still open")
        self.no_dial()

    def test_capacity_and_stop(self):
        self.start()
        pending = [self.client() for _ in range(32)]
        self.assertEqual(self.client().recv(1), b"")
        pending.pop().close()
        time.sleep(0.1)
        client, peer = self.establish()
        before = time.monotonic()
        self.process.terminate()
        pending[0].settimeout(1)
        self.assertEqual(pending[0].recv(1), b"")
        client.sendall(b"during drain")
        self.assertEqual(receive(peer, 12), b"during drain")
        self.assertEqual(self.process.wait(4), 0)
        self.assertLess(time.monotonic() - before, 3)
        self.assertEqual(client.recv(1), b"")
        self.assertEqual(peer.recv(1), b"")
        self.stop()
        with socket.socket() as rebound:
            rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rebound.bind(self.listen)

    def test_deadlines(self):
        self.start()
        client, peer = self.establish()
        before = time.monotonic()
        slow = self.client()
        slow.sendall(b"C")
        time.sleep(2)
        slow.sendall(b"O")
        self.assertTrue(receive(slow).startswith(b"HTTP/1.1 504 "))
        self.assertAlmostEqual(time.monotonic() - before, 5, delta=1)
        client.settimeout(30)
        self.assertEqual(client.recv(1), b"")
        self.assertAlmostEqual(time.monotonic() - before, 30, delta=1)
        self.assertEqual(peer.recv(1), b"")
        self.no_dial()


class Forward(Fixture):
    def request(self, method="GET", path="/", fields=b"", tail=b""):
        return (f"{method} http://{self.addr}{path} HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
                + fields + b"\r\n" + tail)

    def exchange(self, wire):
        client = self.client()
        client.sendall(wire)
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(5)
        head = bytearray()
        while not head.endswith(b"\r\n\r\n"):
            byte = peer.recv(1)
            self.assertTrue(byte)
            head.extend(byte)
            self.assertLessEqual(len(head), 16384)
        return client, peer, head

    def test_nonregular_files(self):
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        config = self.root / "proxy.conf"
        config.write_text(
            f"proxy 1\nlisten http 127.0.0.1:{self.listen[1]}\nallow {self.addr}\npolicy pipe\n"
        )
        for path in (fifo, self.root, config):
            run = subprocess.run([BINARY, "serve", path], capture_output=True, timeout=2)
            self.assertEqual((run.returncode, run.stdout, run.stderr),
                             (3, b"", b"invalid proxy configuration\n"))
        self.no_dial()

    def test_proxy_credentials_rejected_before_dial(self):
        self.start("direct")
        for method, fields, tail in (
            ("GET", b"Proxy-Authorization: sensitive\r\n", b""),
            ("HEAD", b"pRoXy-AuThOrIzAtIoN: sensitive\r\n", b""),
            ("POST", b"Connection: Proxy-Authorization\r\nProxy-Authorization: sensitive\r\n"
                     b"Content-Length: 3\r\n", b"abc"),
        ):
            with self.subTest(method=method):
                self.reject(self.request(method, fields=fields, tail=tail), 400)
                self.no_dial()

    def test_hops_query_and_one_request(self):
        self.start("direct")
        wire = self.request(path="?a=%2F", fields=(
            b"Connection: X-Private, keep-alive\r\n"
            b"X-Private: sensitive\r\nAuthorization: origin-only\r\n"
            b"Keep-Alive: sensitive\r\nProxy-Connection: close\r\n"
        ), tail=self.request())
        client, peer, head = self.exchange(wire)
        self.assertEqual(head, (f"GET /?a=%2F HTTP/1.1\r\nHost: {self.addr}\r\n"
                                "Authorization: origin-only\r\nConnection: close\r\n\r\n").encode())
        self.assertFalse(select.select([peer], [], [], 0.1)[0])
        peer.sendall(b"HTTP/1.1 200 OK\r\nX-Secret: sensitive\r\nConnection: X-Secret\r\n"
                     b"Proxy-Authenticate: sensitive\r\nProxy-Authorization: sensitive\r\n"
                     b"Content-Length: 4\r\n\r\npongEXTRA")
        self.assertEqual(receive(client),
                         b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
        self.no_dial()

    def test_fragmented_large_post(self):
        self.start()
        payload = bytes(range(256)) * 16385
        fields = f"Content-Length: {len(payload)}\r\n".encode()
        client, peer, head = self.exchange(self.request("POST", "/a?x=2", fields, payload[:31]))
        self.assertEqual(head, f"POST /a?x=2 HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
                         + fields + b"Connection: close\r\n\r\n")
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            send = pool.submit(client.sendall, payload[31:] + self.request())
            time.sleep(0.1)
            peer.sendall(b"HTTP/1.1 200 ")
            self.assertEqual(receive(peer, len(payload)), payload)
            send.result()
            self.assertFalse(select.select([peer], [], [], 0.1)[0])
            send = pool.submit(peer.sendall, b"OK\r\n" + fields + b"\r\n" + payload[::-1])
            time.sleep(0.1)
            self.assertEqual(receive(client), b"HTTP/1.1 200 OK\r\n" + fields
                             + b"Connection: close\r\n\r\n" + payload[::-1])
            send.result()
        self.no_dial()

    def test_truncated_post(self):
        self.start()
        client, peer, _ = self.exchange(self.request("POST", fields=b"Content-Length: 4\r\n", tail=b"ab"))
        client.shutdown(socket.SHUT_WR)
        self.assertTrue(receive(client).startswith(b"HTTP/1.1 400 "))
        self.assertEqual(receive(peer), b"ab")
        self.no_dial()

    def test_early_final_response(self):
        self.start()
        client, peer, _ = self.exchange(self.request("POST", fields=b"Content-Length: 8000000\r\n"))
        peer.sendall(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
        self.assertTrue(receive(client).startswith(b"HTTP/1.1 413 "))

    def test_bodyless_and_close(self):
        self.start()
        for method, code, fields in (("HEAD", 200, b"Content-Length: 123\r\n"),
                                     ("GET", 204, b""), ("GET", 304, b"Content-Length: 123\r\n")):
            client, peer, head = self.exchange(self.request(method, ""))
            self.assertTrue(head.startswith(f"{method} / HTTP/1.1\r\n".encode()))
            prefix = f"HTTP/1.1 {code} Reply\r\n".encode() + fields
            peer.sendall(prefix + b"\r\nunexpected")
            self.assertEqual(receive(client), prefix + b"Connection: close\r\n\r\n")
        client, peer, _ = self.exchange(self.request())
        peer.sendall(b"HTTP/1.1 200 OK\r\n\r\nbinary\xff")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(client), b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbinary\xff")

    def test_chunked(self):
        self.start()
        client, peer, _ = self.exchange(self.request())
        peer.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        chunks = b"3\r\none\r\n4\r\n\x00two\r\n0\r\n\r\n"
        for byte in chunks:
            peer.sendall(bytes([byte]))
        self.assertEqual(receive(client), b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                         b"Connection: close\r\n\r\n" + chunks)

    def test_bad_response(self):
        self.start()
        for head in (b"101 Switch", b"200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1",
                     b"200 OK\r\nContent-Length: 1\r\nContent-Length: 1", b"200 OK\r\nUpgrade: x",
                     b"204 Empty\r\nContent-Length: 1", b"200 OK\r\nTransfer-Encoding: gzip"):
            client, peer, _ = self.exchange(self.request())
            peer.sendall(b"HTTP/1.1 " + head + b"\r\n\r\nsensitive")
            reply = receive(client)
            self.assertTrue(reply.startswith(b"HTTP/1.1 502 "))
            self.assertNotIn(b"sensitive", reply)

    def test_late_errors(self):
        self.start()
        for body in (b"X\r\n", b"2\r\na", b"1\r\naXX", b"0\r\nX: test\r\n\r\n",
                     b"10000000000000000\r\n", b"3\r\none\r\n"):
            client, peer, _ = self.exchange(self.request())
            peer.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body)
            peer.shutdown(socket.SHUT_WR)
            reply = receive(client)
            self.assertTrue(reply.startswith(b"HTTP/1.1 200 "))
            self.assertEqual(reply.count(b"HTTP/1.1"), 1)
            self.assertFalse(reply.endswith(b"0\r\n\r\n"))
        client, peer, _ = self.exchange(self.request())
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(client).split(b"\r\n\r\n")[1], b"ab")

    def test_rejection_before_dial(self):
        self.start()
        for fields in (b"Transfer-Encoding: chunked", b"Upgrade: websocket", b"Expect: 100-continue",
                       b"Content-Length: 1", b"Content-Length: 0\r\nContent-Length: 0",
                       b"Transfer-Encoding: chunked\r\nContent-Length: 0", b"Connection: Host",
                       b"Connection: content-length", b"Content-Length: +0", b"Host: sensitive"):
            self.reject(self.request(fields=fields + b"\r\n"), 400)
        self.reject(self.request("POST"), 400)
        for path in ("/#fragment", "/bad%0", "/bad\\path"):
            self.reject(self.request(path=path), 400)
        for addr in ("127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:01", "127.0.0.1:+1",
                     "127.0.0.1:", "127.1", "0177.0.0.1", "sensitive@" + self.addr, "[::1%0]:80"):
            self.reject(self.request().replace(self.addr.encode(), addr.encode()), 400)
        self.reject(self.request().replace(b"http://", b"https://"), 400)
        self.reject(self.request().replace(self.addr.encode(), b"127.0.0.1:80", 1), 400)
        self.no_dial()
        self.stop()
        self.start("reject")
        self.reject(self.request("POST", fields=b"Content-Length: 3\r\n", tail=b"abc"), 403)
        self.no_dial()


class MixedForward(Forward):
    def start(self, action=None):
        super().start(action, mode="mixed")


class Socks(Fixture):
    HELLO = b"\x05\x01\x00"

    def request(self, domain=None):
        host, port = self.target.getsockname()[:2]
        if domain is None:
            address = ipaddress.ip_address(host)
            field = bytes([1 if address.version == 4 else 4]) + address.packed
        else:
            field = bytes([3, len(domain)]) + domain
        return b"\x05\x01\x00" + field + port.to_bytes(2, "big")

    def negotiated(self):
        client = self.client()
        client.sendall(self.HELLO)
        self.assertEqual(receive(client, 2), b"\x05\x00")
        return client

    def failure(self, request, code):
        client = self.negotiated()
        client.sendall(request)
        self.assertEqual(receive(client, 10), bytes([5, code, 0, 1]) + bytes(6))

    def check_success(self, client):
        peer, source = self.target.accept()
        self.enterContext(peer)
        peer.settimeout(5)
        ip = ipaddress.ip_address(source[0])
        reply = bytes([5, 0, 0, 1 if ip.version == 4 else 4]) + ip.packed + source[1].to_bytes(2, "big")
        self.assertEqual(receive(client, len(reply)), reply)
        return peer

    def tunnel(self, domain=None):
        with self.client() as client:
            early = b"\x00\xffearly"
            client.sendall(self.HELLO + self.request(domain) + early)
            self.assertEqual(receive(client, 2), b"\x05\x00")
            with self.check_success(client) as peer:
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(receive(peer), early)
                peer.sendall(b"after eof")
                peer.shutdown(socket.SHUT_WR)
                self.assertEqual(receive(client), b"after eof")
        self.no_dial()

    def test_aliases_and_mixed_ipv4_ipv6(self):
        for host in ("127.0.0.1", "::1"):
            if host == "::1":
                self.target = self.enterContext(listen(host))
                self.addr = f"[::1]:{self.target.getsockname()[1]}"
                self.reserve_listener(host)
            for mode in ("socks5", "socks5h", "mixed"):
                with self.subTest(host=host, mode=mode):
                    self.start("direct", mode)
                    self.tunnel()
                    self.stop()

    def test_explicit_pin_only(self):
        pin = f"origin.test:{self.target.getsockname()[1]} 127.0.0.1"
        for mode in ("socks5", "socks5h", "mixed"):
            self.start("direct", mode, pin)
            self.tunnel(b"OrIgIn.Test")
            self.failure(self.request(), 2)
            self.failure(self.request(b"unknown.test"), 2)
            self.failure(self.request(b"127.0.0.1"), 8)
            self.no_dial()
            self.stop()

    def test_fragmented_and_early_success_forbidden(self):
        self.start(mode="mixed")
        client = self.client()
        for byte in self.HELLO:
            client.sendall(bytes([byte]))
        self.assertEqual(receive(client, 2), b"\x05\x00")
        packet = self.request()
        for byte in packet[:-1]:
            client.sendall(bytes([byte]))
        self.assertFalse(select.select([client, self.target], [], [], 0.1)[0])
        client.sendall(packet[-1:])
        peer = self.check_success(client)
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        client.sendall(b"reverse")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(peer), b"reverse")
        self.no_dial()

    def test_mixed_offers_choose_only_advertised_no_auth(self):
        self.start(mode="mixed")
        for methods in (b"\x00\x01", b"\x02\x00", b"\x00\x02", b"\x00\x00",
                        b"\x01" * 254 + b"\x00"):
            with self.client() as client:
                client.sendall(bytes([5, len(methods)]) + methods + self.request())
                self.assertEqual(receive(client, 2), b"\x05\x00")
                with self.check_success(client) as peer:
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(receive(peer), b"")
        self.no_dial()

    def test_default_curl_negotiation(self):
        self.start(mode="mixed")
        proxy = f"socks5h://127.0.0.1:{self.listen[1]}"
        # No curl configuration, environment proxy settings or authentication flags.
        with subprocess.Popen(
            [shutil.which("curl") or "curl", "-q", "--silent", "--max-time", "4",
             "--noproxy", "", "--proxy", proxy, f"http://{self.addr}/ping"],
            env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as curl:
            self.assertIn(self.target, select.select([self.target, curl.stderr], [], [], 5)[0])
            with self.target.accept()[0] as peer:
                peer.settimeout(3)
                with peer.makefile("rb") as request:
                    self.assertEqual(request.readline(), b"GET /ping HTTP/1.1\r\n")
                    for _ in range(64):
                        if request.readline(16384) == b"\r\n":
                            break
                    else:
                        self.fail("incomplete curl request")
                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
            self.assertEqual(curl.communicate(timeout=5), (b"pong", b""))
            self.assertEqual(curl.returncode, 0)
        self.no_dial()

    def test_rejections(self):
        self.start(mode="socks5")
        for methods in (b"", b"\x01", b"\x02", b"\x01\x02", b"\xff" * 255):
            with self.client() as client:
                client.sendall(bytes([5, len(methods)]) + methods)
                self.assertEqual(receive(client), b"\x05\xff")
        req = self.request()
        for cmd in (2, 3, 255):
            self.failure(bytes([5, cmd]) + req[2:], 7)
        for invalid, code in ((b"\x04" + req[1:], 1), (b"\x05\x01\x01" + req[3:], 1),
                              (req[:3] + b"\x09", 8), (req[:-2] + b"\0\0", 1),
                              (self.request(b""), 8), (self.request(b"a\x00.test"), 8),
                              (self.request(b"unmapped.test"), 2)):
            self.failure(invalid, code)
        for packet in (req, self.request(b"origin.test"), req[:3] + bytes([4]) + bytes(16) + req[-2:]):
            for cut in range(len(packet)):
                with self.negotiated() as client:
                    client.sendall(packet[:cut])
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(receive(client), bytes([5, 1, 0, 1]) + bytes(6))
        self.no_dial()

    def test_policy_and_refusal(self):
        self.start("reject", "socks5h")
        self.failure(self.request(), 2)
        self.no_dial()
        self.stop()
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
            self.start(mode="mixed", allowed=f"127.0.0.1:{port}")
            self.failure(self.request()[:-2] + port.to_bytes(2, "big"), 5)
            self.no_dial()

    def test_mixed_one_listener(self):
        self.start(mode="mixed")
        self.tunnel()
        client, peer = self.establish(b"tunnel")
        self.assertEqual(receive(peer, 6), b"tunnel")
        client.close()
        peer.close()
        client = self.client()
        client.sendall(f"GET http://{self.addr}/ HTTP/1.1\r\nHost: {self.addr}\r\n\r\n".encode())
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(5)
        head = f"GET / HTTP/1.1\r\nHost: {self.addr}\r\nConnection: close\r\n\r\n".encode()
        self.assertEqual(receive(peer, len(head)), head)
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.assertTrue(receive(client).endswith(b"\r\n\r\nok"))
        self.reject(self.head + b"Proxy-Authorization: sensitive\r\n\r\n", 400)
        for invalid in (b"\x16", b"\x04", b"\x00"):
            with self.client() as invalid_client:
                invalid_client.sendall(invalid)
                try:
                    self.assertEqual(invalid_client.recv(1), b"")
                except ConnectionResetError:
                    pass
        self.no_dial()

    def test_cancel_before_and_after_negotiation(self):
        self.start(mode="mixed")
        waiting = self.client()
        pending = self.negotiated()
        self.process.terminate()
        for sock in (waiting, pending):
            sock.settimeout(1)
            self.assertEqual(receive(sock), b"")
        self.no_dial()

    def test_shared_setup_deadline(self):
        self.start(mode="mixed")
        client = self.client()
        before = time.monotonic()
        time.sleep(2)
        client.sendall(self.HELLO)
        self.assertEqual(receive(client, 2), b"\x05\x00")
        client.sendall(self.request()[:-1])
        self.assertEqual(receive(client), b"")
        self.assertAlmostEqual(time.monotonic() - before, 5, delta=1)
        self.no_dial()


class OutletFixture(Fixture):
    mixed_outlet = False

    def setUp(self):
        super().setUp()
        self.proxy = self.enterContext(listen())
        self.spare = self.enterContext(listen())

    def route(self, allowed=None, policy=None, mapped=True, kind="http", trace=None):
        conf = self.root / "proxy.conf"
        host, port = self.proxy.getsockname()[:2]
        endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        rows = ["proxy 1", "listen mixed %s:%d" % self.listen, f"allow {allowed or self.addr}",
                "outlet spare http %s:%d" % self.spare.getsockname()]
        if mapped:
            spec = f"mixed {endpoint} {kind}" if self.mixed_outlet else f"{kind} {endpoint}"
            rows.append(f"outlet chosen {spec}")
        if policy:
            (self.root / "p").write_text(
                f"wayvex 1 100 10\ncandidate chosen {policy}\ncandidate spare route 100 up\n"
                "group g chosen spare\ndefault g\n"
            )
            rows.append("policy p")
        else:
            rows.append("default via chosen")
        conf.write_text("\n".join(rows))
        self.launch(conf, trace)

    def upstream(self, expected):
        peer = self.enterContext(self.proxy.accept()[0])
        peer.settimeout(8)
        self.assertEqual(receive(peer, len(expected)), expected)
        return peer

    def no_more(self):
        self.assertFalse(select.select([self.target, self.proxy, self.spare], [], [], 0.1)[0])


class HttpOutlet(OutletFixture):
    def test_policy_post_through_owned_proxy(self):
        self.route(policy="route 100 up")
        client = self.client()
        first = f"POST http://{self.addr}/a%2Fb?q=1 HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
        end = b"Authorization: synthetic\r\nContent-Length: 4\r\n"
        client.sendall(first + b"Connection: Foo\r\nFoo: sensitive\r\n" + end + b"\r\ndataEXTRA")
        peer = self.upstream(first + end + b"Connection: close\r\n\r\ndata")
        self.assertFalse(select.select([peer], [], [], 0.05)[0])
        with socket.create_connection(self.target.getsockname(), timeout=5) as origin:
            service = self.enterContext(self.target.accept()[0])
            service.settimeout(5)
            request = first.replace(f"http://{self.addr}".encode(), b"") + end + b"\r\ndata"
            origin.sendall(request)
            self.assertEqual(receive(service, len(request)), request)
            reply = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
            service.sendall(reply)
            peer.sendall(receive(origin, len(reply)).replace(
                b"200 OK\r\n", b"200 OK\r\nProxy-Authenticate: sensitive\r\n"))
        self.assertEqual(receive(client), reply.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n"))
        self.no_more()

    def test_complete_head_gate_and_half_close(self):
        self.route()
        client = self.client()
        client.sendall(self.head + b"X: sensitive\r\n\r\nfirst")
        peer = self.upstream(self.head + b"\r\n")
        peer.sendall(b"HTTP/1.1 201 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\n\r")
        self.assertFalse(select.select([client, peer], [], [], 0.1)[0])
        peer.sendall(b"\n\xffserver")
        self.assertEqual(receive(client, len(OK)+7), OK + b"\xffserver")
        data = bytes(range(256)) * 32768
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending = pool.submit(client.sendall, data)
            time.sleep(0.05)
            self.assertEqual(receive(peer, len(data)+5), b"first" + data)
            pending.result()
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(peer), b"")
        peer.sendall(b"last")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(client), b"last")
        self.no_more()

    def test_approved_remote_name_and_socks_gate(self):
        self.route("origin.test:80")
        for method in ("GET", "HEAD"):
            client = self.client()
            client.sendall(f"{method} http://ORIGIN.test?q HTTP/1.1\r\nHost: origin.test\r\n\r\n".encode())
            peer = self.upstream(
                f"{method} http://origin.test:80/?q HTTP/1.1\r\nHost: origin.test:80\r\nConnection: close\r\n\r\n".encode())
            peer.sendall(b"HTTP/1.1 204 OK\r\n\r\n")
            self.assertEqual(receive(client), b"HTTP/1.1 204 OK\r\nConnection: close\r\n\r\n")
        for success in (True, False):
            client = self.client()
            client.sendall(b"\x05\x01\x00\x05\x01\x00\x03\x0bOrigin.test\x00\x50early")
            self.assertEqual(receive(client, 2), b"\x05\x00")
            peer = self.upstream(b"CONNECT origin.test:80 HTTP/1.1\r\nHost: origin.test:80\r\n\r\n")
            self.assertFalse(select.select([peer, client], [], [], 0.05)[0])
            if success:
                peer.sendall(OK + b"opaque")
                self.assertEqual(receive(client, 10)[:4], b"\x05\x00\x00\x01")
                self.assertEqual(receive(client, 6), b"opaque")
                self.assertEqual(receive(peer, 5), b"early")
                client.close()
                peer.close()
            else:
                peer.sendall(b"HTTP/1.1 407 sensitive\r\n\r\n")
                self.assertEqual(receive(client, 10), b"\x05\x01\x00\x01" + bytes(6))
                self.assertEqual(receive(peer), b"")
        self.no_more()

    def test_zero_dials(self):
        self.route()
        self.reject(self.head + b"Proxy-Authorization: sensitive\r\n\r\n", 400)
        self.reject(self.head.replace(self.addr.encode(), b"other.test:1") + b"\r\n", 403)
        self.no_more()
        self.stop()
        for policy, mapped in [("route 100 up", False), ("reject", True)]:
            self.route(policy=policy, mapped=mapped)
            self.reject(self.head + b"\r\n", 403)
            self.no_more()
            self.stop()

    def test_fail_closed(self):
        self.route()
        for reply in (b"HTTP/1.1 407 sensitive\r\nProxy-Authenticate: sensitive\r\n\r\n",
                      b"HTTP/1.1 302 sensitive\r\n\r\n", b"HTTP/1.1 100 Continue\r\n\r\n" + OK,
                      b"HTTP/1.0 200 OK\r\n\r\n", b"HTTP/1.1 200\r\n\r\n",
                      b"HTTP/1.1 200 OK\r\nUpgrade: x\r\n\r\n", b"HTTP/1.1 200 OK\n\n",
                      OK[:-2] + b"X: x\r\n"*65 + b"\r\n", (OK[:-2] + b"X:").ljust(16384, b"a"),
                      OK[:-1]):
            client = self.client()
            client.sendall(self.head + b"\r\nsensitive")
            peer = self.upstream(self.head + b"\r\n")
            peer.sendall(reply)
            peer.shutdown(socket.SHUT_WR)
            result = receive(client)
            self.assertTrue(result.startswith(b"HTTP/1.1 502 "), result)
            self.assertNotIn(b"sensitive", result)
            self.assertEqual(receive(peer), b"")
        self.no_more()

    def test_forward_challenge_and_ipv6(self):
        self.proxy = self.enterContext(listen("::1"))
        self.target = self.enterContext(listen("::1"))
        target = "[::1]:%d" % self.target.getsockname()[1]
        self.route(target)
        client = self.client()
        request = f"GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n".encode()
        client.sendall(request + b"\r\n")
        peer = self.upstream(request + b"Connection: close\r\n\r\n")
        peer.sendall(b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: sensitive\r\n\r\nsensitive")
        reply = receive(client)
        self.assertTrue(reply.startswith(b"HTTP/1.1 502 "))
        self.assertNotIn(b"sensitive", reply)
        self.assertEqual(receive(peer), b"")
        self.no_more()

    def test_handshake_deadline(self):
        self.route()
        client = self.client()
        client.sendall(self.head + b"\r\npayload")
        peer = self.upstream(self.head + b"\r\n")
        peer.sendall(OK[:-1])
        self.assertTrue(receive(client).startswith(b"HTTP/1.1 504 "))
        self.assertEqual(receive(peer), b"")
        self.no_more()


class SocksOutlet(OutletFixture):
    HELLO = b"\x05\x01\x00"
    CONNECT = b"\x05\x01\x00"
    BOUND = b"\x05\x00\x00\x01" + bytes(6)

    def negotiate(self, address=None):
        peer = self.upstream(self.HELLO)
        peer.sendall(b"\x05\x00")
        request = self.CONNECT + (address or b"\x01\x7f\x00\x00\x01")
        request += self.target.getsockname()[1].to_bytes(2, "big")
        self.assertEqual(receive(peer, len(request)), request)
        return peer

    def test_pin_and_remote_dns(self):
        # Trace only socket creation and connect on this fixture's child.
        # No payload capture. Exactly one listener and one TCP hop per run.
        port = self.target.getsockname()[1]
        name = f"origin.test:{port}"
        for kind, pin, wire in (("socks5", " 127.0.0.1", b"\x01\x7f\x00\x00\x01"),
                                ("socks5h", "", b"\x03\x0borigin.test")):
            trace = self.root / kind
            self.route(name + pin, kind=kind,
                       trace=trace)
            self.reject(self.head + b"\r\n", 403)
            self.reject(self.head.replace(self.addr.encode(), b"unknown.test:1") + b"\r\n", 403)
            client = self.client()
            client.sendall(f"POST http://ORIGIN.test:{port}/a?q=1 HTTP/1.1\r\nHost: {name}\r\n"
                           "Connection: Foo\r\nFoo: sensitive\r\nContent-Length: 4\r\n\r\ndata".encode())
            peer = self.negotiate(wire)
            peer.sendall(self.BOUND[:-1])
            self.assertFalse(select.select([client, peer], [], [], 0.05)[0])
            peer.sendall(self.BOUND[-1:])
            request = (f"POST /a?q=1 HTTP/1.1\r\nHost: {name}\r\n"
                       "Content-Length: 4\r\nConnection: close\r\n\r\ndata").encode()
            self.assertEqual(receive(peer, len(request)), request)
            reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
            peer.sendall(reply + b"extra")
            self.assertEqual(receive(client), reply)
            self.no_more()
            self.stop()
            calls = trace.read_text().splitlines()
            sockets = [line for line in calls if "socket(" in line]
            connects = [line for line in calls if "connect(" in line]
            self.assertEqual(len(sockets), 2, calls)
            self.assertTrue(all("socket(AF_INET, SOCK_STREAM" in line for line in sockets), calls)
            self.assertEqual(len(connects), 1, calls)
            self.assertIn(f"sin_port=htons({self.proxy.getsockname()[1]})", connects[0])
            self.assertIn('inet_addr("127.0.0.1")', connects[0])

    def test_socks_client_and_policy(self):
        port = self.target.getsockname()[1]
        name = f"origin.test:{port}"
        for kind, pin, policy, expected in (
                ("socks5", " 127.0.0.1", "route 100 up", b"\x01\x7f\x00\x00\x01"),
                ("socks5h", "", None, b"\x03\x0borigin.test")):
            self.route(name + pin, policy=policy, kind=kind)
            client = self.client()
            client.sendall(self.HELLO + self.CONNECT + b"\x03\x0bOrigin.test" + port.to_bytes(2, "big") + b"early")
            self.assertEqual(receive(client, 2), b"\x05\x00")
            peer = self.negotiate(expected)
            peer.sendall(b"\x05\x00\x00\x03\x0abound.test\x00")
            self.assertFalse(select.select([client, peer], [], [], 0.1)[0])
            peer.sendall(b"\x00\xffserver")
            self.assertEqual(receive(client, 10)[:4], self.BOUND[:4])
            self.assertEqual(receive(client, 7), b"\xffserver")
            self.assertEqual(receive(peer, 5), b"early")
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(receive(client), b"")
            client.sendall(b"last")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(receive(peer), b"last")
            self.no_more()
            self.stop()

    def test_ipv6_duplex(self):
        self.proxy = self.enterContext(listen("::1"))
        self.target = self.enterContext(listen("::1"))
        addr = f"[::1]:{self.target.getsockname()[1]}"
        self.route(addr, kind="socks5h")
        client = self.client()
        client.sendall(self.head.replace(self.addr.encode(), addr.encode()) + b"\r\nearly")
        peer = self.negotiate(b"\x04" + bytes(15) + b"\x01")
        peer.sendall(b"\x05\x00\x00\x04" + bytes(17))
        self.assertFalse(select.select([client, peer], [], [], 0.05)[0])
        peer.sendall(b"\x00first")
        self.assertEqual(receive(client, len(OK)+5), OK + b"first")
        self.assertEqual(receive(peer, 5), b"early")
        data = bytes(range(256)) * 32768
        reverse = data[::-1]
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            uploads = [pool.submit(client.sendall, data), pool.submit(peer.sendall, reverse)]
            time.sleep(0.05)
            sent = pool.submit(receive, peer, len(data))
            self.assertEqual(receive(client, len(reverse)), reverse)
            self.assertEqual(sent.result(), data)
            for upload in uploads:
                upload.result()
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(peer), b"")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(receive(client), b"")
        self.no_more()

    def test_denied_or_unmapped(self):
        name = f"origin.test:{self.target.getsockname()[1]}"
        for kind, allowed, policy, mapped in (
                ("socks5h", name, "route 100 up", True),
                ("socks5", name + " 127.0.0.1", "reject", True),
                ("socks5", name + " 127.0.0.1", "route 100 up", False)):
            self.route(allowed, policy, mapped, kind)
            self.reject(self.head.replace(self.addr.encode(), name.encode()) + b"\r\n", 403)
            self.no_more()
            self.stop()

    def test_bad_method_or_reply(self):
        self.route(kind="socks5")
        cases = [b"\x04\x00\x00\x01", b"\x05\x00\x01\x01", b"\x05\x00\x00\x02",
                 b"\x05\x00\x00\x03\x00\x00\x00", b"\x05\x00\x00\x03\x03a\x00b\x01\x02",
                 b"\x05\x00\x00\x03\x05abc", self.BOUND[:-1]]
        cases += [bytes([5, rep]) + self.BOUND[2:] for rep in (*range(1, 10), 255)]
        methods = (b"\x04\x00", b"\x05\xff", b"\x05\x02", b"\x05\x01", b"\x05")
        for wire in [*methods, *cases]:
            client = self.client()
            client.sendall(self.head + b"\r\nsensitive")
            peer = self.upstream(self.HELLO) if wire in methods else self.negotiate()
            peer.sendall(wire)
            peer.shutdown(socket.SHUT_WR)
            reply = receive(client)
            self.assertTrue(reply.startswith(b"HTTP/1.1 502 "), (wire, reply))
            self.assertNotIn(b"sensitive", reply)
            self.assertEqual(receive(peer), b"")
        self.no_more()

    def test_failure_is_local_for_socks_client(self):
        self.route(kind="socks5h")
        client = self.client()
        port = self.target.getsockname()[1]
        client.sendall(self.HELLO + self.CONNECT + b"\x01\x7f\x00\x00\x01"
                       + port.to_bytes(2, "big") + b"early")
        self.assertEqual(receive(client, 2), b"\x05\x00")
        peer = self.negotiate()
        peer.sendall(b"\x05\x05\x00\x03\x09sensitive\x01\x02")
        self.assertEqual(receive(client, 10), b"\x05\x01\x00\x01" + bytes(6))
        self.assertEqual(receive(peer), b"")
        self.no_more()

    def test_timeout_and_stop(self):
        self.route(kind="socks5h")
        for cancel in (False, True):
            client = self.client()
            client.sendall(self.head + b"\r\npayload")
            peer = self.negotiate()
            peer.sendall(self.BOUND[:-1])
            if cancel:
                self.stop()
                self.assertEqual(receive(client), b"")
                # Shutdown can race the read of the partial SOCKS reply.
                # Check the first byte so a later reset cannot hide payload.
                try:
                    self.assertEqual(peer.recv(1), b"")
                except ConnectionResetError:
                    pass
            else:
                self.assertTrue(receive(client).startswith(b"HTTP/1.1 504 "))
                self.assertEqual(receive(peer), b"")
            self.no_more()


# Exercise the same wire, DNS, failure and relay contracts through mixed rows.
class MixedHttpOutlet(HttpOutlet):
    mixed_outlet = True


class MixedSocksOutlet(SocksOutlet):
    mixed_outlet = True


class MixedSelection(OutletFixture):
    def test_invalid_selection_before_bind(self):
        endpoint = "%s:%d" % self.proxy.getsockname()
        listener = "%s:%d" % self.listen
        row = f"outlet a mixed {endpoint}"
        conf = self.root / "invalid"
        for bad in (
            row, row + " ", row + "  http", row + " http socks5", row + " http ",
            row + " direct", row + " mixed", row + " https", row + " a", row + " HTTP",
            row + " socks5 user", row + " http\n" + row + " socks5",
            f"outlet a mixed {listener} http", f"outlet a mixed {self.addr} socks5",
            f"outlet - mixed {endpoint} socks5h", f"outlet b mixed {endpoint} http",
            "outlet a mixed 192.0.2.1:1 socks5", "outlet a mixed localhost:1 http",
            "outlet a mixed [::ffff:127.0.0.1]:1 socks5h", "outlet a mixed [::1]:0 http",
            row + " http\noutlet spare mixed [::1]:3 nested",
        ):
            with self.subTest(row=bad):
                conf.write_text(f"proxy 1\nlisten mixed {listener}\nallow {self.addr}\n{bad}\ndefault via a\n")
                run = subprocess.run([BINARY, "serve", conf], capture_output=True, timeout=3)
                self.assertEqual((run.returncode, run.stdout, run.stderr),
                                 (3, b"", b"invalid proxy configuration\n"))
        self.no_more()

    def test_frozen_candidate_never_probes_or_switches(self):
        # One listener, three distinct outlets. A different candidate leads
        # each group, with another live candidate available after it.
        endpoints = [self.proxy, self.spare, self.enterContext(listen())]
        targets = [self.target, self.enterContext(listen("127.0.0.2")), self.enterContext(listen("::1"))]
        members = ("http", "socks5", "socks5h")
        authorities = []
        rows = ["proxy 1", "listen mixed %s:%d" % self.listen]
        policy = ["wayvex 1 100 10"]
        for target in targets:
            host, port = target.getsockname()[:2]
            authorities.append(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
            rows.append(f"allow {authorities[-1]}")
        for i, (endpoint, member) in enumerate(zip(endpoints, members)):
            rows.append(f"outlet p{i} mixed 127.0.0.1:{endpoint.getsockname()[1]} {member}")
            policy.append(f"candidate p{i} route 100 up")
        policy.extend(["group a p0 p1", "group b p1 p2", "group c p2 p0",
                       "rule first ip 127.0.0.1 a", "rule second ip 127.0.0.2 b", "default c"])
        path = self.root / "policy"
        path.write_text("\n".join(policy))
        conf = self.root / "proxy.conf"
        conf.write_text("\n".join(rows + ["policy policy"]))
        self.launch(conf)
        path.write_text("invalid after startup")
        for i, authority in enumerate(authorities):
            with self.subTest(member=members[i]):
                client = self.client()
                request = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()
                client.sendall(request + b"held")
                self.assertEqual(select.select(endpoints + targets, [], [], 3)[0], [endpoints[i]])
                with endpoints[i].accept()[0] as peer:
                    peer.settimeout(3)
                    if members[i] == "http":
                        self.assertEqual(receive(peer, len(request)), request)
                        peer.sendall(b"HTTP/1.1 407 Auth\r\n\r\n")
                    else:
                        self.assertEqual(receive(peer, 3), b"\x05\x01\x00")
                        peer.sendall(b"\x05\xff")
                    self.assertTrue(receive(client).startswith(b"HTTP/1.1 502 "))
                    self.assertEqual(receive(peer), b"")
                self.assertFalse(select.select(endpoints + targets, [], [], 0.1)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
