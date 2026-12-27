"""Opt-in Linux acceptance using only owned loopback TCP peers and synthetic bytes."""

import concurrent.futures
import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()
OK = b"HTTP/1.1 200 Connection Established\r\n\r\n"


def listen():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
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


class Connect(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target = self.enterContext(listen())
        self.addr = "127.0.0.1:%d" % self.target.getsockname()[1]
        self.head = f"CONNECT {self.addr} HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
        with listen() as reserve:
            self.listen = reserve.getsockname()

    def start(self, action=None):
        selection = "default direct"
        if action:
            selection = "policy policy.wvx"
            (self.root / "policy.wvx").write_text(
                f"wayvex 1 100 10\ncandidate a {action}\ngroup g a\ndefault g\n"
            )
        conf = self.root / "proxy.conf"
        conf.write_text(
            f"proxy 1\nlisten http 127.0.0.1:{self.listen[1]}\nallow {self.addr}\n{selection}\n"
        )
        self.launch(conf)

    def launch(self, conf):
        self.process = subprocess.Popen(
            [BINARY, "serve", conf], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.addCleanup(self.stop)
        self.assertTrue(select.select([self.process.stderr], [], [], 5)[0])
        self.assertEqual(self.process.stderr.readline(), b"proxy ready\n")

    def stop(self):
        if self.process is None:
            return
        proc = self.process
        self.process = None
        try:
            proc.terminate()
            self.assertEqual(proc.wait(4), 0)
            self.assertEqual(proc.stderr.read(), b"")
            self.assertEqual(proc.stdout.read(), b"")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stderr.close()
            proc.stdout.close()

    def client(self):
        sock = self.enterContext(socket.socket())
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

    def test_framing_and_no_dial(self):
        self.start()
        for field in (b"Host: sensitive", b"Content-Length: 0", b"Transfer-Encoding: chunked",
                      b"Connection: Host", b"Expect: 100-continue", b"Upgrade: websocket",
                      b"Proxy-Authorization: sensitive", b" X: sensitive", b"X: a\x00b"):
            self.reject(self.head + field + b"\r\n\r\n", 400)
        self.reject(self.head.replace(b"\r\n", b"\n") + b"\n", 400)
        self.reject(self.head.split(b"Host:")[0] + b"\r\n", 400)
        self.reject(self.head.replace(b"CONNECT", b"GET") + b"\r\n", 405)
        self.reject(self.head.replace(self.addr.encode(), b"127.0.0.1:0") + b"\r\n", 400)
        self.reject(self.head.replace(self.addr.encode(), b"[::1]:8") + b"\r\n", 403)
        self.reject(self.head + b"X: z\r\n" * 64 + b"\r\n", 431)
        self.reject((self.head + b"X: ").ljust(16384, b"x"), 431)
        self.no_dial()

    def test_invalid_config_never_starts(self):
        config = self.root / "invalid"
        for line in ("listen mixed 127.0.0.1:1000", "listen http 0.0.0.0:1000",
                     "listen http 127.0.0.1:1000 sensitive", "listen socks5 [::1]:1000",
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
