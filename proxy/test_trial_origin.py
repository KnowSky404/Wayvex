"""Origin exchanges use synthetic content and only unprivileged owned loopback."""

from contextlib import contextmanager, suppress
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import Mock, patch

from prepare_client import SetupError
from trial_gate import Window
import trial_origin as origin
from trial_material import fixture
from vps import tls_context

IP = "127.0.0.1"


def context(pem):
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    client.set_alpn_protocols(["http/1.1"])
    client.load_verify_locations(cadata=pem.decode("ascii"))
    return client


class Cutoff(unittest.TestCase):
    def test_queue_inspection_counts_against_every_write_budget(self):
        for clock in ("utc", "boot", "phase"):
            with (self.subTest(clock=clock), patch("time.time", return_value=100) as utc,
                  patch("trial_gate._elapsed", return_value=100) as boot,
                  patch("time.monotonic", return_value=100) as phase):
                window = Window(100, 102)
                counts = origin.Counts(tcp=1)
                request = origin.exact_request(IP, 18443)
                conn = Mock()
                conn.version.return_value = "TLSv1.3"
                conn.selected_alpn_protocol.return_value = "http/1.1"
                conn.recv.side_effect = [request, ssl.SSLWantReadError()]
                conn.send.return_value = 65536

                def pause():
                    if counts.requests:
                        {"utc": utc, "boot": boot, "phase": phase}[clock].return_value = 112
                    raise BlockingIOError

                listener = Mock()
                listener.accept.side_effect = pause
                expected = "origin-timeout" if clock == "phase" else "window"
                with self.assertRaisesRegex(SetupError, expected):
                    origin._exchange(listener, counts, window, conn, request, b"x" * 65536)
                self.assertEqual(counts, origin.Counts(1, 1, 1, 0))
                self.assertEqual(conn.send.call_count, 0)


class Exchange(unittest.TestCase):
    def setUp(self):
        self.material, key = fixture()
        self.server = tls_context(self.material, key)
        self.client = context(self.material.leaf_pem)

    @contextmanager
    def running(self, *, period=4):
        self.counts = origin.Counts()
        self.errors = []
        self.done = threading.Event()

        def worker():
            try:
                with listener:
                    window = Window(time.time() - 1, time.time() + period)
                    origin.serve(listener, self.server, self.material, window, self.counts)
            except (SetupError, OSError) as error:
                self.errors.append(error)
            finally:
                self.done.set()

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with listener:
            listener.bind((IP, 0))
            self.address = listener.getsockname()
            listener.listen(2)
            self.authority = f"{IP}:{self.address[1]}".encode()
            self.request = (b"GET /wayvex-check.txt HTTP/1.1\r\nHost: " + self.authority
                            + b"\r\nConnection: close\r\n\r\n")
            thread = threading.Thread(target=worker)
            thread.start()
            try:
                yield
            finally:
                thread.join(period + 1)
                self.assertFalse(thread.is_alive())

    def failed(self, tcp, tls, requests, writes):
        self.assertTrue(self.done.wait(2))
        self.assertEqual(len(self.errors), 1)
        self.assertEqual(self.counts, origin.Counts(tcp, tls, requests, writes))

    @contextmanager
    def connect(self):
        with socket.create_connection(self.address, timeout=2) as source:
            with self.client.wrap_socket(source, server_hostname=IP, suppress_ragged_eofs=False) as secured:
                yield secured

    def download(self, *, fragmented=False):
        with self.connect() as client:
            if fragmented:
                for byte in self.request:
                    client.sendall(bytes([byte]))
            else:
                client.sendall(self.request)
            response = bytearray()
            while part := client.recv(8192):
                response.extend(part)
                self.assertLess(len(response), 66000)
            client.unwrap()
        header, delimiter, body = response.partition(b"\r\n\r\n")
        self.assertEqual(delimiter, b"\r\n\r\n")
        self.assertEqual(header.split(b"\r\n"), [b"HTTP/1.1 200 OK", b"Content-Length: 65536",
                                                 b"Content-Type: text/plain", b"Cache-Control: no-store",
                                                 b"Connection: close"])
        self.assertTrue(body == self.material.body)

    def test_numeric_authority_omits_only_the_default_port(self):
        self.assertEqual(origin.exact_request("10.0.0.2", 443),
                         b"GET /wayvex-check.txt HTTP/1.1\r\nHost: 10.0.0.2\r\nConnection: close\r\n\r\n")
        self.assertIn(b"Host: 127.0.0.1:4430\r\n", origin.exact_request(IP, 4430))

    def test_two_then_stop_and_clean_repeat(self):
        for _ in range(2):
            with self.running():
                self.download(fragmented=True)
                self.download()
                self.assertTrue(self.done.wait(1))
            self.assertEqual(self.errors, [])
            self.assertEqual(self.counts, origin.Counts(2, 2, 2, 2))

    def test_wrong_source_before_tls(self):
        with self.running(), socket.socket() as peer:
            peer.settimeout(2)
            peer.bind(("127.0.0.2", 0))
            peer.connect(self.address)
            self.failed(1, 0, 0, 0)

    def test_parallel_arrival_aborts(self):
        with self.running(), socket.create_connection(self.address, 2), socket.create_connection(self.address, 2):
            self.failed(2, 0, 0, 0)

    def test_wrong_protocol_or_trust(self):
        for mode in ("clear", "untrusted", "sni", "http2"):
            with self.running(), socket.create_connection(self.address, 2) as raw:
                if mode == "clear":
                    raw.sendall(self.request)
                elif mode == "sni":
                    with self.assertRaises(ssl.SSLError):
                        self.client.wrap_socket(raw, server_hostname="other.test")
                elif mode == "untrusted":
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_socket(raw, server_hostname=IP)
                else:
                    client = context(self.material.leaf_pem)
                    client.set_alpn_protocols(["h2"])
                    with client.wrap_socket(raw, server_hostname=IP):
                        pass
                self.failed(1, int(mode == "http2"), 0, 0)

    def test_unexpected_request_never_receives_a_file(self):
        for before, after in (
            (b"GET", b"POST"), (b"GET", b"HEAD"), (b"GET", b"CONNECT"),
            (b"/wayvex-check.txt", b"/"), (b".txt", b".txt?query"), (b"HTTP/1.1", b"HTTP/1.0"),
            (b"Host: ", b"Host: example.test\r\nHost: "), (b"Host: ", b"Host: wrong-"),
            (b"Host: ", b"Authorization: Basic abc\r\nHost: "),
            (b"Host: ", b"Proxy-Authorization: Basic abc\r\nHost: "),
            (b"Host: ", b"Cookie: a=b\r\nHost: "), (b"Host: ", b"Content-Length: 1\r\nHost: "),
            (b"Host: ", b"Transfer-Encoding: chunked\r\nHost: "),
            (b"Connection: close", b"Connection: keep-alive"),
            (b"\r\n\r\n", b"\r\n\r\nx"), (b"GET", b"x" * 8192), (b"\r\n", b"\n"),
        ):
            with self.running(), self.connect() as client:
                client.sendall(self.request.replace(before, after))
                with suppress(OSError):
                    self.assertFalse(client.recv(1))
                self.failed(1, 1, 0, 0)
        with self.running(), self.connect() as client:
            client.sendall(self.request.replace(self.authority, IP.encode()))
            self.failed(1, 1, 0, 0)

    def test_next_queued_during_close_is_processed_only_after_shutdown(self):
        with self.running(), self.connect() as first:
            first.sendall(self.request)
            while first.recv(16384):
                pass
            # Let TCP queue the second connection before the first client's
            # TLS close_notify. No second TLS handshake can run yet.
            with socket.create_connection(self.address, 2) as second:
                self.assertFalse(self.done.wait(.05))
                self.assertEqual(self.counts, origin.Counts(1, 1, 1, 1))
                first.unwrap()
                with self.client.wrap_socket(second, server_hostname=IP) as client:
                    client.sendall(self.request)
                    while client.recv(16384):
                        pass
                    client.unwrap()
        self.assertEqual(self.errors, [])
        self.assertEqual(self.counts, origin.Counts(2, 2, 2, 2))

    def test_no_third_attempt_after_error(self):
        with self.running():
            self.download()
            with self.connect() as client:
                client.sendall(b"bad")
                self.failed(2, 2, 1, 1)

    def test_deadlines_do_not_need_more_input(self):
        with self.running(period=0.1):
            self.failed(0, 0, 0, 0)
        with patch.object(origin, "HANDSHAKE", .1), self.running(), socket.create_connection(self.address, 2):
            self.failed(1, 0, 0, 0)
        with patch.object(origin, "REQUEST", .1), self.running(), self.connect() as client:
            client.sendall(self.request[:-1])
            self.failed(1, 1, 0, 0)
        with patch.object(origin, "WRITE", 0), self.running(), self.connect() as client:
            client.sendall(self.request)
            self.failed(1, 1, 1, 0)
        with patch.object(origin, "CLOSE", .1), self.running(), self.connect() as client:
            client.sendall(self.request)
            self.failed(1, 1, 1, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
