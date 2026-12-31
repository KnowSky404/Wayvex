"""Pilot 4. Real clients and an authenticated, single-site loopback gateway."""

import select
import socket
import ssl
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import Mock, patch

from auth_loopback import basic, password
from https_loopback import issue
from loopback import OK, authority, receive
from matrix import address
from pilot_clients import BODY, ClientFixture
from pilot_socks import AUTH_OK, CONNECT, HELLO, METHOD

ALLOW = ("wayvex 1 100 10\ncandidate gateway route 100 up\ncandidate block reject\n"
         "group yes gateway\ngroup no block\nrule site host origin.test yes\ndefault no\n")


def relay(peer, origin, *, failed_handshake):
    """One worker owns the TLS stream for the lifetime of a single tunnel."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        ready = [peer] if peer.pending() else select.select([peer, origin], [], [], 1)[0]
        for source in ready:
            try:
                block = source.recv(16384)
            except (ConnectionResetError, BrokenPipeError) as error:
                # A client may already have closed the outer TLS stream.
                # Only defer a gateway read error at confirmed origin EOF.
                # The caller still has to verify inner TLS and the result.
                if source is peer and not failed_handshake and not origin.recv(1):
                    return error
                raise
            if not block:
                # In the negative CA case the origin has sent a fatal TLS
                # alert. The client can abort first, so there is no clean
                # TLS shutdown to negotiate on the frontend or gateway.
                if source is peer or failed_handshake:
                    return
                # Send close_notify without waiting for the other side to close.
                peer.setblocking(False)
                try:
                    raw = peer.unwrap()
                except (ssl.SSLWantReadError, ssl.SSLEOFError):
                    # The origin has finished and all writes completed.
                    # A client can already have closed this last TLS hop.
                    pass
                except (ConnectionResetError, BrokenPipeError) as error:
                    # Only the final outer shutdown, after origin EOF.
                    return error
                else:
                    raw.close()
                return
            (origin if source is peer else peer).sendall(block)
    raise AssertionError("fixture tunnel timed out")


class RelayClose(unittest.TestCase):
    def test_reset_is_deferred_only_at_final_outer_shutdown(self):
        peer, origin = Mock(), Mock()
        peer.pending.return_value = 0
        origin.recv.return_value = b""
        with patch.object(select, "select", return_value=([origin], [], [])):
            for error in (ConnectionResetError(), BrokenPipeError()):
                peer.unwrap.side_effect = error
                self.assertIs(relay(peer, origin, failed_handshake=False), error)
            for error in (TimeoutError, ssl.SSLError):
                peer.unwrap.side_effect = error
                with self.assertRaises(error):
                    relay(peer, origin, failed_handshake=False)
            peer.unwrap.side_effect = None
            peer.unwrap.return_value.close.side_effect = ConnectionResetError
            with self.assertRaises(ConnectionResetError):
                relay(peer, origin, failed_handshake=False)

    def test_only_gateway_read_at_origin_eof_can_be_deferred(self):
        for kind in (ConnectionResetError, BrokenPipeError):
            with self.subTest(kind=kind):
                peer, origin = Mock(), Mock()
                peer.pending.return_value = 1
                closed = kind()
                peer.recv.side_effect = closed
                origin.recv.return_value = b""
                with self.assertRaises(kind):
                    relay(peer, origin, failed_handshake=True)
                origin.recv.assert_not_called()
                self.assertIs(relay(peer, origin, failed_handshake=False), closed)
                origin.recv.assert_called_once_with(1)
                origin.recv.return_value = b"x"
                with self.assertRaises(kind):
                    relay(peer, origin, failed_handshake=False)
                origin.recv.side_effect = TimeoutError
                with self.assertRaises(TimeoutError):
                    relay(peer, origin, failed_handshake=False)
        for kind in (TimeoutError, ssl.SSLError):
            peer, origin = Mock(), Mock()
            peer.pending.return_value = 1
            peer.recv.side_effect = kind
            with self.assertRaises(kind):
                relay(peer, origin, failed_handshake=False)
            origin.recv.assert_not_called()

    def test_origin_read_and_both_writes_are_strict(self):
        for kind in (ConnectionResetError, BrokenPipeError):
            with self.subTest(kind=kind):
                peer, origin = Mock(), Mock()
                peer.pending.return_value = 0
                with patch.object(select, "select", return_value=([origin], [], [])):
                    origin.recv.side_effect = kind
                    with self.assertRaises(kind):
                        relay(peer, origin, failed_handshake=False)
                    origin.recv.side_effect = None
                    origin.recv.return_value = b"reply"
                    peer.sendall.side_effect = kind
                    with self.assertRaises(kind):
                        relay(peer, origin, failed_handshake=False)
                peer.pending.return_value = 1
                peer.recv.return_value = b"request"
                origin.sendall.side_effect = kind
                with self.assertRaises(kind):
                    relay(peer, origin, failed_handshake=False)


class SiteFixture(ClientFixture):
    def setUp(self):
        super().setUp()
        self.host = "origin.test"
        self.dest = (self.host, 443)
        self.allow = ALLOW
        self.policy.write_text(self.allow)
        # The listener, gateway and origin each have a different trust root.
        issue(self.root, "gateway", "gateway.test", self.other)
        self.gateway_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.gateway_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.gateway_tls.num_tickets = 0
        self.gateway_tls.load_cert_chain(self.root / "gateway.pem")
        self.gateway_tls.set_alpn_protocols(["http/1.1"])
        self.workers = self.enterContext(ThreadPoolExecutor(max_workers=1))

    def quiet(self, *extra):
        super().quiet(self.proxy, *extra)

    def forward_site(self, failed_handshake=False):
        expected = (b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n"
                    + basic(self.remote) + b"\r\n")
        with self.proxy.accept()[0] as raw:
            raw.settimeout(5)
            with self.gateway_tls.wrap_socket(raw, server_side=True) as peer:
                self.assertEqual(peer.version(), "TLSv1.3")
                self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
                self.assertTrue(receive(peer, len(expected)) == expected, "unexpected CONNECT")
                self.assertFalse(peer.pending())
                self.quiet(peer)
                # The accepted bytes never supply an address or port.
                endpoint = self.target.getsockname()
                self.assertEqual(endpoint[0], "127.0.0.1")
                with socket.socket() as origin:
                    origin.settimeout(5)
                    origin.connect(endpoint)
                    peer.sendall(OK)
                    return relay(peer, origin, failed_handshake=failed_handshake)

    @contextmanager
    def tunnel(self, *, failed_handshake=False, check_success=False):
        gateway = self.workers.submit(self.forward_site, failed_handshake)
        try:
            yield
        finally:
            shutdown = gateway.result(timeout=12)
        # Reached only after the body verified the inner close. Opt in
        # exclusively where the caller also requires successful client exit
        # and verifies its result (one task can span several tunnels).
        if shutdown is not None and not (
                check_success and not failed_handshake
                and isinstance(shutdown, (BrokenPipeError, ConnectionResetError))):
            raise shutdown

    def launch_site(self, socks):
        self.is_socks = socks
        listener = (f"listen socks5 {authority(self.listen)} auth rfc1929 local" if socks
                    else self.text.splitlines()[1])
        self.text = (f"pilot 4\n{listener}\nupstream https loopback {authority(self.gateway_addr)} "
                     "gateway.test pin=gateway other auth basic remote\n"
                     "site origin.test:443\npolicy policy\n")
        self.rejected(7)
        self.launch_pilot()

    def allowed(self, tool, query=False):
        self.assertFalse(query)
        with self.tunnel(check_success=True):
            super().allowed(tool)

    def verify_gateway_only(self, attempts):
        self.stop()
        self.check_dials(self.trace, [self.gateway_addr] * attempts)
        self.assertFalse("SOCK_DGRAM" in self.trace.read_text())
        self.quiet()


class SiteClients(SiteFixture):
    def test_late_gateway_close_needs_a_verified_client(self):
        self.launch_site(False)
        forward = self.forward_site

        def late_close(failed_handshake, kind=ConnectionResetError):
            forward(failed_handshake)
            return kind()

        with patch.object(self, "forward_site", side_effect=lambda failed: late_close(failed, BrokenPipeError)):
            self.allowed("curl")
        with patch.object(self, "forward_site", side_effect=late_close):
            self.allowed("curl")
            run = self.client_run
            for override, damaged, message in (
                    (0, BODY[:-1], "download digest mismatch"),
                    (0, b"x" + BODY[1:], "download digest mismatch"),
                    (56, BODY, "56 != 0")):
                def corrupt(tool):
                    code, data = run(tool)
                    self.assertEqual(code, 0)
                    self.assertTrue(data == BODY)
                    return override, damaged

                with patch.object(self, "client_run", side_effect=corrupt):
                    with self.assertRaisesRegex(AssertionError, message):
                        self.allowed("curl")
            self.expected = b"wrong ref"
            with self.assertRaisesRegex(AssertionError, "Git ref mismatch"):
                self.allowed("git")
        for kind in (ConnectionResetError, BrokenPipeError):
            with patch.object(self, "forward_site", return_value=kind()):
                with self.assertRaises(kind), self.tunnel():
                    pass
                with self.assertRaises(kind), self.tunnel(failed_handshake=True, check_success=True):
                    pass
        self.verify_gateway_only(6)
        self.assertEqual(self.arrivals, 6)

    def test_client_observes_origin_close_notify(self):
        self.launch_site(True)

        def read_file():
            trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            trust.load_verify_locations(self.origin_ca)
            with socket.socket() as client:
                client.settimeout(5)
                client.connect(self.listen)
                client.sendall(HELLO + password(self.local) + CONNECT + address(*self.dest))
                self.assertTrue(receive(client, 4) == METHOD + AUTH_OK)
                reply = receive(client, 10)
                self.assertTrue(len(reply) == 10 and reply.startswith(b"\x05\0\0\x01"))
                with trust.wrap_socket(client, server_hostname=self.host,
                                       suppress_ragged_eofs=False) as tls:
                    tls.sendall(b"GET /file HTTP/1.1\r\nHost: origin.test\r\n\r\n")
                    # Wait for the origin's TLS close before sending ours.
                    self.assertTrue(receive(tls).partition(b"\r\n\r\n")[2] == BODY)
                    tls.unwrap().close()

        with self.tunnel():
            client = self.pool.submit(read_file)
            self.origin("curl", client)
            client.result(timeout=8)
        self.verify_gateway_only(1)

    def test_https(self):
        self.launch_site(False)
        self.check_recovery(False, query=False)
        self.verify_gateway_only(4)
        self.assertEqual(self.arrivals, 4)

    def test_socks5h(self):
        self.launch_site(True)
        self.check_recovery(True, query=False)
        self.verify_gateway_only(4)
        self.assertEqual(self.arrivals, 4)

    def test_untrusted_listener(self):
        self.launch_site(False)
        self.proxy_ca = self.origin_ca
        self.rejected(60)
        self.verify_gateway_only(0)

    def bad_origin(self, socks):
        self.launch_site(socks)
        self.origin_ca = self.proxy_ca
        for tool in ("curl", "git"):
            with self.tunnel(failed_handshake=True):
                process = self.pool.submit(self.client_run, tool)
                with self.target.accept()[0] as raw:
                    raw.settimeout(5)
                    with self.assertRaises(ssl.SSLError) as failed:
                        with self.context.wrap_socket(raw, server_side=True):
                            self.fail("unexpected origin trust")
                    self.assertEqual(failed.exception.reason, "TLSV1_ALERT_UNKNOWN_CA")
                code, data = process.result(timeout=12)
                self.assertIn(code, (35, 60) if tool == "curl" else (128,))
                self.assertFalse(bool(data))
        self.verify_gateway_only(2)

    def test_untrusted_origin_https(self):
        self.bad_origin(False)

    def test_untrusted_origin_socks5h(self):
        self.bad_origin(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
