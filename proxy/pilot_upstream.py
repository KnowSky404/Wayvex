"""Pilot 3. Only the owned TLS gateway may receive a numeric CONNECT."""

import os
import select
import socket
import ssl
import unittest

from auth_loopback import CHALLENGE, GATEWAY, basic, pair
from dns_loopback import response
from https_loopback import issue
from loopback import OK, authority, receive
from pilot_dns import NamedFixture


def policy(name="via", ip="via"):
    return ("wayvex 1 100 10\ncandidate gateway route 100 up\ncandidate bypass direct\n"
            "candidate block reject\ncandidate other route 100 up\n"
            "group via gateway\ngroup local bypass\ngroup denied block\ngroup wrong other\n"
            f"rule n host origin.test {name}\nrule ip ip 127.0.0.1 {ip}\ndefault denied\n")


class GatewayFixture(NamedFixture):
    def setUp(self):
        super().setUp()
        self.upstream = authority(self.proxy.getsockname())
        self.line = f"upstream https {self.upstream} proxy.test pin=proxy ca auth basic remote"
        self.direct = self.text
        self.text = self.via(self.text)
        self.policy.write_text(policy())

    def via(self, text):
        return ("pilot 3\n" + text.split("\n", 1)[1]).replace(
            "policy policy", self.line + "\npolicy policy")

    def gateway(self, credential=None):
        peer = self.upstream_tls()
        self.assertEqual(peer.version(), "TLSv1.3")
        self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
        expected = self.head + basic(credential or self.remote) + b"\r\n"
        # Do not render either credential in assertion diagnostics.
        self.assertTrue(receive(peer, len(expected)) == expected)
        self.assertFalse(peer.pending())
        self.quiet(peer)
        return peer

    def routed(self):
        client = self.request_name()
        self.answer([("127.0.0.1", 60)], client)
        return client


class Gateway(GatewayFixture):
    def test_named_numeric_connect_and_final_peer(self):
        self.launch_pilot()
        client = self.routed()
        gateway = self.gateway()
        # This fixture enforces its own destination. Never dial from wire bytes.
        with socket.create_connection(self.target.getsockname(), 3) as hop:
            with self.target.accept()[0] as origin:
                origin.settimeout(3)
                gateway.sendall(OK[:-1])
                self.quiet(client, gateway, origin)
                gateway.sendall(OK[-1:])
                self.assertEqual(receive(client, len(OK)), OK)
                hop.sendall(receive(gateway, 5))
                self.assertEqual(receive(origin, 5), b"first")
                origin.sendall(b"confirmed")
                gateway.sendall(receive(hop, 9))
                self.assertEqual(receive(client, 9), b"confirmed")
        self.verify(1, self.proxy)

    def test_numeric_gateway_no_resolver(self):
        self.text = self.via(self.numeric)
        self.launch_pilot()
        client = self.secure()
        client.sendall(self.head + basic(self.local) + b"X-Local: private\r\n\r\nheld")
        gateway = self.gateway()
        gateway.sendall(OK + b"reply")
        self.assertEqual(receive(client, len(OK) + 5), OK + b"reply")
        self.assertEqual(receive(gateway, 4), b"held")
        self.verify(0, self.proxy)

    def test_gateway_policy_on_both_keys_precedes_lookup(self):
        self.launch_pilot()
        self.denied(self.named, 407, basic(self.remote))
        self.denied(self.head, 403)
        for generation, (name, ip) in enumerate(
                (("via", "local"), ("local", "via"), ("local", "local"),
                 ("wrong", "via"), ("via", "wrong"), ("denied", "via")), 2):
            self.policy.write_text(policy(name, ip))
            self.reload(self.text, generation)
            self.denied(self.named, 403)
        self.verify(0)

    def test_changed_answer_denies_before_gateway(self):
        self.launch_pilot()
        client = self.request_name()
        self.answer([("127.0.0.2", 60)], client)
        self.failed(client, 403)
        self.verify(1)

    def test_bad_alpn_and_pin_get_no_credentials(self):
        self.launch_pilot()
        issue(self.root, "replacement", "proxy.test", self.issuer)
        for args in ({"alpn": None}, {"alpn": "h2"}, {"old": True}, {"cert": "replacement"}):
            client = self.request_name()
            self.answer([("127.0.0.1", 0)], client)
            try:
                peer = self.upstream_tls(**args)
                self.assertTrue(peer.recv(1) == b"")
            except (ssl.SSLError, ConnectionError):
                pass
            self.assertTrue(receive(client) == GATEWAY)
        self.verify(4, *([self.proxy] * 4))

    def test_name_and_chain_must_verify_even_when_the_pin_matches(self):
        original = self.text
        for before, after in (("proxy.test", "wrong.test"), ("proxy ca", "proxy other")):
            self.text = original.replace(before, after)
            self.launch_pilot()
            client = self.routed()
            try:
                peer = self.upstream_tls()
                self.assertTrue(peer.recv(1) == b"")
            except (ssl.SSLError, ConnectionError):
                pass
            self.assertTrue(receive(client) == GATEWAY)
            self.verify(1, self.proxy)

    def test_refusal_does_not_replay_or_release_early_bytes(self):
        self.launch_pilot()
        for reply in (CHALLENGE, b"HTTP/1.1 200 OK\r\nHost: unsafe\r\n\r\n",
                      b"HTTP/1.0 200 OK\r\n\r\n", OK[:-1]):
            client = self.request_name()
            self.answer([("127.0.0.1", 0)], client)
            peer = self.gateway()
            peer.sendall(reply)
            if reply == OK[:-1]:
                self.quiet(client, peer)
                peer.shutdown(socket.SHUT_WR)
            self.assertTrue(receive(client) == GATEWAY)
            try:
                self.assertTrue(peer.recv(1) == b"")
            except (ssl.SSLEOFError, ConnectionError):
                pass
        self.verify(4, *([self.proxy] * 4))

    def test_missing_gateway_never_dials_the_origin(self):
        self.launch_pilot()
        address = self.proxy.getsockname()
        client = self.request_name()
        wire, sender = self.query(client)
        self.proxy.close()
        self.udp.sendto(response(wire, [("127.0.0.1", 0)]), sender)
        self.assertTrue(receive(client) == GATEWAY)
        self.stop()
        calls = [line for line in self.trace.read_text().splitlines() if "connect(" in line]
        self.assertEqual(len(calls), 2)
        for peer in (self.tcp.getsockname(), address):
            self.assertTrue(any(f"htons({peer[1]})" in line for line in calls))
        self.no_dial()

    def test_reload_trust_and_credential_rotation(self):
        self.launch_pilot()
        client = self.routed()
        peer = self.gateway()
        peer.sendall(OK)
        self.assertEqual(receive(client, len(OK)), OK)
        self.assertEqual(receive(peer, 5), b"first")
        for bad in (self.direct, self.text.replace(self.upstream, authority(self.spare.getsockname())),
                    self.text.replace("proxy.test", "other.test"), self.text.replace("pin=proxy", "pin=listener"),
                    self.text.replace("proxy ca", "proxy other"), self.text.replace("basic remote", "basic local")):
            self.reload(bad, 1, False)
        for filename, alternate in (("ca", "other"), ("proxy", "listener")):
            path = self.root / filename
            saved = path.read_bytes()
            path.write_bytes((self.root / alternate).read_bytes())
            self.reload(self.text, 1, False)
            path.write_bytes(saved)
        peer.sendall(b"old")
        self.assertEqual(receive(client, 3), b"old")
        rotation = pair()
        with (self.root / "rotated").open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(rotation)
        updated = self.text.replace("basic remote", "basic rotated")
        self.reload(updated, 2)
        with self.assertRaises((ConnectionError, ssl.SSLEOFError)):
            peer.recv(1)
        client = self.routed()
        peer = self.gateway(rotation)
        self.policy.write_text(policy(ip="denied"))
        self.reload(updated, 3)  # cancel while waiting for the upstream CONNECT
        self.stats(pending=0, active=0, generation=3)
        with self.assertRaises((ConnectionError, ssl.SSLEOFError)):
            peer.recv(1)
        self.reload(self.direct, 3, False)
        self.denied(self.named, 403)
        self.verify(2, self.proxy, self.proxy)

    def test_upstream_setup_timeout_and_shutdown(self):
        self.launch_pilot()
        client = self.routed()
        peer = self.gateway()
        # Setup is bounded even after DNS, TLS and the CONNECT write.
        self.assertTrue(select.select([client], [], [], 7)[0])
        self.assertEqual(receive(client), b"HTTP/1.1 504 Gateway Timeout\r\n"
                         b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        self.stats(active=0, pending=0)
        client = self.request_name()
        waiting = self.gateway()
        self.verify(1, self.proxy, self.proxy)
        for stream in (peer, waiting, client):
            with self.assertRaises((ConnectionError, ssl.SSLEOFError)):
                stream.recv(1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
