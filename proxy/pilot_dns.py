"""Pilot 2. Synthetic names, authenticated TLS and a non-forwarding loopback resolver."""

import ssl
import struct
import time
import unittest

from auth_loopback import basic
from dns_loopback import DnsFixture, response
from loopback import OK, authority, receive
from pilot_loopback import PilotFixture


class NamedFixture(PilotFixture):
    bind_dns = DnsFixture.bind_dns
    answer = DnsFixture.answer
    verify = DnsFixture.verify
    quiet = DnsFixture.quiet

    def setUp(self):
        super().setUp()
        self.bind_dns("127.0.0.1")
        self.resolver = authority(self.tcp.getsockname())
        self.numeric = self.text
        self.text = self.text.replace("pilot 1", "pilot 2").replace(
            "policy policy", f"dns Origin.TEST {self.resolver}\npolicy policy")
        self.dest = ("origin.test", self.target.getsockname()[1])
        self.named = self.head.replace(b"127.0.0.1", b"origin.test")

    def query(self, *waiting):
        wire, peer = self.udp.recvfrom(513)
        self.assertEqual(peer[0], "127.0.0.1")
        self.assertEqual(wire[2:], struct.pack("!5H", 0x100, 1, 0, 0, 0)
                         + b"\x06origin\x04test\0" + struct.pack("!HH", 1, 1))
        self.quiet(*waiting)
        return wire, peer

    def request_name(self):
        client = self.secure()
        client.sendall(self.named.replace(b"origin", b"ORIGIN", 1)
                       + basic(self.local) + b"\r\nfirst")
        return client

    def connected(self, client):
        self.assertEqual(receive(client, len(OK)), OK)
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(3)
        self.assertEqual(receive(peer, 5), b"first")
        peer.sendall(b"reply")
        self.assertEqual(receive(client, 5), b"reply")
        return peer

    def failed(self, client, code):
        self.assertTrue(receive(client).startswith(f"HTTP/1.1 {code} ".encode()))
        self.quiet()


class Named(NamedFixture):
    def test_denied_before_lookup_even_when_warm(self):
        self.launch_pilot()
        client = self.request_name()
        self.answer([("127.0.0.1", 60)], client)
        self.connected(client)
        self.denied(self.named, 407, basic(self.remote))
        self.denied(self.head, 403)
        self.denied(self.named.replace(b"origin", b"other"), 403)
        self.denied(self.named.replace(b"origin", b"other", 1), 400)
        self.denied(self.named.replace(b"origin.test", b"x.local"), 400)
        self.denied(self.named.replace(b"origin.test", b"origin.test."), 400)
        self.denied(self.named.replace(str(self.dest[1]).encode(), b"1"), 403)
        self.verify(1, self.target)

    def test_tcp_truncation_and_single_flight(self):
        self.launch_pilot()
        clients = [self.request_name() for _ in range(3)]
        self.stats(pending=3)
        self.answer([("127.0.0.1", 60)], *clients, tcp=True, flags=0x8180)
        for client in clients:
            self.assertEqual(receive(client, len(OK)), OK)
        for _ in clients:
            with self.target.accept()[0] as peer:
                peer.settimeout(2)
                self.assertEqual(receive(peer, 5), b"first")
        self.connected(self.request_name())
        self.verify(1, *([self.target] * 4), tcp=1)

    def test_expiry_and_rebinding_never_fall_back(self):
        self.launch_pilot()
        for ttl in (0, 0x80000000, 1):
            client = self.request_name()
            self.answer([("127.0.0.1", ttl)], client)
            self.connected(client)
        time.sleep(1.1)
        for answers, status in (([("127.0.0.2", 60)], 403),
                                ([("127.0.0.1", 60), ("10.0.0.1", 60)], 403),
                                ([("127.0.0.1", 60)] * 2, 502), ([], 502)):
            client = self.request_name()
            self.answer(answers, client)
            self.failed(client, status)
        client = self.request_name()
        self.query(client)
        self.failed(client, 504)
        self.verify(8, *([self.target] * 3))

    def test_malformed_and_mismatched_answers(self):
        self.launch_pilot()
        for transform in (lambda r: r[:-1], lambda r: r.replace(b"origin", b"otherx"),
                          lambda r: r[:10] + b"\0\x01" + r[12:],
                          lambda r: r[:-14] + b"\0\x05" + r[-12:]):
            client = self.request_name()
            query, peer = self.query(client)
            self.udp.sendto(transform(response(query, [("127.0.0.1", 60)])), peer)
            self.failed(client, 502)
        self.verify(4)

    def test_rotation_drops_cache_and_cancels_queries(self):
        self.launch_pilot()
        first = self.request_name()
        self.answer([("127.0.0.1", 60)], first)
        peer = self.connected(first)
        self.reload(self.text, 2)
        self.assertEqual(peer.recv(1), b"")
        waiting = self.request_name()
        query, sender = self.query(waiting)
        self.policy.write_text("wayvex 1 100 10\ncandidate d direct\ncandidate b reject\n"
                               "group yes d\ngroup no b\nrule deny ip 127.0.0.1 no\ndefault yes\n")
        self.reload(self.text, 3)
        self.stats(pending=0, active=0)
        self.udp.sendto(response(query, [("127.0.0.1", 60)]), sender)
        with self.assertRaises((ConnectionError, ssl.SSLEOFError)):
            waiting.recv(1)
        for changed in (self.numeric, self.text.replace("Origin", "Other"),
                        self.text.replace(self.resolver, authority(self.spare.getsockname())),
                        self.text.replace(self.addr, authority(self.spare.getsockname()))):
            self.reload(changed, 3, False)
        self.denied(self.named, 403)
        self.policy.write_text("wayvex 1 100 10\ncandidate d direct\ncandidate b reject\n"
                               "group yes d\ngroup no b\nrule deny host origin.test no\ndefault yes\n")
        self.reload(self.text, 4)
        self.denied(self.named, 403)
        self.verify(2, self.target)


if __name__ == "__main__":
    unittest.main(verbosity=2)
