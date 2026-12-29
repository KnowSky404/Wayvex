"""D3. Run the built CLI with owned, non-forwarding loopback peers only."""

import ipaddress
import select
import socket
import struct
import time
import unittest

from auth_loopback import AuthFixture, BOUND, CHALLENGE, password
from loopback import OK, authority, listen, receive
from matrix import BODY, RESPONSE, accepted, address, expect, request


def response(query, records=(), flags=0x8400):
    # Independent fixture vectors. Never use an address from a packet to dial.
    msg = query[:2] + struct.pack("!5H", flags, 1, len(records), 0, 0) + query[12:]
    for ip, ttl in records:
        data = ipaddress.ip_address(ip).packed
        kind = 1 if len(data) == 4 else 28
        msg += struct.pack("!HHHIH", 0xc00c, kind, 1, ttl, len(data)) + data
    return msg


class DnsFixture(AuthFixture):
    def bind_dns(self, host):
        self.tcp = self.enterContext(listen(host))
        self.udp = self.enterContext(socket.socket(self.tcp.family, socket.SOCK_DGRAM))
        self.udp.bind(self.tcp.getsockname())
        self.udp.settimeout(2)
        self.trace = self.root / "calls"

    def start_dns(self, ips, listener="mixed", outlet=None, inbound=None, outbound=None,
                  extra="", policy=None):
        self.dest = ("origin.test", self.target.getsockname()[1])
        self.kind = 28 if ":" in ips[0] else 1
        family = "AAAA" if self.kind == 28 else "A"
        grant = f"{authority(self.dest)} dns {family} {' '.join(ips)}" + extra
        conf = self.settings(listener, outlet, allowed=grant, inbound=inbound, outbound=outbound)
        lines = conf.read_text().splitlines()
        lines.insert(2, "resolver " + authority(self.tcp.getsockname()))
        if policy:
            (self.root / "p").write_text(policy)
            lines[-1] = "policy p"
        conf.write_text("\n".join(lines))
        self.launch(conf, trace=self.trace)
        self.quiet()

    def quiet(self, *more):
        watched = [self.tcp, self.udp, self.target, self.proxy, self.spare, *more]
        self.assertFalse(select.select(watched, [], [], 0.01)[0])

    def query(self, *waiting):
        data, peer = self.udp.recvfrom(513)
        self.assertEqual(peer[0], self.udp.getsockname()[0])
        self.assertEqual(data[2:], struct.pack("!5H", 0, 1, 0, 0, 0)
                         + b"\x06origin\x04test\0" + struct.pack("!HH", self.kind, 1))
        self.quiet(*waiting)
        return data, peer

    def answer(self, records, *waiting, flags=0x8400, tcp=False):
        query, peer = self.query(*waiting)
        if not tcp:
            self.udp.sendto(response(query, records, flags), peer)
            return
        self.udp.sendto(response(query, flags=0x8200), peer)
        with accepted(self.tcp) as sock:
            self.assertEqual(receive(sock, 2), struct.pack("!H", len(query)))
            second = receive(sock, len(query))
            self.assertNotEqual(second[:2], query[:2])
            self.assertEqual(second[2:], query[2:])
            self.quiet(*waiting)
            reply = response(second, records, flags)
            sock.sendall(struct.pack("!H", len(reply)) + reply)
            self.assertEqual(sock.recv(1), b"")

    def verify(self, queries, *endpoints, tcp=0):
        self.stop()
        self.quiet()
        lines = self.trace.read_text().splitlines()
        sockets = [line for line in lines if "socket(" in line]
        calls = [line for line in lines if "connect(" in line]
        self.assertEqual(sum("SOCK_DGRAM" in line for line in sockets), queries)
        self.assertEqual(len(sockets), 1 + queries + tcp + len(endpoints))
        expected = [self.tcp] * (queries + tcp) + list(endpoints)
        self.assertEqual(len(calls), len(expected))
        for endpoint in expected:
            host, port = endpoint.getsockname()[:2]
            match = next((line for line in calls if f'"{host}"' in line
                          and f"port=htons({port})" in line), None)
            self.assertIsNotNone(match)
            calls.remove(match)

    def connect(self, dest=None):
        client = self.client()
        client.sendall(request(dest or self.dest, True) + BODY)
        return client

    def socks(self, command=1):
        client = self.client()
        client.sendall(b"\x05\x01\x00")
        expect(client, b"\x05\x00")
        early = BODY if command == 1 else b""
        client.sendall(bytes([5, command, 0]) + address(*self.dest) + early)
        return client

    def tunnel(self, client, endpoint):
        with accepted(endpoint) as origin:
            expect(client, OK)
            expect(origin, BODY)
            origin.sendall(BODY)
            expect(client, BODY)
        client.close()


class Grants(DnsFixture):
    def setUp(self):
        super().setUp()
        self.bind_dns("::1")

    def test_bind_and_udp_associate_rejected_before_dns_or_dial(self):
        # Use the same granted name and port as CONNECT, with a cold cache.
        for listener in ("socks5", "socks5h", "mixed"):
            for outlet in (None, "socks5"):
                self.start_dns(["127.0.0.1"], listener, outlet)
                for command in (2, 3):
                    with self.subTest(listener=listener, outlet=outlet, command=command):
                        with self.socks(command) as client:
                            expect(client, b"\x05\x07\x00\x01" + bytes(6))
                self.verify(0)

    def test_order_hit_expiry_changed_address_and_zero_ttl(self):
        first, second = "127.0.0.1", "127.0.0.2"
        other = self.enterContext(socket.socket())
        other.bind((second, self.target.getsockname()[1]))
        other.listen()
        other.settimeout(2)
        self.start_dns([first, second])
        with self.client() as client:
            client.sendall(request(("ORIGIN.test", self.dest[1]), False) + BODY)
            self.answer([(second, 60), (first, 1)], client, other)
            with accepted(self.target) as origin:
                expect(origin, request(self.dest, False, absolute=False) + BODY)
                origin.sendall(RESPONSE)
                expect(client, RESPONSE)
        self.tunnel(self.connect(), self.target)
        time.sleep(1.05)
        client = self.connect()
        self.answer([(second, 0)], client, other)
        self.tunnel(client, other)
        client = self.connect()
        self.answer([(first, 60)], client, other)
        self.tunnel(client, self.target)
        self.verify(3, self.target, self.target, other, self.target)

    def test_policy_rejects_entire_grant_before_query(self):
        policy = ("wayvex 1 100 10\ncandidate a direct\ncandidate b reject\n"
                  "group yes a\ngroup no b\nrule block ip 127.0.0.2 no\ndefault yes")
        self.start_dns(["127.0.0.1", "127.0.0.2"], policy=policy)
        self.reject(request(self.dest, True), 403)
        self.assertEqual(receive(self.socks()), b"\x05\x02\x00\x01" + bytes(6))
        self.verify(0)

    def test_legacy_fixed_routes_and_pre_query_rejections(self):
        ip, port = self.target.getsockname()
        pin = ("pin.test", port)
        self.start_dns([ip], extra=f"\nallow {authority(pin)} {ip}\nallow {self.addr}")
        self.reject(request(pin, True), 403)
        self.reject(request(("unknown.test", port), True), 403)
        self.reject(request(self.dest, True).replace(b"Host: origin", b"Host: wrong"), 400)
        self.reject(request(self.dest, True, b"synthetic"), 400)
        # The incoming head fits. Canonical spacing and Connection make the
        # rendered origin head exceed the field limit before DNS.
        fields = b"X:a\r\n" * 63
        missing_length = request(self.dest, False).split(b"Content-Length")[0] + fields + b"\r\n"
        self.reject(missing_length, 400)
        self.reject(missing_length.replace(b"POST ", b"GET "), 431)
        self.tunnel(self.connect((ip, port)), self.target)
        with self.client() as client:
            client.sendall(b"\x05\x01\x00\x05\x01\x00" + address(*pin))
            expect(client, b"\x05\x00")
            with accepted(self.target) as origin:
                expect(client, b"\x05\x00\x00" + address(*origin.getpeername()))
        self.verify(0, self.target, self.target)

    def test_https_auth_and_authenticated_mixed_socks_route(self):
        self.start_dns(["127.0.0.1"], "https", "mixed socks5",
                       "auth basic local", "auth rfc1929 remote",
                       policy="wayvex 1 100 10\ncandidate up route 100 up\ngroup g up\ndefault g")
        for auth in (None, self.remote):
            with self.secure() as client:
                client.sendall(request(self.dest, True, auth))
                expect(client, CHALLENGE)
                self.quiet()
        with self.secure() as client:
            client.sendall(request(self.dest, False, self.local) + BODY)
            self.answer([("127.0.0.1", 60)])
            with accepted(self.proxy) as peer:
                expect(peer, b"\x05\x01\x02")
                peer.sendall(b"\x05\x02")
                expect(peer, password(self.remote))
                peer.sendall(b"\x01\x00")
                expect(peer, b"\x05\x01\x00" + address(*self.target.getsockname()))
                self.quiet(peer)
                peer.sendall(BOUND)
                expect(peer, request(self.dest, False, absolute=False) + BODY)
                peer.sendall(RESPONSE)
                expect(client, RESPONSE)
        with self.secure() as client:
            client.sendall(request(self.dest, True))
            expect(client, CHALLENGE)
        self.verify(1, self.proxy)

    def test_failures_never_cache_or_dial(self):
        ip = "127.0.0.1"
        self.start_dns([ip])
        for flags, records, status, rep in [
            (0x8400, [(ip, 60), ("127.0.0.2", 60)], 403, 2),
            (0x8403, [], 502, 4), (0x8400, [], 502, 4), (0x8402, [], 502, 1),
            (0x8400, [("::1", 60)], 502, 1),
        ]:
            with self.connect() as client:
                self.answer(records, client, flags=flags)
                self.assertTrue(receive(client).startswith(f"HTTP/1.1 {status} ".encode()))
            with self.socks() as client:
                self.answer(records, client, flags=flags)
                self.assertEqual(receive(client), bytes([5, rep, 0, 1]) + bytes(6))
        with self.connect() as client:
            self.query(client)
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 504 "))
        with self.socks() as client:
            self.query(client)
            self.assertEqual(receive(client), b"\x05\x04\x00\x01" + bytes(6))
        self.verify(12)

    def test_refusal_on_selected_ip_never_tries_the_next_one(self):
        refused = self.enterContext(socket.socket())
        refused.bind(("127.0.0.2", self.target.getsockname()[1]))
        self.start_dns(["127.0.0.2", "127.0.0.1"])
        with self.connect() as client:
            self.answer([("127.0.0.1", 60), ("127.0.0.2", 60)], client)
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 502 "))
        self.verify(1, refused)

    def test_per_port_isolation_and_no_global_query_lock(self):
        other = self.enterContext(listen())
        second = ("origin.test", other.getsockname()[1])
        self.start_dns(["127.0.0.1"], extra=f"\nallow {authority(second)} dns A 127.0.0.1")
        first = self.connect()
        q, source = self.query(first)
        client = self.connect(second)
        self.answer([("127.0.0.1", 60)], first, client, other)
        self.tunnel(client, other)
        self.udp.sendto(response(q, [("127.0.0.1", 60)]), source)
        self.tunnel(first, self.target)
        self.tunnel(self.connect(second), other)
        self.verify(2, other, self.target, other)

    def test_concurrent_miss_one_query(self):
        self.start_dns(["127.0.0.1"])
        clients = [self.connect() for _ in range(6)]
        self.answer([("127.0.0.1", 60)], *clients)
        for _ in clients:
            with accepted(self.target) as origin:
                expect(origin, BODY)
        for client in clients:
            expect(client, OK)
            client.close()
        self.verify(1, *([self.target] * len(clients)))

    def test_cancel_active_lookup_and_waiters(self):
        self.start_dns(["127.0.0.1"])
        clients = [self.connect() for _ in range(4)]
        _, source = self.query(*clients)
        self.verify(1)
        with socket.socket(self.udp.family, socket.SOCK_DGRAM) as check:
            check.bind(source)
        for client in clients:
            self.assertEqual(receive(client), b"")


class V6(DnsFixture):
    def test_socks5h_inbound_aaaa_tc_and_socks5_numeric_target(self):
        self.bind_dns("127.0.0.1")
        self.target = self.enterContext(listen("::1"))
        self.start_dns(["::1"], "socks5h", "socks5")
        with self.socks() as client:
            self.answer([("::1", 60)], client, tcp=True)
            with accepted(self.proxy) as peer:
                expect(peer, b"\x05\x01\x00")
                peer.sendall(b"\x05\x00")
                expect(peer, b"\x05\x01\x00" + address(*self.target.getsockname()[:2]))
                self.quiet(peer, client)
                peer.sendall(BOUND)
                expect(client, b"\x05\x00\x00" + address(*peer.getpeername()))
                expect(peer, BODY)
        self.verify(1, self.proxy, tcp=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
