"""D4. Independent Python peers for explicitly granted loopback DNS."""

import concurrent.futures
import contextlib
import itertools
import pathlib
import socket
import ssl
import struct
import time
import unittest
from collections import Counter

from auth_loopback import BOUND, password
from dns_loopback import DnsFixture, response
from loopback import OK, listen, receive
from matrix import (BACK, BODY, HTTP, INGRESS, RESPONSE, accepted, address,
                    close_write, expect, profiles, request)


OUTLETS = ("direct", "socks5", "mixed socks5")


class Matrix(DnsFixture):
    def sockets(self):
        count = 0
        for fd in pathlib.Path(f"/proc/{self.pid}/fd").iterdir():
            try:
                count += str(fd.readlink()).startswith("socket:")
            except FileNotFoundError:
                pass
        return count

    def disposed(self):
        until = time.monotonic() + 1
        while self.sockets() != self.baseline:
            self.assertLess(time.monotonic(), until, "session socket leak")
            time.sleep(0.005)

    def send(self, client, wire, dest, method, local):
        payload = b"" if method == "deny" else BODY
        if wire in HTTP:
            client.sendall(request(dest, method != "POST", local) + payload)
        else:
            client.sendall(b"\x05\x02\x00\x02")
            expect(client, b"\x05\x02" if local else b"\x05\x00")
            if local:
                client.sendall(password(local))
                expect(client, b"\x01\x00")
            client.sendall(b"\x05\x01\x00" + address(*dest) + payload)

    def deny(self, wire, local):
        with self.secure() if wire == "https" else self.client() as client:
            self.send(client, wire, ("unknown.test", self.dest[1]), "deny", local)
            expected = (b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        if wire in HTTP else b"\x05\x02\x00\x01" + bytes(6))
            self.assertTrue(receive(client) == expected)
        self.disposed()
        self.quiet()
        self.assertNotIn("connect(", self.trace.read_text())
        self.totals["denied"] += 1

    def udp_answer(self, client):
        query, source = self.query(client)
        if isinstance(client, ssl.SSLSocket):
            self.assertEqual(client.pending(), 0)
        self.assertEqual(self.sockets(), self.baseline + 2)
        reply = response(query, [(self.target.getsockname()[0], 60)])
        self.totals["question_bytes"] += len(query)
        self.totals["response_bytes"] += self.udp.sendto(reply, source)

    def upstream(self, stack, client, peer, remote):
        method = b"\x02" if remote else b"\x00"
        expect(peer, b"\x05\x01" + method)
        peer.sendall(b"\x05" + method)
        if remote:
            expect(peer, password(remote))
            peer.sendall(b"\x01\x00")
        target = self.target.getsockname()
        expect(peer, b"\x05\x01\x00" + address(*target[:2]))
        # Only the fixture's own socket determines the destination.
        link = stack.enter_context(socket.socket(self.target.family))
        link.settimeout(5)
        link.connect(target)
        origin = stack.enter_context(accepted(self.target))
        self.assertEqual(origin.getpeername(), link.getsockname())
        self.assertEqual(origin.getsockname(), target)
        peer.sendall(BOUND[:-1])
        if isinstance(client, ssl.SSLSocket):
            self.assertEqual(client.pending(), 0)
        self.quiet(client, peer)
        peer.sendall(BOUND[-1:])
        return link, origin

    def exchange(self, wire, outlet, method, local, remote, miss):
        endpoint = self.target if outlet == "direct" else self.proxy
        tunnel = method != "POST"
        with contextlib.ExitStack() as stack:
            client = stack.enter_context(self.secure() if wire == "https" else self.client())
            self.send(client, wire, self.dest, method, local)
            if miss:
                self.udp_answer(client)
            peer = stack.enter_context(accepted(endpoint))
            self.assertEqual(peer.getsockname(), endpoint.getsockname())
            self.assertEqual(self.sockets(), self.baseline + 2)
            head = b"" if tunnel else request(self.dest, False, absolute=False)
            reply = BACK if tunnel else RESPONSE
            if outlet == "direct":
                origin = peer
            else:
                link, origin = self.upstream(stack, client, peer, remote)
                link.sendall(expect(peer, head + BODY))
            expect(origin, head)
            sent = expect(origin, BODY)
            origin.sendall(reply)
            if outlet != "direct":
                peer.sendall(expect(link, reply))
            if tunnel:
                bound = b"\x05\x00\x00" + address(*peer.getpeername()[:2])
                expect(client, OK if wire in HTTP else bound)
            else:
                expect(client, RESPONSE[:-len(BACK)])
            received = expect(client, BACK)
            if tunnel:
                closed = self.worker.submit(close_write, client)
                self.assertTrue(peer.recv(1) == b"")
                close_write(peer)
                closed.result(timeout=6)
            else:
                self.assertTrue(client.recv(1) == peer.recv(1) == b"")
            self.totals.update(sent=len(sent), received=len(received))
        self.disposed()
        self.totals.update([method, outlet])

    def row(self, ingress, outlet, inbound, outbound):
        listener, wire = ingress.split()[0], ingress.split()[-1]
        modes = ("POST", "CONNECT") if wire in HTTP else ("SOCKS",)
        local = self.local if inbound else None
        remote = self.remote if outbound else None
        endpoint = self.target if outlet == "direct" else self.proxy
        self.start_dns([self.target.getsockname()[0]], listener,
                       None if outlet == "direct" else outlet, inbound, outbound)
        try:
            self.baseline = self.sockets()
            self.deny(wire, local)
            start = time.monotonic()
            queries = 0
            for cycle in ("first", "repeat"):
                for method in modes:
                    self.exchange(wire, outlet, method, local, remote,
                                  cycle == "first" and method == modes[0])
                    self.totals[cycle] += 1
                self.quiet()
                self.assertLess(time.monotonic() - start, 60)
                observed = self.trace.read_text().count("SOCK_DGRAM")
                self.totals[cycle + "_udp"] += observed - queries
                self.assertEqual(observed, 1)
                queries = observed
            self.verify(1, *([endpoint] * (2 * len(modes))))
            lines = self.trace.read_text().splitlines()
            clients = sum("accept4(" in s and " = -1 " not in s for s in lines)
            self.assertEqual(clients, 1 + 2 * len(modes))
            streams = sum("SOCK_STREAM" in s for s in lines)
            self.assertEqual(streams, clients)  # One listener plus one dial per success.
            calls = [line for line in lines if "connect(" in line]
            host, port = self.tcp.getsockname()[:2]
            dns_calls = sum(f'"{host}"' in line and f"port=htons({port})" in line
                            for line in calls)
            self.assertEqual(dns_calls, queries)
            self.totals.update(configs=1, clients=clients, dials=len(calls) - dns_calls,
                               dns_tcp=dns_calls - queries)
        finally:
            self.stop()

    def test_cross_product(self):
        self.worker = self.enterContext(concurrent.futures.ThreadPoolExecutor(1))
        self.totals = Counter()
        for host, resolver in [("127.0.0.1", "::1"), ("::1", "127.0.0.1")]:
            if host == "::1":
                self.target = self.enterContext(listen(host))
                self.proxy = self.enterContext(listen(host))
                with listen(host) as reserve:
                    self.listen = reserve.getsockname()
            self.bind_dns(resolver)
            for ingress, outlet in itertools.product(INGRESS, OUTLETS):
                clients = profiles(ingress.split()[0], "local")
                proxies = profiles(outlet.split()[-1], "remote")
                for inbound, outbound in itertools.product(clients, proxies):
                    with self.subTest(host=host, ingress=ingress, outlet=outlet,
                                      local=bool(inbound), remote=bool(outbound)):
                        self.row(ingress, outlet, inbound, outbound)
        print("D4 measured", dict(self.totals), flush=True)
        self.assertEqual(self.totals, {
            "configs": 90, "denied": 90, "clients": 350, "dials": 260,
            "first": 130, "repeat": 130, "first_udp": 90, "repeat_udp": 0, "dns_tcp": 0,
            "question_bytes": 2610, "response_bytes": 4590,
            "direct": 52, "socks5": 104, "mixed socks5": 104,
            "POST": 80, "CONNECT": 80, "SOCKS": 100,
            "sent": 200720, "received": 200720,
        })


class Boundaries(DnsFixture):
    def setUp(self):
        super().setUp()
        self.bind_dns("127.0.0.1")
        self.ip = self.target.getsockname()[0]

    def truncated(self, client):
        query, source = self.query(client)
        self.udp.sendto(response(query, flags=0x8200), source)
        stream = self.enterContext(accepted(self.tcp))
        self.assertEqual(stream.getsockname(), self.tcp.getsockname())
        self.assertEqual(stream.getpeername()[0], source[0])
        expect(stream, struct.pack("!H", len(query)))
        fresh = receive(stream, len(query))
        self.assertNotEqual(fresh[:2], query[:2])
        self.assertEqual(fresh[2:], query[2:])
        self.quiet(stream, client)
        return stream, response(fresh, [(self.ip, 60)])

    def test_wrong_source_and_invalid_tc_never_trigger_tcp(self):
        self.start_dns([self.ip])
        with socket.socket(type=socket.SOCK_DGRAM) as other:
            other.bind((self.ip, 0))
            for offset in (0, 3, 7, 13, -1):
                with self.connect() as client:
                    query, source = self.query(client)
                    tc = response(query, flags=0x8200)
                    other.sendto(tc, source)
                    other.sendto(response(query, [(self.ip, 60)]), source)
                    self.quiet(client)
                    bad = bytearray(tc)
                    bad[offset] ^= 1
                    self.udp.sendto(bad, source)
                    self.assertTrue(receive(client).startswith(b"HTTP/1.1 502 "))
        self.verify(5)

    def test_only_complete_tcp_frame_can_release_payload(self):
        self.start_dns([self.ip])
        client = self.connect()
        stream, reply = self.truncated(client)
        frame = struct.pack("!H", len(reply)) + reply
        for piece in (frame[:1], frame[1:17], frame[17:-1]):
            stream.sendall(piece)
            self.quiet(client, stream)
        stream.sendall(frame[-1:])
        self.assertEqual(stream.recv(1), b"")
        self.tunnel(client, self.target)
        self.verify(1, self.target, tcp=1)

    def test_tcp_stall_late_reply_and_no_cached_failure(self):
        self.start_dns([self.ip])
        with self.connect() as client:
            start = time.monotonic()
            stream, reply = self.truncated(client)
            stream.sendall(struct.pack("!H", len(reply)) + reply[:-1])
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 504 "))
            self.assertAlmostEqual(time.monotonic() - start, 1, delta=0.4)
            self.assertEqual(stream.recv(1), b"")
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                stream.sendall(reply[-1:])
        client = self.connect()
        self.answer([(self.ip, 60)], client)
        self.tunnel(client, self.target)
        self.verify(2, self.target, tcp=1)

    def test_expired_answer_does_not_mask_rebinding(self):
        self.start_dns([self.ip])
        client = self.connect()
        self.answer([(self.ip, 1)], client)
        self.tunnel(client, self.target)
        time.sleep(1.05)
        with self.connect() as client:
            self.answer([(self.ip, 60), ("127.0.0.2", 60)], client)
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 403 "))
        for ttl in (0x80000001, 0, 60):
            client = self.connect()
            self.answer([(self.ip, ttl)], client)
            self.tunnel(client, self.target)
        self.verify(5, *([self.target] * 4))

    def test_rfc1929_rejection_before_dns(self):
        self.start_dns([self.ip], listener="socks5", inbound="auth rfc1929 local")
        with self.client() as client:
            client.sendall(b"\x05\x01\x00")
            expect(client, b"\x05\xff")
        with self.client() as client:
            client.sendall(b"\x05\x02\x00\x02")
            expect(client, b"\x05\x02")
            client.sendall(password(self.remote) + b"\x05\x01\x00" + address(*self.dest))
            expect(client, b"\x01\x01")
        self.verify(0)

    def test_setup_cutoff_and_idle_after_dns(self):
        self.start_dns([self.ip])
        with self.connect() as active:
            self.answer([(self.ip, 0)], active)
            with accepted(self.target) as origin:
                expect(active, OK)
                expect(origin, BODY)
                idle = time.monotonic()
                with self.client() as slow:
                    head = request(self.dest, True)
                    start = time.monotonic()
                    slow.sendall(head[:-1])
                    time.sleep(4.35)
                    self.quiet()
                    slow.sendall(head[-1:])
                    self.query(slow)
                    self.assertTrue(receive(slow).startswith(b"HTTP/1.1 504 "))
                    self.assertAlmostEqual(time.monotonic() - start, 5, delta=0.25)
                active.settimeout(30)
                self.assertEqual(active.recv(1), b"")
                self.assertAlmostEqual(time.monotonic() - idle, 30, delta=1)
                self.assertEqual(origin.recv(1), b"")
        self.verify(2, self.target)

    def test_drain_and_port_reuse(self):
        self.start_dns([self.ip])
        with self.connect() as active:
            self.answer([(self.ip, 0)], active)
            with accepted(self.target) as origin:
                expect(active, OK)
                expect(origin, BODY)
                with self.connect() as waiting:
                    self.query(waiting)

                    def during_drain():
                        waiting.settimeout(1)
                        self.assertEqual(receive(waiting), b"")
                        active.sendall(BODY)
                        expect(origin, BODY)

                    before = time.monotonic()
                    with concurrent.futures.ThreadPoolExecutor(1) as pool:
                        check = pool.submit(during_drain)
                        self.stop()
                        check.result(timeout=3)
                    self.assertAlmostEqual(time.monotonic() - before, 2, delta=0.6)
                    self.assertEqual(active.recv(1), b"")
                    self.assertEqual(origin.recv(1), b"")
        self.verify(2, self.target)
        with socket.socket() as rebound:
            rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rebound.bind(self.listen)
            rebound.listen()


if __name__ == "__main__":
    unittest.main(verbosity=2)
