"""BAP4. Independent Python wire peers, owned numeric loopback sockets only."""

import concurrent.futures
import contextlib
import ipaddress
import itertools
import pathlib
import select
import socket
import ssl
import subprocess
import time
import unittest

from auth_loopback import AuthFixture, BOUND, CHALLENGE, basic, password
from loopback import BINARY, OK, authority, listen, receive


INGRESS = ("http", "https", "socks5", "socks5h", "mixed http", "mixed socks5")
EGRESS = ("direct", "http", "https", "socks5", "socks5h", "mixed http", "mixed socks5", "mixed socks5h")
HTTP = ("http", "https")
NAME = "origin.test"
BODY = bytes(range(256)) * 3 + b"\r\n\r\n"
BACK = BODY[::-1]
FIELDS = b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(BODY)
RESPONSE = b"HTTP/1.1 200 OK\r\n" + FIELDS + BACK


def profiles(mode, file):
    yield None
    if mode == "https":
        yield "auth basic " + file
    elif mode in ("socks5", "socks5h"):
        yield "auth rfc1929 " + file


def address(host, port):
    if host.endswith(".test"):
        field = bytes([3, len(host)]) + host.encode()
    else:
        field = bytes([4 if ":" in host else 1]) + ipaddress.ip_address(host).packed
    return field + port.to_bytes(2, "big")


def request(dest, tunnel, auth=None, absolute=True):
    target = authority(dest)
    url = (f"http://{target}" if absolute else "") + "/a%2Fb?q=1"
    line = f"CONNECT {target}" if tunnel else f"POST {url}"
    head = f"{line} HTTP/1.1\r\nHost: {target}\r\n".encode()
    return head + (basic(auth) if auth else b"") + (b"\r\n" if tunnel else FIELDS)


def expect(stream, expected):
    # Keep secret-bearing wire values out of assertion output.
    data = receive(stream, len(expected))
    if data != expected:
        raise AssertionError("wire mismatch")
    return data


def accepted(listener):
    sock, _ = listener.accept()
    sock.settimeout(5)
    return sock


def close_write(stream):
    if isinstance(stream, ssl.SSLSocket):
        stream.unwrap().close()
    else:
        stream.shutdown(socket.SHUT_WR)
        if stream.recv(1):
            raise AssertionError("unexpected trailing data")


class ResolverBoundary(unittest.TestCase):
    def test_dynamic_linux_build_has_no_libc_resolver_import(self):
        # Complement the socket spy, which alone cannot detect a cached result.
        table = subprocess.check_output(["nm", "-D", "--undefined-only", "--format=posix", BINARY],
                                        text=True)
        symbols = {line.split()[0].split("@")[0] for line in table.splitlines() if line.strip()}
        self.assertTrue({"socket", "connect", "accept4"} <= symbols)
        names = ("getaddrinfo", "getnameinfo", "gethostby", "res_query", "res_search", "res_nquery")
        self.assertFalse(any(symbol.lstrip("_").startswith(names) for symbol in symbols))


class Matrix(AuthFixture):
    def setUp(self):
        super().setUp()
        self.worker = self.enterContext(concurrent.futures.ThreadPoolExecutor(1))
        self.trace = self.root / "calls"

    def sockets(self):
        count = 0
        for fd in pathlib.Path(f"/proc/{self.pid}/fd").iterdir():
            try:
                count += str(fd.readlink()).startswith("socket:")
            except FileNotFoundError:
                pass  # The task may have closed the descriptor during enumeration.
        return count

    def disposed(self):
        until = time.monotonic() + 1
        while self.sockets() != self.baseline:
            self.assertLess(time.monotonic(), until, "session socket leak")
            time.sleep(0.005)

    def check_trace(self, endpoint, attempts, clients):
        self.stop()
        lines = self.trace.read_text().splitlines()
        sockets = [line for line in lines if "socket(" in line]
        connects = [line for line in lines if "connect(" in line]
        accepts = [line for line in lines if "accept4(" in line and " = -1 " not in line]
        self.assertEqual(len(accepts), clients)
        self.assertEqual(len(sockets), 1 + attempts)
        self.assertEqual(len(connects), attempts)
        host, port = endpoint.getsockname()[:2]
        family = "AF_INET6" if ":" in host else "AF_INET"
        for line in sockets:
            self.assertIn(f"socket({family}, SOCK_STREAM", line)
        for line in connects:
            self.assertIn(f"sa_family={family},", line)
            self.assertIn(f"port=htons({port})", line)
            self.assertIn(f'"{host}"', line)
        self.assertFalse(select.select([self.target, self.proxy, self.spare], [], [], 0)[0])

    def send_request(self, client, wire, dest, tunnel, local, body):
        if wire in HTTP:
            client.sendall(request(dest, tunnel, local) + body)
        else:
            client.sendall(b"\x05\x02\x00\x02")
            expect(client, b"\x05\x02" if local else b"\x05\x00")
            if local:
                client.sendall(password(local))
                expect(client, b"\x01\x00")
            client.sendall(b"\x05\x01\x00" + address(*dest) + body)

    def handshake(self, peer, member, dest, tunnel, remote):
        if member in HTTP:
            expect(peer, request(dest, tunnel, remote))
            return OK if tunnel else b""
        method = b"\x02" if remote else b"\x00"
        expect(peer, b"\x05\x01" + method)
        peer.sendall(b"\x05" + method)
        if remote:
            expect(peer, password(remote))
            peer.sendall(b"\x01\x00")
        # A local pin must replace the name. A remote grant must retain it.
        selected = self.target.getsockname()[:2] if member == "socks5" else dest
        expect(peer, b"\x05\x01\x00" + address(*selected))
        return BOUND

    def via(self, client, peer, member, dest, tunnel, remote):
        # One scripted exchange. Never connect to an address read off the wire.
        gate = self.handshake(peer, member, dest, tunnel, remote)
        with socket.socket(self.target.family) as link:
            link.settimeout(5)
            link.connect(self.target.getsockname())
            with accepted(self.target) as origin:
                self.assertEqual(origin.getpeername(), link.getsockname())
                if gate:
                    # Hold back the last octet. No early client success or payload.
                    peer.sendall(gate[:-1])
                    for stream in (client, peer):
                        if isinstance(stream, ssl.SSLSocket):
                            self.assertEqual(stream.pending(), 0)
                    self.assertFalse(select.select([client, peer], [], [], 0.003)[0])
                    peer.sendall(gate[-1:])
                if not tunnel:
                    head = request(dest, False, absolute=False)
                    if member not in HTTP:
                        expect(peer, head)
                    link.sendall(head)
                    expect(origin, head)
                link.sendall(expect(peer, BODY))
                expect(origin, BODY)
                reply = BACK if tunnel else RESPONSE
                origin.sendall(reply)
                peer.sendall(expect(link, reply))

    def exchange(self, wire, member, dest, tunnel, local, remote):
        with contextlib.ExitStack() as stack:
            client = stack.enter_context(self.secure() if wire == "https" else self.client())
            self.send_request(client, wire, dest, tunnel, local, BODY)
            endpoint = self.target if member == "direct" else self.proxy
            peer = stack.enter_context(self.upstream_tls() if member == "https" else accepted(endpoint))
            self.assertEqual(peer.getsockname(), endpoint.getsockname())
            self.assertEqual(self.sockets(), self.baseline + 2)
            if member == "direct":
                if not tunnel:
                    expect(peer, request(dest, False, absolute=False))
                expect(peer, BODY)
                peer.sendall(BACK if tunnel else RESPONSE)
            else:
                self.via(client, peer, member, dest, tunnel, remote)
            if tunnel:
                bound = b"\x05\x00\x00" + address(*peer.getpeername()[:2])
                expect(client, OK if wire in HTTP else bound)
            expect(client, BACK if tunnel else RESPONSE)
            if tunnel:
                # unwrap sends close_notify and waits for the reverse notification.
                done = self.worker.submit(close_write, client)
                self.assertTrue(peer.recv(1) == b"")
                close_write(peer)
                done.result(timeout=6)
            else:
                self.assertTrue(client.recv(1) == peer.recv(1) == b"")
        self.disposed()

    def deny(self, wire, dest, local):
        with self.secure() if wire == "https" else self.client() as client:
            self.send_request(client, wire, dest, True, local, b"")
            expected = (b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        if wire in HTTP else b"\x05\x02\x00\x01" + bytes(6))
            self.assertTrue(receive(client) == expected)

    def row(self, ingress, egress, inbound, outbound):
        listener, wire = ingress.split()[0], ingress.split()[-1]
        member = egress.split()[-1]
        host, port = self.target.getsockname()[:2]
        named = (NAME, port)
        grant = authority((host, port))
        names = member != "direct" or wire not in HTTP
        if names:
            grant += "\nallow " + authority(named)
            if member in ("direct", "socks5"):
                grant += " " + host
        path = self.settings(listener, None if member == "direct" else egress,
                             allowed=grant, inbound=inbound, outbound=outbound)
        self.launch(path, trace=self.trace)
        self.baseline = self.sockets()
        local = self.local if inbound else None
        remote = self.remote if outbound else None
        try:
            self.deny(wire, ("unknown.test", port) if names else named, local)
            self.disposed()
            self.assertNotIn("connect(", self.trace.read_text())
            destinations = [(host, port), named] if names else [(host, port)]
            modes = (False, True) if wire in HTTP else (True,)
            for dest, tunnel in itertools.product(destinations, modes):
                with self.subTest(named=dest == named, tunnel=tunnel):
                    self.exchange(wire, member, dest, tunnel, local, remote)
            attempts = len(modes) * len(destinations)
            endpoint = self.target if member == "direct" else self.proxy
            self.check_trace(endpoint, attempts, attempts + 1)
            return attempts
        finally:
            self.stop()

    def run_family(self):
        paths = rows = attempts = 0
        for ingress, egress in itertools.product(INGRESS, EGRESS):
            paths += 1
            listeners = profiles(ingress.split()[0], "local")
            outlets = profiles(egress.split()[-1], "remote")
            for inbound, outbound in itertools.product(listeners, outlets):
                with self.subTest(ingress=ingress, egress=egress, inbound=bool(inbound), outbound=bool(outbound)):
                    rows += 1
                    attempts += self.row(ingress, egress, inbound, outbound)
        self.assertEqual((paths, rows, attempts), (48, 117, 330))

    def test_ipv4(self):
        self.run_family()

    def test_ipv6(self):
        self.target = self.enterContext(listen("::1"))
        self.proxy = self.enterContext(listen("::1"))
        with listen("::1") as reserve:
            self.listen = reserve.getsockname()
        self.run_family()

    def test_rejected_policy_and_credentials(self):
        path = self.settings()
        policy = self.root / "policy"
        path.write_text(path.read_text().replace("default via up", "policy policy"))
        policy.write_text("invalid")
        child = subprocess.run(["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=socket,connect,bind",
                                "-o", self.trace, BINARY, "serve", path], timeout=5, capture_output=True)
        self.assertTrue((child.returncode, child.stdout, child.stderr) == (3, b"", b"invalid proxy configuration\n"))
        self.assertFalse(self.trace.read_text().strip())

        # An allowed numeric destination with two live proxy candidates.
        # A bad secret must fail before lookup. A valid one still meets Reject.
        policy.write_text("wayvex 1 100 10\ncandidate block reject\ncandidate up route 100 up\n"
                          "candidate spare route 100 up\ngroup g block up spare\ndefault g\n")
        self.launch(path, trace=self.trace)
        with self.secure() as client:
            client.sendall(self.head + basic(self.remote) + b"\r\n")
            self.assertTrue(receive(client) == CHALLENGE)
        self.deny("https", self.target.getsockname(), self.local)
        self.check_trace(self.proxy, 0, 2)

    def test_truncated_tls_client_resets_plain_peer(self):
        self.launch(self.settings(outlet=None), trace=self.trace)
        client = self.secure()
        client.sendall(self.head + basic(self.local) + b"\r\n" + BODY)
        expect(client, OK)
        with accepted(self.target) as origin:
            expect(origin, BODY)
            client.close()  # TCP EOF without TLS close_notify.
            with self.assertRaises(ConnectionResetError):
                origin.recv(1)
        self.check_trace(self.target, 1, 1)

    def test_long_lived_listener_and_idle_refresh(self):
        # Exercise real monotonic time. An active relay and new admissions
        # must outlive the offline model's unrelated 60-second run budget.
        self.launch(self.settings("http", None, inbound=None), trace=self.trace)
        self.baseline = self.sockets()
        active, target = self.establish()
        client, idle = self.establish()
        start = time.monotonic()

        def at(seconds):
            time.sleep(max(0, start + seconds - time.monotonic()))

        at(5)
        idle.sendall(b"x")
        expect(client, b"x")
        refreshed = time.monotonic()
        at(20)
        active.sendall(b"y")
        expect(target, b"y")
        at(31)
        self.assertFalse(select.select([client, idle], [], [], 0)[0])
        self.assertTrue(client.recv(1) == idle.recv(1) == b"")
        self.assertAlmostEqual(time.monotonic() - refreshed, 30, delta=1)
        at(40)
        target.sendall(b"z")
        expect(active, b"z")
        at(61)
        active.sendall(BODY)
        expect(target, BODY)
        active.shutdown(socket.SHUT_WR)
        self.assertTrue(target.recv(1) == b"")
        target.sendall(BACK)
        target.shutdown(socket.SHUT_WR)
        self.assertTrue(receive(active) == BACK)
        self.disposed()
        self.exchange("http", "direct", self.target.getsockname(), True, None, None)
        self.check_trace(self.target, 3, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
