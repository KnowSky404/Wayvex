"""Use only synthetic local TLS and a fake platform proxy. No ambient proxy or public target."""

import asyncio
import ssl
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import patch

from public_check import BINARY, LIMIT, REQUEST, attempt, issue, status


class PublicCheck(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = issue(self.root, "origin-ca", "Synthetic origin CA", ca=True)
        issue(self.root, "origin", "example.com", ca)
        self.trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.trust.load_verify_locations(cadata=(self.root / "origin-ca").read_bytes())
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.root / "origin.pem")
        self.connects = []
        self.requests = []

    @asynccontextmanager
    async def fake(self, *, plaintext=False, reply=b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"):
        done = asyncio.Event()

        async def handle(reader, writer):
            try:
                self.connects.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if plaintext:
                    writer.write(reply)
                    await writer.drain()
                    return
                await writer.start_tls(self.context)
                self.requests.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(reply)
                await writer.drain()
            except (ConnectionError, ssl.SSLError, EOFError):
                pass
            finally:
                writer.close()
                done.set()

        async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
            yield server.sockets[0].getsockname()
            await asyncio.wait_for(done.wait(), 3)
        self.assertEqual(self.connects, [b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"])

    async def cli(self, mode, proxy):
        ca = self.root / "ca.pem"
        ca.write_text(ssl.DER_cert_to_PEM_cert((self.root / "origin-ca").read_bytes()))
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-B", Path(__file__).with_name("public_check.py"), BINARY, mode,
            env={"SSL_CERT_FILE": str(ca), "HTTPS_PROXY": proxy, "NO_PROXY": "*"},
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 20)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        self.assertTrue(proxy.encode() not in out + err)
        self.assertNotIn(b"private-sentinel", out + err)
        return proc.returncode, out, err

    async def test_cli_ignores_bypass_and_redacts_headers(self):
        async with self.fake(reply=b"HTTP/1.1 200 OK\r\nX-Test: private-sentinel\r\n\r\n") as peer:
            code, out, err = await self.cli("--managed-wayvex", "http://%s:%d" % peer)
        self.assertEqual(self.requests, [REQUEST])
        self.assertEqual(code, 0)
        self.assertFalse(err)
        self.assertIn(b"listener_tls=verified managed_connect=200 origin_tls=verified status=200 ", out)
        self.assertTrue(out.endswith(b"cleanup=ok\n"))

    async def test_cli_rejects_private_proxy_credentials(self):
        code, out, err = await self.cli("--managed-baseline", "http://private-sentinel@127.0.0.1")
        self.assertEqual(code, 1)
        self.assertNotIn(b"cleanup=ok", out)
        self.assertIn(b"failed stage=setup", err)

    async def test_baseline(self):
        async with self.fake() as peer:
            self.assertEqual((await attempt(peer, False, self.trust))[0], 200)
        self.assertEqual(self.requests, [REQUEST])

    async def test_authenticated_wayvex(self):
        async with self.fake() as peer:
            self.assertEqual((await attempt(peer, True, self.trust))[0], 200)
        self.assertEqual(self.requests, [REQUEST])

    async def test_reject_plaintext_after_connect(self):
        async with self.fake(plaintext=True) as peer:
            with self.assertRaises((OSError, EOFError)):
                await attempt(peer, False, self.trust)
        self.assertFalse(self.requests)

    async def test_stalled_platform_loses_connection_and_pilot_exits(self):
        finished = asyncio.Event()
        children = []
        spawn = asyncio.create_subprocess_exec

        async def track(*args, **kwargs):
            child = await spawn(*args, **kwargs)
            children.append(child)
            return child

        async def stall(reader, writer):
            try:
                self.connects.append(await reader.readuntil(b"\r\n\r\n"))
                await reader.read()
            finally:
                writer.close()
                finished.set()

        async with await asyncio.start_server(stall, "127.0.0.1", 0) as server:
            peer = server.sockets[0].getsockname()
            with patch("public_check.BUDGET", 1), patch.object(asyncio, "create_subprocess_exec", track):
                with self.assertRaises(TimeoutError):
                    await attempt(peer, True, self.trust)
            await asyncio.wait_for(finished.wait(), 1)
        self.assertEqual(len(self.connects), 1)
        self.assertTrue(children and all(p.returncode is not None for p in children))

    async def test_wrong_origin_root(self):
        async with self.fake() as peer:
            with self.assertRaises(ssl.SSLCertVerificationError):
                await attempt(peer, True, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        self.assertFalse(self.requests)

    async def test_no_redirect(self):
        async with self.fake(reply=b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n") as peer:
            self.assertEqual((await attempt(peer, True, self.trust))[0], 302)
        self.assertEqual(self.requests, [REQUEST])

    def test_ambiguous_head_framing(self):
        for fields in (b"Content-Length: -1", b"Content-Length: ", b"Content-Length: 1, 2",
                       b"Content-Length: 1\r\nCONTENT-LENGTH: 2",
                       b"Transfer-Encoding: chunked\r\nContent-Length: 0",
                       b"Transfer-Encoding: bogus", b"Transfer-Encoding: chunked, chunked"):
            with self.assertRaises(ValueError):
                status(b"HTTP/1.1 200 OK\r\n" + fields + b"\r\n\r\n")
        self.assertEqual(status(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), 200)
        with self.assertRaises(ValueError):
            status(b"HTTP/1.1 204 Empty\r\nContent-Length: 1\r\n\r\n")

    def test_reject_invalid_response(self):
        for invalid in (b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\n\r\ntrailing",
                        b"HTTP/1.1 200 OK\r\ninvalid\r\n\r\n",
                        b"HTTP/1.1 200 OK\r\nX: " + b"x" * LIMIT + b"\r\n\r\n"):
            with self.assertRaises(ValueError):
                status(invalid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
