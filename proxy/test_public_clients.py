"""Exercise S4 without the public network. Synthetic TLS and an owned fake platform."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import public_clients as cli
import public_gateway
from public_check import BINARY, LIMIT, REQUEST, issue

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"
ACCEPT = b"HTTP/1.1 200 Connection Established\r\n\r\n"
CONNECT = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"


class Managed(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cli.supervise_children()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = issue(self.root, "origin-ca", "Owned origin CA", ca=True)
        issue(self.root, "origin", "example.com", ca)
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_verify_locations(cadata=(self.root / "origin-ca").read_bytes())
        self.bundle = cli.canonical(trust)
        self.origin = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.origin.set_alpn_protocols(["http/1.1"])
        self.origin.load_cert_chain(self.root / "origin.pem")
        self.connections = self.requests = 0
        self.arrived = asyncio.Event()
        self.finished = asyncio.Event()
        self.working = []
        self.private = []
        self.trap = self.enterContext(socket.socket())
        self.trap.bind(("127.0.0.1", 0))
        self.trap.listen()
        self.trap_url = "http://127.0.0.1:" + str(self.trap.getsockname()[1])

    def tearDown(self):
        self.assertFalse(select.select([self.trap], [], [], 0)[0], "ambient proxy was contacted")

    @asynccontextmanager
    async def platform(self, *, reply=OK, connect=ACCEPT, hold=False, plaintext=False):
        errors = []
        async def handle(reader, writer):
            self.working.append(asyncio.current_task())
            self.connections += 1
            try:
                if await reader.readuntil(b"\r\n\r\n") != CONNECT:
                    errors.append("wrong CONNECT")
                    return
                writer.write(connect)
                await writer.drain()
                if connect != ACCEPT:
                    return
                if plaintext:
                    writer.write(reply)
                    await writer.drain()
                    return
                await writer.start_tls(self.origin)
                head = await reader.readuntil(b"\r\n\r\n")
                self.requests += 1
                if head != REQUEST:
                    errors.append("unexpected origin request")
                    return
                self.arrived.set()
                if hold:
                    await reader.read(1)
                else:
                    # Queue the short HEAD reply together with close_notify.
                    # Otherwise curl can finish before this Linux fixture
                    # even sends the second TLS record through the gateway.
                    sock = writer.get_extra_info("socket")
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
                    try:
                        writer.write(reply)
                        writer.close()
                    finally:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
                    await writer.wait_closed()
            except (ConnectionError, EOFError, ssl.SSLError):
                pass
            finally:
                writer.close()
                self.finished.set()

        async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
            try:
                yield server.sockets[0].getsockname()
            finally:
                if self.working:
                    await asyncio.wait_for(asyncio.gather(*self.working), 3)
                self.assertFalse(errors, "unexpected data reached an owned test peer")

    async def run_check(self, peer, mode, bundle=None, *, fail=False):
        original = cli.configuration
        def observe(root, *args):
            self.private.append(root)
            return original(root, *args)

        report = cli.Evidence()
        with patch.object(cli, "configuration", observe):
            if fail:
                with self.assertRaises((ConnectionError, ValueError, EOFError, ssl.SSLError,
                                        cli.use_client.Rejected)):
                    await cli.attempt(peer, mode, bundle or self.bundle, report)
                self.assertNotEqual(report.stage, "complete")
            else:
                result = await cli.attempt(peer, mode, bundle or self.bundle, report)
                self.assertEqual(result, (200, len(OK)))
                self.assertEqual(report.stage, "complete")
        self.assertFalse(any(path.exists() for path in self.private), "private files survived")
        return report

    async def test_baseline_and_both_real_clients(self):
        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*", "CURL_CA_BUNDLE": "/dev/null",
                                     "HTTPS_PROXY": self.trap_url, "CURL_HOME": str(self.root)}):
            (self.root / ".curlrc").write_text(f'proxy = "{self.trap_url}"\n')
            for expected, mode in enumerate(cli.MODES, 1):
                async with self.platform() as peer:
                    await self.run_check(peer, mode)
                self.assertEqual((self.connections, self.requests), (expected, expected))
        self.assertEqual(len(self.private), 2)

    async def test_platform_refusals_and_malformed_connect(self):
        for connect in (b"HTTP/1.1 407 Refused\r\n\r\n",
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                        b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n"):
            for mode in cli.MODES:
                before = self.connections
                async with self.platform(connect=connect) as peer:
                    await self.run_check(peer, mode, fail=True)
                self.assertEqual(self.connections, before + 1)
                self.assertEqual(self.requests, 0)

    async def test_origin_identity_is_mandatory(self):
        issue(self.root, "wrong", "Wrong CA", ca=True)
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_verify_locations(cadata=(self.root / "wrong").read_bytes())
        wrong = cli.canonical(trust)
        for mode in cli.MODES:
            async with self.platform() as peer:
                await self.run_check(peer, mode, wrong, fail=True)
            async with self.platform(plaintext=True) as peer:
                await self.run_check(peer, mode, fail=True)
        self.assertEqual((self.connections, self.requests), (6, 0))

    async def test_no_redirect_or_retry(self):
        for mode in cli.MODES:
            async with self.platform(reply=b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n") as peer:
                report = await self.run_check(peer, mode, fail=True)
                self.assertEqual(report.status, 302)
        self.assertEqual((self.connections, self.requests), (3, 3))

    async def test_reject_malformed_incomplete_and_oversized_headers(self):
        prefix = b"HTTP/1.1 200 OK\r\nX-Large: "
        extra = prefix + b"x" * (LIMIT - len(prefix) - 3) + b"\r\n\r\n"
        for reply in (extra, b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n",
                      b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
                      b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n",
                      b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                      b"HTTP/1.1 103 Early Hints\r\n\r\n" + OK,
                      b"HTTP/1.1 200 OK\r\nX-Long: " + b"x" * LIMIT + b"\r\n\r\n"):
            for mode in cli.MODES:
                before = self.connections
                async with self.platform(reply=reply) as peer:
                    await self.run_check(peer, mode, fail=True)
                self.assertEqual((self.connections, self.requests), (before + 1, before + 1))

    async def test_gateway_mismatch_never_contacts_platform(self):
        other = issue(self.root, "untrusted", "Wrong gateway CA", ca=True)
        issue(self.root, "impostor", "other.test", other)
        for defect in ("identity", "credential", "alpn"):
            original = public_gateway.serve_one
            async def wrong(bound, context, credential, peer, *, report):
                if defect == "identity":
                    context.load_cert_chain(self.root / "impostor.pem")
                elif defect == "alpn":
                    context.set_alpn_protocols(["h2"])
                else:
                    credential = b"wrong:secret"
                await original(bound, context, credential, peer, report=report)
            with patch.object(public_gateway, "serve_one", wrong):
                async with self.platform() as peer:
                    await self.run_check(peer, cli.MODES[1], fail=True)
            self.assertEqual(self.connections, 0)

    async def test_gateway_accepts_only_exact_request(self):
        ca = issue(self.root, "local", "Isolated CA", ca=True)
        issue(self.root, "site", "gateway.test", ca)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cadata=(self.root / "local").read_bytes())
        client.set_alpn_protocols(["http/1.1"])
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.root / "site.pem")
        server.minimum_version = ssl.TLSVersion.TLSv1_3
        server.set_alpn_protocols(["http/1.1"])
        credential = b"synthetic:pair"
        expected = (CONNECT[:-2] + b"Proxy-Authorization: Basic "
                    + base64.b64encode(credential) + b"\r\n\r\n")
        for data in (expected.replace(b"example.com", b"other.test"),
                     expected.replace(b"Host:", b"Other:"), CONNECT, expected + b"early",
                     expected[:-2] + b"Extra: no\r\n\r\n"):
            async with self.platform() as peer, asyncio.timeout(5):
                with socket.socket() as bound:
                    bound.bind(("127.0.0.1", 0))
                    bound.listen(1)
                    bound.setblocking(False)
                    task = asyncio.create_task(public_gateway.serve_one(
                        bound, server, credential, peer, report=cli.Evidence()))
                    try:
                        reader, writer = await asyncio.open_connection(
                            *bound.getsockname(), ssl=client, server_hostname="gateway.test")
                        try:
                            writer.write(data)
                            await writer.drain()
                            with self.assertRaises(ConnectionError):
                                await task
                            self.assertFalse(await reader.read(1))
                        finally:
                            writer.close()
                            await writer.wait_closed()
                    finally:
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
            self.assertEqual(self.connections, 0)

    async def interrupted(self, expire):
        sessions = []
        original = subprocess.Popen
        def record(*args, **kwargs):
            process = original(*args, **kwargs)
            if kwargs.get("start_new_session"):
                sessions.append(process.pid)
            return process

        async with self.platform(hold=True) as peer:
            with (patch.object(cli, "BUDGET", 2 if expire else 15),
                  patch.object(subprocess, "Popen", record)):
                mode = cli.MODES[1 if expire else 2]
                task = asyncio.create_task(self.run_check(peer, mode))
                try:
                    await asyncio.wait_for(self.arrived.wait(), 4)
                    self.assertTrue(self.private[-1].is_dir())
                    if not expire:
                        task.cancel()
                    with self.assertRaises((TimeoutError, cli.use_client.Rejected)
                                           if expire else asyncio.CancelledError):
                        await task
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
        self.assertTrue(self.finished.is_set())
        self.assertEqual((self.connections, self.requests), (1, 1))
        self.assertFalse(any(path.exists() for path in self.private))
        self.assertEqual(len(sessions), 2)
        for group in sessions:
            with self.assertRaises(ProcessLookupError):
                os.killpg(group, 0)

    async def test_cancel_closes_every_hop(self):
        await self.interrupted(False)

    async def test_expiry_closes_every_hop(self):
        await self.interrupted(True)

    async def test_exact_header_limit(self):
        prefix = b"HTTP/1.1 200 OK\r\nX-Pad: "
        reply = prefix + b"x" * (LIMIT - len(prefix) - 4) + b"\r\n\r\n"
        for mode in cli.MODES:
            async with self.platform(reply=reply) as peer:
                report = cli.Evidence()
                self.assertEqual(await cli.attempt(peer, mode, self.bundle, report), (200, LIMIT))

    async def command(self, peer, mode, *, terminate=False, bundle=None):
        # Substitute only the synthetic CA selection. Keep the real CLI,
        # address parser, argument checks and production termination path.
        script = """
import public_clients as c, sys
bundle = sys.stdin.buffer.read()
c.platform_bundle = lambda: bundle
sys.exit(c.main(sys.argv[1:]))
"""
        bundle = bundle or self.bundle
        fingerprint = hashlib.sha256(bundle).hexdigest()
        env = {"HTTPS_PROXY": f"http://127.0.0.1:{peer[1]}", "NO_PROXY": "*"}
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-W", "error", "-c", script, BINARY, mode, fingerprint,
            cwd=Path(cli.__file__).parent, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            communication = asyncio.create_task(child.communicate(bundle))
            if terminate:
                await asyncio.wait_for(self.arrived.wait(), 8)
                child.terminate()
            out, err = await asyncio.wait_for(asyncio.shield(communication), 22)
        finally:
            if child.returncode is None:
                child.terminate()
                try:
                    await asyncio.wait_for(child.wait(), 5)
                except TimeoutError:
                    child.kill()
                    await child.wait()
            await asyncio.gather(communication, return_exceptions=True)
        self.assertTrue(all(value not in out + err for value in (
            b"127.0.0.1", b"example.com", b"Content-Length", b"Authorization", b"Traceback")))
        return child.returncode, out, err

    async def test_full_cli_against_synthetic_platform(self):
        for mode in cli.MODES:
            async with self.platform() as peer:
                code, out, err = await self.command(peer, mode)
                self.assertEqual(code, 0, mode)
                self.assertTrue(not err, "unexpected client diagnostic")
                helper = Path(__file__).with_name("client_download.py")
                self.assertIn(f"sha256={cli.digest(helper)}".encode(), out.splitlines())
                self.assertTrue(out.endswith(f"status=200 header_bytes={len(OK)} cleanup=ok\n".encode()))
        self.assertEqual((self.connections, self.requests), (3, 3))

    async def test_gateway_reset_is_fatal_even_after_a_verified_head(self):
        reader = asyncio.StreamReader()
        reader.set_exception(ConnectionResetError())
        with self.assertRaises(ConnectionResetError):
            await public_gateway._pump(reader, None, None)

        serve = public_gateway.serve_one
        resets = 0

        async def reset(*args, **kwargs):
            nonlocal resets
            await serve(*args, **kwargs)
            resets += 1
            raise ConnectionResetError

        with patch.object(public_gateway, "serve_one", reset):
            for mode in cli.MODES[1:]:
                async with self.platform() as peer:
                    report = await self.run_check(peer, mode, fail=True)
                self.assertEqual((report.stage, report.origin_tls, report.cleanup),
                                 ("gateway", "verified", "ok"))
        self.assertEqual((resets, self.connections, self.requests), (2, 2, 2))

    async def test_cli_refusal_certificate_and_signal_evidence(self):
        async with self.platform(connect=b"HTTP/1.1 407 Refused\r\n\r\n") as peer:
            code, _, err = await self.command(peer, cli.MODES[1])
            self.assertEqual(code, 1)
            self.assertTrue(b"managed_connect=failed origin_tls=unknown sockets=listener-only" in err)
            self.assertTrue(b"attempts=1" in err and err.endswith(b"cleanup=ok\n"))
        issue(self.root, "wrong", "Wrong CA", ca=True)
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_verify_locations(cadata=(self.root / "wrong").read_bytes())
        async with self.platform() as peer:
            code, _, err = await self.command(peer, cli.MODES[2], bundle=cli.canonical(trust))
            self.assertEqual(code, 1)
            self.assertTrue(b"managed_connect=200 origin_tls=failed sockets=listener-only" in err)
            self.assertTrue(b"attempts=1" in err and err.endswith(b"cleanup=ok\n"))
        async with self.platform(hold=True) as peer:
            code, _, err = await self.command(peer, cli.MODES[1], terminate=True)
            self.assertEqual(code, 1)
            self.assertTrue(b"managed_connect=200 origin_tls=unknown sockets=listener-only" in err)
            self.assertTrue(b"attempts=1" in err and err.endswith(b"cleanup=ok\n"))
        self.assertEqual((self.connections, self.requests), (3, 1))

    async def test_expired_relay_never_writes_buffered_bytes(self):
        # The parent timeout callback may still be queued when the read
        # completes. Check the time after each read in the relay task itself.
        with patch.object(cli.managed_check, "time") as clock:
            clock.monotonic.return_value = 0
            writes = []

            class Buffered:
                count = 0

                async def read(self, _):
                    self.count += 1
                    clock.monotonic.return_value = 16
                    return b"synthetic" if self.count == 1 else b""

                def write(self, _):
                    writes.append(True)

                async def drain(self):
                    pass

            stream = Buffered()
            with self.assertRaises(TimeoutError):
                await public_gateway._pump(stream, stream, 15)
            self.assertEqual(stream.count, 1)
            self.assertEqual(writes, [])

    async def test_changed_trust_and_expired_work_never_dial(self):
        async with self.platform() as peer:
            with patch.object(cli, "canonical", return_value=b"different roots"):
                report = await self.run_check(peer, cli.MODES[0], fail=True)
            self.assertEqual(report.attempts, 0)
            with patch.object(cli, "BUDGET", 0):
                for mode in cli.MODES:
                    with self.assertRaises((TimeoutError, cli.use_client.Rejected)):
                        await cli.attempt(peer, mode, self.bundle, cli.Evidence())
            # Simulate platform resolution completing after the deadline.
            with patch.object(cli.managed_check, "check_deadline",
                              side_effect=(None, TimeoutError)) as check:
                with self.assertRaises(ConnectionError):
                    await cli.managed_check.tunnel(peer, deadline=1)
                self.assertEqual(check.call_count, 2)
        self.assertEqual(self.connections, 0)

    def test_cli_rejects_inputs_before_contact(self):
        tool = Path(cli.__file__)
        env = {"HTTPS_PROXY": self.trap_url.replace("://", "://user:password@")}
        def invoke(*args):
            return subprocess.run([sys.executable, "-B", tool, BINARY, *args],
                                  env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=5)
        fingerprint = hashlib.sha256(cli.platform_bundle()).hexdigest()
        result = invoke("--platform-ca-sha256")
        self.assertTrue(result.returncode == 0 and result.stdout == (fingerprint + "\n").encode())
        for mode, value in (("--managed-baseline", "wrong"), ("--direct", fingerprint),
                            ("--managed-https", fingerprint)):
            result = invoke(mode, value)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(any(item in result.stdout + result.stderr for item in
                                 (b"password", b"127.0.0.1", b"example.com", b"Traceback")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
