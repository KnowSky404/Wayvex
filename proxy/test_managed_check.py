"""Opt-in tests. Only in-process IPv4 loopback fixtures may receive a connection."""

import asyncio
import signal
import socket
import unittest
from unittest.mock import patch

import managed_check as managed

OK = b"HTTP/1.1 200 Connection established\r\n\r\n"
REQUEST = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"


class Endpoints(unittest.TestCase):
    def test_explicit_http_only(self):
        for url, expected in (
            ("http://proxy.test", ("proxy.test", 80)),
            ("HTTP://127.0.0.1:3128/", ("127.0.0.1", 3128)),
            ("http://[::1]:65535", ("::1", 65535)),
        ):
            self.assertEqual(managed.endpoint(url), expected)
        for bad in (
            "", "https://proxy.test", "http://", "http://user:pass@proxy.test",
            "http://@proxy.test", "http://proxy.test:0", "http://proxy.test:01",
            "http://proxy.test:65536", "http://proxy.test:", "http://proxy.test?",
            "http://proxy.test/#", "http://proxy.test/path", "http://proxy.test//",
            "http://proxy.test\n", "http://proxy.test\t", "http://.test",
            "http://x..test", "http://-x", "http://127.1", "http://0x7f000001",
            "http://127.0.0.01", "http://[127.0.0.1]", "http://[::1%1]",
        ):
            with self.assertRaises(ValueError) as error:
                managed.endpoint(bad)
            self.assertNotIn("pass", str(error.exception))


class Adapter(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.arrivals = asyncio.Queue()
        self.writers = []

        def accept(reader, writer):
            self.writers.append(writer)
            self.arrivals.put_nowait((reader, writer))

        self.server = await asyncio.start_server(accept, "127.0.0.1", 0)
        self.peer = self.server.sockets[0].getsockname()

    async def asyncTearDown(self):
        self.server.close()
        for writer in self.writers:
            writer.close()
            await writer.wait_closed()
        await self.server.wait_closed()
        self.assertTrue(self.arrivals.empty())

    async def client(self, address):
        reader, writer = await asyncio.open_connection(*address)
        self.writers.append(writer)
        return reader, writer

    async def request(self):
        reader, writer = await self.arrivals.get()
        self.assertTrue(await reader.readuntil(b"\r\n\r\n") == REQUEST)
        return reader, writer

    async def test_fixed_request_one_connection_and_cleanup(self):
        async with asyncio.timeout(3):
            async with managed.adapter(self.peer) as local:
                self.assertEqual(local[0], "127.0.0.1")
                client, writer = await self.client(local)
                writer.write(b"early")
                remote, platform = await self.request()
                with self.assertRaises(ConnectionRefusedError):
                    await self.client(local)
                platform.write(OK[:-1])
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(remote.read(1), 0.05)
                platform.write(OK[-1:] + b"reply")
                self.assertTrue(await remote.readexactly(5) == b"early")
                self.assertTrue(await client.readexactly(5) == b"reply")
            self.assertFalse(await remote.read(1))
            self.assertFalse(await client.read(1))
            with self.assertRaises(ConnectionRefusedError):
                await self.client(local)

    async def test_connect_head_limit_is_inclusive(self):
        prefix, end = OK[:-2] + b"X: ", b"\r\n\r\n"
        head = prefix + b"x" * (65536 - len(prefix) - len(end)) + end
        async with asyncio.timeout(3):
            async with managed.adapter(self.peer) as local:
                client, _ = await self.client(local)
                _, platform = await self.request()
                platform.write(head + b"ok")
                self.assertTrue(await client.readexactly(2) == b"ok")
            with self.assertRaises(ConnectionError):
                async with managed.adapter(self.peer) as local:
                    client, _ = await self.client(local)
                    _, platform = await self.request()
                    platform.write(head[:-4] + b"x" + end)
                    self.assertFalse(await client.read(1))

    async def test_refused_malformed_and_oversized_heads_close_without_relay(self):
        for reply in (
            b"HTTP/1.1 407 challenge\r\n\r\n", b"HTTP/1.1 403 refused\r\n\r\n",
            b"HTTP/1.1 201 not-200\r\n\r\n", b"HTTP/1.1 2000 wrong\r\n\r\n",
            b"HTTP/1.1 200 OK\nX: value\r\n\r\n", b"HTTP/1.1 200 OK\r\n folded\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX : value\r\n\r\n", b"HTTP/1.1 200 OK\r\nX: \x00\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nProxy-Authenticate: Basic\r\n\r\n",
            OK[:-1], OK[:-2] + b"X: " + b"x" * 65536 + b"\r\n\r\n",
        ):
            async with asyncio.timeout(3):
                with self.assertRaises(ConnectionError):
                    async with managed.adapter(self.peer) as local:
                        client, _ = await self.client(local)
                        remote, platform = await self.request()
                        platform.write(reply)
                        platform.write_eof()
                        self.assertFalse(await client.read(1))
                        self.assertFalse(await remote.read(1))

    async def test_unconnected_and_cancelled_context(self):
        async with asyncio.timeout(3):
            with self.assertRaises(ConnectionError):
                async with managed.adapter(self.peer) as local:
                    pass
            with self.assertRaises(ConnectionRefusedError):
                await self.client(local)
            with self.assertRaises(TimeoutError):
                async with managed.adapter(self.peer) as local:
                    client, _ = await self.client(local)
                    remote, _ = await self.request()
                    async with asyncio.timeout(0.05):
                        await client.read(1)
            self.assertFalse(await client.read(1))
            self.assertFalse(await remote.read(1))

    async def test_numeric_platform_skips_resolution(self):
        loop = asyncio.get_running_loop()
        with patch.object(loop, "getaddrinfo") as resolve, patch.object(asyncio, "create_subprocess_exec") as spawn:
            async with asyncio.timeout(3):
                async with managed.adapter(self.peer) as local:
                    client, _ = await self.client(local)
                    _, platform = await self.request()
                    platform.write(OK + b"ok")
                    self.assertTrue(await client.readexactly(2) == b"ok")
            resolve.assert_not_called()
            spawn.assert_not_called()

    async def test_no_retry_after_first_resolved_address_fails(self):
        fixture = """
import socket
def addresses(host, *args, **kwargs):
    assert host == "proxy.test"
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))
            for ip in ("127.0.0.2", "127.0.0.1")]
socket.getaddrinfo = addresses
"""
        with patch.object(managed, "_RESOLVE", fixture + managed._RESOLVE):
            with patch.object(asyncio, "open_connection", side_effect=ConnectionRefusedError) as dial:
                async with asyncio.timeout(3):
                    with self.assertRaises(ConnectionError):
                        await managed.tunnel(("proxy.test", self.peer[1]))
                dial.assert_awaited_once()
                self.assertEqual(dial.await_args.args, ("127.0.0.2", self.peer[1]))

    async def test_slow_resolution_killed_and_reaped_before_timeout_returns(self):
        spawn = asyncio.create_subprocess_exec
        started = asyncio.get_running_loop().create_future()

        async def capture(*args, **kwargs):
            child = await spawn(*args, **kwargs)
            started.set_result(child)
            return child

        with patch.object(managed, "_RESOLVE", "import time; time.sleep(30)"), \
                patch.object(asyncio, "create_subprocess_exec", capture), \
                patch.object(asyncio, "open_connection") as dial:
            async with asyncio.timeout(3):
                task = asyncio.create_task(managed.tunnel(("proxy.test", self.peer[1])))
                child = await started
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(task, 0.05)
                self.assertEqual(child.returncode, -signal.SIGKILL)
                dial.assert_not_called()

    async def test_adapter_deadline_drops_both_streams_before_context_exit(self):
        async with asyncio.timeout(3):
            deadline = asyncio.get_running_loop().time() + 0.25
            with self.assertRaisesRegex(ConnectionError, "adapter failed"):
                async with managed.adapter(self.peer, deadline=deadline) as local:
                    client, _ = await self.client(local)
                    remote, platform = await self.request()
                    platform.write(OK + b"ok")
                    self.assertTrue(await client.readexactly(2) == b"ok")
                    self.assertFalse(await client.read(1))
                    self.assertFalse(await remote.read(1))


if __name__ == "__main__":
    unittest.main()
