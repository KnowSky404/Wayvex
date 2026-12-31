"""Single-use TLS gateway for the supervised S4 check. Caller owns the deadline."""

import asyncio
import base64
import hmac
import socket
import ssl

import managed_check


class _Protocol(asyncio.StreamReaderProtocol):
    # Count all decrypted bytes, including any buffered beyond readuntil().
    received = 0

    def data_received(self, data):
        self.received += len(data)
        super().data_received(data)


async def _pump(reader, writer, deadline):
    while block := await reader.read(16384):
        managed_check.check_deadline(deadline)
        writer.write(block)
        await writer.drain()


async def serve_one(listener: socket.socket, context: ssl.SSLContext,
                    credential: bytes, peer: tuple[str, int], *, report) -> None:
    local = platform = None
    try:
        loop = asyncio.get_running_loop()
        with listener:
            user, _, password = credential.partition(b":")
            if (listener.family != socket.AF_INET or listener.getsockname()[0] != "127.0.0.1"
                    or listener.getblocking() or context.protocol != ssl.PROTOCOL_TLS_SERVER
                    or not 1 <= len(user) <= 255 or not 1 <= len(password) <= 255
                    or not all(32 <= byte <= 126 for byte in credential)):
                raise ConnectionError
            incoming, address = await loop.sock_accept(listener)
        if address[0] != "127.0.0.1":
            incoming.close()
            raise ConnectionError

        expected = (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
                    b"Proxy-Authorization: Basic " + base64.b64encode(credential) + b"\r\n\r\n")
        client = asyncio.StreamReader(limit=len(expected) - 4)
        protocol = _Protocol(client)
        transport, _ = await loop.connect_accepted_socket(
            lambda: protocol, incoming, ssl=context,
            ssl_handshake_timeout=5, ssl_shutdown_timeout=1,
        )
        local = asyncio.StreamWriter(transport, protocol, client, loop)
        tls = local.get_extra_info("ssl_object")
        if tls.version() != "TLSv1.3" or tls.selected_alpn_protocol() != "http/1.1":
            raise ConnectionError
        report.gateway_tls = "verified"
        if not hmac.compare_digest(await client.readuntil(b"\r\n\r\n"), expected):
            raise ConnectionError

        def check_waiting():
            if (protocol.received != len(expected) or client.at_eof()
                    or client.exception() or local.is_closing()):
                raise ConnectionError

        check_waiting()
        managed_check.check_deadline(report.deadline)
        report.attempts += 1
        report.managed_connect = "pending"
        try:
            remote, platform = await managed_check.tunnel(peer, deadline=report.deadline)
        except BaseException:
            report.managed_connect = "failed"
            raise
        report.managed_connect = "200"
        check_waiting()
        managed_check.check_deadline(report.deadline)
        local.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await local.drain()
        async with asyncio.TaskGroup() as tasks:
            pumps = (tasks.create_task(_pump(client, platform, report.deadline)),
                     tasks.create_task(_pump(remote, local, report.deadline)))
            _, pending = await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
        platform.close()
        local.close()
        await platform.wait_closed()
        await local.wait_closed()
    except BaseException as error:
        # Abort both transports before awaiting cleanup, including on cancellation.
        writers = [writer for writer in (platform, local) if writer is not None]
        for writer in writers:
            writer.transport.abort()
        await asyncio.gather(*(writer.wait_closed() for writer in writers), return_exceptions=True)
        if isinstance(error, Exception):
            raise ConnectionError("managed gateway failed") from None
        raise
