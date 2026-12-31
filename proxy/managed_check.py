"""One fixed CONNECT for the supervised public check. Caller owns the 15 s deadline."""

import asyncio
from contextlib import asynccontextmanager, suppress
import ipaddress
import re
import socket
import sys
import time

_REQUEST = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
_END = b"\r\n\r\n"
_LIMIT = 65536

# A cancelled executor lookup can block asyncio.run at shutdown. Run only
# the platform name lookup in a disposable child, returning one packed IP.
_RESOLVE = """
import socket, sys
host = sys.stdin.buffer.read().decode("ascii")
family, _, _, _, address = socket.getaddrinfo(
    host, None, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
)[0]
if family == socket.AF_INET6 and address[3]:
    raise ValueError
sys.stdout.buffer.write(socket.inet_pton(family, address[0]))
"""


async def _address(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-B", "-S", "-c", _RESOLVE, env={},
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        data, _ = await child.communicate(host.encode("ascii"))
    finally:
        if child.returncode is None:
            with suppress(ProcessLookupError):
                child.kill()
            await child.wait()
    if child.returncode:
        raise ConnectionError
    return ipaddress.ip_address(data)


def endpoint(url: str) -> tuple[str, int]:
    """Parse only the operator's explicit HTTP platform endpoint, without URL normalization."""
    match = re.fullmatch(
        r"(?i:http)://(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9.-]+))(?::([1-9][0-9]{0,4}))?/?",
        url,
    )
    if not match:
        raise ValueError("unsupported platform endpoint")
    ipv6, host, digits = match.groups()
    port = int(digits or "80")
    if port > 65535:
        raise ValueError("invalid platform port")
    if ipv6:
        try:
            return str(ipaddress.IPv6Address(ipv6)), port
        except ValueError:
            raise ValueError("invalid platform host") from None
    labels = host.split(".")
    if len(host) > 253 or any(not 1 <= len(label) <= 63 or label.startswith("-")
                              or label.endswith("-") for label in labels):
        raise ValueError("invalid platform host")
    # Do not let libc reinterpret abbreviated, octal or hexadecimal addresses.
    if all(re.fullmatch(r"[0-9]+|0[xX][a-fA-F0-9]+", label) for label in labels):
        try:
            return str(ipaddress.IPv4Address(host)), port
        except ValueError:
            raise ValueError("invalid platform address") from None
    return host, port


def _accepted(head):
    status, *fields = head[:-len(_END)].split(b"\r\n")
    if not re.fullmatch(rb"HTTP/1\.[01] 200 [\t -~]*", status):
        return False
    for field in fields:
        if not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~]*", field):
            return False
        name = field.partition(b":")[0].lower()
        if name in (b"proxy-authenticate", b"content-length", b"transfer-encoding"):
            return False
    return True


def check_deadline(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError


async def tunnel(peer, *, deadline=None):
    """Open one platform socket. The caller owns both returned streams on success."""
    writer = None
    try:
        # Passing a name to open_connection could silently try multiple addresses.
        host, port = peer
        check_deadline(deadline)
        address = await _address(host)
        check_deadline(deadline)
        reader, writer = await asyncio.open_connection(
            str(address), port, flags=socket.AI_NUMERICHOST, limit=_LIMIT - len(_END),
        )
        check_deadline(deadline)
        writer.write(_REQUEST)
        await writer.drain()
        if not _accepted(await reader.readuntil(_END)):
            raise ConnectionError
        check_deadline(deadline)
    except (OSError, EOFError, asyncio.LimitOverrunError, ValueError):
        if writer:
            writer.transport.abort()
        raise ConnectionError("platform CONNECT failed") from None
    except BaseException:
        if writer:
            writer.transport.abort()
        raise
    return reader, writer


async def _copy(source, sink):
    while data := await source.read(16384):
        sink.write(data)
        await sink.drain()
    sink.write_eof()


async def _once(listener, peer, ready):
    incoming, (host, _) = await asyncio.get_running_loop().sock_accept(listener)
    listener.close()
    try:
        if not ipaddress.IPv4Address(host).is_loopback:
            raise ConnectionError
        client, local = await asyncio.open_connection(sock=incoming)
    except BaseException:
        incoming.close()
        raise
    try:
        remote, platform = await tunnel(peer)
        try:
            ready.set()
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(_copy(client, platform))
                tasks.create_task(_copy(remote, local))
        finally:
            platform.transport.abort()
    finally:
        local.transport.abort()


@asynccontextmanager
async def adapter(peer, *, deadline=None):
    """Accept at most one local connection. Never take a destination from its bytes."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setblocking(False)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        ready = asyncio.Event()
        # The outer context may still be reaping the pilot at expiry.
        async def run():
            try:
                async with asyncio.timeout_at(deadline):
                    await _once(listener, peer, ready)
            finally:
                listener.close()

        worker = asyncio.create_task(run())
        try:
            yield listener.getsockname()
        finally:
            if not worker.cancelling():
                worker.cancel()
            result, = await asyncio.gather(worker, return_exceptions=True)
        if not ready.is_set() or (result is not None and not isinstance(result, asyncio.CancelledError)):
            raise ConnectionError("adapter failed")
