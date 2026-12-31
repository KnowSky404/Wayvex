"""Manual managed-egress smoke test only. See docs/specs/public-check.md."""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager

import managed_check

# The shared loopback fixtures consume the first CLI argument on import.
if __name__ == "__main__" and len(sys.argv) != 3:
    sys.exit("Usage: public_check.py PILOT_BINARY --managed-baseline|--managed-wayvex")

from https_loopback import BINARY, OK, issue

NAME = "example.com"
LIMIT = 65536
BUDGET = 15
REQUEST = b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"


def status(head):
    if len(head) > LIMIT or not head.endswith(b"\r\n\r\n"):
        raise ValueError
    line, *fields = head[:-4].split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 ([1-5][0-9]{2}) [ -~]*", line)
    if not match or any(not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~\x80-\xff]*", f)
                        for f in fields):
        raise ValueError
    # HEAD may describe the equivalent GET body, but ambiguity is a
    # failed check even when there are no application bytes to consume.
    framing = None
    for field in fields:
        key, _, value = field.partition(b":")
        key = key.lower()
        value = value.strip(b" \t")
        if key in (b"content-length", b"transfer-encoding"):
            if framing is not None:
                raise ValueError
            framing = key
            if key == b"content-length" and not value.isdigit():
                raise ValueError
            if key == b"transfer-encoding" and value.lower() != b"chunked":
                raise ValueError
    if match[1] == b"204" and framing is not None:
        raise ValueError
    return int(match[1])


async def head(reader, writer, trust, *, deadline=None):
    # Decode only bytes authenticated by the inner TLS connection. A
    # plaintext response buffered after CONNECT cannot become a result.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = trust.wrap_bio(incoming, outgoing, server_hostname=NAME)

    async def step(operation):
        while True:
            try:
                value = operation()
            except ssl.SSLWantReadError:
                if outgoing.pending:
                    managed_check.check_deadline(deadline)
                    writer.write(outgoing.read())
                    await writer.drain()
                data = await reader.read(16384)
                if not data:
                    raise EOFError
                incoming.write(data)
            else:
                if outgoing.pending:
                    managed_check.check_deadline(deadline)
                    writer.write(outgoing.read())
                    await writer.drain()
                return value

    managed_check.check_deadline(deadline)
    await step(tls.do_handshake)
    managed_check.check_deadline(deadline)
    if await step(lambda: tls.write(REQUEST)) != len(REQUEST):
        raise ConnectionError
    result = bytearray()
    offset = 0
    while result.find(b"\r\n\r\n", offset) < 0:
        offset = max(0, len(result) - 3)
        if len(result) >= LIMIT:
            raise ValueError
        block = await step(lambda: tls.read(min(16384, LIMIT - len(result))))
        if not block:
            raise EOFError
        result.extend(block)
    return status(result), len(result)


def configuration(root, origin):
    ca = issue(root, "ca", "Ephemeral pilot root", ca=True)
    issue(root, "listener", "listener.test", ca)
    credential = b"smoke:" + secrets.token_urlsafe(32).encode()
    with (root / "client").open("xb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(credential)
    target = f"{origin[0]}:{origin[1]}"
    (root / "policy").write_text(
        "wayvex 1 100 10\ncandidate a direct\ncandidate b reject\n"
        "group g a\ngroup fallback b\nrule r ip 127.0.0.1 g\ndefault fallback\n"
    )
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        listener = reservation.getsockname()
        path = root / "pilot.conf"
        path.write_text(
            f"pilot 1\nlisten https 127.0.0.1:{listener[1]} listener.key listener auth basic client\n"
            f"origin loopback {target}\npolicy policy\n"
        )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cadata=(root / "ca").read_bytes())
    request = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic ".encode()
               + base64.b64encode(credential) + b"\r\n\r\n")
    return path, listener, context, request


@asynccontextmanager
async def pilot(origin):
    with tempfile.TemporaryDirectory() as directory:
        path, listener, context, request = configuration(Path(directory), origin)
        child = await asyncio.create_subprocess_exec(
            BINARY, "pilot-serve", path, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, env={},
        )
        try:
            if await child.stderr.readline() != b"proxy ready\n":
                raise RuntimeError
            reader, writer = await asyncio.open_connection(*listener, ssl=context,
                                                          server_hostname=listener[0])
            try:
                writer.write(request)
                await writer.drain()
                if await reader.readexactly(len(OK)) != OK:
                    raise ConnectionError
                yield reader, writer
            finally:
                writer.close()
        finally:
            if child.returncode is None:
                child.terminate()
            try:
                if await asyncio.wait_for(child.wait(), 3) != 0:
                    raise RuntimeError
            finally:
                if child.returncode is None:
                    child.kill()
                    await child.wait()


async def attempt(peer, via, trust):
    deadline = asyncio.get_running_loop().time() + BUDGET
    async with asyncio.timeout_at(deadline):
        if via:
            async with managed_check.adapter(peer, deadline=deadline) as origin:
                async with pilot(origin) as streams:
                    return await head(*streams, trust)
        reader, writer = await managed_check.tunnel(peer)
        try:
            return await head(reader, writer, trust)
        finally:
            writer.close()


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    if sys.argv[1:] not in (["--managed-baseline"], ["--managed-wayvex"]):
        print("Usage: public_check.py PILOT_BINARY --managed-baseline|--managed-wayvex", file=sys.stderr)
        return 2
    via = sys.argv[1] == "--managed-wayvex"
    print("path=managed mode=" + ("wayvex" if via else "baseline"))
    stage = "setup"
    try:
        for path in (BINARY, Path(__file__), Path(managed_check.__file__)):
            print("sha256=" + digest(path))
        peer = managed_check.endpoint(os.environ["HTTPS_PROXY"])
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_default_certs()
        trust.set_alpn_protocols(["http/1.1"])
        stage = "managed-check"
        code, size = asyncio.run(attempt(peer, via, trust), debug=False)
    except (Exception, KeyboardInterrupt) as exc:
        print(f"failed stage={stage} reason={type(exc).__name__}", file=sys.stderr)
        return 1
    listener = "verified" if via else "unused"
    print(f"attempts=1 listener_tls={listener} managed_connect=200 origin_tls=verified "
          f"status={code} header_bytes={size} cleanup=ok")
    return 0 if 200 <= code < 300 else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    sys.exit(main())
