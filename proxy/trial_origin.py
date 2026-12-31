"""Serve two sequential transfers on an already authorized, bound IPv4 socket."""

from dataclasses import dataclass
import select
import socket
import ssl
import time

from prepare_client import SetupError

FILE_PATH = "/wayvex-check.txt"
HANDSHAKE = 5
REQUEST = 5
WRITE = 10
CLOSE = 3


@dataclass
class Counts:
    tcp: int = 0
    tls: int = 0
    requests: int = 0
    writes: int = 0


def _accept(listener, counts):
    try:
        conn, peer = listener.accept()
    except BlockingIOError:
        return None
    counts.tcp += 1
    return conn, peer


def _no_extra(listener, counts):
    pending = _accept(listener, counts)
    if pending:
        pending[0].close()
        raise SetupError("origin-overlap")


def _step(listener, counts, window, conn, until, operation):
    """Allow no blocking TLS calls, parallel requests or renewed phase budgets."""
    # The next client can finish the TCP handshake before we process the
    # first client's final close_notify. Leave it queued only after the first
    # full write. No second request is processed until shutdown succeeds.
    watch = [] if counts.tcp == counts.writes == 1 else [listener]

    def remaining():
        left = min(window.remaining(), until - time.monotonic())
        if left <= 0:
            raise SetupError("origin-timeout")
        return left

    while True:
        if watch:
            remaining()
            _no_extra(listener, counts)
        # Even a nonblocking accept can straddle a deadline if descheduled.
        remaining()
        try:
            result = operation()
        except ssl.SSLWantReadError:
            select.select([*watch, conn], [], [], min(0.2, remaining()))
        except ssl.SSLWantWriteError:
            select.select(watch, [conn], [], min(0.2, remaining()))
        else:
            remaining()
            return result


def _exchange(listener, counts, window, conn, request, response):
    def step(until, operation):
        return _step(listener, counts, window, conn, until, operation)

    step(time.monotonic() + HANDSHAKE, conn.do_handshake)
    counts.tls += 1
    if conn.version() != "TLSv1.3" or conn.selected_alpn_protocol() != "http/1.1":
        raise SetupError("origin-tls")
    until = time.monotonic() + REQUEST
    received = b""
    while received != request:
        block = step(until, lambda: conn.recv(len(request) + 1 - len(received)))
        received += block
        if not block or not request.startswith(received):
            raise SetupError("origin-request")

    def reject_tail():
        # Reject trailing bytes even when the sender used another TLS record.
        try:
            conn.recv(1)
        except ssl.SSLWantReadError:
            return
        raise SetupError("origin-request")

    step(until, reject_tail)
    counts.requests += 1
    until = time.monotonic() + WRITE
    left = memoryview(response)
    while left:
        sent = step(until, lambda: conn.send(left))
        if not sent:
            raise SetupError("origin-write")
        left = left[sent:]
    counts.writes += 1
    # Require a clean TLS shutdown. A successful write alone is not delivery.
    step(time.monotonic() + CLOSE, conn.unwrap)


def exact_request(ip, port):
    authority = ip if port == 443 else f"{ip}:{port}"
    return (f"GET {FILE_PATH} HTTP/1.1\r\nHost: {authority}\r\n"
            "Connection: close\r\n\r\n").encode("ascii")


def _numeric_only(_socket, name, _context):
    # Clients using a numeric URL send no DNS server name.
    if name is not None:
        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME


def serve(listener, context, material, window, counts):
    """Serve one exact request on each connection, then return or fail closed."""
    ip, port = listener.getsockname()
    local = material.scope == "loopback"
    if (ip != material.origin or listener.family != socket.AF_INET
            or (local and (ip != "127.0.0.1" or port < 1024))
            or (not local and (material.scope not in ("private", "public") or port != 443))):
        raise SetupError("origin-endpoint")
    request = exact_request(ip, port)
    body = material.body
    response = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                "Content-Type: text/plain\r\nCache-Control: no-store\r\n"
                "Connection: close\r\n\r\n").encode("ascii") + body
    context.sni_callback = _numeric_only
    listener.setblocking(False)
    for _ in range(2):
        while True:
            window.remaining()
            incoming = _accept(listener, counts)
            if incoming:
                break
            select.select([listener], [], [], min(0.2, window.remaining()))
        raw, peer = incoming
        with raw:
            window.remaining()
            if peer[0] != material.client or raw.getpeername() != peer:
                raise SetupError("origin-peer")
            raw.setblocking(False)
            window.remaining()
            with context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False,
                                     suppress_ragged_eofs=False) as conn:
                _exchange(listener, counts, window, conn, request, response)
    window.remaining()
    _no_extra(listener, counts)
