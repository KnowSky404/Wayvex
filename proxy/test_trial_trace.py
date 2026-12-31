"""Synthetic NET-F socket traces only. Never run a tracee."""

import unittest

import trial_trace as trace
from trial_state import SetupError

READY = b"""3279  socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, [6, 7]) = 0
3279  socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 9
3279  bind(9, {sa_family=AF_INET, sin_port=htons(32212), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
3279  listen(9, 128)                  = 0
"""
ACCEPT = (b'3279  accept4(9, {sa_family=AF_INET, sin_port=htons(40123), sin_addr=inet_addr("127.0.0.1")}, '
          b'[128 => 16], SOCK_CLOEXEC|SOCK_NONBLOCK) = 10\n')
AGAIN = (b"3279  accept4(9, 0x7ffef7f838e0, [128], SOCK_CLOEXEC|SOCK_NONBLOCK) = "
         b"-1 EAGAIN (Resource temporarily unavailable)\n")
RESULT = b"-1 EINPROGRESS (Operation now in progress)"
DIAL = (b"3279  socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 11\n"
        b'3279  connect(11, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.2.3.4")}, 16) = '
        + RESULT + b"\n")
ALL = READY + ACCEPT + AGAIN + DIAL
CURL = (b"3281  socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP) = 4\n"
        b'3281  connect(4, {sa_family=AF_INET, sin_port=htons(32212), sin_addr=inet_addr("127.0.0.1")}, 16) = '
        + RESULT + b"\n")


def listener(raw):
    return trace.listener(raw, 3279, 32212, "10.2.3.4", 443)


class SocketTrace(unittest.TestCase):
    def reject(self, function, *args):
        with self.assertRaisesRegex(SetupError, "^socket-trace$"):
            function(*args)

    def test_exact_traces(self):
        self.assertEqual(trace.ready(READY, 32212), 3279)
        self.assertIsNone(listener(ALL))
        self.assertIsNone(trace.client(CURL, 32212))
        local = ALL.replace(b"10.2.3.4", b"127.0.0.1").replace(b"htons(443)", b"htons(19443)")
        trace.listener(local, 3279, 32212, "127.0.0.1", 19443)
        listener(ALL.replace(RESULT, b"0"))
        trace.client(CURL.replace(RESULT, b"0"), 32212)

    def test_exact_ready_prefix_only(self):
        for raw in (ALL, READY + AGAIN, READY + DIAL, READY + ACCEPT,
                    READY.replace(b"bind(9", b"bind(7"), READY.replace(b"listen(9", b"listen(8"),
                    READY.replace(b"127.0.0.1", b"0.0.0.0"), READY.replace(b" = 0", b" = -1", 1),
                    READY.replace(b"16) = 0", b"16) = -1 EACCES (Permission denied)"),
                    READY.replace(b"[6, 7]", b"[6, 6]"), READY.replace(b"[6, 7]", b"[6, 9]"),
                    READY.replace(b"|SOCK_NONBLOCK", b""), READY.replace(b" = 9", b" = 09")):
            self.reject(trace.ready, raw, 32212)
        self.reject(trace.ready, READY, 32213)

    def test_every_required_call_once_in_order(self):
        for data, check, args in ((ALL.replace(AGAIN, b""), listener, ()),
                                  (READY, trace.ready, (32212,)), (CURL, trace.client, (32212,))):
            lines = data.splitlines(keepends=True)
            for line in lines:
                self.reject(check, data.replace(line, b""), *args)
                self.reject(check, data.replace(line, line * 2), *args)
            for a, b in zip(lines, lines[1:]):
                self.reject(check, data.replace(a + b, b + a), *args)

    def test_accept_retry_is_narrow(self):
        listener(READY + ACCEPT + DIAL)
        listener(READY + AGAIN + ACCEPT + AGAIN * 2 + DIAL + AGAIN)
        for before, after in ((b"accept4(9", b"accept4(7"), (b"accept4", b"accept"),
                              (b"[128]", b"[16]"), (b"0x7ff", b"NULL"), (b"EAGAIN", b"EINTR")):
            self.reject(listener, ALL.replace(AGAIN, AGAIN.replace(before, after)))
        self.reject(listener, ALL.replace(DIAL, DIAL.replace(RESULT, b"-1 EAGAIN (Resource temporarily unavailable)")))

    def test_accept_and_dial_descriptors_must_be_distinct_and_correlated(self):
        for before, after in ((b"accept4(9", b"accept4(6"), (b"40123", b"040123"), (b"40123", b"65536"),
                              (b"40123", b"0"), (b"127.0.0.1", b"127.0.0.2"), (b" = 10", b" = 9")):
            self.reject(listener, ALL.replace(ACCEPT, ACCEPT.replace(before, after)))
        self.reject(listener, ALL.replace(b"connect(11", b"connect(10"))
        for fd in (b"6", b"9", b"10"):
            self.reject(listener, ALL.replace(DIAL, DIAL.replace(b"11", fd)))
        self.reject(trace.client, CURL.replace(b"connect(4", b"connect(5"), 32212)

    def test_no_dns_extra_socket_or_retry(self):
        for extra in (b"socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 12",
                      b"socket(AF_INET6, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP) = 12",
                      b'socket(AF_UNIX, SOCK_STREAM, 0) = 12', b"connect(11, <unfinished ...>",
                      b"+++ killed by SIGTERM +++"):
            self.reject(listener, ALL + b"3279  " + extra + b"\n")
            self.reject(trace.client, b"3281  " + extra + b"\n" + CURL, 32212)
        self.reject(listener, ALL + DIAL)
        self.reject(trace.client, CURL + CURL, 32212)
        for result in (b"-1 ETIMEDOUT (Connection timed out)", b"-1 ECONNREFUSED", b"0 unexpected"):
            self.reject(listener, ALL.replace(RESULT, result))
            self.reject(trace.client, CURL.replace(RESULT, result), 32212)

    def test_pid_and_exact_endpoints(self):
        for pid in (3280, "3279", True):
            self.reject(trace.listener, ALL, pid, 32212, "10.2.3.4", 443)
        self.reject(listener, ALL.replace(b"3279", b"3281", 1))
        self.reject(trace.client, CURL.replace(b"3281", b"3282", 1), 32212)
        for ip in ("10.2.3.5", "010.2.3.4", "10.2.3.4\x00", "::ffff:10.2.3.4", "host.test", None):
            self.reject(trace.listener, ALL, 3279, 32212, ip, 443)
        self.reject(listener, ALL.replace(b"10.2.3.4", b"10.2.3.40"))
        self.reject(listener, ALL.replace(b"htons(443)", b"htons(0443)"))
        self.reject(trace.client, CURL.replace(b"127.0.0.1", b"127.0.0.2"), 32212)
        for port in (0, -1, 65536, "443", 443.0, 444):
            self.reject(trace.listener, ALL, 3279, 32212, "10.2.3.4", port)
            self.reject(trace.client, CURL, port)

    def test_bounded_complete_records(self):
        for raw in (b"", None, READY.decode(), READY + b"\n", READY[:-1], READY + b"private\n",
                    READY.replace(b"3279", b"03279"), READY.replace(b"3279", b"0"),
                    READY.replace(b"3279", b"9" * 180), READY.replace(b"  ", b" " * 4096, 1),
                    READY.replace(b"  ", b"\t", 1), READY.replace(b"  ", b"\xff", 1),
                    READY.replace(b"\n", b"\r\n"), READY.replace(b"\n", b"\x00\n")):
            self.reject(trace.ready, raw, 32212)


if __name__ == "__main__":
    unittest.main()
