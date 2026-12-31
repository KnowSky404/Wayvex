"""Check complete, C-locale strace socket metadata for one NET-F transfer."""

from ipaddress import IPv4Address
import re

from trial_state import SetupError

_FLAGS = "SOCK_CLOEXEC|SOCK_NONBLOCK"
_LISTENER = f"socket(AF_INET, SOCK_STREAM|{_FLAGS}, IPPROTO_IP)"
_CURL = "socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP)"
_AGAIN = "-1 EAGAIN (Resource temporarily unavailable)"
_PROGRESS = "-1 EINPROGRESS (Operation now in progress)"


def _require(ok):
    if not ok:
        raise SetupError("socket-trace")


def _trace(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= 4096 and raw.endswith(b"\n") and raw.isascii())
    pid = None
    calls = []
    for line in raw[:-1].decode("ascii").split("\n"):
        match = re.fullmatch(r"([1-9][0-9]{0,6}) +([a-z0-9]+\([ -~]*\)) += ([ -~]+)", line)
        _require(match and int(match[1]) < 2**22)
        if pid is None:
            pid = int(match[1])
        _require(int(match[1]) == pid)
        calls.append((match[2], match[3]))
    return pid, calls


def _fd(value):
    _require(re.fullmatch(r"0|[1-9][0-9]{0,9}", value) and int(value) < 2**31)
    return value


def _address(ip, port):
    _require(type(port) is int and 1 <= port <= 65535 and type(ip) is str)
    try:
        _require(str(IPv4Address(ip)) == ip)
    except ValueError:
        raise SetupError("socket-trace") from None
    return f'{{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("{ip}")}}'


def _startup(calls, port):
    _require(len(calls) >= 4)
    pair = re.fullmatch(r"socketpair\(AF_UNIX, SOCK_STREAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK, 0, "
                        r"\[([0-9]+), ([0-9]+)\]\)", calls[0][0])
    _require(pair and calls[0][1] == "0" and calls[1][0] == _LISTENER)
    fd = _fd(calls[1][1])
    reserved = {_fd(pair[1]), _fd(pair[2]), fd}
    _require(len(reserved) == 3)
    local = _address("127.0.0.1", port)
    _require(calls[2] == (f"bind({fd}, {local}, 16)", "0"))
    _require(calls[3] == (f"listen({fd}, 128)", "0"))
    return fd, reserved


def _connect(calls, kind, ip, port, reserved):
    _require(len(calls) == 2 and calls[0][0] == kind)
    fd = _fd(calls[0][1])
    _require(fd not in reserved)
    _require(calls[1][0] == f"connect({fd}, {_address(ip, port)}, 16)")
    _require(calls[1][1] in ("0", _PROGRESS))


def ready(raw: bytes, port: int) -> int:
    pid, calls = _trace(raw)
    _require(len(calls) == 4)
    _startup(calls, port)
    return pid


def listener(raw: bytes, pid: int, port: int, origin: str, origin_port: int) -> None:
    observed, calls = _trace(raw)
    _require(type(pid) is int and observed == pid)
    fd, reserved = _startup(calls, port)
    # Tokio may drain its nonblocking accept queue. Only a failed accept4 on
    # this listener with the exact would-block result can be ignored.
    session = []
    for call, result in calls[4:]:
        if result == _AGAIN:
            _require(re.fullmatch(rf"accept4\({fd}, 0x[0-9a-f]{{1,16}}, \[128\], "
                                  r"SOCK_CLOEXEC\|SOCK_NONBLOCK\)", call))
        else:
            session.append((call, result))
    _require(len(session) == 3)
    accept = re.fullmatch(rf"accept4\({fd}, " r'\{sa_family=AF_INET, sin_port=htons\(([1-9][0-9]{0,4})\), '
                          r'sin_addr=inet_addr\("127\.0\.0\.1"\)\}, \[128 => 16\], '
                          r"SOCK_CLOEXEC\|SOCK_NONBLOCK\)", session[0][0])
    _require(accept and int(accept[1]) <= 65535)
    peer = _fd(session[0][1])
    _require(peer not in reserved)
    _connect(session[1:], _LISTENER, origin, origin_port, reserved | {peer})


def client(raw: bytes, port: int) -> None:
    _, calls = _trace(raw)
    _connect(calls, _CURL, "127.0.0.1", port, set())
