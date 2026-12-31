"""Own and observe one listener and its curl client. Linux, one foreground job."""

from contextlib import contextmanager, suppress
import ctypes
import os
from pathlib import Path
import select
import signal
import subprocess
import time

from trial_state import STOP, SetupError
import trial_trace

CURL = Path("/usr/bin/curl")
STRACE = Path("/usr/bin/strace")
_READY = b"proxy ready\n"
_NETWORK = "socket,socketpair,bind,listen,accept,accept4,connect"


@contextmanager
def supervision(window):
    """Defer cancellation to checkpoints, including during spawn, stop and reap."""
    if (set(STOP).intersection(signal.pthread_sigmask(signal.SIG_BLOCK, []))
            or signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
            or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0):  # PR_SET_CHILD_SUBREAPER
        raise SetupError("child-supervision")
    cancelled = False

    def cancel(*_):
        nonlocal cancelled
        cancelled = True

    def check():
        if cancelled:
            raise KeyboardInterrupt
        return window.remaining()

    previous = {}
    try:
        for sig in STOP:
            previous[sig] = signal.signal(sig, cancel)
        check()
        yield check
        check()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if cancelled:
            raise KeyboardInterrupt


def phase(check, seconds, stage):
    until = time.clock_gettime(time.CLOCK_BOOTTIME) + seconds

    def remaining():
        left = min(check(), until - time.clock_gettime(time.CLOCK_BOOTTIME))
        if left <= 0:
            raise SetupError(stage)
        return left

    return remaining


def _reap(proc):
    # Separate sessions. While the group leader is unreaped its PID cannot
    # be recycled. Collect any tracees adopted if strace itself stopped.
    if proc.returncode is None:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    adopted = False
    with suppress(ChildProcessError):
        while True:
            result = os.waitid(os.P_PGID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            adopted = True
            if result is None:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            os.waitpid(-proc.pid, 0)
    return adopted


class Traced:
    def __init__(self, proc, metadata):
        self.proc = proc
        self.metadata = metadata

    def trace(self):
        return os.pread(self.metadata, 4097, 0)

    def ready(self, check, binary, port):
        wait = phase(check, 5, "listener-ready")
        reply = b""
        while reply != _READY:
            pipes = [self.proc.stdout, self.proc.stderr]
            ready = select.select(pipes, [], [], min(0.05, wait()))[0]
            if not ready:
                continue
            chunk = os.read(ready[0].fileno(), 64)
            reply += chunk
            if not chunk or self.proc.stdout in ready or not _READY.startswith(reply):
                if b"= -1 EADDRINUSE " in self.trace():
                    raise SetupError("listener-busy")
                raise SetupError("listener-ready")
        wait()
        pid = trial_trace.ready(self.trace(), port)
        handle = os.pidfd_open(pid)
        try:
            path = Path("/proc") / str(pid)
            status = (path / "status").read_bytes().splitlines()
            if (f"PPid:\t{self.proc.pid}".encode() not in status
                    or not os.path.samestat((path / "exe").stat(), os.fstat(binary.fd))):
                raise SetupError("listener-owner")
            self.alive(handle)
            wait()
            return pid, handle
        except BaseException:
            os.close(handle)
            raise

    def alive(self, handle):
        if select.select([handle, self.proc.stderr, self.proc.stdout], [], [], 0)[0]:
            raise SetupError("listener-stopped")
        signal.pidfd_send_signal(handle, 0)

    def send(self, config):
        # One bounded write to a new empty private pipe.
        if len(config) > 2048 or os.write(self.proc.stdin.fileno(), config) != len(config):
            raise SetupError("client-input")
        self.proc.stdin.close()

    def finish(self, remaining, stage, limit=0, monitor=None):
        """Capture only a bounded stdout. Any stderr, excess byte or error fails."""
        data = bytearray()
        pipes = [self.proc.stdout, self.proc.stderr]
        while pipes or self.proc.poll() is None:
            if monitor:
                monitor()
            for stream in select.select(pipes, [], [], min(remaining(), 0.02))[0]:
                chunk = os.read(stream.fileno(), 16384)
                if not chunk:
                    pipes.remove(stream)
                elif stream is self.proc.stderr or len(data) + len(chunk) > limit:
                    raise SetupError(stage)
                else:
                    data.extend(chunk)
        remaining()
        if self.proc.returncode:
            if stage == "client-transfer":
                stage = {7: "client-connect", 28: "client-timeout", 35: "client-tls",
                         60: "client-trust", 90: "client-pin", 97: "client-socks"}.get(
                             self.proc.returncode, stage)
            raise SetupError(stage)
        return bytes(data)


@contextmanager
def traced(check, root, *, binary=None):
    """Trace only socket metadata of children created here. No external log."""
    with os.fdopen(os.memfd_create("wv-sockets"), "rb") as store:
        fd = store.fileno()
        os.fchmod(fd, 0o600)
        argv = [STRACE, "-f", "-qq", "--kill-on-exit", "-e", "trace=" + _NETWORK,
                "-e", "signal=none", "-o", f"/proc/self/fd/{fd}"]
        if binary is None:
            argv.extend([CURL, "-q", "--config", "-"])
        else:
            argv.extend([binary.path, "pilot-serve", "pilot.conf"])
        env = {"LC_ALL": "C", "HOME": str(root / "empty"), "PATH": "/usr/bin:/bin"}
        check()
        with subprocess.Popen(argv, cwd=root, env=env, start_new_session=True, bufsize=0,
                              pass_fds=(fd,) if binary is None else (fd, binary.fd),
                              stdin=subprocess.PIPE if binary is None else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            completed = False
            try:
                check()
                yield Traced(proc, fd)
                completed = True
            finally:
                if _reap(proc) and completed:
                    raise SetupError("child-cleanup")
