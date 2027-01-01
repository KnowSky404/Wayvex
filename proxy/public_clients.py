"""Manual S4 check only. See docs/specs/public-check.md before invoking."""

import asyncio
import ctypes
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__" and len(sys.argv) not in (3, 4):
    sys.exit("Usage: public_clients.py PILOT MODE [TRUST_SHA256]")

import client_download
import client_identity
import https_loopback
import loopback
import managed_check
import pilot_client_tools
import prepare_client
import public_check
import public_gateway
import use_client
from public_check import BINARY, BUDGET, LIMIT, digest, issue

MODES = ("--managed-baseline", "--managed-https", "--managed-socks5h")
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")
CURL = Path("/usr/bin/curl")
STRACE = Path("/usr/bin/strace")


@dataclass
class Evidence:
    stage: str = "setup"
    attempts: int = 0
    frontend: str = "unused"
    gateway_tls: str = "unused"
    managed_connect: str = "unused"
    origin_tls: str = "unknown"
    sockets: str = "unused"
    cleanup: str = "unstarted"
    status: int | None = None
    size: int = 0
    deadline: float | None = None
    trace_active: bool = False

    def summary(self):
        result = f" status={self.status} header_bytes={self.size}" if self.status else ""
        return (f"attempts={self.attempts} frontend={self.frontend} gateway_tls={self.gateway_tls}"
                f" managed_connect={self.managed_connect} origin_tls={self.origin_tls}"
                f" sockets={self.sockets}{result} cleanup={self.cleanup}")


def canonical(context):
    roots = sorted(set(context.get_ca_certs(binary_form=True)))
    if not roots:
        raise ValueError
    return "".join(ssl.DER_cert_to_PEM_cert(root) for root in roots).encode("ascii")


def platform_bundle():
    # The managed interpreter may already trust a platform TLS intermediary.
    # Freeze those roots and the explicitly selected system file into one
    # deterministic public bundle. Never add an ambient file or CA directory.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=SYSTEM_CA)
    return canonical(context)


def configuration(root, address, mode, bundle):
    source = root / "input"
    source.mkdir(mode=0o700)
    ca = issue(source, "root.der", "S4 gateway CA", ca=True)
    issue(source, "gateway.der", "gateway.test", ca)
    for cert in ("root.der", "gateway.der"):
        (source / cert).chmod(0o600)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.num_tickets = 0
    server.set_alpn_protocols(["http/1.1"])
    server.load_cert_chain(source / "gateway.der.pem")
    credential = b"gateway:" + secrets.token_hex(32).encode("ascii")
    prepare_client.write_private(source / "gateway.auth", credential)
    prepare_client.write_private(source / "origins.pem", bundle)
    kind = "https" if mode == "--managed-https" else "socks5"
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        settings = (f"listen {kind} 127.0.0.1:{port.getsockname()[1]}\n"
                    f"upstream https loopback 127.0.0.1:{address[1]} gateway.test\n"
                    "site example.com:443\n")
        prepare_client.write_private(source / "settings", settings.encode("ascii"))
        profile = prepare_client.prepare(BINARY, source, root / "profile")
    if (profile.sites != ("example.com",) or profile.protocol != kind
            or (profile.root / "origins.pem").read_bytes() != bundle):
        raise ValueError
    return profile, server, credential


def stop_trace(process):
    # strace --kill-on-exit disposes of the single tracee even on timeout.
    # Adopt and reap it here on hosts without an init that reaps orphans.
    if process.poll() is None:
        process.kill()
    process.wait()
    process.stdout.close()
    while True:
        try:
            os.waitpid(-process.pid, 0)
        except ChildProcessError:
            break


async def curl(root, profile, proxy, deadline, report):
    use_client.checked_settings(profile, "curl")
    home = root / "home"
    home.mkdir(mode=0o700)
    trace = [STRACE, "-ff", "-qq", "--kill-on-exit", "-e", "trace=socket,connect",
             "-e", "signal=none", "-o", root / "sockets"]
    # Cap curl by the remaining overall budget, even after slow setup.
    # A rounded zero would disable curl's own timeout.
    milliseconds = min(12000, int((deadline - time.monotonic()) * 1000))
    if milliseconds < 1:
        raise TimeoutError
    command = [CURL, "-q", "--config", profile.root / "curl.conf", "--suppress-connect-headers",
               "--head", "--http1.1", "--max-time", f"{milliseconds / 1000:.3f}",
               "--no-fail", "--header", "Accept:",
               "--header", "User-Agent:", "--header", "Connection: close", "https://example.com/"]
    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home), "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    use_client.check(deadline, proxy)
    process = subprocess.Popen(trace + command, env=env, cwd=home, start_new_session=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    report.trace_active = True
    report.sockets = "incomplete"
    head = bytearray()
    try:
        fd = process.stdout.fileno()
        os.set_blocking(fd, False)
        while True:
            use_client.check(deadline, proxy)
            try:
                block = os.read(fd, min(4096, LIMIT + 1 - len(head)))
            except BlockingIOError:
                await asyncio.sleep(0.005)
                continue
            if not block:
                break
            head.extend(block)
            if len(head) > LIMIT:
                raise ValueError
        while process.poll() is None:
            use_client.check(deadline, proxy)
            await asyncio.sleep(0.005)
        if process.returncode:
            if process.returncode == 60 and report.managed_connect == "200":
                report.origin_tls = "failed"
            raise ConnectionError
        report.origin_tls = "verified"
    finally:
        stop_trace(process)
        report.trace_active = False
        port = int(profile.listener.split(":")[1])
        try:
            calls = sum(pilot_client_tools._check_calls(path.read_bytes(), port)
                        for path in root.glob("sockets.*"))
        except (AssertionError, OSError):
            report.sockets = "rejected"
            raise ConnectionError from None
        if calls != 1:
            report.sockets = "rejected" if calls else "incomplete"
            raise ConnectionError
        report.sockets = "listener-only"
    report.stage = "headers"
    return public_check.status(head), len(head)


async def via_client(peer, mode, bundle, report, deadline):
    proxy = gateway = root = None
    report.cleanup = "unknown"
    report.frontend = report.gateway_tls = "unknown"
    try:
        with tempfile.TemporaryDirectory(prefix="s4-", dir="/tmp") as directory, socket.socket() as bound:
            root = Path(directory)
            bound.bind(("127.0.0.1", 0))
            bound.listen(1)
            bound.setblocking(False)
            profile, context, credential = configuration(root, bound.getsockname(), mode, bundle)
            use_client.check(deadline)
            report.stage = "listener"
            with use_client.listener(BINARY, profile, deadline) as proxy:
                gateway = asyncio.create_task(public_gateway.serve_one(
                    bound, context, credential, peer, report=report))
                try:
                    report.stage = "curl"
                    result = await curl(root, profile, proxy, deadline, report)
                    report.stage = "gateway"
                    await gateway
                finally:
                    gateway.cancel()
                    await asyncio.gather(gateway, return_exceptions=True)
            report.stage = "cleanup"
    finally:
        if (root is not None and not root.exists() and not report.trace_active
                and (proxy is None or proxy.poll() is not None)
                and (gateway is None or gateway.done())):
            report.cleanup = "ok"
        if report.attempts and report.sockets == "listener-only":
            report.frontend = "verified" if mode == "--managed-https" else "rfc1929"
    return result


async def baseline(peer, bundle, report):
    report.stage = "trust"
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trust.load_verify_locations(cadata=bundle.decode("ascii"))
    if canonical(trust) != bundle:
        raise ValueError
    trust.set_alpn_protocols(["http/1.1"])
    report.stage = "managed-connect"
    managed_check.check_deadline(report.deadline)
    report.cleanup = "unknown"
    report.attempts += 1
    report.managed_connect = "pending"
    try:
        reader, writer = await managed_check.tunnel(peer, deadline=report.deadline)
    except BaseException:
        report.managed_connect = "failed"
        report.cleanup = "ok"
        raise
    report.managed_connect = "200"
    try:
        report.stage = "origin"
        result = await public_check.head(reader, writer, trust, deadline=report.deadline)
        report.origin_tls = "verified"
        return result
    except ssl.SSLCertVerificationError:
        report.origin_tls = "failed"
        raise
    finally:
        writer.close()
        await writer.wait_closed()
        report.cleanup = "ok"


async def attempt(peer, mode, bundle, report):
    if mode not in MODES or report.stage != "setup":
        raise ValueError
    deadline = report.deadline = time.monotonic() + BUDGET
    async with asyncio.timeout(BUDGET):
        if mode == "--managed-baseline":
            result = await baseline(peer, bundle, report)
        else:
            result = await via_client(peer, mode, bundle, report, deadline)
        report.stage = "response"
        use_client.check(deadline)
        report.status, report.size = result
        if (report.attempts != 1 or report.managed_connect != "200"
                or report.origin_tls != "verified" or report.cleanup != "ok"
                or not 200 <= report.status < 300):
            raise ValueError
        if mode != "--managed-baseline" and (report.gateway_tls != "verified"
                                             or report.sockets != "listener-only"):
            raise ValueError
        report.stage = "complete"
        return result


async def supervised(peer, mode, bundle, report):
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(sig, task.cancel)
    errors = []
    loop.set_exception_handler(lambda *_: errors.append(True))
    await attempt(peer, mode, bundle, report)
    if errors:
        raise RuntimeError


def supervise_children():
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if sys.platform != "linux" or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise RuntimeError


def main(argv):
    os.umask(0o077)
    report = Evidence()
    try:
        bundle = platform_bundle()
        fingerprint = hashlib.sha256(bundle).hexdigest()
        if argv == ["--platform-ca-sha256"]:
            print(fingerprint)
            return 0
        if len(argv) != 2 or argv[0] not in MODES:
            print("Usage: public_clients.py PILOT MODE TRUST_SHA256", file=sys.stderr)
            return 2
        mode, expected = argv
        if fingerprint != expected:
            raise ValueError
        print(f"path=managed mode={mode.removeprefix('--managed-')}")
        for path in (BINARY, CURL, STRACE, Path(__file__), *(Path(mod.__file__) for mod in (
                public_check, managed_check, public_gateway, use_client, prepare_client,
                client_download, client_identity, pilot_client_tools, https_loopback, loopback))):
            print("sha256=" + digest(path))
        peer = managed_check.endpoint(os.environ["HTTPS_PROXY"])
        supervise_children()
        asyncio.run(supervised(peer, mode, bundle, report), debug=False)
    except (Exception, KeyboardInterrupt, asyncio.CancelledError):
        print(f"failed stage={report.stage} {report.summary()}", file=sys.stderr)
        return 1
    print(report.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
