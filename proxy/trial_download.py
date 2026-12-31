"""Sequential NET-F downloads with an explicit decision, or a separate loopback rehearsal."""

import os
import signal
import socket
import threading
import time

from prepare_client import SetupError, private_directory, read_input
from trial_gate import Window, authorize, consume, load_state
from trial_material import BODY_SIZE, fixture
import trial_origin
from trial_origin import FILE_PATH
from trial_process import phase, supervision, traced
from trial_profile import pilot, ports, profile
from trial_result import metrics, publish
from trial_state import local_answers, sha
import trial_trace
from vps import tls_context


def curl_config(item, material, origin_port, remaining):
    # Only canonical numbers, a generated pin and hex credentials are variable.
    # Keep curl settings in its private input pipe and the response in memory.
    seconds = min(20, int(remaining()))
    if seconds < 1:
        raise SetupError("window")
    authority = material.origin if origin_port == 443 else f"{material.origin}:{origin_port}"
    options = [
        'silent', 'fail', 'proto = "=https"', 'noproxy = ""', 'no-location', 'retry = 0',
        f'max-time = {seconds}', f'connect-timeout = {min(5, seconds)}',
        f'max-filesize = {BODY_SIZE}', 'http1.1', 'tlsv1.3', 'include', 'suppress-connect-headers',
        'header = "Connection: close"', 'header = "User-Agent:"', 'header = "Accept:"',
        'cacert = "origin.pem"', 'capath = "empty"', f'pinnedpubkey = "{material.pin}"',
        f'proxy = "{item.protocol}://127.0.0.1:{item.port}"',
    ]
    if item.protocol == "https":
        options.extend(['proxy-basic', 'proxy-cacert = "listener-ca.pem"', 'proxy-capath = "empty"'])
    elif item.protocol == "socks5":
        options.append('socks5-basic')
    else:
        raise SetupError("profile-protocol")
    options.append(f'url = "https://{authority}{FILE_PATH}"')
    return ("\n".join(options) + "\n").encode("ascii") + b'proxy-user = "' + item.credential + b'"\n'


def verify_response(data, material):
    header, marker, body = data.partition(b"\r\n\r\n")
    expected = (b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: text/plain\r\n"
                b"Cache-Control: no-store\r\nConnection: close")
    if (not marker or header != expected or len(body) != BODY_SIZE
            or sha(body) != material.sha or body != material.body):
        raise SetupError("download-content")


def transfer(binary, item, material, origin_port, check, verify):
    binary.check()
    item.check()
    verify()
    with traced(check, item.root, binary=binary) as proxy:
        pid, handle = proxy.ready(check, binary, item.port)
        try:
            with traced(check, item.root) as curl:
                binary.check()
                item.check()
                verify()
                budget = phase(check, 20, "client-timeout")
                config = curl_config(item, material, origin_port, budget)
                proxy.alive(handle)
                if trial_trace.ready(proxy.trace(), item.port) != pid:
                    raise SetupError("listener-owner")
                budget()
                curl.send(config)
                data = curl.finish(budget, "client-transfer", BODY_SIZE + 512, lambda: proxy.alive(handle))
                trial_trace.client(curl.trace(), item.port)
                verify_response(data, material)
            check()
            proxy.alive(handle)
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            proxy.finish(phase(check, 3, "listener-timeout"), "listener-stop")
            trial_trace.listener(proxy.trace(), pid, item.port, material.origin, origin_port)
        finally:
            os.close(handle)
    item.check()
    binary.check()
    verify()
    check()


def pair(binary, material, origin_port, check, verify, completed):
    for protocol in ("https", "socks5"):
        check()
        with profile(binary, material, protocol, origin_port=origin_port) as item:
            transfer(binary, item, material, origin_port, check, verify)
        check()
        completed.append(protocol)


def require_both(completed):
    if completed != ["https", "socks5"]:
        raise SetupError("client-counts")


class Rehearsal:
    """One owned origin. Its failure stops the pair and vice versa."""

    def __init__(self):
        self.window = Window(time.time() - 1, time.time() + 60)
        self.stopped = threading.Event()
        self.counts = trial_origin.Counts()

    def remaining(self):
        if self.stopped.is_set():
            raise SetupError("origin-rehearsal")
        return self.window.remaining()

    def origin(self, listener, context, material):
        try:
            trial_origin.serve(listener, context, material, self, self.counts)
        except Exception:
            self.stopped.set()

    def run(self, binary, material, context, completed):
        with supervision(self) as check, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            thread = threading.Thread(target=self.origin, args=(listener, context, material))
            thread.start()
            try:
                pair(binary, material, port, check, check, completed)
                require_both(completed)
                while thread.is_alive():
                    thread.join(min(check(), 0.05))
                check()
                if self.counts != trial_origin.Counts(2, 2, 2, 2):
                    raise SetupError("origin-counts")
            except BaseException:
                self.stopped.set()
                thread.join()
                raise


def summary(label, status, material, completed, stats, decision=None):
    elapsed, peak = stats
    binding = f" handoff_sha256={decision.handoff} decision_sha256={decision.digest}" if decision else ""
    print(f"{label} result={status} https={completed.count('https')} socks5={completed.count('socks5')} "
          f"verified_bytes={len(completed) * BODY_SIZE} expected_sha256={material.sha} "
          f"elapsed_ms={elapsed} peak_kib={peak}{binding}", flush=True)


def rehearse():
    material, key = fixture()
    context = tls_context(material, key)
    completed = []
    started = time.monotonic()
    status = "HOLD"
    try:
        with pilot() as binary:
            Rehearsal().run(binary, material, context, completed)
        status = "OK"
    finally:
        summary("Loopback", status, material, completed, metrics(started, children=True))


def listener_record(material):
    https, socks = ports(material)
    return f"https {https}\nsocks5 {socks}\n".encode("ascii")


def run(path):
    expected, = local_answers("Independently confirmed decision SHA-256")
    root, material = load_state(path)
    decision = authorize(root, material, expected)
    identity = root.lstat()
    files = {
        "handoff.txt": material.encode(),
        "handoff.sha256": (decision.handoff + "\n").encode("ascii"),
        "binary.sha256": (decision.binary + "\n").encode("ascii"),
        "listeners.txt": listener_record(material),
    }

    def verify():
        if (not os.path.samestat(private_directory(root).lstat(), identity)
                or set(os.listdir(root)) != set(files) | {"decision.txt"}
                or authorize(root, material, expected) != decision):
            raise SetupError("client-state")
        for name, data in files.items():
            if read_input(root / name, len(data)) != data:
                raise SetupError("client-state")

    verify()
    with pilot(decision.binary) as binary:
        verify()
        started = time.monotonic()
        completed = []
        status = "HOLD"
        stats = None
        try:
            window = consume(root, decision)
            files["used"] = (decision.digest + "\n").encode("ascii")
            with supervision(window) as check:
                verify()
                pair(binary, material, 443, check, verify, completed)
                require_both(completed)
                verify()
            window.remaining()
            stats = metrics(started, children=True)
            publish(root, "client", decision, material, tuple(completed), stats, window)
            status = "OK"
        finally:
            summary("Client", status, material, completed, stats or metrics(started, children=True), decision)
