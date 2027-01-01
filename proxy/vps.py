"""Prepare or serve a private two-host HTTPS origin. See TWO_HOST.zh-CN.md."""

import os
from pathlib import Path
import select
import socket
import sys
import time

if __name__ == "__main__" and sys.version_info < (3, 11):
    print("HOLD stage=python-3.11", file=sys.stderr)
    sys.exit(3)

try:
    import ssl
    from prepare_client import read_input
    from trial_gate import authorize, consume, load_state
    import trial_origin
    from trial_preflight import verify as verify_plan
    from trial_result import metrics, publish
    from trial_material import decode, fixture, issue, verify_key
    from trial_state import SetupError, cli, create_state, host_check, local_answers, sha
except ImportError:
    if __name__ != "__main__":
        raise
    print("HOLD stage=python-3.11-cryptography-43", file=sys.stderr)
    sys.exit(3)

USAGE = "./proxy/two-host vps --check | prepare NEW_STATE | verify STATE | serve STATE"


def port_permission():
    """Read the current network namespace's threshold. Do not try a bind."""
    threshold = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
    if 0 <= threshold <= 443:
        return
    capabilities = Path("/proc/self/status").read_text().splitlines()
    if 443 < threshold <= 65535:
        for line in capabilities:
            if line.startswith("CapEff:") and int(line.split()[1], 16) & (1 << 10):
                return  # existing CAP_NET_BIND_SERVICE, never grant it here
    raise SetupError("port-443-permission")


def tls_context(material, key):
    """Check that this Python TLS stack can load the exact identity, in memory."""
    verify_key(material, key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.num_tickets = 0
    with os.fdopen(os.memfd_create("wv-tls"), "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(material.leaf_pem + key)
        stream.flush()
        context.load_cert_chain(f"/proc/self/fd/{stream.fileno()}", password=b"")
    return context


def prepare(path):
    scope, origin, client = local_answers("Scope (private first, public separately)",
                                          "Origin IPv4", "Allowed client IPv4")
    try:
        material, key = issue(scope, origin, client)
    except ValueError:
        raise SetupError("scope-or-address") from None
    data = material.encode()
    digest = sha(data)
    tls_context(decode(data, digest), key)
    create_state(path, {"origin.key": key, "handoff.txt": data,
                        "handoff.sha256": (digest + "\n").encode("ascii")})
    print(f"Prepared offline handoff_sha256={digest} live=HOLD")


def check_origin(root, material, _plan):
    tls_context(material, read_input(root / "origin.key", 512))


def serve(path):
    expected, = local_answers("Independently confirmed decision SHA-256")
    root, material = load_state(path)
    decision = authorize(root, material, expected)
    if "origin.receipt" in os.listdir(root):
        raise SetupError("receipt-exists")
    private = root / "origin.key"
    identity = private.lstat()
    key = read_input(private, 512)
    context = tls_context(material, key)

    def retire():
        if (not os.path.samestat(private.lstat(), identity)
                or read_input(private, 512) != key):
            raise SetupError("key-changed")
        private.unlink()

    counts = trial_origin.Counts()
    started = time.monotonic()
    status = "HOLD"
    stats = None
    try:
        window = consume(root, decision, retire=retire)
        del key
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            window.remaining()
            try:
                listener.bind((material.origin, 443))
            except OSError:
                raise SetupError("origin-bind") from None
            if listener.getsockname() != (material.origin, 443):
                raise SetupError("origin-endpoint")
            window.remaining()
            listener.listen(1)
            window.remaining()
            # Do not keep a bound socket waiting on a full output pipe.
            if sys.stdout is None or not select.select([], [1], [], 0)[1]:
                raise SetupError("origin-ready")
            print("VPS ready", flush=True)
            try:
                trial_origin.serve(listener, context, material, window, counts)
            except OSError:
                raise SetupError("origin-transport") from None
        window.remaining()
        if counts != trial_origin.Counts(2, 2, 2, 2):
            raise SetupError("origin-counts")
        stats = metrics(started)
        observed = (counts.tcp, counts.tls, counts.requests, counts.writes)
        publish(root, "origin", decision, material, observed, stats, window)
        status = "OK"
    finally:
        elapsed, peak = stats or metrics(started)
        print(f"Origin result={status} tcp={counts.tcp} tls={counts.tls} requests={counts.requests} "
              f"writes={counts.writes} elapsed_ms={elapsed} peak_kib={peak} "
              f"handoff_sha256={decision.handoff} decision_sha256={decision.digest}", flush=True)


def main(argv):
    if argv != ["--check"] and not (len(argv) == 2 and argv[0] in ("prepare", "verify", "serve")):
        print(USAGE, file=sys.stderr)
        return 2
    host_check()
    port_permission()
    if argv == ["--check"]:
        tls_context(*fixture())
        print("Offline prerequisites OK bind=unknown live=HOLD")
    elif argv[0] == "prepare":
        prepare(Path(argv[1]))
    elif argv[0] == "verify":
        verify_plan(Path(argv[1]), "vps", check_origin)
    else:
        serve(Path(argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main, sys.argv[1:]))
