"""Prepare a private two-host HTTPS origin. See TWO_HOST.zh-CN.md."""

import os
from pathlib import Path
import sys

if __name__ == "__main__" and sys.version_info < (3, 11):
    print("HOLD stage=python-3.11", file=sys.stderr)
    sys.exit(3)

try:
    import ssl
    from trial_material import decode, fixture, issue, verify_key
    from trial_state import SetupError, cli, create_state, host_check, local_answers, sha
except ImportError:
    if __name__ != "__main__":
        raise
    print("HOLD stage=python-3.11-cryptography-43", file=sys.stderr)
    sys.exit(3)

USAGE = "./proxy/two-host vps --check | prepare NEW_STATE"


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


def main(argv):
    if argv != ["--check"] and not (len(argv) == 2 and argv[0] == "prepare"):
        print(USAGE, file=sys.stderr)
        return 2
    host_check()
    port_permission()
    if argv == ["--check"]:
        tls_context(*fixture())
        print("Offline prerequisites OK bind=unknown live=HOLD")
    else:
        prepare(Path(argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main, sys.argv[1:]))
