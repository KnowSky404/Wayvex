"""Opt-in Linux trial with two verified builds and private synthetic TCP peers."""

import argparse
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile


TIMEOUT = 5
LOCAL = "127.0.0.1"
REPORT = (
    b"grant=1 protocol=http decision=direct dns=off runtime=unknown\n"
    b"grant=2 protocol=http decision=deny-reject dns=off runtime=unknown\n"
)
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
DENIED = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def require(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def authority(peer):
    host, port = peer.getsockname()
    return f"{host}:{port}"


def request(address, target, expected):
    name = authority(target)
    with socket.socket() as client:
        client.settimeout(TIMEOUT)
        client.connect(address)
        client.sendall(f"GET http://{name}/ HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
        if expected == OK:
            with target.accept()[0] as origin:
                origin.settimeout(TIMEOUT)
                head = f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode()
                with origin.makefile("rb") as stream:
                    require(stream.read(len(head)) == head, "forwarded request")
                origin.sendall(OK)
        with client.makefile("rb") as stream:
            require(stream.read(len(expected) + 1) == expected, "HTTP response")


def serve(binary, config, address, origin, blocked):
    with subprocess.Popen([binary, "serve", config], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            require(select.select([proc.stderr], [], [], TIMEOUT)[0], "startup timeout")
            require(os.read(proc.stderr.fileno(), 128) == b"proxy ready\n", "startup")
            request(address, origin, OK)
            request(address, blocked, DENIED)
            require(proc.poll() is None, "premature exit")
            proc.terminate()
            output = proc.communicate(timeout=TIMEOUT)
            require(proc.returncode == 0 and output == (b"", b""), "shutdown")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    require(not select.select([origin, blocked], [], [], 0)[0], "unexpected dial")


def trial(candidate, previous, root):
    with socket.create_server((LOCAL, 0)) as origin, socket.create_server(("127.0.0.2", 0)) as blocked:
        origin.settimeout(TIMEOUT)
        with socket.create_server((LOCAL, 0)) as reserve:
            address = reserve.getsockname()
            common = f"proxy 1\nlisten http {authority(reserve)}\nallow {authority(origin)}\n"
            backup = root / "previous.conf"
            backup.write_text(common + "default direct\n")
            config = root / "proxy.conf"
            config.write_text(common + f"allow {authority(blocked)}\npolicy policy.wvx\n")
            policy = root / "policy.wvx"
            policy.write_text(
                "wayvex 1 100 10\ncandidate local direct\ncandidate stop reject\n"
                "group yes local\ngroup no stop\nrule block ip 127.0.0.2 no\ndefault yes\n"
            )
            # Keep the port occupied for both offline commands.
            for command, expected in [("check", b"valid proxy configuration\n"), ("inspect", REPORT)]:
                result = subprocess.run([candidate, command, config], capture_output=True,
                                        timeout=TIMEOUT)
                require((result.returncode, result.stdout, result.stderr) == (0, expected, b""), command)

        serve(candidate, config, address, origin, blocked)
        # Simulate an incomplete upgrade on restart, with the listener free.
        policy.unlink()
        for command in ("check", "serve"):
            result = subprocess.run([candidate, command, config], capture_output=True,
                                    timeout=TIMEOUT)
            require((result.returncode, result.stdout, result.stderr)
                    == (3, b"", b"invalid proxy configuration\n"), f"missing policy: {command}")
        require(not select.select([origin, blocked], [], [], 0)[0], "dial during failed restart")

        backup.replace(config)
        serve(previous, config, address, origin, blocked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("previous", type=Path)
    args = parser.parse_args()
    try:
        require(not args.candidate.samefile(args.previous), "distinct builds required")
        versions = []
        for binary in (args.candidate, args.previous):
            result = subprocess.run([binary.resolve(), "--version"], capture_output=True, timeout=TIMEOUT)
            require(result.returncode == 0 and not result.stderr, "version check")
            versions.append(result.stdout)
        require(versions in ([b"0.2.0-alpha.4\n", b"0.2.0-alpha.2\n"],
                             [b"0.2.0-alpha.4\n", b"0.2.0-alpha.3\n"],
                             [b"0.2.0-alpha.3\n", b"0.2.0-alpha.2\n"]),
                "unexpected binary version")
        with tempfile.TemporaryDirectory() as directory:
            trial(args.candidate.resolve(), args.previous.resolve(), Path(directory))
    except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
        parser.exit(1, f"A67 failed: {error if isinstance(error, RuntimeError) else type(error).__name__}\n")
    print("A67 passed")


if __name__ == "__main__":
    main()
