"""Opt-in Linux trial with verified builds and private synthetic TCP peers."""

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


class TrialFailure(RuntimeError):
    pass


def require(condition, stage):
    if not condition:
        raise TrialFailure(stage)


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


def trial(candidate, previous, root, *, legacy=False):
    with socket.create_server((LOCAL, 0)) as origin, socket.create_server(("127.0.0.2", 0)) as blocked:
        origin.settimeout(TIMEOUT)
        with socket.create_server((LOCAL, 0)) as reserve:
            address = reserve.getsockname()
            common = f"proxy 1\nlisten http {authority(reserve)}\nallow {authority(origin)}\n"
            backup = root / "previous.conf"
            if previous is not None:
                backup.write_text(common + "default direct\n")
            config = root / "proxy.conf"
            config.write_text(common + f"allow {authority(blocked)}\npolicy policy.wvx\n")
            policy = root / "policy.wvx"
            policy.write_text(
                "wayvex 1 100 10\ncandidate local direct\ncandidate stop reject\n"
                "group yes local\ngroup no stop\nrule block ip 127.0.0.2 no\ndefault yes\n"
            )
            # Keep the listener occupied during the offline checks.
            checks = [
                (["explain", policy, "ip", "127.0.0.2"],
                 b"rule=block group=no candidate=stop action=reject reason=first-match/explicit-reject\n")
            ]
            if not legacy:
                checks.extend([(["check", config], b"valid proxy configuration\n"),
                               (["inspect", config], REPORT)])
            for args, expected in checks:
                result = subprocess.run([candidate, *args], capture_output=True, timeout=TIMEOUT)
                require((result.returncode, result.stdout, result.stderr) == (0, expected, b""), args[0])

        serve(candidate, config, address, origin, blocked)
        if previous is None:
            return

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


def proxy_version(binary, role):
    releases = {f"0.2.0-alpha.{n}\n".encode(): n for n in (2, 3, 4)}
    result = subprocess.run([binary, "--version"], capture_output=True, timeout=TIMEOUT)
    require(result.returncode == 0 and not result.stderr, "version check")
    require(result.stdout in releases, "unexpected binary version")
    # Both executables report the same version. Without FILE, serve only prints usage.
    usage = subprocess.run([binary, "serve"], capture_output=True, timeout=TIMEOUT)
    require((usage.returncode, usage.stdout, usage.stderr) == (2, b"", b"Usage: wayvex serve FILE\n"),
            f"{role} must be the proxy executable")
    return releases[result.stdout]


class TrialParser(argparse.ArgumentParser):
    def error(self, message=None):
        # argparse's default diagnostic can include private paths.
        self.exit(2, self.format_usage())


def main():
    parser = TrialParser(description=__doc__, allow_abbrev=False, prog="test_first_use.py",
                         usage="%(prog)s --smoke CANDIDATE | %(prog)s CANDIDATE PREVIOUS")
    parser.add_argument("--smoke", action="store_true", help="try one build without testing rollback")
    parser.add_argument("candidate", type=Path)
    parser.add_argument("previous", type=Path, nargs="?")
    args = parser.parse_args()
    if args.smoke != (args.previous is None):
        parser.error()
    label = "Smoke" if args.smoke else "A67"
    try:
        candidate = args.candidate.resolve(strict=True)
        previous = args.previous.resolve(strict=True) if args.previous else None
        if previous is not None:
            require(not candidate.samefile(previous), "distinct builds required")
        current = proxy_version(candidate, "candidate")
        if previous is not None:
            require(current > proxy_version(previous, "previous"), "unexpected binary version")
        with tempfile.TemporaryDirectory() as directory:
            trial(candidate, previous, Path(directory), legacy=current == 2)
    except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
        reason = error if isinstance(error, TrialFailure) else type(error).__name__
        parser.exit(1, f"{label} failed: {reason}\n")
    print("Smoke passed (HTTP 200, HTTP 403 by rule block, clean shutdown)" if args.smoke else "A67 passed")


if __name__ == "__main__":
    main()
