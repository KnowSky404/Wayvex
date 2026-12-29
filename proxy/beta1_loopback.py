"""Opt-in controlled trial. Pass a trusted proxy binary on an isolated Linux host."""

import hashlib
import json
from pathlib import Path
import time
import unittest

from loopback import BINARY, receive
from reload_loopback import Controls

CAPACITY = 32
ROUNDS = 100


class Workload(Controls):
    def resources(self):
        proc = Path("/proc") / str(self.pid)
        fields = {}
        for line in (proc / "status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("VmRSS", "VmHWM"):
                amount, unit = value.split()
                self.assertEqual(unit, "kB")
                fields[key] = int(amount)
        return {"fds": len(list((proc / "fd").iterdir())),
                "rss_kib": fields["VmRSS"], "peak_rss_kib": fields["VmHWM"]}

    def exchange(self, pairs):
        # Distinct synthetic payloads detect crossed streams. Queue every
        # request before echoing, then wait for every reply in the batch.
        for index, (client, _) in enumerate(pairs):
            client.sendall(bytes([index]) * 64)
        for index, (_, peer) in enumerate(pairs):
            data = receive(peer, 64)
            self.assertEqual(data, bytes([index]) * 64)
            peer.sendall(data)
        for index, (client, _) in enumerate(pairs):
            self.assertEqual(receive(client, 64), bytes([index]) * 64)


class Trial(Workload):
    def measure(self, pairs):
        for _ in range(5):
            self.exchange(pairs)
        times = []
        for _ in range(ROUNDS):
            start = time.perf_counter_ns()
            self.exchange(pairs)
            times.append(time.perf_counter_ns() - start)
        times.sort()
        return {f"p{p}_us": round(times[(p * ROUNDS + 99) // 100 - 1] / 1000, 1)
                for p in (50, 95, 99)}

    def test_capacity_and_recovery(self):
        with BINARY.open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        self.start()
        saved = (self.root / "proxy.conf").read_text()
        idle = self.resources()
        pairs = [self.establish()]
        single = self.measure(pairs)
        pairs.extend(self.establish() for _ in range(CAPACITY - 1))
        self.stats(active=CAPACITY, pending=0, overflow=0)
        full = self.measure(pairs)
        loaded = self.resources()
        self.assertEqual(loaded["fds"], idle["fds"] + 2 * CAPACITY)
        with self.client() as excess:
            self.assertEqual(excess.recv(1), b"")
        self.stats(active=CAPACITY, overflow=1)
        self.no_dial()

        self.reload("invalid", 1, False)
        self.exchange(pairs)
        self.stats(generation=1, active=CAPACITY)
        start = time.perf_counter_ns()
        self.reload(saved, 2)
        for client, peer in pairs:
            for sock in (client, peer):
                self.assertEqual(sock.recv(1), b"")
                sock.close()
        self.stats(generation=2, closed=CAPACITY, active=0, pending=0)
        restored = [self.establish() for _ in range(CAPACITY)]
        self.exchange(restored)
        recovery = time.perf_counter_ns() - start
        self.stats(active=CAPACITY, admitted=2 * CAPACITY, overflow=1)
        for client, peer in restored:
            client.close()
            peer.close()
        self.stats(active=0, pending=0, closed=2 * CAPACITY)
        drained = self.resources()
        self.assertEqual(idle["fds"], drained["fds"])
        self.stop()
        print(json.dumps({"binary_sha256": digest, "rounds": ROUNDS,
                          "batch_1": single, "batch_32": full, "idle": idle,
                          "loaded": loaded, "drained": drained,
                          "restore_32_ms": round(recovery / 1e6, 2)}, sort_keys=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
