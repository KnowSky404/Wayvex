"""Opt-in Alpha.4 recovery trials for a trusted binary on owned Linux loopback."""

import hashlib
import json
import time
import unittest

from beta1_loopback import BINARY, CAPACITY, Workload


# One exchange sends 64 payload bytes in each direction per tunnel.
ROUND_TRIP = 2 * 64


class Recovery(Workload):
    def setUp(self):
        super().setUp()
        with BINARY.open("rb") as binary:
            self.digest = hashlib.file_digest(binary, "sha256").hexdigest()
        self.start()
        self.normal = (self.root / "proxy.conf").read_text()
        self.idle = self.resources()["fds"]
        self.started = time.monotonic()

    def expect_closed(self, pairs):
        for client, peer in pairs:
            for sock in (client, peer):
                self.assertEqual(sock.recv(1), b"")
                sock.close()

    def verify_restored(self, generation, admitted, payload, cycles):
        self.assertEqual(self.resources()["fds"], self.idle)
        pair = self.establish()
        self.exchange([pair])
        for sock in pair:
            sock.close()
        self.stats(generation=generation, active=0, pending=0, closed=admitted + 1,
                   admitted=admitted + 1, payload_bytes=payload + ROUND_TRIP)
        self.assertEqual(self.resources()["fds"], self.idle)
        self.stop()
        print(json.dumps(dict(test=self.id(), binary_sha256=self.digest,
                              elapsed_s=round(time.monotonic() - self.started, 2),
                              cycles=cycles, admitted=admitted + 1, generation=generation)),
              flush=True)

    def test_repeated_recovery(self):
        denied = self.normal.replace("default direct", "policy deny.wvx")
        (self.root / "deny.wvx").write_text(
            "wayvex 1 0 0\ncandidate stop reject\ngroup safe stop\ndefault safe\n"
        )
        admitted = payload = 0
        cycles = 128
        for cycle in range(cycles):
            generation = 1 + 2 * cycle
            active = (1, 16, 31, 32)[cycle % 4]
            pairs = [self.establish() for _ in range(active)]
            pending = [self.client() for _ in range(CAPACITY - active)]
            admitted += CAPACITY
            self.stats(generation=generation, active=active, pending=len(pending), admitted=admitted)
            with self.client() as extra:
                self.assertEqual(extra.recv(1), b"")
            self.stats(overflow=cycle + 1)
            self.reload("invalid", generation, False)
            self.exchange(pairs)
            payload += active * ROUND_TRIP
            self.stats(generation=generation, active=active, pending=len(pending), payload_bytes=payload)
            self.reload(denied, generation + 1)
            for sock in pending:
                self.assertEqual(sock.recv(1), b"")
                sock.close()
            self.expect_closed(pairs)
            self.stats(generation=generation + 1, closed=admitted, pending=0, active=0)
            self.reject(self.head + b"\r\n", 403)
            self.no_dial()
            admitted += 1
            self.reload(self.normal, generation + 2)
            self.stats(generation=generation + 2, closed=admitted, pending=0, active=0,
                       admitted=admitted, payload_bytes=payload)
            self.assertEqual(self.resources()["fds"], self.idle)
        self.verify_restored(1 + 2 * cycles, admitted, payload, cycles)

    def test_idle_is_per_session(self):
        cycles = 16
        half = CAPACITY // 2
        live = [self.establish() for _ in range(half)]
        payload = 0
        for cycle in range(cycles):
            silent = [self.establish() for _ in range(half)]
            self.stats(generation=1, active=CAPACITY, pending=0, closed=cycle * half)
            self.assertEqual(self.resources()["fds"], self.idle + 2 * CAPACITY)
            # Keep half the tunnels busy across both sides of the 30-second idle limit.
            start = time.monotonic()
            for tick in (0, 8, 16, 24, 33):
                time.sleep(max(0, start + tick - time.monotonic()))
                if tick == 16:
                    self.reload("invalid", 1, False)
                self.exchange(live)
                payload += half * ROUND_TRIP
                self.stats(generation=1, active=half if tick == 33 else CAPACITY,
                           pending=0, payload_bytes=payload, admitted=(cycle + 2) * half)
            self.expect_closed(silent)
            self.assertEqual(self.resources()["fds"], self.idle + 2 * half)
        self.reload(self.normal, 2)
        self.expect_closed(live)
        admitted = (cycles + 1) * half
        self.stats(generation=2, active=0, pending=0, admitted=admitted, closed=admitted,
                   overflow=0, payload_bytes=payload)
        self.verify_restored(2, admitted, payload, cycles)


if __name__ == "__main__":
    unittest.main(verbosity=2)
