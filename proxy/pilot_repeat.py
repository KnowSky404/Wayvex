"""Optional repeated curl and Git checks on owned pilot 4 loopback services."""

import os
import select
import time
import unittest

from pilot_clients import DENY
from pilot_site_clients import SiteFixture


class RepeatedClients(SiteFixture):
    def wait_alive(self, seconds):
        # A readable pidfd means the original listener exited, even if its PID is reused.
        ready, _, _ = select.select([self.tracee], [], [], max(0, seconds))
        self.assertFalse(ready, "listener stopped during the run")

    def drained(self, generation, allowed, denied):
        self.assertEqual(self.arrivals, allowed)
        self.stats(generation=generation, admitted=allowed + denied, closed=allowed + denied,
                   pending=0, active=0, overflow=0)

    def exercise_listener(self, socks):
        self.launch_site(socks)
        start = time.monotonic()
        idle_fds = []
        generation = 1
        allowed = denied = 0
        invalid = self.text.replace("site origin.test:443", "site *.test:443")
        self.assertTrue(invalid != self.text)
        for cycle in range(1, 101):
            if cycle == 51:
                # Leave the listener quiet for longer than one session's idle limit.
                self.wait_alive(36)
            began = time.monotonic()
            if cycle % 20 == 0:
                # A malformed replacement must leave the withdrawal in force.
                self.policy.write_text(DENY)
                generation += 1
                self.reload(self.text, generation)
                self.reload(invalid, generation, valid=False)
                self.rejected(97 if socks else 22)
                denied += 2
                self.drained(generation, allowed, denied)
                self.policy.write_text(self.allow)
                generation += 1
                self.reload(self.text, generation)
            for tool in (("curl", "git") if cycle % 2 else ("git", "curl")):
                self.allowed(tool)
                allowed += 1
            self.drained(generation, allowed, denied)
            if cycle % 20 == 0:
                idle_fds.append(len(os.listdir(f"/proc/{self.pid}/fd")))
            if cycle < 100:
                self.wait_alive(3 - (time.monotonic() - began))

        self.assertGreater(time.monotonic() - start, 300)
        self.assertEqual((allowed, denied, generation), (200, 10, 11))
        self.assertLessEqual(idle_fds[-1], idle_fds[0])
        self.verify_gateway_only(allowed)

    def test_https(self):
        self.exercise_listener(False)

    def test_socks5h(self):
        self.exercise_listener(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
