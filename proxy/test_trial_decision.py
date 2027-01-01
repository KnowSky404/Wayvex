"""Offline checks with synthetic records and an injected clock in 2024."""

from dataclasses import FrozenInstanceError
from hashlib import sha256
import unittest

import trial_decision as trial

HANDOFF, BINARY, REVISION = "a" * 64, "b" * 64, "c" * 64
START = 1704067200  # 2024-01-01 00:00:00 UTC
REFS = ("owner", "operator", "stop", "hosts", "ownership", "route", "firewall", "isolation",
        "recovery", "code", "security")


def record(stage="private", **changes):
    fields = dict(version="1", scope=stage, handoff=HANDOFF, binary=BINARY, revision=REVISION,
                  owner="ref-0000000000000001", operator="ref-0000000000000002", stop="ref-0000000000000003",
                  hosts="ref-0000000000000004", ownership="ref-0000000000000005", route="ref-0000000000000006",
                  firewall="ref-0000000000000007", isolation="ref-0000000000000008", bandwidth_bps="1000000",
                  recovery="ref-0000000000000009", code="ref-000000000000000a", security="ref-000000000000000b",
                  private_acceptance="NA" if stage == "private" else "ref-000000000000000c",
                  start="2024-01-01T00:00:00Z", end="2024-01-01T00:05:00Z", decision="GO-" + stage)
    fields.update(changes)
    return "".join(f"{key} {value}\n" for key, value in fields.items()).encode("ascii")


def checked(data, *, scope="private", handoff=HANDOFF, expiry=START + 300, now=START):
    return trial.parse(data, sha256(data).hexdigest(), scope, handoff, expiry, now)


class DecisionTests(unittest.TestCase):
    def test_hold_template_is_exact_and_never_accepted(self):
        for scope in ("private", "public"):
            data = trial.hold(scope, HANDOFF, BINARY)
            placeholders = dict.fromkeys((*REFS, "revision", "bandwidth_bps", "start", "end", "decision"), "HOLD")
            if scope == "public":
                placeholders["private_acceptance"] = "HOLD"
            self.assertEqual(data, record(scope, **placeholders))
            self.assertLessEqual(len(data), trial.LIMIT)
            with self.assertRaises(ValueError):
                checked(data, scope=scope)

    def test_frozen_redacted_binding_for_both_stages(self):
        for scope in ("private", "public"):
            data = record(scope)
            decision = checked(data, scope=scope)
            self.assertEqual(decision, trial.Decision(scope, HANDOFF, BINARY, REVISION, START, START + 300,
                                                      sha256(data).hexdigest()))
            self.assertNotIn(HANDOFF, repr(decision))
            self.assertIs(type(decision.end), int)
            with self.assertRaises(FrozenInstanceError):
                decision.end = START + 301

    def test_digest_checked_before_fields(self):
        digest = sha256(record()).hexdigest()
        for data in (record(binary=REVISION), record(decision="HOLD"), b"hidden\xff\x00"):
            with self.assertRaisesRegex(ValueError, "^decision-digest$"):
                trial.parse(data, digest, "private", HANDOFF, START + 300, START)
        for data in (b"", b"x" * 2049):
            with self.assertRaisesRegex(ValueError, "^decision-digest$"):
                checked(data)

    def test_all_digest_fields_require_nonzero_lowercase_sha256(self):
        for value in ("", "0" * 64, "a" * 40, "b" * 65, "A" * 64, "x" * 64, BINARY + "\n"):
            for name in ("handoff", "binary", "revision"):
                with self.assertRaises(ValueError):
                    checked(record(**{name: value}), handoff=value if name == "handoff" else HANDOFF)
            with self.assertRaises(ValueError):
                trial.hold("private", HANDOFF, value)
            with self.assertRaises(ValueError):
                trial.hold("private", value, BINARY)
        with self.assertRaises(ValueError):
            checked(record(), handoff=BINARY)

    def test_no_generic_or_cross_stage_authority(self):
        for scope in ("private", "public"):
            for decision in ("HOLD", "GO", "yes", "go-" + scope, "GO-private" if scope == "public" else "GO-public"):
                with self.assertRaises(ValueError):
                    checked(record(scope, decision=decision), scope=scope)
        with self.assertRaises(ValueError):
            checked(record("public"), scope="private")
        with self.assertRaises(ValueError):
            checked(record(private_acceptance="ref-1234567890abcdef"))
        for scope in ("loopback", "PRIVATE", "private\n", ""):
            with self.assertRaises(ValueError):
                trial.hold(scope, HANDOFF, BINARY)
            with self.assertRaises(ValueError):
                checked(record(scope), scope=scope)

    def test_every_public_evidence_reference_is_required_and_opaque(self):
        for name in (*REFS, "private_acceptance"):
            for value in ("HOLD", "NA", "ref-" + "0" * 16, "ref-" + "A" * 16, "ref-abc", "ref-" + "1" * 17,
                          "ref-0000000000000001 ", "private details", "../hidden"):
                with self.assertRaisesRegex(ValueError, "^decision-evidence$"):
                    checked(record("public", **{name: value}), scope="public")

    def test_strict_order_framing_and_unique_fields(self):
        data = record()
        lines = data.splitlines(keepends=True)
        for line in lines:
            for changed in (data.replace(line, b""), data.replace(line, line * 2)):
                with self.assertRaises(ValueError):
                    checked(changed)
        for changed in (lines[1] + lines[0] + b"".join(lines[2:]), data.replace(b"code ", b"stop "),
                        data[:-1], data + b"\n", data + b"extra field\n", data.replace(b"\n", b"\r\n"),
                        data.replace(b"operator ", b"operator\t"), data.replace(b"stop ", b"stop  "),
                        data.replace(b"1\n", b"1\x00\n"), data + b"\xff", record(version="2")):
            with self.assertRaises(ValueError):
                checked(changed)

    def test_bandwidth_decimal_limits(self):
        for rate in ("1", "1000000000000"):
            checked(record(bandwidth_bps=rate))
        for rate in ("0", "01", "1.0", "1e5", "+1", "-1", "1000000000001", "9" * 1000):
            with self.assertRaisesRegex(ValueError, "^decision-bandwidth$"):
                checked(record(bandwidth_bps=rate))

    def test_future_plan_never_authorizes_a_run(self):
        for scope in ("private", "public"):
            data = record(scope)
            args = data, sha256(data).hexdigest(), scope, HANDOFF, START + 300
            for now in (START - 1000, START - .01, START, START + 299.99):
                plan = trial.preview(*args, now)
                self.assertEqual(plan, trial.Plan(BINARY, REVISION, START, START + 300))
                self.assertNotIsInstance(plan, trial.Decision)
                self.assertFalse(hasattr(plan, "digest"))
                self.assertNotIn(BINARY, repr(plan))
                with self.assertRaises(FrozenInstanceError):
                    plan.start = 0
                if now < START:
                    with self.assertRaisesRegex(ValueError, "^decision-window$"):
                        trial.parse(*args, now)
                else:
                    self.assertIsInstance(trial.parse(*args, now), trial.Decision)

    def test_preview_still_checks_approval_bindings_and_cutoff(self):
        def preflight(data, now=START - 1, expiry=START + 300, handoff=HANDOFF, expected=None):
            return trial.preview(data, expected or sha256(data).hexdigest(), "private", handoff, expiry, now)

        for data in (trial.hold("private", HANDOFF, BINARY), record(decision="HOLD"), record("public"),
                     record(code="HOLD"), record(end="2024-01-01T00:05:01Z"), record(binary="x" * 64),
                     record(start="2024-01-01T00:05:00Z"), record(start="2023-02-29T00:00:00Z")):
            with self.assertRaises(ValueError):
                preflight(data, expiry=START + 600)
        for bad in (dict(now=START + 300), dict(now=float("nan")), dict(now=True),
                    dict(expiry=START + 299), dict(handoff=BINARY), dict(expected=BINARY)):
            with self.assertRaises(ValueError):
                preflight(record(), **bad)

    def test_active_window_and_material_expiry(self):
        checked(record(), now=START + 299.99)
        checked(record(end="2024-01-01T00:00:01Z"), now=START + 0.5, expiry=START + 1)
        for inputs in (dict(now=START - .01), dict(now=START + 300), dict(expiry=START + 299.99)):
            with self.assertRaisesRegex(ValueError, "^decision-window$"):
                checked(record(), **inputs)
        for end in ("2024-01-01T00:00:00Z", "2023-12-31T23:59:59Z", "2024-01-01T00:05:01Z"):
            with self.assertRaisesRegex(ValueError, "^decision-window$"):
                checked(record(end=end), expiry=START + 600)
        for name in ("now", "expiry"):
            for bad in (float("nan"), float("inf"), -float("inf"), None, True, str(START)):
                with self.assertRaisesRegex(ValueError, "^decision-window$"):
                    checked(record(), **{name: bad})

    def test_exact_utc_calendar(self):
        checked(record(start="2024-02-29T23:59:59Z", end="2024-03-01T00:00:00Z"),
                now=1709251199, expiry=1709251200)
        for text in ("2023-02-29T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T00:00:60Z",
                     "2024-1-01T00:00:00Z", "2024-01-01 00:00:00Z", "2024-01-01T00:00:00+00:00",
                     "2024-01-01T00:00:00.0Z", "2024-01-01T00:00:00z", "20240101T000000Z"):
            for name in ("start", "end"):
                with self.assertRaisesRegex(ValueError, "^decision-utc$"):
                    checked(record(**{name: text}))


if __name__ == "__main__":
    unittest.main()
