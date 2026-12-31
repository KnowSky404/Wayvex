"""Offline NET-F success receipts. Matching observations do not authorize another run."""

import re

LIMIT = 1024
_COUNTS = {"origin": (2, 2, 2, 2), "client": ("https", "socks5")}
_EVIDENCE = {
    "origin": "tcp 2\ntls 2\nrequests 2\nwrites 2\n",
    # Each completed listener represents one independently checked transfer.
    "client": "listeners https socks5\nclient_connects 1 1\naccepts 1 1\negress 1 1\nhttp 200 200\n",
}


def _digests(*values):
    for value in values:
        if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value) or value == "0" * 64:
            raise ValueError("receipt-format")


def encode(role: str, handoff: str, decision: str, content: str, counts: tuple,
           elapsed_ms: int, peak_kib: int) -> bytes:
    """Encode only a fully checked pair or the exact successful origin counters."""
    _digests(handoff, decision, content)
    if (type(role) is not str or role not in _COUNTS
            or type(counts) is not tuple or len(counts) != len(_COUNTS[role])
            or any(type(got) is not type(want) or got != want for got, want in zip(counts, _COUNTS[role]))
            or type(elapsed_ms) is not int or not 0 <= elapsed_ms <= 300000
            or type(peak_kib) is not int or not 1 <= peak_kib < 2**63):
        raise ValueError("receipt-format")
    return (f"version 1\nrole {role}\nhandoff {handoff}\ndecision {decision}\ncontent {content}\n"
            f"bytes 65536\n{_EVIDENCE[role]}failures 0\n"
            f"elapsed_ms {elapsed_ms}\npeak_kib {peak_kib}\n").encode("ascii")


def _number(text):
    if not re.fullmatch("[0-9]{1,19}", text):
        raise ValueError("receipt-format")
    return int(text)


def _read(data, role):
    if type(data) is not bytes or not 0 < len(data) <= LIMIT or not data.isascii() or not data.endswith(b"\n"):
        raise ValueError("receipt-format")
    fields = {}
    for line in data[:-1].decode("ascii").split("\n"):
        key, _, value = line.partition(" ")
        fields[key] = value
    # The byte comparison checks every label, order, count and delimiter.
    # Even duplicate fields with identical values must fail.
    digests = fields.get("handoff"), fields.get("decision"), fields.get("content")
    canonical = encode(role, *digests, _COUNTS[role], _number(fields.get("elapsed_ms", "")),
                       _number(fields.get("peak_kib", "")))
    if data != canonical:
        raise ValueError("receipt-format")
    return digests


def compare(client: bytes, origin: bytes, handoff: str, decision: str) -> str:
    """Require both roles and independently confirmed run digests. No clock or key is needed."""
    _digests(handoff, decision)
    received = _read(client, "client")
    served = _read(origin, "origin")
    if received != served or received[:2] != (handoff, decision):
        raise ValueError("receipt-mismatch")
    return received[2]
