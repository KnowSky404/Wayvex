"""NET-F decision checks. The owner and independent reviewers supply the evidence."""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import math
import re

LIMIT = 2048
_OPERATIONS = ("owner", "operator", "stop", "hosts", "ownership", "route", "firewall", "isolation")
_REVIEWS = ("recovery", "code", "security")
_FIELDS = ("version", "scope", "handoff", "binary", "revision", *_OPERATIONS, "bandwidth_bps",
           *_REVIEWS, "private_acceptance", "start", "end", "decision")


@dataclass(frozen=True, repr=False, slots=True)
class Decision:
    scope: str
    handoff: str
    binary: str
    revision: str
    start: int
    end: int
    digest: str


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def _reference(value):
    return re.fullmatch("ref-[0-9a-f]{16}", value) and value != "ref-" + "0" * 16


def _binding(scope, handoff):
    if type(scope) is not str or scope not in ("private", "public") or not _digest(handoff):
        raise ValueError("decision-binding")


def hold(scope: str, handoff: str, binary: str) -> bytes:
    """Fill only the known local bindings, leaving every approval on HOLD."""
    _binding(scope, handoff)
    if not _digest(binary):
        raise ValueError("decision-binary")
    fields = dict.fromkeys(_FIELDS, "HOLD")
    fields.update(version="1", scope=scope, handoff=handoff, binary=binary)
    if scope == "private":
        fields["private_acceptance"] = "NA"
    return "".join(f"{key} {value}\n" for key, value in fields.items()).encode("ascii")


def _utc(value):
    match = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z", value)
    if not match:
        raise ValueError("decision-utc")
    try:
        return int(datetime(*map(int, match.groups()), tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise ValueError("decision-utc") from None


def _seconds(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


@dataclass(frozen=True, repr=False, slots=True)
class Plan:
    """Local checks only. No decision digest or authority to consume a run."""

    binary: str
    revision: str
    start: int
    end: int


def preview(data: bytes, expected: str, scope: str, handoff: str, expiry: float, now: float) -> Plan:
    """Check a confirmed record without requiring the window to have opened."""
    if (type(data) is not bytes or not 0 < len(data) <= LIMIT
            or not _digest(expected) or sha256(data).hexdigest() != expected):
        raise ValueError("decision-digest")
    _binding(scope, handoff)
    if not data.isascii() or not data.endswith(b"\n"):
        raise ValueError("decision-format")
    rows = data[:-1].decode("ascii").split("\n")
    if len(rows) != len(_FIELDS):
        raise ValueError("decision-format")
    fields = {}
    for key, row in zip(_FIELDS, rows):
        label, _, value = row.partition(" ")
        if label != key or not value:
            raise ValueError("decision-format")
        fields[key] = value

    if (fields["version"] != "1" or fields["scope"] != scope or fields["handoff"] != handoff
            or not _digest(fields["binary"]) or not _digest(fields["revision"])):
        raise ValueError("decision-binding")
    if (scope, fields["decision"]) not in (("private", "GO-private"), ("public", "GO-public")):
        raise ValueError("decision-hold")
    acceptance = fields["private_acceptance"]
    if (not all(_reference(fields[key]) for key in _OPERATIONS + _REVIEWS)
            or (acceptance != "NA" if scope == "private" else not _reference(acceptance))):
        raise ValueError("decision-evidence")
    rate = fields["bandwidth_bps"]
    if not re.fullmatch("[1-9][0-9]{0,12}", rate) or int(rate) > 10**12:
        raise ValueError("decision-bandwidth")

    start, end = _utc(fields["start"]), _utc(fields["end"])
    if (not _seconds(now) or not _seconds(expiry) or not 1 <= end - start <= 300
            or not now < end <= expiry):
        raise ValueError("decision-window")
    return Plan(fields["binary"], fields["revision"], start, end)


def parse(data: bytes, expected: str, scope: str, handoff: str, expiry: float, now: float) -> Decision:
    """Only an active window can yield the decision needed by the live commands."""
    plan = preview(data, expected, scope, handoff, expiry, now)
    if not plan.start <= now < plan.end:
        raise ValueError("decision-window")
    return Decision(scope, handoff, plan.binary, plan.revision, plan.start, plan.end, expected)
