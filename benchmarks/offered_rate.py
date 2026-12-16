"""Validate a bounded iperf3 UDP offered rate."""

from __future__ import annotations

import re

DEFAULT_OFFERED_RATE = "10G"
_RATE = re.compile(r"([1-9][0-9]*)([KMG]?)\Z")
_UNIT_SCALE = {"": 1, "K": 1_000, "M": 1_000_000, "G": 1_000_000_000}
_MAX_BITS_PER_SECOND = 1_000_000_000_000


def validate_offered_rate(value: str) -> str:
    """Return an integer iperf rate, accepting at most 1000G bit/s."""
    match = _RATE.fullmatch(value)
    if match is None:
        raise ValueError("offered UDP rate must be a positive integer with optional K, M, or G suffix")
    amount, unit = match.groups()
    if int(amount) * _UNIT_SCALE[unit] > _MAX_BITS_PER_SECOND:
        raise ValueError("offered UDP rate must not exceed 1000G")
    return value
