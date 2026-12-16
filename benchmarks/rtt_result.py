"""Extract RTT observations and loss statistics from standard ping output."""

from __future__ import annotations

import re
from typing import Any

from benchmarks.common import summarize

_RTT = re.compile(r"\btime(?P<bound>[=<])([0-9]+(?:\.[0-9]+)?)\s*ms\b", re.IGNORECASE)
_LOSS = re.compile(r"([0-9]+(?:\.[0-9]+)?)%\s*packet loss", re.IGNORECASE)
_COUNTS = re.compile(r"(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets )?received", re.IGNORECASE)


def parse_ping(output: str, *, expected_probes: int | None = None) -> dict[str, Any]:
    matches = list(_RTT.finditer(output))
    rtts = [float(match.group(2)) for match in matches]
    if any(value < 0 for value in rtts):
        raise ValueError("ping RTT values must be non-negative")
    loss_match = _LOSS.search(output)
    if loss_match is None:
        raise ValueError("ping output is missing packet loss summary")
    loss_percent = float(loss_match.group(1))
    if not 0 <= loss_percent <= 100:
        raise ValueError("ping packet loss must be between 0 and 100 percent")
    count_match = _COUNTS.search(output)
    if expected_probes is not None and (
        count_match is None or int(count_match.group(1)) != expected_probes
    ):
        raise ValueError("ping output does not match the expected sent probe count")
    if count_match is not None:
        transmitted, received = (int(value) for value in count_match.groups())
        if received > transmitted or len(rtts) != received:
            raise ValueError("ping RTT sample count does not match its transmitted/received summary")
    if not rtts and loss_percent < 100:
        raise ValueError("ping output reports received probes but contains no RTT samples")
    return {
        "probe_count": len(rtts),
        "loss_percent": loss_percent,
        "rtt_ms": summarize(rtts) if rtts else None,
        "rtt_observations_ms": rtts,
        "upper_bound_samples": sum(match.group("bound") == "<" for match in matches),
    }
