"""Validation and normalization for iperf3 JSON output."""

from __future__ import annotations

import json
import math
from typing import Any


def parse_iperf3(document: str) -> dict[str, Any]:
    try:
        payload = json.loads(document)
    except (json.JSONDecodeError, TypeError) as error:
        raise ValueError("iperf3 output is not valid JSON") from error

    if not isinstance(payload, dict):
        raise ValueError("iperf3 output root must be a JSON object")
    start = payload.get("start", {}).get("test_start", {})
    end = payload.get("end", {})
    protocol = str(start.get("protocol", "")).upper()
    streams = start.get("num_streams")
    result = end.get("sum_received") or end.get("sum")
    if protocol not in {"TCP", "UDP"} or not isinstance(result, dict):
        raise ValueError("iperf3 output is missing a TCP/UDP end summary")
    if isinstance(streams, bool) or not isinstance(streams, int) or streams < 1:
        raise ValueError("iperf3 output is missing a positive stream count")

    def number(key: str, summary: dict[str, Any] = result) -> float | None:
        value = summary.get(key)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f"iperf3 metric {key} is not a finite number")
        return float(value)

    bits_per_second = number("bits_per_second")
    seconds = number("seconds")
    if bits_per_second is None or bits_per_second < 0:
        raise ValueError("iperf3 output is missing a valid bits_per_second metric")
    if seconds is None or seconds <= 0:
        raise ValueError("iperf3 output is missing a positive test duration")

    packets = number("packets")
    lost_packets = number("lost_packets")
    retransmits = number("retransmits")
    for name, value in (("packets", packets), ("lost_packets", lost_packets), ("retransmits", retransmits)):
        if value is not None and (value < 0 or not value.is_integer()):
            raise ValueError(f"iperf3 metric {name} must be a non-negative integer")
    if packets is not None and lost_packets is not None and lost_packets > packets:
        raise ValueError("iperf3 lost packet count exceeds total packets")

    received_packet_rate = packets / seconds if packets is not None else None
    offered_packet_rate = None
    if protocol == "UDP":
        received_packet_rate = (
            (packets - lost_packets) / seconds
            if packets is not None and lost_packets is not None else None
        )
        sender = end.get("sum_sent")
        if sender is None:
            sender = end.get("sum")
        if sender is not None:
            if not isinstance(sender, dict):
                raise ValueError("iperf3 sender summary must be an object")
            sent_packets = number("packets", sender)
            sent_seconds = number("seconds", sender)
            if sent_packets is not None and (sent_packets < 0 or not sent_packets.is_integer()):
                raise ValueError("iperf3 sender packets must be a non-negative integer")
            if sent_seconds is not None and sent_seconds <= 0:
                raise ValueError("iperf3 sender duration must be positive")
            if sent_packets is not None and sent_seconds is not None:
                offered_packet_rate = sent_packets / sent_seconds

    stream_results = end.get("streams", [])
    if not isinstance(stream_results, list):
        raise ValueError("iperf3 stream results must be a list")
    normalized_streams = []
    for index, stream in enumerate(stream_results):
        if not isinstance(stream, dict):
            raise ValueError("iperf3 stream result must be an object")
        normalized = {"index": index}
        for direction in ("sender", "receiver"):
            metrics = stream.get(direction)
            if metrics is not None:
                if not isinstance(metrics, dict):
                    raise ValueError(f"iperf3 {direction} stream result must be an object")
                rate = metrics.get("bits_per_second")
                if rate is not None:
                    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(rate) or rate < 0:
                        raise ValueError(f"iperf3 {direction} stream rate must be finite and non-negative")
                    normalized[f"{direction}_throughput_mbps"] = rate / 1_000_000
        normalized_streams.append(normalized)

    cpu = end.get("cpu_utilization_percent", {})
    if not isinstance(cpu, dict):
        raise ValueError("iperf3 CPU utilization result must be an object")
    cpu_percent = {}
    for name in ("host_total", "host_user", "host_system", "remote_total"):
        value = cpu.get(name)
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                raise ValueError(f"iperf3 CPU metric {name} must be finite and non-negative")
            cpu_percent[name] = float(value)

    output: dict[str, Any] = {
        "protocol": protocol,
        "parallel_streams": streams,
        "throughput_mbps": bits_per_second / 1_000_000,
        "duration_seconds": seconds,
        "packets_per_second": received_packet_rate,
        "packets_per_second_status": "available" if received_packet_rate is not None else "unavailable_from_iperf3_summary",
        "offered_packets_per_second": offered_packet_rate,
        "packets": int(packets) if packets is not None else None,
        "lost_packets": int(lost_packets) if lost_packets is not None else None,
        "loss_percent": (lost_packets * 100 / packets) if packets and lost_packets is not None else None,
        "retransmits": int(retransmits) if retransmits is not None else None,
        "jitter_ms": number("jitter_ms"),
        "streams": normalized_streams,
        "cpu_utilization_percent": cpu_percent if cpu_percent else None,
    }
    return output
