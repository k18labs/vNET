"""Validate topology settings and measure the selected isolated datapath."""

from __future__ import annotations

import argparse
import json
import math
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from benchmarks.common import _tool_version, summarize, write_result
from benchmarks.iperf_result import parse_iperf3
from benchmarks.offered_rate import DEFAULT_OFFERED_RATE, validate_offered_rate
from benchmarks.rtt_result import parse_ping

SCENARIOS = {
    "wireguard_overlay": {"ipv4", "ipv6"},
    "gateway_ipv4_nat": {"ipv4"},
    "gateway_default_deny_filtering": {"ipv4", "ipv6"},
}
IPERF_PORT = 5201
RTT_INTERVAL = 0.01
RTT_PAYLOAD = 56


def decimal(text: str) -> int:
    value = int(text)
    if str(value) != text:
        raise argparse.ArgumentTypeError("must be a decimal integer without extra characters")
    return value


def parse_options() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("family", choices=("ipv4", "ipv6"))
    parser.add_argument("mtu", type=decimal, metavar="MTU")
    parser.add_argument("payload", type=decimal)
    parser.add_argument("flows", type=decimal)
    parser.add_argument("duration", type=decimal)
    parser.add_argument("warmup", type=decimal)
    parser.add_argument("probes", type=decimal)
    parser.add_argument("iterations", type=decimal)
    parser.add_argument(
        "--offered-rate", default=os.environ.get("VNET_BENCH_UDP_RATE", DEFAULT_OFFERED_RATE),
        help="bounded iperf3 UDP rate per flow (default: %(default)s)",
    )
    parser.add_argument("--measure", nargs=5, metavar=("OUTPUT", "CLIENT", "SERVER", "SOURCE", "DESTINATION"))
    parser.add_argument("--rules", type=Path, help="file containing the applied nftables ruleset")
    parser.add_argument("--denied-echo", help="destination of the verified denied echo request")
    options = parser.parse_args()

    try:
        options.offered_rate = validate_offered_rate(options.offered_rate)
    except ValueError as error:
        parser.error(str(error))

    if options.family not in SCENARIOS[options.scenario]:
        parser.error(f"family {options.family} is unsupported for {options.scenario}")
    max_mtu = 1420 if options.scenario == "wireguard_overlay" else 65535
    payload_overhead = 28 if options.family == "ipv4" else 48
    for name, value, low, high in (
        ("MTU", options.mtu, 1280, max_mtu),
        ("UDP payload", options.payload, 64, options.mtu - payload_overhead),
        ("parallel flows", options.flows, 1, 128),
        ("duration", options.duration, 1, 3600),
        ("warmup", options.warmup, 1, 3600),
        ("RTT probes", options.probes, 3, 10000),
        ("iterations", options.iterations, 1, 100),
    ):
        if not low <= value <= high:
            parser.error(f"{name} must be an integer from {low} to {high}")
    is_gateway = options.scenario.startswith("gateway_")
    if options.measure and is_gateway != (options.rules is not None):
        parser.error("only gateway measurements require the applied nftables rules")
    if options.measure and (options.scenario == "gateway_default_deny_filtering") != bool(options.denied_echo):
        parser.error("only filtering measurements require a verified denied echo destination")
    return options


def run(namespace: str, *args: str, timeout: float, allowed_codes: tuple[int, ...] = (0,)):
    result = subprocess.run(
        ["ip", "netns", "exec", namespace, *args],
        capture_output=True, text=True, timeout=timeout,
    )
    if result.returncode not in allowed_codes:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ValueError(f"{args[0]} failed in {namespace} (exit {result.returncode}): {detail}")
    return result.stdout


def collect_traffic(options: argparse.Namespace, client: str, server: str,
                    source: str, destination: str) -> list[dict]:
    version = f"-{options.family[-1]}"
    command = [
        "iperf3", version, "-c", destination, "-B", source, "-p", str(IPERF_PORT),
        "-u", "-b", options.offered_rate, "-l", str(options.payload), "-P", str(options.flows),
        "--connect-timeout", "2000",
    ]
    samples = []
    with subprocess.Popen(
        ["ip", "netns", "exec", server, "iperf3", "-s", version,
         "-B", destination, "-p", str(IPERF_PORT)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    ) as listener:
        try:
            deadline = time.monotonic() + 5
            while not run(server, "ss", "-Hlt", "sport", "=", f":{IPERF_PORT}", timeout=2):
                if listener.poll() is not None:
                    raise ValueError(f"iperf3 server failed: {listener.stderr.read().strip()}")
                if time.monotonic() >= deadline:
                    raise ValueError("iperf3 server did not start listening")
                time.sleep(0.05)

            for iteration in range(1, options.iterations + 1):
                run(client, *command, "-t", str(options.warmup), timeout=options.warmup + 10)
                raw = run(
                    client, *command, "-t", str(options.duration), "-J",
                    timeout=options.duration + 10,
                )
                metrics = parse_iperf3(raw)
                if metrics["protocol"] != "UDP" or metrics["parallel_streams"] != options.flows:
                    raise ValueError("iperf3 protocol or flow count does not match the scenario")
                samples.append({"datapath": options.scenario, "iteration": iteration, **metrics})
        finally:
            listener.kill()
    return samples


def measure(options: argparse.Namespace) -> None:
    output, client, server, source, destination = options.measure
    samples = collect_traffic(options, client, server, source, destination)
    ping_deadline = math.ceil(RTT_INTERVAL * options.probes) + 5
    ping = run(
        client, "ping", f"-{options.family[-1]}", "-n", "-I", source,
        "-s", str(RTT_PAYLOAD), "-i", str(RTT_INTERVAL), "-c", str(options.probes),
        "-w", str(ping_deadline), destination,
        timeout=ping_deadline + 2, allowed_codes=(0, 1),
    )
    rtt = parse_ping(ping, expected_probes=options.probes)
    summary = {
        "throughput_mbps": summarize([sample["throughput_mbps"] for sample in samples]),
        "rtt": rtt,
    }
    for field in ("packets_per_second", "offered_packets_per_second"):
        rates = [sample[field] for sample in samples if sample[field] is not None]
        summary[field] = summarize(rates) if rates else None
    scenario = {
        "name": options.scenario,
        "dataplane": "isolated_linux_kernel",
        "family": options.family,
        "source": source,
        "destination": destination,
        "mtu_bytes": options.mtu,
        "udp_payload_bytes": options.payload,
        "parallel_flows": options.flows,
        "warmup_seconds": options.warmup,
        "measurement_seconds": options.duration,
        "iterations_per_path": options.iterations,
        "rtt_probes_per_path": options.probes,
        "rtt_payload_bytes": RTT_PAYLOAD,
        "rtt_interval_seconds": RTT_INTERVAL,
        "ping_version": run(client, "ping", "-V", timeout=2).split("\n", 1)[0],
        "iperf_protocol": "UDP",
        "iperf_port": IPERF_PORT,
        "iperf_bandwidth_mode": "bounded_offered_rate_per_flow",
        "offered_udp_rate": options.offered_rate,
        "encryption": "wireguard" if options.scenario == "wireguard_overlay" else "none",
        "nat": "ipv4_masquerade" if options.scenario == "gateway_ipv4_nat" else "disabled",
        "filtering": "nftables_default_deny" if options.rules else "no_benchmark_rules",
    }
    if options.rules:
        scenario["nftables_rules"] = options.rules.read_text(encoding="utf-8")
    else:
        host_prefix = 32 if options.family == "ipv4" else 128
        scenario["wireguard"] = {
            "endpoint_transport": "UDP over IPv4 veth",
            "listen_port": 51820,
            "underlay_mtu_bytes": 1500,
            "underlay_endpoints": {"client_router": "198.19.0.1", "server_router": "198.19.0.2"},
            "peer_allowed_ips": {
                "client_router": f"{destination}/{host_prefix}",
                "server_router": f"{source}/{host_prefix}",
            },
            "persistent_keepalive_seconds": 0,
            "wg_version": _tool_version("wg"),
        }
    if options.denied_echo:
        scenario["denied_echo_probe"] = {
            "destination": options.denied_echo,
            "dropped_requests": 1,
        }
    write_result(output, scenario, samples, summary)
    # Leave raw observations in the JSON document.
    print(json.dumps({
        "output": output,
        "throughput_mbps_median": summary["throughput_mbps"]["median"],
        "rtt_ms_p95": rtt["rtt_ms"]["p95"] if rtt["rtt_ms"] else None,
        "rtt_packet_loss_percent": rtt["loss_percent"],
    }))


def interrupt(signum: int, _frame) -> None:
    # A process-group signal can be followed by the shell's SIGTERM during teardown.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    settings = parse_options()
    if settings.measure:
        os.environ["LC_ALL"] = "C"
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, interrupt)
        try:
            measure(settings)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            sys.exit(f"{settings.scenario} {settings.family}: {error}")
