"""Run independent vNET scenarios and write a manifest of their results."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from benchmarks.common import write_result
from benchmarks.local_process import REPO_ROOT, StopRequest


DEFAULT_SCENARIOS = ("idle-agent", "routing", "overlay", "gateway-nat",
                     "gateway-filtering", "endpoint-creation")
GATEWAY_SCENARIOS = ("gateway-nat", "gateway-filtering")


@dataclass(frozen=True)
class Invocation:
    script: str
    arguments: tuple[str | Path, ...]
    result_name: str
    files: tuple[tuple[str, str | None], ...]


def bounded_integer(minimum: int, maximum: int):
    def parse(value: str) -> int:
        number = int(value)
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"expected an integer from {minimum} to {maximum}")
        return number

    return parse


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenarios", nargs="*", metavar="SCENARIO",
                        help="idle-agent, routing, overlay, gateway, gateway-nat, gateway-filtering, endpoint-creation")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "target/benchmarks",
                        help="parent directory for a new run directory")
    parser.add_argument("--vnet-binary", type=Path, default=REPO_ROOT / "target/release/vnet")
    parser.add_argument("--agent-binary", type=Path, default=REPO_ROOT / "target/release/vnet-agent")
    parser.add_argument("--family", choices=("ipv4", "ipv6", "both"), default="both",
                        help="address families for dual-stack scenarios")
    parser.add_argument("--traffic-seconds", type=bounded_integer(1, 3600), default=30)
    parser.add_argument("--flows", type=bounded_integer(1, 128), default=1)
    parser.add_argument("--idle-warmup", type=bounded_integer(0, 3600), default=30)
    parser.add_argument("--idle-seconds", type=bounded_integer(1, 3600), default=60)
    parser.add_argument("--endpoint-iterations", type=bounded_integer(3, 200), default=20)
    options = parser.parse_args()
    scenarios = []
    for name in options.scenarios or DEFAULT_SCENARIOS:
        if name == "gateway":
            scenarios.extend(GATEWAY_SCENARIOS)
        elif name in DEFAULT_SCENARIOS:
            scenarios.append(name)
        else:
            parser.error(f"unknown scenario: {name}")
    options.scenarios = tuple(dict.fromkeys(scenarios))
    return options


def invocations(options: argparse.Namespace, directory: Path) -> dict[str, Invocation]:
    families = ("ipv4", "ipv6") if options.family == "both" else (options.family,)
    traffic = (str(options.traffic_seconds), str(options.flows))

    def filenames(prefix: str) -> tuple[tuple[str, str], ...]:
        return tuple((f"{prefix}-{family}.json", family) for family in families)

    return {
        "idle-agent": Invocation(
            "idle_agent.sh",
            (options.agent_binary.resolve(), str(options.idle_warmup), str(options.idle_seconds),
             directory / "idle-agent.json"),
            "idle_agent", (("idle-agent.json", None),),
        ),
        "routing": Invocation(
            "routing.sh", (options.vnet_binary.resolve(), directory, options.family, *traffic),
            "native_routing_comparison", filenames("routing"),
        ),
        "overlay": Invocation(
            "overlay.sh", (directory, options.family, *traffic),
            "wireguard_overlay", filenames("overlay"),
        ),
        "gateway-nat": Invocation(
            "gateway.sh", ("nat", directory, "ipv4", *traffic),
            "gateway_ipv4_nat", (("gateway-nat-ipv4.json", "ipv4"),),
        ),
        "gateway-filtering": Invocation(
            "gateway.sh", ("filtering", directory, options.family, *traffic),
            "gateway_default_deny_filtering", filenames("gateway-filtering"),
        ),
        "endpoint-creation": Invocation(
            "endpoint_creation.sh",
            (options.vnet_binary.resolve(), str(options.endpoint_iterations),
             directory / "endpoint-creation.json"),
            "local_endpoint_creation", (("endpoint-creation.json", "ipv4"),),
        ),
    }


def reject_nonfinite(value: str):
    raise ValueError(f"non-finite value {value}")


def validate_result(path: Path, scenario: str, expected_family: str | None) -> None:
    result = json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_nonfinite)
    if (
        not isinstance(result, dict)
        or result.get("schema_version") != 1
        or not isinstance(result.get("host"), dict)
        or not isinstance(result.get("scenario"), dict)
        or result["scenario"].get("name") != scenario
        or not isinstance(result.get("samples"), list)
        or not isinstance(result.get("summary"), dict)
    ):
        raise ValueError(f"expected a schema-version-1 result for {scenario}")
    found_family = result["scenario"].get("family")
    if found_family != expected_family:
        expected = expected_family if expected_family is not None else "none"
        found = found_family if found_family is not None else "none"
        raise ValueError(f"expected family {expected}, got {found}")


def run_scenario(name: str, invocation: Invocation, directory: Path, stop: StopRequest) -> dict:
    log = f"{name}.log"
    entry = {"name": name, "status": "failed", "exit_code": None, "log": log,
             "results": [], "errors": []}
    with (directory / log).open("w", encoding="utf-8") as transcript:
        try:
            with subprocess.Popen(
                ["bash", REPO_ROOT / "benchmarks" / invocation.script, *invocation.arguments],
                cwd=REPO_ROOT, stdout=transcript, stderr=subprocess.STDOUT, start_new_session=True,
            ) as child:
                relayed = False
                while True:
                    try:
                        entry["exit_code"] = child.wait(timeout=0.2)
                        break
                    except subprocess.TimeoutExpired:
                        if stop.pending is not None and not relayed:
                            try:
                                os.killpg(child.pid, signal.SIGTERM)
                            except ProcessLookupError:
                                pass
                            relayed = True
        except OSError as error:
            entry["errors"].append(str(error))
            print(error, file=transcript)

    for filename, family in invocation.files:
        try:
            validate_result(directory / filename, invocation.result_name, family)
        except (OSError, ValueError) as error:
            entry["errors"].append(f"{filename}: {error}")
        else:
            entry["results"].append(filename)
    if stop.pending is not None:
        entry["status"] = "interrupted"
    elif entry["exit_code"] == 0 and not entry["errors"]:
        entry["status"] = "passed"
    print(f"{name}: {entry['status']} ({directory / log})", flush=True)
    return entry


def main() -> None:
    options = parse_args()
    stop = StopRequest()
    parent = options.output_dir.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    print(f"benchmark results: {directory}", flush=True)
    configured = invocations(options, directory)
    entries = []
    for name in options.scenarios:
        if stop.pending is not None:
            break
        entries.append(run_scenario(name, configured[name], directory, stop))

    summary = {status: sum(entry["status"] == status for entry in entries)
               for status in ("passed", "failed", "interrupted")}
    summary["not_run"] = len(options.scenarios) - len(entries)
    manifest = directory / "manifest.json"
    write_result(
        manifest,
        {"name": "benchmark_manifest", "selected": options.scenarios, "dual_stack_family": options.family},
        entries, summary,
    )
    print(f"manifest: {manifest}")
    stop.check()
    if summary["failed"]:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        sys.exit(f"benchmark runner: {error}")
