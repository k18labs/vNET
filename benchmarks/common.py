"""Shared result metadata and statistics for the vNET benchmark scripts."""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import stat
import subprocess
from pathlib import Path
from typing import Any


def _tool_version(name: str) -> str | None:
    executable = shutil.which(name)
    if executable is None:
        return None
    for flag in ("--version", "-V"):
        try:
            result = subprocess.run(
                [executable, flag], check=False, capture_output=True, text=True, timeout=2
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode != 0:
            continue
        text = (result.stdout or result.stderr).strip().splitlines()
        if text:
            return text[0][:300]
    return "available (version unavailable)"


def _distribution() -> str:
    try:
        fields = {}
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            match = re.match(r'([A-Z_]+)=(.*)', line)
            if match:
                fields[match.group(1)] = match.group(2).strip('"')
        return fields.get("PRETTY_NAME", platform.platform())
    except OSError:
        return platform.platform()


def _virtualization() -> dict[str, Any]:
    indicators: list[str] = []
    if os.environ.get("WSL_DISTRO_NAME") or "microsoft" in platform.release().lower():
        indicators.append("wsl")
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        indicators.append("container")
    try:
        product = Path("/sys/class/dmi/id/product_name").read_text(encoding="utf-8").strip()
        if any(token in product.lower() for token in ("virtual", "vmware", "kvm", "qemu", "hyper-v")):
            indicators.append(product)
    except OSError:
        pass
    return {
        "status": "virtualized" if indicators else "unknown",
        "indicators": indicators,
        "native_hardware_confirmed": False,
    }


def host_metadata() -> dict[str, Any]:
    """Return host facts needed to reproduce and correctly label a run."""
    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith(("model name", "hardware")) and ":" in line:
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "schema_version": 1,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "os": _distribution(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cpu": {"model": cpu_model, "logical_count": os.cpu_count()},
        "virtualization": _virtualization(),
        "tools": {name: _tool_version(name) for name in ("ip", "iperf3", "nft", "python3")},
    }


def summarize(samples: list[float]) -> dict[str, float | int]:
    """Summarize finite numeric observations with nearest-rank p95."""
    if not samples:
        raise ValueError("at least one sample is required")
    values = sorted(float(sample) for sample in samples)
    if not all(math.isfinite(value) for value in values):
        raise ValueError("samples must be finite numbers")

    def percentile(fraction: float) -> float:
        return values[max(0, math.ceil(fraction * len(values)) - 1)]

    return {
        "count": len(values),
        "min": values[0],
        "median": (values[(len(values) - 1) // 2] + values[len(values) // 2]) / 2,
        "p95": percentile(0.95),
        "max": values[-1],
        "mean": sum(values) / len(values),
    }


def write_result(
    path: str | os.PathLike[str],
    scenario: dict[str, Any],
    samples: list[dict[str, Any]],
    summary: dict[str, Any],
) -> None:
    """Write a schema-versioned result document, rejecting non-JSON metrics."""
    document = {
        "schema_version": 1,
        "host": host_metadata(),
        "scenario": scenario,
        "samples": samples,
        "summary": summary,
    }
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
    existing = None
    if os.name == "posix":
        try:
            existing = destination.stat()
        except FileNotFoundError:
            pass
    temporary_path = destination.with_name(f".{destination.name}.{secrets.token_hex(8)}.tmp")
    temporary = None
    previous_mask = None
    try:
        # Defer asynchronous cancellation until the temporary file can be cleaned up.
        if hasattr(signal, "pthread_sigmask"):
            previous_mask = signal.pthread_sigmask(
                signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP},
            )
        try:
            # Keep staged data private until the replacement's permissions are restored.
            opener = (lambda path, flags: os.open(path, flags, 0o600)) if existing else None
            temporary = open(temporary_path, "x", encoding="utf-8", opener=opener)
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        with temporary:
            temporary.write(content)
            temporary.flush()
            fd = temporary.fileno()
            if existing is not None:
                current = os.fstat(fd)
                owner = (existing.st_uid, existing.st_gid)
                if owner != (current.st_uid, current.st_gid):
                    os.fchown(fd, *owner)
                os.fchmod(fd, stat.S_IMODE(existing.st_mode))
            os.fsync(fd)
        os.replace(temporary_path, destination)
    finally:
        if temporary is not None:
            temporary.close()
            temporary_path.unlink(missing_ok=True)
