"""Cancellation and path helpers for benchmarks that own local processes."""

import argparse
import os
import signal
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


def executable(argument: str) -> Path:
    path = Path(argument).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise argparse.ArgumentTypeError(f"executable not found: {path}")
    return path


class StopRequest:
    """Remember cancellation while an owned child is starting or finishing."""

    def __init__(self):
        self.pending = None
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, self.receive)

    def receive(self, signum, _frame):
        if self.pending is None:
            self.pending = signum

    def check(self):
        if self.pending is not None:
            raise SystemExit(128 + self.pending)
