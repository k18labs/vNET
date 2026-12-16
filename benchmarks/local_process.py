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
        self.signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        self.publishing = False
        for signum in self.signals:
            signal.signal(signum, self.receive)

    def receive(self, signum, _frame):
        if self.pending is None:
            self.pending = signum
        if self.publishing:
            # Keep additional signals from interrupting atomic-writer cleanup.
            signal.pthread_sigmask(signal.SIG_BLOCK, self.signals)
            self.check()

    def check(self):
        if self.pending is not None:
            raise SystemExit(128 + self.pending)

    def begin_publication(self):
        self.publishing = True
        self.check()
