"""Exercise an established TCP reply after a local policy deny is applied."""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path


def receive_exact(connection: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def server(address: str, port: int, listening: Path, release: Path) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listening.touch()
        connection, _ = listener.accept()
        with connection:
            if receive_exact(connection, 1) != b"x":
                raise RuntimeError("client did not establish the probe flow")
            connection.sendall(b"ready")
            deadline = time.monotonic() + 10
            while not release.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            if not release.exists():
                raise TimeoutError("probe flow was not released")
            connection.sendall(b"revoked")


def client(address: str, port: int, ready: Path, received: Path, release: Path) -> None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect((address, port))
        connection.sendall(b"x")
        if receive_exact(connection, 5) != b"ready":
            raise RuntimeError("server did not confirm the established flow")
        ready.touch()
        deadline = time.monotonic() + 10
        while not release.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        if not release.exists():
            raise TimeoutError("deny update did not release the probe flow")
        connection.settimeout(1)
        try:
            if receive_exact(connection, 7) == b"revoked":
                received.touch()
        except TimeoutError:
            pass


def main() -> None:
    mode, address, port, *paths = sys.argv[1:]
    if mode == "server":
        listening, release = paths
        server(address, int(port), Path(listening), Path(release))
    elif mode == "client":
        ready, received, release = paths
        client(address, int(port), Path(ready), Path(received), Path(release))
    else:
        raise ValueError(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
