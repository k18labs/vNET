#!/usr/bin/env python3
"""Make one DNS-over-TCP A query using the endpoint's configured resolver."""

import ipaddress
import socket
import struct
import sys


def read_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise RuntimeError("DNS server closed the TCP connection early")
        result.extend(chunk)
    return bytes(result)


def main() -> None:
    name = sys.argv[1].rstrip(".")
    labels = name.encode("ascii").split(b".")
    qname = b"".join(bytes((len(label),)) + label for label in labels) + b"\0"
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    with open("/etc/resolv.conf", encoding="ascii") as resolv:
        resolver = next(line.split()[1] for line in resolv if line.startswith("nameserver "))

    with socket.create_connection((resolver, 53), timeout=2) as sock:
        sock.sendall(struct.pack("!H", len(query)) + query)
        length = struct.unpack("!H", read_exact(sock, 2))[0]
        response = read_exact(sock, length)

    if len(response) < 12 or struct.unpack_from("!H", response)[0] != 0x1234:
        raise RuntimeError("DNS TCP response was malformed")
    flags, question_count, answer_count = struct.unpack_from("!HHH", response, 2)
    if flags & 0x000F or question_count != 1 or answer_count != 1:
        raise RuntimeError("DNS TCP response did not contain one successful answer")
    address = ipaddress.ip_address(response[-4:])
    print(address)


if __name__ == "__main__":
    main()
