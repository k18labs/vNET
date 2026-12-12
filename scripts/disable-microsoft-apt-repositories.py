#!/usr/bin/env python3
"""Disable only Microsoft APT entries, preserving mixed Ubuntu source files."""

from pathlib import Path
import argparse


def strip_deb822(text: str) -> str:
    paragraphs: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        if line.strip():
            current.append(line)
        elif current:
            paragraphs.append(current)
            current = []
    if current:
        paragraphs.append(current)

    kept: list[list[str]] = []
    for lines in paragraphs:
        uri_index = next(
            (index for index, line in enumerate(lines) if line.lower().startswith("uris:")),
            None,
        )
        if uri_index is None:
            kept.append(lines)
            continue
        end = uri_index + 1
        uri_values = [lines[uri_index].split(":", 1)[1].strip()]
        while end < len(lines) and lines[end][:1].isspace():
            uri_values.append(lines[end].strip())
            end += 1
        uris = " ".join(uri_values).split()
        filtered = [uri for uri in uris if "packages.microsoft.com" not in uri.lower()]
        if len(filtered) == len(uris):
            kept.append(lines)
        elif filtered:
            lines[uri_index:end] = ["URIs: " + " ".join(filtered)]
            kept.append(lines)

    return "\n\n".join("\n".join(lines) for lines in kept) + ("\n" if kept else "")


def update_sources(root: Path) -> None:
    apt_dir = root / "etc/apt"
    paths = [apt_dir / "sources.list", *((apt_dir / "sources.list.d").glob("*"))]
    for path in paths:
        if not path.is_file():
            continue
        text = path.read_text()
        if path.suffix == ".sources":
            updated = strip_deb822(text)
        else:
            updated = "".join(
                "# disabled Microsoft feed: " + line
                if "packages.microsoft.com" in line.lower()
                and not line.lstrip().startswith("#")
                else line
                for line in text.splitlines(keepends=True)
            )
        if updated != text:
            path.write_text(updated)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("/"))
    update_sources(parser.parse_args().root)


if __name__ == "__main__":
    main()
