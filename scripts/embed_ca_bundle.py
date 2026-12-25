#!/usr/bin/env python3
"""Generate a C++ header embedding certs/cacert.pem as an in-binary CA fallback."""
import pathlib
import sys


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Usage: embed_ca_bundle.py <input.pem> <output.hpp>\n")
        return 2
    src = pathlib.Path(sys.argv[1])
    dst = pathlib.Path(sys.argv[2])
    data = src.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" not in data:
        sys.stderr.write(f"Error: {src} does not contain PEM certificates\n")
        return 1
    lines = [
        "#pragma once",
        "#include <cstddef>",
        "// Generated from certs/cacert.pem by scripts/embed_ca_bundle.py.",
        "namespace irontls {",
        "inline constexpr unsigned char kEmbeddedCaBundleBytes[] = {",
    ]
    row = []
    for b in data:
        row.append(f"0x{b:02x}")
        if len(row) == 16:
            lines.append("    " + ", ".join(row) + ",")
            row.clear()
    if row:
        lines.append("    " + ", ".join(row) + ",")
    lines.append("    0x00")
    lines.append("};")
    lines.append(f"inline constexpr std::size_t kEmbeddedCaBundleSize = {len(data)}u;")
    lines.append("} // namespace irontls")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
