#!/usr/bin/env python3
"""Append a libFuzzer artifact to the deterministic byte regression manifest."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


CRATE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = CRATE_ROOT / "tests/fuzz_regressions/inputs.hex"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="libFuzzer crash artifact file")
    parser.add_argument("--id", help="stable regression name (defaults to a SHA-256 prefix)")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--sqli", choices=("0", "1"), help="expected legacy SQLi verdict")
    parser.add_argument("--xss", choices=("0", "1"), help="expected legacy XSS verdict")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    artifact = args.artifact.read_bytes()
    name = args.id if args.id is not None else f"fuzz-{hashlib.sha256(artifact).hexdigest()[:12]}"
    if not name or not name.isascii() or not name.isprintable() or name.strip() != name or name.startswith("#"):
        raise SystemExit("regression ID must be printable ASCII without surrounding spaces or a leading #")

    manifest_contents = args.manifest.read_text(encoding="ascii")
    lines = manifest_contents.splitlines()
    existing = {line.split("\t", 1)[0] for line in lines if line and not line.startswith("#")}
    if name in existing:
        raise SystemExit(f"regression ID already exists: {name}")

    fields = [name, artifact.hex()]
    if args.sqli is not None:
        fields.append(f"sqli={args.sqli}")
    if args.xss is not None:
        fields.append(f"xss={args.xss}")
    with args.manifest.open("a", encoding="ascii", newline="\n") as manifest:
        if manifest_contents and not manifest_contents.endswith("\n"):
            manifest.write("\n")
        manifest.write("\t".join(fields) + "\n")
    print(f"promoted {args.artifact} as {name} ({len(artifact)} bytes) in {args.manifest}")


if __name__ == "__main__":
    main()
