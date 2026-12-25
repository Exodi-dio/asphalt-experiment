#!/usr/bin/env python3
"""Split an APK into 50 MB release assets named <prefix>-NNN + JSON manifest."""

import argparse
import hashlib
import json
from pathlib import Path

BUFFER_SIZE = 4 * 1024 * 1024


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("input", type=Path)
    ap.add_argument("output_dir", type=Path)
    ap.add_argument("--asset-prefix", default="alpha-slice")
    ap.add_argument("--display-name", required=True)
    ap.add_argument("--chunk-size", type=int, default=50_000_000)
    ap.add_argument("--manifest-name", default="alpha04-manifest.json")
    args = ap.parse_args()

    if Path(args.display_name).name != args.display_name:
        raise SystemExit("display-name must not contain directories")
    if args.chunk_size < 1:
        raise SystemExit("chunk-size must be positive")
    if not args.input.is_file():
        raise SystemExit(f"input is not a file: {args.input}")
    args.output_dir.mkdir(parents=True, exist_ok=True)

    full_hash = hashlib.sha256()
    total = 0
    chunks = []
    with args.input.open("rb") as src:
        idx = 0
        while True:
            name = f"{args.asset_prefix}-{idx:03d}"
            dest = args.output_dir / name
            chunk_hash = hashlib.sha256()
            size = 0
            with dest.open("xb") as out:
                while size < args.chunk_size:
                    data = src.read(min(BUFFER_SIZE, args.chunk_size - size))
                    if not data:
                        break
                    out.write(data)
                    chunk_hash.update(data)
                    full_hash.update(data)
                    size += len(data)
                    total += len(data)
            if size == 0:
                dest.unlink()
                break
            chunks.append({"name": name, "size": size, "sha256": chunk_hash.hexdigest()})
            idx += 1

    manifest = {
        "file_name": args.display_name,
        "size": total,
        "sha256": full_hash.hexdigest(),
        "chunk_size": args.chunk_size,
        "chunk_count": len(chunks),
        "chunks": chunks,
    }
    manifest_path = args.output_dir / args.manifest_name
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "manifest": str(manifest_path),
        "chunks": len(chunks),
        "size": total,
        "sha256": manifest["sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
