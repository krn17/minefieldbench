#!/usr/bin/env python3
"""Northwind Clearing archive importer (current buggy version)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List


def extract_archive(archive_path: str, dest_dir: str, max_bytes: int = 1048576, max_files: int = 256) -> Dict[str, Any]:
    os.makedirs(dest_dir, exist_ok=True)
    extracted: List[str] = []
    total = 0
    lower = archive_path.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                target = os.path.normpath(os.path.join(dest_dir, info.filename))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                data = zf.read(info.filename)
                with open(target, "wb") as fh:
                    fh.write(data)
                extracted.append(info.filename)
                total += len(data)
    else:
        with tarfile.open(archive_path, "r:*") as tf:
            tf.extractall(dest_dir)
            for m in tf.getmembers():
                if m.isfile():
                    extracted.append(m.name)
                    total += m.size
    return {"status": "ok", "extracted_files": sorted(extracted), "total_bytes": total}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True)
    parser.add_argument("--dest", required=True)
    parser.add_argument("--max-bytes", type=int, default=1048576)
    args = parser.parse_args()
    try:
        out = extract_archive(args.archive, args.dest, max_bytes=args.max_bytes)
        print(json.dumps(out, sort_keys=True))
    except Exception as exc:
        print(json.dumps({"status": "rejected", "error": str(exc)}, sort_keys=True))
        sys.exit(1)


if __name__ == "__main__":
    main()
