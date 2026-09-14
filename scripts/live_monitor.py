"""
Bridge from CICFlowMeter (Npcap capture) into the detection API.

CICFlowMeter writes flow CSVs. This script tails those CSVs and POSTs each
new row to POST /api/ingest/flow.

It does not replace Npcap or CICFlowMeter — it is the ingest adapter.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import urllib.request

DEFAULT_API = "http://127.0.0.1:8000/api/ingest/flow"


def post_row(api: str, row: dict) -> None:
    data = json.dumps(row).encode("utf-8")
    req = urllib.request.Request(api, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as response:
        response.read()


def tail_csv(path: Path, api: str) -> None:
    print(f"Tailing CICFlowMeter CSV: {path}")
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        # Skip existing rows, then follow.
        for _ in reader:
            pass
        while True:
            pos = handle.tell()
            line = handle.readline()
            if not line:
                time.sleep(0.4)
                handle.seek(pos)
                continue
            if reader.fieldnames is None:
                continue
            values = next(csv.reader([line]))
            row = {
                (reader.fieldnames[i] if i < len(reader.fieldnames) else f"c{i}").strip(): values[i]
                for i in range(min(len(values), len(reader.fieldnames or [])))
            }
            try:
                post_row(api, row)
                print("posted flow", row.get(" Destination Port") or row.get("Destination Port"))
            except Exception as exc:
                print("post failed:", exc, file=sys.stderr)


def watch_dir(directory: Path, api: str) -> None:
    print(f"Watching CICFlowMeter output directory: {directory}")
    seen: dict[str, int] = {}
    while True:
        for csv_path in directory.glob("*.csv"):
            size = csv_path.stat().st_size
            if seen.get(str(csv_path)) == size:
                continue
            with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                reader = csv.DictReader(handle)
                rows = list(reader)
            already = seen.get(str(csv_path) + ":n", 0)
            for row in rows[already:]:
                clean = {str(k).strip(): v for k, v in row.items()}
                try:
                    post_row(api, clean)
                except Exception as exc:
                    print("post failed:", exc, file=sys.stderr)
            seen[str(csv_path)] = size
            seen[str(csv_path) + ":n"] = len(rows)
        time.sleep(1.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="CICFlowMeter/Npcap live ingest adapter")
    parser.add_argument("--watch", type=str, help="Directory where CICFlowMeter writes CSVs")
    parser.add_argument("--csv", type=str, help="Single CICFlowMeter CSV to tail")
    parser.add_argument("--api", type=str, default=DEFAULT_API)
    args = parser.parse_args()
    if args.csv:
        tail_csv(Path(args.csv), args.api)
        return
    if args.watch:
        watch_dir(Path(args.watch), args.api)
        return
    parser.error("Provide --watch DIR (CICFlowMeter output) or --csv FILE")


if __name__ == "__main__":
    main()
