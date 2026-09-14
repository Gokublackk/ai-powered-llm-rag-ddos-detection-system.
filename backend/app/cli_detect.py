from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import pandas as pd

from app.detection.pipeline import analyze_flow
from app.ingestion.flow_normalizer import flow_from_csv_row


async def _run(csv_path: Path, row_index: int) -> None:
    frame = pd.read_csv(csv_path, nrows=row_index + 1, low_memory=False)
    frame.columns = [str(c).strip() for c in frame.columns]
    row = frame.iloc[row_index].to_dict()
    flow = flow_from_csv_row(row, source_file=csv_path.name)
    result = await analyze_flow(flow, persist=False, broadcast=False)
    print(json.dumps(result, indent=2, default=str))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one CIC-2017/CICFlowMeter row through the pipeline")
    parser.add_argument("--csv", required=True)
    parser.add_argument("--row", type=int, default=1)
    args = parser.parse_args()
    asyncio.run(_run(Path(args.csv), args.row))


if __name__ == "__main__":
    main()
