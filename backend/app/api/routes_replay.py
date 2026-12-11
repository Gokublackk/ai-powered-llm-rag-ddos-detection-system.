from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

from app.config import get_settings
from app.detection.pipeline import analyze_csv_row

router = APIRouter()
logger = logging.getLogger(__name__)
_replay_task: asyncio.Task | None = None
_replay_running = False
_replay_error: str | None = None


async def _replay_loop(n: int, interval: float) -> None:
    global _replay_running, _replay_error
    _replay_running = True
    try:
        settings = get_settings()
        ddos2019_dir = getattr(settings, "cic2019_data_dir", None)
        if isinstance(ddos2019_dir, (str, Path)):
            data_dir = Path(ddos2019_dir)
        else:
            data_dir = Path(settings.cic2017_data_dir)
        if not data_dir.exists():
            legacy = Path(__file__).resolve().parents[2] / "data" / "cic_ddos2019"
            if legacy.exists():
                data_dir = legacy
        files = sorted(data_dir.rglob("*.csv")) if data_dir.exists() else []
        import pandas as pd

        mixed = []
        ordered = sorted(files, key=lambda p: ("DDos" not in p.name and "DDoS" not in p.name, p.name))
        for csv_path in ordered:
            chunk = pd.read_csv(csv_path, nrows=400, low_memory=False)
            chunk.columns = [str(c).strip() for c in chunk.columns]
            mixed.extend([(csv_path.name, r) for r in chunk.to_dict(orient="records")])
            if len(mixed) >= n * 3:
                break

        attacks = [m for m in mixed if str(m[1].get("Label", "")).strip().upper() != "BENIGN"]
        benign = [m for m in mixed if str(m[1].get("Label", "")).strip().upper() == "BENIGN"]
        queue = []
        while attacks or benign:
            if attacks:
                queue.append(attacks.pop(0))
            if benign:
                queue.append(benign.pop(0))

        for source, row in queue[:n]:
            if not _replay_running:
                break
            await analyze_csv_row(row, source_file=f"replay:{source}")
            await asyncio.sleep(interval)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _replay_error = str(exc)
        logger.exception("CIC dataset replay failed.")
    finally:
        _replay_running = False


@router.post("/replay/start")
async def replay_start(
    n: int = Query(40, ge=1, le=2000),
    interval: float | None = None,
):
    global _replay_task, _replay_running, _replay_error
    if _replay_running:
        return {"status": "already_running"}

    settings = get_settings()
    delay = max(0.25, min(float(interval if interval is not None else settings.replay_interval_sec), 10.0))
    if _replay_task is not None and not _replay_task.done():
        return {"status": "already_running"}

    _replay_error = None
    _replay_running = True
    _replay_task = asyncio.create_task(_replay_loop(n, delay))
    return {"status": "started", "n": n, "interval": delay}


@router.post("/replay/stop")
async def replay_stop():
    global _replay_task, _replay_running
    _replay_running = False
    if _replay_task is not None and not _replay_task.done():
        _replay_task.cancel()
        try:
            await _replay_task
        except asyncio.CancelledError:
            pass
    return {"status": "stopped"}


@router.get("/replay/status")
def replay_status():
    return {"running": _replay_running, "error": _replay_error}


def is_replay_running() -> bool:
    return _replay_running
