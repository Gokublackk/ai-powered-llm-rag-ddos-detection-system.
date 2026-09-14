from __future__ import annotations

import asyncio
import csv
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.config import get_settings
from app.detection.pipeline import analyze_csv_row


class _CsvHandler(FileSystemEventHandler):
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.offsets: dict[str, int] = {}

    def on_modified(self, event) -> None:  # type: ignore[no-untyped-def]
        if event.is_directory or not str(event.src_path).lower().endswith(".csv"):
            return
        asyncio.run_coroutine_threadsafe(self._drain(Path(event.src_path)), self.loop)

    async def _drain(self, path: Path) -> None:
        offset = self.offsets.get(str(path), 0)
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            rows = list(reader)
        start = offset
        for idx, row in enumerate(rows[start:], start=start):
            clean = {str(k).strip(): v for k, v in row.items() if k is not None}
            if len(clean) < 8:
                continue
            await analyze_csv_row(clean, source_file=f"cicflowmeter:{path.name}")
            self.offsets[str(path)] = idx + 1


async def watch_cicflowmeter_dir() -> None:
    """Tail CICFlowMeter CSV output (Npcap capture → Java CICFlowMeter → this folder)."""
    settings = get_settings()
    live_dir = Path(settings.live_capture_dir)
    live_dir.mkdir(parents=True, exist_ok=True)
    loop = asyncio.get_running_loop()
    handler = _CsvHandler(loop)
    observer = Observer()
    observer.schedule(handler, str(live_dir), recursive=False)
    observer.start()
    try:
        while True:
            await asyncio.sleep(1)
    finally:
        observer.stop()
        observer.join()
