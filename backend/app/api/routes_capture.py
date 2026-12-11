from __future__ import annotations

import re
import tempfile
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse

from app.capture.csv_logger import get_logger
from app.capture.engine import get_engine
from app.config import get_settings

router = APIRouter(prefix="/capture", tags=["capture"])
_MAX_PCAP_BYTES = 200 * 1024 * 1024
_ALLOWED_PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}


@router.get("/status")
def capture_status():
    return get_engine().status()


@router.post("/start")
def capture_start(iface: str = Query("", description="Npcap / Scapy interface name")):
    iface_name = iface.strip()
    if not iface_name:
        raise HTTPException(status_code=400, detail="iface is required to start capture.")
    return get_engine().start(iface_name)


@router.post("/stop")
def capture_stop():
    return get_engine().stop()


@router.get("/logs/attacks")
def list_attack_logs(limit: int = Query(80, ge=1, le=500)):
    logger = get_logger()
    return {
        "path": str(logger.attacks_path),
        "items": logger.recent_attacks(limit),
    }


@router.get("/logs/attacks.csv")
def download_attacks_csv():
    path = get_logger().attacks_path
    if not path.exists():
        path.write_text("timestamp\n", encoding="utf-8")
    return FileResponse(path, media_type="text/csv", filename="attacks.csv")


@router.get("/logs/flows.csv")
def download_flows_csv():
    path = get_logger().flows_path
    if not path.exists():
        path.write_text("Destination Port\n", encoding="utf-8")
    return FileResponse(path, media_type="text/csv", filename="flows.csv")


@router.post("/pcap")
async def upload_pcap(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="A PCAP filename is required.")

    suffix = Path(file.filename).suffix.lower()
    if suffix not in _ALLOWED_PCAP_SUFFIXES:
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, and .cap uploads are allowed.")

    settings = get_settings()
    dest_dir = Path(settings.pcap_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(file.filename).name)
    dest = dest_dir / safe_name
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".pcap-upload-",
            suffix=".tmp",
            dir=dest_dir,
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            total_bytes = 0
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > _MAX_PCAP_BYTES:
                    raise HTTPException(status_code=413, detail="The uploaded PCAP exceeds the size limit.")
                temp_file.write(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="The uploaded PCAP is empty.")
        temp_path.replace(dest)
        result = await get_engine().ingest_pcap(dest)
        if result.get("status") == "error":
            error = str(result.get("error") or "PCAP ingestion failed.")
            status_code = 503 if error.startswith("Scapy is unavailable:") else 422
            raise HTTPException(status_code=status_code, detail=error)
        return result
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
