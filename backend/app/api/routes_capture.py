from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, File, Query, UploadFile
from fastapi.responses import FileResponse

from app.capture.csv_logger import get_logger
from app.capture.engine import get_engine
from app.config import get_settings

router = APIRouter(prefix="/capture", tags=["capture"])


@router.get("/status")
def capture_status():
    return get_engine().status()


@router.post("/start")
def capture_start(iface: str = Query("", description="Npcap / Scapy interface name")):
    return get_engine().start(iface)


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
    settings = get_settings()
    dest_dir = Path(settings.pcap_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = Path(file.filename or "upload.pcap").name
    dest = dest_dir / name
    dest.write_bytes(await file.read())
    return await get_engine().ingest_pcap(dest)
