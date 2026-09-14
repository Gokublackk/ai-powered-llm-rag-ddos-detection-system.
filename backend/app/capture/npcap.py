from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def npcap_installed() -> bool:
    candidates = [
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap",
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap" / "wpcap.dll",
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wpcap.dll",
        Path(r"C:\Program Files\Npcap"),
        Path(r"C:\Program Files\Wireshark\Npcap"),
    ]
    return any(path.exists() for path in candidates)


def list_interfaces() -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    try:
        from scapy.all import get_if_list
        from scapy.config import conf

        names = list(get_if_list())
        for name in names:
            interfaces.append({"name": name, "description": name})
        if conf.iface:
            interfaces.insert(0, {"name": str(conf.iface), "description": "scapy default"})
    except Exception:
        pass
    try:
        from scapy.arch.windows import get_windows_if_list

        win = get_windows_if_list()
        if win:
            interfaces = [
                {
                    "name": item.get("name") or item.get("win_name") or item.get("guid") or "",
                    "description": item.get("description") or item.get("name") or "",
                    "ips": item.get("ips") or [],
                    "mac": item.get("mac") or "",
                }
                for item in win
                if item.get("name") or item.get("guid")
            ]
    except Exception:
        pass
    # de-dupe by name
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for item in interfaces:
        key = str(item.get("name"))
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def detect_java_cicflowmeter(explicit: str = "") -> dict[str, Any]:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("CICFLOWMETER_BIN") or os.environ.get("CICFLOWMETER_HOME")
    if env:
        candidates.append(Path(env))
    root = Path(__file__).resolve().parents[3]
    candidates.extend(
        [
            root / "tools" / "CICFlowMeter",
            root / "tools" / "CICFlowMeter" / "bin" / "cfm.bat",
            root / "CICFlowMeter",
        ]
    )
    for path in candidates:
        if path.is_file():
            return {"found": True, "path": str(path), "kind": "bin"}
        if path.is_dir():
            for child in ("bin/cfm.bat", "cfm.bat", "CICFlowMeter.jar"):
                hit = path / child
                if hit.exists():
                    return {"found": True, "path": str(hit), "kind": "dir"}
    return {"found": False, "path": None, "kind": "python-cicflowmeter"}
