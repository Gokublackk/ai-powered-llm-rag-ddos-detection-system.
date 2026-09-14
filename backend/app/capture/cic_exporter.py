"""CICFlowMeter-compatible 78-feature exporter.

Uses Npcap (via Scapy) for live/pcap packets. If the official Java CICFlowMeter
binary is configured, pcap files can be converted with that instead.
"""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from app.ingestion.flow_normalizer import CIC_FEATURE_COLUMNS


@dataclass
class PacketEvent:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    length: int
    header_len: int
    payload_len: int
    window: int
    flags: str  # subset of FSRPAUEC


def _std(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    return float(statistics.pstdev(values))


def _mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return float(statistics.fmean(values))


def _safe_div(num: float, den: float) -> float:
    if den == 0:
        return 0.0
    value = num / den
    if math.isnan(value) or math.isinf(value):
        return 0.0
    return value


@dataclass
class _Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    start: float
    last: float
    fwd_len: list[float] = field(default_factory=list)
    bwd_len: list[float] = field(default_factory=list)
    times: list[float] = field(default_factory=list)
    fwd_times: list[float] = field(default_factory=list)
    bwd_times: list[float] = field(default_factory=list)
    fwd_hdr: float = 0
    bwd_hdr: float = 0
    fwd_psh: int = 0
    bwd_psh: int = 0
    fwd_urg: int = 0
    bwd_urg: int = 0
    fin: int = 0
    syn: int = 0
    rst: int = 0
    psh: int = 0
    ack: int = 0
    urg: int = 0
    cwe: int = 0
    ece: int = 0
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    act_data_pkt_fwd: int = 0
    min_seg_fwd: int = 0

    def add(self, pkt: PacketEvent, forward: bool) -> None:
        self.last = pkt.ts
        self.times.append(pkt.ts)
        flags = pkt.flags.upper()
        if "F" in flags:
            self.fin += 1
        if "S" in flags:
            self.syn += 1
        if "R" in flags:
            self.rst += 1
        if "P" in flags:
            self.psh += 1
        if "A" in flags:
            self.ack += 1
        if "U" in flags:
            self.urg += 1
        if "E" in flags:
            self.ece += 1
        if "C" in flags:
            self.cwe += 1
        if forward:
            self.fwd_len.append(float(pkt.length))
            self.fwd_times.append(pkt.ts)
            self.fwd_hdr += pkt.header_len
            if "P" in flags:
                self.fwd_psh += 1
            if "U" in flags:
                self.fwd_urg += 1
            if self.init_win_fwd < 0:
                self.init_win_fwd = pkt.window
            if pkt.payload_len > 0:
                self.act_data_pkt_fwd += 1
            if self.min_seg_fwd == 0 and pkt.header_len:
                self.min_seg_fwd = pkt.header_len
        else:
            self.bwd_len.append(float(pkt.length))
            self.bwd_times.append(pkt.ts)
            self.bwd_hdr += pkt.header_len
            if "P" in flags:
                self.bwd_psh += 1
            if "U" in flags:
                self.bwd_urg += 1
            if self.init_win_bwd < 0:
                self.init_win_bwd = pkt.window

    def ended(self) -> bool:
        return self.fin > 0 or self.rst > 0

    def to_row(self, session_id: str = "") -> dict[str, Any]:
        duration_us = max((self.last - self.start) * 1_000_000, 1.0)
        duration_s = duration_us / 1_000_000
        all_len = self.fwd_len + self.bwd_len
        iat = [(self.times[i] - self.times[i - 1]) * 1_000_000 for i in range(1, len(self.times))]
        f_iat = [(self.fwd_times[i] - self.fwd_times[i - 1]) * 1_000_000 for i in range(1, len(self.fwd_times))]
        b_iat = [(self.bwd_times[i] - self.bwd_times[i - 1]) * 1_000_000 for i in range(1, len(self.bwd_times))]
        fwd_n = len(self.fwd_len)
        bwd_n = len(self.bwd_len)
        total_n = fwd_n + bwd_n
        fwd_bytes = sum(self.fwd_len)
        bwd_bytes = sum(self.bwd_len)
        total_bytes = fwd_bytes + bwd_bytes
        proto_name = {6: "6", 17: "17", 1: "1"}.get(self.proto, str(self.proto))
        ts = datetime.fromtimestamp(self.start, tz=timezone.utc).isoformat()
        row: dict[str, Any] = {
            "Source IP": self.src,
            "Source Port": self.sport,
            "Destination IP": self.dst,
            "Destination Port": self.dport,
            "Protocol": proto_name,
            "Timestamp": ts,
            "Flow Duration": duration_us,
            "Total Fwd Packets": fwd_n,
            "Total Backward Packets": bwd_n,
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,
            "Fwd Packet Length Max": max(self.fwd_len) if self.fwd_len else 0,
            "Fwd Packet Length Min": min(self.fwd_len) if self.fwd_len else 0,
            "Fwd Packet Length Mean": _mean(self.fwd_len),
            "Fwd Packet Length Std": _std(self.fwd_len),
            "Bwd Packet Length Max": max(self.bwd_len) if self.bwd_len else 0,
            "Bwd Packet Length Min": min(self.bwd_len) if self.bwd_len else 0,
            "Bwd Packet Length Mean": _mean(self.bwd_len),
            "Bwd Packet Length Std": _std(self.bwd_len),
            "Flow Bytes/s": _safe_div(total_bytes, duration_s),
            "Flow Packets/s": _safe_div(total_n, duration_s),
            "Flow IAT Mean": _mean(iat),
            "Flow IAT Std": _std(iat),
            "Flow IAT Max": max(iat) if iat else 0,
            "Flow IAT Min": min(iat) if iat else 0,
            "Fwd IAT Total": sum(f_iat),
            "Fwd IAT Mean": _mean(f_iat),
            "Fwd IAT Std": _std(f_iat),
            "Fwd IAT Max": max(f_iat) if f_iat else 0,
            "Fwd IAT Min": min(f_iat) if f_iat else 0,
            "Bwd IAT Total": sum(b_iat),
            "Bwd IAT Mean": _mean(b_iat),
            "Bwd IAT Std": _std(b_iat),
            "Bwd IAT Max": max(b_iat) if b_iat else 0,
            "Bwd IAT Min": min(b_iat) if b_iat else 0,
            "Fwd PSH Flags": self.fwd_psh,
            "Bwd PSH Flags": self.bwd_psh,
            "Fwd URG Flags": self.fwd_urg,
            "Bwd URG Flags": self.bwd_urg,
            "Fwd Header Length": self.fwd_hdr,
            "Bwd Header Length": self.bwd_hdr,
            "Fwd Packets/s": _safe_div(fwd_n, duration_s),
            "Bwd Packets/s": _safe_div(bwd_n, duration_s),
            "Min Packet Length": min(all_len) if all_len else 0,
            "Max Packet Length": max(all_len) if all_len else 0,
            "Packet Length Mean": _mean(all_len),
            "Packet Length Std": _std(all_len),
            "Packet Length Variance": _std(all_len) ** 2,
            "FIN Flag Count": self.fin,
            "SYN Flag Count": self.syn,
            "RST Flag Count": self.rst,
            "PSH Flag Count": self.psh,
            "ACK Flag Count": self.ack,
            "URG Flag Count": self.urg,
            "CWE Flag Count": self.cwe,
            "ECE Flag Count": self.ece,
            "Down/Up Ratio": _safe_div(bwd_n, fwd_n) if fwd_n else 0,
            "Average Packet Size": _mean(all_len),
            "Avg Fwd Segment Size": _mean(self.fwd_len),
            "Avg Bwd Segment Size": _mean(self.bwd_len),
            "Fwd Avg Bytes/Bulk": 0,
            "Fwd Avg Packets/Bulk": 0,
            "Fwd Avg Bulk Rate": 0,
            "Bwd Avg Bytes/Bulk": 0,
            "Bwd Avg Packets/Bulk": 0,
            "Bwd Avg Bulk Rate": 0,
            "Subflow Fwd Packets": fwd_n,
            "Subflow Fwd Bytes": fwd_bytes,
            "Subflow Bwd Packets": bwd_n,
            "Subflow Bwd Bytes": bwd_bytes,
            "Init_Win_bytes_forward": self.init_win_fwd,
            "Init_Win_bytes_backward": self.init_win_bwd,
            "act_data_pkt_fwd": self.act_data_pkt_fwd,
            "min_seg_size_forward": self.min_seg_fwd,
            "Active Mean": 0,
            "Active Std": 0,
            "Active Max": 0,
            "Active Min": 0,
            "Idle Mean": 0,
            "Idle Std": 0,
            "Idle Max": 0,
            "Idle Min": 0,
            "Label": "",
            "Session ID": session_id,
        }
        for name in CIC_FEATURE_COLUMNS:
            row.setdefault(name, 0)
        return row


class FlowTable:
    def __init__(self, idle_timeout: float = 8.0, active_timeout: float = 120.0, session_id: str = "") -> None:
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.session_id = session_id
        self._flows: dict[tuple, _Flow] = {}

    def _key(self, pkt: PacketEvent) -> tuple:
        a = (pkt.src, pkt.sport)
        b = (pkt.dst, pkt.dport)
        if a <= b:
            return (*a, *b, pkt.proto)
        return (*b, *a, pkt.proto)

    def add(self, pkt: PacketEvent) -> list[dict[str, Any]]:
        flushed = self.flush_expired(pkt.ts)
        key = self._key(pkt)
        flow = self._flows.get(key)
        if flow is None:
            flow = _Flow(
                src=pkt.src,
                dst=pkt.dst,
                sport=pkt.sport,
                dport=pkt.dport,
                proto=pkt.proto,
                start=pkt.ts,
                last=pkt.ts,
            )
            self._flows[key] = flow
            flow.add(pkt, forward=True)
        else:
            forward = pkt.src == flow.src and pkt.sport == flow.sport
            flow.add(pkt, forward=forward)
        if flow.ended():
            flushed.append(self._pop(key))
        return [row for row in flushed if row]

    def flush_expired(self, now: float) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for key, flow in list(self._flows.items()):
            if now - flow.last >= self.idle_timeout or now - flow.start >= self.active_timeout:
                row = self._pop(key)
                if row:
                    out.append(row)
        return out

    def flush_all(self) -> list[dict[str, Any]]:
        rows = []
        for key in list(self._flows):
            row = self._pop(key)
            if row:
                rows.append(row)
        return rows

    def _pop(self, key: tuple) -> dict[str, Any] | None:
        flow = self._flows.pop(key, None)
        if flow is None:
            return None
        return flow.to_row(self.session_id)


def packets_to_flows(packets: Iterable[PacketEvent], session_id: str = "", idle: float = 120.0, active: float = 120.0) -> list[dict[str, Any]]:
    table = FlowTable(idle_timeout=idle, active_timeout=active, session_id=session_id)
    rows: list[dict[str, Any]] = []
    last_ts = 0.0
    for pkt in packets:
        last_ts = pkt.ts
        rows.extend(table.add(pkt))
    if last_ts:
        rows.extend(table.flush_expired(last_ts + idle))
    rows.extend(table.flush_all())
    return rows


def scapy_packet_to_event(pkt: Any) -> PacketEvent | None:
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
    except Exception:
        return None
    if IP not in pkt:
        return None
    ip = pkt[IP]
    ts = float(getattr(pkt, "time", 0.0) or 0.0)
    length = int(len(pkt))
    header_len = int(ip.ihl) * 4 if getattr(ip, "ihl", None) else 20
    sport = 0
    dport = 0
    proto = int(ip.proto)
    flags = ""
    window = 0
    payload_len = int(getattr(ip, "len", length) or length) - header_len
    if TCP in pkt:
        tcp = pkt[TCP]
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flags = str(tcp.flags)
        window = int(tcp.window)
        header_len += int(tcp.dataofs) * 4 if getattr(tcp, "dataofs", None) else 20
        payload_len = max(payload_len - 20, 0)
    elif UDP in pkt:
        udp = pkt[UDP]
        sport = int(udp.sport)
        dport = int(udp.dport)
        header_len += 8
        payload_len = int(udp.len) - 8 if getattr(udp, "len", None) else max(payload_len - 8, 0)
    elif ICMP in pkt:
        proto = 1
    else:
        return None
    return PacketEvent(
        ts=ts,
        src=str(ip.src),
        dst=str(ip.dst),
        sport=sport,
        dport=dport,
        proto=proto,
        length=length,
        header_len=header_len,
        payload_len=max(payload_len, 0),
        window=window,
        flags=flags,
    )
