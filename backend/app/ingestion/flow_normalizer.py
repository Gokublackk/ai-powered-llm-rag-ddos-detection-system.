from __future__ import annotations

import math
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# Standard CICFlowMeter / CIC-IDS2017 78-feature names (whitespace-stripped).
CIC_FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

# Versioned mapping for CIC-DDoS2019 and CICFlowMeter variants.
# Keys are canonical CIC feature names. Values are accepted source aliases.
CIC_FEATURE_MAPPINGS_V1: dict[str, tuple[str, ...]] = {
    name: (
        name,
        "Dst Port" if name == "Destination Port" else
        "Tot Fwd Pkts" if name == "Total Fwd Packets" else
        "Tot Bwd Pkts" if name == "Total Backward Packets" else
        "TotLen Fwd Pkts" if name == "Total Length of Fwd Packets" else
        "TotLen Bwd Pkts" if name == "Total Length of Bwd Packets" else
        "Fwd Pkt Len Max" if name == "Fwd Packet Length Max" else
        "Fwd Pkt Len Mean" if name == "Fwd Packet Length Mean" else
        "Fwd Pkt Len Std" if name == "Fwd Packet Length Std" else
        "Bwd Pkt Len Max" if name == "Bwd Packet Length Max" else
        "Bwd Pkt Len Mean" if name == "Bwd Packet Length Mean" else
        "Bwd Pkt Len Std" if name == "Bwd Packet Length Std" else
        name,
    )
    for name in CIC_FEATURE_COLUMNS
}
CIC_FEATURE_MAPPING_VERSION = "cic-compatible-v1"


def _to_float(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return default
        return float(value)
    text = str(value).strip()
    if text == "" or text.lower() in {"nan", "inf", "-inf", "infinity", "-infinity"}:
        return default
    try:
        number = float(text)
    except ValueError:
        return default
    if math.isnan(number) or math.isinf(number):
        return default
    return number


def strip_row(row: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in row.items():
        name = re.sub(r"\s+", " ", str(key)).strip()
        if name.endswith(".1"):
            name = name[:-2].strip()
        if name in cleaned:
            continue
        cleaned[name] = value
    return cleaned


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    destination_port: int = 0
    flow_duration: float = 0
    total_fwd_packets: float = 0
    total_bwd_packets: float = 0
    total_length_fwd_packets: float = 0
    total_length_bwd_packets: float = 0
    fwd_packet_length_max: float = 0
    fwd_packet_length_min: float = 0
    fwd_packet_length_mean: float = 0
    fwd_packet_length_std: float = 0
    bwd_packet_length_max: float = 0
    bwd_packet_length_min: float = 0
    bwd_packet_length_mean: float = 0
    bwd_packet_length_std: float = 0
    flow_bytes_s: float = 0
    flow_packets_s: float = 0
    flow_iat_mean: float = 0
    flow_iat_std: float = 0
    flow_iat_max: float = 0
    flow_iat_min: float = 0
    fwd_iat_total: float = 0
    fwd_iat_mean: float = 0
    fwd_iat_std: float = 0
    fwd_iat_max: float = 0
    fwd_iat_min: float = 0
    bwd_iat_total: float = 0
    bwd_iat_mean: float = 0
    bwd_iat_std: float = 0
    bwd_iat_max: float = 0
    bwd_iat_min: float = 0
    fwd_psh_flags: float = 0
    bwd_psh_flags: float = 0
    fwd_urg_flags: float = 0
    bwd_urg_flags: float = 0
    fwd_header_length: float = 0
    bwd_header_length: float = 0
    fwd_packets_s: float = 0
    bwd_packets_s: float = 0
    min_packet_length: float = 0
    max_packet_length: float = 0
    packet_length_mean: float = 0
    packet_length_std: float = 0
    packet_length_variance: float = 0
    fin_flag_count: float = 0
    syn_flag_count: float = 0
    rst_flag_count: float = 0
    psh_flag_count: float = 0
    ack_flag_count: float = 0
    urg_flag_count: float = 0
    cwe_flag_count: float = 0
    ece_flag_count: float = 0
    down_up_ratio: float = 0
    average_packet_size: float = 0
    avg_fwd_segment_size: float = 0
    avg_bwd_segment_size: float = 0
    fwd_avg_bytes_bulk: float = 0
    fwd_avg_packets_bulk: float = 0
    fwd_avg_bulk_rate: float = 0
    bwd_avg_bytes_bulk: float = 0
    bwd_avg_packets_bulk: float = 0
    bwd_avg_bulk_rate: float = 0
    subflow_fwd_packets: float = 0
    subflow_fwd_bytes: float = 0
    subflow_bwd_packets: float = 0
    subflow_bwd_bytes: float = 0
    init_win_bytes_forward: float = 0
    init_win_bytes_backward: float = 0
    act_data_pkt_fwd: float = 0
    min_seg_size_forward: float = 0
    active_mean: float = 0
    active_std: float = 0
    active_max: float = 0
    active_min: float = 0
    idle_mean: float = 0
    idle_std: float = 0
    idle_max: float = 0
    idle_min: float = 0
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    protocol: str = ""
    session_id: str = ""
    timestamp: str = ""
    label: str | None = None
    source_file: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @property
    def syn_ratio(self) -> float:
        total = self.total_fwd_packets + self.total_bwd_packets
        if total <= 0:
            return 0.0
        return self.syn_flag_count / total


def normalize_label(label: str | None) -> str | None:
    if label is None:
        return None
    text = str(label).strip()
    if not text:
        return None
    replacements = {
        "Web Attack \u2013 Brute Force": "Web Attack - Brute Force",
        "Web Attack \u2013 XSS": "Web Attack - XSS",
        "Web Attack \u2013 Sql Injection": "Web Attack - Sql Injection",
        "Web Attack – Brute Force": "Web Attack - Brute Force",
        "Web Attack – XSS": "Web Attack - XSS",
        "Web Attack – Sql Injection": "Web Attack - Sql Injection",
    }
    return replacements.get(text, text)


def normalize_dataset_label(label: str | None) -> str | None:
    text = normalize_label(label)
    if not text:
        return None
    normalized = re.sub(r"[\s_-]+", " ", text).strip().upper()
    compact = re.sub(r"[\s_-]+", "", normalized)
    if normalized == "BENIGN":
        return "BENIGN"
    if any(token in compact for token in ("DDOS", "DRDOS", "UDPLAG")):
        return "DDoS"
    if normalized in {"SYN", "SYN FLOOD", "TFTP"}:
        return "DDoS"
    if "PORTSCAN" in normalized or "PORT SCAN" in normalized or "SCAN" in normalized:
        return "PortScan"
    if "INFILTRATION" in normalized:
        return "Infiltration"
    if "HEARTBLEED" in normalized:
        return "Heartbleed"
    if "WEB ATTACK" in normalized:
        return "Web Attack"
    if "DOS" in normalized:
        return "DoS"
    if "FTP" in normalized or "PATATOR" in normalized or "SSH" in normalized:
        return "Patator"
    if "BOT" in normalized:
        return "Bot"
    return re.sub(r"\s+", " ", text).strip()


def flow_from_csv_row(row: dict[str, Any], source_file: str | None = None) -> FlowRecord:
    data = strip_row(row)

    def g(*names: str) -> Any:
        for name in names:
            if name in data:
                return data[name]
        return 0

    return FlowRecord(
        destination_port=int(_to_float(g("Destination Port", "Dst Port"))),
        flow_duration=_to_float(g("Flow Duration")),
        total_fwd_packets=_to_float(g("Total Fwd Packets", "Tot Fwd Pkts")),
        total_bwd_packets=_to_float(g("Total Backward Packets", "Tot Bwd Pkts")),
        total_length_fwd_packets=_to_float(g("Total Length of Fwd Packets", "TotLen Fwd Pkts")),
        total_length_bwd_packets=_to_float(g("Total Length of Bwd Packets", "TotLen Bwd Pkts")),
        fwd_packet_length_max=_to_float(g("Fwd Packet Length Max", "Fwd Pkt Len Max")),
        fwd_packet_length_min=_to_float(g("Fwd Packet Length Min", "Fwd Pkt Len Min")),
        fwd_packet_length_mean=_to_float(g("Fwd Packet Length Mean", "Fwd Pkt Len Mean")),
        fwd_packet_length_std=_to_float(g("Fwd Packet Length Std", "Fwd Pkt Len Std")),
        bwd_packet_length_max=_to_float(g("Bwd Packet Length Max", "Bwd Pkt Len Max")),
        bwd_packet_length_min=_to_float(g("Bwd Packet Length Min", "Bwd Pkt Len Min")),
        bwd_packet_length_mean=_to_float(g("Bwd Packet Length Mean", "Bwd Pkt Len Mean")),
        bwd_packet_length_std=_to_float(g("Bwd Packet Length Std", "Bwd Pkt Len Std")),
        flow_bytes_s=_to_float(g("Flow Bytes/s")),
        flow_packets_s=_to_float(g("Flow Packets/s")),
        flow_iat_mean=_to_float(g("Flow IAT Mean")),
        flow_iat_std=_to_float(g("Flow IAT Std")),
        flow_iat_max=_to_float(g("Flow IAT Max")),
        flow_iat_min=_to_float(g("Flow IAT Min")),
        fwd_iat_total=_to_float(g("Fwd IAT Total")),
        fwd_iat_mean=_to_float(g("Fwd IAT Mean")),
        fwd_iat_std=_to_float(g("Fwd IAT Std")),
        fwd_iat_max=_to_float(g("Fwd IAT Max")),
        fwd_iat_min=_to_float(g("Fwd IAT Min")),
        bwd_iat_total=_to_float(g("Bwd IAT Total")),
        bwd_iat_mean=_to_float(g("Bwd IAT Mean")),
        bwd_iat_std=_to_float(g("Bwd IAT Std")),
        bwd_iat_max=_to_float(g("Bwd IAT Max")),
        bwd_iat_min=_to_float(g("Bwd IAT Min")),
        fwd_psh_flags=_to_float(g("Fwd PSH Flags")),
        bwd_psh_flags=_to_float(g("Bwd PSH Flags")),
        fwd_urg_flags=_to_float(g("Fwd URG Flags")),
        bwd_urg_flags=_to_float(g("Bwd URG Flags")),
        fwd_header_length=_to_float(g("Fwd Header Length", "Fwd Header Len")),
        bwd_header_length=_to_float(g("Bwd Header Length", "Bwd Header Len")),
        fwd_packets_s=_to_float(g("Fwd Packets/s")),
        bwd_packets_s=_to_float(g("Bwd Packets/s")),
        min_packet_length=_to_float(g("Min Packet Length", "Pkt Len Min")),
        max_packet_length=_to_float(g("Max Packet Length", "Pkt Len Max")),
        packet_length_mean=_to_float(g("Packet Length Mean", "Pkt Len Mean")),
        packet_length_std=_to_float(g("Packet Length Std", "Pkt Len Std")),
        packet_length_variance=_to_float(g("Packet Length Variance", "Pkt Len Var")),
        fin_flag_count=_to_float(g("FIN Flag Count", "FIN Flag Cnt")),
        syn_flag_count=_to_float(g("SYN Flag Count", "SYN Flag Cnt")),
        rst_flag_count=_to_float(g("RST Flag Count", "RST Flag Cnt")),
        psh_flag_count=_to_float(g("PSH Flag Count", "PSH Flag Cnt")),
        ack_flag_count=_to_float(g("ACK Flag Count", "ACK Flag Cnt")),
        urg_flag_count=_to_float(g("URG Flag Count", "URG Flag Cnt")),
        cwe_flag_count=_to_float(g("CWE Flag Count", "CWE Flag Cnt")),
        ece_flag_count=_to_float(g("ECE Flag Count", "ECE Flag Cnt")),
        down_up_ratio=_to_float(g("Down/Up Ratio")),
        average_packet_size=_to_float(g("Average Packet Size", "Pkt Size Avg")),
        avg_fwd_segment_size=_to_float(g("Avg Fwd Segment Size", "Fwd Seg Size Avg")),
        avg_bwd_segment_size=_to_float(g("Avg Bwd Segment Size", "Bwd Seg Size Avg")),
        fwd_avg_bytes_bulk=_to_float(g("Fwd Avg Bytes/Bulk")),
        fwd_avg_packets_bulk=_to_float(g("Fwd Avg Packets/Bulk")),
        fwd_avg_bulk_rate=_to_float(g("Fwd Avg Bulk Rate")),
        bwd_avg_bytes_bulk=_to_float(g("Bwd Avg Bytes/Bulk")),
        bwd_avg_packets_bulk=_to_float(g("Bwd Avg Packets/Bulk")),
        bwd_avg_bulk_rate=_to_float(g("Bwd Avg Bulk Rate")),
        subflow_fwd_packets=_to_float(g("Subflow Fwd Packets", "Subflow Fwd Pkts")),
        subflow_fwd_bytes=_to_float(g("Subflow Fwd Bytes")),
        subflow_bwd_packets=_to_float(g("Subflow Bwd Packets", "Subflow Bwd Pkts")),
        subflow_bwd_bytes=_to_float(g("Subflow Bwd Bytes")),
        init_win_bytes_forward=_to_float(g("Init_Win_bytes_forward")),
        init_win_bytes_backward=_to_float(g("Init_Win_bytes_backward")),
        act_data_pkt_fwd=_to_float(g("act_data_pkt_fwd")),
        min_seg_size_forward=_to_float(g("min_seg_size_forward")),
        active_mean=_to_float(g("Active Mean")),
        active_std=_to_float(g("Active Std")),
        active_max=_to_float(g("Active Max")),
        active_min=_to_float(g("Active Min")),
        idle_mean=_to_float(g("Idle Mean")),
        idle_std=_to_float(g("Idle Std")),
        idle_max=_to_float(g("Idle Max")),
        idle_min=_to_float(g("Idle Min")),
        src_ip=str(g("Source IP", "Src IP") or ""),
        dst_ip=str(g("Destination IP", "Dst IP") or ""),
        src_port=int(_to_float(g("Source Port", "Src Port"))),
        protocol=str(g("Protocol") or ""),
        session_id=str(g("Session ID", "session_id") or ""),
        timestamp=str(g("Timestamp") or ""),
        label=normalize_label(str(g("Label")) if g("Label") not in (0, None, "") else None),
        source_file=source_file,
        raw={k: data[k] for k in data if k != "Label"},
    )


def flow_to_cic_row(flow: FlowRecord) -> dict[str, Any]:
    """Serialize a flow to CICFlowMeter / CIC-IDS2017 column names."""
    mapping = {
        "Source IP": flow.src_ip,
        "Source Port": flow.src_port,
        "Destination IP": flow.dst_ip,
        "Destination Port": flow.destination_port,
        "Protocol": flow.protocol,
        "Timestamp": flow.timestamp,
        "Flow Duration": flow.flow_duration,
        "Total Fwd Packets": flow.total_fwd_packets,
        "Total Backward Packets": flow.total_bwd_packets,
        "Total Length of Fwd Packets": flow.total_length_fwd_packets,
        "Total Length of Bwd Packets": flow.total_length_bwd_packets,
        "Fwd Packet Length Max": flow.fwd_packet_length_max,
        "Fwd Packet Length Min": flow.fwd_packet_length_min,
        "Fwd Packet Length Mean": flow.fwd_packet_length_mean,
        "Fwd Packet Length Std": flow.fwd_packet_length_std,
        "Bwd Packet Length Max": flow.bwd_packet_length_max,
        "Bwd Packet Length Min": flow.bwd_packet_length_min,
        "Bwd Packet Length Mean": flow.bwd_packet_length_mean,
        "Bwd Packet Length Std": flow.bwd_packet_length_std,
        "Flow Bytes/s": flow.flow_bytes_s,
        "Flow Packets/s": flow.flow_packets_s,
        "Flow IAT Mean": flow.flow_iat_mean,
        "Flow IAT Std": flow.flow_iat_std,
        "Flow IAT Max": flow.flow_iat_max,
        "Flow IAT Min": flow.flow_iat_min,
        "Fwd IAT Total": flow.fwd_iat_total,
        "Fwd IAT Mean": flow.fwd_iat_mean,
        "Fwd IAT Std": flow.fwd_iat_std,
        "Fwd IAT Max": flow.fwd_iat_max,
        "Fwd IAT Min": flow.fwd_iat_min,
        "Bwd IAT Total": flow.bwd_iat_total,
        "Bwd IAT Mean": flow.bwd_iat_mean,
        "Bwd IAT Std": flow.bwd_iat_std,
        "Bwd IAT Max": flow.bwd_iat_max,
        "Bwd IAT Min": flow.bwd_iat_min,
        "Fwd PSH Flags": flow.fwd_psh_flags,
        "Bwd PSH Flags": flow.bwd_psh_flags,
        "Fwd URG Flags": flow.fwd_urg_flags,
        "Bwd URG Flags": flow.bwd_urg_flags,
        "Fwd Header Length": flow.fwd_header_length,
        "Bwd Header Length": flow.bwd_header_length,
        "Fwd Packets/s": flow.fwd_packets_s,
        "Bwd Packets/s": flow.bwd_packets_s,
        "Min Packet Length": flow.min_packet_length,
        "Max Packet Length": flow.max_packet_length,
        "Packet Length Mean": flow.packet_length_mean,
        "Packet Length Std": flow.packet_length_std,
        "Packet Length Variance": flow.packet_length_variance,
        "FIN Flag Count": flow.fin_flag_count,
        "SYN Flag Count": flow.syn_flag_count,
        "RST Flag Count": flow.rst_flag_count,
        "PSH Flag Count": flow.psh_flag_count,
        "ACK Flag Count": flow.ack_flag_count,
        "URG Flag Count": flow.urg_flag_count,
        "CWE Flag Count": flow.cwe_flag_count,
        "ECE Flag Count": flow.ece_flag_count,
        "Down/Up Ratio": flow.down_up_ratio,
        "Average Packet Size": flow.average_packet_size,
        "Avg Fwd Segment Size": flow.avg_fwd_segment_size,
        "Avg Bwd Segment Size": flow.avg_bwd_segment_size,
        "Fwd Avg Bytes/Bulk": flow.fwd_avg_bytes_bulk,
        "Fwd Avg Packets/Bulk": flow.fwd_avg_packets_bulk,
        "Fwd Avg Bulk Rate": flow.fwd_avg_bulk_rate,
        "Bwd Avg Bytes/Bulk": flow.bwd_avg_bytes_bulk,
        "Bwd Avg Packets/Bulk": flow.bwd_avg_packets_bulk,
        "Bwd Avg Bulk Rate": flow.bwd_avg_bulk_rate,
        "Subflow Fwd Packets": flow.subflow_fwd_packets,
        "Subflow Fwd Bytes": flow.subflow_fwd_bytes,
        "Subflow Bwd Packets": flow.subflow_bwd_packets,
        "Subflow Bwd Bytes": flow.subflow_bwd_bytes,
        "Init_Win_bytes_forward": flow.init_win_bytes_forward,
        "Init_Win_bytes_backward": flow.init_win_bytes_backward,
        "act_data_pkt_fwd": flow.act_data_pkt_fwd,
        "min_seg_size_forward": flow.min_seg_size_forward,
        "Active Mean": flow.active_mean,
        "Active Std": flow.active_std,
        "Active Max": flow.active_max,
        "Active Min": flow.active_min,
        "Idle Mean": flow.idle_mean,
        "Idle Std": flow.idle_std,
        "Idle Max": flow.idle_max,
        "Idle Min": flow.idle_min,
        "Label": flow.label or "",
        "Session ID": flow.session_id,
    }
    return mapping
