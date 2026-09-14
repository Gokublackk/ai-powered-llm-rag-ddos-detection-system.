from __future__ import annotations

from app.ingestion.flow_normalizer import FlowRecord


def _fmt(value: float, digits: int = 1) -> str:
    if abs(value) >= 1_000_000:
        return f"{value / 1_000_000:.2f}M"
    if abs(value) >= 1_000:
        return f"{value / 1_000:.2f}k"
    return f"{value:.{digits}f}"


def flow_to_text(flow: FlowRecord) -> str:
    """Turn a 78-feature CIC flow into a short paragraph for embedding/RAG."""
    total_pkts = flow.total_fwd_packets + flow.total_bwd_packets
    duration_ms = flow.flow_duration / 1000.0 if flow.flow_duration > 1000 else flow.flow_duration
    duration_unit = "µs" if flow.flow_duration <= 1000 else "ms"
    if flow.flow_duration >= 1_000_000:
        duration_ms = flow.flow_duration / 1_000_000
        duration_unit = "s"

    return (
        f"Network flow to destination port {int(flow.destination_port)} lasting "
        f"{duration_ms:.2f}{duration_unit}. "
        f"Forward packets {int(flow.total_fwd_packets)} vs backward {int(flow.total_bwd_packets)} "
        f"(total {int(total_pkts)}). "
        f"Forward payload {_fmt(flow.total_length_fwd_packets)} bytes, "
        f"backward payload {_fmt(flow.total_length_bwd_packets)} bytes. "
        f"Flow rate {_fmt(flow.flow_bytes_s)} bytes/s and {_fmt(flow.flow_packets_s)} packets/s "
        f"(fwd { _fmt(flow.fwd_packets_s)} pkt/s, bwd {_fmt(flow.bwd_packets_s)} pkt/s). "
        f"Mean packet size {flow.packet_length_mean:.1f}B (min {flow.min_packet_length:.0f}B, "
        f"max {flow.max_packet_length:.0f}B, avg {flow.average_packet_size:.1f}B). "
        f"Flag counts: SYN {flow.syn_flag_count:.0f}, ACK {flow.ack_flag_count:.0f}, "
        f"PSH {flow.psh_flag_count:.0f}, FIN {flow.fin_flag_count:.0f}, "
        f"URG {flow.urg_flag_count:.0f}, RST {flow.rst_flag_count:.0f}. "
        f"SYN ratio {flow.syn_ratio:.3f}, down/up ratio {flow.down_up_ratio:.2f}. "
        f"Initial windows fwd {flow.init_win_bytes_forward:.0f}B / bwd {flow.init_win_bytes_backward:.0f}B. "
        f"Idle mean {_fmt(flow.idle_mean)}, active mean {_fmt(flow.active_mean)}, "
        f"IAT mean {_fmt(flow.flow_iat_mean)}."
    )
