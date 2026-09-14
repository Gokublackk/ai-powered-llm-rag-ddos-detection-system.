from __future__ import annotations

from typing import Any

from app.ingestion.flow_normalizer import FlowRecord
from app.llm.verdict_schema import Verdict


def looks_like_attack_candidate(flow: FlowRecord) -> bool:
    """Fast path: only expensive RAG+LLM-style scoring is required for candidates
    plus a sample of benign traffic. Extreme rates, one-way HTTP floods, and
    tiny SYN probes are candidates. This is a latency tradeoff, not a classifier.
    """
    total = flow.total_fwd_packets + flow.total_bwd_packets
    if flow.flow_packets_s >= 8_000:
        return True
    if flow.flow_bytes_s >= 1_500_000:
        return True
    if flow.destination_port in {80, 443} and flow.total_fwd_packets >= 50 and flow.total_bwd_packets <= 2:
        return True
    if flow.syn_flag_count >= 1 and total <= 3 and flow.flow_duration <= 50_000:
        return True
    if flow.flow_duration >= 5_000_000 and flow.flow_bytes_s < 500 and flow.destination_port == 80:
        return True
    return False


def severity_for(verdict: Verdict) -> str:
    return verdict.severity


def public_alert(alert_id: int | None, flow: FlowRecord, verdict: Verdict, flow_text: str) -> dict[str, Any]:
    return {
        "id": alert_id,
        "verdict": verdict.verdict,
        "attack_type": verdict.attack_type,
        "confidence": verdict.confidence,
        "severity": verdict.severity,
        "reasoning": verdict.reasoning,
        "evidence_used": verdict.evidence_used,
        "recommended_action": verdict.recommended_action,
        "source": verdict.source,
        "skipped_llm": verdict.skipped_llm,
        "destination_port": int(flow.destination_port),
        "flow_packets_s": flow.flow_packets_s,
        "flow_bytes_s": flow.flow_bytes_s,
        "fwd_packets": flow.total_fwd_packets,
        "bwd_packets": flow.total_bwd_packets,
        "true_label": flow.label,
        "flow_text": flow_text,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "protocol": flow.protocol,
        "session_id": flow.session_id,
        "timestamp": flow.timestamp,
        "source_file": flow.source_file,
    }
