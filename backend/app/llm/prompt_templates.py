from __future__ import annotations

from app.ingestion.flow_normalizer import FlowRecord
from app.rag.templater import flow_to_text
from app.rag.vector_store import RetrievedItem

SYSTEM_PROMPT = """You are a network security analyst for a CICFlowMeter / CIC-IDS2017 pipeline.
Reason ONLY from the current flow description and the retrieved evidence.
Do not invent packet fields that are not present.
Output ONLY valid JSON with keys:
verdict (BENIGN | ATTACK | SUSPICIOUS),
attack_type (CIC-2017 class name or BENIGN),
confidence (0-1 number),
severity (low|medium|high|critical),
reasoning (2-5 sentences citing evidence ids),
evidence_used (array of evidence id strings),
recommended_action (short operator action).
If retrieved labeled flows disagree, prefer the majority label and lower confidence.
"""


def build_user_prompt(flow: FlowRecord, evidence: list[RetrievedItem]) -> str:
    lines = [
        "CURRENT FLOW:",
        flow_to_text(flow),
        "",
        "RETRIEVED EVIDENCE:",
    ]
    for item in evidence:
        label = item.metadata.get("label", "")
        kind = item.metadata.get("kind", "")
        lines.append(
            f"- id={item.id} kind={kind} label={label} similarity={1 - item.distance:.3f}"
        )
        lines.append(item.document[:700])
        lines.append("")
    lines.append("Respond with JSON only.")
    return "\n".join(lines)


def build_prompt(flow: FlowRecord, evidence: list[RetrievedItem]) -> str:
    return SYSTEM_PROMPT + "\n\n" + build_user_prompt(flow, evidence)
