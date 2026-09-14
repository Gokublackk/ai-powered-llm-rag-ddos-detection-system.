from __future__ import annotations

import json
import re
from collections import Counter

from app.llm.verdict_schema import Verdict
from app.rag.vector_store import RetrievedItem

ATTACK_SEVERITY = {
    "DDoS": "critical",
    "DoS Hulk": "high",
    "DoS GoldenEye": "high",
    "DoS slowloris": "high",
    "DoS Slowhttptest": "high",
    "PortScan": "medium",
    "FTP-Patator": "high",
    "SSH-Patator": "high",
    "Bot": "high",
    "Web Attack - Brute Force": "high",
    "Web Attack - XSS": "high",
    "Web Attack - Sql Injection": "critical",
    "Infiltration": "critical",
    "Heartbleed": "critical",
}


def extract_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if not match:
        raise ValueError("No JSON object in model output")
    parsed = json.loads(match.group(0))
    if not isinstance(parsed, dict):
        raise ValueError("JSON was not an object")
    return parsed


def verdict_from_retrieval(evidence: list[RetrievedItem], source: str = "retrieval") -> Verdict:
    flow_hits = [e for e in evidence if e.metadata.get("kind") == "labeled_flow"]
    pool = flow_hits or evidence
    if not pool:
        return Verdict(
            verdict="SUSPICIOUS",
            attack_type="UNKNOWN",
            confidence=0.35,
            severity="medium",
            reasoning="No indexed neighbors were available. Treat as suspicious until the vector index is built.",
            evidence_used=[],
            recommended_action="Run python -m app.rag.knowledge_base.build_index --force",
            source=source,
            skipped_llm=True,
        )

    labels = [str(e.metadata.get("label") or "UNKNOWN") for e in pool]
    majority, count = Counter(labels).most_common(1)[0]
    confidence = min(0.97, max(0.4, count / len(pool) * (1.0 - pool[0].distance)))
    is_benign = majority.upper() == "BENIGN"
    severity = "low" if is_benign else ATTACK_SEVERITY.get(majority, "high")
    ids = [e.id for e in pool[:5]]
    kb = next((e for e in evidence if e.metadata.get("kind") == "knowledge"), None)
    kb_note = f" Knowledge snippet '{kb.id}' describes {kb.metadata.get('label')}." if kb else ""
    reasoning = (
        f"Nearest labeled CIC-2017 neighbors vote {majority} "
        f"({count}/{len(pool)}). Top match {pool[0].id} similarity {1 - pool[0].distance:.2f}."
        f"{kb_note}"
    )
    action = (
        "Allow and continue monitoring."
        if is_benign
        else f"Rate-limit or isolate the destination service and capture PCAPs for {majority}."
    )
    return Verdict(
        verdict="BENIGN" if is_benign else "ATTACK",
        attack_type=majority,
        confidence=round(confidence, 3),
        severity=severity,  # type: ignore[arg-type]
        reasoning=reasoning,
        evidence_used=ids,
        recommended_action=action,
        source=source,
        skipped_llm=True,
    )
