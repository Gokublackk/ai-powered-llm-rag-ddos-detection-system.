from __future__ import annotations

import json
import logging
from typing import Any

from pydantic import ValidationError

from app.api.ws import hub
from app.capture.csv_logger import get_logger
from app.config import get_settings
from app.db.models import Alert, SessionLocal
from app.detection.heuristics import looks_like_attack_candidate, public_alert
from app.ingestion.flow_normalizer import FlowRecord, flow_from_csv_row
from app.llm.factory import resolve_adapter
from app.llm.json_parse import extract_json, verdict_from_retrieval
from app.llm.prompt_templates import build_prompt
from app.llm.verdict_schema import Verdict
from app.ml.inference import predict_flow as predict_ml_flow
from app.rag.templater import flow_to_text
from app.rag.vector_store import VectorStore

logger = logging.getLogger(__name__)


def _severity_from_label(label: str) -> str:
    label_upper = str(label).upper()
    if "DDOS" in label_upper or "PORTSCAN" in label_upper or "WEB ATTACK" in label_upper:
        return "high"
    if "DOS" in label_upper or "BOT" in label_upper or "INFILTRATION" in label_upper:
        return "medium"
    return "low"


def _ml_prediction(flow: FlowRecord) -> dict[str, Any] | None:
    try:
        return predict_ml_flow(flow)
    except Exception:
        logger.exception("ML flow prediction failed; continuing with fallback detection.")
        return None


def _ml_verdict(prediction: dict[str, Any] | None) -> Verdict | None:
    if prediction is None:
        return None
    label = str(prediction.get("label") or "BENIGN")
    confidence = float(prediction.get("confidence") or 0.0)
    dataset_names = prediction.get("datasets") or ["configured training dataset"]
    dataset_description = ", ".join(str(name) for name in dataset_names)
    if label.upper() == "BENIGN":
        return Verdict(
            verdict="BENIGN",
            attack_type="BENIGN",
            confidence=min(max(confidence, 0.0), 1.0),
            severity="low",
            reasoning=f"Trained classifier identified the flow as benign using the {dataset_description} model.",
            evidence_used=[],
            recommended_action="Continue monitoring; no immediate containment is required.",
            source="ml_detector",
            skipped_llm=False,
        )
    return Verdict(
        verdict="ATTACK",
        attack_type=label,
        confidence=min(max(confidence, 0.0), 1.0),
        severity=_severity_from_label(label),
        reasoning=f"The trained detector flagged the flow as {label} with confidence {confidence:.2f} using the {dataset_description} model.",
        evidence_used=[],
        recommended_action="Investigate the flow and review related network telemetry for containment if the signal persists.",
        source="ml_detector",
        skipped_llm=False,
    )

_store: VectorStore | None = None


def get_store() -> VectorStore:
    global _store
    if _store is None:
        _store = VectorStore()
    return _store


async def _llm_verdict(flow: FlowRecord, evidence) -> Verdict | None:
    adapter = await resolve_adapter()
    if adapter is None:
        return None
    prompt = build_prompt(flow, evidence)
    last_error: Exception | None = None
    for _ in range(2):
        try:
            raw = await adapter.generate(prompt)
            data = extract_json(raw)
            data.setdefault("evidence_used", [e.id for e in evidence])
            data.setdefault("source", adapter.name)
            data["skipped_llm"] = False
            return Verdict.model_validate(data)
        except (ValidationError, ValueError, Exception) as exc:
            last_error = exc
            prompt = prompt + "\n\nRETRY: your last reply was invalid JSON. Output a single JSON object only."
    raise RuntimeError(f"LLM verdict failed: {last_error}")


async def analyze_flow(flow: FlowRecord, persist: bool = True, broadcast: bool = True) -> dict[str, Any]:
    settings = get_settings()
    store = get_store()
    text = flow_to_text(flow)
    evidence = store.query(text, k=settings.retrieval_k)

    retrieval_guess = verdict_from_retrieval(evidence, source="retrieval")
    ml_prediction = _ml_prediction(flow)
    ml_guess = _ml_verdict(ml_prediction)
    candidate = looks_like_attack_candidate(flow)
    use_llm = True

    if ml_guess is not None and ml_guess.verdict == "ATTACK":
        verdict = ml_guess
        verdict.source = "ml_detector"
    elif ml_guess is not None and ml_guess.verdict == "BENIGN" and retrieval_guess.verdict == "ATTACK":
        verdict = retrieval_guess
        verdict.source = "retrieval"
    elif settings.enable_heuristic_prefilter and not candidate and retrieval_guess.verdict == "BENIGN":
        verdict = retrieval_guess
        verdict.source = "prefilter"
        use_llm = False
    else:
        try:
            llm_result = await _llm_verdict(flow, evidence)
            verdict = llm_result if llm_result is not None else retrieval_guess
            if llm_result is None:
                verdict.source = "retrieval"
        except Exception:
            logger.exception("LLM verdict failed; using retrieval fallback.")
            verdict = retrieval_guess
            verdict.source = "retrieval_fallback"

    alert_id = None
    if persist:
        session = SessionLocal()
        try:
            row = Alert(
                verdict=verdict.verdict,
                attack_type=verdict.attack_type,
                confidence=verdict.confidence,
                severity=verdict.severity,
                reasoning=verdict.reasoning,
                recommended_action=verdict.recommended_action,
                evidence_json=json.dumps(verdict.evidence_used),
                flow_text=text,
                destination_port=int(flow.destination_port),
                flow_packets_s=flow.flow_packets_s,
                source=verdict.source,
                true_label=flow.label,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            alert_id = row.id
        finally:
            session.close()

    payload = public_alert(alert_id, flow, verdict, text)
    logger = get_logger()
    logger.log_flow(flow)
    logger.log_attack(payload, flow)
    if flow.session_id:
        logger.log_attack_session(flow.session_id, payload, flow)
    payload["candidate"] = candidate
    payload["used_llm"] = use_llm and verdict.source not in {"retrieval", "prefilter", "retrieval_fallback"}
    payload["evidence"] = [
        {
            "id": item.id,
            "label": item.metadata.get("label"),
            "kind": item.metadata.get("kind"),
            "similarity": round(1 - item.distance, 3),
            "document": item.document[:400],
        }
        for item in evidence
    ]
    if ml_prediction is not None:
        payload["ml_prediction"] = ml_prediction

    if broadcast:
        await hub.broadcast({"type": "alert", "alert": payload})
    return payload


async def analyze_csv_row(row: dict[str, Any], source_file: str | None = None, **kwargs: Any) -> dict[str, Any]:
    flow = flow_from_csv_row(row, source_file=source_file)
    return await analyze_flow(flow, **kwargs)
