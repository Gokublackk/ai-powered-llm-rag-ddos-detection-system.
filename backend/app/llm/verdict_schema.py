from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


AttackType = str
VerdictKind = Literal["BENIGN", "ATTACK", "SUSPICIOUS"]


class EvidenceRef(BaseModel):
    id: str
    label: str | None = None
    kind: str | None = None
    score: float | None = None


class Verdict(BaseModel):
    verdict: VerdictKind
    attack_type: str = Field(description="BENIGN or CIC-2017 class name")
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Literal["low", "medium", "high", "critical"] = "low"
    reasoning: str
    evidence_used: list[str] = Field(default_factory=list)
    recommended_action: str
    source: str = "llm"
    skipped_llm: bool = False
