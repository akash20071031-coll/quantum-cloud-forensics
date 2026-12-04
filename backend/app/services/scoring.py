"""Explainable rule-based confidence scoring engine for correlations and tamper findings."""
from __future__ import annotations

from typing import Any, Dict, List

SCORING_LIMITATION = (
    "Heuristic Rule-Based Confidence Score: Weights reflect domain-expert forensic heuristics "
    "rather than statistically calibrated probabilities derived from population baselines."
)


def classify_confidence(score: float) -> str:
    if score >= 80.0:
        return "High"
    if score >= 55.0:
        return "Moderate"
    if score >= 30.0:
        return "Low"
    return "Very Low"


def build_explainable_score(
    contributions: List[Dict[str, Any]],
    supporting_evidence: List[str],
    weakening_evidence: List[str],
    missing_information: List[str],
    base_score: float = 0.0,
) -> Dict[str, Any]:
    """Aggregate transparent rule contributions into a bounded [0, 100] explainable score."""
    raw_total = base_score + sum(float(item.get("delta", 0.0)) for item in contributions)
    bounded_score = round(max(0.0, min(100.0, raw_total)), 2)

    return {
        "overall_score": bounded_score,
        "confidence_label": classify_confidence(bounded_score),
        "base_score": base_score,
        "rule_contributions": contributions,
        "supporting_evidence": supporting_evidence,
        "weakening_evidence": weakening_evidence,
        "missing_information": missing_information,
        "limitations": SCORING_LIMITATION,
    }
