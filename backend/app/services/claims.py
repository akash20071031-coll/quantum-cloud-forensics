"""Claim-level explainable forensic investigation builder with provenance citations and uncertainty tracking."""
from __future__ import annotations

import json
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..database import db_session, log_activity, rows_to_dicts, utc_now_iso
from .correlator import build_provenance_record

CATEGORY_BY_CLASSIFICATION = {
    "integrity_failure": "Post-Collection Integrity & Cryptographic Authenticity",
    "missing_evidence": "Collection Completeness & Evidence Availability",
    "conflicting_evidence": "Cross-Provider Content & State Consistency",
    "suspicious_timestamp_inconsistency": "Temporal Ordering & Clock Consistency",
    "possible_anti_forensic_manipulation": "Anti-Forensic Manipulation Indicators",
    "corroborated_benign_sync": "Corroborated Cross-Provider Synchronization",
}


def _determine_status(classification: str, score: float, conflicting_count: int, missing_count: int) -> str:
    if classification == "corroborated_benign_sync":
        return "Corroborated (Benign)"
    if classification == "missing_evidence" or (missing_count >= 2 and score < 60):
        return "Insufficient Evidence"
    if conflicting_count > 0 or score < 70:
        return "Contested / Ambiguous"
    return "Supported"


def _uncertainty_level(score: float, missing_count: int, weakening_count: int) -> str:
    if missing_count >= 2 or score < 55 or weakening_count >= 2:
        return "High"
    if missing_count == 1 or weakening_count == 1 or score < 78:
        return "Medium"
    return "Low"


def build_investigative_claims(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Synthesize claim-level explainable investigation units from findings, correlations, and artifact provenance."""
    now = utc_now_iso()
    claims: List[Dict[str, Any]] = []

    with db_session(db_path) as conn:
        artifacts = rows_to_dicts(
            conn.execute("SELECT * FROM normalized_artifacts WHERE case_id = ?", (case_id,)).fetchall()
        )
        findings = rows_to_dicts(
            conn.execute("SELECT * FROM tamper_findings WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall()
        )
        correlations = rows_to_dicts(
            conn.execute("SELECT * FROM correlations WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall()
        )
        conn.execute("DELETE FROM investigative_claims WHERE case_id = ?", (case_id,))

        arts_by_id = {a["artifact_id"]: a for a in artifacts}
        arts_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for a in artifacts:
            arts_by_name[(a.get("file_name") or "").strip().lower()].append(a)

        flagged_names = set()
        for f in findings:
            classification = f.get("finding_classification") or "conflicting_evidence"
            exp = json.loads(f["confidence_explanation_json"])
            supp_raw = json.loads(f["supporting_evidence_json"])
            conf_raw = json.loads(f["conflicting_evidence_json"])
            missing_list = exp.get("missing_information") or []
            weakening_list = exp.get("weakening_evidence") or []

            # Match related artifacts for full provenance grounding
            target_key = f["affected_artifact"].split(" (")[0].strip().lower()
            flagged_names.add(target_key)
            rel_arts = arts_by_name.get(target_key, [])
            prov_refs = [build_provenance_record(a) for a in rel_arts]

            supp_structured = [
                {
                    "summary": s,
                    "provenance": prov_refs[i] if i < len(prov_refs) else (prov_refs[0] if prov_refs else None),
                }
                for i, s in enumerate(supp_raw)
            ]
            conf_structured = [
                {
                    "summary": c,
                    "provenance": prov_refs[i] if i < len(prov_refs) else None,
                }
                for i, c in enumerate(conf_raw)
            ]
            # Add weakening alternatives as conflicting/alternative context if not already listed
            for w in weakening_list:
                conf_structured.append({"summary": f"Alternative explanation: {w}", "provenance": None})

            score = float(f["confidence_score"])
            unc_level = _uncertainty_level(score, len(missing_list), len(weakening_list))
            inv_status = _determine_status(classification, score, len(conf_raw) + len(weakening_list), len(missing_list))
            statement = f"Claim [{f['detection_rule']}]: {f['reason']}"

            claim_obj = {
                "claim_id": f"CLM-{uuid.uuid4().hex[:8].upper()}",
                "case_id": case_id,
                "claim_statement": statement,
                "claim_category": CATEGORY_BY_CLASSIFICATION.get(classification, "Forensic Investigation Claim"),
                "classification": classification,
                "investigative_status": inv_status,
                "confidence_score": score,
                "confidence_label": exp.get("confidence_label", "Moderate"),
                "supporting_evidence": supp_structured,
                "conflicting_evidence": conf_structured,
                "missing_evidence": missing_list,
                "uncertainty": {
                    "level": unc_level,
                    "factors": weakening_list + ([f["uncertainty_note"]] if f.get("uncertainty_note") else []),
                    "limitation": exp.get("limitations", ""),
                },
                "provenance_refs": prov_refs,
                "created_at": now,
            }
            claims.append(claim_obj)

        # Also emit corroborated benign claims for cross-provider matching artifacts that have no anomaly findings
        seen_benign_files = set()
        for c in correlations:
            if c["relationship_type"] != "Matching artifact":
                continue
            a = arts_by_id.get(c["artifact_a_id"])
            b = arts_by_id.get(c["artifact_b_id"])
            if not a or not b:
                continue
            fname_low = (a.get("file_name") or "").strip().lower()
            if fname_low in flagged_names or fname_low in seen_benign_files:
                continue
            seen_benign_files.add(fname_low)
            exp = json.loads(c["scoring_explanation_json"])
            prov_refs = [build_provenance_record(a), build_provenance_record(b)]
            missing_list = exp.get("missing_information") or []
            weakening_list = exp.get("weakening_evidence") or []
            score = float(c["confidence_score"])
            claims.append(
                {
                    "claim_id": f"CLM-{uuid.uuid4().hex[:8].upper()}",
                    "case_id": case_id,
                    "claim_statement": (
                        f"Claim [Cross-Provider Corroboration]: '{a['file_name']}' represents a consistent "
                        f"cross-provider synchronization event across {a['provider']} and {b['provider']}."
                    ),
                    "claim_category": CATEGORY_BY_CLASSIFICATION["corroborated_benign_sync"],
                    "classification": "corroborated_benign_sync",
                    "investigative_status": "Corroborated (Benign)",
                    "confidence_score": score,
                    "confidence_label": c["confidence_label"],
                    "supporting_evidence": [
                        {"summary": s, "provenance": prov_refs[i % len(prov_refs)]}
                        for i, s in enumerate(exp.get("supporting_evidence", []))
                    ],
                    "conflicting_evidence": [],
                    "missing_evidence": missing_list,
                    "uncertainty": {
                        "level": _uncertainty_level(score, len(missing_list), len(weakening_list)),
                        "factors": weakening_list,
                        "limitation": exp.get("limitations", ""),
                    },
                    "provenance_refs": prov_refs,
                    "created_at": now,
                }
            )

        for clm in claims:
            conn.execute(
                """
                INSERT INTO investigative_claims (
                    claim_id, case_id, claim_statement, claim_category, classification,
                    investigative_status, confidence_score, confidence_label,
                    supporting_evidence_json, conflicting_evidence_json,
                    missing_evidence_json, uncertainty_json, provenance_refs_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clm["claim_id"],
                    case_id,
                    clm["claim_statement"],
                    clm["claim_category"],
                    clm["classification"],
                    clm["investigative_status"],
                    clm["confidence_score"],
                    clm["confidence_label"],
                    json.dumps(clm["supporting_evidence"]),
                    json.dumps(clm["conflicting_evidence"]),
                    json.dumps(clm["missing_evidence"]),
                    json.dumps(clm["uncertainty"]),
                    json.dumps(clm["provenance_refs"]),
                    now,
                ),
            )

    log_activity(case_id, "CLAIMS_SYNTHESIZED", f"Synthesized {len(claims)} claim-level investigation records", db_path)
    return {"case_id": case_id, "claim_count": len(claims), "claims": claims}
