"""Cross-provider artifact correlation engine with explainable rules and configurable thresholds.

Research prototype caveat:
Scores are heuristic evidence-weight summaries, not calibrated probabilities or proof
of common file identity, malicious activity, or independent collection.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..database import db_session, get_settings, log_activity, rows_to_dicts, utc_now_iso
from .scoring import build_explainable_score, classify_confidence


def _parse_dt(ts: Optional[str]) -> Optional[datetime]:
    """Parse ISO timestamps and normalize to UTC.

    Naive timestamps are treated as UTC for consistent comparison. Their original
    timezone uncertainty should still be recorded in artifact provenance.
    """
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _norm_path_tail(path: str) -> str:
    """Return a weak path clue, not a unique file identity."""
    parts = [p for p in str(path or "").replace("\\\\", "/").lower().split("/") if p]
    return "/".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "")


def build_provenance_record(artifact: Dict[str, Any]) -> Dict[str, Any]:
    """Extract provenance metadata available in the normalized artifact record."""
    return {
        "artifact_id": artifact.get("artifact_id"),
        "provider": artifact.get("provider"),
        "source_file": artifact.get("source_file"),
        "extraction_method": artifact.get("extraction_method")
        or artifact.get("extraction_status")
        or "unspecified",
        "timestamp_source": artifact.get("timestamp_source") or "unknown",
        "timestamp_uncertainty": artifact.get("timestamp_uncertainty") or "unknown",
        "evidence_hash": artifact.get("evidence_hash"),
    }


def simple_filename_timestamp_baseline(
    artifacts: List[Dict[str, Any]], timestamp_window_seconds: int = 300
) -> List[Dict[str, Any]]:
    """Simple experimental comparator using filename and timestamp proximity only.

    This is a project baseline, not claimed to represent a specific published method.
    """
    links: List[Dict[str, Any]] = []
    n = len(artifacts)
    window = max(0, int(timestamp_window_seconds))

    for i in range(n):
        for j in range(i + 1, n):
            a, b = artifacts[i], artifacts[j]
            na = (a.get("file_name") or "").strip().casefold()
            nb = (b.get("file_name") or "").strip().casefold()
            if not na or na != nb:
                continue

            dt_a = _parse_dt(a.get("event_timestamp"))
            dt_b = _parse_dt(b.get("event_timestamp"))
            if dt_a and dt_b:
                delta = abs((dt_a - dt_b).total_seconds())
                if delta <= window:
                    links.append({
                        "artifact_a_id": a.get("artifact_id"),
                        "artifact_b_id": b.get("artifact_id"),
                        "relationship_type": "Baseline filename+timestamp match",
                        "delta_seconds": delta,
                    })
    return links


def evaluate_artifact_pair(
    a: Dict[str, Any], b: Dict[str, Any], settings: Dict[str, Any]
) -> Tuple[str, Dict[str, Any], List[str]]:
    """Compare two artifacts with explainable heuristic rules and guardrails."""
    contributions: List[Dict[str, Any]] = []
    supporting: List[str] = []
    weakening: List[str] = []
    missing: List[str] = []
    matched_attrs: List[str] = []

    prov_a = build_provenance_record(a)
    prov_b = build_provenance_record(b)

    provider_a = str(prov_a.get("provider") or "").strip().casefold()
    provider_b = str(prov_b.get("provider") or "").strip().casefold()
    source_a = str(prov_a.get("source_file") or "").strip().casefold()
    source_b = str(prov_b.get("source_file") or "").strip().casefold()
    # Different provider/source labels suggest distinct records, but do not prove
    # statistically independent acquisition or evidence origins.
    distinct_source_labels = bool(
        (provider_a and provider_b and provider_a != provider_b)
        or (source_a and source_b and source_a != source_b)
    )

    name_a = (a.get("file_name") or "").strip().casefold()
    name_b = (b.get("file_name") or "").strip().casefold()
    same_name = bool(name_a and name_b and name_a == name_b)

    hash_a = (a.get("file_hash") or "").strip().casefold()
    hash_b = (b.get("file_hash") or "").strip().casefold()
    hash_match = bool(hash_a and hash_b and hash_a == hash_b)
    hash_conflict = bool(hash_a and hash_b and hash_a != hash_b)

    if hash_match:
        matched_attrs.append("file_hash")
        contributions.append({
            "rule": "HASH_EXACT_MATCH", "delta": 45.0,
            "detail": f"Identical content hash ({hash_a[:12]}...)"
        })
        supporting.append(f"Matching content hash: {hash_a[:16]}...")
    elif hash_conflict:
        contributions.append({
            "rule": "HASH_CONFLICT", "delta": -30.0,
            "detail": "Both artifacts carry hashes but they differ."
        })
        weakening.append(f"Content hashes differ ({hash_a[:10]}... vs {hash_b[:10]}...).")
    else:
        missing.append("One or both artifacts lack a recorded file content hash.")

    if same_name:
        matched_attrs.append("file_name")
        contributions.append({
            "rule": "FILENAME_MATCH", "delta": 18.0,
            "detail": f"Matching file name '{a.get('file_name')}'"
        })
        supporting.append(f"Matching file name: {a.get('file_name')}")
    else:
        weakening.append(f"File names differ ('{a.get('file_name')}' vs '{b.get('file_name')}').")

    size_a, size_b = a.get("file_size"), b.get("file_size")
    size_tol = max(0, int(settings.get("size_tolerance_bytes", 128)))
    size_match = False
    if size_a is not None and size_b is not None:
        try:
            size_a_int, size_b_int = int(size_a), int(size_b)
            if size_a_int < 0 or size_b_int < 0:
                raise ValueError("negative file size")
            diff = abs(size_a_int - size_b_int)
            if diff == 0:
                size_match = True
                matched_attrs.append("file_size_exact")
                contributions.append({
                    "rule": "SIZE_EXACT_MATCH", "delta": 14.0,
                    "detail": f"Identical file size ({size_a_int} bytes)"
                })
                supporting.append(f"Exact file size match: {size_a_int} bytes")
            elif diff <= size_tol:
                size_match = True
                matched_attrs.append("file_size_near")
                contributions.append({
                    "rule": "SIZE_TOLERANCE_MATCH", "delta": 8.0,
                    "detail": f"File sizes within {diff} bytes (<= {size_tol}B tolerance)"
                })
                supporting.append(f"Near file size match ({size_a_int} vs {size_b_int} bytes)")
            else:
                contributions.append({
                    "rule": "SIZE_DIVERGENCE", "delta": -10.0,
                    "detail": f"File sizes differ by {diff} bytes."
                })
                weakening.append(f"File size divergence ({size_a_int} vs {size_b_int} bytes).")
        except (TypeError, ValueError, OverflowError):
            missing.append("File size value is invalid on at least one artifact.")
    else:
        missing.append("File size missing on at least one artifact.")

    dt_a = _parse_dt(a.get("event_timestamp"))
    dt_b = _parse_dt(b.get("event_timestamp"))
    prox_sec = max(0, int(settings.get("timestamp_proximity_seconds", 300)))
    near_sec = max(prox_sec, int(settings.get("near_timestamp_seconds", 3600)))
    delta_sec: Optional[float] = None

    if dt_a and dt_b:
        delta_sec = abs((dt_a - dt_b).total_seconds())
        if delta_sec <= prox_sec:
            matched_attrs.append("timestamp_proximity")
            contributions.append({
                "rule": "TIMESTAMP_PROXIMITY", "delta": 14.0,
                "detail": f"Events occurred {int(delta_sec)}s apart (<= {prox_sec}s)"
            })
            supporting.append(f"Timestamps within {int(delta_sec)}s window (normalized to UTC)")
        elif delta_sec <= near_sec:
            matched_attrs.append("timestamp_near")
            contributions.append({
                "rule": "TIMESTAMP_NEAR_WINDOW", "delta": 6.0,
                "detail": f"Events occurred {int(delta_sec)}s apart (<= {near_sec}s)"
            })
            supporting.append(f"Timestamps within secondary {near_sec}s window (normalized to UTC)")
        else:
            weakening.append(f"Timestamps separated by {int(delta_sec)}s (> {near_sec}s).")
    else:
        missing.append("Timestamp unavailable or invalid on at least one artifact.")

    path_tail_a = _norm_path_tail(a.get("file_path") or "")
    path_tail_b = _norm_path_tail(b.get("file_path") or "")
    if path_tail_a and path_tail_b and path_tail_a == path_tail_b:
        matched_attrs.append("file_path_tail")
        contributions.append({
            "rule": "PATH_TAIL_MATCH", "delta": 3.0,
            "detail": f"Weak clue: matching final path segment(s) '{path_tail_a}'"
        })
        supporting.append(f"Weak path-tail match (not unique identity): {path_tail_a}")

    device_a = str(a.get("device_id") or "").strip()
    device_b = str(b.get("device_id") or "").strip()
    if device_a and device_b:
        if device_a.casefold() == device_b.casefold():
            matched_attrs.append("device_id")
            contributions.append({
                "rule": "DEVICE_MATCH", "delta": 6.0,
                "detail": f"Same device identifier '{device_a}'"
            })
            supporting.append(f"Shared device_id: {device_a}")
        else:
            weakening.append(f"Different device identifiers ({device_a} vs {device_b}).")
    else:
        missing.append("Device identifier absent on one or both records.")

    account_a = str(a.get("account_id") or "").strip()
    account_b = str(b.get("account_id") or "").strip()
    if account_a and account_b:
        if account_a.casefold() == account_b.casefold():
            matched_attrs.append("account_id")
            contributions.append({
                "rule": "ACCOUNT_MATCH", "delta": 5.0,
                "detail": f"Same account identifier '{account_a}'"
            })
            supporting.append(f"Shared account_id: {account_a}")
        else:
            weakening.append(f"Different account identifiers ({account_a} vs {account_b}).")

    op_a = str(a.get("event_type") or "").strip().casefold()
    op_b = str(b.get("event_type") or "").strip().casefold()
    if op_a and op_b and op_a == op_b and op_a != "unknown_event":
        matched_attrs.append("operation_type")
        contributions.append({
            "rule": "OPERATION_ALIGNMENT", "delta": 4.0,
            "detail": f"Consistent canonical event_type '{op_a}'"
        })
        supporting.append(f"Consistent operation type: {op_a}")

    contradictory = False
    contradiction_reasons: List[str] = []
    if same_name and hash_conflict:
        contradictory = True
        contradiction_reasons.append("Same filename but different content hashes")

    lifecycle_pair = {op_a, op_b}
    if (
        same_name and dt_a and dt_b and delta_sec is not None
        and delta_sec <= prox_sec
        and lifecycle_pair in (
            {"upload", "deletion_indicator"},
            {"synchronization", "deletion_indicator"},
        )
    ):
        contradictory = True
        contradiction_reasons.append(
            f"Near-simultaneous conflicting lifecycle states ({op_a} vs {op_b})"
        )
        # Conflict is a penalty, not a positive confidence contribution.
        contributions.append({
            "rule": "CONTRADICTORY_STATE", "delta": -20.0,
            "detail": contradiction_reasons[-1]
        })
        weakening.append(contradiction_reasons[-1])

    if distinct_source_labels and (hash_match or size_match):
        matched_attrs.append("distinct_source_labels")
        contributions.append({
            "rule": "DISTINCT_SOURCE_LABEL_CORROBORATION", "delta": 4.0,
            "detail": (
                "Records have distinct provider/source labels; this is a weak "
                "corroboration clue, not proof of independent acquisition."
            ),
        })
        supporting.append(
            f"Distinct source labels: {prov_a.get('provider')}/{prov_a.get('source_file')} & "
            f"{prov_b.get('provider')}/{prov_b.get('source_file')}"
        )
    elif not distinct_source_labels:
        weakening.append(
            f"Source labels are not distinct: {prov_a.get('provider')} ({prov_a.get('source_file')}) "
            f"and {prov_b.get('provider')} ({prov_b.get('source_file')})."
        )

    explanation = build_explainable_score(contributions, supporting, weakening, missing)
    explanation["provenance"] = {
        "artifact_a": prov_a,
        "artifact_b": prov_b,
        "distinct_source_labels": distinct_source_labels,
        "independent_acquisition_proven": False,
    }
    explanation["contradiction"] = {
        "present": contradictory,
        "reasons": contradiction_reasons,
        "severity": "high" if contradictory else "none",
    }
    explanation["score_interpretation"] = (
        "Heuristic evidence score; not a probability and not proof of file identity or malicious activity."
    )

    score = float(explanation["overall_score"])
    # Hard guardrail: mismatched known hashes must not produce a high positive
    # same-file confidence score, even if other weak attributes match.
    if hash_conflict:
        score = min(score, 25.0)
        explanation["score_guardrails"] = ["Known content-hash conflict caps score at 25."]
    # Contradictory evidence is surfaced separately and confidence is capped so
    # a conflict cannot be mistaken for strong corroboration.
    if contradictory:
        score = min(score, 35.0)
        explanation.setdefault("score_guardrails", []).append(
            "Contradictory evidence caps heuristic score at 35; review conflict separately."
        )
    explanation["overall_score"] = round(score, 2)
    explanation["confidence_label"] = classify_confidence(score)

    same_provider = provider_a == provider_b
    if contradictory:
        rel_type = "Contradictory evidence"
    elif hash_conflict:
        rel_type = "Unrelated artifact"
        explanation["weakening_evidence"].append(
            "Guardrail applied: differing known content hashes prevent positive same-file correlation."
        )
    elif (
        hash_match and same_name and same_provider and op_a == op_b
        and dt_a and dt_b and delta_sec is not None and delta_sec <= 5
    ):
        rel_type = "Duplicate artifact"
    elif hash_match and (same_name or size_match):
        rel_type = "Matching artifact"
    elif same_name and (
        size_match or "timestamp_proximity" in matched_attrs or "device_id" in matched_attrs
    ):
        rel_type = "Possible same-file event"
    elif same_name and len(matched_attrs) <= 1:
        rel_type = "Weak correlation"
        explanation["weakening_evidence"].append(
            "Guardrail applied: matching filename alone does not establish same-file identity."
        )
    elif score >= 45.0 and len(matched_attrs) >= 2:
        rel_type = "Supporting evidence"
    elif score >= float(settings.get("min_correlation_score", 35.0)):
        rel_type = "Weak correlation"
    else:
        rel_type = "Unrelated artifact"

    return rel_type, explanation, matched_attrs


def run_case_correlation(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Run pairwise correlation across normalized artifacts in a case."""
    settings = get_settings(db_path)
    min_score = float(settings.get("min_correlation_score", 35.0))
    now = utc_now_iso()

    with db_session(db_path) as conn:
        artifacts = rows_to_dicts(
            conn.execute(
                "SELECT * FROM normalized_artifacts WHERE case_id = ? "
                "ORDER BY event_timestamp ASC, artifact_id ASC",
                (case_id,),
            ).fetchall()
        )
        conn.execute("DELETE FROM correlations WHERE case_id = ?", (case_id,))

        created_links: List[Dict[str, Any]] = []
        n = len(artifacts)
        for i in range(n):
            for j in range(i + 1, n):
                a, b = artifacts[i], artifacts[j]
                rel_type, explanation, matched_attrs = evaluate_artifact_pair(a, b, settings)

                # Keep explicit matches/conflicts for analyst visibility. Avoid
                # saving every unrelated pair solely because its score is high.
                is_notable = rel_type in {
                    "Matching artifact",
                    "Possible same-file event",
                    "Duplicate artifact",
                    "Supporting evidence",
                    "Contradictory evidence",
                } or (
                    rel_type == "Weak correlation"
                    and explanation["overall_score"] >= min_score
                )
                if not is_notable:
                    continue

                corr_id = f"COR-{uuid.uuid4().hex[:8].upper()}"
                provenance_payload = explanation.get("provenance", {})
                conn.execute(
                    """
                    INSERT INTO correlations (
                        correlation_id, case_id, artifact_a_id, artifact_b_id,
                        relationship_type, confidence_score, confidence_label,
                        matched_attributes_json, scoring_explanation_json, provenance_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        corr_id,
                        case_id,
                        a.get("artifact_id"),
                        b.get("artifact_id"),
                        rel_type,
                        explanation["overall_score"],
                        explanation["confidence_label"],
                        json.dumps(matched_attrs),
                        json.dumps(explanation),
                        json.dumps(provenance_payload),
                        now,
                    ),
                )
                created_links.append({
                    "correlation_id": corr_id,
                    "artifact_a_id": a.get("artifact_id"),
                    "artifact_b_id": b.get("artifact_id"),
                    "provider_a": a.get("provider"),
                    "provider_b": b.get("provider"),
                    "file_name_a": a.get("file_name"),
                    "file_name_b": b.get("file_name"),
                    "relationship_type": rel_type,
                    "confidence_score": explanation["overall_score"],
                    "confidence_label": explanation["confidence_label"],
                    "matched_attributes": matched_attrs,
                    "scoring_explanation": explanation,
                    "provenance": provenance_payload,
                })

    log_activity(
        case_id,
        "CORRELATION_COMPLETED",
        f"Evaluated {n} artifacts; produced {len(created_links)} correlation links",
        db_path,
    )
    return {
        "case_id": case_id,
        "artifacts_evaluated": n,
        "correlations_created": len(created_links),
        "correlations": created_links,
    }
