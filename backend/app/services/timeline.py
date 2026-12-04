"""Chronological forensic timeline reconstruction across cloud providers."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..database import db_session, log_activity, rows_to_dicts


def _severity_for_event(event_type: str, ts_uncertainty: str) -> str:
    if event_type == "deletion_indicator":
        return "High"
    if event_type == "timestamp_conflict":
        return "High"
    if event_type in {"metadata_change", "file_movement"}:
        return "Medium"
    if event_type == "unknown_event" or "missing" in ts_uncertainty or "unparseable" in ts_uncertainty:
        return "Medium"
    return "Info"


def reconstruct_timeline(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Build chronological investigation timeline from normalized artifacts and detected timestamp conflicts."""
    with db_session(db_path) as conn:
        artifacts = rows_to_dicts(
            conn.execute(
                """
                SELECT * FROM normalized_artifacts
                WHERE case_id = ?
                ORDER BY COALESCE(event_timestamp, '9999-12-31T23:59:59+00:00') ASC, artifact_id ASC
                """,
                (case_id,),
            ).fetchall()
        )
        conn.execute("DELETE FROM timeline_events WHERE case_id = ?", (case_id,))

        events: List[Dict[str, Any]] = []
        for art in artifacts:
            event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
            severity = _severity_for_event(art["event_type"], art["timestamp_uncertainty"])
            desc = (
                f"[{art['provider']}] {art['event_type'].replace('_', ' ').title()} on "
                f"'{art['file_name']}' (op={art['operation_type']})"
            )
            if art.get("device_id"):
                desc += f" via device {art['device_id']}"
            meta = {
                "evidence_id": art["evidence_id"],
                "source_file": art["source_file"],
                "file_hash": art["file_hash"],
                "file_size": art["file_size"],
                "account_id": art["account_id"],
                "device_id": art["device_id"],
                "operation_type": art["operation_type"],
            }
            conn.execute(
                """
                INSERT INTO timeline_events (
                    event_id, case_id, artifact_id, provider, event_type, severity,
                    event_timestamp, timestamp_source, timestamp_uncertainty,
                    file_name, file_path, description, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    case_id,
                    art["artifact_id"],
                    art["provider"],
                    art["event_type"],
                    severity,
                    art["event_timestamp"],
                    art["timestamp_source"],
                    art["timestamp_uncertainty"],
                    art["file_name"],
                    art["file_path"],
                    desc,
                    json.dumps(meta),
                ),
            )
            events.append(
                {
                    "event_id": event_id,
                    "artifact_id": art["artifact_id"],
                    "provider": art["provider"],
                    "event_type": art["event_type"],
                    "severity": severity,
                    "event_timestamp": art["event_timestamp"],
                    "timestamp_source": art["timestamp_source"],
                    "timestamp_uncertainty": art["timestamp_uncertainty"],
                    "file_name": art["file_name"],
                    "file_path": art["file_path"],
                    "description": desc,
                    "metadata": meta,
                }
            )

    log_activity(case_id, "TIMELINE_RECONSTRUCTED", f"Reconstructed {len(events)} chronological timeline events", db_path)
    return {"case_id": case_id, "event_count": len(events), "events": events}
