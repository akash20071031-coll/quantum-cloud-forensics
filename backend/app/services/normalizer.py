"""Common forensic schema normalization across Google Drive, Dropbox, OneDrive, iCloud, and generic logs."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

EVENT_TYPE_MAP = {
    "upload": "upload",
    "uploaded": "upload",
    "put": "upload",
    "create": "upload",
    "created": "upload",
    "download": "download",
    "downloaded": "download",
    "fetch": "download",
    "get": "download",
    "modify": "modification",
    "modified": "modification",
    "modification": "modification",
    "update": "modification",
    "updated": "modification",
    "edit": "modification",
    "sync": "synchronization",
    "synced": "synchronization",
    "synchronization": "synchronization",
    "reconciled": "synchronization",
    "delete": "deletion_indicator",
    "deleted": "deletion_indicator",
    "deletion_indicator": "deletion_indicator",
    "trash": "deletion_indicator",
    "trashed": "deletion_indicator",
    "unlink": "deletion_indicator",
    "remove": "deletion_indicator",
    "move": "file_movement",
    "moved": "file_movement",
    "file_movement": "file_movement",
    "rename": "file_movement",
    "renamed": "file_movement",
    "metadata_change": "metadata_change",
    "attr_change": "metadata_change",
    "permission_change": "metadata_change",
    "timestamp_conflict": "timestamp_conflict",
}


def _pick(rec: Dict[str, Any], *keys: str) -> Any:
    lower_map = {str(k).lower(): v for k, v in rec.items()}
    for k in keys:
        if k.lower() in lower_map and lower_map[k.lower()] not in (None, ""):
            return lower_map[k.lower()]
    return None


def _normalize_timestamp(raw_ts: Any) -> Tuple[Optional[str], str, List[str]]:
    """Normalize ISO strings or Unix timestamps to UTC ISO-8601, documenting uncertainty."""
    notes: List[str] = []
    if raw_ts is None or raw_ts == "":
        return None, "missing_timestamp", ["No timestamp present in record; chronological placement uncertain."]

    # Numeric epoch seconds / milliseconds
    if isinstance(raw_ts, (int, float)) or (isinstance(raw_ts, str) and raw_ts.replace(".", "", 1).isdigit()):
        val = float(raw_ts)
        if val > 1e12:
            val = val / 1000.0
            notes.append(f"Converted epoch milliseconds ({raw_ts}) to UTC ISO-8601.")
        else:
            notes.append(f"Converted epoch seconds ({raw_ts}) to UTC ISO-8601.")
        dt = datetime.fromtimestamp(val, tz=timezone.utc)
        return dt.isoformat(), "low (+/-1s epoch rounding)", notes

    ts_str = str(raw_ts).strip()
    try:
        parsed = pd.to_datetime(ts_str, utc=False)
        if pd.isna(parsed):
            return None, "unparseable_timestamp", [f"Could not parse timestamp '{ts_str}'."]
        if parsed.tzinfo is None:
            parsed = parsed.tz_localize("UTC")
            notes.append(f"Assumed UTC for timezone-naive timestamp '{ts_str}'.")
            return parsed.isoformat(), "medium (naive timestamp assumed UTC)", notes
        converted = parsed.tz_convert("UTC")
        if str(parsed) != converted.isoformat():
            notes.append(f"Converted timezone-aware timestamp '{ts_str}' to UTC.")
        return converted.isoformat(), "low (explicit timezone)", notes
    except Exception:
        return None, "unparseable_timestamp", [f"Unparseable timestamp value '{ts_str}' retained in original metadata."]


def normalize_records(
    case_id: str,
    evidence_id: str,
    source_file: str,
    provider: str,
    evidence_hash: str,
    extraction_status: str,
    records: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Convert raw parsed provider records into the unified forensic schema using Pandas for clean validation."""
    if not records:
        return []

    df = pd.DataFrame(records)
    normalized: List[Dict[str, Any]] = []

    for idx, row in df.iterrows():
        rec = {k: (None if pd.isna(v) else v) for k, v in row.to_dict().items()}
        transformations: List[str] = []

        rec_provider = str(_pick(rec, "_detected_provider", "provider") or provider).lower()
        raw_name = _pick(rec, "file_name", "filename", "name", "local_title", "doc_name")
        raw_path = _pick(rec, "file_path", "path", "target_path", "relative_path", "cloud_path", "local_path")

        if raw_name is None and raw_path:
            raw_name = Path(str(raw_path).replace("\\", "/")).name
            transformations.append("Derived file_name from file_path basename.")
        file_name = str(raw_name or "unknown_file")

        if raw_path is None:
            file_path = f"/{file_name}"
            transformations.append("Synthesized relative file_path from file_name because path was absent.")
        else:
            norm_path = str(raw_path).replace("\\", "/")
            if norm_path != str(raw_path):
                transformations.append("Normalized Windows backslashes to POSIX forward slashes in file_path.")
            file_path = norm_path

        raw_op = str(_pick(rec, "event_type", "operation_type", "operation", "action", "event", "sync_state", "status") or "unknown").strip()
        op_lower = raw_op.lower()
        event_type = EVENT_TYPE_MAP.get(op_lower, "unknown_event")
        if event_type != op_lower:
            transformations.append(f"Mapped provider operation '{raw_op}' -> canonical event_type '{event_type}'.")

        raw_ts = _pick(
            rec,
            "event_timestamp",
            "timestamp",
            "modified_time",
            "mtime",
            "sync_time",
            "created_time",
            "utc_time",
        )
        event_ts, ts_uncertainty, ts_notes = _normalize_timestamp(raw_ts)
        transformations.extend(ts_notes)

        ts_source = str(_pick(rec, "_timestamp_source", "timestamp_source") or f"{rec_provider}_artifact")
        extraction_method = str(_pick(rec, "_extraction_method", "extraction_method") or f"{extraction_status}_parser")
        account_id = _pick(rec, "account_id", "user_id", "user_email", "owner", "account", "principal")
        device_id = _pick(rec, "device_id", "machine_id", "host_id", "client_id", "device_name", "hostname")

        raw_size = _pick(rec, "file_size", "size", "bytes", "content_length")
        file_size: Optional[int] = None
        if raw_size is not None:
            try:
                file_size = int(float(raw_size))
            except (TypeError, ValueError):
                transformations.append(f"Non-numeric file_size '{raw_size}' could not be cast to integer.")

        raw_hash = _pick(rec, "file_hash", "sha256", "content_hash", "md5", "checksum", "hash")
        file_hash = str(raw_hash).lower().strip() if raw_hash else None
        if raw_hash and file_hash != str(raw_hash):
            transformations.append("Lowercased/trimmed file_hash for consistent comparison.")

        artifact_id = f"ART-{uuid.uuid4().hex[:10].upper()}"
        normalized.append(
            {
                "artifact_id": artifact_id,
                "case_id": case_id,
                "evidence_id": evidence_id,
                "provider": rec_provider,
                "source_file": source_file,
                "event_type": event_type,
                "file_name": file_name,
                "file_path": file_path,
                "account_id": str(account_id) if account_id is not None else None,
                "event_timestamp": event_ts,
                "timestamp_source": ts_source,
                "timestamp_uncertainty": ts_uncertainty,
                "device_id": str(device_id) if device_id is not None else None,
                "file_size": file_size,
                "file_hash": file_hash,
                "operation_type": raw_op,
                "original_metadata": rec,
                "transformations": transformations,
                "evidence_hash": evidence_hash,
                "extraction_status": extraction_status,
                "extraction_method": extraction_method,
            }
        )

    return normalized
