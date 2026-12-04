"""SQLite persistence layer for cases, evidence vault metadata, artifacts, findings, and PQC manifests."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .config import DB_PATH, DEFAULT_SETTINGS


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Create a SQLite connection with row factory and foreign keys enabled."""
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a committed/rolled-back SQLite connection."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    investigator TEXT DEFAULT 'Lead Forensic Examiner',
    status TEXT DEFAULT 'Open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_analyzed_at TEXT
);

CREATE TABLE IF NOT EXISTS evidence_files (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    vault_path TEXT NOT NULL,
    provider TEXT NOT NULL,
    source_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256_initial TEXT NOT NULL,
    sha256_latest TEXT NOT NULL,
    integrity_status TEXT NOT NULL,
    extraction_status TEXT NOT NULL,
    extraction_notes TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    preview_text TEXT DEFAULT '',
    imported_at TEXT NOT NULL,
    last_verified_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS manifests (
    manifest_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    canonical_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    entries_json TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS pqc_signatures (
    signature_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    manifest_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    key_id TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    public_key_path TEXT NOT NULL,
    signature_path TEXT NOT NULL,
    manifest_path TEXT NOT NULL,
    signed_at TEXT NOT NULL,
    last_verified_at TEXT,
    verification_status TEXT NOT NULL,
    verification_detail TEXT DEFAULT '',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (manifest_id) REFERENCES manifests(manifest_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS normalized_artifacts (
    artifact_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    source_file TEXT NOT NULL,
    event_type TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    account_id TEXT,
    event_timestamp TEXT,
    timestamp_source TEXT NOT NULL,
    timestamp_uncertainty TEXT NOT NULL,
    device_id TEXT,
    file_size INTEGER,
    file_hash TEXT,
    operation_type TEXT NOT NULL,
    original_metadata_json TEXT NOT NULL,
    transformations_json TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    extraction_status TEXT NOT NULL,
    extraction_method TEXT NOT NULL DEFAULT 'unspecified',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS correlations (
    correlation_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    artifact_a_id TEXT NOT NULL,
    artifact_b_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    confidence_label TEXT NOT NULL,
    matched_attributes_json TEXT NOT NULL,
    scoring_explanation_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS timeline_events (
    event_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    artifact_id TEXT,
    provider TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    event_timestamp TEXT,
    timestamp_source TEXT NOT NULL,
    timestamp_uncertainty TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    description TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tamper_findings (
    finding_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    finding_classification TEXT NOT NULL DEFAULT 'conflicting_evidence',
    affected_artifact TEXT NOT NULL,
    detection_rule TEXT NOT NULL,
    reason TEXT NOT NULL,
    supporting_evidence_json TEXT NOT NULL,
    conflicting_evidence_json TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    confidence_explanation_json TEXT NOT NULL,
    uncertainty_note TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigative_claims (
    claim_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    claim_statement TEXT NOT NULL,
    claim_category TEXT NOT NULL,
    classification TEXT NOT NULL,
    investigative_status TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    confidence_label TEXT NOT NULL,
    supporting_evidence_json TEXT NOT NULL,
    conflicting_evidence_json TEXT NOT NULL,
    missing_evidence_json TEXT NOT NULL,
    uncertainty_json TEXT NOT NULL,
    provenance_refs_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evaluation_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    scenarios_json TEXT NOT NULL,
    pqc_benchmark_json TEXT NOT NULL,
    comparison_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    investigator_name TEXT NOT NULL,
    organization TEXT NOT NULL,
    notes TEXT DEFAULT '',
    html_path TEXT NOT NULL,
    pdf_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS activity_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db(db_path: Optional[Path] = None) -> None:
    """Create tables, apply lightweight migrations, and seed default configuration if missing."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        _ensure_column(conn, "normalized_artifacts", "extraction_method", "TEXT NOT NULL DEFAULT 'unspecified'")
        _ensure_column(conn, "correlations", "provenance_json", "TEXT NOT NULL DEFAULT '{}'")
        _ensure_column(conn, "tamper_findings", "finding_classification", "TEXT NOT NULL DEFAULT 'conflicting_evidence'")
        _ensure_column(conn, "evaluation_runs", "comparison_json", "TEXT NOT NULL DEFAULT '{}'")
        now = utc_now_iso()
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)",
                (k, json.dumps(v), now),
            )


def get_settings(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Load persisted settings merged with defaults."""
    result = dict(DEFAULT_SETTINGS)
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
        for row in rows:
            try:
                result[row["key"]] = json.loads(row["value_json"])
            except json.JSONDecodeError:
                pass
    return result


def update_settings(updates: Dict[str, Any], db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Persist updated configuration settings."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        for k, v in updates.items():
            if k in DEFAULT_SETTINGS:
                conn.execute(
                    """
                    INSERT INTO settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                    """,
                    (k, json.dumps(v), now),
                )
    return get_settings(db_path)


def log_activity(case_id: Optional[str], action: str, detail: str, db_path: Optional[Path] = None) -> None:
    """Append an audit log entry."""
    with db_session(db_path) as conn:
        conn.execute(
            "INSERT INTO activity_logs (case_id, action, detail, created_at) VALUES (?, ?, ?, ?)",
            (case_id, action, detail, utc_now_iso()),
        )


def rows_to_dicts(rows: List[sqlite3.Row]) -> List[Dict[str, Any]]:
    """Convert sqlite3.Row list to plain dicts."""
    return [dict(r) for r in rows]
