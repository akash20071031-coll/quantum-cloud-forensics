"""Provider-specific local artifact parsers and honest generic metadata fallback."""
from __future__ import annotations

import csv
import io
import json
import mimetypes
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SUPPORTED_TEXT_EXTS = {".json", ".csv", ".txt", ".log", ".tsv"}
SUPPORTED_DB_EXTS = {".db", ".sqlite", ".sqlite3", ".dbx"}

PROVIDER_KEYWORDS = {
    "google_drive": ("google", "gdrive", "drivefs", "mirror_sqlite", "metadata_sqlite", "cloud_graph"),
    "dropbox": ("dropbox", "filecache", "aggregation", "sync_history", "host.db"),
    "onedrive": ("onedrive", "syncengine", "usertelemetry", "odl", "clientpolicy"),
    "icloud": ("icloud", "clouddocs", "bird", "mobile_documents", "ubd"),
}

PROVIDER_LIMITATIONS = {
    "google_drive": (
        "Google Drive local clients (Drive for Desktop) store proprietary/evolving SQLite schemas "
        "(e.g., mirror_sqlite.db, metadata_sqlite_db) and protobuf/encrypted blobs. Non-SQLite binary "
        "caches without documented schemas are preserved with metadata fallback."
    ),
    "dropbox": (
        "Dropbox local databases (filecache.dbx, aggregation.dbx) are often SQLCipher-encrypted on modern "
        "desktop builds. This parser supports unencrypted SQLite schemas and exported JSON/CSV/TXT sync logs."
    ),
    "onedrive": (
        "Microsoft OneDrive uses obfuscated ODL binary logs and SyncEngine SQLite/DAT stores. Unobfuscated "
        "SQLite tables and text/CSV/JSON exports are parsed; encrypted/proprietary binary blobs fall back to metadata."
    ),
    "icloud": (
        "Apple iCloud Drive (Bird / CloudDocs) relies on macOS/Windows SQLite databases (client.db/server.db) "
        "and binary property lists. Standard SQLite tables and JSON/CSV/TXT logs are parsed directly."
    ),
    "generic": (
        "Generic evidence imports parse structured JSON/CSV/SQLite/log records when recognizable fields exist; "
        "arbitrary or binary files are preserved intact with filesystem metadata only and are NOT fabricated into cloud events."
    ),
}


def detect_provider(path: Path, explicit_provider: str = "auto") -> str:
    """Infer cloud provider from explicit setting or path/filename indicators."""
    if explicit_provider and explicit_provider != "auto":
        return explicit_provider.lower()
    joined = str(path).lower().replace("\\", "/")
    for provider, keywords in PROVIDER_KEYWORDS.items():
        if any(kw in joined for kw in keywords):
            return provider
    return "generic"


def build_preview(file_path: Path, max_chars: int = 1200) -> str:
    """Safely produce a human-readable preview of text/SQLite files or hex summary for binaries."""
    ext = file_path.suffix.lower()
    if ext in SUPPORTED_DB_EXTS or _looks_like_sqlite(file_path):
        try:
            conn = sqlite3.connect(f"file:{file_path}?mode=ro", uri=True)
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            summary_lines = [f"SQLite Database | Tables ({len(tables)}): {', '.join(tables[:12])}"]
            for tbl in tables[:3]:
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
                summary_lines.append(f"  - {tbl}: {cnt} rows")
            conn.close()
            return "\n".join(summary_lines)[:max_chars]
        except Exception as exc:
            return f"SQLite-like file (could not inspect tables: {exc})"
    try:
        raw = file_path.read_bytes()[:4096]
        if b"\x00" in raw:
            hex_head = raw[:32].hex(" ")
            return f"[Binary file, {file_path.stat().st_size} bytes] Header hex: {hex_head}"
        text = raw.decode("utf-8", errors="replace")
        return text[:max_chars]
    except Exception as exc:
        return f"[Preview unavailable: {exc}]"


def _looks_like_sqlite(file_path: Path) -> bool:
    try:
        with file_path.open("rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _parse_json_records(file_path: Path, default_provider: str) -> Tuple[List[Dict[str, Any]], str, str]:
    text = file_path.read_text(encoding="utf-8", errors="replace")
    data = json.loads(text)
    records: List[Dict[str, Any]] = []
    if isinstance(data, list):
        records = [item for item in data if isinstance(item, dict)]
    elif isinstance(data, dict):
        for key in ("events", "artifacts", "records", "items", "entries", "sync_logs", "files"):
            if isinstance(data.get(key), list):
                records = [item for item in data[key] if isinstance(item, dict)]
                break
        if not records and _has_forensic_keys(data):
            records = [data]
    if not records:
        return [], "metadata_fallback", "JSON file did not contain recognizable cloud artifact/event arrays."

    valid_records = [r for r in records if _has_forensic_keys(r)]
    if not valid_records:
        return [], "metadata_fallback", "JSON objects lacked recognizable file/event metadata fields; preserved as raw evidence."

    provider = default_provider
    if provider == "generic" and isinstance(data, dict) and data.get("provider"):
        provider = str(data["provider"]).lower()
    for r in valid_records:
        r.setdefault("_detected_provider", provider)
        r.setdefault("_timestamp_source", "json_record_field")
        r.setdefault("_extraction_method", "json_record_parser")
    return valid_records, "parsed", f"Parsed {len(valid_records)} JSON artifact records."


def _parse_csv_records(file_path: Path, default_provider: str) -> Tuple[List[Dict[str, Any]], str, str]:
    text = file_path.read_text(encoding="utf-8", errors="replace")
    dialect = csv.excel_tab if file_path.suffix.lower() == ".tsv" else csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    rows = [dict(r) for r in reader if r]
    if not rows:
        return [], "metadata_fallback", "CSV/TSV file contained no data rows."
    valid_rows = [r for r in rows if _has_forensic_keys(r)]
    if not valid_rows:
        return [], "metadata_fallback", "CSV columns did not match recognizable file/sync metadata fields."
    for r in valid_rows:
        r.setdefault("_detected_provider", default_provider)
        r.setdefault("_timestamp_source", "csv_column")
        r.setdefault("_extraction_method", "csv_dict_parser")
    return valid_rows, "parsed", f"Parsed {len(valid_rows)} CSV artifact rows."


_KV_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?:\[(?P<level>[A-Z]+)\]\s+)?"
    r"(?P<body>.+)$"
)
_KV_PAIR_RE = re.compile(r'([a-zA-Z0-9_]+)=("[^"]*"|\S+)')


def _parse_text_log(file_path: Path, default_provider: str) -> Tuple[List[Dict[str, Any]], str, str]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    records: List[Dict[str, Any]] = []
    for line_no, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Try JSON-lines first
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict) and _has_forensic_keys(obj):
                    obj.setdefault("_line_no", line_no)
                    obj.setdefault("_timestamp_source", "jsonl_log_line")
                    obj.setdefault("_extraction_method", "jsonl_log_parser")
                    records.append(obj)
                    continue
            except json.JSONDecodeError:
                pass
        match = _KV_LOG_RE.match(line)
        if match:
            body = match.group("body")
            kv = {k: v.strip('"') for k, v in _KV_PAIR_RE.findall(body)}
            if kv and _has_forensic_keys(kv):
                kv.setdefault("timestamp", match.group("ts"))
                kv.setdefault("log_level", match.group("level") or "INFO")
                kv.setdefault("_line_no", line_no)
                kv.setdefault("_timestamp_source", "client_text_log")
                kv.setdefault("_extraction_method", "text_kv_log_parser")
                records.append(kv)
    if not records:
        return [], "metadata_fallback", "Text/log file lacked structured cloud event lines; original file preserved without inventing events."
    for r in records:
        r.setdefault("_detected_provider", default_provider)
    return records, "parsed", f"Parsed {len(records)} structured log events."


def _parse_sqlite_db(file_path: Path, default_provider: str) -> Tuple[List[Dict[str, Any]], str, str]:
    conn = sqlite3.connect(f"file:{file_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        ]
        if not tables:
            return [], "metadata_fallback", "SQLite database had no user tables."

        records: List[Dict[str, Any]] = []
        used_tables: List[str] = []
        for tbl in tables:
            rows = conn.execute(f'SELECT * FROM "{tbl}"').fetchall()
            if not rows:
                continue
            sample = dict(rows[0])
            if not _has_forensic_keys(sample):
                continue
            used_tables.append(tbl)
            for idx, r in enumerate(rows):
                rec = dict(r)
                rec["_source_table"] = tbl
                rec["_row_index"] = idx
                rec["_detected_provider"] = _infer_provider_from_table(tbl, default_provider)
                rec["_timestamp_source"] = f"sqlite:{tbl}"
                rec["_extraction_method"] = f"sqlite_table_parser:{tbl}"
                records.append(rec)

        if not records:
            return [], "metadata_fallback", f"SQLite tables ({', '.join(tables)}) lacked recognizable cloud artifact fields; preserved intact."
        return records, "parsed", f"Parsed {len(records)} records from SQLite table(s): {', '.join(used_tables)}."
    finally:
        conn.close()


def _infer_provider_from_table(table_name: str, default_provider: str) -> str:
    low = table_name.lower()
    if "drive" in low or "cloud_graph" in low or "mirror" in low:
        return "google_drive" if default_provider == "generic" else default_provider
    if "dropbox" in low or "filecache" in low:
        return "dropbox" if default_provider == "generic" else default_provider
    if "onedrive" in low or "syncengine" in low:
        return "onedrive" if default_provider == "generic" else default_provider
    if "icloud" in low or "bird" in low or "clouddocs" in low:
        return "icloud" if default_provider == "generic" else default_provider
    return default_provider


def _has_forensic_keys(obj: Dict[str, Any]) -> bool:
    """Check whether a record has legitimate file/sync/forensic fields rather than arbitrary unrelated JSON."""
    norm_keys = {str(k).lower().strip() for k in obj.keys()}
    file_keys = {"file_name", "filename", "name", "local_title", "path", "file_path", "target_path", "relative_path", "doc_id", "item_id"}
    event_keys = {"event_type", "operation", "operation_type", "action", "event", "sync_state", "status", "timestamp", "event_timestamp", "modified_time", "mtime"}
    return bool(norm_keys & file_keys) and bool(norm_keys & (event_keys | {"sha256", "md5", "hash", "file_hash", "size", "file_size"}))


def parse_evidence_file(file_path: Path, explicit_provider: str = "auto") -> Dict[str, Any]:
    """
    Parse a local cloud evidence file using provider-aware parsers with honest metadata fallback.
    Never fabricates cloud events from arbitrary unsupported files.
    """
    provider = detect_provider(file_path, explicit_provider)
    ext = file_path.suffix.lower()
    mime, _ = mimetypes.guess_type(str(file_path))
    file_size = file_path.stat().st_size

    base_meta = {
        "filename": file_path.name,
        "extension": ext,
        "mime_type": mime or "application/octet-stream",
        "file_size": file_size,
        "provider_limitation": PROVIDER_LIMITATIONS.get(provider, PROVIDER_LIMITATIONS["generic"]),
    }

    try:
        if ext in SUPPORTED_DB_EXTS or _looks_like_sqlite(file_path):
            records, status, notes = _parse_sqlite_db(file_path, provider)
            return {
                "provider": provider,
                "source_type": "sqlite_db",
                "extraction_status": status,
                "extraction_notes": notes,
                "records": records,
                "file_metadata": base_meta,
            }
        if ext == ".json":
            records, status, notes = _parse_json_records(file_path, provider)
            return {
                "provider": provider,
                "source_type": "json",
                "extraction_status": status,
                "extraction_notes": notes,
                "records": records,
                "file_metadata": base_meta,
            }
        if ext in {".csv", ".tsv"}:
            records, status, notes = _parse_csv_records(file_path, provider)
            return {
                "provider": provider,
                "source_type": "csv",
                "extraction_status": status,
                "extraction_notes": notes,
                "records": records,
                "file_metadata": base_meta,
            }
        if ext in {".log", ".txt"}:
            records, status, notes = _parse_text_log(file_path, provider)
            return {
                "provider": provider,
                "source_type": "text_log",
                "extraction_status": status,
                "extraction_notes": notes,
                "records": records,
                "file_metadata": base_meta,
            }
    except Exception as exc:
        return {
            "provider": provider,
            "source_type": ext.lstrip(".") or "unknown",
            "extraction_status": "metadata_fallback",
            "extraction_notes": f"Parser error ({exc}); original file preserved intact with metadata fallback.",
            "records": [],
            "file_metadata": base_meta,
        }

    # Unsupported format: preserve original and return transparent metadata fallback with zero invented events
    return {
        "provider": provider,
        "source_type": ext.lstrip(".") or "binary",
        "extraction_status": "unsupported_preserved",
        "extraction_notes": (
            f"Unsupported format '{ext or 'binary'}' preserved intact in evidence vault. "
            "No cloud sync events extracted (generic metadata fallback only)."
        ),
        "records": [],
        "file_metadata": base_meta,
    }
