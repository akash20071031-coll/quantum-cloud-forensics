"""Evidence ingestion pipeline: uploads, ZIP extraction (zip-slip safe), local folder import, and DB persistence."""
from __future__ import annotations

import json
import shutil
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..database import db_session, log_activity, utc_now_iso
from .integrity import build_canonical_manifest, store_in_vault
from .normalizer import normalize_records
from .parsers import build_preview, parse_evidence_file


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> List[Path]:
    """Extract ZIP archive while preventing zip-slip directory traversal."""
    extracted: List[Path] = []
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            target = (dest_dir / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved)):
                raise ValueError(f"Unsafe ZIP entry path detected: {member.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(target)
    return extracted


def ingest_file_paths(
    case_id: str,
    files: List[tuple[Path, str]],
    explicit_provider: str = "auto",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Ingest a list of (disk_path, relative_display_path) items into a case."""
    now = utc_now_iso()
    ingested_evidence: List[Dict[str, Any]] = []
    total_artifacts = 0

    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not case_row:
            raise ValueError(f"Case {case_id} not found")

        for disk_path, rel_path in files:
            if not disk_path.is_file():
                continue
            evidence_id = f"EV-{uuid.uuid4().hex[:8].upper()}"
            vault_path, sha256_hex, file_size = store_in_vault(case_id, disk_path, evidence_id, disk_path.name)
            parsed = parse_evidence_file(vault_path, explicit_provider=explicit_provider)
            preview = build_preview(vault_path)

            conn.execute(
                """
                INSERT INTO evidence_files (
                    evidence_id, case_id, original_filename, relative_path, vault_path,
                    provider, source_type, file_size, sha256_initial, sha256_latest,
                    integrity_status, extraction_status, extraction_notes, metadata_json,
                    preview_text, imported_at, last_verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    disk_path.name,
                    rel_path.replace("\\", "/"),
                    str(vault_path),
                    parsed["provider"],
                    parsed["source_type"],
                    file_size,
                    sha256_hex,
                    sha256_hex,
                    "Verified",
                    parsed["extraction_status"],
                    parsed["extraction_notes"],
                    json.dumps(parsed["file_metadata"]),
                    preview,
                    now,
                    now,
                ),
            )

            norm_items = normalize_records(
                case_id=case_id,
                evidence_id=evidence_id,
                source_file=rel_path.replace("\\", "/"),
                provider=parsed["provider"],
                evidence_hash=sha256_hex,
                extraction_status=parsed["extraction_status"],
                records=parsed["records"],
            )
            for item in norm_items:
                conn.execute(
                    """
                    INSERT INTO normalized_artifacts (
                        artifact_id, case_id, evidence_id, provider, source_file,
                        event_type, file_name, file_path, account_id, event_timestamp,
                        timestamp_source, timestamp_uncertainty, device_id, file_size,
                        file_hash, operation_type, original_metadata_json,
                        transformations_json, evidence_hash, extraction_status, extraction_method
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["artifact_id"],
                        item["case_id"],
                        item["evidence_id"],
                        item["provider"],
                        item["source_file"],
                        item["event_type"],
                        item["file_name"],
                        item["file_path"],
                        item["account_id"],
                        item["event_timestamp"],
                        item["timestamp_source"],
                        item["timestamp_uncertainty"],
                        item["device_id"],
                        item["file_size"],
                        item["file_hash"],
                        item["operation_type"],
                        json.dumps(item["original_metadata"]),
                        json.dumps(item["transformations"]),
                        item["evidence_hash"],
                        item["extraction_status"],
                        item["extraction_method"],
                    ),
                )
            total_artifacts += len(norm_items)
            ingested_evidence.append(
                {
                    "evidence_id": evidence_id,
                    "original_filename": disk_path.name,
                    "relative_path": rel_path.replace("\\", "/"),
                    "provider": parsed["provider"],
                    "source_type": parsed["source_type"],
                    "file_size": file_size,
                    "sha256_initial": sha256_hex,
                    "extraction_status": parsed["extraction_status"],
                    "extraction_notes": parsed["extraction_notes"],
                    "artifacts_extracted": len(norm_items),
                }
            )

        conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))

    manifest = build_canonical_manifest(case_id, db_path=db_path)
    log_activity(
        case_id,
        "EVIDENCE_INGESTED",
        f"Ingested {len(ingested_evidence)} file(s), extracted {total_artifacts} normalized artifact(s)",
        db_path,
    )
    return {
        "case_id": case_id,
        "ingested_count": len(ingested_evidence),
        "artifacts_extracted": total_artifacts,
        "evidence": ingested_evidence,
        "manifest_id": manifest["manifest_id"],
    }


def ingest_folder(
    case_id: str,
    folder_path: str,
    explicit_provider: str = "auto",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Recursively ingest files from a local evidence folder."""
    root = Path(folder_path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Evidence folder does not exist or is not a directory: {folder_path}")
    file_tuples: List[tuple[Path, str]] = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root)).replace("\\", "/")
            file_tuples.append((p, rel))
    if not file_tuples:
        raise ValueError(f"No files found inside folder: {folder_path}")
    return ingest_file_paths(case_id, file_tuples, explicit_provider=explicit_provider, db_path=db_path)


def ingest_zip_bytes(
    case_id: str,
    zip_filename: str,
    data: bytes,
    explicit_provider: str = "auto",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Extract an uploaded ZIP archive safely and ingest all contained evidence files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        zip_path = tmp_path / Path(zip_filename).name
        zip_path.write_bytes(data)
        extract_dir = tmp_path / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        extracted_files = _safe_extract_zip(zip_path, extract_dir)
        if not extracted_files:
            raise ValueError("ZIP archive contained no files.")
        file_tuples = [
            (f, str(f.relative_to(extract_dir)).replace("\\", "/"))
            for f in sorted(extracted_files)
        ]
        return ingest_file_paths(case_id, file_tuples, explicit_provider=explicit_provider, db_path=db_path)
