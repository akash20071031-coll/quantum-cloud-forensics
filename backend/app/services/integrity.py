"""Evidence integrity verification, SHA-256 vaulting, and manifest comparison."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import MANIFESTS_DIR, VAULT_DIR
from ..database import db_session, log_activity, rows_to_dicts, utc_now_iso

INTEGRITY_CAVEAT = (
    "Forensic Integrity Notice: A SHA-256 hash verifies bit-level integrity AFTER evidence "
    "collection/ingestion into the vault. It does NOT prove that the evidence was genuine or "
    "unmodified prior to collection."
)


def compute_sha256(file_path: Path) -> str:
    """Compute streaming SHA-256 hex digest for a file."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest for an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def store_in_vault(case_id: str, source_path: Path, evidence_id: str, relative_name: str) -> Tuple[Path, str, int]:
    """Copy evidence file into the immutable case vault without modifying the original."""
    case_vault = VAULT_DIR / case_id
    case_vault.mkdir(parents=True, exist_ok=True)
    safe_name = Path(relative_name).name.replace("..", "_")
    dest_path = case_vault / f"{evidence_id}_{safe_name}"
    shutil.copy2(source_path, dest_path)
    # Mark vault file read-only on Windows/POSIX as an accidental-edit safeguard
    try:
        os.chmod(dest_path, stat.S_IREAD)
    except OSError:
        pass
    digest = compute_sha256(dest_path)
    size = dest_path.stat().st_size
    return dest_path, digest, size


def build_canonical_manifest(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Generate and persist an evidence integrity manifest for the given case."""
    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not case_row:
            raise ValueError(f"Case {case_id} not found")
        evidence_rows = rows_to_dicts(
            conn.execute(
                "SELECT * FROM evidence_files WHERE case_id = ? ORDER BY evidence_id ASC",
                (case_id,),
            ).fetchall()
        )
        ver_row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS max_ver FROM manifests WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        next_version = int(ver_row["max_ver"]) + 1

        entries = [
            {
                "evidence_id": row["evidence_id"],
                "original_filename": row["original_filename"],
                "relative_path": row["relative_path"],
                "provider": row["provider"],
                "source_type": row["source_type"],
                "file_size": row["file_size"],
                "sha256_initial": row["sha256_initial"],
                "sha256_latest": row["sha256_latest"],
                "integrity_status": row["integrity_status"],
                "imported_at": row["imported_at"],
            }
            for row in evidence_rows
        ]

        manifest_id = f"MAN-{case_id}-{next_version:03d}-{uuid.uuid4().hex[:6].upper()}"
        created_at = utc_now_iso()
        manifest_payload = {
            "manifest_id": manifest_id,
            "manifest_version": next_version,
            "case_id": case_id,
            "case_title": case_row["title"],
            "created_at": created_at,
            "hash_algorithm": "SHA-256",
            "caveat": INTEGRITY_CAVEAT,
            "evidence_count": len(entries),
            "entries": entries,
        }
        canonical_json = json.dumps(manifest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        manifest_sha256 = compute_bytes_sha256(canonical_json.encode("utf-8"))

        conn.execute(
            """
            INSERT INTO manifests (manifest_id, case_id, version, created_at, canonical_json, manifest_sha256, entries_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                manifest_id,
                case_id,
                next_version,
                created_at,
                canonical_json,
                manifest_sha256,
                json.dumps(entries),
            ),
        )

    manifest_file = MANIFESTS_DIR / f"{manifest_id}.json"
    manifest_file.write_text(canonical_json, encoding="utf-8")
    log_activity(case_id, "MANIFEST_GENERATED", f"Generated manifest {manifest_id} ({len(entries)} files)", db_path)

    return {
        "manifest_id": manifest_id,
        "version": next_version,
        "case_id": case_id,
        "created_at": created_at,
        "manifest_sha256": manifest_sha256,
        "canonical_json": canonical_json,
        "manifest_path": str(manifest_file),
        "entries": entries,
        "caveat": INTEGRITY_CAVEAT,
    }


def verify_case_integrity(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Re-compute SHA-256 hashes of all vaulted evidence files and compare against baseline & prior manifest."""
    now = utc_now_iso()
    results: List[Dict[str, Any]] = []
    counts = {"Verified": 0, "Modified": 0, "Missing": 0, "Unverified": 0}

    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not case_row:
            raise ValueError(f"Case {case_id} not found")

        files = rows_to_dicts(
            conn.execute("SELECT * FROM evidence_files WHERE case_id = ? ORDER BY imported_at ASC", (case_id,)).fetchall()
        )
        prior_manifest = conn.execute(
            "SELECT * FROM manifests WHERE case_id = ? ORDER BY version DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        prior_entries_map: Dict[str, Dict[str, Any]] = {}
        if prior_manifest:
            for item in json.loads(prior_manifest["entries_json"]):
                prior_entries_map[item["evidence_id"]] = item

        current_ids = set()
        for f in files:
            ev_id = f["evidence_id"]
            current_ids.add(ev_id)
            vault_path = Path(f["vault_path"])
            if not f["sha256_initial"]:
                status = "Unverified"
                latest_hash = ""
                detail = "No baseline SHA-256 recorded at ingestion."
            elif not vault_path.exists():
                status = "Missing"
                latest_hash = ""
                detail = f"Vaulted evidence file missing at {vault_path.name}."
            else:
                latest_hash = compute_sha256(vault_path)
                if latest_hash == f["sha256_initial"]:
                    status = "Verified"
                    detail = "Current vault SHA-256 matches ingestion baseline."
                else:
                    status = "Modified"
                    detail = (
                        f"Post-ingestion SHA-256 mismatch: expected {f['sha256_initial'][:16]}..., "
                        f"observed {latest_hash[:16]}..."
                    )

            counts[status] += 1
            conn.execute(
                """
                UPDATE evidence_files
                SET sha256_latest = ?, integrity_status = ?, last_verified_at = ?
                WHERE evidence_id = ?
                """,
                (latest_hash, status, now, ev_id),
            )
            results.append(
                {
                    "evidence_id": ev_id,
                    "original_filename": f["original_filename"],
                    "provider": f["provider"],
                    "file_size": f["file_size"],
                    "sha256_initial": f["sha256_initial"],
                    "sha256_latest": latest_hash,
                    "integrity_status": status,
                    "detail": detail,
                    "checked_at": now,
                }
            )

        # Detect evidence files that existed in the prior manifest but are now absent from case records
        manifest_missing: List[Dict[str, Any]] = []
        for prev_id, prev_entry in prior_entries_map.items():
            if prev_id not in current_ids:
                counts["Missing"] += 1
                manifest_missing.append(
                    {
                        "evidence_id": prev_id,
                        "original_filename": prev_entry.get("original_filename", "unknown"),
                        "provider": prev_entry.get("provider", "generic"),
                        "file_size": prev_entry.get("file_size", 0),
                        "sha256_initial": prev_entry.get("sha256_initial", ""),
                        "sha256_latest": "",
                        "integrity_status": "Missing",
                        "detail": "Present in previous manifest but missing from current evidence inventory.",
                        "checked_at": now,
                    }
                )

    results.extend(manifest_missing)
    log_activity(
        case_id,
        "INTEGRITY_VERIFIED",
        f"Verified={counts['Verified']}, Modified={counts['Modified']}, Missing={counts['Missing']}, Unverified={counts['Unverified']}",
        db_path,
    )
    return {
        "case_id": case_id,
        "checked_at": now,
        "summary": counts,
        "prior_manifest_id": prior_manifest["manifest_id"] if prior_manifest else None,
        "results": results,
        "caveat": INTEGRITY_CAVEAT,
    }


def simulate_vault_modification(
    case_id: str, evidence_id: str, mode: str = "append_byte", db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Controlled research utility to simulate post-ingestion tampering on a vault copy (for lab testing)."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM evidence_files WHERE case_id = ? AND evidence_id = ?",
            (case_id, evidence_id),
        ).fetchone()
        if not row:
            raise ValueError(f"Evidence {evidence_id} not found in case {case_id}")
        vault_path = Path(row["vault_path"])

    if vault_path.exists():
        try:
            os.chmod(vault_path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        if mode == "delete_vault_copy":
            vault_path.unlink()
        else:
            with vault_path.open("ab") as f:
                f.write(b"\n[SIMULATED_POST_INGESTION_TAMPER]")
            try:
                os.chmod(vault_path, stat.S_IREAD)
            except OSError:
                pass

    log_activity(case_id, "TAMPER_SIMULATION", f"Simulated '{mode}' on vault file {evidence_id}", db_path)
    return verify_case_integrity(case_id, db_path)
