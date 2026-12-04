"""FastAPI backend entrypoint and REST API routes for Quantum-Secure Cross-Provider Cloud Forensics."""
from __future__ import annotations

from contextlib import asynccontextmanager
import json
import platform
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import fastapi
import pandas as pd
import pydantic
import reportlab
from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from .config import MANIFESTS_DIR, REPORTS_DIR, SAMPLE_DATASET_DIR, VAULT_DIR, logger
from .database import db_session, get_settings, init_db, log_activity, rows_to_dicts, update_settings, utc_now_iso
from .models import (
    CaseCreate,
    CaseUpdate,
    FolderIngestRequest,
    IntegritySimulateChangeRequest,
    ReportRequest,
    SampleIngestRequest,
    SettingsUpdateRequest,
    SignManifestRequest,
)
from .services.correlator import run_case_correlation
from .services.evaluation import run_research_evaluation
from .services.ingestion import ingest_file_paths, ingest_folder, ingest_zip_bytes
from .services.integrity import (
    INTEGRITY_CAVEAT,
    build_canonical_manifest,
    simulate_vault_modification,
    verify_case_integrity,
)
from .services.parsers import PROVIDER_LIMITATIONS
from .services.pqc_crypto import (
    PQC_IMPLEMENTATION_NOTE,
    PQC_SCOPE_CAVEAT,
    sign_case_manifest,
    simulate_manifest_tamper,
    verify_case_signature,
)
from .services.reporting import generate_case_report
from .services.sample_data import ensure_sample_datasets
from .services.scoring import SCORING_LIMITATION
from .services.tamper_detector import TAMPER_CAVEAT, detect_tampering_and_inconsistencies
from .services.timeline import reconstruct_timeline


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    ensure_sample_datasets(force_reset=False)
    logger.info("Forensic database and synthetic datasets initialized.")
    yield


app = FastAPI(
    title="Quantum-Secure Cross-Provider Cloud Forensics API",
    version="1.0.0",
    description="Offline digital forensics platform with explainable cross-provider correlation and FIPS 204 ML-DSA manifest signatures.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "timestamp": utc_now_iso(), "offline_mode": True}


@app.get("/api/dashboard")
def get_dashboard(case_id: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    with db_session() as conn:
        total_cases = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        where_clause = "WHERE case_id = ?" if case_id else ""
        params = (case_id,) if case_id else ()

        ev_rows = rows_to_dicts(conn.execute(f"SELECT * FROM evidence_files {where_clause}", params).fetchall())
        art_rows = rows_to_dicts(conn.execute(f"SELECT * FROM normalized_artifacts {where_clause}", params).fetchall())
        corr_rows = rows_to_dicts(conn.execute(f"SELECT * FROM correlations {where_clause}", params).fetchall())
        finding_rows = rows_to_dicts(conn.execute(f"SELECT * FROM tamper_findings {where_clause}", params).fetchall())
        timeline_rows = rows_to_dicts(
            conn.execute(
                f"SELECT * FROM timeline_events {where_clause} ORDER BY COALESCE(event_timestamp, '9999') ASC LIMIT 200",
                params,
            ).fetchall()
        )
        act_rows = rows_to_dicts(
            conn.execute(
                f"SELECT * FROM activity_logs {where_clause} ORDER BY log_id DESC LIMIT 20",
                params,
            ).fetchall()
        )

    verified_count = sum(1 for e in ev_rows if e["integrity_status"] == "Verified")
    failure_count = sum(1 for e in ev_rows if e["integrity_status"] in {"Modified", "Missing"})

    provider_dist: Dict[str, int] = {}
    for a in art_rows:
        provider_dist[a["provider"]] = provider_dist.get(a["provider"], 0) + 1

    severity_dist: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in finding_rows:
        sev = f["severity"]
        severity_dist[sev] = severity_dist.get(sev, 0) + 1

    # Aggregate timeline buckets by date/hour for visualization
    timeline_series_map: Dict[str, Dict[str, Any]] = {}
    for t in timeline_rows:
        ts = t.get("event_timestamp") or "Unknown"
        bucket = ts[:16].replace("T", " ") if len(ts) >= 16 else ts
        if bucket not in timeline_series_map:
            timeline_series_map[bucket] = {"bucket": bucket, "events": 0, "high_severity": 0}
        timeline_series_map[bucket]["events"] += 1
        if t.get("severity") in {"High", "Critical"}:
            timeline_series_map[bucket]["high_severity"] += 1

    return {
        "scope_case_id": case_id,
        "metrics": {
            "total_cases": total_cases,
            "total_evidence_files": len(ev_rows),
            "verified_evidence": verified_count,
            "integrity_failures": failure_count,
            "normalized_artifacts": len(art_rows),
            "correlated_artifacts": len(corr_rows),
            "investigation_findings": len(finding_rows),
        },
        "provider_distribution": [{"provider": k, "count": v} for k, v in sorted(provider_dist.items())],
        "severity_distribution": [{"severity": k, "count": v} for k, v in severity_dist.items()],
        "timeline_series": list(timeline_series_map.values()),
        "recent_activity": act_rows,
    }


@app.get("/api/cases")
def list_cases() -> List[Dict[str, Any]]:
    with db_session() as conn:
        cases = rows_to_dicts(conn.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall())
        for c in cases:
            cid = c["case_id"]
            c["evidence_count"] = conn.execute("SELECT COUNT(*) FROM evidence_files WHERE case_id = ?", (cid,)).fetchone()[0]
            c["artifact_count"] = conn.execute("SELECT COUNT(*) FROM normalized_artifacts WHERE case_id = ?", (cid,)).fetchone()[0]
            c["finding_count"] = conn.execute("SELECT COUNT(*) FROM tamper_findings WHERE case_id = ?", (cid,)).fetchone()[0]
            sig = conn.execute("SELECT verification_status, algorithm FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC LIMIT 1", (cid,)).fetchone()
            c["pqc_status"] = sig["verification_status"] if sig else "Unsigned"
            c["pqc_algorithm"] = sig["algorithm"] if sig else None
    return cases


@app.post("/api/cases")
def create_case(payload: CaseCreate) -> Dict[str, Any]:
    case_id = f"CASE-{uuid.uuid4().hex[:6].upper()}"
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO cases (case_id, title, description, investigator, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'Open', ?, ?)
            """,
            (case_id, payload.title, payload.description, payload.investigator, now, now),
        )
        row = dict(conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone())
    log_activity(case_id, "CASE_CREATED", f"Created investigation case '{payload.title}'")
    return row


@app.get("/api/cases/{case_id}")
def get_case(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
        return dict(row)


@app.patch("/api/cases/{case_id}")
def update_case(case_id: str, payload: CaseUpdate) -> Dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
        fields = {k: v for k, v in payload.model_dump().items() if v is not None}
        if fields:
            fields["updated_at"] = utc_now_iso()
            sets = ", ".join(f"{k} = ?" for k in fields)
            conn.execute(f"UPDATE cases SET {sets} WHERE case_id = ?", (*fields.values(), case_id))
        updated = dict(conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone())
    return updated


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
        conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
    case_vault = VAULT_DIR / case_id
    if case_vault.exists():
        shutil.rmtree(case_vault, ignore_errors=True)
    for mf in MANIFESTS_DIR.glob(f"MAN-{case_id}-*"):
        mf.unlink(missing_ok=True)
    log_activity(None, "CASE_DELETED", f"Deleted case {case_id}")
    return {"deleted": True, "case_id": case_id}


@app.post("/api/cases/{case_id}/ingest/files")
async def ingest_uploaded_files(
    case_id: str,
    provider: str = Form(default="auto"),
    files: List[UploadFile] = File(...),
) -> Dict[str, Any]:
    if not files:
        raise HTTPException(status_code=400, detail="No files provided.")
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            file_tuples: List[tuple[Path, str]] = []
            for idx, uf in enumerate(files):
                safe_name = Path(uf.filename or f"upload_{idx}.bin").name
                dest = tmp_root / f"{idx}_{safe_name}"
                dest.write_bytes(await uf.read())
                file_tuples.append((dest, uf.filename or safe_name))
            return ingest_file_paths(case_id, file_tuples, explicit_provider=provider)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/cases/{case_id}/ingest/zip")
async def ingest_zip(
    case_id: str,
    provider: str = Form(default="auto"),
    archive: UploadFile = File(...),
) -> Dict[str, Any]:
    try:
        raw = await archive.read()
        return ingest_zip_bytes(case_id, archive.filename or "evidence.zip", raw, explicit_provider=provider)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to ingest ZIP archive: {exc}")


@app.post("/api/cases/{case_id}/ingest/folder")
def ingest_local_folder(case_id: str, payload: FolderIngestRequest) -> Dict[str, Any]:
    try:
        return ingest_folder(case_id, payload.folder_path, explicit_provider=payload.provider)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/cases/{case_id}/ingest/sample")
def ingest_sample_dataset(case_id: str, payload: SampleIngestRequest) -> Dict[str, Any]:
    ensure_sample_datasets(force_reset=False)
    target = SAMPLE_DATASET_DIR / payload.dataset_variant
    if not target.exists():
        raise HTTPException(status_code=404, detail="Sample dataset folder missing.")
    try:
        ing = ingest_folder(case_id, str(target), explicit_provider="auto")
        corr = run_case_correlation(case_id)
        tl = reconstruct_timeline(case_id)
        tamp = detect_tampering_and_inconsistencies(case_id)
        with db_session() as conn:
            conn.execute("UPDATE cases SET last_analyzed_at = ? WHERE case_id = ?", (utc_now_iso(), case_id))
        return {
            "ingestion": ing,
            "correlation_count": corr["correlations_created"],
            "timeline_count": tl["event_count"],
            "finding_count": tamp["finding_count"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/cases/{case_id}/evidence")
def list_case_evidence(case_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = rows_to_dicts(conn.execute("SELECT * FROM evidence_files WHERE case_id = ? ORDER BY imported_at ASC", (case_id,)).fetchall())
        for r in rows:
            r["metadata"] = json.loads(r.pop("metadata_json") or "{}")
        return rows


@app.post("/api/cases/{case_id}/analyze")
def analyze_case(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    corr = run_case_correlation(case_id)
    tl = reconstruct_timeline(case_id)
    tamp = detect_tampering_and_inconsistencies(case_id)
    with db_session() as conn:
        conn.execute("UPDATE cases SET last_analyzed_at = ?, updated_at = ? WHERE case_id = ?", (utc_now_iso(), utc_now_iso(), case_id))
    return {
        "case_id": case_id,
        "artifacts_evaluated": corr["artifacts_evaluated"],
        "correlations_created": corr["correlations_created"],
        "timeline_events": tl["event_count"],
        "tamper_findings": tamp["finding_count"],
    }


@app.get("/api/cases/{case_id}/integrity")
def get_case_integrity(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
        files = rows_to_dicts(conn.execute("SELECT * FROM evidence_files WHERE case_id = ? ORDER BY imported_at ASC", (case_id,)).fetchall())
        manifests = rows_to_dicts(conn.execute("SELECT manifest_id, version, created_at, manifest_sha256, entries_json FROM manifests WHERE case_id = ? ORDER BY version DESC", (case_id,)).fetchall())
    counts = {"Verified": 0, "Modified": 0, "Missing": 0, "Unverified": 0}
    for f in files:
        counts[f["integrity_status"]] = counts.get(f["integrity_status"], 0) + 1
    return {
        "case_id": case_id,
        "summary": counts,
        "evidence_files": files,
        "manifests": manifests,
        "caveat": INTEGRITY_CAVEAT,
    }


@app.post("/api/cases/{case_id}/integrity/verify")
def verify_integrity_endpoint(case_id: str) -> Dict[str, Any]:
    try:
        return verify_case_integrity(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/cases/{case_id}/integrity/manifest")
def create_manifest_endpoint(case_id: str) -> Dict[str, Any]:
    try:
        return build_canonical_manifest(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/cases/{case_id}/integrity/simulate")
def simulate_integrity_tamper(case_id: str, payload: IntegritySimulateChangeRequest) -> Dict[str, Any]:
    try:
        return simulate_vault_modification(case_id, payload.evidence_id, mode=payload.mode)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/cases/{case_id}/artifacts")
def get_artifacts(
    case_id: str,
    provider: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM normalized_artifacts WHERE case_id = ?"
    params: List[Any] = [case_id]
    if provider and provider != "all":
        query += " AND provider = ?"
        params.append(provider)
    if event_type and event_type != "all":
        query += " AND event_type = ?"
        params.append(event_type)
    if search:
        query += " AND (LOWER(file_name) LIKE ? OR LOWER(file_path) LIKE ? OR LOWER(COALESCE(file_hash, '')) LIKE ?)"
        like = f"%{search.lower()}%"
        params.extend([like, like, like])
    query += " ORDER BY COALESCE(event_timestamp, '9999') ASC"

    with db_session() as conn:
        rows = rows_to_dicts(conn.execute(query, params).fetchall())
        for r in rows:
            r["original_metadata"] = json.loads(r.pop("original_metadata_json"))
            r["transformations"] = json.loads(r.pop("transformations_json"))
        return rows


@app.get("/api/cases/{case_id}/correlations")
def get_correlations(case_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        arts = {
            r["artifact_id"]: dict(r)
            for r in conn.execute("SELECT * FROM normalized_artifacts WHERE case_id = ?", (case_id,)).fetchall()
        }
        rows = rows_to_dicts(
            conn.execute("SELECT * FROM correlations WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall()
        )
    for r in rows:
        r["matched_attributes"] = json.loads(r.pop("matched_attributes_json"))
        r["scoring_explanation"] = json.loads(r.pop("scoring_explanation_json"))
        a = arts.get(r["artifact_a_id"], {})
        b = arts.get(r["artifact_b_id"], {})
        r["artifact_a"] = {"artifact_id": r["artifact_a_id"], "provider": a.get("provider"), "file_name": a.get("file_name"), "event_type": a.get("event_type"), "event_timestamp": a.get("event_timestamp"), "file_hash": a.get("file_hash")}
        r["artifact_b"] = {"artifact_id": r["artifact_b_id"], "provider": b.get("provider"), "file_name": b.get("file_name"), "event_type": b.get("event_type"), "event_timestamp": b.get("event_timestamp"), "file_hash": b.get("file_hash")}
    return rows


@app.get("/api/cases/{case_id}/timeline")
def get_timeline(
    case_id: str,
    provider: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    start_time: Optional[str] = Query(default=None),
    end_time: Optional[str] = Query(default=None),
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM timeline_events WHERE case_id = ?"
    params: List[Any] = [case_id]
    if provider and provider != "all":
        query += " AND provider LIKE ?"
        params.append(f"%{provider}%")
    if event_type and event_type != "all":
        query += " AND event_type = ?"
        params.append(event_type)
    if severity and severity != "all":
        query += " AND severity = ?"
        params.append(severity)
    if start_time:
        query += " AND event_timestamp >= ?"
        params.append(start_time)
    if end_time:
        query += " AND event_timestamp <= ?"
        params.append(end_time)
    query += " ORDER BY COALESCE(event_timestamp, '9999-12-31T23:59:59+00:00') ASC"

    with db_session() as conn:
        rows = rows_to_dicts(conn.execute(query, params).fetchall())
        for r in rows:
            r["metadata"] = json.loads(r.pop("metadata_json"))
        return rows


@app.get("/api/cases/{case_id}/findings")
def get_findings(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        rows = rows_to_dicts(
            conn.execute("SELECT * FROM tamper_findings WHERE case_id = ? ORDER BY confidence_score DESC", (case_id,)).fetchall()
        )
    for r in rows:
        r["supporting_evidence"] = json.loads(r.pop("supporting_evidence_json"))
        r["conflicting_evidence"] = json.loads(r.pop("conflicting_evidence_json"))
        r["confidence_explanation"] = json.loads(r.pop("confidence_explanation_json"))
    return {
        "case_id": case_id,
        "caveat": TAMPER_CAVEAT,
        "scoring_limitation": SCORING_LIMITATION,
        "findings": rows,
    }


@app.get("/api/cases/{case_id}/pqc")
def get_pqc_status(case_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
            raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
        sigs = rows_to_dicts(conn.execute("SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC", (case_id,)).fetchall())
        manifests = rows_to_dicts(conn.execute("SELECT manifest_id, version, created_at, manifest_sha256, canonical_json FROM manifests WHERE case_id = ? ORDER BY version DESC", (case_id,)).fetchall())
    return {
        "case_id": case_id,
        "signatures": sigs,
        "latest_manifest": manifests[0] if manifests else None,
        "caveat": PQC_SCOPE_CAVEAT,
        "implementation_note": PQC_IMPLEMENTATION_NOTE,
    }


@app.post("/api/cases/{case_id}/pqc/sign")
def pqc_sign(case_id: str, payload: SignManifestRequest) -> Dict[str, Any]:
    try:
        return sign_case_manifest(case_id, algorithm=payload.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/cases/{case_id}/pqc/verify")
def pqc_verify(case_id: str) -> Dict[str, Any]:
    try:
        return verify_case_signature(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/cases/{case_id}/pqc/simulate-tamper")
def pqc_simulate_tamper(case_id: str) -> Dict[str, Any]:
    try:
        return simulate_manifest_tamper(case_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/cases/{case_id}/pqc/download/{artifact_type}")
def pqc_download_artifact(case_id: str, artifact_type: str) -> FileResponse:
    with db_session() as conn:
        sig = conn.execute("SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC LIMIT 1", (case_id,)).fetchone()
        if not sig:
            raise HTTPException(status_code=404, detail="No PQC signature found for this case.")
    path_map = {
        "manifest": Path(sig["manifest_path"]),
        "signature": Path(sig["signature_path"]),
        "public_key": Path(sig["public_key_path"]),
    }
    if artifact_type not in path_map:
        raise HTTPException(status_code=400, detail="artifact_type must be manifest, signature, or public_key")
    target = path_map[artifact_type]
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Artifact file {target.name} missing on disk.")
    return FileResponse(str(target), filename=target.name, media_type="application/json")


@app.post("/api/cases/{case_id}/reports")
def create_report(case_id: str, payload: ReportRequest) -> Dict[str, Any]:
    try:
        return generate_case_report(
            case_id,
            investigator_name=payload.investigator_name,
            organization=payload.organization,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/cases/{case_id}/reports")
def list_reports(case_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        return rows_to_dicts(conn.execute("SELECT * FROM reports WHERE case_id = ? ORDER BY created_at DESC", (case_id,)).fetchall())


@app.get("/api/reports/{report_id}/download/{fmt}")
def download_report(report_id: str, fmt: str) -> FileResponse:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE report_id = ?", (report_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Report not found")
    if fmt == "html":
        p = Path(row["html_path"])
        return FileResponse(str(p), filename=p.name, media_type="text/html")
    if fmt == "pdf":
        p = Path(row["pdf_path"])
        return FileResponse(str(p), filename=p.name, media_type="application/pdf")
    raise HTTPException(status_code=400, detail="Format must be html or pdf")


@app.post("/api/evaluation/run")
def execute_evaluation() -> Dict[str, Any]:
    return run_research_evaluation()


@app.get("/api/evaluation/history")
def get_evaluation_history() -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = rows_to_dicts(conn.execute("SELECT * FROM evaluation_runs ORDER BY created_at DESC LIMIT 20").fetchall())
    for r in rows:
        r["summary"] = json.loads(r.pop("summary_json"))
        r["scenarios"] = json.loads(r.pop("scenarios_json"))
        r["pqc_benchmarks"] = json.loads(r.pop("pqc_benchmark_json"))
    return rows


@app.get("/api/evaluation/dataset-info")
def dataset_info() -> Dict[str, Any]:
    ensure_sample_datasets(force_reset=False)
    gt = json.loads((SAMPLE_DATASET_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    docs = (SAMPLE_DATASET_DIR / "DATASET_DOCS.md").read_text(encoding="utf-8")
    return {"sample_dir": str(SAMPLE_DATASET_DIR), "ground_truth": gt, "documentation": docs}


@app.post("/api/evaluation/reset-dataset")
def reset_dataset() -> Dict[str, Any]:
    return ensure_sample_datasets(force_reset=True)


@app.get("/api/settings")
def read_settings() -> Dict[str, Any]:
    return get_settings()


@app.put("/api/settings")
def write_settings(payload: SettingsUpdateRequest) -> Dict[str, Any]:
    updates = {k: v for k, v in payload.model_dump().items() if v is not None}
    return update_settings(updates)


@app.get("/api/system-info")
def system_info() -> Dict[str, Any]:
    return {
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "fastapi_version": fastapi.__version__,
        "pandas_version": pd.__version__,
        "pydantic_version": pydantic.__version__,
        "reportlab_version": reportlab.__version__,
        "pqc_backend": "dilithium-py 1.5.1 (NIST FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87)",
        "hash_algorithm": "SHA-256 (hashlib)",
        "offline_capable": True,
        "provider_limitations": PROVIDER_LIMITATIONS,
        "caveats": {
            "integrity": INTEGRITY_CAVEAT,
            "tamper": TAMPER_CAVEAT,
            "scoring": SCORING_LIMITATION,
            "pqc": PQC_SCOPE_CAVEAT,
        },
    }
