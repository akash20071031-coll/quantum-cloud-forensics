"""Post-quantum digital signature module implementing NIST FIPS 204 ML-DSA via dilithium-py."""
from __future__ import annotations

import base64
import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

from ..config import MANIFESTS_DIR, PQC_KEYS_DIR
from ..database import db_session, log_activity, utc_now_iso
from .integrity import build_canonical_manifest, compute_bytes_sha256

ALGORITHMS = {
    "ML-DSA-44": ML_DSA_44,
    "ML-DSA-65": ML_DSA_65,
    "ML-DSA-87": ML_DSA_87,
}

PQC_SCOPE_CAVEAT = (
    "Post-Quantum Protection Scope: FIPS 204 ML-DSA signatures protect the canonical evidence manifest "
    "against unauthorized post-signing modification and support offline authenticity verification of the "
    "signed forensic record. This does NOT make external cloud storage platforms themselves quantum-secure."
)

PQC_IMPLEMENTATION_NOTE = (
    "Implemented using dilithium-py (pure-Python FIPS 204 ML-DSA-44/65/87). Suitable for research prototyping "
    "and offline forensic verification; non-constant-time Python execution should be swapped for a constant-time "
    "native module (e.g., liboqs/pqcrypto) in hardened production deployments."
)


def _get_or_create_keypair(algorithm: str) -> Dict[str, Any]:
    """Load an existing ML-DSA keypair for the algorithm or generate and store keys separately."""
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm}")
    impl = ALGORITHMS[algorithm]
    slug = algorithm.lower().replace("-", "_")
    pub_path = PQC_KEYS_DIR / f"{slug}_public.json"
    sec_path = PQC_KEYS_DIR / f"{slug}_secret.json"

    if pub_path.exists() and sec_path.exists():
        pub_doc = json.loads(pub_path.read_text(encoding="utf-8"))
        sec_doc = json.loads(sec_path.read_text(encoding="utf-8"))
        return {
            "key_id": pub_doc["key_id"],
            "algorithm": algorithm,
            "pk": base64.b64decode(pub_doc["public_key_b64"]),
            "sk": base64.b64decode(sec_doc["secret_key_b64"]),
            "public_key_b64": pub_doc["public_key_b64"],
            "public_key_path": str(pub_path),
            "secret_key_path": str(sec_path),
            "keygen_ms": 0.0,
        }

    t0 = time.perf_counter()
    pk, sk = impl.keygen()
    keygen_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    key_id = f"PQC-{slug.upper()}-{uuid.uuid4().hex[:8].upper()}"
    created_at = utc_now_iso()
    pk_b64 = base64.b64encode(pk).decode("ascii")
    sk_b64 = base64.b64encode(sk).decode("ascii")

    pub_path.write_text(
        json.dumps(
            {
                "key_id": key_id,
                "algorithm": algorithm,
                "fips_standard": "NIST FIPS 204",
                "public_key_bytes": len(pk),
                "created_at": created_at,
                "public_key_b64": pk_b64,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    sec_path.write_text(
        json.dumps(
            {
                "key_id": key_id,
                "algorithm": algorithm,
                "secret_key_bytes": len(sk),
                "created_at": created_at,
                "secret_key_b64": sk_b64,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "key_id": key_id,
        "algorithm": algorithm,
        "pk": pk,
        "sk": sk,
        "public_key_b64": pk_b64,
        "public_key_path": str(pub_path),
        "secret_key_path": str(sec_path),
        "keygen_ms": keygen_ms,
    }


def sign_case_manifest(case_id: str, algorithm: str = "ML-DSA-65", db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Generate a fresh canonical manifest for the case, sign it with FIPS 204 ML-DSA, and store artifacts separately."""
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported ML-DSA algorithm '{algorithm}'. Choose ML-DSA-44, ML-DSA-65, or ML-DSA-87.")

    manifest = build_canonical_manifest(case_id, db_path=db_path)
    canonical_bytes = manifest["canonical_json"].encode("utf-8")
    keys = _get_or_create_keypair(algorithm)
    impl = ALGORITHMS[algorithm]

    t0 = time.perf_counter()
    sig_bytes = impl.sign(keys["sk"], canonical_bytes)
    sign_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    t1 = time.perf_counter()
    immediate_ok = bool(impl.verify(keys["pk"], canonical_bytes, sig_bytes))
    verify_ms = round((time.perf_counter() - t1) * 1000.0, 3)

    sig_id = f"SIG-{uuid.uuid4().hex[:8].upper()}"
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    signed_at = utc_now_iso()

    sig_path = MANIFESTS_DIR / f"{manifest['manifest_id']}.sig.json"
    pub_export_path = MANIFESTS_DIR / f"{manifest['manifest_id']}.pub.json"

    sig_path.write_text(
        json.dumps(
            {
                "signature_id": sig_id,
                "manifest_id": manifest["manifest_id"],
                "manifest_sha256": manifest["manifest_sha256"],
                "algorithm": algorithm,
                "fips_standard": "NIST FIPS 204",
                "key_id": keys["key_id"],
                "signature_bytes": len(sig_bytes),
                "signed_at": signed_at,
                "signature_b64": sig_b64,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    pub_export_path.write_text(
        json.dumps(
            {
                "key_id": keys["key_id"],
                "algorithm": algorithm,
                "public_key_bytes": len(keys["pk"]),
                "public_key_b64": keys["public_key_b64"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    status = "VALID" if immediate_ok else "INVALID"
    detail = f"ML-DSA signature generated and self-verified ({len(sig_bytes)} bytes, sign={sign_ms}ms, verify={verify_ms}ms)."

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO pqc_signatures (
                signature_id, case_id, manifest_id, algorithm, key_id,
                public_key_b64, signature_b64, public_key_path, signature_path,
                manifest_path, signed_at, last_verified_at, verification_status, verification_detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sig_id,
                case_id,
                manifest["manifest_id"],
                algorithm,
                keys["key_id"],
                keys["public_key_b64"],
                sig_b64,
                str(pub_export_path),
                str(sig_path),
                manifest["manifest_path"],
                signed_at,
                signed_at,
                status,
                detail,
            ),
        )

    log_activity(case_id, "PQC_MANIFEST_SIGNED", f"Signed {manifest['manifest_id']} using {algorithm}", db_path)
    return {
        "signature_id": sig_id,
        "case_id": case_id,
        "manifest_id": manifest["manifest_id"],
        "manifest_sha256": manifest["manifest_sha256"],
        "algorithm": algorithm,
        "key_id": keys["key_id"],
        "public_key_bytes": len(keys["pk"]),
        "signature_bytes": len(sig_bytes),
        "signed_at": signed_at,
        "verification_status": status,
        "verification_detail": detail,
        "sign_ms": sign_ms,
        "verify_ms": verify_ms,
        "manifest_path": manifest["manifest_path"],
        "signature_path": str(sig_path),
        "public_key_path": str(pub_export_path),
        "caveat": PQC_SCOPE_CAVEAT,
        "implementation_note": PQC_IMPLEMENTATION_NOTE,
    }


def verify_case_signature(case_id: str, signature_id: Optional[str] = None, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Verify the stored ML-DSA signature against:
      1) the on-disk canonical manifest file (detecting disk tampering)
      2) the database canonical manifest
      3) current live evidence SHA-256 hashes (detecting post-signing evidence drift)
    """
    now = utc_now_iso()
    with db_session(db_path) as conn:
        if signature_id:
            sig_row = conn.execute(
                "SELECT * FROM pqc_signatures WHERE case_id = ? AND signature_id = ?",
                (case_id, signature_id),
            ).fetchone()
        else:
            sig_row = conn.execute(
                "SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC LIMIT 1",
                (case_id,),
            ).fetchone()
        if not sig_row:
            raise ValueError(f"No PQC signature found for case {case_id}")

        manifest_row = conn.execute(
            "SELECT * FROM manifests WHERE manifest_id = ?",
            (sig_row["manifest_id"],),
        ).fetchone()
        if not manifest_row:
            raise ValueError(f"Manifest {sig_row['manifest_id']} missing from database")

        evidence_rows = conn.execute(
            "SELECT evidence_id, sha256_latest, integrity_status FROM evidence_files WHERE case_id = ?",
            (case_id,),
        ).fetchall()

    algorithm = sig_row["algorithm"]
    impl = ALGORITHMS[algorithm]

    # Read external signature & public key files if present to verify separated artifacts
    sig_file = Path(sig_row["signature_path"])
    pub_file = Path(sig_row["public_key_path"])
    man_file = Path(sig_row["manifest_path"])

    reasons = []
    manifest_tampered_on_disk = False
    if man_file.exists():
        disk_manifest_text = man_file.read_text(encoding="utf-8")
        disk_manifest_bytes = disk_manifest_text.encode("utf-8")
        disk_sha256 = compute_bytes_sha256(disk_manifest_bytes)
        if disk_sha256 != manifest_row["manifest_sha256"]:
            manifest_tampered_on_disk = True
            reasons.append("Canonical manifest file on disk differs from signed SHA-256 digest.")
    else:
        disk_manifest_bytes = manifest_row["canonical_json"].encode("utf-8")
        disk_sha256 = manifest_row["manifest_sha256"]
        reasons.append("Manifest JSON file missing on disk; verified against database record.")

    if sig_file.exists():
        sig_doc = json.loads(sig_file.read_text(encoding="utf-8"))
        sig_bytes = base64.b64decode(sig_doc["signature_b64"])
    else:
        sig_bytes = base64.b64decode(sig_row["signature_b64"])
        reasons.append("External .sig.json missing on disk; fell back to DB signature.")

    if pub_file.exists():
        pub_doc = json.loads(pub_file.read_text(encoding="utf-8"))
        pk_bytes = base64.b64decode(pub_doc["public_key_b64"])
    else:
        pk_bytes = base64.b64decode(sig_row["public_key_b64"])
        reasons.append("External .pub.json missing on disk; fell back to DB public key.")

    t0 = time.perf_counter()
    crypto_valid = bool(impl.verify(pk_bytes, disk_manifest_bytes, sig_bytes))
    verify_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    # Check whether live evidence hashes still match signed manifest entries
    signed_entries = {e["evidence_id"]: e for e in json.loads(manifest_row["entries_json"])}
    live_map = {r["evidence_id"]: dict(r) for r in evidence_rows}
    evidence_drift = []
    for ev_id, entry in signed_entries.items():
        if ev_id not in live_map:
            evidence_drift.append(f"{ev_id} missing from case")
        elif live_map[ev_id]["sha256_latest"] != entry["sha256_initial"]:
            evidence_drift.append(f"{ev_id} hash changed ({live_map[ev_id]['integrity_status']})")
    if evidence_drift:
        reasons.append("Signed manifest valid cryptographically, but live case evidence changed: " + "; ".join(evidence_drift))

    if not crypto_valid:
        status = "INVALID_SIGNATURE"
        detail = "ML-DSA signature verification FAILED. Manifest or signature has been modified."
    elif manifest_tampered_on_disk:
        status = "MANIFEST_MODIFIED"
        detail = "Manifest file on disk does not match signed digest."
    elif evidence_drift:
        status = "EVIDENCE_DRIFT"
        detail = "; ".join(reasons)
    else:
        status = "VALID"
        detail = f"{algorithm} signature verified successfully against canonical manifest and live evidence ({verify_ms}ms)."

    with db_session(db_path) as conn:
        conn.execute(
            "UPDATE pqc_signatures SET last_verified_at = ?, verification_status = ?, verification_detail = ? WHERE signature_id = ?",
            (now, status, detail, sig_row["signature_id"]),
        )

    log_activity(case_id, "PQC_SIGNATURE_VERIFIED", f"{sig_row['signature_id']} -> {status}", db_path)
    return {
        "signature_id": sig_row["signature_id"],
        "case_id": case_id,
        "manifest_id": sig_row["manifest_id"],
        "algorithm": algorithm,
        "key_id": sig_row["key_id"],
        "crypto_valid": crypto_valid,
        "manifest_tampered_on_disk": manifest_tampered_on_disk,
        "evidence_drift": evidence_drift,
        "verification_status": status,
        "verification_detail": detail,
        "verify_ms": verify_ms,
        "checked_at": now,
        "caveat": PQC_SCOPE_CAVEAT,
    }


def simulate_manifest_tamper(case_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Modify the on-disk canonical manifest JSON to demonstrate ML-DSA tamper detection, then verify."""
    with db_session(db_path) as conn:
        sig_row = conn.execute(
            "SELECT * FROM pqc_signatures WHERE case_id = ? ORDER BY signed_at DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        if not sig_row:
            raise ValueError(f"No signed manifest exists for case {case_id}. Sign the manifest first.")
        man_file = Path(sig_row["manifest_path"])

    if not man_file.exists():
        raise ValueError("Manifest file missing on disk.")
    raw = man_file.read_text(encoding="utf-8")
    tampered = raw.replace('"hash_algorithm":"SHA-256"', '"hash_algorithm":"SHA-256-TAMPERED"')
    if tampered == raw:
        tampered = raw + " "
    man_file.write_text(tampered, encoding="utf-8")
    log_activity(case_id, "PQC_MANIFEST_TAMPER_TEST", f"Simulated disk modification on {man_file.name}", db_path)
    return verify_case_signature(case_id, signature_id=sig_row["signature_id"], db_path=db_path)
