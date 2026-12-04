"""Pydantic data models for API requests and responses."""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CaseCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=200)
    description: str = Field(default="", max_length=2000)
    investigator: str = Field(default="Lead Forensic Examiner", max_length=200)


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    investigator: Optional[str] = None
    status: Optional[str] = None


class FolderIngestRequest(BaseModel):
    folder_path: str = Field(..., min_length=1)
    provider: str = Field(default="auto")


class SampleIngestRequest(BaseModel):
    dataset_variant: str = Field(default="tampered_scenario", pattern="^(clean_baseline|tampered_scenario)$")


class SignManifestRequest(BaseModel):
    algorithm: str = Field(default="ML-DSA-65", pattern="^(ML-DSA-44|ML-DSA-65|ML-DSA-87)$")


class ReportRequest(BaseModel):
    investigator_name: str = Field(default="Lead Forensic Examiner")
    organization: str = Field(default="Digital Forensics Research Lab")
    notes: str = Field(default="")


class SettingsUpdateRequest(BaseModel):
    timestamp_proximity_seconds: Optional[int] = Field(default=None, ge=1, le=86400)
    near_timestamp_seconds: Optional[int] = Field(default=None, ge=60, le=604800)
    size_tolerance_bytes: Optional[int] = Field(default=None, ge=0, le=1048576)
    min_correlation_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    tamper_timestamp_conflict_seconds: Optional[int] = Field(default=None, ge=1, le=86400)
    default_pqc_algorithm: Optional[str] = Field(default=None, pattern="^(ML-DSA-44|ML-DSA-65|ML-DSA-87)$")


class IntegritySimulateChangeRequest(BaseModel):
    evidence_id: str
    mode: str = Field(default="append_byte", pattern="^(append_byte|delete_vault_copy)$")
