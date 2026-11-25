"""Pydantic v2 request and response schemas for Vuln Risk Prioritizer API."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class FindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=2, max_length=64)
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,7}$")
    asset_name: str = Field(..., min_length=2, max_length=80)
    asset_tier: Literal["TIER_1_CRITICAL", "TIER_2_IMPORTANT", "TIER_3_INTERNAL"]
    department: str = Field(..., min_length=2, max_length=60)
    internet_exposed: bool
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    epss_score: float = Field(..., ge=0.0, le=1.0)
    is_kev: bool = False
    age_days: int = Field(..., ge=0, le=3650)
    patch_effort_hours: float = Field(..., gt=0.0, le=200.0)


class IngestFindingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_source: str = Field(default="scanner_export", min_length=1, max_length=80)
    findings: list[FindingIn] = Field(..., min_length=1, max_length=5000)


class IngestFindingsResponse(BaseModel):
    scan_source: str
    received: int
    inserted: int
    duplicates_skipped: int
    p1_emergency_count: int
    sla_breached_count: int


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    stored_findings: int
    p1_emergency_findings: int
    sla_breached_findings: int
