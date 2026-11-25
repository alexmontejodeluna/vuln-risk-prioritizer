"""FastAPI application for Risk-Based Vulnerability Prioritization (ISO 27001 A.8.8)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, Query, Response

from . import __version__
from .config import get_db_path
from .database import VulnDatabase
from .generator import generate_synthetic_scan
from .plotting import render_efficiency_curve_png
from .schemas import HealthResponse, IngestFindingsRequest, IngestFindingsResponse
from .scoring import compute_prioritization_benchmark, plan_remediation_sprint


def create_app(db_override: VulnDatabase | None = None) -> FastAPI:
    """FastAPI application factory with clean DB dependency injection."""

    def get_db() -> VulnDatabase:
        if db_override is not None:
            return db_override
        return VulnDatabase(get_db_path())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        get_db().init_schema()
        yield

    app = FastAPI(
        title="Vuln Risk Prioritizer API",
        version=__version__,
        description=(
            "FastAPI vulnerability prioritization engine combining CVSS v3.1, EPSS exploit "
            "probability, CISA KEV flags, internet exposure, and asset criticality to track "
            "ISO/IEC 27001 A.8.8 remediation SLAs and optimize patching sprints."
        ),
        lifespan=lifespan,
    )

    @app.get("/health", response_model=HealthResponse, tags=["System"])
    def health(db: VulnDatabase = Depends(get_db)) -> HealthResponse:
        total, p1, breached = db.get_health()
        return HealthResponse(
            status="ok",
            version=__version__,
            stored_findings=total,
            p1_emergency_findings=p1,
            sla_breached_findings=breached,
        )

    @app.post("/api/v1/findings/ingest", response_model=IngestFindingsResponse, tags=["Ingestion"])
    def ingest_findings(
        payload: IngestFindingsRequest,
        db: VulnDatabase = Depends(get_db),
    ) -> IngestFindingsResponse:
        """Ingest and risk-score vulnerability findings idempotently."""
        res = db.ingest_findings(
            findings=[f.model_dump() for f in payload.findings],
            scan_source=payload.scan_source,
        )
        return IngestFindingsResponse(**res)

    @app.post("/api/v1/demo/seed", response_model=IngestFindingsResponse, tags=["Demo"])
    def seed_demo_scan(
        count: int = Query(default=480, ge=50, le=2000),
        reset: bool = Query(default=True),
        db: VulnDatabase = Depends(get_db),
    ) -> IngestFindingsResponse:
        """Populate SQLite with a deterministic synthetic multi-asset SME vulnerability scan."""
        if reset:
            db.reset()
        findings = generate_synthetic_scan(n_findings=count, seed=42)
        res = db.ingest_findings(findings=findings, scan_source=f"synthetic_scan_{count}.json")
        return IngestFindingsResponse(**res)

    @app.get("/api/v1/analytics/sla-compliance", tags=["ISO 27001 A.8.8 Analytics"])
    def sla_compliance(db: VulnDatabase = Depends(get_db)) -> dict[str, object]:
        """Return ISO 27001 A.8.8 SLA compliance breakdown by priority tier and asset tier."""
        return {
            "by_priority_tier": db.get_sla_compliance_by_tier(),
            "by_asset_tier": db.get_risk_by_asset_tier(),
        }

    @app.get("/api/v1/analytics/prioritization-benchmark", tags=["ISO 27001 A.8.8 Analytics"])
    def prioritization_benchmark(db: VulnDatabase = Depends(get_db)) -> dict[str, object]:
        """Benchmark CVSS-only vs Risk-Based prioritization across patching budgets (5%-50%)."""
        findings = db.fetch_all_findings()
        return compute_prioritization_benchmark(findings)

    @app.get("/api/v1/remediation/sprint-plan", tags=["Remediation Planning"])
    def remediation_sprint_plan(
        budget_hours: float = Query(default=80.0, ge=8.0, le=1000.0),
        db: VulnDatabase = Depends(get_db),
    ) -> dict[str, object]:
        """Generate an engineering-hour-constrained remediation sprint plan vs CVSS-only packing."""
        findings = db.fetch_all_findings()
        return plan_remediation_sprint(findings, budget_hours=budget_hours)

    @app.get(
        "/api/v1/analytics/efficiency-plot",
        tags=["ISO 27001 A.8.8 Analytics"],
        responses={200: {"content": {"image/png": {}}}},
    )
    def efficiency_plot(db: VulnDatabase = Depends(get_db)) -> Response:
        """Serve a live PNG efficiency curve comparing CVSS-only vs Risk-Based patching."""
        findings = db.fetch_all_findings()
        benchmark = compute_prioritization_benchmark(findings)
        png = render_efficiency_curve_png(benchmark)
        return Response(content=png, media_type="image/png")

    return app


app = create_app()
