"""Unit and integration tests for Vuln Risk Prioritizer FastAPI service."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from vuln_risk_prioritizer.database import VulnDatabase
from vuln_risk_prioritizer.main import create_app
from vuln_risk_prioritizer.scoring import score_finding


def test_exposed_kev_medium_cvss_outranks_internal_low_epss_critical_cvss() -> None:
    """Core security logic: actively exploited exposed CVE must outrank internal low-EPSS CVSS 9.8."""
    exposed_kev = score_finding(
        cvss_score=7.5,
        epss_score=0.88,
        is_kev=True,
        internet_exposed=True,
        asset_tier="TIER_1_CRITICAL",
        age_days=3,
        patch_effort_hours=2.0,
    )
    internal_noise = score_finding(
        cvss_score=9.8,
        epss_score=0.008,
        is_kev=False,
        internet_exposed=False,
        asset_tier="TIER_3_INTERNAL",
        age_days=20,
        patch_effort_hours=6.0,
    )

    assert exposed_kev.priority_tier == "P1_EMERGENCY"
    assert exposed_kev.sla_breached is True  # 3 days > 2-day (48h) P1 SLA
    assert exposed_kev.risk_score > internal_noise.risk_score + 40.0
    assert exposed_kev.expected_exploit_risk > internal_noise.expected_exploit_risk * 10.0


def test_end_to_end_fastapi_seed_benchmark_sprint_and_png_plot(tmp_path: Path) -> None:
    db = VulnDatabase(tmp_path / "vuln.db")
    app = create_app(db_override=db)

    with TestClient(app) as client:
        # 1. Health check & OpenAPI docs
        assert client.get("/health").status_code == 200
        assert client.get("/docs").status_code == 200

        # 2. Seed 480 findings (+ 4 duplicates skipped idempotently)
        seed = client.post("/api/v1/demo/seed?count=480&reset=true")
        assert seed.status_code == 200
        body = seed.json()
        assert body["received"] == 484
        assert body["inserted"] == 480
        assert body["duplicates_skipped"] == 4

        # 3. Re-ingesting identical finding is strictly idempotent
        single_payload = {
            "scan_source": "manual_test",
            "findings": [
                {
                    "finding_id": "SCAN-2026-0001",
                    "cve_id": "CVE-2026-12345",
                    "asset_name": "vpn-gateway-edge01",
                    "asset_tier": "TIER_1_CRITICAL",
                    "department": "Infrastructure",
                    "internet_exposed": True,
                    "cvss_score": 8.8,
                    "epss_score": 0.91,
                    "is_kev": True,
                    "age_days": 4,
                    "patch_effort_hours": 2.0,
                }
            ],
        }
        dup_res = client.post("/api/v1/findings/ingest", json=single_payload)
        assert dup_res.status_code == 200
        assert dup_res.json()["inserted"] == 0
        assert dup_res.json()["duplicates_skipped"] == 1

        # 4. Prioritization benchmark shows large gain over CVSS-only at 15% budget
        bench = client.get("/api/v1/analytics/prioritization-benchmark").json()
        h15 = bench["headline_at_15pct_budget"]
        assert h15["risk_based_eliminated_pct"] > h15["cvss_only_risk_eliminated_pct"] + 25.0
        assert h15["risk_based_kev_exposed_caught_pct"] == 100.0

        # 5. 80-hour remediation sprint eliminates far more risk than CVSS-only packing
        sprint = client.get("/api/v1/remediation/sprint-plan?budget_hours=80").json()
        assert sprint["risk_reduction_gain_pp"] > 30.0
        assert sprint["risk_based_sprint"]["hours_used"] <= 80.0

        # 6. SLA compliance endpoint returns all 4 tiers
        sla = client.get("/api/v1/analytics/sla-compliance").json()
        assert len(sla["by_priority_tier"]) == 4

        # 7. Live PNG endpoint serves valid PNG bytes
        png = client.get("/api/v1/analytics/efficiency-plot")
        assert png.status_code == 200
        assert png.headers["content-type"] == "image/png"
        assert png.content[:8] == b"\x89PNG\r\n\x1a\n"
