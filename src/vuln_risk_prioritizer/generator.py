"""Deterministic synthetic multi-asset SME vulnerability scanner dataset (480 CVEs)."""

from __future__ import annotations

import random
from typing import Any

ASSETS: list[tuple[str, str, str, bool]] = [
    # asset_name, asset_tier, department, internet_exposed
    ("vpn-gateway-edge01", "TIER_1_CRITICAL", "Infrastructure", True),
    ("customer-api-prod", "TIER_1_CRITICAL", "Engineering", True),
    ("erp-billing-core", "TIER_1_CRITICAL", "Finance", False),
    ("sso-identity-idp", "TIER_1_CRITICAL", "Infrastructure", True),
    ("web-portal-public", "TIER_2_IMPORTANT", "Sales", True),
    ("bi-analytics-srv", "TIER_2_IMPORTANT", "Analytics", False),
    ("hr-payroll-app", "TIER_2_IMPORTANT", "HR", False),
    ("staging-k8s-node01", "TIER_3_INTERNAL", "Engineering", False),
    ("dev-build-runner02", "TIER_3_INTERNAL", "Engineering", False),
    ("lab-print-server", "TIER_3_INTERNAL", "Operations", False),
    ("archive-nas-local", "TIER_3_INTERNAL", "Operations", False),
]


def generate_synthetic_scan(n_findings: int = 480, seed: int = 42) -> list[dict[str, Any]]:
    """Generate a realistic SME vulnerability backlog mirroring CVSS vs EPSS divergence.

    Key realistic pattern:
      - Many CVSS 7.5-9.8 findings sit on internal dev/staging assets with very low EPSS (< 0.04)
      - A concentrated minority (~10%) of CVEs have high EPSS (> 0.55) or CISA KEV active
        exploitation, including CVSS 6.5-8.4 flaws on internet-facing Tier-1 assets that
        naive CVSS-only sorting misses or delays!
    """
    rng = random.Random(seed)
    findings: list[dict[str, Any]] = []

    for i in range(1, n_findings + 1):
        asset_name, asset_tier, dept, exposed = rng.choice(ASSETS)
        year = rng.choice([2023, 2024, 2025, 2026])
        cve_num = 10000 + i * 17 + rng.randint(0, 9)
        cve_id = f"CVE-{year}-{cve_num}"

        roll = rng.random()
        if roll < 0.065:
            # Active KEV / high-EPSS threat (includes CVSS 6.5-8.9 flaws that CVSS>=9 filters miss!)
            is_kev = True
            epss = round(rng.uniform(0.62, 0.97), 4)
            cvss = round(rng.uniform(6.4, 9.4), 1)
            # Bias active threats slightly toward edge/public assets
            if rng.random() < 0.65:
                asset_name, asset_tier, dept, exposed = rng.choice(
                    [a for a in ASSETS if a[3]]
                )
            age_days = rng.randint(1, 14)
            effort = round(rng.uniform(1.5, 6.0), 1)
        elif roll < 0.14:
            # High EPSS non-KEV emerging exploit
            is_kev = False
            epss = round(rng.uniform(0.38, 0.82), 4)
            cvss = round(rng.uniform(5.8, 8.6), 1)
            age_days = rng.randint(2, 24)
            effort = round(rng.uniform(1.5, 5.5), 1)
        elif roll < 0.42:
            # Classic CVSS-noise trap: High/Critical CVSS (7.8-9.8) on internal asset with tiny EPSS
            is_kev = False
            epss = round(rng.uniform(0.002, 0.035), 4)
            cvss = round(rng.uniform(7.8, 9.8), 1)
            if rng.random() < 0.80:
                asset_name, asset_tier, dept, exposed = rng.choice(
                    [a for a in ASSETS if not a[3]]
                )
            age_days = rng.randint(5, 65)
            effort = round(rng.uniform(3.0, 12.0), 1)
        else:
            # Routine medium/low scanner backlog
            is_kev = False
            epss = round(rng.uniform(0.001, 0.09), 4)
            cvss = round(rng.uniform(3.1, 7.4), 1)
            age_days = rng.randint(1, 110)
            effort = round(rng.uniform(1.0, 8.0), 1)

        findings.append(
            {
                "finding_id": f"SCAN-2026-{i:04d}",
                "cve_id": cve_id,
                "asset_name": asset_name,
                "asset_tier": asset_tier,
                "department": dept,
                "internet_exposed": exposed,
                "cvss_score": cvss,
                "epss_score": epss,
                "is_kev": is_kev,
                "age_days": age_days,
                "patch_effort_hours": effort,
            }
        )

    # Include 4 exact duplicates to verify idempotent ingestion
    for dup_idx in (0, 25, 100, 250):
        findings.append(dict(findings[dup_idx]))

    return findings
