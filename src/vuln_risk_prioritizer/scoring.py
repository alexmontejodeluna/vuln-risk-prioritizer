"""Transparent risk-based vulnerability scoring, ISO 27001 A.8.8 SLAs, and sprint planning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

ASSET_MULTIPLIERS: dict[str, float] = {
    "TIER_1_CRITICAL": 1.00,
    "TIER_2_IMPORTANT": 0.72,
    "TIER_3_INTERNAL": 0.45,
}

SLA_DAYS_BY_TIER: dict[str, int] = {
    "P1_EMERGENCY": 2,   # 48 hours
    "P2_HIGH": 7,        # 7 days
    "P3_MEDIUM": 30,     # 30 days
    "P4_LOW": 90,        # 90 days
}


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: float
    priority_tier: str
    sla_days: int
    sla_breached: bool
    expected_exploit_risk: float
    risk_per_hour: float


def score_finding(
    cvss_score: float,
    epss_score: float,
    is_kev: bool,
    internet_exposed: bool,
    asset_tier: str,
    age_days: int,
    patch_effort_hours: float,
) -> RiskAssessment:
    """Compute composite vulnerability risk (0-100) and ISO 27001 A.8.8 remediation tier.

    Design rationale:
      - CVSS alone reflects theoretical severity, not active exploitation or exposure.
      - Composite score weights active exploitation (EPSS + CISA KEV), network exposure,
        asset criticality, and CVSS severity into an auditable 0-100 scale.
    """
    asset_w = ASSET_MULTIPLIERS.get(asset_tier, 0.45)
    exposure_w = 1.0 if internet_exposed else 0.35
    cvss_norm = max(0.0, min(10.0, cvss_score)) / 10.0
    epss_norm = max(0.0, min(1.0, epss_score))
    kev_boost = 1.0 if is_kev else 0.0

    # Weighted 0-100 composite risk combining threat likelihood + asset impact
    raw_score = (
        28.0 * epss_norm
        + 24.0 * kev_boost
        + 20.0 * exposure_w * asset_w
        + 18.0 * cvss_norm * asset_w
        + 10.0 * cvss_norm * epss_norm
    )
    risk_score = round(min(100.0, max(0.0, raw_score)), 2)

    if risk_score >= 68.0 or (is_kev and internet_exposed):
        tier = "P1_EMERGENCY"
    elif risk_score >= 46.0:
        tier = "P2_HIGH"
    elif risk_score >= 25.0:
        tier = "P3_MEDIUM"
    else:
        tier = "P4_LOW"

    sla_days = SLA_DAYS_BY_TIER[tier]
    sla_breached = age_days > sla_days

    # Grounded operational exposure proxy: probability of exploitation * business impact weight
    # KEV findings carry a floor likelihood of 0.85 given verified in-the-wild exploitation
    eff_prob = max(epss_norm, 0.85 if is_kev else 0.0)
    impact_factor = cvss_norm * asset_w * (1.5 if internet_exposed else 0.45)
    expected_exploit_risk = round(eff_prob * impact_factor * 100.0, 4)

    effort = max(0.5, float(patch_effort_hours))
    risk_per_hour = round(expected_exploit_risk / effort, 4)

    return RiskAssessment(
        risk_score=risk_score,
        priority_tier=tier,
        sla_days=sla_days,
        sla_breached=sla_breached,
        expected_exploit_risk=expected_exploit_risk,
        risk_per_hour=risk_per_hour,
    )


def compute_prioritization_benchmark(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare CVSS-only sorting vs Risk-Based sorting across remediation budgets (5%-50%)."""
    if not findings:
        return {"total_findings": 0, "total_exploitable_risk": 0.0, "budget_curve": []}

    total_risk = sum(float(f["expected_exploit_risk"]) for f in findings)
    total_kev_exposed = sum(
        1 for f in findings if f["is_kev"] and f["internet_exposed"]
    )

    by_cvss = sorted(findings, key=lambda x: (-float(x["cvss_score"]), -int(x["age_days"])))
    by_risk = sorted(findings, key=lambda x: (-float(x["risk_score"]), -float(x["epss_score"])))
    by_efficiency = sorted(findings, key=lambda x: (-float(x["risk_per_hour"]), -float(x["risk_score"])))

    n = len(findings)
    curve: list[dict[str, Any]] = []
    for pct in (5, 10, 15, 20, 25, 30, 40, 50):
        k = max(1, round(n * pct / 100.0))
        cvss_top = by_cvss[:k]
        risk_top = by_risk[:k]
        eff_top = by_efficiency[:k]

        cvss_risk_pct = round(100.0 * sum(f["expected_exploit_risk"] for f in cvss_top) / total_risk, 2)
        risk_risk_pct = round(100.0 * sum(f["expected_exploit_risk"] for f in risk_top) / total_risk, 2)
        eff_risk_pct = round(100.0 * sum(f["expected_exploit_risk"] for f in eff_top) / total_risk, 2)

        cvss_kev_pct = (
            round(
                100.0
                * sum(1 for f in cvss_top if f["is_kev"] and f["internet_exposed"])
                / total_kev_exposed,
                2,
            )
            if total_kev_exposed
            else 100.0
        )
        risk_kev_pct = (
            round(
                100.0
                * sum(1 for f in risk_top if f["is_kev"] and f["internet_exposed"])
                / total_kev_exposed,
                2,
            )
            if total_kev_exposed
            else 100.0
        )

        curve.append(
            {
                "patched_pct": pct,
                "patched_count": k,
                "cvss_risk_eliminated_pct": cvss_risk_pct,
                "risk_based_eliminated_pct": risk_risk_pct,
                "risk_per_hour_eliminated_pct": eff_risk_pct,
                "cvss_kev_exposed_caught_pct": cvss_kev_pct,
                "risk_based_kev_exposed_caught_pct": risk_kev_pct,
            }
        )

    at_15 = next(c for c in curve if c["patched_pct"] == 15)
    return {
        "total_findings": n,
        "total_exploitable_risk": round(total_risk, 2),
        "total_kev_internet_exposed": total_kev_exposed,
        "headline_at_15pct_budget": {
            "patched_findings": at_15["patched_count"],
            "cvss_only_risk_eliminated_pct": at_15["cvss_risk_eliminated_pct"],
            "risk_based_eliminated_pct": at_15["risk_based_eliminated_pct"],
            "risk_per_hour_eliminated_pct": at_15["risk_per_hour_eliminated_pct"],
            "gain_vs_cvss_pp": round(
                at_15["risk_based_eliminated_pct"] - at_15["cvss_risk_eliminated_pct"], 2
            ),
            "cvss_kev_exposed_caught_pct": at_15["cvss_kev_exposed_caught_pct"],
            "risk_based_kev_exposed_caught_pct": at_15["risk_based_kev_exposed_caught_pct"],
        },
        "budget_curve": curve,
    }


def plan_remediation_sprint(
    findings: list[dict[str, Any]],
    budget_hours: float = 80.0,
) -> dict[str, Any]:
    """Select an optimal remediation sprint under an engineering-hour cap.

    Compares greedy CVSS-only packing vs Risk-Per-Hour packing (with mandatory
    P1_EMERGENCY elevation first) under the exact same engineer-hour budget.
    """
    total_risk = sum(float(f["expected_exploit_risk"]) for f in findings) or 1.0

    def _pack(ordered: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], float, float]:
        picked: list[dict[str, Any]] = []
        used_hrs = 0.0
        for item in ordered:
            hrs = float(item["patch_effort_hours"])
            if used_hrs + hrs <= budget_hours:
                picked.append(item)
                used_hrs += hrs
        elim_pct = round(100.0 * sum(f["expected_exploit_risk"] for f in picked) / total_risk, 2)
        return picked, round(used_hrs, 1), elim_pct

    cvss_order = sorted(findings, key=lambda x: (-float(x["cvss_score"]), -int(x["age_days"])))
    risk_order = sorted(
        findings,
        key=lambda x: (
            0 if x["priority_tier"] == "P1_EMERGENCY" else 1,
            -float(x["risk_per_hour"]),
            -float(x["risk_score"]),
        ),
    )

    cvss_picked, cvss_hrs, cvss_elim = _pack(cvss_order)
    risk_picked, risk_hrs, risk_elim = _pack(risk_order)

    return {
        "budget_hours": budget_hours,
        "cvss_only_sprint": {
            "findings_patched": len(cvss_picked),
            "hours_used": cvss_hrs,
            "risk_eliminated_pct": cvss_elim,
        },
        "risk_based_sprint": {
            "findings_patched": len(risk_picked),
            "hours_used": risk_hrs,
            "risk_eliminated_pct": risk_elim,
            "top_items": [
                {
                    "finding_id": f["finding_id"],
                    "cve_id": f["cve_id"],
                    "asset_name": f["asset_name"],
                    "asset_tier": f["asset_tier"],
                    "internet_exposed": bool(f["internet_exposed"]),
                    "is_kev": bool(f["is_kev"]),
                    "cvss_score": f["cvss_score"],
                    "epss_score": f["epss_score"],
                    "risk_score": f["risk_score"],
                    "priority_tier": f["priority_tier"],
                    "patch_effort_hours": f["patch_effort_hours"],
                    "sla_breached": bool(f["sla_breached"]),
                }
                for f in risk_picked[:10]
            ],
        },
        "risk_reduction_gain_pp": round(risk_elim - cvss_elim, 2),
    }
