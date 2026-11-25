"""Publication-grade Matplotlib visuals rendered directly from FastAPI endpoints."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np


def render_efficiency_curve_png(benchmark: dict[str, Any]) -> bytes:
    """Render a live PNG patching-efficiency curve for GET /api/v1/analytics/efficiency-plot."""
    curve = benchmark["budget_curve"]
    xs = [c["patched_pct"] for c in curve]
    cvss_y = [c["cvss_risk_eliminated_pct"] for c in curve]
    risk_y = [c["risk_based_eliminated_pct"] for c in curve]
    eff_y = [c["risk_per_hour_eliminated_pct"] for c in curve]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), dpi=150)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#F8FAFC")

    ax.plot(xs, eff_y, marker="s", linewidth=2.3, color="#059669", label="Risk-per-Hour Prioritization")
    ax.plot(xs, risk_y, marker="o", linewidth=2.2, color="#2563EB", label="Composite Risk (CVSS + EPSS + KEV + Asset)")
    ax.plot(xs, cvss_y, marker="^", linewidth=2.0, linestyle="--", color="#DC2626", label="Naive CVSS-Only Sorting")

    ax.set_xlabel("% of Vulnerability Backlog Patched", fontsize=10, color="#334155")
    ax.set_ylabel("% of Exploitable Risk Eliminated", fontsize=10, color="#334155")
    ax.set_ylim(0, 108)
    ax.set_title("Remediation Efficiency Curve — Exploitable Risk Eliminated vs Patch Budget", fontsize=12, fontweight="bold", color="#0F172A")
    ax.grid(True, linestyle="--", alpha=0.35, color="#94A3B8")
    ax.legend(loc="lower right", frameon=True, facecolor="#FFFFFF", fontsize=9)

    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150)
    plt.close(fig)
    return buf.getvalue()


def render_overview_dashboard(
    findings: list[dict[str, Any]],
    benchmark: dict[str, Any],
    sla_summary: dict[str, Any],
    sprint_plan: dict[str, Any],
    output_path: Path,
) -> Path:
    """Render a 4-panel executive vulnerability management dashboard."""
    curve = benchmark["budget_curve"]
    h15 = benchmark["headline_at_15pct_budget"]

    fig, axes = plt.subplots(2, 2, figsize=(13.8, 8.4), dpi=180)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel 1 (Top-Left): Remediation Efficiency Curve (CVSS-only vs Risk-Based vs Risk/Hour)
    ax1 = axes[0, 0]
    ax1.set_facecolor("#F8FAFC")
    xs = [c["patched_pct"] for c in curve]
    cvss_y = [c["cvss_risk_eliminated_pct"] for c in curve]
    risk_y = [c["risk_based_eliminated_pct"] for c in curve]
    eff_y = [c["risk_per_hour_eliminated_pct"] for c in curve]

    ax1.plot(xs, eff_y, marker="s", linewidth=2.2, color="#059669", label="Risk-per-Hour (CVSS+EPSS+KEV / hr)")
    ax1.plot(xs, risk_y, marker="o", linewidth=2.1, color="#2563EB", label="Composite Risk Score")
    ax1.plot(xs, cvss_y, marker="^", linewidth=2.0, linestyle="--", color="#DC2626", label="Naive CVSS-Only Sorting")
    ax1.axvline(15, color="#475569", linestyle=":", linewidth=1.2)

    ax1.annotate(
        f"At 15% patched ({h15['patched_findings']} CVEs):\nRisk-based: {h15['risk_based_eliminated_pct']:.1f}% vs CVSS: {h15['cvss_only_risk_eliminated_pct']:.1f}%\n(+{h15['gain_vs_cvss_pp']:.1f} pp gain)",
        xy=(15, h15["risk_based_eliminated_pct"]),
        xytext=(21, 56),
        fontsize=8.0,
        fontweight="bold",
        color="#0F172A",
        bbox=dict(boxstyle="round,pad=0.32", facecolor="#DBEAFE", edgecolor="#2563EB", lw=0.9),
        arrowprops=dict(arrowstyle="->", color="#2563EB", lw=1.1),
    )

    ax1.set_xlabel("% of Vulnerability Backlog Patched", fontsize=9.2, color="#334155")
    ax1.set_ylabel("% of Exploitable Risk Eliminated", fontsize=9.2, color="#334155")
    ax1.set_ylim(0, 108)
    ax1.set_xlim(3, 52)
    ax1.set_title(
        "1. Patching Efficiency — Exploitable Risk Eliminated vs Budget",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax1.grid(True, linestyle="--", alpha=0.35, color="#94A3B8")
    ax1.legend(loc="lower right", frameon=True, facecolor="#FFFFFF", fontsize=7.6)

    # Panel 2 (Top-Right): CVSS vs EPSS Risk Matrix (Exposing the CVSS-Noise Trap)
    ax2 = axes[0, 1]
    ax2.set_facecolor("#F8FAFC")
    tier_colors = {
        "P1_EMERGENCY": "#DC2626",
        "P2_HIGH": "#D97706",
        "P3_MEDIUM": "#2563EB",
        "P4_LOW": "#94A3B8",
    }
    tier_labels = {
        "P1_EMERGENCY": "P1 Emergency (48h SLA)",
        "P2_HIGH": "P2 High (7d SLA)",
        "P3_MEDIUM": "P3 Medium (30d SLA)",
        "P4_LOW": "P4 Low (90d SLA)",
    }
    for tier in ("P4_LOW", "P3_MEDIUM", "P2_HIGH", "P1_EMERGENCY"):
        pts = [f for f in findings if f["priority_tier"] == tier]
        if not pts:
            continue
        ax2.scatter(
            [p["cvss_score"] for p in pts],
            [p["epss_score"] * 100.0 for p in pts],
            s=38 if tier == "P1_EMERGENCY" else 22,
            alpha=0.85 if tier in ("P1_EMERGENCY", "P2_HIGH") else 0.55,
            color=tier_colors[tier],
            edgecolor="#FFFFFF" if tier == "P1_EMERGENCY" else "none",
            linewidth=0.6,
            label=f"{tier_labels[tier]} (n={len(pts)})",
        )

    ax2.axvspan(7.8, 10.0, ymin=0.0, ymax=0.12, color="#FEE2E2", alpha=0.45, zorder=0)
    ax2.text(
        8.9,
        14.0,
        "CVSS-Noise Trap:\nHigh CVSS, <4% EPSS\n(mostly internal assets)",
        ha="center",
        fontsize=7.6,
        fontweight="bold",
        color="#991B1B",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#FEF2F2", edgecolor="#F87171", lw=0.8),
    )

    ax2.set_xlabel("CVSS v3.1 Base Score", fontsize=9.2, color="#334155")
    ax2.set_ylabel("EPSS 30-Day Exploit Probability (%)", fontsize=9.2, color="#334155")
    ax2.set_xlim(2.8, 10.1)
    ax2.set_ylim(-3, 106)
    ax2.set_title(
        "2. CVSS vs EPSS Divergence Across 480 Scanner Findings",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax2.grid(True, linestyle="--", alpha=0.35, color="#94A3B8")
    ax2.legend(loc="upper left", frameon=True, facecolor="#FFFFFF", fontsize=7.5)

    # Panel 3 (Bottom-Left): ISO 27001 A.8.8 SLA Compliance by Priority Tier
    ax3 = axes[1, 0]
    ax3.set_facecolor("#F8FAFC")
    tiers_data = sla_summary["by_priority_tier"]
    t_names = [r["priority_tier"].replace("_", "\n") + f"\n({r['sla_days']}d SLA)" for r in tiers_data]
    within = [int(r["within_sla"]) for r in tiers_data]
    breached = [int(r["breached_sla"]) for r in tiers_data]
    tx = np.arange(len(t_names))

    b_ok = ax3.bar(tx, within, width=0.52, color="#16A34A", alpha=0.88, label="Within SLA")
    b_br = ax3.bar(tx, breached, width=0.52, bottom=within, color="#DC2626", alpha=0.88, label="SLA Breached")
    max_t = max([w + b for w, b in zip(within, breached)] or [1])
    ax3.set_ylim(0, max_t * 1.24)

    for i, (w, b, row) in enumerate(zip(within, breached, tiers_data)):
        ax3.text(
            i,
            w + b + max_t * 0.025,
            f"{w + b} total\n({row['sla_compliance_pct']:.0f}% OK)",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold",
            color="#0F172A",
        )

    ax3.set_xticks(tx)
    ax3.set_xticklabels(t_names, fontsize=8.3, color="#1E293B")
    ax3.set_ylabel("Vulnerability Findings", fontsize=9.2, color="#334155")
    ax3.set_title(
        "3. ISO/IEC 27001 A.8.8 Remediation SLA Compliance by Tier",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax3.grid(True, axis="y", linestyle="--", alpha=0.35, color="#94A3B8")
    ax3.legend(loc="upper left", frameon=True, facecolor="#FFFFFF", fontsize=8.0)

    # Panel 4 (Bottom-Right): 80-Hour Engineering Sprint Impact Comparison
    ax4 = axes[1, 1]
    ax4.set_facecolor("#F8FAFC")
    cvss_s = sprint_plan["cvss_only_sprint"]
    risk_s = sprint_plan["risk_based_sprint"]

    sprint_labels = [
        f"Naive CVSS-Only\n({cvss_s['findings_patched']} CVEs / {cvss_s['hours_used']}h)",
        f"Risk-Based Sprint\n({risk_s['findings_patched']} CVEs / {risk_s['hours_used']}h)",
    ]
    sprint_vals = [cvss_s["risk_eliminated_pct"], risk_s["risk_eliminated_pct"]]
    s_bars = ax4.bar(sprint_labels, sprint_vals, color=["#DC2626", "#059669"], alpha=0.90, width=0.46)
    ax4.set_ylim(0, 114)
    ax4.set_yticks([0, 20, 40, 60, 80, 100])
    for bar, val in zip(s_bars, sprint_vals):
        ax4.text(
            bar.get_x() + bar.get_width() / 2,
            val + 2.2,
            f"{val:.1f}% risk eliminated",
            ha="center",
            va="bottom",
            fontsize=9.2,
            fontweight="bold",
            color="#0F172A",
        )
    ax4.set_ylabel("% of Total Exploitable Risk Eliminated", fontsize=9.2, color="#334155")
    ax4.tick_params(axis="x", labelsize=8.8)
    ax4.set_title(
        f"4. Fixed 80-Hour Remediation Sprint (+{sprint_plan['risk_reduction_gain_pp']:.1f} pp Gain)",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax4.grid(True, axis="y", linestyle="--", alpha=0.35, color="#94A3B8")

    fig.suptitle(
        "Vuln Risk Prioritizer API — CVSS + EPSS + KEV Risk Scoring, ISO 27001 A.8.8 SLAs & Sprint Optimization",
        fontsize=13.0,
        fontweight="bold",
        color="#0F172A",
        y=0.985,
    )
    fig.text(
        0.5,
        0.946,
        f"Backlog: {benchmark['total_findings']} findings  |  At 15% patched: Risk-based eliminates {h15['risk_based_eliminated_pct']:.1f}% risk "
        f"({h15['risk_based_kev_exposed_caught_pct']:.0f}% exposed KEVs) vs {h15['cvss_only_risk_eliminated_pct']:.1f}% CVSS-only  |  "
        f"80h sprint gain: +{sprint_plan['risk_reduction_gain_pp']:.1f} pp",
        ha="center",
        fontsize=9.0,
        color="#475569",
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout(rect=[0.01, 0.01, 0.99, 0.93])
    fig.savefig(output_path, dpi=180, bbox_inches="tight", pad_inches=0.22)
    plt.close(fig)
    return output_path
