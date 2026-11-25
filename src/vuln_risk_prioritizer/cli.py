"""CLI helper to seed demo vulnerabilities, query FastAPI endpoints, and render dashboard assets."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fastapi.testclient import TestClient

from .config import get_db_path
from .database import VulnDatabase
from .main import create_app
from .plotting import render_overview_dashboard


def cmd_generate_assets(output_path: Path, count: int, budget_hours: float) -> None:
    db = VulnDatabase(get_db_path())
    app = create_app(db_override=db)
    with TestClient(app) as client:
        seed = client.post(f"/api/v1/demo/seed?count={count}&reset=true")
        seed.raise_for_status()
        sla = client.get("/api/v1/analytics/sla-compliance").json()
        bench = client.get("/api/v1/analytics/prioritization-benchmark").json()
        sprint = client.get(f"/api/v1/remediation/sprint-plan?budget_hours={budget_hours}").json()
        findings = db.fetch_all_findings()

        out = render_overview_dashboard(
            findings=findings,
            benchmark=bench,
            sla_summary=sla,
            sprint_plan=sprint,
            output_path=output_path,
        )

        summary = {
            "asset_generated": str(out),
            "seed_result": seed.json(),
            "sla_compliance": sla,
            "headline_benchmark_15pct": bench["headline_at_15pct_budget"],
            "sprint_plan_80h": {
                "budget_hours": sprint["budget_hours"],
                "cvss_only_sprint": sprint["cvss_only_sprint"],
                "risk_based_sprint": {
                    "findings_patched": sprint["risk_based_sprint"]["findings_patched"],
                    "hours_used": sprint["risk_based_sprint"]["hours_used"],
                    "risk_eliminated_pct": sprint["risk_based_sprint"]["risk_eliminated_pct"],
                    "top_3_items": sprint["risk_based_sprint"]["top_items"][:3],
                },
                "risk_reduction_gain_pp": sprint["risk_reduction_gain_pp"],
            },
        }
        print(json.dumps(summary, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(prog="vuln-risk-prioritizer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate-assets", help="Seed DB via FastAPI and render 4-panel overview chart")
    p_gen.add_argument("--output", type=Path, default=Path("assets/vuln_risk_overview.png"))
    p_gen.add_argument("--count", type=int, default=480)
    p_gen.add_argument("--budget-hours", type=float, default=80.0)

    args = parser.parse_args()
    if args.command == "generate-assets":
        cmd_generate_assets(output_path=args.output, count=args.count, budget_hours=args.budget_hours)


if __name__ == "__main__":
    main()
