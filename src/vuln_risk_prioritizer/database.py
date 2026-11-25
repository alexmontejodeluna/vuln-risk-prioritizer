"""SQLite vulnerability repository with idempotent ingestion and ISO 27001 A.8.8 SQL analytics."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from .scoring import score_finding

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vuln_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL UNIQUE,
    cve_id TEXT NOT NULL,
    asset_name TEXT NOT NULL,
    asset_tier TEXT NOT NULL,
    department TEXT NOT NULL,
    internet_exposed INTEGER NOT NULL CHECK (internet_exposed IN (0, 1)),
    cvss_score REAL NOT NULL,
    epss_score REAL NOT NULL,
    is_kev INTEGER NOT NULL CHECK (is_kev IN (0, 1)),
    age_days INTEGER NOT NULL,
    patch_effort_hours REAL NOT NULL,
    risk_score REAL NOT NULL,
    priority_tier TEXT NOT NULL,
    sla_days INTEGER NOT NULL,
    sla_breached INTEGER NOT NULL CHECK (sla_breached IN (0, 1)),
    expected_exploit_risk REAL NOT NULL,
    risk_per_hour REAL NOT NULL,
    scan_source TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vuln_priority_risk
    ON vuln_findings (priority_tier, risk_score DESC);

CREATE INDEX IF NOT EXISTS idx_vuln_asset_tier
    ON vuln_findings (asset_tier, sla_breached);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class VulnDatabase:
    """SQLite persistence and analytical query layer for vulnerability triage."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        if str(db_path) != ":memory:":
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        if str(self.db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def reset(self) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM vuln_findings;")

    def ingest_findings(self, findings: list[dict[str, Any]], scan_source: str) -> dict[str, Any]:
        now = _utc_now()
        inserted = 0
        duplicates = 0
        p1_count = 0
        breached_count = 0

        with self.connect() as conn:
            for item in findings:
                assessment = score_finding(
                    cvss_score=float(item["cvss_score"]),
                    epss_score=float(item["epss_score"]),
                    is_kev=bool(item["is_kev"]),
                    internet_exposed=bool(item["internet_exposed"]),
                    asset_tier=str(item["asset_tier"]),
                    age_days=int(item["age_days"]),
                    patch_effort_hours=float(item["patch_effort_hours"]),
                )
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO vuln_findings (
                        finding_id, cve_id, asset_name, asset_tier, department,
                        internet_exposed, cvss_score, epss_score, is_kev,
                        age_days, patch_effort_hours, risk_score, priority_tier,
                        sla_days, sla_breached, expected_exploit_risk, risk_per_hour,
                        scan_source, ingested_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["finding_id"],
                        item["cve_id"],
                        item["asset_name"],
                        item["asset_tier"],
                        item["department"],
                        1 if item["internet_exposed"] else 0,
                        round(float(item["cvss_score"]), 1),
                        round(float(item["epss_score"]), 4),
                        1 if item["is_kev"] else 0,
                        int(item["age_days"]),
                        round(float(item["patch_effort_hours"]), 2),
                        assessment.risk_score,
                        assessment.priority_tier,
                        assessment.sla_days,
                        1 if assessment.sla_breached else 0,
                        assessment.expected_exploit_risk,
                        assessment.risk_per_hour,
                        scan_source,
                        now,
                    ),
                )
                if cur.rowcount == 1:
                    inserted += 1
                    if assessment.priority_tier == "P1_EMERGENCY":
                        p1_count += 1
                    if assessment.sla_breached:
                        breached_count += 1
                else:
                    duplicates += 1

        return {
            "scan_source": scan_source,
            "received": len(findings),
            "inserted": inserted,
            "duplicates_skipped": duplicates,
            "p1_emergency_count": p1_count,
            "sla_breached_count": breached_count,
        }

    def get_health(self) -> tuple[int, int, int]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN priority_tier = 'P1_EMERGENCY' THEN 1 ELSE 0 END), 0) AS p1,
                    COALESCE(SUM(sla_breached), 0) AS breached
                FROM vuln_findings
                """
            ).fetchone()
            return int(row["total"]), int(row["p1"]), int(row["breached"])

    def fetch_all_findings(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vuln_findings ORDER BY risk_score DESC, epss_score DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_sla_compliance_by_tier(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    priority_tier,
                    sla_days,
                    COUNT(*) AS total_findings,
                    SUM(CASE WHEN sla_breached = 0 THEN 1 ELSE 0 END) AS within_sla,
                    SUM(sla_breached) AS breached_sla,
                    ROUND(100.0 * SUM(CASE WHEN sla_breached = 0 THEN 1 ELSE 0 END) / COUNT(*), 1) AS sla_compliance_pct,
                    ROUND(AVG(risk_score), 1) AS avg_risk_score,
                    ROUND(SUM(patch_effort_hours), 1) AS total_effort_hours
                FROM vuln_findings
                GROUP BY priority_tier, sla_days
                ORDER BY sla_days ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_risk_by_asset_tier(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    asset_tier,
                    COUNT(*) AS findings,
                    SUM(internet_exposed) AS exposed_findings,
                    SUM(is_kev) AS kev_findings,
                    ROUND(SUM(expected_exploit_risk), 1) AS total_exploitable_risk,
                    SUM(sla_breached) AS sla_breached
                FROM vuln_findings
                GROUP BY asset_tier
                ORDER BY total_exploitable_risk DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]
