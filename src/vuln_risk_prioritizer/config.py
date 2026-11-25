"""Configuration helpers for Vuln Risk Prioritizer."""

from __future__ import annotations

import os
from pathlib import Path


def get_db_path() -> Path:
    raw = os.getenv("VULN_RISK_DB_PATH", "data/vuln_risk.db")
    path = Path(raw)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    return path
