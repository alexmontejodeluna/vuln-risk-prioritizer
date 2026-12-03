# Vuln Risk Prioritizer API

**FastAPI vulnerability management & risk prioritization engine combining CVSS v3.1, EPSS exploit probability, CISA KEV active-exploitation flags, internet exposure, and asset criticality to track ISO/IEC 27001 A.8.8 remediation SLAs and optimize engineering patching sprints.**

Vulnerability scanners routinely flood lean SME IT teams with hundreds of CVEs, while engineering capacity only covers a fraction each sprint. Sorting strictly by **CVSS base score** traps teams into patching internal, non-exploited CVEs while leaving actively exploited vulnerabilities (`KEV` / high **EPSS**) exposed on internet-facing Tier-1 assets. **Vuln Risk Prioritizer API** ingests findings idempotently into SQLite, computes an auditable composite risk score (`0–100`), tracks **ISO/IEC 27001 A.8.8** SLA compliance (`P1` 48h, `P2` 7d, `P3` 30d, `P4` 90d), benchmarks CVSS-only vs risk-based patching curves, and generates hour-constrained remediation sprint plans—plus a live PNG efficiency plot endpoint.

![Vuln Risk Prioritizer Overview — Efficiency Curve, CVSS vs EPSS Divergence, ISO 27001 SLAs & Sprint Plan](assets/vuln_risk_overview.png)

---

## Quickstart (Run Locally in 60 Seconds)

```bash
git clone https://github.com/alexmontejodeluna/vuln-risk-prioritizer.git
cd vuln-risk-prioritizer

python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# macOS / Linux:        source .venv/bin/activate

pip install -e ".[dev]"

# Start the FastAPI server
python -m uvicorn vuln_risk_prioritizer.main:app --reload
```

Open interactive Swagger UI at **http://127.0.0.1:8000/docs**, or query the seeded demo directly:

```bash
# 1. Seed 480 multi-asset synthetic scanner findings (+ 4 duplicates skipped idempotently)
curl -X POST "http://127.0.0.1:8000/api/v1/demo/seed?count=480&reset=true"

# 2. Benchmark CVSS-only vs Risk-Based prioritization across patching budgets (5%-50%)
curl "http://127.0.0.1:8000/api/v1/analytics/prioritization-benchmark"

# 3. Generate an optimal 80-hour remediation sprint plan vs CVSS-only packing
curl "http://127.0.0.1:8000/api/v1/remediation/sprint-plan?budget_hours=80"

# 4. Inspect ISO/IEC 27001 A.8.8 SLA compliance by priority & asset tier
curl "http://127.0.0.1:8000/api/v1/analytics/sla-compliance"

# 5. Download live PNG efficiency curve
curl "http://127.0.0.1:8000/api/v1/analytics/efficiency-plot" -o efficiency_curve.png
```

---

## Verified Benchmark Results (480 Multi-Asset Synthetic Findings)

### 1. Patching Budget Efficiency (At 15% Backlog Patched = 72 CVEs)

| Strategy | Exploitable Risk Eliminated | Exposed CISA KEVs Caught | Gain vs CVSS-Only |
| :--- | :---: | :---: | :---: |
| **Naive CVSS-Only Sorting** | 11.3% | 15.8% | — |
| **Composite Risk (`CVSS + EPSS + KEV + Asset`)** | **86.9%** | **100.0%** | **+75.6 pp** |
| **Risk-per-Hour Prioritization** | **87.5%** | **100.0%** | **+76.2 pp** |

### 2. Fixed 80-Hour Engineering Sprint (`GET /api/v1/remediation/sprint-plan?budget_hours=80`)

| Sprint Strategy | CVEs Patched | Engineer Hours Used | Exploitable Risk Eliminated |
| :--- | :---: | :---: | :---: |
| **Naive CVSS-Only Packing** | 11 | 79.9 h | 0.7% |
| **Risk-Based Sprint (`P1_EMERGENCY` first, then Risk/Hour)** | **21** | **79.1 h** | **50.9% (+50.2 pp)** |

### 3. ISO/IEC 27001 A.8.8 SLA Compliance (`GET /api/v1/analytics/sla-compliance`)

| Priority Tier | SLA Target | Total Findings | Within SLA | Breached | Compliance | Total Patch Effort |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`P1_EMERGENCY`** | 2 days (48h) | 22 | 2 | 20 | 9.1% | 84.0 h |
| **`P2_HIGH`** | 7 days | 19 | 4 | 15 | 21.1% | 69.9 h |
| **`P3_MEDIUM`** | 30 days | 110 | 50 | 60 | 45.5% | 521.9 h |
| **`P4_LOW`** | 90 days | 329 | 302 | 27 | 91.8% | 1,888.6 h |

---

## Key Engineering Decisions

- **Auditable risk scoring over opaque black boxes:** Every score (`0–100`) transparently weights `EPSS` likelihood, `CISA KEV` active exploitation, `internet_exposed` reachability, `asset_tier` criticality, and `CVSS v3.1` severity—easy for security auditors and ISO 27001 reviewers to validate.
- **Effort-aware sprint packing (`risk_per_hour`):** Elevates `P1_EMERGENCY` findings first and then maximizes exploitable risk eliminated per engineering hour rather than wasting a sprint on slow, non-exploited internal CVEs.
- **Idempotent ingestion (`INSERT OR IGNORE`):** Re-uploading overlapping scanner exports skips duplicate `finding_id` rows automatically (`484 received → 480 inserted, 4 skipped`).

---

## Running Tests & Regenerating Assets

```bash
python -m pytest -v
python -m vuln_risk_prioritizer.cli generate-assets --output assets/vuln_risk_overview.png --count 480 --budget-hours 80
```

## Project Structure

```text
vuln-risk-prioritizer/
├── assets/
│   └── vuln_risk_overview.png       # 4-panel verified executive dashboard
├── src/vuln_risk_prioritizer/
│   ├── main.py                      # FastAPI routes, DI, Swagger UI & live PNG endpoint
│   ├── scoring.py                   # Composite risk formula, benchmark & sprint planner
│   ├── database.py                  # SQLite persistence & ISO 27001 A.8.8 SQL rollups
│   ├── schemas.py                   # Pydantic v2 input/output contracts
│   ├── generator.py                 # Deterministic 480-CVE multi-asset scanner generator
│   ├── plotting.py                  # Matplotlib live plot & executive dashboard renderer
│   └── cli.py                       # CLI asset generator
└── tests/
    └── test_prioritizer.py          # Scoring logic & end-to-end FastAPI integration tests
```

## Author

**Alejandro Montejo de Luna**

## License

MIT — see [LICENSE](LICENSE).
