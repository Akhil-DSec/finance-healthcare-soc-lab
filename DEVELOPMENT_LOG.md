# Development Log

## 7 Dec 2026 — Project 9 built and verified

- Created the project skeleton in `~/workspace/finance-healthcare-soc-lab/`
  following the layout of the earlier portfolio projects (SOC XDR lab).
- Built `src/` package: `models.py`, `telemetry.py` (seed 42, four log
  types, two sectors), `detection.py` (6 rules), `triage.py`,
  `correlation.py`, `database.py` (SQLite), `reports.py`.
- First run: normal 186 events / 0 alerts; attack 262 events but
  PHI-SNOOP fired 8 duplicate alerts for one burst. Fixed with
  one-alert-per-user-per-hour dedup and home unit taken from the staff
  roster (`STAFF_UNITS`) instead of the most common unit in the burst.
- Ransomware initially fired 3 alerts per host (vssadmin, bcdedit,
  encryption burst). Consolidated to one alert per host — the commands
  and the encryption burst are a single incident.
- Fixed a placeholder-count bug in `database.py` `store_events`
  (23 vs 24 values) and a duplicate alert-ID bug: both CARD-FRAUD
  alerts shared one entity, so `INSERT OR REPLACE` collapsed them.
  Alert IDs now carry a sequence suffix.
- Wrote 105 pytest tests across 3 files; all pass.
- Built `app.py` (Streamlit: KPIs, queue filters, alert detail +
  timeline, cases, playbook viewer, handoff generator) and
  `scripts/make_diagrams.py` (architecture diagram + 2 charts from
  real runs).
- Verified: pytest 105 passed in 0.25s; Streamlit smoke test HTTP 200
  (port 8502); CLI on all three datasets with exit codes 0/1/1.
- Wrote all docs: README, ARCHITECTURE, INSTALLATION, TECHNICAL,
  TEST_CASES, TEST_RESULTS (real outputs), LIMITATIONS, FUTURE,
  OWNERSHIP, INTERVIEW_PREP, RESUME, LINKEDIN, 6 playbooks.
- Local git repo initialised, author Akhil Reddy Bade <badeakhil.k@gmail.com>.
  Not pushed to GitHub (parent handles that).
