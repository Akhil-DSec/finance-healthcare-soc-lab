# Detection Report — data/mixed.json

- Events analysed: 243
- Alerts raised: 4 (4 open)

## Alerts by severity

- Critical: 1
- High: 3
- Medium: 0
- Low: 0

## Alerts

### [Critical] CRED-STUFF — Credential Stuffing

- **Entity:** 203.0.113.77
- **Sector:** finance
- **Time:** 2026-12-07T14:00:00
- **MITRE:** T1110.004
- **Status:** NEW
- **Summary:** 20 failed logins from 203.0.113.77 across 12 accounts in 5 minutes; followed by a successful login.
- **Evidence events:** 21

### [High] PHI-SNOOP — Unusual Access to Patient Records

- **Entity:** nurse.jones
- **Sector:** healthcare
- **Time:** 2026-12-07T10:00:00
- **MITRE:** T1078 / T1213
- **Status:** NEW
- **Summary:** nurse.jones accessed 25 distinct patient records in 1 hour (home unit Radiology); possible PHI snooping.
- **Evidence events:** 25

### [High] CARD-FRAUD — Payment Card Fraud Pattern

- **Entity:** card ****1111
- **Sector:** finance
- **Time:** 2026-12-07T12:51:00
- **MITRE:** Fraud pattern (no direct ATT&CK technique)
- **Status:** NEW
- **Summary:** 3 transactions over $1,000 on card ****1111 in 1 hour (total $8,118.92).
- **Evidence events:** 3

### [High] CARD-FRAUD — Payment Card Fraud Pattern

- **Entity:** card ****1111
- **Sector:** finance
- **Time:** 2026-12-07T13:00:00
- **MITRE:** Fraud pattern (no direct ATT&CK technique)
- **Status:** NEW
- **Summary:** 8 small authorisations (< $5) on card ****1111 in 10 minutes — card testing.
- **Evidence events:** 8

_All data in this report is synthetic. No real patients, accounts, card numbers or incidents are involved._