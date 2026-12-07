# Detection Report — data/attack.json

- Events analysed: 262
- Alerts raised: 7 (7 open)

## Alerts by severity

- Critical: 4
- High: 3
- Medium: 0
- Low: 0

## Alerts

### [Critical] WIRE-FRAUD — Wire / ACH Fraud Pattern

- **Entity:** cust.1005
- **Sector:** finance
- **Time:** 2026-12-07T02:15:00
- **MITRE:** Fraud pattern (no direct ATT&CK technique)
- **Status:** NEW
- **Summary:** $45,000.00 wire by cust.1005 to NEW beneficiary 'Offshore Holdings LLC (NEW)' out of hours (02:15).
- **Evidence events:** 1

### [Critical] RANSOM — Ransomware-Style Behaviour

- **Entity:** WS-HOSP-014
- **Sector:** healthcare
- **Time:** 2026-12-07T12:00:00
- **MITRE:** T1486 / T1490
- **Status:** NEW
- **Summary:** Ransomware-style behaviour on WS-HOSP-014: recovery-inhibiting command(s): vssadmin.exe delete shadows /all /quiet, bcdedit.exe /set {default} recoveryenabled No (MITRE T1490); 15 files encrypted/renamed in 5 minutes (MITRE T1486).
- **Evidence events:** 17

### [Critical] CRED-STUFF — Credential Stuffing

- **Entity:** 203.0.113.77
- **Sector:** finance
- **Time:** 2026-12-07T14:00:00
- **MITRE:** T1110.004
- **Status:** NEW
- **Summary:** 20 failed logins from 203.0.113.77 across 12 accounts in 5 minutes; followed by a successful login.
- **Evidence events:** 21

### [Critical] EXFIL — Data Exfiltration of PHI / Payment Data

- **Entity:** WS-HOSP-007
- **Sector:** healthcare
- **Time:** 2026-12-07T15:00:00
- **MITRE:** T1048 / T1041
- **Status:** NEW
- **Summary:** 1,200,000,000 bytes of PHI/payment-tagged data sent from WS-HOSP-007 to 198.51.100.23 in 1 hour.
- **Evidence events:** 1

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