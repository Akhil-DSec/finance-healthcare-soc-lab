# Shift Handoff

- From: Day shift
- To: Night shift
- Generated: 2026-12-07T14:36:08.718679

## Queue at a glance

- Total alerts: 7
- Open: 7
- Critical open: 4
- High open: 3

## Open alerts (triage first)

- [Critical] WIRE-FRAUD — cust.1005: $45,000.00 wire by cust.1005 to NEW beneficiary 'Offshore Holdings LLC (NEW)' out of hours (02:15). (status NEW)
- [Critical] RANSOM — WS-HOSP-014: Ransomware-style behaviour on WS-HOSP-014: recovery-inhibiting command(s): vssadmin.exe delete shadows /all /quiet, bcdedit.exe /set {default} recoveryenabled No (MITRE T1490); 15 files encrypted/renamed in 5 minutes (MITRE T1486). (status NEW)
- [Critical] CRED-STUFF — 203.0.113.77: 20 failed logins from 203.0.113.77 across 12 accounts in 5 minutes; followed by a successful login. (status NEW)
- [Critical] EXFIL — WS-HOSP-007: 1,200,000,000 bytes of PHI/payment-tagged data sent from WS-HOSP-007 to 198.51.100.23 in 1 hour. (status NEW)
- [High] PHI-SNOOP — nurse.jones: nurse.jones accessed 25 distinct patient records in 1 hour (home unit Radiology); possible PHI snooping. (status NEW)
- [High] CARD-FRAUD — card ****1111: 3 transactions over $1,000 on card ****1111 in 1 hour (total $8,118.92). (status NEW)
- [High] CARD-FRAUD — card ****1111: 8 small authorisations (< $5) on card ****1111 in 10 minutes — card testing. (status NEW)

## Open cases

No open cases.

## Watch items

- Re-check any credential-stuffing source IP for a successful login after the handoff.
- Any open PHI case: confirm whether the HIPAA breach assessment (docs/playbooks/phi-snooping.md) is complete before the next shift ends.
