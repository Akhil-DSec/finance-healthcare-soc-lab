# Shift Handoff

- From: Day shift
- To: Night shift
- Generated: 2026-12-07T14:36:08.949393

## Queue at a glance

- Total alerts: 4
- Open: 4
- Critical open: 1
- High open: 3

## Open alerts (triage first)

- [Critical] CRED-STUFF — 203.0.113.77: 20 failed logins from 203.0.113.77 across 12 accounts in 5 minutes; followed by a successful login. (status NEW)
- [High] PHI-SNOOP — nurse.jones: nurse.jones accessed 25 distinct patient records in 1 hour (home unit Radiology); possible PHI snooping. (status NEW)
- [High] CARD-FRAUD — card ****1111: 3 transactions over $1,000 on card ****1111 in 1 hour (total $8,118.92). (status NEW)
- [High] CARD-FRAUD — card ****1111: 8 small authorisations (< $5) on card ****1111 in 10 minutes — card testing. (status NEW)

## Open cases

No open cases.

## Watch items

- Re-check any credential-stuffing source IP for a successful login after the handoff.
- Any open PHI case: confirm whether the HIPAA breach assessment (docs/playbooks/phi-snooping.md) is complete before the next shift ends.
