# Playbook: Unusual Access to Patient Records (PHI Snooping)

**Rule:** `PHI-SNOOP` — `src/detection.py: detect_phi_snooping`
**MITRE ATT&CK:** T1078 Valid Accounts, T1213 Data from Information Repositories
**Sector:** Healthcare
**Severity:** High (Critical at 50+ distinct patients in 1 hour)

## Trigger

An employee accesses **10 or more distinct patient records in 1 hour**,
or **20+ record accesses in 1 hour with at least half outside their home
unit**. The lab's attack scenario is `nurse.jones` (Radiology) viewing
25 records from other units in ~40 minutes.

## Investigation steps

1. Open the alert in the Streamlit dashboard and read the correlated
   timeline: which patients, which units, what times.
2. Check the employee's assigned unit and current shift roster — are
   they covering another unit legitimately (float, on-call, code)?
3. Check whether the patients share anything (same ward, same diagnosis
   group, family members, VIPs, colleagues) — snooping often clusters.
4. Look for access outside working hours or from an unusual workstation.
5. Interview the employee's manager; do not interview the employee
   yourself — that is HR / privacy's decision.
6. Check whether records were printed, exported or screenshotted
   (endpoint / DLP logs, if available in a real environment).

## Evidence to preserve

- The EHR access log entries in the alert evidence list (event IDs).
- The correlated timeline export from the dashboard.
- The roster / shift record showing the employee's assigned unit.
- Any manager statement, in writing.

## Escalation criteria

Escalate to the Privacy Officer and the incident response lead when:

- The employee cannot explain the access, or the explanation does not
  match the logs.
- The access includes VIP, colleague or family records.
- Records were exported, printed or photographed.
- The pattern repeats after a warning.

## Containment

- Suspend or restrict the employee's EHR access pending review
  (via the privacy / access team — an analyst does not do this alone).
- Revoke any shared / standing access that is not needed for the role.
- If a session is active from an unusual host, terminate it.

## Closure criteria

- The access is explained and corroborated (roster, manager, clinical
  need) → close as false positive / benign true positive with the
  explanation recorded.
- Or the access is confirmed inappropriate → true positive, HR /
  privacy process followed, access changed, case closed with the
  outcome recorded.

## HIPAA breach notification — general information, not legal advice

A PHI incident **may** need notification, but that decision is a legal
and privacy determination, not a SOC analyst's call. In general terms,
under the HIPAA Breach Notification Rule an impermissible use or
disclosure of unsecured PHI is presumed a breach unless the covered
entity demonstrates a low probability that the PHI was compromised,
assessed on: (1) the nature and extent of the PHI involved,
(2) the unauthorised person who used or received it, (3) whether the
PHI was actually acquired or viewed, and (4) the extent to which the
risk has been mitigated. Employee snooping that involves viewing
records is often treated as a breach when the viewing is confirmed.

**This paragraph is general information, not legal advice.** The
analyst's job is to establish the facts (who, what records, whether
they were viewed, exported or shared) and escalate to the Privacy
Officer, who makes the breach determination and handles any
notification. Never tell a patient, a regulator or the press anything
about an incident yourself.
