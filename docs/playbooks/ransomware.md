# Playbook: Ransomware-Style Behaviour on a Hospital Workstation

**Rule:** `RANSOM` — `src/detection.py: detect_ransomware`
**MITRE ATT&CK:** T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery
**Sector:** Healthcare
**Severity:** Critical

## Trigger

- **10 or more files renamed/encrypted (`.encrypted`) on one host in
  5 minutes**, or
- a recovery-inhibiting command: `vssadmin delete shadows` or
  `bcdedit recoveryenabled No`.

The lab's attack scenario is workstation `WS-HOSP-014`: shadow-copy
deletion, recovery disabled, then 15 files encrypted in ~3 minutes.

## Investigation steps

1. **Do not log into the host interactively and start clicking around.**
   Note the alert time, host and evidence first.
2. Check the correlated timeline: which process started the encryption,
   which user was logged on, what ran just before it (email attachment,
   download, USB, remote session).
3. Check neighbouring hosts for the same process or file extension —
   ransomware spreads; scope first.
4. Check backups: when was the last good backup of this host / share,
   and is it isolated from the infected network?
5. Check whether patient-care systems on the host are affected and tell
   the clinical lead — a workstation that cannot open records is a
   patient-safety issue, not just an IT issue.

## Evidence to preserve

- Endpoint process/command events in the alert evidence list.
- The list of encrypted file paths.
- The parent process chain and the first suspicious process.
- Backup status and last-known-good timestamps.

## Escalation criteria

Escalate to the incident response lead **immediately** — this is a
Critical alert by design. Also notify:

- The clinical operations lead if patient care is affected.
- The Privacy Officer if PHI may have been accessed or exfiltrated
  (encryption alone is not necessarily a breach, but access to PHI
  during the incident must be assessed — see the PHI snooping playbook).

## Containment

- Isolate the host from the network (disable the switch port / Wi-Fi,
  or EDR isolate) — do not shut it down until IR says so; memory may
  hold evidence.
- Disable the affected user account if the infection used it.
- Block the malicious process hash / file extension at the EDR and
  email gateway.
- Check and isolate any other host showing the same indicators.

## Closure criteria

- Host reimaged from a known-good image, or rebuilt and verified clean.
- No further encryption events for 24 hours on that host or its peers.
- Backups verified restorable.
- Root cause recorded (phishing, unpatched software, exposed RDP…)
  and the fix tracked.
- If PHI was involved, the breach assessment is complete and recorded.
