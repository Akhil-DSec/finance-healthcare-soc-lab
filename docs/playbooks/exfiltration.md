# Playbook: Data Exfiltration of PHI / Payment Data

**Rule:** `EXFIL` — `src/detection.py: detect_exfiltration`
**MITRE ATT&CK:** T1048 Exfiltration Over Alternative Protocol, T1041 Exfiltration Over C2 Channel
**Sector:** Healthcare (and finance)
**Severity:** High (Critical when the flow is tagged PHI/payment data)

## Trigger

- **500 MB or more outbound from one host in 1 hour**, or
- **100 MB or more when the flow is tagged as PHI/payment data**
  (`phi_export` / `payment_export`).

The lab's attack scenario is 1.2 GB of PHI-tagged data sent from
`WS-HOSP-007` to the external IP `198.51.100.23` (TEST-NET-2).

## Investigation steps

1. Identify the host, the destination IP and the data tag. Is the
   destination a known cloud service, a backup target, or an unknown
   external IP?
2. Check what ran on the host around the transfer: which user, which
   process, which files were read just before the transfer.
3. Check whether the data was PHI or payment data, and how much of it
   — that decides the breach assessment (see below).
4. Check whether other hosts sent data to the same destination.
5. Check whether the destination IP has appeared in any other alert.

## Evidence to preserve

- The network flow events in the alert evidence list.
- The host's process and file-access history around the transfer.
- The destination IP, port and (if available) the amount and type of
  data.
- Firewall / proxy logs for the same host and destination.

## Escalation criteria

Escalate to the incident response lead **immediately** for any
PHI/payment-tagged exfiltration. Notify the Privacy Officer when PHI
may have left the organisation — the breach assessment is theirs.

## Containment

- Block the destination IP at the firewall / proxy.
- Isolate the host from the network (do not shut it down until IR
  says so).
- Disable the user account if the transfer used a compromised account.
- If the data went to a cloud storage service, contact the provider
  about removal / access logs.

## Closure criteria

- Destination blocked and host isolated / rebuilt.
- The data involved is identified (what, whose, how much) and the
  breach assessment is complete and recorded.
- Any affected individuals / regulators notified by the Privacy
  Officer if the assessment requires it — the analyst does not notify
  anyone directly.
- Root cause recorded (compromised account, malicious insider,
  misconfigured export…) and fixed.

**Note:** no real PHI or payment data exists in this lab. The
"PHI-tagged" flows are synthetic records invented for the exercise.
