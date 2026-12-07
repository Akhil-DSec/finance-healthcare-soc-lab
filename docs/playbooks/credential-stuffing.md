# Playbook: Credential Stuffing (Patient Portal / Online Banking)

**Rule:** `CRED-STUFF` — `src/detection.py: detect_credential_stuffing`
**MITRE ATT&CK:** T1110.004 Credential Stuffing
**Sector:** Healthcare and finance (patient portal and online banking)
**Severity:** High (Critical when a successful login follows)

## Trigger

- **10 or more failed logins from one IP in 5 minutes**, or
- **5 or more distinct accounts with failed logins from one IP in
  5 minutes**.

Severity is Critical when a successful login from the same IP follows
within the hour — that usually means an account was taken over.

The lab's attack scenario is 20 failed logins from `203.0.113.77`
(TEST-NET-3) across 12 accounts in 4 minutes, followed by a successful
login as `cust.1007`.

## Investigation steps

1. Open the alert and read the timeline for the source IP: which
   accounts were tried, in what order, and did any succeed?
2. For any account that logged in successfully after the failures,
   treat it as a suspected takeover: check what that account did next
   (record views, transfers, payee changes, password/MFA changes).
3. Check whether the IP is a known VPN exit, a Tor exit, a hosting
   provider, or a residential proxy — that shapes the response.
4. Check whether the same accounts were targeted from other IPs.
5. Check whether the usernames tried are valid accounts here — a high
   hit rate suggests the attacker has a list from a breach elsewhere
   (credential stuffing reuses passwords leaked from other sites).

## Evidence to preserve

- The failed and successful login events in the alert evidence list.
- The post-login activity of any compromised account.
- The IP reputation / geolocation lookup result.

## Escalation criteria

Escalate to the incident response lead when:

- Any account logged in successfully after the attack (Critical).
- The same IP is attacking multiple systems.
- A compromised account viewed PHI, moved money or changed payees —
  open a linked case for that too (PHI snooping / wire fraud playbooks).

## Containment

- Block the source IP at the WAF / firewall (temporarily — check it is
  not a shared egress first).
- Force password resets on affected accounts; check MFA is still
  enrolled and working.
- Enable rate limiting / CAPTCHA / account lockout on the login page
  if it is not already there.
- If an account was taken over, revoke its sessions.

## Closure criteria

- Attacking IP blocked or confirmed benign (shared egress, corporate
  NAT) with the reason recorded.
- All affected accounts secured; compromised accounts confirmed
  clean (no unauthorised record access, transfers or changes).
- Login controls reviewed: rate limiting, lockout and MFA coverage.
