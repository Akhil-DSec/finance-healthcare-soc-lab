# Playbook: Wire / ACH Fraud Pattern

**Rule:** `WIRE-FRAUD` — `src/detection.py: detect_wire_fraud`
**MITRE ATT&CK:** None — a payment-fraud pattern, not an intrusion technique
**Sector:** Finance
**Severity:** High (Critical when out of hours, 22:00–06:00)

## Trigger

A wire transfer of **$10,000 or more to a beneficiary never seen
before**. Severity is Critical when the transfer is also out of hours.

The lab's attack scenario is a $45,000 wire at 02:15 to a new
beneficiary, "Offshore Holdings LLC (NEW)".

## Investigation steps

1. **Speed matters.** A wire that has left the bank is hard to get
   back. Read the alert, then escalate immediately — do not spend an
   hour investigating first.
2. Check who authorised the transfer: the account holder, or someone
   who took over the account (see the credential stuffing playbook)?
3. Check the beneficiary: new payee added when, by whom, from which
   device / IP? Any recent payee changes on the account?
4. Check for business email compromise indicators: a recent email
   asking to change payment details, an invoice with new bank details.
5. Check the account's recent login history for unusual IPs, devices
   or out-of-hours access.

## Evidence to preserve

- The wire transfer event and the beneficiary record.
- The payee-addition event (who, when, from where).
- Login history for the account around the transfer.
- Any email that instructed the payment change (via the email team).

## Escalation criteria

Escalate to the fraud team and the payments team **immediately** for
any alert from this rule. Ask whether a recall / hold is possible —
that decision is theirs and it is time-sensitive.

## Containment

- Hold or recall the wire if the payments team can still do so.
- Freeze the account's outbound payments pending review.
- Block the beneficiary.
- Reset the account credentials and check MFA if account takeover is
  suspected.

## Closure criteria

- The wire is confirmed legitimate (verified beneficiary, verified
  authorisation) or recalled / reported as fraud.
- The account is secured and the payee list reviewed.
- If business email compromise was involved, the compromised mailbox
  is handled as its own incident.
- Any regulatory reporting (fraud team) is complete.
