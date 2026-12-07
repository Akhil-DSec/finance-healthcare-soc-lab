# Playbook: Payment Card Fraud Pattern

**Rule:** `CARD-FRAUD` — `src/detection.py: detect_card_fraud`
**MITRE ATT&CK:** None — a payment-fraud pattern, not an intrusion technique
**Sector:** Finance
**Severity:** High

## Trigger

Either of:

- **Card testing:** 5 or more authorisations under $5 on one card in
  10 minutes (fraudsters probe a stolen card with tiny charges).
- **High-value burst:** 3 or more transactions over $1,000 on one card
  in 1 hour.

The lab's attack scenario uses test card `4111-1111-1111-1111`: 8 small
authorisations ($1–$4) followed by 3 transactions of $2,400–$2,900.

## Investigation steps

1. Open the alert and read the correlated timeline for the card:
   amounts, times, merchants (where logged), and the cardholder.
2. Check whether the cardholder recognises the transactions — in a real
   operation this is the fraud team's call, not the SOC's, but the
   timeline is the evidence either way.
3. Check for prior card testing on the same card or account, and for
   other cards on the same account.
4. Check the source of the transactions: online, card-present, new
   device, new delivery address, unusual geography.
5. Check whether the card number appeared in any known breach or in
   earlier alerts.

## Evidence to preserve

- The transaction events in the alert evidence list.
- The card's transaction history for the last 30 days.
- Any cardholder statement (via the fraud team).

## Escalation criteria

Escalate to the fraud team when:

- Card testing is confirmed (small authorisations followed by larger ones).
- The cardholder denies the transactions.
- The same pattern appears on more than one card or account.
- The amounts are large enough to meet the fraud team's reporting
  threshold.

## Containment

- Block / reissue the card (fraud team action).
- Block the merchant or device fingerprint if it recurs.
- Force step-up authentication on the account.
- If the card data came from a breach of our own systems, treat that as
  a separate incident and open a case for it.

## Closure criteria

- Card blocked or reissued and confirmed with the cardholder.
- Transactions confirmed as fraud or as legitimate, with the reason
  recorded.
- Any linked account secured (password reset, MFA checked).
- If the compromise came from our environment, the root cause is
  recorded and fixed.

**Note:** all card numbers in this lab are test values
(`4111-1111-1111-1111` etc.) labelled TEST. No real card data is used
anywhere in this project.
