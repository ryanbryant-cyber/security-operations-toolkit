# Privileged Access Drift Audit

An offline Python audit for comparing two snapshots of privileged group membership against a change-approval register. It answers the analyst’s first question: **Which privileged memberships changed or outlasted their approvals?**

## What the audit checks

The audit compares exact role/principal pairs. An approval must match both fields and be active at the current snapshot time. The start is inclusive and the expiration is exclusive.

| Status | Meaning | Analyst action |
| --- | --- | --- |
| Approved addition | New membership has a matching active approval | Confirm the ticket’s purpose and scheduled removal |
| Unapproved addition | New membership has no matching active approval | Validate the change with the owner and review directory audit logs |
| Expired approval still present | Membership exists in both snapshots but its recorded approval has expired | Confirm whether an extension exists or escalate for removal through change control |
| Removed | Membership no longer appears in the current snapshot | Confirm removal if it was unexpected or affects operations |

Unchanged memberships without an expired approval are omitted. A new membership with an expired or future-dated approval is an unapproved addition. Output order is deterministic.

## Run the synthetic case

Requires Python 3.10+ and uses only the standard library. Run from this project folder:

```powershell
python audit.py sample_scenario.json
python -m unittest -v
```

The fixture yields four findings, two requiring review. All accounts and change tickets are fictional.

| Role | Principal | Result |
| --- | --- | --- |
| Backup Operators | ellis | Approved addition (CHG-104) |
| Domain Admins | blair | Unapproved addition |
| Domain Admins | rowan | Removed |
| Domain Admins | skye | Expired approval still present (CHG-099) |

The audit prints JSON to standard output. Exit code **0** means no findings requiring review; **1** means the audit completed and found items requiring review; **2** means it could not audit the input. An empty report is not emitted on an input error.

## Inputs and limits

`sample_scenario.json` contains `baseline`, `current`, and `approvals`. Each snapshot has an `observed_at` timestamp and a `memberships` array of objects with `role` and `principal`. Each approval adds `ticket`, `valid_from`, and `expires_at`. Use UTC timestamps ending in `Z`, one approval row per pair, and stable identifiers in production exports. The two snapshots must represent the same directory scope.

This is a flat snapshot comparison, not a live directory integration. It does not expand nested groups, reconstruct changes that happened between snapshots, establish the time or actor of a grant, confirm a ticket’s authenticity, or prove compromise. It does not automatically change access. Keep real membership exports private and use directory audit logs and change records for follow-up.
