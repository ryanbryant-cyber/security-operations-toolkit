"""Compare two offline privileged-membership snapshots and an approval register."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

MAX_BYTES = 1_000_000


def timestamp(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Timestamps must be ISO 8601 UTC strings ending in Z.")
    return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)


def token(record, field):
    value = record[field]
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a nonempty, trimmed string.")
    return value


def membership(record):
    return token(record, "role"), token(record, "principal")


def records(container, name):
    value = container[name]
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{name} must be an array of objects.")
    return value


def snapshot(document):
    members = [membership(row) for row in records(document, "memberships")]
    if len(set(members)) != len(members):
        raise ValueError("Duplicate membership in a snapshot.")
    return timestamp(document["observed_at"]), set(members)


def audit(document):
    baseline_time, baseline = snapshot(document["baseline"])
    current_time, current = snapshot(document["current"])
    if current_time <= baseline_time:
        raise ValueError("Current snapshot must be newer than the baseline.")

    approval_index = {}
    for approval in records(document, "approvals"):
        key = membership(approval)
        start, end = timestamp(approval["valid_from"]), timestamp(approval["expires_at"])
        ticket = token(approval, "ticket")
        if end <= start or key in approval_index:
            raise ValueError("Approval intervals must be positive and membership approvals unique.")
        approval_index[key] = (start, end, ticket)

    findings = []
    for role, principal in sorted(baseline | current):
        key = role, principal
        approval = approval_index.get(key)
        ticket = approval[2] if approval is not None else None
        active = approval is not None and approval[0] <= current_time < approval[1]
        expired = approval is not None and current_time >= approval[1]
        if key not in current:
            status = "removed"
        elif key not in baseline:
            status = "approved_addition" if active else "unapproved_addition"
        elif expired:
            status = "expired_approval_still_present"
        else:
            continue
        findings.append({"role": role, "principal": principal, "status": status, "ticket": ticket})

    return {
        "baseline_observed_at": document["baseline"]["observed_at"],
        "current_observed_at": document["current"]["observed_at"],
        "review_required": sum(
            row["status"] in {"unapproved_addition", "expired_approval_still_present"}
            for row in findings
        ),
        "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", type=Path, help="Offline JSON with both snapshots and approvals")
    args = parser.parse_args(argv)
    try:
        with args.scenario.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Scenario exceeds the one-megabyte input limit.")
        result = audit(json.loads(data))
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        print(f"Audit could not run: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 1 if result["review_required"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
