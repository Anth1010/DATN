
import re
import ipaddress
from datetime import datetime, timedelta, timezone

WINDOW_SECONDS = 600
SYN_THRESHOLD = 2
SSH_THRESHOLD = 5
MIXED_THRESHOLD = 3
POLICY_REVISION = "P07_POLICY_20261219"

SYN_RULE = "100201"
SSH_RULES = {
    "5716", "5760", "100300",
    "100100", "100102", "100103"
}

ID_RE = re.compile(r"[0-9]+\.[0-9]+")

def parse_time(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("TIMEZONE_REQUIRED")
    return dt.astimezone(timezone.utc)

def rule_id(row):
    return str(row.get("rule", {}).get("id", ""))

def normalize_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("INVALID_IP")

    ip = ipaddress.ip_address(value)

    mapped = getattr(ip, "ipv4_mapped", None)

    return str(mapped if mapped is not None else ip)

def source_ip(row):
    rule = rule_id(row)
    data = row.get("data", {})

    if rule == SYN_RULE:
        return normalize_ip(data.get("src_ip"))

    if rule == "100100":
        payload = data.get("win", {}).get(
            "eventdata", {}
        ).get("payload", "")

        match = re.fullmatch(
            r"Failed password for .+ from "
            r"([0-9.]+) port [0-9]+ ssh2",
            payload
        )

        if not match:
            raise ValueError("WINDOWS_SSH_SOURCE_UNAVAILABLE")

        return normalize_ip(match.group(1))

    if rule in SSH_RULES:
        return normalize_ip(data.get("srcip"))

    raise ValueError("UNSUPPORTED_RULE")

def event(row):
    aid = row.get("id")

    if not isinstance(aid, str) or not ID_RE.fullmatch(aid):
        raise ValueError("INVALID_ALERT_ID")

    return (
        aid,
        rule_id(row),
        parse_time(row["timestamp"]),
        source_ip(row),
        str(row.get("agent", {}).get("id", ""))
    )

def reference(item):
    return {
        "alert_id": item[0],
        "rule_id": item[1],
        "timestamp_utc": item[2].isoformat(),
        "agent_id": item[4]
    }

def evaluate(current, history, coverage_complete,
             exclude_ids=()):

    if type(coverage_complete) is not bool:
        raise ValueError("INVALID_COVERAGE")

    current_event = event(current)

    if current_event[1] != SYN_RULE:
        raise ValueError("NOT_SYN_ALERT")

    current_id, _, end, ip, _ = current_event
    start = end - timedelta(seconds=WINDOW_SECONDS)

    excluded = {current_id, *exclude_ids}

    seen = {}
    invalid = 0
    conflicts = 0

    for row in history:

        if not isinstance(row, dict):
            invalid += 1
            continue

        try:
            rule = rule_id(row)

            if rule not in SSH_RULES | {SYN_RULE}:
                continue

            when = parse_time(row["timestamp"])

            if not start <= when < end:
                continue

            if row.get("id") in excluded:
                continue

            item = event(row)

        except (ValueError, TypeError, KeyError, AttributeError):
            invalid += 1
            continue

        previous = seen.get(item[0])

        if previous is not None:
            if item != previous:
                conflicts += 1
            continue

        seen[item[0]] = item

    syn = []
    ssh = []

    for item in seen.values():
        if item[3] != ip:
            continue

        if item[1] == SYN_RULE:
            syn.append(item)
        else:
            ssh.append(item)

    syn.sort(key=lambda x: (x[2], x[0]), reverse=True)
    ssh.sort(key=lambda x: (x[2], x[0]), reverse=True)

    # Current alert is SYN. The syn list contains prior alerts only.
    total_syn = len(syn) + 1
    total_ssh = len(ssh)

    complete = coverage_complete and invalid == 0

    repeated_syn = len(syn) >= SYN_THRESHOLD
    repeated_ssh = total_ssh >= SSH_THRESHOLD

    mixed = (
        total_syn >= 1
        and total_ssh >= 1
        and total_syn + total_ssh >= MIXED_THRESHOLD
    )

    if conflicts:
        decision = "REVIEW"
        reason = "CONFLICTING_ALERT_ID"

    elif not complete:
        decision = "REVIEW"
        reason = "HISTORY_INCOMPLETE"

    elif repeated_syn:
        decision = "ESCALATE"
        reason = "REPEATED_SYN"

    elif repeated_ssh:
        decision = "ESCALATE"
        reason = "REPEATED_SSH_FAILURE"

    elif mixed:
        decision = "ESCALATE"
        reason = "MIXED_SSH_SYN"

    else:
        decision = "SUPPRESS"
        reason = "NO_CORROBORATING_ACTIVITY"

    return {
        "schema": "DATN_SYN_BEHAVIOR_GATE_V1",
        "policy_revision": POLICY_REVISION,
        "decision": decision,
        "reason_code": reason,
        "source_ip": ip,
        "current_alert_id": current_id,
        "window_start_utc": start.isoformat(),
        "window_end_utc": end.isoformat(),
        "window_seconds": WINDOW_SECONDS,
        "previous_syn_count": len(syn),
        "previous_ssh_count": len(ssh),
        "history_complete": complete,
        "invalid_records": invalid,
        "conflicting_records": conflicts,
        "syn_references": [
            reference(x) for x in syn[:SYN_THRESHOLD]
        ],
        "ssh_references": [
            reference(x) for x in ssh[:SSH_THRESHOLD]
        ]
    }
