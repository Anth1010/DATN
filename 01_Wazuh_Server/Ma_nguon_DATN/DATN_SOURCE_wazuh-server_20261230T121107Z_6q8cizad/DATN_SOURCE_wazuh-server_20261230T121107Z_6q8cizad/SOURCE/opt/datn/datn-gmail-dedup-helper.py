#!/usr/bin/env python3
import hashlib
import json

def fingerprint(alert):
    data = alert.get("data", {})
    fields = {
        "case_id": data.get("case_id"),
        "reason": data.get("reason"),
        "actual_sha256": data.get("actual_sha256"),
        "actual_size": data.get("actual_size"),
    }
    raw = json.dumps(
        fields, sort_keys=True, ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def classify(alert, state):
    rule_id = str(alert.get("rule", {}).get("id", ""))

    if rule_id != "100412":
        return "NORMAL"

    data = alert.get("data", {})
    case_id = data.get("case_id")

    if not case_id or data.get("result") != "FAIL":
        return "INVALID"

    key = fingerprint(alert)

    if state.get(case_id) == key:
        return "DUPLICATE"

    return "NEW"
