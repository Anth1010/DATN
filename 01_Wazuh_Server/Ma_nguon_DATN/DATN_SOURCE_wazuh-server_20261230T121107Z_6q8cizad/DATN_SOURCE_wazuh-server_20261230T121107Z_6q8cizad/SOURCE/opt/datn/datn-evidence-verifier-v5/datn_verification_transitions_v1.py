
import re
import json
import hashlib
from datetime import datetime, timezone

VALID_RESULTS = {"PASS", "FAIL", "ERROR"}

STRUCTURE_REASONS = {
    "Manifest missing",
    "Evidence file missing",
    "File size mismatch",
    "Unexpected evidence filename"
}

FIELDS = (
    "result", "reason",
    "expected_sha256", "actual_sha256",
    "expected_size", "actual_size",
    "expected_size_bytes", "actual_size_bytes",
    "manifest_sha256", "anchor_manifest_sha256",
    "anchor_status",
    "hmac_policy", "hmac_status",
    "hmac_result", "hmac_reason_code",
    "hmac_manifest_sha256",
    "hmac_evidence_status",
    "hmac_actual_sha256", "hmac_actual_size",
    "anchor_verification_result",
    "anchor_verification_reason"
)

def fingerprint(row):
    stable = {key: row.get(key) for key in FIELDS}
    raw = json.dumps(
        stable, sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode("utf-8")

    return hashlib.sha256(raw).hexdigest()

def classify(row):
    if row["result"] == "PASS":
        return "RECOVERY"

    if row["result"] == "ERROR":
        return "VERIFICATION_ERROR"

    if row.get("reason") in STRUCTURE_REASONS:
        return "STRUCTURE_FAILURE"

    return "INTEGRITY_FAILURE"

def calculate(previous, rows):
    if not isinstance(previous, dict):
        raise ValueError("INVALID_PREVIOUS_STATE")

    if not isinstance(rows, list) or not rows:
        raise ValueError("EMPTY_OR_INVALID_INVENTORY")

    current = {}

    for row in rows:
        case = row.get("case_id")
        result = row.get("result")

        if not isinstance(case, str) or not re.fullmatch(
            r"KB13_[A-Za-z0-9_.-]{1,180}", case
        ):
            raise ValueError("INVALID_CASE_ID")

        if result not in VALID_RESULTS:
            raise ValueError("INVALID_RESULT")

        if case in current:
            raise ValueError("DUPLICATE_CASE_ID")

        current[case] = dict(row)

    system_error = any(
        case.startswith("KB13_SYSTEM_")
        for case in current
    )

    updated = dict(previous)
    events = []

    # Do not infer missing evidence from an incomplete system check.
    if not system_error:
        for case in previous:
            if case.startswith("KB13_SYSTEM_"):
                if case not in current:
                    updated.pop(case, None)

            elif case not in current:
                current[case] = {
                    "case_id": case,
                    "verified_at_utc": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "result": "ERROR",
                    "reason": "CASE_DIRECTORY: CASE_NOT_OBSERVED"
                }

    for case, row in current.items():
        old = previous.get(case)
        status = row["result"]
        digest = fingerprint(row)

        updated[case] = {
            "result": status,
            "reason": row.get("reason"),
            "fingerprint": digest
        }

        if status == "PASS":
            emit = bool(old and old["result"] != "PASS")
        else:
            emit = (
                old is None
                or old["fingerprint"] != digest
            )

        if not emit:
            continue

        event = dict(row)

        event.update({
            "datn_evidence_event": "verification_transition",
            "datn_evidence_alert_class": classify(row),
            "previous_result": (
                old["result"] if old else "NEW"
            ),
            "previous_reason": (
                old.get("reason") if old else None
            ),
            "verification_fingerprint": digest
        })

        events.append(event)

    return updated, events
