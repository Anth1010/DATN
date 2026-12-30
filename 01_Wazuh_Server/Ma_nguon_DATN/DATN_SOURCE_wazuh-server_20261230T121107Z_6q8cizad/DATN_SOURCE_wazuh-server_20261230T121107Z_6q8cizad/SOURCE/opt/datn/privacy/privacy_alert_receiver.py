#!/usr/bin/env python3

import hashlib
import json
import os
import re
import sys
import uuid
from pathlib import Path

PENDING = Path("/var/lib/datn-privacy/pending")

ALLOWED_AGENT = "001"
ALLOWED_RULES = {"100420", "100421"}

ALLOWED_PATH = (
    r"c:\fim-lab\privacy\khachhang.txt"
)

SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


def validate_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("INVALID_ALERT")

    agent = alert.get("agent", {})
    rule = alert.get("rule", {})
    syscheck = alert.get("syscheck", {})

    if not all(
        isinstance(item, dict)
        for item in (agent, rule, syscheck)
    ):
        raise ValueError("INVALID_ALERT_STRUCTURE")

    agent_id = str(agent.get("id", ""))
    rule_id = str(rule.get("id", ""))
    event = syscheck.get("event")

    if agent_id != ALLOWED_AGENT:
        raise ValueError("AGENT_NOT_ALLOWED")

    if rule_id not in ALLOWED_RULES:
        raise ValueError("RULE_NOT_ALLOWED")

    expected_event = {
        "100420": "modified",
        "100421": "deleted",
    }[rule_id]

    if event != expected_event:
        raise ValueError("EVENT_RULE_MISMATCH")

    file_path = syscheck.get("path")

    if not isinstance(file_path, str):
        raise ValueError("INVALID_PATH")

    if file_path.lower() != ALLOWED_PATH:
        raise ValueError("PATH_NOT_ALLOWED")

    hash_field = (
        "sha256_before"
        if rule_id == "100420"
        else "sha256_after"
    )

    checksum = syscheck.get(hash_field)

    if (
        not isinstance(checksum, str)
        or not SHA256_PATTERN.fullmatch(checksum)
    ):
        raise ValueError("INVALID_SHA256")

    return {
        "schema_version": 1,
        "agent_id": agent_id,
        "rule_id": rule_id,
        "event": event,
        "file_path": file_path.lower(),
        "expected_sha256": checksum.lower(),
        "alert_id": str(alert.get("id", "")),
        "alert_timestamp": str(alert.get("timestamp", "")),
    }


def enqueue_request(data):
    payload = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
    ).encode("utf-8")

    if len(payload) > 8192:
        raise ValueError("REQUEST_TOO_LARGE")

    name = "privacy_" + uuid.uuid4().hex + ".json"
    path = PENDING / name

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
    )

    fd = os.open(path, flags, 0o600)

    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise

    print("REQUEST_QUEUED =", name)


def main():
    if len(sys.argv) != 2:
        raise ValueError("EXPECTED_ALERT_FILE_ARGUMENT")

    alert_path = Path(sys.argv[1])

    if alert_path.is_symlink():
        raise ValueError("ALERT_SYMLINK_NOT_ALLOWED")

    if alert_path.stat().st_size > 1024 * 1024:
        raise ValueError("ALERT_TOO_LARGE")

    with alert_path.open("r", encoding="utf-8") as f:
        alert = json.load(f)

    data = validate_alert(alert)
    enqueue_request(data)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            f"PRIVACY_RECEIVER_ERROR: "
            f"{type(error).__name__}: {error}",
            file=sys.stderr,
        )
        sys.exit(1)
