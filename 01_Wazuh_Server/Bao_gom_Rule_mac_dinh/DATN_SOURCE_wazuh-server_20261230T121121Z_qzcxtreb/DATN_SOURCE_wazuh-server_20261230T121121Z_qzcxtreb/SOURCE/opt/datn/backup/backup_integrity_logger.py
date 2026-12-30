#!/usr/bin/env python3

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

VERIFIER = "/opt/datn/backup/backup_integrity_verifier.py"
LOG_FILE = "/var/log/datn-backup-integrity/verification-history.jsonl"

def get_count(output, key):
    match = re.search(
        r"^" + re.escape(key) + r"=\s*(\d+)\s*$",
        output,
        re.MULTILINE
    )
    return int(match.group(1)) if match else None

def main():
    result = subprocess.run(
        ["/usr/bin/python3", VERIFIER],
        capture_output=True,
        text=True,
        timeout=120
    )

    output = result.stdout
    print(output, end="", flush=True)

    if result.stderr:
        print(result.stderr, file=sys.stderr, flush=True)

    if result.returncode == 0 and "BACKUP_INTEGRITY_RESULT=PASS" in output:
        status = "PASS"
    elif result.returncode == 1 and "BACKUP_INTEGRITY_RESULT=FAIL" in output:
        status = "FAIL"
    else:
        status = "ERROR"

    failures = re.findall(
        r"^FAIL \| (.+?) \| (.+)$",
        output,
        re.MULTILINE
    )

    record = {
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "component": "datn_backup_integrity",
        "result": status,
        "reason": (
            "Backup integrity verified"
            if status == "PASS"
            else "Backup integrity verification failed"
            if status == "FAIL"
            else "Backup integrity verification error"
        ),
        "total_files": get_count(output, "TOTAL_FILES"),
        "verified": get_count(output, "VERIFIED"),
        "failed": get_count(output, "FAILED"),
        "legacy_without_audit": get_count(
            output, "LEGACY_WITHOUT_AUDIT"
        ),
        "failures": [
            {"file": name, "reason": reason}
            for name, reason in failures
        ],
        "verifier_exit_code": result.returncode
    }

    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
    fd = os.open(LOG_FILE, flags)

    try:
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        raise

    print("BACKUP_INTEGRITY_JSONL_LOGGED=" + status)

    return result.returncode

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(
            "BACKUP_INTEGRITY_LOGGER_ERROR=" + str(exc),
            file=sys.stderr
        )
        sys.exit(2)
