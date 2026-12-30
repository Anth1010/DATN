#!/usr/bin/env python3
"""DATN Privacy Attachment Worker V1 - dry-run only."""

import importlib.util
import re
import sys
from pathlib import Path

LOOKUP = Path("/opt/datn/backup/privacy_attachment_lookup_v2.py")

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)


def load_lookup():
    spec = importlib.util.spec_from_file_location(
        "datn_privacy_lookup_v2", LOOKUP
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def process(alert_id):
    if not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    lookup = load_lookup()

    rule, old_hash, alert_time = lookup.find_alert(alert_id)

    created, path, size = lookup.find_version(
        old_hash, alert_time
    )

    print("ALERT_ID=", alert_id)
    print("RULE_ID=", rule)
    print("OLD_SHA256=", old_hash)
    print("BACKUP_FILE=", path.name)
    print("BACKUP_SIZE=", size)
    print("BACKUP_CREATED=", created.isoformat())
    print("ATTACHMENT_READY=YES")
    print("EMAIL_SENT=NO")
    print("WORKER_DRY_RUN=PASS")


def main():
    if len(sys.argv) != 2:
        raise ValueError("USAGE: WORKER ALERT_ID")

    process(sys.argv[1])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"WORKER_DRY_RUN=FAIL: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
