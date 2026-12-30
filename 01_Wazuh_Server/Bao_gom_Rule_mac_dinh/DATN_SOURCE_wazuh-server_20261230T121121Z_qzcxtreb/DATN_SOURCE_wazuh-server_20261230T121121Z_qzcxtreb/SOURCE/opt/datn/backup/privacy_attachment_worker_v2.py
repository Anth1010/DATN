#!/usr/bin/env python3
"""DATN Privacy Attachment Worker V2 - queue dry-run."""

import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

QUEUE = Path("/var/lib/datn-privacy-attachment/requests")
LOOKUP = Path("/opt/datn/backup/privacy_attachment_lookup_v2.py")

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
REQUEST_RE = re.compile(r"([0-9]+\.[0-9]+)\.json", re.ASCII)


def load_lookup():
    spec = importlib.util.spec_from_file_location(
        "datn_privacy_lookup_v2", LOOKUP
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_request(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)

    try:
        before = os.fstat(fd)

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("INVALID_REQUEST_FILE_TYPE")

        if before.st_size > 1024:
            raise ValueError("REQUEST_TOO_LARGE")

        if before.st_mode & 0o077:
            raise ValueError("UNSAFE_REQUEST_PERMISSIONS")

        if before.st_nlink != 1:
            raise ValueError("INVALID_REQUEST_LINK_COUNT")

        data = os.read(fd, 1025)

        if len(data) > 1024:
            raise ValueError("REQUEST_TOO_LARGE")

        after = os.fstat(fd)

        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ValueError("REQUEST_CHANGED_DURING_READ")

        payload = json.loads(data.decode("utf-8"))

        if not isinstance(payload, dict):
            raise ValueError("INVALID_REQUEST_STRUCTURE")

        if set(payload) != {"alert_id"}:
            raise ValueError("UNEXPECTED_REQUEST_FIELDS")

        alert_id = payload["alert_id"]

        if not isinstance(alert_id, str):
            raise ValueError("INVALID_ALERT_ID_TYPE")

        if not ID_RE.fullmatch(alert_id):
            raise ValueError("INVALID_ALERT_ID")

        if path.name != alert_id + ".json":
            raise ValueError("REQUEST_FILENAME_MISMATCH")

        return alert_id

    finally:
        os.close(fd)


def process_request(path, lookup):
    alert_id = read_request(path)

    rule, old_hash, alert_time = lookup.find_alert(alert_id)
    created, backup_path, size = lookup.find_version(
        old_hash, alert_time
    )

    print("ALERT_ID=", alert_id)
    print("RULE_ID=", rule)
    print("OLD_SHA256=", old_hash)
    print("BACKUP_FILE=", backup_path.name)
    print("BACKUP_SIZE=", size)
    print("BACKUP_CREATED=", created.isoformat())
    print("REQUEST_VALIDATED=YES")
    print("EMAIL_SENT=NO")
    print("WORKER_V2_DRY_RUN=PASS")


def main():
    if len(sys.argv) != 1:
        raise ValueError("USAGE: WORKER_V2")

    lookup = load_lookup()
    found = 0
    failed = 0

    for path in sorted(QUEUE.iterdir()):
        if not REQUEST_RE.fullmatch(path.name):
            continue

        found += 1

        try:
            process_request(path, lookup)
        except Exception as exc:
            failed += 1
            print(
                f"REQUEST_FAILED={path.name}: {exc}",
                file=sys.stderr,
            )

    print("REQUESTS_FOUND=", found)
    print("REQUESTS_FAILED=", failed)

    if found == 0:
        raise ValueError("NO_REQUESTS_FOUND")

    if failed:
        raise ValueError("REQUEST_VALIDATION_FAILED")

    print("PRIVACY_WORKER_V2_TEST=PASS")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_WORKER_V2_TEST=FAIL: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
