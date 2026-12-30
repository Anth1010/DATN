#!/usr/bin/env python3
"""Read-only, hardened Privacy old-version lookup."""

import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

ALERTS = Path("/var/ossec/logs/alerts/alerts.json")
VERSIONS = Path("/var/lib/datn-backup/versions")
MANIFESTS = Path("/var/lib/datn-backup/manifests")

TARGET_PATH = r"c:\fim-lab\privacy\khachhang.txt"
MAX_SIZE = 10 * 1024 * 1024

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
HASH_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
NAME_RE = re.compile(
    r"KhachHang_[A-Za-z0-9_-]+_(20[0-9]{6}T[0-9]{6}Z)_[A-Za-z0-9_-]+\.txt",
    re.ASCII,
)


def read_regular(path, max_size, owner_uid=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("NOT_REGULAR_FILE")

        if owner_uid is not None:
            if info.st_uid != owner_uid or info.st_gid != 0:
                raise ValueError("UNTRUSTED_OWNER")

            if stat.S_IMODE(info.st_mode) & 0o022:
                raise ValueError("UNSAFE_WRITE_PERMISSIONS")

        if info.st_size > max_size:
            raise ValueError("FILE_TOO_LARGE")

        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(max_size + 1)

        if len(data) > max_size:
            raise ValueError("FILE_TOO_LARGE")

        after = os.fstat(fd)

        if (
            info.st_dev != after.st_dev
            or info.st_ino != after.st_ino
            or info.st_size != after.st_size
            or info.st_mtime_ns != after.st_mtime_ns
        ):
            raise ValueError("FILE_CHANGED_DURING_READ")

        return data
    finally:
        os.close(fd)


def find_alert(alert_id):
    if not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    matches = []

    with ALERTS.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            if str(alert.get("id")) == alert_id:
                matches.append(alert)

    if len(matches) != 1:
        raise ValueError("ALERT_NOT_UNIQUE_OR_MISSING")

    alert = matches[0]
    rule = str(alert.get("rule", {}).get("id", ""))
    agent = str(alert.get("agent", {}).get("id", ""))
    fim = alert.get("syscheck", {})

    if agent != "001" or rule not in ("100420", "100421"):
        raise ValueError("INVALID_AGENT_OR_RULE")

    if str(fim.get("path", "")).lower() != TARGET_PATH:
        raise ValueError("INVALID_PATH")

    event = "modified" if rule == "100420" else "deleted"

    if fim.get("event") != event:
        raise ValueError("INVALID_EVENT")

    hash_key = "sha256_before" if rule == "100420" else "sha256_after"
    old_hash = str(fim.get(hash_key, "")).lower()

    if not HASH_RE.fullmatch(old_hash):
        raise ValueError("INVALID_SHA256")

    timestamp = datetime.strptime(
        alert["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z"
    ).astimezone(timezone.utc)

    return rule, old_hash, timestamp


def find_version(old_hash, alert_time):
    matches = []

    for path in VERSIONS.iterdir():
        match = NAME_RE.fullmatch(path.name)

        if not match:
            continue

        try:
            created = datetime.strptime(
                match.group(1), "%Y%m%dT%H%M%SZ"
            ).replace(tzinfo=timezone.utc)

            if created > alert_time:
                continue

            data = read_regular(path, MAX_SIZE, owner_uid=0)

            if hashlib.sha256(data).hexdigest() != old_hash:
                continue

            manifest = MANIFESTS / (path.name + ".sha256")

            manifest_data = read_regular(
                manifest, 4096, owner_uid=0
            )

            expected = f"{old_hash}  {path.name}"

            if manifest_data.decode("utf-8").strip() != expected:
                continue

            matches.append((created, path, len(data)))

        except (OSError, ValueError, UnicodeError):
            continue

    if not matches:
        raise ValueError("OLD_VERSION_NOT_FOUND")

    matches.sort(key=lambda item: (item[0], item[1].name))

    return matches[-1]


def main():
    if len(sys.argv) != 2:
        raise ValueError("USAGE: SCRIPT ALERT_ID")

    alert_id = sys.argv[1]
    rule, old_hash, alert_time = find_alert(alert_id)
    created, path, size = find_version(old_hash, alert_time)

    print("ALERT_ID=", alert_id)
    print("RULE_ID=", rule)
    print("OLD_SHA256=", old_hash)
    print("MATCHED_VERSION=", path.name)
    print("MATCHED_SIZE=", size)
    print("BACKUP_CREATED_UTC=", created.isoformat())
    print("PRIVACY_ATTACHMENT_LOOKUP_V2=PASS")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_ATTACHMENT_LOOKUP_V2=FAIL: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
