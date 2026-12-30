#!/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path

ALERTS = Path("/var/ossec/logs/alerts/alerts.json")
VERSIONS = Path("/var/lib/datn-backup/versions")
MANIFESTS = Path("/var/lib/datn-backup/manifests")

TARGET_PATH = r"c:\fim-lab\privacy\khachhang.txt"
MAX_SIZE = 10 * 1024 * 1024
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
ID_PATTERN = re.compile(r"^[0-9]+\.[0-9]+$")


def find_alert(alert_id):
    if not ID_PATTERN.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    matches = []

    with ALERTS.open(encoding="utf-8", errors="replace") as f:
        for line in f:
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

    if agent != "001":
        raise ValueError("INVALID_AGENT")

    if rule not in ("100420", "100421"):
        raise ValueError("INVALID_RULE")

    if str(fim.get("path", "")).lower() != TARGET_PATH:
        raise ValueError("INVALID_PRIVACY_PATH")

    if rule == "100420":
        if fim.get("event") != "modified":
            raise ValueError("INVALID_MODIFICATION_EVENT")
        expected = fim.get("sha256_before", "")
    else:
        if fim.get("event") != "deleted":
            raise ValueError("INVALID_DELETION_EVENT")
        expected = fim.get("sha256_after", "")

    expected = str(expected).lower()

    if not HASH_PATTERN.fullmatch(expected):
        raise ValueError("INVALID_OLD_SHA256")

    return rule, expected


def find_version(expected):
    matches = []

    for path in VERSIONS.iterdir():
        if path.is_symlink() or not path.is_file():
            continue

        if not path.name.startswith("KhachHang_"):
            continue

        if not re.fullmatch(
            r"KhachHang_[A-Za-z0-9_-]+\.txt",
            path.name
        ):
            continue

        if path.stat().st_size > MAX_SIZE:
            continue

        manifest = MANIFESTS / (path.name + ".sha256")

        if manifest.is_symlink() or not manifest.is_file():
            continue

        expected_line = f"{expected}  {path.name}"

        if manifest.read_text(
            encoding="utf-8"
        ).strip() != expected_line:
            continue

        digest = hashlib.sha256(path.read_bytes()).hexdigest()

        if digest == expected:
            matches.append(path)

    if not matches:
        raise ValueError("OLD_VERSION_NOT_FOUND")

    return sorted(matches, key=lambda p: p.name)[0]


def main():
    if len(sys.argv) != 2:
        raise ValueError("USAGE: privacy_attachment_lookup.py ALERT_ID")

    alert_id = sys.argv[1]
    rule, expected = find_alert(alert_id)
    version = find_version(expected)

    print("ALERT_ID=", alert_id)
    print("RULE_ID=", rule)
    print("OLD_SHA256=", expected)
    print("MATCHED_VERSION=", version.name)
    print("MATCHED_SIZE=", version.stat().st_size)
    print("PRIVACY_ATTACHMENT_LOOKUP=PASS")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_ATTACHMENT_LOOKUP=FAIL: {exc}",
            file=sys.stderr
        )
        sys.exit(1)
