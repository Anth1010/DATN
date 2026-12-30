#!/usr/bin/python3 -I
"""DATN SOC correlation V2 - isolated offline validation."""

import argparse
import gzip
import hashlib
import ipaddress
import json

from datetime import datetime, timedelta, timezone
from pathlib import Path

ARCHIVE = Path(
    "/var/ossec/logs/alerts/2026/Nov/ossec-alerts-22.json.gz"
)

EVIDENCE = Path("/var/ossec/datn-evidence")

START = datetime.fromisoformat("2026-11-22T03:58:00+00:00")
END = datetime.fromisoformat("2026-11-22T04:06:00+00:00")

EXPECTED_IDS = {
    "1795320050.25301485",
    "1795320149.25527001",
}

WINDOW_SECONDS = 180


def sha256(blob):
    return hashlib.sha256(blob).hexdigest()


def parse_alert(obj):
    try:
        rule = str(obj["rule"]["id"])
        agent = str(obj["agent"]["id"])
        alert_id = str(obj["id"])

        data = obj.get("data") or {}

        if not isinstance(data, dict):
            return None

        if rule not in ("100201", "100300"):
            return None

        raw_ip = (
            data.get("srcip")
            or data.get("src_ip")
            or obj.get("srcip")
        )

        ip = str(ipaddress.ip_address(raw_ip))

        when = datetime.fromisoformat(
            obj["timestamp"]
        ).astimezone(timezone.utc)

        if not alert_id or not agent:
            return None

        return {
            "id": alert_id,
            "rule": rule,
            "agent": agent,
            "ip": ip,
            "time": when,
            "original": obj,
        }

    except (KeyError, ValueError, TypeError, AttributeError):
        return None


def eligible(scan, ssh):
    delta = (ssh["time"] - scan["time"]).total_seconds()

    return (
        scan["rule"] == "100201"
        and ssh["rule"] == "100300"
        and scan["id"] != ssh["id"]
        and scan["agent"] == ssh["agent"]
        and scan["ip"] == ssh["ip"]
        and 0 <= delta <= WINDOW_SECONDS
    )


def correlate(events):
    dedup = {event["id"]: event for event in events}

    ordered = sorted(
        dedup.values(),
        key=lambda x: (x["time"], x["id"])
    )

    scans = [x for x in ordered if x["rule"] == "100201"]
    sshs = [x for x in ordered if x["rule"] == "100300"]

    used_scans = set()
    pairs = []

    for ssh in sshs:
        choices = [
            scan for scan in scans
            if scan["id"] not in used_scans
            and eligible(scan, ssh)
        ]

        if choices:
            scan = max(
                choices,
                key=lambda x: (x["time"], x["id"])
            )

            used_scans.add(scan["id"])
            pairs.append((scan, ssh))

    return pairs


def safe_bytes(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("MISSING_OR_SYMLINK:" + str(path))

    if path.stat().st_size > 1024 * 1024:
        raise ValueError("FILE_TOO_LARGE:" + str(path))

    return path.read_bytes()


def evidence_link(event):
    if EVIDENCE.is_symlink() or not EVIDENCE.is_dir():
        raise ValueError("EVIDENCE_ROOT_UNSAFE")

    found = []

    for directory in sorted(EVIDENCE.iterdir()):
        if directory.is_symlink() or not directory.is_dir():
            continue

        manifest_path = directory / "manifest.json"

        if manifest_path.is_symlink() or not manifest_path.is_file():
            continue

        try:
            manifest_raw = safe_bytes(manifest_path)
            manifest = json.loads(manifest_raw)

        except (ValueError, OSError, UnicodeError):
            continue

        if str(manifest.get("alert_id")) != event["id"]:
            continue

        info = manifest.get("evidence") or {}

        if (
            manifest.get("case_id") != directory.name
            or str(manifest.get("rule_id")) != event["rule"]
            or str(manifest.get("agent_id")) != event["agent"]
            or info.get("filename") != "alert.json"
        ):
            raise ValueError(
                "MANIFEST_METADATA_MISMATCH:" + event["id"]
            )

        alert_raw = safe_bytes(directory / "alert.json")

        if (
            sha256(alert_raw) != info.get("sha256")
            or len(alert_raw) != info.get("size_bytes")
            or json.loads(alert_raw) != event["original"]
        ):
            raise ValueError(
                "ORIGINAL_EVIDENCE_MISMATCH:" + event["id"]
            )

        found.append({
            "case_id": directory.name,
            "alert_id": event["id"],
            "rule_id": event["rule"],
            "agent_id": event["agent"],
            "alert_sha256": sha256(alert_raw),
            "manifest_sha256": sha256(manifest_raw),
        })

    if len(found) != 1:
        raise ValueError(
            "EVIDENCE_CASE_COUNT_{}:{}".format(
                len(found), event["id"]
            )
        )

    return found[0]


def self_test():
    t = datetime.fromisoformat(
        "2026-11-22T04:00:00+00:00"
    )

    scan = {
        "id": "s",
        "rule": "100201",
        "agent": "002",
        "ip": "192.168.56.10",
        "time": t,
    }

    ssh = {
        "id": "h",
        "rule": "100300",
        "agent": "002",
        "ip": "192.168.56.10",
        "time": t + timedelta(seconds=100),
    }

    tests = {
        "VALID_PAIR": eligible(scan, ssh),

        "WRONG_IP_REJECTED": not eligible(
            scan, dict(ssh, ip="192.0.2.5")
        ),

        "WRONG_AGENT_REJECTED": not eligible(
            scan, dict(ssh, agent="001")
        ),

        "LATE_181S_REJECTED": not eligible(
            scan,
            dict(ssh, time=t + timedelta(seconds=181))
        ),

        "REVERSED_REJECTED": not eligible(
            scan,
            dict(ssh, time=t - timedelta(seconds=1))
        ),

        "DUPLICATE_INPUT_DEDUPED": (
            len(correlate([scan, scan, ssh, ssh])) == 1
        ),

        "SCAN_NOT_REUSED": (
            len(correlate([
                scan, ssh, dict(ssh, id="h2")
            ])) == 1
        ),
    }

    for name, passed in tests.items():
        print(name + "=" + str(passed))

    if not all(tests.values()):
        raise ValueError("SELF_TEST_FAILED")

    print("SELF_TEST=PASS")


def replay():
    if ARCHIVE.is_symlink() or not ARCHIVE.is_file():
        raise ValueError("ARCHIVE_UNSAFE_OR_MISSING")

    events = []

    with gzip.open(
        ARCHIVE,
        "rt",
        encoding="utf-8",
        errors="replace"
    ) as stream:

        for line in stream:
            if "100201" not in line and "100300" not in line:
                continue

            try:
                obj = json.loads(line)
            except ValueError:
                continue

            event = parse_alert(obj)

            if event is not None and START <= event["time"] <= END:
                events.append(event)

    pairs = correlate(events)

    print("RELEVANT_ALERTS=" + str(len(events)))
    print("MATCHED_PAIRS=" + str(len(pairs)))

    target = [
        (scan, ssh) for scan, ssh in pairs
        if {scan["id"], ssh["id"]} == EXPECTED_IDS
    ]

    if len(target) != 1:
        raise ValueError("EXPECTED_PAIR_NOT_UNIQUE")

    scan, ssh = target[0]

    links = [
        evidence_link(scan),
        evidence_link(ssh),
    ]

    key = "{}|{}|{}|{}".format(
        scan["agent"],
        scan["ip"],
        scan["id"],
        ssh["id"],
    )

    incident_id = (
        "DATN_AUTO_"
        + scan["time"].strftime("%Y%m%dT%H%M%SZ")
        + "_"
        + sha256(key.encode())[:16]
    )

    delta = (
        ssh["time"] - scan["time"]
    ).total_seconds()

    preview = {
        "schema_version": "datn-auto-correlation-preview-v2",
        "incident_id": incident_id,
        "agent_id": scan["agent"],
        "source_ip": scan["ip"],
        "delta_seconds": round(delta, 3),
        "correlation_type": "offline_replay",
        "live_automatic_correlation_proven": False,
        "evidence_links": links,
    }

    blob = json.dumps(
        preview,
        sort_keys=True,
        separators=(",", ":")
    ).encode()

    print("INCIDENT_ID_PREVIEW=" + incident_id)
    print("ALERT_DELTA_SECONDS=" + str(preview["delta_seconds"]))
    print("EVIDENCE_LINKS=" + str(len(links)) + "/2")
    print("PREVIEW_SHA256=" + sha256(blob))
    print("LIVE_AUTOMATIC_CORRELATION=NOT_ENABLED")
    print("REPLAY=PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    modes = parser.add_mutually_exclusive_group(required=True)

    modes.add_argument("--self-test", action="store_true")
    modes.add_argument("--replay", action="store_true")

    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
        else:
            replay()

    except Exception as exc:
        print("T39_12=CHECK_REQUIRED")
        print(
            "ERROR={}:{}".format(
                type(exc).__name__, exc
            )
        )
        raise SystemExit(3)

    print("T39_12=PASS")
