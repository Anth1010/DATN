#!/usr/bin/python3 -I
"""DATN SOC correlator - offline read-only replay version 1."""

import argparse
import gzip
import hashlib
import ipaddress
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

ARCHIVE = Path(
    "/var/ossec/logs/alerts/2026/Nov/ossec-alerts-22.json.gz"
)
BASE = Path("/var/ossec/datn-evidence")

START = datetime.fromisoformat("2026-11-22T03:58:00+00:00")
END = datetime.fromisoformat("2026-11-22T04:06:00+00:00")

CASES = {
    "1795320050.25301485": (
        "SURICATA",
        "100201",
        "KB13_20261122T040050Z_df936609",
        "e5a1f5d5c0ddc307ab7121b57186adb5ead7d0d4bf06cc5f894fb1e49d4d4037",
        "2217355dad30e384dbe4fb7efc55c4ee195bacfb98339c83ae4b81fca042c50d"
    ),
    "1795320149.25527001": (
        "SSH",
        "100300",
        "KB13_20261122T040229Z_4e2ca72e",
        "237d0091124ded0dcb59643e1c34740e71005043a3a2af781f31c87a4c205656",
        "c5cdc4696059c46046f98389e41835c95a0f0abb58b384208022802e955b7842"
    ),
}

def safe_json(path, expected_sha):
    if path.is_symlink() or not path.is_file():
        raise ValueError("UNSAFE_OR_MISSING_FILE: " + str(path))

    raw = path.read_bytes()

    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("HASH_MISMATCH: " + str(path))

    return json.loads(raw), len(raw)

def event_from_alert(obj):
    try:
        rule = str(obj["rule"]["id"])
        agent = str(obj["agent"]["id"])
        aid = str(obj["id"])

        data = obj.get("data") or {}
        ip_raw = (
            data.get("srcip")
            or data.get("src_ip")
            or obj.get("srcip")
        )

        ip = str(ipaddress.ip_address(ip_raw))

        when = datetime.fromisoformat(
            obj["timestamp"]
        ).astimezone(timezone.utc)

    except (KeyError, ValueError, TypeError, AttributeError):
        return None

    if rule not in ("100201", "100300") or agent != "002":
        return None

    if not START <= when <= END:
        return None

    return {
        "id": aid,
        "rule": rule,
        "agent": agent,
        "ip": ip,
        "time": when,
        "original": obj
    }

def eligible(scan, ssh):
    delta = (ssh["time"] - scan["time"]).total_seconds()

    return (
        scan["rule"] == "100201"
        and ssh["rule"] == "100300"
        and scan["ip"] == ssh["ip"]
        and scan["agent"] == ssh["agent"]
        and scan["id"] != ssh["id"]
        and 0 <= delta <= 180
    )

def run_replay():
    print("MODE=ISOLATED_OFFLINE_REPLAY")

    if ARCHIVE.is_symlink() or not ARCHIVE.is_file():
        raise ValueError("ARCHIVE_MISSING_OR_UNSAFE")

    events = []
    seen = set()

    with gzip.open(
        ARCHIVE,
        "rt",
        encoding="utf-8",
        errors="replace"
    ) as stream:
        for line in stream:
            if '"100201"' not in line and '"100300"' not in line:
                continue

            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue

            item = event_from_alert(parsed)

            if item and item["id"] not in seen:
                seen.add(item["id"])
                events.append(item)

    events.sort(key=lambda x: (x["time"], x["id"]))

    scans = [
        e for e in events if e["rule"] == "100201"
    ]

    sshs = [
        e for e in events if e["rule"] == "100300"
    ]

    used_scans = set()
    pairs = []

    for ssh in sshs:
        choices = [
            s for s in scans
            if s["id"] not in used_scans
            and eligible(s, ssh)
        ]

        if choices:
            scan = max(
                choices,
                key=lambda e: (e["time"], e["id"])
            )
            used_scans.add(scan["id"])
            pairs.append((scan, ssh))

    print("RELEVANT_ALERTS=" + str(len(events)))
    print("MATCHED_PAIRS=" + str(len(pairs)))

    expected = set(CASES)

    pair = next(
        (
            (a, b) for a, b in pairs
            if {a["id"], b["id"]} == expected
        ),
        None
    )

    if pair is None:
        raise ValueError("EXPECTED_PAIR_NOT_FOUND")

    scan, ssh = pair

    print("PAIR_MATCH=PASS")
    print("SOURCE_IP=" + scan["ip"])
    print("AGENT_ID=" + scan["agent"])

    delta = (
        ssh["time"] - scan["time"]
    ).total_seconds()

    print("DELTA_SECONDS={:.3f}".format(delta))

    links = []

    for evt in pair:
        label, rule, case_id, alert_sha, manifest_sha = (
            CASES[evt["id"]]
        )

        directory = BASE / case_id

        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("UNSAFE_CASE_DIRECTORY: " + case_id)

        evidence, size = safe_json(
            directory / "alert.json",
            alert_sha
        )

        manifest, _ = safe_json(
            directory / "manifest.json",
            manifest_sha
        )

        ev = manifest.get("evidence") or {}

        good = (
            evidence == evt["original"]
            and str(evidence.get("id")) == evt["id"]
            and str(manifest.get("alert_id")) == evt["id"]
            and str(manifest.get("rule_id")) == rule
            and str(manifest.get("agent_id")) == evt["agent"]
            and manifest.get("case_id") == case_id
            and ev.get("filename") == "alert.json"
            and ev.get("sha256") == alert_sha
            and int(ev.get("size_bytes", -1)) == size
        )

        print(
            "{}_ORIGIN_AND_MANIFEST={}".format(
                label, "PASS" if good else "FAIL"
            )
        )

        if not good:
            raise ValueError("EVIDENCE_LINK_MISMATCH: " + label)

        links.append({
            "rule_id": rule,
            "alert_id": evt["id"],
            "case_id": case_id,
            "alert_sha256": alert_sha,
            "manifest_sha256": manifest_sha
        })

    negatives = {
        "WRONG_IP": not eligible(
            scan, dict(ssh, ip="198.51.100.200")
        ),
        "WRONG_AGENT": not eligible(
            scan, dict(ssh, agent="999")
        ),
        "OUTSIDE_WINDOW": not eligible(
            scan,
            dict(
                ssh,
                time=scan["time"] + timedelta(seconds=181)
            )
        ),
        "REVERSED_ORDER": not eligible(
            scan,
            dict(
                ssh,
                time=scan["time"] - timedelta(seconds=1)
            )
        ),
    }

    for name, passed in negatives.items():
        print("REJECT_{}={}".format(name, passed))

    if not all(negatives.values()):
        raise ValueError("NEGATIVE_TEST_FAILED")

    candidate = {
        "schema_version": "datn-correlation-preview-v1",
        "correlation_type": "offline_replay",
        "live_automatic_correlation_proven": False,
        "agent_id": scan["agent"],
        "source_ip": scan["ip"],
        "alert_delta_seconds": round(delta, 3),
        "evidence_links": links
    }

    encoded = json.dumps(
        candidate,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    digest = hashlib.sha256(encoded).hexdigest()

    print("CANDIDATE_SHA256=" + digest)
    print("EVIDENCE_LINKS=2/2")
    print("LIVE_AUTOMATIC_CORRELATION=NOT_ENABLED")
    print("FILES_WRITTEN=NO")
    print("T39_11=PASS")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--replay",
        action="store_true",
        required=True
    )
    parser.parse_args()

    try:
        run_replay()
    except Exception as error:
        print("T39_11=CHECK_REQUIRED")
        print(
            "ERROR={}:{}".format(
                type(error).__name__,
                error
            )
        )
        raise SystemExit(3)
