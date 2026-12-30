#!/usr/bin/env python3
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path

ARCHIVES = Path("/var/ossec/logs/archives/archives.json")
AGENT = "001"
EXPECTED_MARKER = "datn_w11_6e7614dc8324"
LIMIT = 512 * 1024 * 1024

RUN_KEY = re.compile(
    r"\\Software\\Microsoft\\Windows\\CurrentVersion"
    r"\\Run(?:Once)?\\[^\\]+$", re.I
)
ENCODED = re.compile(
    r"(?:^|\s)-(?:enc|encodedcommand)(?=\s|$)", re.I
)
MARKER = re.compile(r"DATN_W11_[0-9a-f]{12}", re.I)

def timestamp(value):
    try:
        dt = datetime.fromisoformat(
            str(value).strip().replace("Z", "+00:00")
        )
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None

def pid(value):
    try:
        s = str(value).strip().lower()
        return int(s, 16 if s.startswith("0x") else 10)
    except (ValueError, TypeError):
        return None

def basename(value):
    return str(value or "").replace("/", "\\").split("\\")[-1].lower()

def normalize(value):
    s = str(value or "").replace("/", "\\")
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s

def fields(event):
    win = (event.get("data") or {}).get("win") or {}
    return (
        str((win.get("system") or {}).get("eventID") or ""),
        win.get("eventdata") or {},
        win.get("system") or {}
    )

def ref(event):
    return str(
        event.get("id") or event.get("timestamp") or ""
    )[:90]

def valid(p, r, s):
    if not (p["agent"] == r["agent"] == s["agent"] == AGENT):
        return False
    if not p["guid"] or p["guid"] != r["guid"]:
        return False
    if p["pid"] is None or p["pid"] != r["pid"] or p["pid"] != s["pid"]:
        return False
    if p["image"] != "powershell.exe" or s["image"] != p["image"]:
        return False
    if p["rule"] not in ("92057", "100600"):
        return False
    if r["rule"] not in ("100601", "100602"):
        return False
    if not p["encoded"] or r["event_type"].lower() != "setvalue":
        return False
    if not RUN_KEY.search(normalize(r["target"])):
        return False
    if s["provider"].lower() != "microsoft-windows-security-auditing":
        return False

    delta = (r["time"] - p["time"]).total_seconds()

    return (
        0 <= delta <= 180
        and abs((s["time"] - p["time"]).total_seconds()) <= 5
    )

def self_test():
    t = datetime(2026, 11, 9, 4, 52, 32, tzinfo=timezone.utc)

    p = dict(
        agent=AGENT, guid="{test-guid}", pid=5536,
        time=t, image="powershell.exe",
        rule="92057", encoded=True
    )
    r = dict(
        agent=AGENT, guid="{test-guid}", pid=5536,
        time=t + timedelta(milliseconds=500),
        rule="100601", event_type="SetValue",
        target=r"HKCU\Software\Microsoft\Windows"
               r"\CurrentVersion\Run\DATN_W11_6e7614dc8324"
    )
    s = dict(
        agent=AGENT, pid=5536,
        time=t + timedelta(milliseconds=1),
        image="powershell.exe",
        provider="Microsoft-Windows-Security-Auditing"
    )

    cases = {
        "POSITIVE": (p, r, s, True),
        "DIFFERENT_GUID": (
            p, {**r, "guid": "{other}"}, s, False
        ),
        "DIFFERENT_AGENT": (
            p, {**r, "agent": "002"}, s, False
        ),
        "DIFFERENT_PID": (
            p, r, {**s, "pid": 9999}, False
        ),
        "REVERSED_ORDER": (
            p, {**r, "time": t-timedelta(seconds=1)}, s, False
        ),
        "OUTSIDE_WINDOW": (
            p, {**r, "time": t+timedelta(seconds=181)}, s, False
        ),
        "NOT_ENCODED": (
            {**p, "encoded": False}, r, s, False
        ),
        "NOT_RUN_KEY": (
            p, {**r, "target": r"HKCU\Software\Test"}, s, False
        ),
        "NOT_SETVALUE": (
            p, {**r, "event_type": "DeleteValue"}, s, False
        ),
        "WRONG_PROVIDER": (
            p, r, {**s, "provider": "Other"}, False
        )
    }

    passed = True

    for name, (a, b, c, expected) in cases.items():
        ok = valid(a, b, c) == expected
        print(f"TEST={name} PASS={ok}")
        passed = passed and ok

    print("SELF_TEST_PASS=", passed)
    return passed

def dry_run():
    if not ARCHIVES.is_file() or ARCHIVES.is_symlink():
        print("ABORT_ARCHIVES_UNAVAILABLE")
        return False

    processes = []
    registry = []
    security = []

    size = ARCHIVES.stat().st_size
    offset = max(0, size - LIMIT)

    with ARCHIVES.open("rb") as stream:
        stream.seek(offset)

        if offset:
            stream.readline()

        for raw in stream:
            try:
                event = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                continue

            if str((event.get("agent") or {}).get("id")) != AGENT:
                continue

            eid, d, system = fields(event)
            rule = str(
                (event.get("rule") or {}).get("id") or ""
            )

            if eid not in ("1", "13", "4688"):
                continue

            raw_time = (
                d.get("utcTime")
                if eid in ("1", "13")
                else system.get("systemTime")
            )
            t = timestamp(raw_time)

            if not t:
                continue

            if eid == "1" and rule in ("92057", "100600"):
                processes.append(dict(
                    agent=AGENT,
                    guid=str(d.get("processGuid") or "").lower(),
                    pid=pid(d.get("processId")),
                    time=t,
                    image=basename(d.get("image")),
                    rule=rule,
                    encoded=bool(ENCODED.search(
                        str(d.get("commandLine") or "")
                    )),
                    ref=ref(event)
                ))

            elif eid == "13" and rule in ("100601", "100602"):
                registry.append(dict(
                    agent=AGENT,
                    guid=str(d.get("processGuid") or "").lower(),
                    pid=pid(d.get("processId")),
                    time=t,
                    rule=rule,
                    event_type=str(d.get("eventType") or ""),
                    target=str(d.get("targetObject") or ""),
                    ref=ref(event)
                ))

            elif eid == "4688":
                security.append(dict(
                    agent=AGENT,
                    pid=pid(d.get("newProcessId")),
                    time=t,
                    image=basename(d.get("newProcessName")),
                    provider=str(system.get("providerName") or ""),
                    ref=ref(event)
                ))

    print("ARCHIVE_BYTES=", size)
    print("PARTIAL_SCAN=", offset > 0)
    print("PROCESS_CANDIDATES=", len(processes))
    print("REGISTRY_CANDIDATES=", len(registry))
    print("SECURITY_CANDIDATES=", len(security))

    process_by_guid = defaultdict(list)
    security_by_pid = defaultdict(list)

    for p in processes:
        if p["guid"]:
            process_by_guid[p["guid"]].append(p)

    for s in security:
        if s["pid"] is not None:
            security_by_pid[s["pid"]].append(s)

    seen = set()
    marker_found = False

    for r in registry:
        for p in process_by_guid.get(r["guid"], []):
            for s in security_by_pid.get(p["pid"], []):
                if not valid(p, r, s):
                    continue

                evidence_id = hashlib.sha256(
                    (
                        AGENT + "|" + p["guid"] + "|" +
                        p["ref"] + "|" + r["ref"] + "|" + s["ref"]
                    ).encode()
                ).hexdigest()

                if evidence_id in seen:
                    continue

                seen.add(evidence_id)

                marker_match = MARKER.search(r["target"])
                marker = (
                    marker_match.group(0)
                    if marker_match else "-"
                )

                if marker.lower() == EXPECTED_MARKER:
                    marker_found = True

                if len(seen) <= 10:
                    print("MATCH_EVIDENCE_ID=", evidence_id)
                    print("MATCH_MARKER=", marker)
                    print("MATCH_PROCESS_REF=", p["ref"])
                    print("MATCH_REGISTRY_REF=", r["ref"])
                    print("MATCH_SECURITY_REF=", s["ref"])
                    print(
                        "MATCH_GAP_MS=",
                        round(
                            (r["time"]-p["time"]).total_seconds()*1000
                        )
                    )

    print("CORRELATED_TRIPLETS=", len(seen))
    print("EXPECTED_MARKER_FOUND=", marker_found)
    print("RECORDS_WRITTEN=0")
    print("PRODUCTION_ALERTS_EMITTED=0")

    return marker_found

print("========== 1. SELF TEST ==========")

if not self_test():
    raise SystemExit("SELF_TEST_FAILED")

print("\n========== 2. REAL ARCHIVE DRY RUN ==========")

result = dry_run()

print("\n========== 3. RESULT ==========")
print("CANDIDATE1_REAL_DATA_PASS=", result)
print("RULES_CHANGED=NO")
print("SERVICES_RESTARTED=NO")
