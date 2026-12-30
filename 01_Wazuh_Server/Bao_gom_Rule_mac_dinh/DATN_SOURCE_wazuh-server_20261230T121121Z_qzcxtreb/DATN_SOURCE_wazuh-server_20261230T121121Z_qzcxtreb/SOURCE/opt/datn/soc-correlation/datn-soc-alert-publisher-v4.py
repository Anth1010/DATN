
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

INCIDENT_ROOT = Path("/var/ossec/datn-incidents/auto")
EVIDENCE_ROOT = Path("/var/ossec/datn-evidence")
LOG = Path("/var/ossec/logs/datn-multistage-correlation.jsonl")

INCIDENT_RE = re.compile(
    r"DATN_AUTO_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{16}"
)
CASE_RE = re.compile(
    r"KB13_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}"
)
SHA_RE = re.compile(r"[0-9a-f]{64}")

MAX_FILE = 1048576
MAX_INCIDENTS = 128
MAX_LIVE_AGE_SECONDS = 900

def abort(message):
    raise RuntimeError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def safe_read(path, maximum=MAX_FILE):
    if path.is_symlink():
        abort("SYMLINK_REJECTED")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)

    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > maximum
        ):
            abort("UNSAFE_FILE")

        raw = f.read(maximum + 1)
        after = os.fstat(f.fileno())

        if len(raw) > maximum:
            abort("FILE_SIZE_LIMIT")

        if (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or len(raw) != after.st_size
        ):
            abort("FILE_CHANGED_DURING_READ")

    return raw

def read_object(path):
    obj = json.loads(safe_read(path))

    if not isinstance(obj, dict):
        abort("JSON_OBJECT_REQUIRED")

    return obj

def parse_time(value):
    if not isinstance(value, str):
        abort("INVALID_TIMESTAMP")

    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        abort("TIMESTAMP_WITHOUT_TIMEZONE")

    return dt.astimezone(timezone.utc)

def valid_hash(value):
    return (
        isinstance(value, str)
        and SHA_RE.fullmatch(value) is not None
    )

def validate_incident(path, evidence_root):
    if not INCIDENT_RE.fullmatch(path.stem):
        abort("INVALID_INCIDENT_FILENAME")

    raw = safe_read(path)
    obj = json.loads(raw)

    if not isinstance(obj, dict):
        abort("INVALID_INCIDENT")

    incident_id = path.stem

    if obj.get("incident_id") != incident_id:
        abort("INCIDENT_ID_MISMATCH")

    if obj.get("schema_version") != "datn-soc-auto-v4":
        abort("UNSUPPORTED_SCHEMA")

    if obj.get("creation_mode") != "rule_based_live_correlator":
        abort("UNEXPECTED_CREATION_MODE")

    corr = obj.get("correlation")
    refs = obj.get("alerts")
    links = obj.get("evidence_links")

    if not isinstance(corr, dict):
        abort("INVALID_CORRELATION")

    if not isinstance(refs, list) or len(refs) != 2:
        abort("INVALID_ALERT_REFERENCES")

    if not isinstance(links, list) or len(links) != 2:
        abort("INVALID_EVIDENCE_LINKS")

    agent = str(corr.get("agent_id", ""))

    if agent != "002":
        abort("UNSUPPORTED_AGENT")

    source_ip = str(corr.get("source_ip", ""))

    try:
        ip = ipaddress.ip_address(source_ip)
    except ValueError:
        abort("INVALID_SOURCE_IP")

    if ip.version != 4:
        abort("IPV4_REQUIRED")

    if corr.get("method") != (
        "ordered_suricata_100201_then_ssh_100300"
    ):
        abort("INVALID_CORRELATION_METHOD")

    if corr.get("max_window_seconds") != 180:
        abort("INVALID_WINDOW")

    try:
        declared_delta = float(corr["delta_seconds"])
    except (KeyError, ValueError, TypeError):
        abort("INVALID_DECLARED_DELTA")

    if (
        not math.isfinite(declared_delta)
        or not 0 <= declared_delta <= 180
    ):
        abort("OUT_OF_RANGE_DELTA")

    stages = {}

    for ref, expected_rule in zip(
        refs, ("100201", "100300")
    ):
        if not isinstance(ref, dict):
            abort("INVALID_ALERT_REFERENCE")

        rule_id = str(ref.get("rule_id", ""))
        alert_id = str(ref.get("alert_id", ""))

        if rule_id != expected_rule:
            abort("INCORRECT_ALERT_ORDER")

        if not re.fullmatch(r"[0-9]+\.[0-9]+", alert_id):
            abort("INVALID_ALERT_ID")

        stages[rule_id] = {
            "id": alert_id,
            "time": parse_time(ref.get("timestamp")),
        }

    first = stages["100201"]["time"]
    second = stages["100300"]["time"]
    delta = (second - first).total_seconds()

    if (
        delta < 0
        or delta > 180
        or abs(delta - declared_delta) > 0.001
    ):
        abort("ATTACK_TIMELINE_MISMATCH")

    last = parse_time(obj.get("incident_last_alert_at_utc"))

    if abs((last - second).total_seconds()) > 0.001:
        abort("LAST_ALERT_TIMESTAMP_MISMATCH")

    observed = set()

    for link in links:
        if not isinstance(link, dict):
            abort("INVALID_EVIDENCE_LINK")

        rule_id = str(link.get("rule_id", ""))
        alert_id = str(link.get("alert_id", ""))
        case_id = str(link.get("case_id", ""))

        if rule_id not in stages or rule_id in observed:
            abort("DUPLICATE_OR_UNKNOWN_EVIDENCE_STAGE")

        if alert_id != stages[rule_id]["id"]:
            abort("EVIDENCE_ALERT_ID_MISMATCH")

        if str(link.get("agent_id")) != agent:
            abort("EVIDENCE_AGENT_MISMATCH")

        if not CASE_RE.fullmatch(case_id):
            abort("INVALID_CASE_ID")

        folder = evidence_root / case_id

        if folder.is_symlink() or not folder.is_dir():
            abort("INVALID_CASE_DIRECTORY")

        manifest_raw = safe_read(folder / "manifest.json")
        alert_raw = safe_read(folder / "alert.json")

        if not valid_hash(link.get("manifest_sha256")):
            abort("INVALID_MANIFEST_HASH")

        if not valid_hash(link.get("alert_sha256")):
            abort("INVALID_ALERT_HASH")

        if digest(manifest_raw) != link["manifest_sha256"]:
            abort("MANIFEST_SHA_MISMATCH")

        if digest(alert_raw) != link["alert_sha256"]:
            abort("ALERT_SHA_MISMATCH")

        manifest = json.loads(manifest_raw)
        alert = json.loads(alert_raw)

        if not isinstance(manifest, dict):
            abort("INVALID_MANIFEST")

        if not isinstance(alert, dict):
            abort("INVALID_ALERT")

        for key, expected in (
            ("case_id", case_id),
            ("alert_id", alert_id),
            ("rule_id", rule_id),
            ("agent_id", agent),
        ):
            if str(manifest.get(key)) != expected:
                abort("MANIFEST_IDENTITY_MISMATCH")

        algorithm = str(
            manifest.get("hash_algorithm", "")
        ).lower().replace("-", "")

        if algorithm != "sha256":
            abort("UNSUPPORTED_HASH_ALGORITHM")

        evidence = manifest.get("evidence")

        if not isinstance(evidence, dict):
            abort("INVALID_EVIDENCE_METADATA")

        if (
            evidence.get("filename") != "alert.json"
            or evidence.get("sha256") != digest(alert_raw)
            or evidence.get("size_bytes") != len(alert_raw)
        ):
            abort("MANIFEST_CONTENT_MISMATCH")

        rule = alert.get("rule")
        agent_info = alert.get("agent")
        data = alert.get("data")

        if not all(
            isinstance(value, dict)
            for value in (rule, agent_info, data)
        ):
            abort("INVALID_ALERT_STRUCTURE")

        event_ip = (
            data.get("src_ip")
            if rule_id == "100201"
            else data.get("srcip")
        )

        if (
            str(alert.get("id")) != alert_id
            or str(rule.get("id")) != rule_id
            or str(agent_info.get("id")) != agent
            or event_ip != source_ip
        ):
            abort("ALERT_IDENTITY_MISMATCH")

        alert_time = parse_time(alert.get("timestamp"))

        if abs(
            (alert_time - stages[rule_id]["time"]).total_seconds()
        ) > 0.001:
            abort("ALERT_TIMESTAMP_MISMATCH")

        verification = read_object(
            folder / "verification.json"
        )

        expected_verify = verification.get("expected_sha256")
        actual_verify = verification.get("actual_sha256")

        if (
            verification.get("result") != "PASS"
            or not valid_hash(expected_verify)
            or not valid_hash(actual_verify)
            or expected_verify != actual_verify
        ):
            abort("EVIDENCE_VERIFICATION_NOT_PASS")

        observed.add(rule_id)

    if observed != {"100201", "100300"}:
        abort("MISSING_EVIDENCE_STAGE")

    event = {
        "datn_soc_schema": "v1",
        "datn_soc_event": "CORRELATED",
        "datn_soc_record_type": "LIVE_CORRELATED",
        "datn_soc_incident_id": incident_id,
        "datn_soc_agent": agent,
        "datn_soc_source_ip": source_ip,
        "datn_soc_scan_rule": "100201",
        "datn_soc_ssh_rule": "100300",
        "datn_soc_delta_seconds": delta,
        "datn_soc_window_seconds": 180,
        "datn_soc_evidence_count": 2,
        "datn_soc_incident_sha256": digest(raw),
    }

    return event, last

def published_records(path):
    raw = safe_read(path)

    if raw and not raw.endswith(b"\n"):
        abort("INCOMPLETE_JSONL")

    records = {}

    for line in raw.splitlines():
        record = json.loads(line)

        if not isinstance(record, dict):
            abort("INVALID_JSONL_RECORD")

        incident_id = record.get("datn_soc_incident_id")
        content_hash = record.get("datn_soc_incident_sha256")

        if (
            not isinstance(incident_id, str)
            or not valid_hash(content_hash)
        ):
            abort("INVALID_PUBLISHED_IDENTITY")

        if incident_id in records:
            abort("DUPLICATE_PUBLISHED_INCIDENT")

        records[incident_id] = content_hash

    return records

def decide(event, last, published, now):
    incident_id = event["datn_soc_incident_id"]
    current_hash = event["datn_soc_incident_sha256"]

    if incident_id in published:
        if published[incident_id] != current_hash:
            abort("PUBLISHED_INCIDENT_HASH_CONFLICT")

        return "ALREADY_PUBLISHED"

    age = (now - last).total_seconds()

    if age < -60 or age > MAX_LIVE_AGE_SECONDS:
        return "NOT_ELIGIBLE_FOR_LIVE"

    return "READY_LIVE"

def expect_rejection(fn, reason):
    try:
        fn()
    except (RuntimeError, OSError, ValueError) as exc:
        return str(exc) == reason
    return False

def main():
    if socket.gethostname().split(".")[0] != "wazuh-server":
        abort("WRONG_MACHINE")

    if os.geteuid() != 0:
        abort("ROOT_REQUIRED")

    if sys.argv[1:] != ["--self-test"]:
        abort("ONLY_SELF_TEST_SUPPORTED")

    print("MODE=SELF_TEST_ONLY")

    for folder in (INCIDENT_ROOT, EVIDENCE_ROOT):
        if folder.is_symlink() or not folder.is_dir():
            abort("INVALID_PRODUCTION_DIRECTORY")

    published = published_records(LOG)

    print("PUBLISHED_INCIDENT_COUNT=" + str(len(published)))

    files = sorted(INCIDENT_ROOT.glob("DATN_AUTO_*.json"))

    if len(files) > MAX_INCIDENTS:
        abort("TOO_MANY_INCIDENT_FILES")

    print("INCIDENT_FILE_COUNT=" + str(len(files)))

    results = []
    now = datetime.now(timezone.utc)

    for path in files:
        event, last = validate_incident(
            path, EVIDENCE_ROOT
        )

        action = decide(event, last, published, now)
        results.append((event, last, action, path))

        print(
            "INCIDENT=" + event["datn_soc_incident_id"]
        )
        print("DECISION=" + action)

    counts = {
        name: sum(
            row[2] == name for row in results
        )
        for name in (
            "ALREADY_PUBLISHED",
            "READY_LIVE",
            "NOT_ELIGIBLE_FOR_LIVE",
        )
    }

    for name, count in counts.items():
        print(name + "=" + str(count))

    print("\n========== ISOLATED DECISION TESTS ==========")

    if not results:
        abort("NO_REFERENCE_INCIDENT_FOR_TEST")

    event, last, action, source = results[0]

    simulated_fresh = last + timedelta(seconds=120)
    simulated_old = last + timedelta(seconds=1200)

    fresh_ok = (
        decide(event, last, {}, simulated_fresh)
        == "READY_LIVE"
    )

    stale_ok = (
        decide(event, last, {}, simulated_old)
        == "NOT_ELIGIBLE_FOR_LIVE"
    )

    duplicate_ok = (
        decide(
            event, last,
            {event["datn_soc_incident_id"]:
             event["datn_soc_incident_sha256"]},
            simulated_fresh
        ) == "ALREADY_PUBLISHED"
    )

    conflict_ok = expect_rejection(
        lambda: decide(
            event, last,
            {event["datn_soc_incident_id"]: "0" * 64},
            simulated_fresh
        ),
        "PUBLISHED_INCIDENT_HASH_CONFLICT"
    )

    for name, value in (
        ("SIMULATED_FRESH", fresh_ok),
        ("STALE_INCIDENT_REJECTED", stale_ok),
        ("DUPLICATE_SUPPRESSED", duplicate_ok),
        ("HASH_CONFLICT_REJECTED", conflict_ok),
    ):
        print(name + "=" + ("PASS" if value else "FAIL"))

        if not value:
            abort("DECISION_SELF_TEST_FAILED")

    print("\n========== ISOLATED EVIDENCE TESTS ==========")

    with tempfile.TemporaryDirectory(
        prefix="datn-soc-v4-test-"
    ) as tmp:
        testroot = Path(tmp)
        incident_copy = testroot / source.name
        evidence_copy = testroot / "evidence"

        evidence_copy.mkdir()
        shutil.copyfile(source, incident_copy)

        source_obj = json.loads(source.read_bytes())

        for link in source_obj["evidence_links"]:
            case_id = link["case_id"]

            dst = evidence_copy / case_id
            dst.mkdir()

            for name in (
                "manifest.json",
                "alert.json",
                "verification.json",
            ):
                shutil.copyfile(
                    EVIDENCE_ROOT / case_id / name,
                    dst / name
                )

        copied_event, copied_last = validate_incident(
            incident_copy, evidence_copy
        )

        positive_ok = (
            copied_event == event
            and copied_last == last
        )

        print(
            "ISOLATED_POSITIVE=" +
            ("PASS" if positive_ok else "FAIL")
        )

        if not positive_ok:
            abort("ISOLATED_POSITIVE_FAILED")

        first_case = source_obj["evidence_links"][0]["case_id"]
        test_alert = evidence_copy / first_case / "alert.json"

        with test_alert.open("ab") as f:
            f.write(b" ")

        tamper_ok = expect_rejection(
            lambda: validate_incident(
                incident_copy, evidence_copy
            ),
            "ALERT_SHA_MISMATCH"
        )

        print(
            "TAMPERED_ALERT_REJECTED=" +
            ("PASS" if tamper_ok else "FAIL")
        )

        if not tamper_ok:
            abort("ALERT_TAMPER_TEST_FAILED")

        shutil.copyfile(
            EVIDENCE_ROOT / first_case / "alert.json",
            test_alert
        )

        test_manifest = (
            evidence_copy / first_case / "manifest.json"
        )

        with test_manifest.open("ab") as f:
            f.write(b" ")

        manifest_tamper_ok = expect_rejection(
            lambda: validate_incident(
                incident_copy, evidence_copy
            ),
            "MANIFEST_SHA_MISMATCH"
        )

        print(
            "TAMPERED_MANIFEST_REJECTED=" +
            ("PASS" if manifest_tamper_ok else "FAIL")
        )

        if not manifest_tamper_ok:
            abort("MANIFEST_TAMPER_TEST_FAILED")

    print("\n========== FINAL ==========")
    print("PUBLISHER_V4_SELF_TEST=PASS")
    print("MULTI_INCIDENT_SCANNER=PASS")
    print("PRODUCTION_PUBLISH_EXECUTED=NO")
    print("PRODUCTION_JSONL_MODIFIED=NO")
    print("INCIDENT_MODIFIED=NO")
    print("EVIDENCE_MODIFIED=NO")

if __name__ == "__main__":
    main()
