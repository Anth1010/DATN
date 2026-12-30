
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

INCIDENT_ROOT = Path("/var/ossec/datn-incidents/auto")
EVIDENCE_ROOT = Path("/var/ossec/datn-evidence")

def abort(reason):
    raise SystemExit("ABORT=" + reason)

def read_file(path, maximum=1048576):
    if path.is_symlink():
        abort("SYMLINK_REJECTED")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)

    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())

        if not stat.S_ISREG(st.st_mode) or st.st_size > maximum:
            abort("UNSAFE_FILE")

        raw = f.read(maximum + 1)

        if len(raw) > maximum:
            abort("FILE_SIZE_LIMIT")

        return raw

def digest(data):
    return hashlib.sha256(data).hexdigest()

def parse_utc(value):
    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        abort("NAIVE_TIMESTAMP")
    return dt.astimezone(timezone.utc)

def main():
    if socket.gethostname().split(".")[0] != "wazuh-server":
        abort("WRONG_MACHINE")

    if len(sys.argv) != 3:
        abort("USAGE_INCIDENT_ID_AND_EXPECTED_SHA256")

    incident_id, expected_sha = sys.argv[1:]

    if not re.fullmatch(
        r"DATN_AUTO_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{16}",
        incident_id
    ):
        abort("INVALID_INCIDENT_ID")

    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        abort("INVALID_EXPECTED_SHA")

    for folder in (INCIDENT_ROOT, EVIDENCE_ROOT):
        if folder.is_symlink() or not folder.is_dir():
            abort("INVALID_ROOT_DIRECTORY")

    path = INCIDENT_ROOT / (incident_id + ".json")
    raw = read_file(path)

    if digest(raw) != expected_sha:
        abort("INCIDENT_SHA_MISMATCH")

    incident = json.loads(raw)

    if not isinstance(incident, dict):
        abort("INVALID_INCIDENT_JSON")

    if incident.get("incident_id") != incident_id:
        abort("INCIDENT_ID_MISMATCH")

    if incident.get("schema_version") != "datn-soc-auto-v4":
        abort("UNSUPPORTED_SCHEMA")

    if incident.get("creation_mode") != "rule_based_live_correlator":
        abort("UNEXPECTED_CREATION_MODE")

    corr = incident.get("correlation")
    links = incident.get("evidence_links")
    alerts_ref = incident.get("alerts")

    if not isinstance(corr, dict):
        abort("INVALID_CORRELATION")

    if not isinstance(links, list) or len(links) != 2:
        abort("INVALID_EVIDENCE_LINKS")

    if not isinstance(alerts_ref, list) or len(alerts_ref) != 2:
        abort("INVALID_INCIDENT_ALERTS")

    agent = str(corr.get("agent_id", ""))
    source_ip = str(corr.get("source_ip", ""))

    if agent != "002":
        abort("UNEXPECTED_AGENT")

    try:
        if ipaddress.ip_address(source_ip).version != 4:
            abort("NOT_IPV4")
    except ValueError:
        abort("INVALID_SOURCE_IP")

    if corr.get("method") != "ordered_suricata_100201_then_ssh_100300":
        abort("INVALID_CORRELATION_METHOD")

    if corr.get("max_window_seconds") != 180:
        abort("INVALID_WINDOW")

    expected_rules = {"100201", "100300"}
    actual_rules = {}
    observed_ids = set()

    for link in links:
        if not isinstance(link, dict):
            abort("INVALID_LINK_STRUCTURE")

        aid = str(link.get("alert_id", ""))
        rid = str(link.get("rule_id", ""))
        case_id = str(link.get("case_id", ""))

        if rid not in expected_rules or rid in actual_rules:
            abort("DUPLICATE_OR_UNEXPECTED_RULE")

        if aid in observed_ids or str(link.get("agent_id")) != agent:
            abort("INVALID_LINK_IDENTITY")

        if not re.fullmatch(
            r"KB13_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}",
            case_id
        ):
            abort("INVALID_CASE_ID")

        folder = EVIDENCE_ROOT / case_id

        if folder.is_symlink() or not folder.is_dir():
            abort("INVALID_CASE_DIRECTORY")

        manifest_raw = read_file(folder / "manifest.json")
        alert_raw = read_file(folder / "alert.json")

        if digest(manifest_raw) != link.get("manifest_sha256"):
            abort("MANIFEST_SHA_MISMATCH")

        if digest(alert_raw) != link.get("alert_sha256"):
            abort("ALERT_SHA_MISMATCH")

        manifest = json.loads(manifest_raw)
        alert = json.loads(alert_raw)

        if not isinstance(manifest, dict) or not isinstance(alert, dict):
            abort("INVALID_EVIDENCE_JSON")

        if (
            str(manifest.get("case_id")) != case_id
            or str(manifest.get("alert_id")) != aid
            or str(manifest.get("rule_id")) != rid
            or str(manifest.get("agent_id")) != agent
        ):
            abort("MANIFEST_IDENTITY_MISMATCH")

        evidence = manifest.get("evidence")

        if not isinstance(evidence, dict):
            abort("INVALID_MANIFEST_EVIDENCE")

        if (
            evidence.get("filename") != "alert.json"
            or evidence.get("sha256") != digest(alert_raw)
            or evidence.get("size_bytes") != len(alert_raw)
        ):
            abort("EVIDENCE_CONTENT_MISMATCH")

        data = alert.get("data", {})
        if not isinstance(data, dict):
            abort("INVALID_ALERT_DATA")

        alert_ip = data.get("srcip") or data.get("src_ip")

        if (
            str(alert.get("id")) != aid
            or str(alert.get("rule", {}).get("id")) != rid
            or str(alert.get("agent", {}).get("id")) != agent
            or alert_ip != source_ip
        ):
            abort("ALERT_CONTENT_IDENTITY_MISMATCH")

        actual_rules[rid] = parse_utc(alert["timestamp"])
        observed_ids.add(aid)

    if set(actual_rules) != expected_rules:
        abort("MISSING_ATTACK_STAGE")

    references = json.dumps(alerts_ref, ensure_ascii=False)

    if not all(aid in references for aid in observed_ids):
        abort("INCIDENT_ALERT_REFERENCE_MISMATCH")

    delta = (
        actual_rules["100300"] - actual_rules["100201"]
    ).total_seconds()

    if not (
        0 <= delta <= 180
        and abs(delta - float(corr.get("delta_seconds", -1))) < 0.001
    ):
        abort("CORRELATION_DELTA_MISMATCH")

    last = parse_utc(incident["incident_last_alert_at_utc"])

    if abs(
        (last - actual_rules["100300"]).total_seconds()
    ) > 0.001:
        abort("LAST_ALERT_TIMESTAMP_MISMATCH")

    event = {
        "datn_soc_schema": "v1",
        "datn_soc_event": "CORRELATED",
        "datn_soc_record_type": "HISTORICAL_BACKFILL",
        "datn_soc_incident_id": incident_id,
        "datn_soc_agent": agent,
        "datn_soc_source_ip": source_ip,
        "datn_soc_scan_rule": "100201",
        "datn_soc_ssh_rule": "100300",
        "datn_soc_delta_seconds": delta,
        "datn_soc_window_seconds": 180,
        "datn_soc_evidence_count": 2,
        "datn_soc_incident_sha256": expected_sha,
    }

    payload = json.dumps(
        event, separators=(",", ":"), ensure_ascii=False
    )

    print("MODE=DRY_RUN_ONLY")
    print("INCIDENT_INTEGRITY=PASS")
    print("MANIFESTS_VERIFIED=2")
    print("ALERT_FILES_VERIFIED=2")
    print("CORRELATION_VERIFIED=PASS")
    print("JSON_SINGLE_LINE=" + str("\n" not in payload))
    print("PAYLOAD_BYTES=" + str(len(payload.encode())))
    print("VALIDATED_RECORD=YES")
    print("EVENT_PREVIEW=" + payload)
    print("PRODUCTION_ALERT_EMITTED=NO")
    print("EVIDENCE_MODIFIED=NO")

if __name__ == "__main__":
    main()
