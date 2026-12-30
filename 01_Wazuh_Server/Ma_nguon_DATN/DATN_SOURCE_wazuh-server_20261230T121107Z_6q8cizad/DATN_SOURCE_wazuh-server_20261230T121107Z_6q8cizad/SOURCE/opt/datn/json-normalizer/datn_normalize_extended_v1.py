import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, deque
from jsonschema import Draft202012Validator, FormatChecker

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(
        value, sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False, allow_nan=False
    ).encode("utf-8")

def utc(value):
    if value is None:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("TIMEZONE_MISSING")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

def strict_load(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def invalid(value):
        raise ValueError("INVALID_JSON_CONSTANT")

    return json.loads(
        raw, object_pairs_hook=pairs,
        parse_constant=invalid
    )

def count(value):
    return len(value) if isinstance(value, list) else None

def collect_extended():

    rows = []
    rejected = []
    observed = utc(datetime.now(timezone.utc).isoformat())

    def reject(path, exc):
        rejected.append({
            "source_path": str(path),
            "error_type": type(exc).__name__
        })

    def documents(paths, limit=20):
        paths = [
            p for p in paths
            if p.is_file() and not p.is_symlink()
        ]

        paths.sort(
            key=lambda p: p.stat().st_mtime_ns,
            reverse=True
        )

        for path in paths[:limit]:
            try:
                raw = path.read_bytes()
                doc = strict_load(raw)

                if not isinstance(doc, dict):
                    raise ValueError("INVALID_DOCUMENT")

                yield doc, {
                    "path": str(path),
                    "sha256": sha(raw),
                    "hash_scope": "FILE_BYTES",
                    "selector": None
                }
            except Exception as exc:
                reject(path, exc)

    def jsonlines(path, limit=30):
        if not path.is_file() or path.is_symlink():
            return

        selected = deque(maxlen=limit)

        with path.open("rb") as f:
            end = f.seek(0, 2)
            start = max(0, end - 8 * 1024 * 1024)

            if start:
                f.seek(start - 1)
                if f.read(1) != b"\n":
                    f.readline()
            else:
                f.seek(0)

            while f.tell() < end:
                offset = f.tell()
                raw = f.readline(end - offset)

                if not raw.endswith(b"\n"):
                    break

                raw = raw.rstrip(b"\r\n")

                if raw.strip():
                    selected.append((offset, raw))

        for offset, raw in selected:
            try:
                doc = strict_load(raw)

                if not isinstance(doc, dict):
                    raise ValueError("INVALID_JSONL_RECORD")

                yield doc, {
                    "path": str(path),
                    "sha256": sha(raw),
                    "hash_scope": "JSONL_LINE_BYTES",
                    "selector": "byte_offset:" + str(offset)
                }
            except Exception as exc:
                reject(path, exc)

    def pick(doc, *keys):
        return {key: doc.get(key) for key in keys}

    def emit(component, event_type, d, src,
             timestamp, details,
             status="RECORDED", agent_id=None):

        try:
            record = {
                "schema_version": "1.1",
                "record_id": sha(canonical([
                    component, event_type, src
                ])),
                "timestamp_utc": utc(timestamp),
                "observed_at_utc": observed,
                "component": component,
                "event_type": event_type,
                "case_id": d.get("case_id"),
                "alert_id": d.get("alert_id"),
                "rule_id": d.get("rule_id"),
                "agent_id": (
                    agent_id if agent_id is not None
                    else d.get("agent_id")
                ),
                "status": status,
                "reason_code": None,
                "source": src,
                "details": details
            }

            rows.append(record)

        except Exception as exc:
            reject(src["path"], exc)

    # 1. Evidence Collector
    root = Path("/var/ossec/datn-evidence")

    for d, src in documents(root.glob("*/manifest.json")):
        e = d.get("evidence", {})

        emit(
            "evidence_collector", "evidence.collection",
            d, src, d.get("collected_at_utc"),
            {
                "collector_source": d.get("source"),
                "hash_algorithm": d.get("hash_algorithm"),
                "evidence_file": e.get("filename"),
                "evidence_sha256": e.get("sha256"),
                "evidence_size_bytes": e.get("size_bytes")
            }
        )

    # 2. SYN AI Worker
    root = Path("/var/lib/datn-syn-ai-incident/reports")

    for d, src in documents(root.glob("*/ai_report.json")):
        details = pick(
            d, "model", "generation_mode",
            "evidence_sha256",
            "evidence_manifest_sha256",
            "evidence_alert_id",
            "manual_review_required",
            "ai_executed_active_response"
        )

        details["native_schema"] = d.get("schema")
        details["source_alert_id"] = d.get(
            "source_resolution", {}
        ).get("source_alert_id")

        emit(
            "syn_ai", "syn.ai.report",
            d, src, d.get("generation_finished_at_utc"),
            details
        )

    # 3. SYN Email Receipt
    for d, src in documents(root.glob("*/email_receipt.json")):
        emit(
            "syn_ai", "syn.email.receipt",
            d, src, d.get("accepted_at_utc"),
            {
                "native_status": d.get("status"),
                "email_anchor_sha256": d.get(
                    "email_anchor_sha256"
                ),
                "mailbox_delivery_verified": d.get(
                    "mailbox_delivery_verified"
                )
            }
        )

    # 4. AI Health
    root = Path("/var/lib/datn-ai-health/reports")

    for d, src in documents(root.glob("soc_health_*.json"), 40):
        if "advisory" not in d:
            continue

        emit(
            "ai_health", "ai_health.report",
            d, src, d.get("generated_utc"),
            {
                "native_schema": d.get("schema"),
                "model": d.get("model"),
                "risk_level": d["advisory"].get("risk_level"),
                "source_data_sha256": d.get("source_data_sha256"),
                "window_start_utc": d.get("source_window_start_utc"),
                "window_end_utc": d.get("source_window_end_utc"),
                "manual_review_required_before_email": d.get(
                    "manual_review_required_before_email"
                )
            }
        )

    # 5. Windows Correlation
    path = Path(
        "/var/log/datn-w11-correlation/correlation.jsonl"
    )

    for d, src in jsonlines(path):
        emit(
            "windows_correlation", "windows.correlation",
            d, src, None,
            {
                "native_event": d.get("datn_w11_event"),
                "native_schema": d.get("datn_w11_schema"),
                "evidence_id": d.get("datn_w11_evidence_id"),
                "gap_ms": d.get("datn_w11_gap_ms"),
                "process_ref": d.get("datn_w11_process_ref"),
                "registry_ref": d.get("datn_w11_registry_ref"),
                "security_ref": d.get("datn_w11_security_ref"),
                "sources": d.get("datn_w11_sources"),
                "source_binding": d.get(
                    "datn_w11_source_binding", "LEGACY_UNBOUND"
                ),
                "process_line_sha256": d.get(
                    "datn_w11_process_line_sha256"
                ),
                "registry_line_sha256": d.get(
                    "datn_w11_registry_line_sha256"
                ),
                "security_line_sha256": d.get(
                    "datn_w11_security_line_sha256"
                )
            },
            agent_id=d.get("datn_w11_agent")
        )

    # 6. Windows Malware Report
    root = Path("/var/lib/datn-windows-malware")

    for d, src in documents(
        root.glob("reports/*/report.json")
    ):
        m = d.get("metrics", {})

        details = pick(
            d, "batch_id",
            "source_manifest_sha256",
            "source_audit_record_hash",
            "source_new_actionable_alerts"
        )

        details.update({
            "native_schema": d.get("schema"),
            "yara_events": count(d.get("yara_events")),
            "clamav_scans": count(d.get("clamav_scans")),
            "defender_cases": count(d.get("defender_cases")),
            "yara_matches": m.get("yara_matches"),
            "clamav_detected": m.get("clamav_detected"),
            "defender_quarantined": m.get("defender_quarantined"),
            "single_malware_incident_proven": m.get(
                "single_malware_incident_proven"
            )
        })

        emit(
            "windows_malware", "windows.malware.report",
            d, src, d.get("generated_utc"),
            details
        )

    # 7. Windows Malware Email
    for d, src in jsonlines(
        root / "soc-mail/delivery-audit.jsonl"
    ):
        emit(
            "windows_malware", "windows.malware.email",
            d, src, d.get("timestamp_utc"),
            {
                "batch_id": d.get("batch_id"),
                "native_status": d.get("status"),
                "smtp_result": d.get("smtp_result"),
                "report_manifest_sha256": d.get(
                    "report_manifest_sha256"
                )
            }
        )

    # 8. Backup Integrity
    path = Path(
        "/var/log/datn-backup-integrity/"
        "verification-history.jsonl"
    )

    for d, src in jsonlines(path):
        native = d.get("result")

        status = (
            native if native in ("PASS", "FAIL", "ERROR")
            else "RECORDED"
        )

        details = pick(
            d, "total_files", "verified", "failed",
            "legacy_without_audit", "verifier_exit_code"
        )

        details.update({
            "native_result": native,
            "native_component": d.get("component"),
            "reason_text": d.get("reason"),
            "failure_count": count(d.get("failures"))
        })

        emit(
            "backup_integrity", "backup.verification",
            d, src, d.get("verified_at_utc"),
            details, status=status
        )

    # 9. SOC Correlation Pending
    path = Path(
        "/var/lib/datn-soc-correlation/v5-pending-state.json"
    )

    for d, src in documents([path]):
        emit(
            "soc_correlation", "soc.correlation.pending",
            d, src, None,
            {
                "native_schema": d.get("schema"),
                "pending_count": count(d.get("events")),
                "events_sha256": d.get("events_sha256")
            }
        )

    return rows, rejected


def main():
    stage = Path(__file__).parent
    schema = stage / "datn-event-v1.1.schema.json"
    sample = stage / "normalized-sample.jsonl"

    print("========== 1. PRECHECK ==========")

    assert sha(schema.read_bytes()) == (
        "2b3660414bcd15a18ce38e3480458fe2"
        "f7d187f9573cbee1d41241ea39db9a29"
    )

    assert sha(sample.read_bytes()) == (
        "7f606d7dd8fd7e89055e36c137e972964"
        "4d28de14febca90729a7dc01e25a8d1"
    )

    validator = Draft202012Validator(
        strict_load(schema.read_bytes()),
        format_checker=FormatChecker()
    )

    print("SCHEMA_INTEGRITY=PASS")
    print("BASELINE_INTEGRITY=PASS")

    print("\n========== 2. LEGACY RECORDS ==========")

    baseline = [
        strict_load(line)
        for line in sample.read_bytes().splitlines()
        if line.strip()
    ]

    for row in baseline:
        row["schema_version"] = "1.1"
        validator.validate(row)

    assert len(baseline) == 102

    print("LEGACY_VALID_RECORDS=" + str(len(baseline)))

    print("\n========== 3. EXTENDED RECORDS ==========")

    rows, rejected = collect_extended()
    valid = []

    for row in rows:
        errors = list(validator.iter_errors(row))

        if errors:
            rejected.append({
                "source_path": row["source"]["path"],
                "event_type": row["event_type"],
                "error_type": "SCHEMA_VALIDATION_FAILED"
            })
        else:
            valid.append(row)

    counts = Counter(row["event_type"] for row in valid)

    for name, amount in sorted(counts.items()):
        print(f"{name}={amount}")

    print("\n========== 4. SAVE RESULTS ==========")

    all_rows = baseline + valid
    ids = [row["record_id"] for row in all_rows]

    assert len(ids) == len(set(ids)), "DUPLICATE_RECORD_ID"

    output = stage / "normalized-sample-v1.1.jsonl"
    reject_path = stage / "normalized-rejected-v1.1.jsonl"

    with output.open("x", encoding="utf-8") as f:
        for row in all_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    with reject_path.open("x", encoding="utf-8") as f:
        for row in rejected:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print("NEW_VALID_RECORDS=" + str(len(valid)))
    print("TOTAL_VALID_RECORDS=" + str(len(all_rows)))
    print("REJECTED_RECORDS=" + str(len(rejected)))
    print("NEW_PROFILES_COVERED=" + str(len(counts)) + "/9")
    print("OUTPUT=" + str(output))
    print("OUTPUT_SHA256=" + sha(output.read_bytes()))
    print("REJECT_FILE=" + str(reject_path))

    print("\n========== 5. SAFETY ==========")

    print("PRODUCTION_MODIFIED=NO")
    print("EMAIL_SENT=NO")
    print("AI_REQUEST_SENT=NO")
    print("SERVICES_RESTARTED=NO")

    if len(counts) == 9 and not rejected:
        print("P02_EXTENDED_NORMALIZATION=PASS")
    else:
        print("P02_EXTENDED_NORMALIZATION=REVIEW")

if __name__ == "__main__":
    main()
