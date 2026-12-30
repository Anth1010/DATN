import os
import stat
import re
from pathlib import Path
from datetime import datetime

ROOT = Path("/var/lib/datn-syn-ai-incident/behavior-decisions")
MAX_RECORDS = 256
MAX_BYTES = 1024 * 1024

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def read_decision(path):
    fd = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())

        require(
            stat.S_ISREG(s.st_mode)
            and s.st_uid == 0
            and s.st_nlink == 1
            and stat.S_IMODE(s.st_mode) == 0o600,
            "UNSAFE_DECISION_FILE"
        )

        raw = f.read(MAX_BYTES + 1)
        after = os.fstat(f.fileno())
        current = path.lstat()

        require(
            len(raw) == s.st_size
            and len(raw) <= MAX_BYTES
            and s.st_mtime_ns == after.st_mtime_ns
            and s.st_ctime_ns == after.st_ctime_ns
            and s.st_ino == current.st_ino
            and s.st_dev == current.st_dev,
            "DECISION_FILE_CHANGED"
        )

    return raw

def normalized_refs(items, utc):
    return [{
        "alert_id": r["alert_id"],
        "agent_id": r["agent_id"],
        "rule_id": r["rule_id"],
        "timestamp_utc": utc(r["timestamp_utc"])
    } for r in items]

def collect_behavior(build, strict_load, sha, utc, now, root=ROOT):
    st = root.lstat()

    require(
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == 0
        and stat.S_IMODE(st.st_mode) == 0o700,
        "UNSAFE_DECISION_DIRECTORY"
    )

    rows = []
    rejected = []

    for path in sorted(root.glob("*.json"))[-MAX_RECORDS:]:
        try:
            raw = read_decision(path)
            d = strict_load(raw)
            b = d["behavior"]
            binding = d["binding"]
            hm = binding["hmac"]

            case = binding["case_id"]

            require(
                re.fullmatch(r"KB13_[A-Za-z0-9_]+", case)
                and path.stem == case,
                "CASE_ID_MISMATCH"
            )

            require(
                d["schema"] == "DATN_SYN_BEHAVIOR_DECISION_V1"
                and b["schema"] == "DATN_SYN_BEHAVIOR_GATE_V1",
                "UNSUPPORTED_DECISION_SCHEMA"
            )

            source = {
                "path": str(path),
                "sha256": sha(raw),
                "hash_scope": "FILE_BYTES",
                "selector": None
            }

            details = {
                "native_schema": d["schema"],
                "source_ip": b["source_ip"],
                "current_alert_id": b["current_alert_id"],
                "evidence_alert_id": binding["evidence_alert_id"],
                "source_alert_id": d["source_alert_id"],
                "source_line_sha256": d["source_line_sha256"],
                "evidence_sha256": binding["evidence_sha256"],
                "manifest_sha256": binding["manifest_sha256"],
                "verification_sha256": binding["verification_sha256"],
                "current_source_verified": d["current_source_verified"],
                "window_seconds": b["window_seconds"],
                "window_start_utc": utc(b["window_start_utc"]),
                "window_end_utc": utc(b["window_end_utc"]),
                "history_complete": b["history_complete"],
                "previous_syn_count": b["previous_syn_count"],
                "previous_ssh_count": b["previous_ssh_count"],
                "history_issue_count": len(d["history_issues"]),
                "hmac_policy": hm["policy"],
                "hmac_status": hm["status"],
                "hmac_result": hm["result"],
                "hmac_manifest_sha256": hm.get("manifest_sha256"),
                "syn_references": normalized_refs(b["syn_references"], utc),
                "ssh_references": normalized_refs(b["ssh_references"], utc),
                "context_references": [{
                    k: r[k] for k in (
                        "alert_id", "line_sha256", "path", "selector"
                    )
                } for r in d["context_references"]]
            }

            row = build(
                "syn_ai", "syn.behavior.decision",
                source, b["decision"], details, now(),
                case_id=case,
                alert_id=d["source_alert_id"],
                rule_id="100201",
                timestamp_utc=d["observed_at_utc"],
                reason_code=b["reason_code"]
            )

            row["schema_version"] = "1.3"
            rows.append(row)

        except Exception as exc:
            rejected.append({
                "source_path": str(path),
                "selector": None,
                "event_type": "syn.behavior.decision",
                "error_type": type(exc).__name__
            })

    return rows, rejected

def behavior_semantic_check(row):
    if row["event_type"] != "syn.behavior.decision":
        return

    d = row["details"]
    status = row["status"]

    require(
        row["case_id"] and row["timestamp_utc"]
        and row["reason_code"],
        "MISSING_DECISION_IDENTITY"
    )

    require(
        row["alert_id"] == d["source_alert_id"]
        and d["current_alert_id"] in (
            d["source_alert_id"], d["evidence_alert_id"]
        ),
        "ALERT_IDENTITY_MISMATCH"
    )

    if d["hmac_result"] == "PASS":
        require(
            d["hmac_status"] == "MATCH"
            and d["manifest_sha256"] == d["hmac_manifest_sha256"],
            "FALSE_HMAC_PASS"
        )

    if status in ("SUPPRESS", "ESCALATE"):
        require(
            d["current_source_verified"] is True
            and d["source_ip"] is not None,
            "SOURCE_NOT_VERIFIED"
        )

        if d["hmac_policy"] == "REQUIRED_NEW":
            require(d["hmac_result"] == "PASS", "HMAC_REQUIRED")
        else:
            require(
                d["hmac_result"] == "PASS"
                or (
                    d["hmac_status"] == "LEGACY_NOT_REQUIRED"
                    and d["hmac_result"] in (None, "NOT_REQUIRED")
                ),
                "INVALID_LEGACY_HMAC"
            )

    start = datetime.fromisoformat(d["window_start_utc"])
    end = datetime.fromisoformat(d["window_end_utc"])

    require(
        (end - start).total_seconds() == 600,
        "INVALID_HISTORY_WINDOW"
    )

    syn = d["previous_syn_count"]
    ssh = d["previous_ssh_count"]

    sr = d["syn_references"]
    hr = d["ssh_references"]

    require(
        len(sr) <= syn and len(hr) <= ssh,
        "REFERENCE_COUNT_MISMATCH"
    )

    refs = sr + hr
    ids = [r["alert_id"] for r in refs]

    require(
        len(ids) == len(set(ids)),
        "DUPLICATE_REFERENCE"
    )

    for r in refs:
        ts = datetime.fromisoformat(r["timestamp_utc"])

        require(
            start <= ts < end
            and r["alert_id"] not in (
                d["source_alert_id"],
                d["evidence_alert_id"]
            ),
            "INVALID_PRIOR_REFERENCE"
        )

    if status in ("SUPPRESS", "ESCALATE"):
        ctx = [r["alert_id"] for r in d["context_references"]]

        require(
            len(ctx) == len(set(ctx)) and set(ctx) == set(ids),
            "SOURCE_REFERENCE_MISMATCH"
        )

    if status == "SUPPRESS":
        require(
            d["history_complete"]
            and syn < 2 and ssh == 0
            and row["reason_code"] == "NO_CORROBORATING_ACTIVITY",
            "FALSE_SUPPRESSION"
        )

    elif status == "ESCALATE":
        require(syn >= 2 or ssh >= 1, "FALSE_ESCALATION")

        expected = (
            "REPEATED_SYN_AND_SSH" if syn >= 2 and ssh >= 1
            else "REPEATED_SYN" if syn >= 2
            else "PRIOR_SSH_FAILURE"
        )

        require(
            row["reason_code"] == expected
            and (syn < 2 or len(sr) == 2)
            and (ssh == 0 or len(hr) == 1),
            "ESCALATION_REASON_MISMATCH"
        )
