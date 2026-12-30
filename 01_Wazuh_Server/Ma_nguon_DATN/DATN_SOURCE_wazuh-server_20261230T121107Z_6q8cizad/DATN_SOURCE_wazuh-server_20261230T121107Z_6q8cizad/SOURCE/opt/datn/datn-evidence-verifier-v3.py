#!/usr/bin/env python3

import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

BASE = Path("/var/ossec/datn-evidence")
HISTORY = Path("/var/log/datn-evidence/verification-history.jsonl")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_case(case):
    record = {
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": case.name,
        "evidence_path": str(case / "alert.json"),
        "expected_sha256": None,
        "actual_sha256": None,
        "expected_size": None,
        "actual_size": None,
        "result": "FAIL",
        "reason": ""
    }

    try:
        manifest_path = case / "manifest.json"

        if not manifest_path.is_file():
            record["reason"] = "Manifest missing"
            return record

        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8")
        )

        evidence = manifest["evidence"]

        if evidence["filename"] != "alert.json":
            record["reason"] = "Unexpected evidence filename"
            return record

        evidence_path = case / "alert.json"

        record["expected_sha256"] = evidence["sha256"]
        record["expected_size"] = int(evidence["size_bytes"])

        if not evidence_path.is_file():
            record["reason"] = "Evidence file missing"
            return record

        record["actual_sha256"] = sha256_file(evidence_path)
        record["actual_size"] = evidence_path.stat().st_size

        if record["actual_sha256"] != record["expected_sha256"]:
            record["reason"] = "SHA-256 mismatch"
        elif record["actual_size"] != record["expected_size"]:
            record["reason"] = "File size mismatch"
        else:
            record["result"] = "PASS"
            record["reason"] = "Evidence integrity verified"

    except (OSError, ValueError, KeyError, TypeError) as error:
        record["reason"] = (
            f"Verification error: {type(error).__name__}"
        )

    return record


def main():
    if not BASE.is_dir():
        print("EXECUTION STATUS: ERROR")
        print("ERROR: Evidence directory is missing or inaccessible")
        raise SystemExit(1)

    try:
        cases = sorted(
            case for case in BASE.glob("KB13_*")
            if case.is_dir()
        )
    except OSError as error:
        print("EXECUTION STATUS: ERROR")
        print(f"ERROR: Cannot enumerate evidence: {type(error).__name__}")
        raise SystemExit(1)

    records = []
    passed = 0
    failed = 0

    print("=== DATN EVIDENCE INTEGRITY VERIFICATION V2 ===")

    for case in cases:
        record = verify_case(case)
        records.append(record)

        print(
            f"{record['case_id']}: "
            f"{record['result']} - {record['reason']}"
        )

        if record["result"] == "PASS":
            passed += 1
        else:
            failed += 1

    with HISTORY.open("a", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    print("---")
    print("Total cases:", len(cases))
    print("PASS:", passed)
    print("FAIL:", failed)
    print("RESULT:", "PASS" if failed == 0 and cases else "FAIL")

    operational_errors = sum(
        record["reason"].startswith("Verification error:")
        for record in records
    )

    print(
        "EXECUTION STATUS:",
        "ERROR" if operational_errors or not cases else "SUCCESS"
    )

    if operational_errors or not cases:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
