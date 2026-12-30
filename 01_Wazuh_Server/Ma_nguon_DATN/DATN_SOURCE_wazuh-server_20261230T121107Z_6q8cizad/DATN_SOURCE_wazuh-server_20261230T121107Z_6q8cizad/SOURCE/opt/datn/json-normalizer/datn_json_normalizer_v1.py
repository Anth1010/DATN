#!/usr/bin/env python3

import json
import gzip
import re
import os
import stat
import argparse
import tempfile
import fcntl
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter, deque

from jsonschema import Draft202012Validator, FormatChecker

from datn_normalize_extended_v1 import (
    collect_extended,
    strict_load,
    canonical,
    sha,
    utc
)

BASE = Path(__file__).parent

def now():
    return utc(datetime.now(timezone.utc).isoformat())

def tail_records(path, limit=256):
    selected = deque(maxlen=limit)

    with path.open("rb") as f:
        end = f.seek(0, 2)
        start = max(0, end - 16 * 1024 * 1024)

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

    return selected


def verification_tail_records(
    path,
    limit=256,
    lock_path=Path(
        "/var/lib/datn-evidence-verifier/.lock"
    )
):
    path = Path(path)

    fd = os.open(
        lock_path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        s = os.fstat(fd)

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or s.st_mode & 0o022
        ):
            raise ValueError("UNSAFE_VERIFIER_LOCK")

        fcntl.flock(fd, fcntl.LOCK_SH)

        active = [
            (path, offset, raw)
            for offset, raw in tail_records(path, limit)
        ]

        archives = []
        directory = path.parent / "archive"

        if len(active) < limit and directory.exists():
            info = directory.lstat()

            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o077
            ):
                raise ValueError("UNSAFE_ARCHIVE_DIRECTORY")

            pattern = (
                re.escape(path.name)
                + r"-[0-9]{8}-[0-9]{6}\.gz"
            )

            archives = sorted(
                (
                    p for p in directory.iterdir()
                    if re.fullmatch(pattern, p.name)
                ),
                reverse=True
            )

    finally:
        os.close(fd)

    selected = active

    for archive in archives:
        remaining = limit - len(selected)

        if remaining <= 0:
            break

        older = deque(maxlen=remaining)

        afd = os.open(
            archive,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )

        with os.fdopen(afd, "rb") as file:
            s = os.fstat(file.fileno())

            if (
                not stat.S_ISREG(s.st_mode)
                or s.st_uid != 0
                or s.st_nlink != 1
                or s.st_mode & 0o022
            ):
                raise ValueError("UNSAFE_ARCHIVE_FILE")

            with gzip.GzipFile(fileobj=file, mode="rb") as stream:
                offset = 0

                for line in stream:
                    if not line.endswith(b"\n"):
                        raise ValueError("INCOMPLETE_ARCHIVE_LINE")

                    raw = line.rstrip(b"\r\n")

                    if raw.strip():
                        older.append((archive, offset, raw))

                    offset += len(line)

        selected = list(older) + selected

    return selected


def verification_source(logical_path, physical_path, offset, raw):
    identity = {
        "path": str(logical_path),
        "sha256": sha(raw),
        "hash_scope": "JSONL_LINE_BYTES",
        "selector": "byte_offset:" + str(offset)
    }

    source = dict(identity)

    if physical_path != logical_path:
        source["path"] = str(physical_path)
        source["selector"] = (
            "uncompressed_byte_offset:" + str(offset)
        )

    return source, identity


def build(component, event_type, source, status,
          details, observed, **metadata):

    return {
        "schema_version": "1.4",
        "record_id": sha(canonical([
            component, event_type, metadata.get("identity_source", source)
        ])),
        "timestamp_utc": utc(metadata.get("timestamp_utc")),
        "observed_at_utc": observed,
        "component": component,
        "event_type": event_type,
        "case_id": metadata.get("case_id"),
        "alert_id": metadata.get("alert_id"),
        "rule_id": metadata.get("rule_id"),
        "agent_id": metadata.get("agent_id"),
        "status": status,
        "reason_code": metadata.get("reason_code"),
        "source": source,
        "details": details
    }

def collect_legacy():
    rows = []
    observed = now()

    # Evidence Verifier
    path = Path(
        "/var/log/datn-evidence/"
        "verification-history.jsonl"
    )

    for physical_path, offset, raw in verification_tail_records(path):
        d = strict_load(raw)

        details = {
            key: d.get(key)
            for key in (
                "expected_sha256",
                "actual_sha256",
                "expected_size",
                "actual_size",
                "anchor_status",
                "verifier_version",
                "manifest_sha256",
                "anchor_manifest_sha256"
            )
        }

        details["reason_text"] = d.get("reason")
        details.update({
            name: d.get(name)
            for name in ('hmac_policy', 'hmac_status', 'hmac_result', 'hmac_reason_code', 'hmac_manifest_sha256', 'hmac_evidence_status', 'hmac_actual_sha256', 'hmac_actual_size', 'anchor_verification_result', 'anchor_verification_reason')
        })

        source, identity_source = verification_source(
            path, physical_path, offset, raw
        )

        rows.append(build(
            "evidence_verifier",
            "evidence.verification",
            source,
            d.get("result"),
            details,
            observed,
            identity_source=identity_source,
            case_id=d.get("case_id"),
            timestamp_utc=d.get("verified_at_utc"),
            reason_code=(
                "TRUSTED_REFERENCE_MISSING"
                if d.get("reason") == "Trusted reference missing"
                else None
            )
        ))

    # Privacy notification state
    path = Path(
        "/var/lib/datn-privacy-attachment/"
        "state/worker-state.json"
    )

    state = strict_load(path.read_bytes())

    for alert_id, d in state.items():

        source = {
            "path": str(path),
            "sha256": sha(canonical(d)),
            "hash_scope": "CANONICAL_JSON_VALUE_V1",
            "selector": "/" + alert_id
        }

        details = {
            "sha256": d.get("sha256"),
            "size_bytes": d.get("size"),
            "smtp_result": d.get("result"),
            "attachment_count": None,
            "mailbox_delivery_verified": None
        }

        rows.append(build(
            "privacy",
            "privacy.notification",
            source,
            d.get("status"),
            details,
            observed,
            alert_id=alert_id,
            rule_id=d.get("rule_id")
        ))

    return rows

def semantic_check(row):
    event = row["event_type"]
    status = row["status"]
    d = row["details"]

    if event == "evidence.verification" and status == "PASS":

        if (
            d["expected_sha256"] is None
            or d["expected_sha256"] != d["actual_sha256"]
        ):
            raise ValueError("FALSE_HASH_PASS")

        if (
            d["expected_size"] is not None
            and d["actual_size"] is not None
            and d["expected_size"] != d["actual_size"]
        ):
            raise ValueError("FALSE_SIZE_PASS")

        if d["anchor_status"] in (
            "MISSING", "MISMATCH", "NOT_VERIFIED"
        ):
            raise ValueError("FALSE_ANCHOR_PASS")

    if event == "privacy.notification" and status == "SENT":

        if d["smtp_result"] != "SMTP_ACCEPTED":
            raise ValueError("SMTP_ACCEPTANCE_NOT_PROVEN")

        if d["sha256"] is None or d["size_bytes"] is None:
            raise ValueError("MISSING_BACKUP_METADATA")

    if event == "backup.verification" and status == "PASS":

        if d["failed"] not in (None, 0):
            raise ValueError("FALSE_BACKUP_PASS")

        if d["verifier_exit_code"] not in (None, 0):
            raise ValueError("BACKUP_VERIFIER_EXIT_MISMATCH")


def hmac_semantic_check(row):
    if row["event_type"] != "evidence.verification":
        return

    d = row["details"]

    policy = d["hmac_policy"]
    hmac_result = d["hmac_result"]
    hmac_status = d["hmac_status"]

    if hmac_status == "LEGACY_NOT_REQUIRED":
        if policy != "LEGACY" or hmac_result is not None:
            raise ValueError("INVALID_LEGACY_HMAC_STATUS")

    if policy == "REQUIRED_NEW":
        if hmac_result not in ("PASS", "FAIL", "ERROR"):
            raise ValueError("MISSING_REQUIRED_HMAC_RESULT")

        if hmac_result == "FAIL" and row["status"] != "FAIL":
            raise ValueError("HMAC_FAILURE_NOT_PRESERVED")

        if hmac_result == "ERROR" and row["status"] == "PASS":
            raise ValueError("FALSE_PASS_WITH_HMAC_ERROR")

    if hmac_result == "PASS":
        if (
            hmac_status != "MATCH"
            or d["hmac_evidence_status"] != "MATCH"
            or d["hmac_manifest_sha256"] is None
            or d["hmac_actual_sha256"] is None
            or d["hmac_actual_size"] is None
        ):
            raise ValueError("FALSE_HMAC_PASS")

    if (
        policy == "REQUIRED_NEW"
        and row["status"] == "PASS"
    ):
        if (
            hmac_result != "PASS"
            or d["anchor_status"] != "MATCH"
            or d["anchor_verification_result"] != "PASS"
            or d["manifest_sha256"] != d["hmac_manifest_sha256"]
            or d["actual_sha256"] != d["hmac_actual_sha256"]
            or d["actual_size"] != d["hmac_actual_size"]
        ):
            raise ValueError("FALSE_OVERALL_PASS")


def atomic_write(path, raw):
    fd, temporary = tempfile.mkstemp(
        prefix=".normalizer-",
        dir=path.parent
    )

    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temporary, path)

        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def encode_jsonl(rows):
    return b"".join(
        canonical(row) + b"\n"
        for row in rows
    )


def load_behavior_module():
    path = BASE / "datn_normalize_syn_behavior_v1.py"

    if path.is_symlink() or not path.is_file():
        raise ValueError("UNSAFE_BEHAVIOR_MODULE")

    s = path.stat()
    if (
        s.st_uid != 0
        or s.st_nlink != 1
        or stat.S_IMODE(s.st_mode) != 0o600
    ):
        raise ValueError("UNSAFE_BEHAVIOR_MODULE_PERMISSION")

    raw = path.read_bytes()

    if sha(raw) != "5ecd07204402b55941330e8a4d1ace81b382b729f8981a3380346a1593eb68de":
        raise ValueError("BEHAVIOR_MODULE_HASH_MISMATCH")

    namespace = {
        "__name__": "datn_normalize_syn_behavior_v1",
        "__file__": str(path)
    }

    exec(compile(raw, str(path), "exec"), namespace)
    return namespace


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    output = Path(args.output)

    if (
        not output.is_dir()
        or output.is_symlink()
        or output.stat().st_uid != 0
        or stat.S_IMODE(output.stat().st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_OUTPUT_DIRECTORY")

    schema = BASE / "datn-event-v1.4.schema.json"
    raw_schema = schema.read_bytes()

    assert sha(raw_schema) == "523655677a006cba9bd08c58d4cf2c604c4d8aa4651e200c22eb21d57cba1163"

    validator = Draft202012Validator(
        strict_load(raw_schema),
        format_checker=FormatChecker()
    )

    with (output / "normalizer.lock").open("a") as lock:
        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        print("========== 1. READ LIVE SOURCES ==========")

        legacy = collect_legacy()
        extended, rejected = collect_extended()
        for row in extended:
            row["schema_version"] = "1.4"

        bm = load_behavior_module()

        behavior, behavior_rejected = bm["collect_behavior"](
            build, strict_load, sha, utc, now
        )

        rejected.extend(behavior_rejected)

        print("BEHAVIOR_SOURCE_RECORDS=" + str(len(behavior)))

        print("LEGACY_SOURCE_RECORDS=" + str(len(legacy)))
        print("EXTENDED_SOURCE_RECORDS=" + str(len(extended)))

        print("\n========== 2. VALIDATE ==========")

        valid = []
        seen = set()

        for row in legacy + extended + behavior:
            try:
                validator.validate(row)
                semantic_check(row)
                hmac_semantic_check(row)
                bm["behavior_semantic_check"](row)

                if row["record_id"] in seen:
                    raise ValueError("DUPLICATE_RECORD_ID")

                seen.add(row["record_id"])
                valid.append(row)

            except Exception as exc:
                rejected.append({
                    "source_path": row["source"]["path"],
                    "selector": row["source"]["selector"],
                    "event_type": row["event_type"],
                    "error_type": type(exc).__name__
                })

        counts = Counter(
            row["event_type"] for row in valid
        )

        for event, total in sorted(counts.items()):
            print(f"{event}={total}")

        print("VALID_RECORDS=" + str(len(valid)))
        print("REJECTED_RECORDS=" + str(len(rejected)))
        print("PROFILES_COVERED=" + str(len(counts)) + "/12")

        atomic_write(
            output / "rejected.jsonl",
            encode_jsonl(rejected)
        )

        if rejected or len(counts) != 12:
            print("SNAPSHOT_UPDATED=NO")
            print("P02_RUNTIME=REVIEW")
            raise SystemExit(1)

        print("\n========== 3. ATOMIC SNAPSHOT ==========")

        valid.sort(key=lambda row: (
            row["event_type"],
            row["record_id"]
        ))

        raw = encode_jsonl(valid)

        atomic_write(
            output / "latest.jsonl",
            raw
        )

        summary = {
            "schema_version": "1.4",
            "generated_utc": now(),
            "record_count": len(valid),
            "rejected_count": 0,
            "profiles": dict(counts),
            "snapshot_sha256": sha(raw)
        }

        atomic_write(
            output / "latest-summary.json",
            canonical(summary) + b"\n"
        )

        print("SNAPSHOT_SHA256=" + sha(raw))
        print("SNAPSHOT_UPDATED=YES")
        print("PRODUCTION_MODIFIED=NO")
        print("EMAIL_SENT=NO")
        print("AI_REQUEST_SENT=NO")
        print("P02_RUNTIME=PASS")

if __name__ == "__main__":
    main()
