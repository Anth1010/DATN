#!/usr/bin/env python3

import os
import re
import json
import hashlib
import sys
from datetime import datetime, timezone

BASE = "/var/lib/datn-backup"
VERSIONS = os.path.join(BASE, "versions")
MANIFESTS = os.path.join(BASE, "manifests")
AUDIT = os.path.join(BASE, "logs", "backup_audit.jsonl")

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
MANIFEST_RE = re.compile(
    r"([0-9a-fA-F]{64})  ([A-Za-z0-9_.-]+)\n?"
)

failures = []
verified = 0
legacy = 0

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fail(name, reason):
    failures.append((name, reason))
    print(f"FAIL | {name} | {reason}")

def main():
    global verified, legacy

    print("DATN_BACKUP_INTEGRITY_CHECK")
    print("TIMESTAMP_UTC=" +
          datetime.now(timezone.utc).isoformat())

    for directory in (VERSIONS, MANIFESTS):
        if os.path.islink(directory) or not os.path.isdir(directory):
            raise RuntimeError("INVALID_DIRECTORY: " + directory)

    if os.path.islink(AUDIT) or not os.path.isfile(AUDIT):
        raise RuntimeError("INVALID_AUDIT_LOG")

    records = []

    with open(AUDIT, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise RuntimeError("INVALID_AUDIT_RECORD")
                records.append(record)

    success = {}

    for record in records:
        if record.get("status") == "SUCCESS":
            name = record.get("version")
            if not isinstance(name, str) or not NAME_RE.fullmatch(name):
                raise RuntimeError("INVALID_AUDIT_FILENAME")
            if name in success:
                raise RuntimeError("DUPLICATE_AUDIT_VERSION")
            success[name] = record

    manifest_files = set()

    for manifest_name in os.listdir(MANIFESTS):
        if not manifest_name.endswith(".sha256"):
            continue

        stem = manifest_name[:-7]

        if stem == "KhachHang_V1":
            manifest_files.add("KhachHang_V1.txt")
        else:
            manifest_files.add(stem)

    version_files = set(os.listdir(VERSIONS))
    all_names = sorted(manifest_files | version_files | set(success))

    for name in all_names:
        if not NAME_RE.fullmatch(name):
            fail(name, "INVALID_FILENAME")
            continue

        version_path = os.path.join(VERSIONS, name)
        manifest_filename = (
            "KhachHang_V1.sha256"
            if name == "KhachHang_V1.txt"
            else name + ".sha256"
        )
        manifest_path = os.path.join(MANIFESTS, manifest_filename)

        if os.path.islink(version_path) or not os.path.isfile(version_path):
            fail(name, "VERSION_MISSING_OR_INVALID")
            continue

        if os.path.islink(manifest_path) or not os.path.isfile(manifest_path):
            fail(name, "MANIFEST_MISSING_OR_INVALID")
            continue

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                content = f.read(1024)

            match = MANIFEST_RE.fullmatch(content)

            if not match:
                fail(name, "INVALID_MANIFEST_FORMAT")
                continue

            expected_hash, manifest_name = match.groups()

            if manifest_name != name:
                fail(name, "MANIFEST_FILENAME_MISMATCH")
                continue

            actual_hash = sha256_file(version_path)

            if actual_hash != expected_hash.lower():
                fail(name, "SHA256_MISMATCH")
                continue

            if name in success:
                record = success[name]

                if (
                    record.get("sha256") != actual_hash
                    or record.get("size") != os.path.getsize(version_path)
                ):
                    fail(name, "AUDIT_MISMATCH")
                    continue
            else:
                legacy += 1

            verified += 1
            print(f"PASS | {name}")

        except (OSError, UnicodeError, ValueError) as exc:
            fail(name, "READ_ERROR: " + str(exc))

    print("---")
    print("TOTAL_FILES=", len(all_names))
    print("VERIFIED=", verified)
    print("LEGACY_WITHOUT_AUDIT=", legacy)
    print("FAILED=", len(failures))

    if not failures and verified > 0:
        print("BACKUP_INTEGRITY_RESULT=PASS")
        return 0

    print("BACKUP_INTEGRITY_RESULT=FAIL")
    return 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("BACKUP_INTEGRITY_RESULT=ERROR")
        print("ERROR=", str(exc))
        sys.exit(2)
