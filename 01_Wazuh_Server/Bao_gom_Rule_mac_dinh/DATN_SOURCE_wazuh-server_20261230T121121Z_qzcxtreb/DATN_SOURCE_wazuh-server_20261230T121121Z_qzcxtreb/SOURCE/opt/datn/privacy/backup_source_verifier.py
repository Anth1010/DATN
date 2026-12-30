#!/usr/bin/env python3
"""DATN Privacy: read-only backup integrity candidate verifier."""

import hashlib
import json
import re
import sys
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
AUDIT = BASE / "logs/backup_audit.jsonl"
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"

ALLOWED_AGENT = "001"
ALLOWED_PATH = r"c:\fim-lab\privacy\khachhang.txt"
HASH_RE = re.compile(r"[0-9a-f]{64}")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect(agent_id, file_path, expected_hash):
    if (
        agent_id != ALLOWED_AGENT
        or file_path.lower() != ALLOWED_PATH
        or not HASH_RE.fullmatch(expected_hash)
    ):
        return {
            "status": "INVALID_REQUEST",
            "candidate_count": 0,
            "source_verified": False,
        }

    candidates = []

    for line in AUDIT.read_text(encoding="utf-8").splitlines():
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            continue

        if not isinstance(record, dict):
            continue

        if record.get("status") != "SUCCESS":
            continue

        if record.get("sha256") != expected_hash:
            continue

        name = record.get("version")

        if (
            not isinstance(name, str)
            or not NAME_RE.fullmatch(name)
            or name in (".", "..")
        ):
            continue

        version = VERSIONS / name
        manifest = MANIFESTS / (name + ".sha256")

        if (
            version.is_symlink()
            or manifest.is_symlink()
            or not version.is_file()
            or not manifest.is_file()
        ):
            continue

        if version.stat().st_size != record.get("size"):
            continue

        actual_hash = sha256_file(version)

        if actual_hash != expected_hash:
            continue

        expected_manifest = f"{actual_hash}  {name}"

        if manifest.read_text(encoding="utf-8").splitlines() != [
            expected_manifest
        ]:
            continue

        candidates.append(name)

    return {
        "status": (
            "MATCH_INTEGRITY_ONLY"
            if candidates
            else "NO_MATCH"
        ),
        "candidate_count": len(candidates),
        "source_verified": False,
        "attachment_allowed": False,
    }


def main():
    if len(sys.argv) != 4:
        raise SystemExit(
            "USAGE: backup_source_verifier.py "
            "<agent_id> <windows_path> <sha256>"
        )

    result = inspect(
        sys.argv[1],
        sys.argv[2],
        sys.argv[3].lower(),
    )

    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
