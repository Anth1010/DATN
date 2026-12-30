
import os
import re
import stat
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

VERSION = "DATN_EVIDENCE_VERIFIER_V3"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024

def digest(data):
    return hashlib.sha256(data).hexdigest()

def fingerprint(s):
    return (
        s.st_dev,
        s.st_ino,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns
    )

def read_regular(directory_fd, name, maximum):
    fd = os.open(
        name,
        os.O_RDONLY |
        os.O_NOFOLLOW |
        os.O_NONBLOCK |
        os.O_CLOEXEC,
        dir_fd=directory_fd
    )

    try:
        before = os.fstat(fd)

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("NOT_REGULAR_FILE")

        if before.st_nlink != 1:
            raise ValueError("UNEXPECTED_LINK_COUNT")

        if before.st_size > maximum:
            raise ValueError("FILE_SIZE_LIMIT")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 65536)

            if not chunk:
                break

            total += len(chunk)

            if total > maximum:
                raise ValueError("FILE_SIZE_LIMIT")

            chunks.append(chunk)

        after = os.fstat(fd)

        current = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False
        )

        if (
            fingerprint(before) != fingerprint(after)
            or fingerprint(after) != fingerprint(current)
            or total != before.st_size
        ):
            raise OSError("FILE_CHANGED_DURING_READ")

        return b"".join(chunks)

    finally:
        os.close(fd)

def reject_duplicates(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")

        result[key] = value

    return result

def parse_json(raw):
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=reject_duplicates
    )

def verify_case(case, anchor):
    case = Path(case)

    record = {
        "verified_at_utc":
            datetime.now(timezone.utc).isoformat(),
        "case_id": case.name,
        "evidence_path": str(case / "alert.json"),
        "expected_sha256": None,
        "actual_sha256": None,
        "expected_size": None,
        "actual_size": None,
        "manifest_sha256": None,
        "anchor_manifest_sha256": None,
        "anchor_status": "NOT_VERIFIED",
        "verifier_version": VERSION,
        "result": "ERROR",
        "reason": ""
    }

    def finish(result, reason):
        record["result"] = result
        record["reason"] = reason
        return record

    directory_fd = None
    phase = "CASE_DIRECTORY"

    try:
        directory_fd = os.open(
            case,
            os.O_RDONLY |
            os.O_DIRECTORY |
            os.O_NOFOLLOW |
            os.O_CLOEXEC
        )

        phase = "MANIFEST"

        manifest_raw = read_regular(
            directory_fd,
            "manifest.json",
            MAX_MANIFEST_BYTES
        )

        record["manifest_sha256"] = digest(manifest_raw)

        manifest = parse_json(manifest_raw)

        if not isinstance(manifest, dict):
            raise ValueError("INVALID_MANIFEST")

        if manifest.get("case_id") != case.name:
            return finish("FAIL", "Case identity mismatch")

        if manifest.get("hash_algorithm") != "SHA-256":
            raise ValueError("INVALID_HASH_ALGORITHM")

        evidence = manifest["evidence"]

        if evidence["filename"] != "alert.json":
            raise ValueError("UNEXPECTED_EVIDENCE_FILENAME")

        expected_hash = evidence["sha256"]
        expected_size = evidence["size_bytes"]

        if (
            not isinstance(expected_hash, str)
            or not re.fullmatch(
                r"[0-9a-fA-F]{64}", expected_hash
            )
        ):
            raise ValueError("INVALID_SHA256")

        if type(expected_size) is not int or expected_size < 0:
            raise ValueError("INVALID_EVIDENCE_SIZE")

        record["expected_sha256"] = expected_hash.lower()
        record["expected_size"] = expected_size

        phase = "EVIDENCE"

        data = read_regular(
            directory_fd,
            "alert.json",
            MAX_EVIDENCE_BYTES
        )

        record["actual_sha256"] = digest(data)
        record["actual_size"] = len(data)

        if record["actual_sha256"] != record["expected_sha256"]:
            return finish("FAIL", "SHA-256 mismatch")

        if record["actual_size"] != record["expected_size"]:
            return finish("FAIL", "File size mismatch")

        phase = "ANCHOR"

        if anchor is None:
            record["anchor_status"] = "MISSING"
            return finish("ERROR", "Trusted reference missing")

        if not isinstance(anchor, dict):
            raise ValueError("INVALID_ANCHOR")

        if anchor.get("case_id") != case.name:
            return finish("ERROR", "Anchor identity mismatch")

        anchor_hash = anchor.get("manifest_sha256")

        if (
            not isinstance(anchor_hash, str)
            or not re.fullmatch(
                r"[0-9a-fA-F]{64}", anchor_hash
            )
        ):
            raise ValueError("INVALID_ANCHOR_SHA256")

        record["anchor_manifest_sha256"] = anchor_hash.lower()

        if (
            record["manifest_sha256"]
            != record["anchor_manifest_sha256"]
        ):
            record["anchor_status"] = "MISMATCH"
            return finish("FAIL", "Trusted manifest hash mismatch")

        record["anchor_status"] = "MATCH"

        return finish(
            "PASS",
            "Evidence and trusted reference match"
        )

    except (OSError, ValueError, KeyError, TypeError) as exc:
        return finish(
            "ERROR",
            f"{phase}: {type(exc).__name__}"
        )

    finally:
        if directory_fd is not None:
            os.close(directory_fd)
