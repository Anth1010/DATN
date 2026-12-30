#!/usr/bin/env python3
import hashlib
import hmac
import json
import re
from pathlib import Path

EXPECTED_FIELDS = {
    "schema_version",
    "agent_id",
    "source_path",
    "remote_name",
    "sha256",
    "size",
    "created_at_utc",
    "hmac_sha256",
}

KEY_PATH = Path("/etc/datn/privacy-backup-hmac.key")

def validate_metadata(record):
    if not isinstance(record, dict):
        raise ValueError("INVALID_METADATA_OBJECT")

    if set(record) != EXPECTED_FIELDS:
        raise ValueError("INVALID_METADATA_FIELDS")

    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("INVALID_SCHEMA_VERSION")

    if record["agent_id"] != "001":
        raise ValueError("INVALID_AGENT_ID")

    if record["source_path"] != r"c:\fim-lab\privacy\khachhang.txt":
        raise ValueError("INVALID_SOURCE_PATH")

    if not isinstance(record["remote_name"], str) or not re.fullmatch(
        r"KhachHang_[a-f0-9]{32}\.ready", record["remote_name"]
    ):
        raise ValueError("INVALID_REMOTE_NAME")

    if not isinstance(record["sha256"], str) or not re.fullmatch(
        r"[a-f0-9]{64}", record["sha256"]
    ):
        raise ValueError("INVALID_SHA256")

    if type(record["size"]) is not int or not 0 <= record["size"] <= 10 * 1024 * 1024:
        raise ValueError("INVALID_SIZE")

    if not isinstance(record["created_at_utc"], str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
        record["created_at_utc"]
    ):
        raise ValueError("INVALID_TIMESTAMP_FORMAT")

    if not isinstance(record["hmac_sha256"], str) or not re.fullmatch(
        r"[a-f0-9]{64}", record["hmac_sha256"]
    ):
        raise ValueError("INVALID_SIGNATURE_FORMAT")

def canonical_bytes(record):
    values = [
        str(record["schema_version"]),
        record["agent_id"],
        record["source_path"],
        record["remote_name"],
        record["sha256"],
        str(record["size"]),
        record["created_at_utc"],
    ]
    return ("\n".join(values) + "\n").encode("utf-8")

def verify_metadata(record, key):
    validate_metadata(record)

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_KEY")

    expected = hmac.new(
        key, canonical_bytes(record), hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(expected, record["hmac_sha256"])

def load_metadata(path):
    path = Path(path)

    if path.stat().st_size > 4096:
        raise ValueError("METADATA_TOO_LARGE")

    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)

if __name__ == "__main__":
    print("METADATA_VERIFIER_MODULE_READY")
    print("KEY_NOT_LOADED")
    print("BACKUP_PROCESSOR_UNCHANGED")
