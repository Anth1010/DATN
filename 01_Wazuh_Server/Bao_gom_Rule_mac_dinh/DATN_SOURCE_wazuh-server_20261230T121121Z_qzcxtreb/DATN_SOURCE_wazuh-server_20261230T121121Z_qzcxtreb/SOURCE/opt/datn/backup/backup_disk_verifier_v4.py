#!/usr/bin/env python3
"""Read-only verification of V4 archive, manifest and provenance."""

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path

HEX64 = re.compile(r"^[a-f0-9]{64}$")
VERSION_RE = re.compile(
    r"^KhachHang_[A-Za-z0-9_-]+\.txt$"
)

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
PROVENANCE = BASE / "v4-provenance"

MAX_BACKUP_SIZE = 10 * 1024 * 1024
MAX_METADATA_SIZE = 8192

FIELDS = (
    "schema_version",
    "agent_id",
    "source_path",
    "remote_name",
    "sha256",
    "size",
    "created_at_utc",
    "hmac_sha256",
)

def read_regular(path, max_size):
    path = Path(path)

    before = path.lstat()

    if not stat.S_ISREG(before.st_mode):
        raise ValueError("not_regular_file")

    if before.st_size > max_size:
        raise ValueError("file_too_large")

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
        ):
            raise ValueError("file_changed")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, min(65536, max_size + 1 - total))

            if not chunk:
                break

            total += len(chunk)

            if total > max_size:
                raise ValueError("file_too_large")

            chunks.append(chunk)

        after = os.fstat(fd)

        if (
            after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
            or total != opened.st_size
        ):
            raise ValueError("file_changed_during_read")

        return b"".join(chunks)

    finally:
        os.close(fd)

def verify_archive(version_name, replay_id, key):
    if (
        not isinstance(version_name, str)
        or not VERSION_RE.fullmatch(version_name)
    ):
        raise ValueError("invalid_version_name")

    if (
        not isinstance(replay_id, str)
        or not HEX64.fullmatch(replay_id)
    ):
        raise ValueError("invalid_replay_id")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_hmac_key")

    version_bytes = read_regular(
        VERSIONS / version_name,
        MAX_BACKUP_SIZE
    )

    actual_sha256 = hashlib.sha256(
        version_bytes
    ).hexdigest()

    manifest = read_regular(
        MANIFESTS / (version_name + ".sha256"),
        1024
    ).decode("utf-8")

    expected_manifest = (
        actual_sha256 + "  " + version_name + "\n"
    )

    if manifest != expected_manifest:
        raise ValueError("manifest_mismatch")

    provenance_bytes = read_regular(
        PROVENANCE / (replay_id + ".json"),
        MAX_METADATA_SIZE
    )

    record = json.loads(
        provenance_bytes.decode("utf-8")
    )

    required = {
        "schema_version",
        "replay_id",
        "version_name",
        "version_sha256",
        "metadata",
    }

    if not isinstance(record, dict) or set(record) != required:
        raise ValueError("invalid_provenance_structure")

    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("invalid_provenance_schema")

    if record["replay_id"] != replay_id:
        raise ValueError("provenance_replay_mismatch")

    if record["version_name"] != version_name:
        raise ValueError("provenance_version_mismatch")

    if record["version_sha256"] != actual_sha256:
        raise ValueError("provenance_hash_mismatch")

    metadata = record["metadata"]

    if not isinstance(metadata, dict) or set(metadata) != set(FIELDS):
        raise ValueError("invalid_metadata_fields")

    if type(metadata["schema_version"]) is not int or metadata["schema_version"] != 1:
        raise ValueError("invalid_metadata_schema")

    if type(metadata["size"]) is not int or metadata["size"] != len(version_bytes):
        raise ValueError("metadata_size_mismatch")

    for field in FIELDS:
        if field not in ("schema_version", "size"):
            if not isinstance(metadata[field], str):
                raise ValueError("invalid_metadata_type")

    if metadata["agent_id"] != "001":
        raise ValueError("invalid_agent_id")

    if metadata["source_path"] != r"c:\fim-lab\privacy\khachhang.txt":
        raise ValueError("invalid_source_path")

    if not re.fullmatch(
        r"KhachHang_[a-f0-9]{32}\.ready",
        metadata["remote_name"]
    ):
        raise ValueError("invalid_remote_name")

    if not HEX64.fullmatch(metadata["sha256"]):
        raise ValueError("invalid_metadata_sha256")

    if not HEX64.fullmatch(metadata["hmac_sha256"]):
        raise ValueError("invalid_hmac_format")

    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
        metadata["created_at_utc"]
    ):
        raise ValueError("invalid_timestamp")

    if metadata["sha256"] != actual_sha256:
        raise ValueError("metadata_hash_mismatch")

    signed_values = [
        str(metadata["schema_version"]),
        metadata["agent_id"],
        metadata["source_path"],
        metadata["remote_name"],
        metadata["sha256"],
        str(metadata["size"]),
        metadata["created_at_utc"],
    ]

    signed_bytes = (
        "\n".join(signed_values) + "\n"
    ).encode("utf-8")

    expected_hmac = hmac.new(
        key,
        signed_bytes,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(
        expected_hmac,
        metadata["hmac_sha256"]
    ):
        raise ValueError("invalid_metadata_hmac")

    canonical = (
        "\n".join(
            str(metadata[field]) for field in FIELDS
        ) + "\n"
    ).encode("utf-8")

    calculated_replay_id = hashlib.sha256(
        b"DATN-V4-REPLAY-ID\n" + canonical
    ).hexdigest()

    if calculated_replay_id != replay_id:
        raise ValueError("replay_id_mismatch")

    return {
        "source_verified": True,
        "version_verified": True,
        "manifest_verified": True,
        "provenance_verified": True,
        "replay_id": replay_id,
        "version_name": version_name,
        "version_sha256": actual_sha256,
        "manifest_sha256": actual_sha256,
        "provenance_sha256": hashlib.sha256(
            provenance_bytes
        ).hexdigest(),
    }

if __name__ == "__main__":
    raise SystemExit("V4_DISK_VERIFIER_LIBRARY_ONLY")
