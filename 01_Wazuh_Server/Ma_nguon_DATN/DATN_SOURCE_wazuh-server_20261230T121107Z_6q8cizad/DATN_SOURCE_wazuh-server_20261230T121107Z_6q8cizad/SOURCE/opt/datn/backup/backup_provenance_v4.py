#!/usr/bin/env python3
"""Build and validate authenticated V4 provenance records."""

import hashlib
import hmac
import re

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

HEX64 = re.compile(r"^[a-f0-9]{64}$")
REMOTE_NAME = re.compile(
    r"^KhachHang_[a-f0-9]{32}\.ready$"
)
VERSION_NAME = re.compile(
    r"^KhachHang_[A-Za-z0-9_-]+\.txt$"
)

def canonical_metadata(metadata):
    if not isinstance(metadata, dict):
        raise ValueError("invalid_metadata")

    if set(metadata) != set(FIELDS):
        raise ValueError("invalid_metadata_fields")

    if type(metadata["schema_version"]) is not int:
        raise ValueError("invalid_schema_version_type")

    if type(metadata["size"]) is not int:
        raise ValueError("invalid_size_type")

    for field in FIELDS:
        if field not in ("schema_version", "size"):
            if not isinstance(metadata[field], str):
                raise ValueError("invalid_metadata_type")

    return (
        "\n".join(str(metadata[field]) for field in FIELDS)
        + "\n"
    ).encode("utf-8")

def authenticate_metadata(metadata, key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_hmac_key")

    if metadata["schema_version"] != 1:
        raise ValueError("invalid_schema_version")

    if metadata["agent_id"] != "001":
        raise ValueError("invalid_agent_id")

    if metadata["source_path"] != (
        r"c:\fim-lab\privacy\khachhang.txt"
    ):
        raise ValueError("invalid_source_path")

    if not REMOTE_NAME.fullmatch(metadata["remote_name"]):
        raise ValueError("invalid_remote_name")

    if not HEX64.fullmatch(metadata["sha256"]):
        raise ValueError("invalid_source_sha256")

    if not 0 <= metadata["size"] <= 10 * 1024 * 1024:
        raise ValueError("invalid_size")

    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
        metadata["created_at_utc"]
    ):
        raise ValueError("invalid_timestamp")

    if not HEX64.fullmatch(metadata["hmac_sha256"]):
        raise ValueError("invalid_hmac_format")

    values = [
        str(metadata["schema_version"]),
        metadata["agent_id"],
        metadata["source_path"],
        metadata["remote_name"],
        metadata["sha256"],
        str(metadata["size"]),
        metadata["created_at_utc"],
    ]

    signed = (
        "\n".join(values) + "\n"
    ).encode("utf-8")

    expected = hmac.new(
        key, signed, hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(
        expected,
        metadata["hmac_sha256"]
    ):
        raise ValueError("invalid_hmac_signature")

    return True

def calculate_replay_id(metadata):
    canonical = canonical_metadata(metadata)

    return hashlib.sha256(
        b"DATN-V4-REPLAY-ID\n" + canonical
    ).hexdigest()

def build_provenance(metadata, verified, version_name, key):
    canonical_metadata(metadata)
    authenticate_metadata(metadata, key)

    if not isinstance(verified, dict):
        raise ValueError("invalid_pair_verification")

    if verified.get("source_verified") is not True:
        raise ValueError("source_not_verified")

    for field in (
        "agent_id",
        "source_path",
        "remote_name",
        "sha256",
        "size",
    ):
        if verified.get(field) != metadata[field]:
            raise ValueError("pair_metadata_mismatch_" + field)

    if (
        not isinstance(version_name, str)
        or not VERSION_NAME.fullmatch(version_name)
    ):
        raise ValueError("invalid_version_name")

    return {
        "schema_version": 1,
        "replay_id": calculate_replay_id(metadata),
        "version_name": version_name,
        "version_sha256": metadata["sha256"],
        "metadata": dict(metadata),
    }

if __name__ == "__main__":
    raise SystemExit("V4_PROVENANCE_LIBRARY_ONLY")
