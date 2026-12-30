#!/usr/bin/env python3
"""Deterministic identity for an authenticated V4 backup pair."""

import hashlib
import re

REPLAY_ID_RE = re.compile(r"^[0-9a-f]{64}$")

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

def calculate_replay_id(metadata):
    if not isinstance(metadata, dict):
        raise ValueError("invalid_metadata")

    if set(metadata) != set(FIELDS):
        raise ValueError("invalid_metadata_fields")

    values = []

    for field in FIELDS:
        value = metadata[field]

        if field in ("schema_version", "size"):
            if type(value) is not int:
                raise ValueError("invalid_integer_field")
        elif not isinstance(value, str):
            raise ValueError("invalid_string_field")

        values.append(str(value))

    canonical = (
        "\n".join(values) + "\n"
    ).encode("utf-8")

    return hashlib.sha256(
        b"DATN-V4-REPLAY-ID\n" + canonical
    ).hexdigest()

def validate_replay_id(value):
    return (
        isinstance(value, str)
        and REPLAY_ID_RE.fullmatch(value) is not None
    )

if __name__ == "__main__":
    raise SystemExit("V4_REPLAY_ID_LIBRARY_ONLY")
