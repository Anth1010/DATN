#!/usr/bin/env python3
"""Validate V4 completion evidence without modifying state."""

import hashlib
import re

HEX64 = re.compile(r"^[0-9a-f]{64}$")

REQUIRED = {
    "replay_id",
    "version_name",
    "version_sha256",
    "manifest_sha256",
    "provenance_sha256",
    "source_verified",
    "version_verified",
    "manifest_verified",
    "provenance_verified",
}

def validate_completion_evidence(evidence):
    if not isinstance(evidence, dict):
        raise ValueError("invalid_completion_evidence")

    if set(evidence) != REQUIRED:
        raise ValueError("invalid_completion_fields")

    for field in (
        "replay_id",
        "version_sha256",
        "manifest_sha256",
        "provenance_sha256",
    ):
        value = evidence[field]

        if (
            not isinstance(value, str)
            or HEX64.fullmatch(value) is None
        ):
            raise ValueError("invalid_hash_" + field)

    version_name = evidence["version_name"]

    if (
        not isinstance(version_name, str)
        or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,200}",
            version_name
        )
        or version_name.startswith(".")
    ):
        raise ValueError("invalid_version_name")

    for field in (
        "source_verified",
        "version_verified",
        "manifest_verified",
        "provenance_verified",
    ):
        if evidence[field] is not True:
            raise ValueError("verification_not_passed_" + field)

    if (
        evidence["version_sha256"]
        != evidence["manifest_sha256"]
    ):
        raise ValueError("version_manifest_mismatch")

    return {
        "eligible": True,
        "replay_id": evidence["replay_id"],
        "version_name": version_name,
        "version_sha256": evidence["version_sha256"],
        "provenance_sha256": evidence["provenance_sha256"],
    }

if __name__ == "__main__":
    raise SystemExit("V4_COMPLETION_VALIDATOR_LIBRARY_ONLY")
