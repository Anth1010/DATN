#!/usr/bin/env python3
"""Locked, read-only recovery verification for DATN Backup V4."""

import importlib.util
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")

LOCK_MODULE = BASE / "backup_transaction_lock_v4.py"
DECISION_MODULE = BASE / "backup_recovery_decision_v4.py"
DISK_MODULE = BASE / "backup_disk_verifier_v4.py"

FLAGS = (
    "source_verified",
    "version_verified",
    "manifest_verified",
    "provenance_verified",
)

def load_module(name, path):
    path = Path(path)
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("invalid_module_permissions")

    spec = importlib.util.spec_from_file_location(
        name, path
    )

    if spec is None or spec.loader is None:
        raise ValueError("module_load_failed")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def verify_recovery(
    replay_id,
    version_name,
    key,
    directory=None,
):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_hmac_key")

    locks = load_module(
        "datn_v4_recovery_lock",
        LOCK_MODULE
    )

    decisions = load_module(
        "datn_v4_recovery_decision",
        DECISION_MODULE
    )

    if directory is None:
        directory = locks.LOCK_DIR

    with locks.transaction_lock(replay_id, directory):
        decision = decisions.decide_recovery(
            replay_id, directory
        )

        status = decision["status"]

        if status == "NEW":
            return {
                "status": "NEW",
                "result": "NO_TRANSACTION",
                "verified": False,
                "state_modified": False,
            }

        if status not in ("PROCESSING", "COMPLETED"):
            raise ValueError("unsupported_recovery_status")

        if (
            status == "COMPLETED"
            and decision["version_name"] != version_name
        ):
            raise ValueError("completed_version_mismatch")

        disk = load_module(
            "datn_v4_recovery_disk_verifier",
            DISK_MODULE
        )

        evidence = disk.verify_archive(
            version_name,
            replay_id,
            key
        )

        if not all(
            evidence.get(flag) is True
            for flag in FLAGS
        ):
            raise ValueError("recovery_disk_verification_failed")

        if (
            evidence.get("replay_id") != replay_id
            or evidence.get("version_name") != version_name
        ):
            raise ValueError("recovery_identity_mismatch")

        if status == "COMPLETED":
            if (
                evidence.get("version_sha256")
                != decision["version_sha256"]
                or evidence.get("provenance_sha256")
                != decision["provenance_sha256"]
            ):
                raise ValueError("completed_evidence_mismatch")

            result = "COMPLETED_VERIFIED"
        else:
            result = "PROCESSING_VERIFIED"

        return {
            "status": status,
            "result": result,
            "verified": True,
            "state_modified": False,
            "replay_id": replay_id,
            "version_name": version_name,
            "version_sha256": evidence["version_sha256"],
            "provenance_sha256": evidence["provenance_sha256"],
        }

if __name__ == "__main__":
    raise SystemExit("V4_RECOVERY_VERIFIER_LIBRARY_ONLY")
