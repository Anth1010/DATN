#!/usr/bin/env python3
"""Read-only recovery decision logic for DATN Backup V4."""

import importlib.util
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")
READER_MODULE = BASE / "backup_replay_state_reader_v4.py"

def load_reader():
    info = READER_MODULE.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("invalid_reader_permissions")

    spec = importlib.util.spec_from_file_location(
        "datn_v4_recovery_reader",
        READER_MODULE
    )

    if spec is None or spec.loader is None:
        raise ValueError("reader_load_failed")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def decide_recovery(replay_id, directory=None):
    reader = load_reader()

    if directory is None:
        directory = reader.STATE_DIR

    result = reader.read_state(replay_id, directory)
    status = result["status"]
    record = result["record"]

    if status == "NEW":
        return {
            "status": "NEW",
            "decision": "NO_TRANSACTION",
            "requires_disk_verification": False,
            "safe_to_mark_completed": False,
        }

    if status == "PROCESSING":
        return {
            "status": "PROCESSING",
            "decision": "VERIFY_ARCHIVE_BEFORE_RECOVERY",
            "requires_disk_verification": True,
            "safe_to_mark_completed": False,
        }

    if status == "COMPLETED":
        return {
            "status": "COMPLETED",
            "decision": "REVERIFY_COMPLETED_ARCHIVE",
            "requires_disk_verification": True,
            "safe_to_mark_completed": False,
            "version_name": record["version_name"],
            "version_sha256": record["version_sha256"],
            "provenance_sha256": record["provenance_sha256"],
        }

    raise ValueError("unsupported_recovery_state")

if __name__ == "__main__":
    raise SystemExit("V4_RECOVERY_DECISION_LIBRARY_ONLY")
