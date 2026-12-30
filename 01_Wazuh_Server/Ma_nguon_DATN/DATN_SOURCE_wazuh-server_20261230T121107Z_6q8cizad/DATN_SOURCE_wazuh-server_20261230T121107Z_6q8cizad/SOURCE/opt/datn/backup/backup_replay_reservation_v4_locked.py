#!/usr/bin/env python3
"""Cooperative locked replay reservation for DATN Backup V4."""

import importlib.util
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")
LOCK_MODULE = BASE / "backup_transaction_lock_v4.py"
STATE_MODULE = BASE / "backup_replay_state_v4_safe.py"

def load_trusted_module(name, path):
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

    spec = importlib.util.spec_from_file_location(name, path)

    if spec is None or spec.loader is None:
        raise ValueError("module_load_failed")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def reserve_replay_locked(replay_id, directory=None):
    locks = load_trusted_module(
        "datn_v4_reservation_lock",
        LOCK_MODULE
    )
    states = load_trusted_module(
        "datn_v4_reservation_state",
        STATE_MODULE
    )

    if directory is None:
        directory = locks.LOCK_DIR

    with locks.transaction_lock(replay_id, directory):
        current = states.inspect_state(replay_id, directory)

        if current != "NEW":
            return False

        created = states.reserve_replay_id(
            replay_id, directory
        )

        if created is not True:
            return False

        confirmed = states.inspect_state(
            replay_id, directory
        )

        if confirmed != "PROCESSING":
            raise ValueError("reservation_verification_failed")

        return True

if __name__ == "__main__":
    raise SystemExit("V4_LOCKED_RESERVATION_LIBRARY_ONLY")
