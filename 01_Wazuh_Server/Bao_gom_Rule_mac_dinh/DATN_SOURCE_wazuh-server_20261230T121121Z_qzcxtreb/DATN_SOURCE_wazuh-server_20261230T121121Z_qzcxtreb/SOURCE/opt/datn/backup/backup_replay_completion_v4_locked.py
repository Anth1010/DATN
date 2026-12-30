#!/usr/bin/env python3
"""DATN V4 replay completion with cooperative transaction locking."""

import importlib.util
import os
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")

LOCK_MODULE = BASE / "backup_transaction_lock_v4.py"
COMPLETION_MODULE = BASE / "backup_replay_completion_v4.py"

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

    spec = importlib.util.spec_from_file_location(
        name, path
    )

    if spec is None or spec.loader is None:
        raise ValueError("module_load_failed")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module

def complete_replay_locked(
    replay_id,
    version_name,
    key,
    directory=None,
):
    locks = load_trusted_module(
        "datn_v4_transaction_lock",
        LOCK_MODULE
    )

    completion = load_trusted_module(
        "datn_v4_replay_completion",
        COMPLETION_MODULE
    )

    if directory is None:
        directory = locks.LOCK_DIR

    with locks.transaction_lock(
        replay_id,
        directory
    ):
        return completion.complete_replay(
            replay_id,
            version_name,
            key,
            directory
        )

if __name__ == "__main__":
    raise SystemExit("V4_LOCKED_COMPLETION_LIBRARY_ONLY")
