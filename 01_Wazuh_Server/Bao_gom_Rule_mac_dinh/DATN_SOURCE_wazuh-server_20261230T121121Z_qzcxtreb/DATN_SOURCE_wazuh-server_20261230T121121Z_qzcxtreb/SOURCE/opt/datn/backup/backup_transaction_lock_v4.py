#!/usr/bin/env python3
"""Advisory transaction lock for DATN Backup V4."""

import fcntl
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

LOCK_DIR = Path("/var/lib/datn-backup/v4-replay-state")
ID_RE = re.compile(r"^[a-f0-9]{64}$")

def validate_directory(directory):
    directory = Path(directory)
    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("invalid_transaction_lock_directory")

    return directory

@contextmanager
def transaction_lock(replay_id, directory=LOCK_DIR):
    if (
        not isinstance(replay_id, str)
        or ID_RE.fullmatch(replay_id) is None
    ):
        raise ValueError("invalid_replay_id")

    directory = validate_directory(directory)
    lock_name = replay_id + ".lock"

    directory_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    lock_fd = None

    try:
        lock_fd = os.open(
            lock_name,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd
        )

        info = os.fstat(lock_fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != 0
            or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("invalid_transaction_lock_file")

        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        current = os.stat(
            lock_name,
            dir_fd=directory_fd,
            follow_symlinks=False
        )

        if (
            current.st_dev != info.st_dev
            or current.st_ino != info.st_ino
        ):
            raise ValueError("transaction_lock_file_changed")

        yield

    finally:
        if lock_fd is not None:
            os.close(lock_fd)

        os.close(directory_fd)

if __name__ == "__main__":
    raise SystemExit("V4_TRANSACTION_LOCK_LIBRARY_ONLY")
