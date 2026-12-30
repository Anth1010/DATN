#!/usr/bin/env python3
"""DATN V4 hardened transaction lock candidate 2."""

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
        raise ValueError("INVALID_TRANSACTION_LOCK_DIRECTORY")

    return directory


def open_verified_directory(directory):
    """Open and retain the exact verified directory inode."""

    directory = Path(directory)
    before = directory.lstat()

    if (
        not stat.S_ISDIR(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        raise ValueError("INVALID_TRANSACTION_LOCK_DIRECTORY")

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    fd = os.open(directory, flags)

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISDIR(opened.st_mode)
            or (opened.st_dev, opened.st_ino)
            != (before.st_dev, before.st_ino)
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError("LOCK_DIRECTORY_CHANGED")

        current = os.stat(directory, follow_symlinks=False)

        if (
            not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino)
            != (opened.st_dev, opened.st_ino)
        ):
            raise ValueError("LOCK_DIRECTORY_REPLACED")

        return fd

    except BaseException:
        os.close(fd)
        raise


@contextmanager
def transaction_lock(replay_id, directory=LOCK_DIR):
    if (
        not isinstance(replay_id, str)
        or ID_RE.fullmatch(replay_id) is None
    ):
        raise ValueError("INVALID_REPLAY_ID")

    directory = Path(directory)
    directory_fd = open_verified_directory(directory)
    lock_fd = None

    try:
        lock_name = replay_id + ".lock"

        flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK
        )

        lock_fd = os.open(
            lock_name,
            flags,
            0o600,
            dir_fd=directory_fd,
        )

        info = os.fstat(lock_fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != 0
            or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("INVALID_TRANSACTION_LOCK_FILE")

        # Serialize all cooperating transactions for this replay ID.
        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        current = os.stat(
            lock_name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(current.st_mode)
            or current.st_nlink != 1
            or current.st_uid != 0
            or current.st_gid != 0
            or stat.S_IMODE(current.st_mode) != 0o600
            or (current.st_dev, current.st_ino)
            != (info.st_dev, info.st_ino)
        ):
            raise ValueError("TRANSACTION_LOCK_FILE_CHANGED")

        # Ensure the pathname still refers to the locked directory.
        directory_info = os.fstat(directory_fd)
        current_directory = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            (current_directory.st_dev, current_directory.st_ino)
            != (directory_info.st_dev, directory_info.st_ino)
        ):
            raise ValueError("LOCK_DIRECTORY_REPLACED")

        yield

    finally:
        if lock_fd is not None:
            os.close(lock_fd)

        os.close(directory_fd)


if __name__ == "__main__":
    raise SystemExit("V4_HARDENED_TRANSACTION_LOCK_LIBRARY_ONLY")
