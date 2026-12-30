#!/usr/bin/env python3
"""DATN V4 hardened transaction lock candidate 4."""

import errno
import fcntl
import math
import os
import re
import stat
import threading
import time
from contextlib import contextmanager
from pathlib import Path

LOCK_DIR = Path("/var/lib/datn-backup/v4-replay-state")
ID_RE = re.compile(r"^[a-f0-9]{64}$")

LOCK_TIMEOUT_SECONDS = 30.0
LOCK_POLL_INTERVAL_SECONDS = 0.05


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
        import sys
        active_error = sys.exc_info()[1]

        try:
            os.close(fd)
        except OSError as cleanup_error:
            active_error.add_note(
                "LOCK_DIRECTORY_FD_CLOSE_FAILURE: "
                + repr(cleanup_error)
            )

        raise




_LEASE_TOKEN = object()


class TransactionLockLease:
    """Read-only transaction capability with explicit revocation."""

    __slots__ = (
        "__replay_id",
        "__directory",
        "__directory_fd",
        "__lock_fd",
        "__lock_name",
        "__lock_identity",
        "__directory_identity",
        "__thread_id",
        "__active",
    )

    def __init__(
        self, token, replay_id, directory,
        directory_fd, lock_fd, lock_name,
        lock_identity, directory_identity
    ):
        if token is not _LEASE_TOKEN:
            raise ValueError("INVALID_LEASE_CONSTRUCTOR_TOKEN")

        object.__setattr__(self, "_TransactionLockLease__replay_id", replay_id)
        object.__setattr__(self, "_TransactionLockLease__directory", Path(directory))
        object.__setattr__(self, "_TransactionLockLease__directory_fd", directory_fd)
        object.__setattr__(self, "_TransactionLockLease__lock_fd", lock_fd)
        object.__setattr__(self, "_TransactionLockLease__lock_name", lock_name)
        object.__setattr__(self, "_TransactionLockLease__lock_identity", lock_identity)
        object.__setattr__(self, "_TransactionLockLease__directory_identity", directory_identity)
        object.__setattr__(self, "_TransactionLockLease__thread_id", threading.get_ident())
        object.__setattr__(self, "_TransactionLockLease__active", True)

    def __setattr__(self, name, value):
        raise AttributeError("LOCK_LEASE_IS_READ_ONLY")

    @property
    def replay_id(self):
        return self.__replay_id

    @property
    def directory(self):
        return self.__directory

    @property
    def active(self):
        return self.__active

    def _revoke(self):
        object.__setattr__(
            self, "_TransactionLockLease__active", False
        )

    def validate(self, replay_id, directory=None):
        if not self.__active:
            raise ValueError("LOCK_LEASE_REVOKED")

        if threading.get_ident() != self.__thread_id:
            raise ValueError("LOCK_LEASE_WRONG_THREAD")

        if replay_id != self.__replay_id:
            raise ValueError("LOCK_LEASE_REPLAY_ID_MISMATCH")

        if directory is not None and Path(directory) != self.__directory:
            raise ValueError("LOCK_LEASE_DIRECTORY_MISMATCH")

        lock_info = os.fstat(self.__lock_fd)
        directory_info = os.fstat(self.__directory_fd)

        if (
            not stat.S_ISREG(lock_info.st_mode)
            or (lock_info.st_dev, lock_info.st_ino) != self.__lock_identity
            or lock_info.st_nlink != 1
            or lock_info.st_uid != 0
            or lock_info.st_gid != 0
            or stat.S_IMODE(lock_info.st_mode) != 0o600
        ):
            raise ValueError("LOCK_LEASE_FD_CHANGED")

        if (
            not stat.S_ISDIR(directory_info.st_mode)
            or (directory_info.st_dev, directory_info.st_ino)
                != self.__directory_identity
            or directory_info.st_uid != 0
            or directory_info.st_gid != 0
            or stat.S_IMODE(directory_info.st_mode) != 0o700
        ):
            raise ValueError("LOCK_LEASE_DIRECTORY_FD_CHANGED")

        current_lock = os.stat(
            self.__lock_name,
            dir_fd=self.__directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(current_lock.st_mode)
            or (current_lock.st_dev, current_lock.st_ino)
                != self.__lock_identity
            or current_lock.st_nlink != 1
            or current_lock.st_uid != 0
            or current_lock.st_gid != 0
            or stat.S_IMODE(current_lock.st_mode) != 0o600
        ):
            raise ValueError("LOCK_LEASE_PATH_CHANGED")

        current_directory = os.stat(
            self.__directory, follow_symlinks=False
        )

        if (
            (current_directory.st_dev, current_directory.st_ino)
                != self.__directory_identity
        ):
            raise ValueError("LOCK_LEASE_DIRECTORY_REPLACED")

        fcntl.flock(
            self.__lock_fd,
            fcntl.LOCK_EX | fcntl.LOCK_NB,
        )

        return True


@contextmanager
def transaction_lock(replay_id, directory=LOCK_DIR, timeout=LOCK_TIMEOUT_SECONDS):
    if (
        not isinstance(replay_id, str)
        or ID_RE.fullmatch(replay_id) is None
    ):
        raise ValueError("INVALID_REPLAY_ID")

    if timeout is not None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValueError("INVALID_LOCK_TIMEOUT")

        timeout = float(timeout)

    directory = Path(directory)
    directory_fd = open_verified_directory(directory)
    lock_fd = None
    lease = None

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

        # Serialize transactions with a bounded acquisition wait.
        deadline = (
            None if timeout is None
            else time.monotonic() + timeout
        )

        while True:
            try:
                fcntl.flock(
                    lock_fd,
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
                break

            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise

                if deadline is not None:
                    remaining = deadline - time.monotonic()

                    if remaining <= 0:
                        raise TimeoutError(
                            "TRANSACTION_LOCK_TIMEOUT"
                        ) from exc

                    time.sleep(
                        min(
                            LOCK_POLL_INTERVAL_SECONDS,
                            remaining,
                        )
                    )
                else:
                    time.sleep(LOCK_POLL_INTERVAL_SECONDS)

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

        lease = TransactionLockLease(
            _LEASE_TOKEN,
            replay_id=replay_id,
            directory=directory,
            directory_fd=directory_fd,
            lock_fd=lock_fd,
            lock_name=lock_name,
            lock_identity=(info.st_dev, info.st_ino),
            directory_identity=(
                directory_info.st_dev,
                directory_info.st_ino,
            ),
        )

        lease.validate(replay_id, directory)
        yield lease

    finally:
        if lease is not None:
            lease._revoke()

        import sys

        active_error = sys.exc_info()[1]
        cleanup_errors = []

        # Attempt to close the lock FD exactly once.
        if lock_fd is not None:
            fd_to_close = lock_fd
            lock_fd = None

            try:
                os.close(fd_to_close)
            except OSError as exc:
                cleanup_errors.append(exc)

        # Always attempt to close the directory FD.
        if directory_fd is not None:
            fd_to_close = directory_fd
            directory_fd = None

            try:
                os.close(fd_to_close)
            except OSError as exc:
                cleanup_errors.append(exc)

        # Preserve the original transaction exception.
        if cleanup_errors:
            if active_error is not None:
                for cleanup_error in cleanup_errors:
                    active_error.add_note(
                        "TRANSACTION_LOCK_CLEANUP_FAILURE: "
                        + repr(cleanup_error)
                    )
            else:
                raise cleanup_errors[0]


if __name__ == "__main__":
    raise SystemExit("V4_HARDENED_TRANSACTION_LOCK_LIBRARY_ONLY")
