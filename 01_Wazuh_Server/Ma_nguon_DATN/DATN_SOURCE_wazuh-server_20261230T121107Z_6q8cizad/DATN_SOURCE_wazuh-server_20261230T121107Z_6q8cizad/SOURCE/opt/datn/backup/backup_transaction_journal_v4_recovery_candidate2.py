#!/usr/bin/env python3
"""DATN V4 hardened transaction journal library."""

import importlib.util
import os
import stat
import secrets
from pathlib import Path

BASE = Path("/opt/datn/backup")
JOURNAL_MODULE = BASE / "backup_transaction_journal_v4.py"
LOCK_MODULE = BASE / "backup_transaction_lock_v4_hardened_candidate2.py"

JOURNAL_DIR = Path("/var/lib/datn-backup/v4-journal")
LOCK_DIR = Path("/var/lib/datn-backup/v4-replay-state")


def load_trusted_module(name, path):
    path = Path(path)

    if path.is_symlink() or not path.is_file():
        raise ValueError("UNSAFE_MODULE_PATH")

    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("UNTRUSTED_MODULE")

    spec = importlib.util.spec_from_file_location(name, path)

    if spec is None or spec.loader is None:
        raise ValueError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_lock_directory(directory):
    path = Path(directory)
    info = path.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("INVALID_LOCK_DIRECTORY")

    return path


def read_journal_locked(
    replay_id, key,
    directory=JOURNAL_DIR,
    lock_directory=LOCK_DIR
):
    lock_directory = validate_lock_directory(lock_directory)

    lock = load_trusted_module(
        "datn_v4_hardened_read_lock",
        LOCK_MODULE
    )
    journal = load_trusted_module(
        "datn_v4_hardened_read_base",
        JOURNAL_MODULE
    )

    with lock.transaction_lock(replay_id, lock_directory):
        return journal.read_journal(
            replay_id, key, directory
        )


def write_new_journal_locked(
    record, key,
    directory=JOURNAL_DIR,
    lock_directory=LOCK_DIR
):
    lock_directory = validate_lock_directory(lock_directory)

    lock = load_trusted_module(
        "datn_v4_hardened_write_lock",
        LOCK_MODULE
    )
    journal = load_trusted_module(
        "datn_v4_hardened_write_base",
        JOURNAL_MODULE
    )

    replay_id = record.get("replay_id")

    with lock.transaction_lock(replay_id, lock_directory):
        return journal.write_new_journal(
            record, key, directory
        )


def transition_journal_under_lock(
    replay_id,
    expected_status,
    new_status,
    key,
    directory=JOURNAL_DIR,
    disk_verified=False,
    completion_verified=False,
):
    """Caller must already hold the replay transaction lock."""
    journal = load_trusted_module(
        "datn_v4_recovery_journal_base",
        JOURNAL_MODULE
    )

    if journal.TRANSITIONS.get(expected_status) != new_status:
        raise ValueError("INVALID_STATUS_TRANSITION")

    if new_status == "VERIFIED" and disk_verified is not True:
        raise ValueError("DISK_VERIFICATION_REQUIRED")

    if new_status == "COMPLETED" and completion_verified is not True:
        raise ValueError("COMPLETION_VERIFICATION_REQUIRED")

    path = journal.journal_path(replay_id, directory)
    parent = path.parent

    # Authenticate and inspect the original while holding the lock.
    current = journal.read_journal(
        replay_id, key, directory
    )

    if current["status"] != expected_status:
        raise ValueError("JOURNAL_STATUS_MISMATCH")

    before = path.lstat()

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o600
    ):
        raise ValueError("UNSAFE_ORIGINAL_JOURNAL")

    identity = (before.st_dev, before.st_ino)
    signature = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )

    updated = dict(current)
    updated["status"] = new_status
    updated["updated_at_utc"] = journal.utc_now()

    signed = journal.sign_record(updated, key)
    journal.validate_record(signed)

    payload = (
        __import__("json").dumps(
            signed,
            sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    temp = parent / (".tmp_" + secrets.token_hex(16))
    fd = None
    temp_identity = None

    try:
        fd = os.open(
            str(temp),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600
        )

        opened = os.fstat(fd)
        temp_identity = (opened.st_dev, opened.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
        ):
            raise ValueError("UNSAFE_TEMP_FILE")

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            count = os.write(fd, payload[offset:])
            if count <= 0:
                raise OSError("SHORT_WRITE")
            offset += count

        os.fsync(fd)

        written = os.fstat(fd)

        if (
            (written.st_dev, written.st_ino) != temp_identity
            or written.st_size != len(payload)
            or written.st_nlink != 1
        ):
            raise ValueError("TEMP_WRITE_MISMATCH")

        os.close(fd)
        fd = None

        # Revalidate original inode and metadata immediately
        # before replacement. Cooperative writers use the same lock.
        latest = path.lstat()

        latest_signature = (
            latest.st_dev,
            latest.st_ino,
            latest.st_size,
            latest.st_mtime_ns,
            latest.st_ctime_ns,
        )

        if (
            latest_signature != signature
            or (latest.st_dev, latest.st_ino) != identity
            or not stat.S_ISREG(latest.st_mode)
            or latest.st_nlink != 1
        ):
            raise ValueError("ORIGINAL_JOURNAL_CHANGED")

        # Verify the temporary file identity before publication.
        temp_latest = temp.lstat()

        if (
            not stat.S_ISREG(temp_latest.st_mode)
            or (temp_latest.st_dev, temp_latest.st_ino)
            != temp_identity
            or temp_latest.st_nlink != 1
        ):
            raise ValueError("TEMP_FILE_CHANGED")

        os.replace(temp, path)

        dir_fd = os.open(
            str(parent),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )

        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        # Confirm the published record after directory fsync.
        published = journal.read_journal(
            replay_id, key, directory
        )

        if (
            published["status"] != new_status
            or published["hmac_sha256"] != signed["hmac_sha256"]
        ):
            raise ValueError("PUBLISHED_JOURNAL_MISMATCH")

        return published

    finally:
        if fd is not None:
            os.close(fd)

        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def transition_journal_locked(
    replay_id,
    expected_status,
    new_status,
    key,
    directory=JOURNAL_DIR,
    lock_directory=LOCK_DIR,
    disk_verified=False,
    completion_verified=False,
):
    """Acquire transaction lock before changing Journal."""
    lock_directory = validate_lock_directory(lock_directory)
    lock = load_trusted_module(
        "datn_v4_recovery_transition_lock",
        LOCK_MODULE
    )

    with lock.transaction_lock(replay_id, lock_directory):
        return transition_journal_under_lock(
            replay_id,
            expected_status,
            new_status,
            key,
            directory=directory,
            disk_verified=disk_verified,
            completion_verified=completion_verified,
        )


if __name__ == "__main__":
    raise SystemExit("V4_HARDENED_JOURNAL_LIBRARY_ONLY")
