#!/usr/bin/env python3
"""DATN V4 hardened transaction journal library."""

import importlib.util
from contextlib import nullcontext
import os
import stat
import secrets
from pathlib import Path

BASE = Path("/opt/datn/backup")
JOURNAL_MODULE = BASE / "backup_transaction_journal_v4.py"
LOCK_MODULE = BASE / "backup_transaction_lock_v4_lease_candidate6.py"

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
    lock_directory=LOCK_DIR,
    lease=None
):
    """Read authenticated Journal using a verified transaction Lease."""

    directory = Path(directory)
    lock_directory = validate_lock_directory(lock_directory)

    lock = load_trusted_module(
        "datn_v4_hardened_read_lock",
        LOCK_MODULE
    )

    journal = load_trusted_module(
        "datn_v4_hardened_read_base",
        JOURNAL_MODULE
    )

    # Reuse the caller's Lease or acquire one for standalone reads.
    lock_context = (
        __import__("contextlib").nullcontext(lease)
        if lease is not None
        else lock.transaction_lock(replay_id, lock_directory)
    )

    with lock_context as active_lease:

        check_lease = getattr(active_lease, "validate", None)

        if not callable(check_lease):
            raise ValueError("READ_LEASE_REQUIRED")

        check_lease(replay_id, lock_directory)

        before = directory.lstat()

        if (
            not stat.S_ISDIR(before.st_mode)
            or before.st_uid != 0
            or before.st_gid != 0
            or stat.S_IMODE(before.st_mode) != 0o700
        ):
            raise ValueError("INVALID_JOURNAL_DIRECTORY")

        flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
        )

        directory_fd = os.open(directory, flags)

        try:
            opened = os.fstat(directory_fd)

            if (
                not stat.S_ISDIR(opened.st_mode)
                or (opened.st_dev, opened.st_ino)
                != (before.st_dev, before.st_ino)
                or opened.st_uid != 0
                or opened.st_gid != 0
                or stat.S_IMODE(opened.st_mode) != 0o700
            ):
                raise ValueError("JOURNAL_DIRECTORY_CHANGED")

            current = os.stat(
                directory,
                follow_symlinks=False,
            )

            if (
                (current.st_dev, current.st_ino)
                != (opened.st_dev, opened.st_ino)
            ):
                raise ValueError("JOURNAL_DIRECTORY_REPLACED")

            # Use the same safe reader as Transition and Publication.
            record = read_journal_at(
                directory_fd,
                replay_id + ".json",
                replay_id,
                key,
                journal,
            )

            # Revalidate directory pathname after reading.
            final_dir = os.stat(
                directory,
                follow_symlinks=False,
            )

            if (
                (final_dir.st_dev, final_dir.st_ino)
                != (opened.st_dev, opened.st_ino)
            ):
                raise ValueError("JOURNAL_DIRECTORY_REPLACED")

            # Revalidate the transaction Lease after reading.
            check_lease(replay_id, lock_directory)

            return record

        finally:
            import sys

            active_error = sys.exc_info()[1]
            fd_to_close = directory_fd
            directory_fd = None

            try:
                os.close(fd_to_close)
            except OSError as cleanup_error:
                if active_error is not None:
                    active_error.add_note(
                        "JOURNAL_READER_DIRECTORY_CLOSE_FAILURE: "
                        + repr(cleanup_error)
                    )
                else:
                    raise



def write_new_journal_locked(
    record,
    key,
    directory=JOURNAL_DIR,
    lock_directory=LOCK_DIR,
    lease=None,
):
    """Create Journal using a verified transaction Lease."""

    import json

    if not isinstance(record, dict):
        raise ValueError("INVALID_JOURNAL_OBJECT")

    lock_directory = validate_lock_directory(lock_directory)
    directory = Path(directory)

    lock = load_trusted_module(
        "datn_v4_hardened_write_lock",
        LOCK_MODULE,
    )

    journal = load_trusted_module(
        "datn_v4_hardened_write_base",
        JOURNAL_MODULE,
    )

    replay_id = journal.validate_id(record.get("replay_id"))

    if record.get("status") != "PREPARED":
        raise ValueError("INITIAL_STATUS_MUST_BE_PREPARED")

    # Validate and authenticate before touching the filesystem.
    signed = journal.sign_record(record, key)
    journal.validate_record(signed)

    if signed["replay_id"] != replay_id:
        raise ValueError("JOURNAL_IDENTITY_MISMATCH")

    filename = replay_id + ".json"

    payload = (
        json.dumps(
            signed,
            sort_keys=True,
            separators=(",", ":"),
        ) + "\n"
    ).encode("utf-8")

    # A supplied Lease must be validated, never inferred from a flag.
    lock_context = (
        nullcontext(lease)
        if lease is not None
        else lock.transaction_lock(replay_id, lock_directory)
    )

    with lock_context as active_lease:

        check_lease = getattr(active_lease, "validate", None)

        if not callable(check_lease):
            raise ValueError("CREATE_LEASE_REQUIRED")

        check_lease(replay_id, lock_directory)

        before_dir = directory.lstat()

        if (
            not stat.S_ISDIR(before_dir.st_mode)
            or before_dir.st_uid != 0
            or before_dir.st_gid != 0
            or stat.S_IMODE(before_dir.st_mode) != 0o700
        ):
            raise ValueError("INVALID_JOURNAL_DIRECTORY")

        directory_fd = os.open(
            directory,
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC,
        )

        fd = None
        identity = None
        temp_name = None
        published = False

        try:
            opened_dir = os.fstat(directory_fd)

            if (
                not stat.S_ISDIR(opened_dir.st_mode)
                or (opened_dir.st_dev, opened_dir.st_ino)
                != (before_dir.st_dev, before_dir.st_ino)
                or opened_dir.st_uid != 0
                or opened_dir.st_gid != 0
                or stat.S_IMODE(opened_dir.st_mode) != 0o700
            ):
                raise ValueError("JOURNAL_DIRECTORY_CHANGED")

            current_dir = os.stat(
                directory,
                follow_symlinks=False,
            )

            if (
                (current_dir.st_dev, current_dir.st_ino)
                != (opened_dir.st_dev, opened_dir.st_ino)
            ):
                raise ValueError("JOURNAL_DIRECTORY_REPLACED")

            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | os.O_CLOEXEC
            )

            for _ in range(32):
                candidate = ".tmp_journal_" + secrets.token_hex(16)

                try:
                    fd = os.open(
                        candidate,
                        flags,
                        0o600,
                        dir_fd=directory_fd,
                    )
                    temp_name = candidate
                    break

                except FileExistsError:
                    continue

            if fd is None:
                raise RuntimeError("JOURNAL_TEMP_NAME_EXHAUSTED")

            opened = os.fstat(fd)
            identity = (opened.st_dev, opened.st_ino)

            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
            ):
                raise ValueError("UNSAFE_CREATED_JOURNAL")

            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)

            secured = os.fstat(fd)

            if (
                secured.st_uid != 0
                or secured.st_gid != 0
                or stat.S_IMODE(secured.st_mode) != 0o600
                or (secured.st_dev, secured.st_ino) != identity
                or secured.st_nlink != 1
            ):
                raise ValueError("JOURNAL_SECURITY_MISMATCH")

            offset = 0

            while offset < len(payload):
                written = os.write(fd, payload[offset:])

                if written <= 0:
                    raise OSError("JOURNAL_SHORT_WRITE")

                offset += written

            os.fsync(fd)

            final = os.fstat(fd)

            if (
                (final.st_dev, final.st_ino) != identity
                or final.st_size != len(payload)
                or final.st_nlink != 1
                or final.st_uid != 0
                or final.st_gid != 0
                or stat.S_IMODE(final.st_mode) != 0o600
            ):
                raise ValueError("JOURNAL_WRITE_MISMATCH")

            published_entry = os.stat(
                temp_name,
                dir_fd=directory_fd,
                follow_symlinks=False,
            )

            if (
                not stat.S_ISREG(published_entry.st_mode)
                or (published_entry.st_dev, published_entry.st_ino)
                != identity
                or published_entry.st_nlink != 1
                or published_entry.st_uid != 0
                or published_entry.st_gid != 0
                or stat.S_IMODE(published_entry.st_mode) != 0o600
                or published_entry.st_size != len(payload)
            ):
                raise ValueError("JOURNAL_TEMP_PATH_CHANGED")

            # Read back the newly written temporary Journal.
            read_back = read_journal_at(
                directory_fd,
                temp_name,
                replay_id,
                key,
                journal,
            )

            if read_back != signed:
                raise ValueError("JOURNAL_READBACK_MISMATCH")

            # Publish without replacing an existing Journal.
            # Both names are inside the same filesystem directory.
            # Validate the same Lease immediately before publication.
            check_lease(replay_id, lock_directory)

            os.link(
                temp_name,
                filename,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
                follow_symlinks=False,
            )

            published = True

            final_entry = os.stat(
                filename,
                dir_fd=directory_fd,
                follow_symlinks=False,
            )

            if (
                not stat.S_ISREG(final_entry.st_mode)
                or (final_entry.st_dev, final_entry.st_ino) != identity
                or final_entry.st_nlink != 2
                or final_entry.st_uid != 0
                or final_entry.st_gid != 0
                or stat.S_IMODE(final_entry.st_mode) != 0o600
                or final_entry.st_size != len(payload)
            ):
                raise ValueError("JOURNAL_PUBLICATION_MISMATCH")

            # Persist the new Journal directory entry.
            os.fsync(directory_fd)

            # Remove only the temporary hard link.
            os.unlink(
                temp_name,
                dir_fd=directory_fd,
            )
            temp_name = None

            # The official Journal was already directory-fsynced.
            # A failure here concerns durability of temporary-link
            # removal, not whether official publication occurred.
            try:
                os.fsync(directory_fd)
            except OSError as exc:
                exc.add_note(
                    "JOURNAL_PUBLICATION_COMMITTED_"
                    "TEMPORARY_LINK_REMOVAL_DURABILITY_UNCONFIRMED"
                )
                raise

            # Verify that the directory pathname still identifies
            # the exact directory inode retained by the FD.
            final_dir = os.stat(
                directory,
                follow_symlinks=False,
            )

            if (
                not stat.S_ISDIR(final_dir.st_mode)
                or (final_dir.st_dev, final_dir.st_ino)
                != (opened_dir.st_dev, opened_dir.st_ino)
                or final_dir.st_uid != 0
                or final_dir.st_gid != 0
                or stat.S_IMODE(final_dir.st_mode) != 0o700
            ):
                raise ValueError("JOURNAL_DIRECTORY_REPLACED")

            return signed

        finally:
            import sys

            active_error = sys.exc_info()[1]
            cleanup_errors = []

            # Close Writer FD exactly once.
            if fd is not None:
                fd_to_close = fd
                fd = None

                try:
                    os.close(fd_to_close)
                except OSError as exc:
                    cleanup_errors.append(exc)

            # Reconcile temporary and official names by exact inode.
            if temp_name is not None and identity is not None:
                try:
                    temporary = os.stat(
                        temp_name,
                        dir_fd=directory_fd,
                        follow_symlinks=False,
                    )

                    safe_temporary = (
                        stat.S_ISREG(temporary.st_mode)
                        and (temporary.st_dev, temporary.st_ino)
                        == identity
                        and temporary.st_uid == 0
                        and temporary.st_gid == 0
                        and stat.S_IMODE(temporary.st_mode) == 0o600
                        and temporary.st_size == len(payload)
                    )

                    if not safe_temporary:
                        raise OSError(
                            "WRITER_TEMP_IDENTITY_MISMATCH"
                        )

                    if temporary.st_nlink == 1:
                        # No official hard link was created.
                        os.unlink(
                            temp_name,
                            dir_fd=directory_fd,
                        )
                        os.fsync(directory_fd)

                    elif temporary.st_nlink == 2:
                        try:
                            official = os.stat(
                                filename,
                                dir_fd=directory_fd,
                                follow_symlinks=False,
                            )
                        except FileNotFoundError:
                            official = None

                        same_published_inode = (
                            official is not None
                            and stat.S_ISREG(official.st_mode)
                            and (official.st_dev, official.st_ino)
                            == identity
                            and official.st_nlink == 2
                            and official.st_uid == 0
                            and official.st_gid == 0
                            and stat.S_IMODE(official.st_mode) == 0o600
                            and official.st_size == len(payload)
                        )

                        if not same_published_inode:
                            raise OSError(
                                "WRITER_PUBLICATION_IDENTITY_MISMATCH"
                            )

                        # The official name references the exact
                        # inode created by this Writer.
                        # Remove only the temporary hard link.
                        os.unlink(
                            temp_name,
                            dir_fd=directory_fd,
                        )

                        # Persist the reconciled namespace.
                        os.fsync(directory_fd)

                        if active_error is not None:
                            active_error.add_note(
                                "JOURNAL_PUBLICATION_COMMITTED_BEFORE_EXCEPTION"
                            )

                    else:
                        raise OSError(
                            "WRITER_TEMP_UNEXPECTED_LINK_COUNT"
                        )

                except FileNotFoundError:
                    pass
                except OSError as exc:
                    cleanup_errors.append(exc)

            # Always attempt to close the directory FD.
            fd_to_close = directory_fd
            directory_fd = None

            try:
                os.close(fd_to_close)
            except OSError as exc:
                cleanup_errors.append(exc)

            # Preserve the original operational exception.
            if cleanup_errors:
                if active_error is not None:
                    for cleanup_error in cleanup_errors:
                        active_error.add_note(
                            "JOURNAL_WRITER_CLEANUP_FAILURE: "
                            + repr(cleanup_error)
                        )
                else:
                    raise cleanup_errors[0]

def read_journal_at(
    directory_fd,
    name,
    replay_id,
    key,
    journal,
):
    """Read and authenticate Journal through a retained directory FD."""

    import json

    journal.validate_id(replay_id)

    official_name = replay_id + ".json"

    temporary_name = (
        isinstance(name, str)
        and len(name) == 45
        and name.startswith(".tmp_journal_")
        and all(
            character in "0123456789abcdef"
            for character in name[13:]
        )
    )

    if (
        not isinstance(name, str)
        or not (
            name == official_name
            or temporary_name
        )
    ):
        raise ValueError("INVALID_JOURNAL_NAME")

    before = os.stat(
        name,
        dir_fd=directory_fd,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_size > 8192
        or before.st_size == 0
    ):
        raise ValueError("UNSAFE_JOURNAL_FILE")

    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC
    )

    fd = os.open(
        name,
        flags,
        dir_fd=directory_fd,
    )

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o600
            or (opened.st_dev, opened.st_ino)
            != (before.st_dev, before.st_ino)
            or opened.st_size > 8192
        ):
            raise ValueError("JOURNAL_CHANGED")

        chunks = []
        total = 0

        while True:
            block = os.read(fd, 8193 - total)

            if not block:
                break

            chunks.append(block)
            total += len(block)

            if total > 8192:
                raise ValueError("JOURNAL_TOO_LARGE")

        data = b"".join(chunks)
        after = os.fstat(fd)

        if (
            opened.st_dev != after.st_dev
            or opened.st_ino != after.st_ino
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
            or len(data) != after.st_size
        ):
            raise ValueError("JOURNAL_CHANGED_DURING_READ")

        current = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            current.st_dev != after.st_dev
            or current.st_ino != after.st_ino
            or current.st_nlink != 1
            or current.st_uid != 0
            or current.st_gid != 0
            or stat.S_IMODE(current.st_mode) != 0o600
        ):
            raise ValueError("JOURNAL_PATH_CHANGED")

    finally:
        import sys

        active_error = sys.exc_info()[1]
        fd_to_close = fd
        fd = None

        try:
            os.close(fd_to_close)
        except OSError as cleanup_error:
            if active_error is not None:
                active_error.add_note(
                    "JOURNAL_FILE_CLOSE_FAILURE: "
                    + repr(cleanup_error)
                )
            else:
                raise

    try:
        record = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=journal.no_duplicate_keys,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("INVALID_JOURNAL_JSON") from exc

    if not isinstance(record, dict):
        raise ValueError("INVALID_JOURNAL_OBJECT")

    if record.get("replay_id") != replay_id:
        raise ValueError("REPLAY_ID_MISMATCH")

    if not journal.verify_record(record, key):
        raise ValueError("JOURNAL_HMAC_INVALID")

    return record


def transition_journal_under_lock(
    replay_id,
    expected_status,
    new_status,
    key,
    directory=JOURNAL_DIR,
    disk_verified=False,
    completion_verified=False,
    lease=None,
    lock_directory=LOCK_DIR,
):
    """Publish an authenticated Journal under a verified transaction Lease."""

    if lease is None:
        raise ValueError("TRANSITION_LEASE_REQUIRED")

    check_lease = getattr(lease, "validate", None)

    if not callable(check_lease):
        raise ValueError("INVALID_TRANSITION_LEASE")

    check_lease(replay_id, lock_directory)

    journal = load_trusted_module(
        "datn_v4_recovery_journal_base",
        JOURNAL_MODULE,
    )

    if journal.TRANSITIONS.get(expected_status) != new_status:
        raise ValueError("INVALID_STATUS_TRANSITION")

    if new_status == "VERIFIED" and disk_verified is not True:
        raise ValueError("DISK_VERIFICATION_REQUIRED")

    if new_status == "COMPLETED" and completion_verified is not True:
        raise ValueError("COMPLETION_VERIFICATION_REQUIRED")

    path = journal.journal_path(replay_id, directory)
    parent = path.parent
    name = path.name

    if not name or name in (".", ".."):
        raise ValueError("INVALID_JOURNAL_NAME")

    # Retain the exact verified Journal directory inode.
    before_dir = parent.lstat()

    if (
        not stat.S_ISDIR(before_dir.st_mode)
        or before_dir.st_uid != 0
        or before_dir.st_gid != 0
        or stat.S_IMODE(before_dir.st_mode) != 0o700
    ):
        raise ValueError("INVALID_JOURNAL_DIRECTORY")

    directory_fd = os.open(
        parent,
        os.O_RDONLY | os.O_DIRECTORY |
        os.O_NOFOLLOW | os.O_CLOEXEC,
    )

    fd = None
    temp_name = None
    temp_identity = None
    published = False

    try:
        opened_dir = os.fstat(directory_fd)

        if (
            not stat.S_ISDIR(opened_dir.st_mode)
            or (opened_dir.st_dev, opened_dir.st_ino)
            != (before_dir.st_dev, before_dir.st_ino)
            or opened_dir.st_uid != 0
            or opened_dir.st_gid != 0
            or stat.S_IMODE(opened_dir.st_mode) != 0o700
        ):
            raise ValueError("JOURNAL_DIRECTORY_CHANGED")

        current_dir = os.stat(parent, follow_symlinks=False)

        if (
            (current_dir.st_dev, current_dir.st_ino)
            != (opened_dir.st_dev, opened_dir.st_ino)
        ):
            raise ValueError("JOURNAL_DIRECTORY_REPLACED")

        # Authenticate original Journal.
        current = read_journal_at(
            directory_fd,
            name,
            replay_id,
            key,
            journal,
        )

        if current["status"] != expected_status:
            raise ValueError("JOURNAL_STATUS_MISMATCH")

        before = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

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

        import json

        payload = (
            json.dumps(
                signed,
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n"
        ).encode("utf-8")

        # Create temporary file inside the retained directory.
        for _ in range(32):
            candidate = ".tmp_" + secrets.token_hex(16)

            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                    os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory_fd,
                )
                temp_name = candidate
                break
            except FileExistsError:
                continue

        if fd is None:
            raise RuntimeError("TEMPORARY_NAME_EXHAUSTED")

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        temp_info = os.fstat(fd)
        temp_identity = (temp_info.st_dev, temp_info.st_ino)

        if (
            not stat.S_ISREG(temp_info.st_mode)
            or temp_info.st_nlink != 1
            or temp_info.st_uid != 0
            or temp_info.st_gid != 0
            or stat.S_IMODE(temp_info.st_mode) != 0o600
        ):
            raise ValueError("UNSAFE_TEMP_FILE")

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

        fd_to_close = fd
        fd = None
        os.close(fd_to_close)

        # Revalidate original Journal immediately before publication.
        latest = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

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
            or latest.st_uid != 0
            or latest.st_gid != 0
            or stat.S_IMODE(latest.st_mode) != 0o600
        ):
            raise ValueError("ORIGINAL_JOURNAL_CHANGED")

        temp_latest = os.stat(
            temp_name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(temp_latest.st_mode)
            or (temp_latest.st_dev, temp_latest.st_ino)
            != temp_identity
            or temp_latest.st_nlink != 1
            or temp_latest.st_uid != 0
            or temp_latest.st_gid != 0
            or stat.S_IMODE(temp_latest.st_mode) != 0o600
        ):
            raise ValueError("TEMP_FILE_CHANGED")

        # Validate the same Lease immediately before publication.
        check_lease(replay_id, lock_directory)

        # Atomic publication within the retained directory inode.
        os.replace(
            temp_name,
            name,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
        )

        published = True
        temp_name = None

        try:
            os.fsync(directory_fd)

        except OSError as exc:
            exc.add_note(
                "JOURNAL_PUBLICATION_VISIBLE_DURABILITY_UNCONFIRMED"
            )
            raise

        # Confirm exact published inode and permissions.
        final_info = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(final_info.st_mode)
            or (final_info.st_dev, final_info.st_ino)
            != temp_identity
            or final_info.st_nlink != 1
            or final_info.st_uid != 0
            or final_info.st_gid != 0
            or stat.S_IMODE(final_info.st_mode) != 0o600
            or final_info.st_size != len(payload)
        ):
            raise ValueError("PUBLISHED_JOURNAL_IDENTITY_MISMATCH")

        # Verify directory pathname still references retained inode.
        current_dir = os.stat(parent, follow_symlinks=False)

        if (
            (current_dir.st_dev, current_dir.st_ino)
            != (opened_dir.st_dev, opened_dir.st_ino)
        ):
            raise ValueError("JOURNAL_DIRECTORY_REPLACED")

        # Authenticate the published Journal.
        result = read_journal_at(
            directory_fd,
            name,
            replay_id,
            key,
            journal,
        )

        if (
            result["status"] != new_status
            or result["hmac_sha256"] != signed["hmac_sha256"]
        ):
            raise ValueError("PUBLISHED_JOURNAL_MISMATCH")

        return result

    finally:
        import sys

        active_error = sys.exc_info()[1]
        cleanup_errors = []

        # Close temporary file FD exactly once.
        if fd is not None:
            fd_to_close = fd
            fd = None

            try:
                os.close(fd_to_close)
            except OSError as exc:
                cleanup_errors.append(exc)

        # Remove only the exact temporary inode created by Transition.
        if temp_name is not None and temp_identity is not None:
            try:
                current_temp = os.stat(
                    temp_name,
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )

                if (
                    stat.S_ISREG(current_temp.st_mode)
                    and (current_temp.st_dev, current_temp.st_ino)
                    == temp_identity
                    and current_temp.st_nlink == 1
                    and current_temp.st_uid == 0
                    and current_temp.st_gid == 0
                    and stat.S_IMODE(current_temp.st_mode) == 0o600
                ):
                    os.unlink(
                        temp_name,
                        dir_fd=directory_fd,
                    )
                    os.fsync(directory_fd)

                else:
                    cleanup_errors.append(
                        OSError("TRANSITION_TEMP_IDENTITY_MISMATCH")
                    )

            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_errors.append(exc)

        # Always attempt directory FD cleanup.
        fd_to_close = directory_fd
        directory_fd = None

        try:
            os.close(fd_to_close)
        except OSError as exc:
            cleanup_errors.append(exc)

        # Preserve the original operational exception.
        if cleanup_errors:
            if active_error is not None:
                for cleanup_error in cleanup_errors:
                    active_error.add_note(
                        "JOURNAL_TRANSITION_CLEANUP_FAILURE: "
                        + repr(cleanup_error)
                    )
            else:
                raise cleanup_errors[0]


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

    with lock.transaction_lock(replay_id, lock_directory) as lease:
        return transition_journal_under_lock(
            replay_id,
            expected_status,
            new_status,
            key,
            directory=directory,
            disk_verified=disk_verified,
            completion_verified=completion_verified,
            lease=lease,
            lock_directory=lock_directory,
        )


if __name__ == "__main__":
    raise SystemExit("V4_HARDENED_JOURNAL_LIBRARY_ONLY")
