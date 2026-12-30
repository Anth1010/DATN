#!/usr/bin/env python3
"""DATN V4 hardened completion candidate 2."""

import hashlib
import importlib.util
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path("/var/lib/datn-backup/v4-replay-state")

BASE = Path("/opt/datn/backup")

DISK_VERIFIER_PATH = (
    BASE / "backup_disk_verifier_v4_hardened_candidate3.py"
)

ID_RE = re.compile(r"^[a-f0-9]{64}$")
VERSION_RE = re.compile(
    r"^KhachHang_[A-Za-z0-9_-]+\.txt$"
)

MAX_STATE_BYTES = 4096

PROCESSING_FIELDS = {
    "schema_version",
    "replay_id",
    "status",
    "created_at_utc",
}

COMPLETED_FIELDS = PROCESSING_FIELDS | {
    "completed_at_utc",
    "version_name",
    "version_sha256",
    "provenance_sha256",
}


def no_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value

    return result


def load_disk_verifier():
    path = DISK_VERIFIER_PATH
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("UNTRUSTED_DISK_VERIFIER")

    spec = importlib.util.spec_from_file_location(
        "datn_v4_hardened_disk_verifier",
        path,
    )

    if spec is None or spec.loader is None:
        raise ValueError("DISK_VERIFIER_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def open_state_directory(directory):
    directory = Path(directory)
    before = directory.lstat()

    if (
        not stat.S_ISDIR(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_STATE_DIRECTORY")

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
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError("STATE_DIRECTORY_CHANGED")

        current = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            current.st_dev != opened.st_dev
            or current.st_ino != opened.st_ino
            or not stat.S_ISDIR(current.st_mode)
        ):
            raise ValueError("STATE_DIRECTORY_REPLACED")

        return fd

    except BaseException:
        import sys
        active_error = sys.exc_info()[1]

        try:
            os.close(fd)
        except OSError as cleanup_error:
            active_error.add_note(
                "DIRECTORY_FD_CLOSE_FAILURE: " + repr(cleanup_error)
            )

        raise


def verify_directory_path(directory, directory_fd):
    opened = os.fstat(directory_fd)
    current = os.stat(
        directory,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISDIR(current.st_mode)
        or current.st_dev != opened.st_dev
        or current.st_ino != opened.st_ino
        or current.st_uid != 0
        or current.st_gid != 0
        or stat.S_IMODE(current.st_mode) != 0o700
    ):
        raise ValueError("STATE_DIRECTORY_PATH_CHANGED")


def read_state_at(directory_fd, filename, replay_id):
    if (
        not isinstance(filename, str)
        or filename != replay_id + ".json"
    ):
        raise ValueError("INVALID_STATE_FILENAME")

    before = os.stat(
        filename,
        dir_fd=directory_fd,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_size <= 0
        or before.st_size > MAX_STATE_BYTES
    ):
        raise ValueError("UNSAFE_STATE_FILE")

    fd = os.open(
        filename,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )

    try:
        opened = os.fstat(fd)

        identity = (before.st_dev, before.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o600
            or (opened.st_dev, opened.st_ino) != identity
        ):
            raise ValueError("STATE_FILE_CHANGED")

        chunks = []
        total = 0

        while True:
            block = os.read(
                fd,
                min(4096, MAX_STATE_BYTES + 1 - total),
            )

            if not block:
                break

            total += len(block)

            if total > MAX_STATE_BYTES:
                raise ValueError("STATE_FILE_TOO_LARGE")

            chunks.append(block)

        after = os.fstat(fd)

        current = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            (after.st_dev, after.st_ino) != identity
            or (current.st_dev, current.st_ino) != identity
            or after.st_nlink != 1
            or after.st_uid != 0
            or after.st_gid != 0
            or stat.S_IMODE(after.st_mode) != 0o600
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
            or total != opened.st_size
        ):
            raise ValueError("STATE_CHANGED_DURING_READ")

        data = b"".join(chunks)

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
                    "STATE_READ_FD_CLOSE_FAILURE: "
                    + repr(cleanup_error)
                )
            else:
                raise

    try:
        record = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=no_duplicate_keys,
            parse_constant=lambda value: (
                (_ for _ in ()).throw(
                    ValueError("INVALID_JSON_CONSTANT")
                )
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("INVALID_STATE_JSON") from exc

    if not isinstance(record, dict):
        raise ValueError("INVALID_STATE_RECORD")

    return record, identity, data


def validate_processing(record, replay_id):
    if (
        set(record) != PROCESSING_FIELDS
        or type(record["schema_version"]) is not int
        or record["schema_version"] != 1
        or record["replay_id"] != replay_id
        or record["status"] != "PROCESSING"
    ):
        raise ValueError("INVALID_PROCESSING_RECORD")

    created = record["created_at_utc"]

    if not isinstance(created, str):
        raise ValueError("INVALID_CREATED_TIMESTAMP")

    try:
        parsed = datetime.strptime(
            created, "%Y-%m-%dT%H:%M:%SZ"
        )

        if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != created:
            raise ValueError("INVALID_CREATED_TIMESTAMP")

    except ValueError as exc:
        raise ValueError("INVALID_CREATED_TIMESTAMP") from exc


def write_all(fd, payload):
    offset = 0

    while offset < len(payload):
        written = os.write(fd, payload[offset:])

        if written <= 0:
            raise OSError("COMPLETION_SHORT_WRITE")

        offset += written


def complete_replay(
    replay_id,
    version_name,
    key,
    directory=STATE_DIR,
    *,
    lease=None,
    lock_directory=STATE_DIR,
):
    """Complete a replay under a caller-held transaction lock.

    This function deliberately does not acquire another transaction lock.
    """

    if (
        not isinstance(replay_id, str)
        or not ID_RE.fullmatch(replay_id)
    ):
        raise ValueError("INVALID_REPLAY_ID")

    if (
        not isinstance(version_name, str)
        or not VERSION_RE.fullmatch(version_name)
    ):
        raise ValueError("INVALID_VERSION_NAME")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    # A caller-held Lock6 Lease is mandatory.
    check_lease = getattr(lease, "validate", None)

    if not callable(check_lease):
        raise ValueError("COMPLETION_LEASE_REQUIRED")

    check_lease(replay_id, lock_directory)

    directory = Path(directory)
    filename = replay_id + ".json"

    directory_fd = open_state_directory(directory)
    temporary_fd = None
    temporary_name = None
    replaced = False

    try:
        original, original_identity, original_bytes = read_state_at(
            directory_fd,
            filename,
            replay_id,
        )

        validate_processing(original, replay_id)

        verify_directory_path(directory, directory_fd)

        verifier = load_disk_verifier()

        evidence = verifier.verify_archive(
            version_name,
            replay_id,
            key,
        )

        required_flags = (
            "source_verified",
            "version_verified",
            "manifest_verified",
            "provenance_verified",
        )

        if not all(
            evidence.get(field) is True
            for field in required_flags
        ):
            raise ValueError("DISK_VERIFICATION_FAILED")

        if (
            evidence.get("replay_id") != replay_id
            or evidence.get("version_name") != version_name
        ):
            raise ValueError("VERIFICATION_IDENTITY_MISMATCH")

        completed_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        completed = {
            "schema_version": 1,
            "replay_id": replay_id,
            "status": "COMPLETED",
            "created_at_utc": original["created_at_utc"],
            "completed_at_utc": completed_at,
            "version_name": version_name,
            "version_sha256": evidence["version_sha256"],
            "provenance_sha256": evidence["provenance_sha256"],
        }

        payload = (
            json.dumps(
                completed,
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n"
        ).encode("utf-8")

        for attempt in range(5):
            candidate_name = ".completion_" + uuid.uuid4().hex

            try:
                temporary_fd = os.open(
                    candidate_name,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory_fd,
                )

                temporary_name = candidate_name
                break

            except FileExistsError:
                continue

        if temporary_fd is None:
            raise RuntimeError("TEMPORARY_NAME_EXHAUSTED")

        os.fchmod(temporary_fd, 0o600)
        write_all(temporary_fd, payload)
        os.fsync(temporary_fd)

        temporary_info = os.fstat(temporary_fd)

        if (
            not stat.S_ISREG(temporary_info.st_mode)
            or temporary_info.st_nlink != 1
            or temporary_info.st_uid != 0
            or temporary_info.st_gid != 0
            or stat.S_IMODE(temporary_info.st_mode) != 0o600
            or temporary_info.st_size != len(payload)
        ):
            raise ValueError("UNSAFE_COMPLETION_TEMPORARY")

        fd_to_close = temporary_fd
        temporary_fd = None
        os.close(fd_to_close)

        verify_directory_path(directory, directory_fd)

        # Revalidate the exact original State immediately before replace.
        latest = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            (latest.st_dev, latest.st_ino) != original_identity
            or not stat.S_ISREG(latest.st_mode)
            or latest.st_nlink != 1
            or latest.st_uid != 0
            or latest.st_gid != 0
            or stat.S_IMODE(latest.st_mode) != 0o600
        ):
            raise ValueError("PROCESSING_STATE_REPLACED")

        # Revalidate the exact transaction Lease immediately
        # before publishing the completed State.
        check_lease(replay_id, lock_directory)

        # Atomic replacement inside the already verified directory.
        os.replace(
            temporary_name,
            filename,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
        )

        replaced = True

        # Persist the published State directory entry first.
        # If fsync fails, publication durability remains unconfirmed.
        os.fsync(directory_fd)

        # Validate the same transaction Lease after persistence.
        check_lease(replay_id, lock_directory)

        # Read back the published object and verify exact bytes.
        published, published_identity, published_bytes = read_state_at(
            directory_fd,
            filename,
            replay_id,
        )

        if (
            published != completed
            or published_bytes != payload
            or published["status"] != "COMPLETED"
            or published_identity != (
                temporary_info.st_dev,
                temporary_info.st_ino,
            )
        ):
            raise ValueError("COMPLETION_PUBLICATION_MISMATCH")

        verify_directory_path(directory, directory_fd)

        # Final capability check after publication and read-back.
        check_lease(replay_id, lock_directory)

        return {
            "status": "COMPLETED",
            "replay_id": replay_id,
            "version_name": version_name,
            "version_sha256": evidence["version_sha256"],
            "provenance_sha256": evidence["provenance_sha256"],
            "state_modified": True,
            "publication_verified": True,
        }

    finally:
        import sys

        active_error = sys.exc_info()[1]
        cleanup_errors = []

        # Always attempt to close the temporary file descriptor.
        if temporary_fd is not None:
            fd_to_close = temporary_fd
            temporary_fd = None

            try:
                os.close(fd_to_close)
            except OSError as exc:
                cleanup_errors.append(exc)

        # Only remove the temporary entry if atomic replacement
        # has not already published it as the final State.
        if temporary_name is not None and not replaced:
            removed = False

            try:
                os.unlink(
                    temporary_name,
                    dir_fd=directory_fd,
                )
                removed = True

            except FileNotFoundError:
                pass

            except OSError as exc:
                cleanup_errors.append(exc)

            # Persist successful cleanup of the temporary entry.
            if removed:
                try:
                    os.fsync(directory_fd)
                except OSError as exc:
                    cleanup_errors.append(exc)

        # Always attempt to close the retained directory FD.
        try:
            os.close(directory_fd)
        except OSError as exc:
            cleanup_errors.append(exc)

        # Never replace the original operational exception with
        # a secondary cleanup exception.
        if cleanup_errors:
            if active_error is not None:
                for cleanup_error in cleanup_errors:
                    active_error.add_note(
                        "CLEANUP_FAILURE: "
                        + repr(cleanup_error)
                    )
            else:
                raise cleanup_errors[0]


if __name__ == "__main__":
    raise SystemExit(
        "V4_REPLAY_COMPLETION_CANDIDATE2_LIBRARY_ONLY"
    )
