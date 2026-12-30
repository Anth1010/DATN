#!/usr/bin/env python3
"""Strict, read-only replay state reader for DATN Backup V4."""

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path("/var/lib/datn-backup/v4-replay-state")
HEX64 = re.compile(r"^[a-f0-9]{64}$")
VERSION_NAME = re.compile(r"^KhachHang_[A-Za-z0-9_-]+\.txt$")
MAX_STATE_BYTES = 4096

PROCESSING_FIELDS = frozenset({
    "schema_version",
    "replay_id",
    "status",
    "created_at_utc",
})

COMPLETED_FIELDS = PROCESSING_FIELDS | frozenset({
    "completed_at_utc",
    "version_name",
    "version_sha256",
    "provenance_sha256",
})

def valid_timestamp(value):
    if not isinstance(value, str):
        return False

    try:
        parsed = datetime.strptime(
            value, "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)

        return (
            parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
            == value
        )
    except ValueError:
        return False

def classify_record(record, replay_id):
    if not isinstance(record, dict):
        raise ValueError("state_not_object")

    if (
        type(record.get("schema_version")) is not int
        or record["schema_version"] != 1
        or record.get("replay_id") != replay_id
        or not valid_timestamp(record.get("created_at_utc"))
    ):
        raise ValueError("invalid_state_identity")

    status = record.get("status")

    if status == "PROCESSING":
        if set(record) != PROCESSING_FIELDS:
            raise ValueError("invalid_processing_schema")

        return "PROCESSING"

    if status == "COMPLETED":
        if set(record) != COMPLETED_FIELDS:
            raise ValueError("invalid_completed_schema")

        if not valid_timestamp(record["completed_at_utc"]):
            raise ValueError("invalid_completion_timestamp")

        if (
            not isinstance(record["version_name"], str)
            or VERSION_NAME.fullmatch(
                record["version_name"]
            ) is None
        ):
            raise ValueError("invalid_version_name")

        for field in (
            "version_sha256",
            "provenance_sha256",
        ):
            value = record[field]

            if (
                not isinstance(value, str)
                or HEX64.fullmatch(value) is None
            ):
                raise ValueError("invalid_state_hash")

        if (
            record["completed_at_utc"]
            < record["created_at_utc"]
        ):
            raise ValueError("completion_before_creation")

        return "COMPLETED"

    raise ValueError("unsupported_replay_status")

def no_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")

        result[key] = value

    return result

def read_state(replay_id, directory=STATE_DIR):
    if (
        not isinstance(replay_id, str)
        or HEX64.fullmatch(replay_id) is None
    ):
        raise ValueError("invalid_replay_id")

    directory = Path(directory)
    directory_info = directory.lstat()

    if (
        not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != 0
        or directory_info.st_gid != 0
        or stat.S_IMODE(directory_info.st_mode) != 0o700
    ):
        raise ValueError("invalid_state_directory")

    dir_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    try:
        opened_dir = os.fstat(dir_fd)

        if (
            opened_dir.st_dev != directory_info.st_dev
            or opened_dir.st_ino != directory_info.st_ino
        ):
            raise ValueError("state_directory_changed")

        filename = replay_id + ".json"

        try:
            fd = os.open(
                filename,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=dir_fd
            )
        except FileNotFoundError:
            return {
                "status": "NEW",
                "record": None,
            }

        try:
            before = os.fstat(fd)

            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_uid != 0
                or before.st_gid != 0
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_size > MAX_STATE_BYTES
                or before.st_size == 0
            ):
                raise ValueError("invalid_state_file")

            data = bytearray()

            while len(data) <= MAX_STATE_BYTES:
                chunk = os.read(
                    fd,
                    MAX_STATE_BYTES + 1 - len(data)
                )

                if not chunk:
                    break

                data.extend(chunk)

            if len(data) > MAX_STATE_BYTES:
                raise ValueError("state_file_too_large")

            after = os.fstat(fd)

            if (
                before.st_dev != after.st_dev
                or before.st_ino != after.st_ino
                or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns
                or len(data) != after.st_size
            ):
                raise ValueError("state_changed_during_read")

            current = os.stat(
                filename,
                dir_fd=dir_fd,
                follow_symlinks=False
            )

            if (
                current.st_dev != after.st_dev
                or current.st_ino != after.st_ino
            ):
                raise ValueError("state_path_changed")

        finally:
            os.close(fd)

    finally:
        os.close(dir_fd)

    try:
        record = json.loads(
            bytes(data).decode("utf-8"),
            object_pairs_hook=no_duplicate_keys
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid_state_json") from exc

    status = classify_record(record, replay_id)

    return {
        "status": status,
        "record": record,
    }

if __name__ == "__main__":
    raise SystemExit("V4_STATE_READER_LIBRARY_ONLY")
