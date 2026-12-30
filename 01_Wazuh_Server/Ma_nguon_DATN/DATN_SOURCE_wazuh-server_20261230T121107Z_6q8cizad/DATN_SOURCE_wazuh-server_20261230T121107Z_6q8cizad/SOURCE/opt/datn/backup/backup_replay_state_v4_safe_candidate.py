#!/usr/bin/env python3
"""DATN V4 hardened replay-state reservation candidate."""

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path("/var/lib/datn-backup/v4-replay-state")
ID_RE = re.compile(r"^[0-9a-f]{64}$")

PROCESSING_FIELDS = {
    "schema_version",
    "replay_id",
    "status",
    "created_at_utc",
}

MAX_STATE_BYTES = 4096


def validate_id(replay_id):
    if not isinstance(replay_id, str):
        raise ValueError("INVALID_REPLAY_ID")
    if ID_RE.fullmatch(replay_id) is None:
        raise ValueError("INVALID_REPLAY_ID")
    return replay_id


def state_path(replay_id, directory=STATE_DIR):
    validate_id(replay_id)
    return Path(directory) / (replay_id + ".json")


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
        raise ValueError("INVALID_REPLAY_STATE_DIRECTORY")

    return directory


def valid_timestamp(value):
    if not isinstance(value, str):
        return False

    try:
        parsed = datetime.strptime(
            value, "%Y-%m-%dT%H:%M:%SZ"
        )
        return parsed.strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ) == value
    except ValueError:
        return False


def no_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value

    return result


def validate_processing_record(record, replay_id):
    if not isinstance(record, dict):
        raise ValueError("INVALID_REPLAY_STATE_RECORD")

    if set(record) != PROCESSING_FIELDS:
        raise ValueError("INVALID_REPLAY_STATE_FIELDS")

    if type(record["schema_version"]) is not int:
        raise ValueError("INVALID_SCHEMA_VERSION")

    if record["schema_version"] != 1:
        raise ValueError("UNSUPPORTED_SCHEMA_VERSION")

    validate_id(record["replay_id"])

    if record["replay_id"] != replay_id:
        raise ValueError("REPLAY_ID_MISMATCH")

    if record["status"] != "PROCESSING":
        raise ValueError("UNSUPPORTED_REPLAY_STATE")

    if not valid_timestamp(record["created_at_utc"]):
        raise ValueError("INVALID_TIMESTAMP")

    return True


def inspect_state(replay_id, directory=STATE_DIR):
    path = state_path(replay_id, directory)
    validate_directory(path.parent)

    try:
        before = path.lstat()
    except FileNotFoundError:
        return "NEW"

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_size > MAX_STATE_BYTES
    ):
        raise ValueError("UNSAFE_REPLAY_STATE_FILE")

    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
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
        ):
            raise ValueError("REPLAY_STATE_CHANGED")

        chunks = []
        total = 0

        while True:
            block = os.read(
                fd, min(4096, MAX_STATE_BYTES + 1 - total)
            )

            if not block:
                break

            total += len(block)

            if total > MAX_STATE_BYTES:
                raise ValueError("REPLAY_STATE_TOO_LARGE")

            chunks.append(block)

        after = os.fstat(fd)

        if (
            opened.st_dev != after.st_dev
            or opened.st_ino != after.st_ino
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
            or total != after.st_size
        ):
            raise ValueError("REPLAY_STATE_CHANGED_DURING_READ")

    finally:
        os.close(fd)

    record = json.loads(
        b"".join(chunks).decode("utf-8"),
        object_pairs_hook=no_duplicate_keys,
    )

    validate_processing_record(record, replay_id)

    return "PROCESSING"


def reserve_replay_id(replay_id, directory=STATE_DIR):
    path = state_path(replay_id, directory)
    parent = validate_directory(path.parent)

    record = {
        "schema_version": 1,
        "replay_id": replay_id,
        "status": "PROCESSING",
        "created_at_utc": datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    validate_processing_record(record, replay_id)

    payload = (
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    directory_fd = os.open(
        str(parent),
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    fd = None
    identity = None
    filename = path.name

    try:
        try:
            fd = os.open(
                filename,
                os.O_WRONLY | os.O_CREAT
                | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory_fd,
            )
        except FileExistsError:
            return False

        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
        ):
            raise ValueError("UNSAFE_CREATED_STATE")

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        offset = 0

        while offset < len(payload):
            written = os.write(fd, payload[offset:])

            if written <= 0:
                raise OSError("REPLAY_STATE_SHORT_WRITE")

            offset += written

        os.fsync(fd)

        written_info = os.fstat(fd)

        if (
            (written_info.st_dev, written_info.st_ino)
            != identity
            or written_info.st_size != len(payload)
            or written_info.st_nlink != 1
            or written_info.st_uid != 0
            or written_info.st_gid != 0
            or stat.S_IMODE(written_info.st_mode) != 0o600
        ):
            raise ValueError("REPLAY_STATE_WRITE_MISMATCH")

        current = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != identity
            or current.st_nlink != 1
        ):
            raise ValueError("REPLAY_STATE_PATH_CHANGED")

        os.fsync(directory_fd)

        return True

    except BaseException:
        if identity is not None:
            try:
                current = os.stat(
                    filename,
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )

                if (
                    stat.S_ISREG(current.st_mode)
                    and (current.st_dev, current.st_ino)
                    == identity
                ):
                    os.unlink(filename, dir_fd=directory_fd)
                    os.fsync(directory_fd)

            except FileNotFoundError:
                pass

        raise

    finally:
        if fd is not None:
            os.close(fd)

        os.close(directory_fd)


if __name__ == "__main__":
    raise SystemExit("V4_CANDIDATE_LIBRARY_ONLY")
