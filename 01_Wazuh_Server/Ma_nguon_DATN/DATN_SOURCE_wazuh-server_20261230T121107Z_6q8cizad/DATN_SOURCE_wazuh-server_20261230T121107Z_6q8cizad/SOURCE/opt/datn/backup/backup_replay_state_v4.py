#!/usr/bin/env python3
"""DATN V4 replay state reservation library."""

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path("/var/lib/datn-backup/v4-replay-state")
ID_RE = re.compile(r"^[0-9a-f]{64}$")

def validate_id(replay_id):
    if not isinstance(replay_id, str):
        raise ValueError("invalid_replay_id")

    if ID_RE.fullmatch(replay_id) is None:
        raise ValueError("invalid_replay_id")

    return replay_id

def state_path(replay_id, directory=STATE_DIR):
    validate_id(replay_id)
    return Path(directory) / (replay_id + ".json")

def inspect_state(replay_id, directory=STATE_DIR):
    path = state_path(replay_id, directory)

    try:
        info = path.lstat()
    except FileNotFoundError:
        return "NEW"

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_size > 4096
    ):
        raise ValueError("invalid_replay_state_file")

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(str(path), flags)

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_size > 4096
            or (opened.st_dev, opened.st_ino)
               != (info.st_dev, info.st_ino)
        ):
            raise ValueError("replay_state_changed")

        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(4097)

        if len(raw) > 4096:
            raise ValueError("replay_state_too_large")

        record = json.loads(raw.decode("utf-8"))

        if not isinstance(record, dict):
            raise ValueError("invalid_replay_state_record")

        if record.get("replay_id") != replay_id:
            raise ValueError("replay_id_mismatch")

        if record.get("status") != "PROCESSING":
            raise ValueError("unsupported_replay_state")

        return "PROCESSING"

    finally:
        os.close(fd)

def reserve_replay_id(replay_id, directory=STATE_DIR):
    path = state_path(replay_id, directory)

    parent = path.parent
    parent_info = parent.lstat()

    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or stat.S_ISLNK(parent_info.st_mode)
        or parent_info.st_uid != 0
        or stat.S_IMODE(parent_info.st_mode) != 0o700
    ):
        raise ValueError("invalid_replay_state_directory")

    record = {
        "schema_version": 1,
        "replay_id": replay_id,
        "status": "PROCESSING",
        "created_at_utc": (
            datetime.now(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        ),
    }

    payload = (
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
    )

    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        return False

    try:
        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("replay_state_short_write")
            offset += written

        os.fsync(fd)

    finally:
        os.close(fd)

    parent_fd = os.open(
        str(parent),
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)

    return True

if __name__ == "__main__":
    raise SystemExit("V4_REPLAY_STATE_LIBRARY_ONLY")
