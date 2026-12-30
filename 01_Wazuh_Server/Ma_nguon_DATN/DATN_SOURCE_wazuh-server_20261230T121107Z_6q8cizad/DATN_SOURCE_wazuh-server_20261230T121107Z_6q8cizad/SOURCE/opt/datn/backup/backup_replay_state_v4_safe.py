#!/usr/bin/env python3
"""DATN V4 safe replay-state reservation library."""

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
        before = path.lstat()
    except FileNotFoundError:
        return "NEW"

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > 4096
    ):
        raise ValueError("invalid_replay_state_file")

    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_size > 4096
            or (opened.st_dev, opened.st_ino)
               != (before.st_dev, before.st_ino)
        ):
            raise ValueError("replay_state_changed")

        chunks = []
        total = 0

        while True:
            block = os.read(fd, 4097 - total)
            if not block:
                break

            chunks.append(block)
            total += len(block)

            if total > 4096:
                raise ValueError("replay_state_too_large")

        after = os.fstat(fd)

        if (
            opened.st_dev != after.st_dev
            or opened.st_ino != after.st_ino
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("replay_state_changed")

        record = json.loads(
            b"".join(chunks).decode("utf-8")
        )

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
        or parent_info.st_gid != 0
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

    fd = None
    identity = None

    try:
        try:
            fd = os.open(
                str(path),
                os.O_WRONLY | os.O_CREAT
                | os.O_EXCL | os.O_NOFOLLOW,
                0o600
            )
        except FileExistsError:
            return False

        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
        ):
            raise ValueError("invalid_created_state")

        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("replay_state_short_write")
            offset += written

        os.fsync(fd)

        latest = os.fstat(fd)

        if (
            (latest.st_dev, latest.st_ino) != identity
            or latest.st_size != len(payload)
            or latest.st_nlink != 1
        ):
            raise ValueError("replay_state_write_mismatch")

        parent_fd = os.open(
            str(parent),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )

        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)

        return True

    except BaseException:
        if identity is not None:
            try:
                current = path.lstat()
                if (
                    stat.S_ISREG(current.st_mode)
                    and (current.st_dev, current.st_ino)
                    == identity
                ):
                    path.unlink()
            except FileNotFoundError:
                pass

        raise

    finally:
        if fd is not None:
            os.close(fd)

if __name__ == "__main__":
    raise SystemExit("V4_SAFE_REPLAY_LIBRARY_ONLY")
