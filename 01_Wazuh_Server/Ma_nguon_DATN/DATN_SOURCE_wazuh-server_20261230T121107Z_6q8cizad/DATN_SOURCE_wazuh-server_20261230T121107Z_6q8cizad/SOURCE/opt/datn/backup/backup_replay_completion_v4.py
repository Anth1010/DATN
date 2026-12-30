#!/usr/bin/env python3
"""Staging library for durable V4 replay completion."""

import importlib.util
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path("/var/lib/datn-backup/v4-replay-state")
ID_RE = re.compile(r"^[a-f0-9]{64}$")
VERSION_RE = re.compile(
    r"^KhachHang_[A-Za-z0-9_-]+\.txt$"
)

DISK_VERIFIER_PATH = Path(
    "/opt/datn/backup/backup_disk_verifier_v4.py"
)

def load_disk_verifier():
    spec = importlib.util.spec_from_file_location(
        "datn_v4_disk_verifier_completion",
        DISK_VERIFIER_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def read_processing_state(path, replay_id):
    before = path.lstat()

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > 4096
    ):
        raise ValueError("invalid_processing_state")

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino)
            != (before.st_dev, before.st_ino)
        ):
            raise ValueError("processing_state_changed")

        data = os.read(fd, 4097)

        if len(data) > 4096:
            raise ValueError("processing_state_too_large")

        after = os.fstat(fd)

        if (
            after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
        ):
            raise ValueError("processing_state_changed")

        record = json.loads(data.decode("utf-8"))

        if (
            not isinstance(record, dict)
            or record.get("replay_id") != replay_id
            or record.get("status") != "PROCESSING"
        ):
            raise ValueError("invalid_processing_record")

        return record, (
            opened.st_dev,
            opened.st_ino,
        )

    finally:
        os.close(fd)

def complete_replay(
    replay_id,
    version_name,
    key,
    directory=STATE_DIR,
):
    if not isinstance(replay_id, str) or not ID_RE.fullmatch(replay_id):
        raise ValueError("invalid_replay_id")

    if not isinstance(version_name, str) or not VERSION_RE.fullmatch(version_name):
        raise ValueError("invalid_version_name")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_hmac_key")

    directory = Path(directory)
    directory_info = directory.lstat()

    if (
        not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != 0
        or directory_info.st_gid != 0
        or stat.S_IMODE(directory_info.st_mode) != 0o700
    ):
        raise ValueError("invalid_state_directory")

    state_path = directory / (replay_id + ".json")

    original, original_identity = read_processing_state(
        state_path, replay_id
    )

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

    if not all(evidence.get(field) is True for field in required_flags):
        raise ValueError("disk_verification_failed")

    if (
        evidence.get("replay_id") != replay_id
        or evidence.get("version_name") != version_name
    ):
        raise ValueError("verification_identity_mismatch")

    completed = {
        "schema_version": 1,
        "replay_id": replay_id,
        "status": "COMPLETED",
        "created_at_utc": original["created_at_utc"],
        "completed_at_utc": datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version_name": version_name,
        "version_sha256": evidence["version_sha256"],
        "provenance_sha256": evidence["provenance_sha256"],
    }

    payload = (
        json.dumps(
            completed,
            sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    temporary_name = ".completion_" + uuid.uuid4().hex
    temporary_path = directory / temporary_name

    directory_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    temporary_fd = None
    replaced = False

    try:
        temporary_fd = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT
            | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )

        os.fchmod(temporary_fd, 0o600)

        offset = 0

        while offset < len(payload):
            written = os.write(
                temporary_fd,
                payload[offset:]
            )

            if written <= 0:
                raise OSError("completion_short_write")

            offset += written

        os.fsync(temporary_fd)
        os.close(temporary_fd)
        temporary_fd = None

        latest = state_path.lstat()

        if (
            latest.st_dev,
            latest.st_ino,
        ) != original_identity:
            raise ValueError("processing_state_replaced")

        os.replace(
            temporary_path,
            state_path
        )
        replaced = True

        os.fsync(directory_fd)

        return completed

    finally:
        if temporary_fd is not None:
            os.close(temporary_fd)

        if not replaced:
            temporary_path.unlink(missing_ok=True)

        os.close(directory_fd)

if __name__ == "__main__":
    raise SystemExit("V4_REPLAY_COMPLETION_LIBRARY_ONLY")
