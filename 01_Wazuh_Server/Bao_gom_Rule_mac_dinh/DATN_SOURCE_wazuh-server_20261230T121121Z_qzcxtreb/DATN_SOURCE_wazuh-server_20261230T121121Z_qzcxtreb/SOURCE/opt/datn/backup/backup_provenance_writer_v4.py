#!/usr/bin/env python3
"""Exclusive, durable writer for authenticated V4 provenance."""

import json
import os
import re
import stat
from pathlib import Path

HEX64 = re.compile(r"^[a-f0-9]{64}$")
VERSION_NAME = re.compile(
    r"^KhachHang_[A-Za-z0-9_-]+\.txt$"
)

REQUIRED = {
    "schema_version",
    "replay_id",
    "version_name",
    "version_sha256",
    "metadata",
}

def validate_record(record):
    if not isinstance(record, dict):
        raise ValueError("invalid_provenance_record")

    if set(record) != REQUIRED:
        raise ValueError("invalid_provenance_fields")

    if (
        type(record["schema_version"]) is not int
        or record["schema_version"] != 1
    ):
        raise ValueError("invalid_schema_version")

    if (
        not isinstance(record["replay_id"], str)
        or not HEX64.fullmatch(record["replay_id"])
    ):
        raise ValueError("invalid_replay_id")

    if (
        not isinstance(record["version_name"], str)
        or not VERSION_NAME.fullmatch(record["version_name"])
    ):
        raise ValueError("invalid_version_name")

    if (
        not isinstance(record["version_sha256"], str)
        or not HEX64.fullmatch(record["version_sha256"])
    ):
        raise ValueError("invalid_version_sha256")

    if not isinstance(record["metadata"], dict):
        raise ValueError("invalid_metadata")

    return True

def write_provenance(record, directory):
    validate_record(record)

    directory = Path(directory)

    info = directory.lstat()

    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("invalid_provenance_directory")

    if info.st_uid != 0 or info.st_gid != 0:
        raise ValueError("invalid_directory_owner")

    if stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("invalid_directory_permissions")

    name = record["replay_id"] + ".json"

    directory_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    fd = None
    created = False
    identity = None

    try:
        opened_dir = os.fstat(directory_fd)

        if (
            opened_dir.st_dev != info.st_dev
            or opened_dir.st_ino != info.st_ino
        ):
            raise ValueError("directory_changed")

        payload = (
            json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ) + "\n"
        ).encode("utf-8")

        if len(payload) > 8192:
            raise ValueError("provenance_too_large")

        fd = os.open(
            name,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )

        created = True

        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)

        os.fchmod(fd, 0o600)

        offset = 0

        while offset < len(payload):
            written = os.write(fd, payload[offset:])

            if written <= 0:
                raise OSError("provenance_write_failed")

            offset += written

        os.fsync(fd)
        os.close(fd)
        fd = None

        os.fsync(directory_fd)

        return name

    except Exception:
        if fd is not None:
            os.close(fd)
            fd = None

        if created and identity is not None:
            try:
                current = os.stat(
                    name,
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )

                if (
                    current.st_dev,
                    current.st_ino,
                ) == identity:
                    os.unlink(
                        name,
                        dir_fd=directory_fd,
                    )
                    os.fsync(directory_fd)
            except FileNotFoundError:
                pass

        raise

    finally:
        os.close(directory_fd)

if __name__ == "__main__":
    raise SystemExit("V4_PROVENANCE_WRITER_LIBRARY_ONLY")
