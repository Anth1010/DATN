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
    """Atomically publish provenance without overwriting existing data."""
    validate_record(record)

    directory = Path(directory)
    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("invalid_provenance_directory")

    name = record["replay_id"] + ".json"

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

    directory_fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )

    temp_name = ".tmp_" + os.urandom(16).hex()
    temp_fd = None
    temp_identity = None
    published = False

    def read_existing():
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
        try:
            current = os.fstat(fd)

            if (
                not stat.S_ISREG(current.st_mode)
                or current.st_nlink != 1
                or current.st_uid != 0
                or current.st_gid != 0
                or stat.S_IMODE(current.st_mode) != 0o600
                or current.st_size > 8192
            ):
                raise ValueError("unsafe_existing_provenance")

            chunks = []
            total = 0

            while True:
                chunk = os.read(fd, 8192 - total + 1)

                if not chunk:
                    break

                total += len(chunk)

                if total > 8192:
                    raise ValueError("existing_provenance_too_large")

                chunks.append(chunk)

            after = os.fstat(fd)

            if (
                after.st_dev != current.st_dev
                or after.st_ino != current.st_ino
                or after.st_size != current.st_size
                or after.st_mtime_ns != current.st_mtime_ns
                or total != current.st_size
            ):
                raise ValueError("existing_provenance_changed")

            return b"".join(chunks)
        finally:
            os.close(fd)

    try:
        opened_dir = os.fstat(directory_fd)

        if (
            opened_dir.st_dev != info.st_dev
            or opened_dir.st_ino != info.st_ino
        ):
            raise ValueError("provenance_directory_changed")

        try:
            existing = read_existing()
        except FileNotFoundError:
            existing = None

        if existing is not None:
            if existing != payload:
                raise ValueError("EXISTING_PROVENANCE_MISMATCH")

            return name

        temp_fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_fd,
        )

        opened = os.fstat(temp_fd)
        temp_identity = (opened.st_dev, opened.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
        ):
            raise ValueError("UNSAFE_PROVENANCE_TEMP")

        os.fchown(temp_fd, 0, 0)
        os.fchmod(temp_fd, 0o600)

        offset = 0

        while offset < len(payload):
            written = os.write(temp_fd, payload[offset:])

            if written <= 0:
                raise OSError("PROVENANCE_SHORT_WRITE")

            offset += written

        os.fsync(temp_fd)

        written_info = os.fstat(temp_fd)

        if (
            (written_info.st_dev, written_info.st_ino) != temp_identity
            or written_info.st_size != len(payload)
            or written_info.st_nlink != 1
        ):
            raise ValueError("PROVENANCE_TEMP_MISMATCH")

        os.close(temp_fd)
        temp_fd = None

        latest_temp = os.stat(
            temp_name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            (latest_temp.st_dev, latest_temp.st_ino) != temp_identity
            or not stat.S_ISREG(latest_temp.st_mode)
        ):
            raise ValueError("PROVENANCE_TEMP_CHANGED")

        try:
            os.link(
                temp_name,
                name,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
                follow_symlinks=False,
            )
            published = True

        except FileExistsError:
            existing = read_existing()

            if existing != payload:
                raise ValueError("EXISTING_PROVENANCE_MISMATCH")

            return name

        os.fsync(directory_fd)

        os.unlink(temp_name, dir_fd=directory_fd)
        os.fsync(directory_fd)

        temp_name = None

        published_data = read_existing()

        if published_data != payload:
            raise ValueError("PUBLISHED_PROVENANCE_MISMATCH")

        return name

    finally:
        if temp_fd is not None:
            os.close(temp_fd)

        if temp_name is not None:
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
                os.fsync(directory_fd)
            except FileNotFoundError:
                pass

        os.close(directory_fd)


if __name__ == "__main__":
    raise SystemExit("V4_PROVENANCE_WRITER_LIBRARY_ONLY")
