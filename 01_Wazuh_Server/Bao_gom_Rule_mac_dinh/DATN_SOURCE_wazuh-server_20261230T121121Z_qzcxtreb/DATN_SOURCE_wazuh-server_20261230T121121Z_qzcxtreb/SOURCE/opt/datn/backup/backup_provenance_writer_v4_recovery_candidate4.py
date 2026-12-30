#!/usr/bin/env python3
"""DATN V4: crash-recoverable atomic provenance writer candidate."""

import hashlib
import ctypes
import ctypes.util
import importlib.util
import json
import os
import re
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")
LOCK_MODULE = BASE / "backup_transaction_lock_v4_hardened_candidate4.py"

HEX64 = re.compile(r"^[a-f0-9]{64}$")
TEMP_RE = re.compile(r"^\.tmp_([0-9a-f]{64})_([0-9a-f]{32})$")

REQUIRED = {
    "schema_version",
    "replay_id",
    "version_name",
    "version_sha256",
    "metadata",
}


def validate_record(record):
    if not isinstance(record, dict) or set(record) != REQUIRED:
        raise ValueError("invalid_provenance_record")

    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("invalid_schema_version")

    if not isinstance(record["replay_id"], str) or not HEX64.fullmatch(record["replay_id"]):
        raise ValueError("invalid_replay_id")

    if not isinstance(record["version_name"], str) or not re.fullmatch(
        r"KhachHang_[A-Za-z0-9_-]+\.txt", record["version_name"]
    ):
        raise ValueError("invalid_version_name")

    if not isinstance(record["version_sha256"], str) or not HEX64.fullmatch(
        record["version_sha256"]
    ):
        raise ValueError("invalid_version_sha256")

    if not isinstance(record["metadata"], dict):
        raise ValueError("invalid_metadata")


def serialize_record(record):
    validate_record(record)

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

    return payload


def load_lock():
    info = LOCK_MODULE.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("UNTRUSTED_LOCK_MODULE")

    spec = importlib.util.spec_from_file_location(
        "datn_v4_provenance_recovery_lock",
        LOCK_MODULE,
    )

    if spec is None or spec.loader is None:
        raise ValueError("LOCK_MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def open_directory(directory):
    directory = Path(directory)
    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_PROVENANCE_DIRECTORY")

    fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )

    opened = os.fstat(fd)

    if (
        opened.st_dev != info.st_dev
        or opened.st_ino != info.st_ino
    ):
        os.close(fd)
        raise ValueError("PROVENANCE_DIRECTORY_CHANGED")

    return fd


def read_regular_at(directory_fd, name, allowed_links):
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=directory_fd,
    )

    try:
        before = os.fstat(fd)

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_gid != 0
            or before.st_nlink not in allowed_links
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_size > 8192
        ):
            raise ValueError("UNSAFE_PROVENANCE_FILE")

        chunks = []
        total = 0

        while True:
            block = os.read(fd, 8192 - total + 1)

            if not block:
                break

            total += len(block)

            if total > 8192:
                raise ValueError("PROVENANCE_TOO_LARGE")

            chunks.append(block)

        after = os.fstat(fd)

        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or total != before.st_size
        ):
            raise ValueError("PROVENANCE_CHANGED")

        return b"".join(chunks), after

    finally:
        os.close(fd)


def matching_temps(directory_fd, replay_id, payload):
    matches = []

    for name in os.listdir(directory_fd):
        match = TEMP_RE.fullmatch(name)

        if match is None:
            continue

        # Never inspect or remove another Replay ID's temporary file.
        if match.group(1) != replay_id:
            continue

        try:
            data, info = read_regular_at(
                directory_fd,
                name,
                {1, 2},
            )
        except FileNotFoundError:
            continue

        # A recognized temporary file with invalid content is
        # evidence of tampering. Never silently skip it.
        if data != payload:
            raise ValueError("TAMPERED_RECOVERY_TEMP")

        matches.append((name, info))

    if len(matches) > 1:
        raise ValueError("AMBIGUOUS_RECOVERY_TEMP_FILES")

    return matches


def unlink_verified_temp(directory_fd, name, identity):
    current = os.stat(
        name,
        dir_fd=directory_fd,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISREG(current.st_mode)
        or (current.st_dev, current.st_ino) != identity
        or current.st_uid != 0
        or current.st_gid != 0
        or stat.S_IMODE(current.st_mode) != 0o600
    ):
        raise ValueError("TEMP_IDENTITY_CHANGED")

    os.unlink(name, dir_fd=directory_fd)
    os.fsync(directory_fd)



def link_fd_noreplace(file_fd, directory_fd, target):
    """Publish the exact inode retained by an open file descriptor."""
    libc_name = ctypes.util.find_library("c")

    if not libc_name:
        raise RuntimeError("LIBC_NOT_AVAILABLE")

    libc = ctypes.CDLL(libc_name, use_errno=True)
    linkat = libc.linkat

    linkat.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    linkat.restype = ctypes.c_int

    result = linkat(
        file_fd,
        b"",
        directory_fd,
        target.encode("utf-8"),
        0x1000,
    )

    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), target)


def recover_or_publish(record, directory):
    payload = serialize_record(record)
    replay_id = record["replay_id"]
    target = replay_id + ".json"

    directory_fd = open_directory(directory)

    try:
        try:
            existing, target_info = read_regular_at(
                directory_fd,
                target,
                {1, 2},
            )
        except FileNotFoundError:
            existing = None
            target_info = None

        temps = matching_temps(directory_fd, replay_id, payload)

        if existing is not None:
            if existing != payload:
                raise ValueError("EXISTING_PROVENANCE_MISMATCH")

            if target_info.st_nlink == 1:
                # An independent orphan temp may remain after
                # a crash or interrupted cleanup.
                if temps:
                    temp_name, temp_info = temps[0]

                    if temp_info.st_nlink != 1:
                        raise ValueError(
                            "UNEXPECTED_EXISTING_TARGET_TEMP_LINK"
                        )

                    unlink_verified_temp(
                        directory_fd,
                        temp_name,
                        (temp_info.st_dev, temp_info.st_ino),
                    )

                return target

            # A link count of two is accepted only when the
            # matching temporary name identifies the same inode.
            if len(temps) != 1:
                raise ValueError("UNVERIFIED_PUBLISHED_HARDLINK")

            temp_name, temp_info = temps[0]

            identity = (
                target_info.st_dev,
                target_info.st_ino,
            )

            if (
                (temp_info.st_dev, temp_info.st_ino) != identity
                or temp_info.st_nlink != 2
            ):
                raise ValueError("PUBLISHED_INODE_MISMATCH")

            unlink_verified_temp(
                directory_fd,
                temp_name,
                identity,
            )

            final_data, final_info = read_regular_at(
                directory_fd,
                target,
                {1},
            )

            if final_data != payload or final_info.st_nlink != 1:
                raise ValueError("RECOVERED_PROVENANCE_INVALID")

            return target

        # No official file exists. A matching orphan can be
        # safely reused after verifying its identity.
        if temps:
            temp_name, temp_info = temps[0]

            if temp_info.st_nlink != 1:
                raise ValueError("UNEXPECTED_ORPHAN_LINK_COUNT")

            identity = (temp_info.st_dev, temp_info.st_ino)

        else:
            temp_name = ".tmp_" + replay_id + "_" + os.urandom(16).hex()

            fd = os.open(
                temp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory_fd,
            )

            try:
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o600)

                offset = 0

                while offset < len(payload):
                    count = os.write(fd, payload[offset:])

                    if count <= 0:
                        raise OSError("PROVENANCE_SHORT_WRITE")

                    offset += count

                os.fsync(fd)

                info = os.fstat(fd)
                identity = (info.st_dev, info.st_ino)

                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_size != len(payload)
                ):
                    raise ValueError("NEW_TEMP_INVALID")

            finally:
                os.close(fd)

        # Revalidate the temporary entry before publication.
        data, temp_info = read_regular_at(
            directory_fd,
            temp_name,
            {1},
        )

        if (
            data != payload
            or (temp_info.st_dev, temp_info.st_ino) != identity
        ):
            raise ValueError("TEMP_VERIFICATION_FAILED")

        # Retain the exact temporary inode before publication.
        publish_fd = os.open(
            temp_name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )

        try:
            publish_info = os.fstat(publish_fd)

            if (
                not stat.S_ISREG(publish_info.st_mode)
                or (publish_info.st_dev, publish_info.st_ino) != identity
                or publish_info.st_nlink != 1
                or publish_info.st_uid != 0
                or publish_info.st_gid != 0
                or stat.S_IMODE(publish_info.st_mode) != 0o600
                or publish_info.st_size != len(payload)
            ):
                raise ValueError("PUBLICATION_FD_IDENTITY_MISMATCH")

            # linkat publishes the inode held by publish_fd,
            # not whichever inode currently occupies temp_name.
            link_fd_noreplace(
                publish_fd,
                directory_fd,
                target,
            )

        finally:
            os.close(publish_fd)

        os.fsync(directory_fd)

        published, published_info = read_regular_at(
            directory_fd,
            target,
            {2},
        )

        if (
            published != payload
            or (published_info.st_dev, published_info.st_ino) != identity
        ):
            raise ValueError("PUBLICATION_VERIFICATION_FAILED")

        unlink_verified_temp(
            directory_fd,
            temp_name,
            identity,
        )

        final_data, final_info = read_regular_at(
            directory_fd,
            target,
            {1},
        )

        if final_data != payload:
            raise ValueError("FINAL_PROVENANCE_MISMATCH")

        return target

    finally:
        os.close(directory_fd)


def write_provenance_under_lock(record, directory):
    """Caller must already hold the Replay ID transaction lock."""
    return recover_or_publish(record, directory)


def write_provenance(record, directory, lock_directory=None):
    """Acquire the Replay ID lock and publish or recover Provenance."""
    validate_record(record)

    locks = load_lock()

    if lock_directory is None:
        lock_directory = locks.LOCK_DIR

    with locks.transaction_lock(
        record["replay_id"],
        lock_directory,
    ):
        return write_provenance_under_lock(record, directory)


if __name__ == "__main__":
    raise SystemExit("V4_PROVENANCE_RECOVERY_LIBRARY_ONLY")
