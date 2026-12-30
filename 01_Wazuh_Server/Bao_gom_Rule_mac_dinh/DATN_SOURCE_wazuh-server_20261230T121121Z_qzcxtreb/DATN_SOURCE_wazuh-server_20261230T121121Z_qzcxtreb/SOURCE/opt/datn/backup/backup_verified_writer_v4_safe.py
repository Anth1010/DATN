#!/usr/bin/env python3
"""Write authenticated backup bytes to a private temporary file."""

import hashlib
import os
import stat
from pathlib import Path

MAX_SIZE = 10 * 1024 * 1024


def write_verified_temp(verified, temp_path):
    if not isinstance(verified, dict):
        raise ValueError("invalid_verified_record")

    if verified.get("source_verified") is not True:
        raise ValueError("source_not_verified")

    content = verified.get("verified_bytes")
    expected_hash = verified.get("sha256")
    expected_size = verified.get("size")

    if not isinstance(content, bytes):
        raise ValueError("verified_bytes_missing")

    if len(content) > MAX_SIZE:
        raise ValueError("verified_bytes_too_large")

    if type(expected_size) is not int or expected_size != len(content):
        raise ValueError("verified_size_mismatch")

    if (
        not isinstance(expected_hash, str)
        or len(expected_hash) != 64
        or any(c not in "0123456789abcdef" for c in expected_hash)
    ):
        raise ValueError("invalid_expected_hash")

    if hashlib.sha256(content).hexdigest() != expected_hash:
        raise ValueError("verified_hash_mismatch")

    temp_path = Path(temp_path)
    fd = None
    created_identity = None

    try:
        fd = os.open(
            str(temp_path),
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o400,
        )

        opened = os.fstat(fd)
        created_identity = (opened.st_dev, opened.st_ino)

        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise ValueError("invalid_created_file")

        os.fchmod(fd, 0o400)

        view = memoryview(content)
        offset = 0

        while offset < len(view):
            written = os.write(fd, view[offset:])

            if written <= 0:
                raise OSError("short_write")

            offset += written

        os.fsync(fd)

        after_write = os.fstat(fd)

        if after_write.st_size != expected_size:
            raise ValueError("written_size_mismatch")

        os.lseek(fd, 0, os.SEEK_SET)

        digest = hashlib.sha256()
        total = 0

        while True:
            block = os.read(fd, 1024 * 1024)

            if not block:
                break

            total += len(block)

            if total > MAX_SIZE:
                raise ValueError("written_file_too_large")

            digest.update(block)

        if total != expected_size or digest.hexdigest() != expected_hash:
            raise ValueError("written_hash_mismatch")

        latest_fd = os.fstat(fd)
        latest_path = temp_path.lstat()

        if (
            (latest_fd.st_dev, latest_fd.st_ino) != created_identity
            or (latest_path.st_dev, latest_path.st_ino) != created_identity
            or latest_fd.st_size != expected_size
            or latest_fd.st_nlink != 1
            or stat.S_IMODE(latest_fd.st_mode) != 0o400
        ):
            raise ValueError("temporary_file_changed")

        os.close(fd)
        fd = None

        return {
            "sha256": expected_hash,
            "size": expected_size,
        }

    except BaseException:
        if fd is not None:
            os.close(fd)
            fd = None

        if created_identity is not None:
            try:
                latest = temp_path.lstat()

                if (
                    (latest.st_dev, latest.st_ino) == created_identity
                    and stat.S_ISREG(latest.st_mode)
                ):
                    temp_path.unlink()

            except FileNotFoundError:
                pass

        raise

    finally:
        if fd is not None:
            os.close(fd)


if __name__ == "__main__":
    raise SystemExit("V4_SAFE_WRITER_LIBRARY_ONLY")
