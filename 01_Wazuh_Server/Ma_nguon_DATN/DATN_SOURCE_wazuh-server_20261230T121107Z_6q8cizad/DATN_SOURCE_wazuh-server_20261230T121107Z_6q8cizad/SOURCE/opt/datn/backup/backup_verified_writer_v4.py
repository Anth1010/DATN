#!/usr/bin/env python3
"""Write only previously authenticated backup bytes."""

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

    if type(expected_size) is not int:
        raise ValueError("invalid_expected_size")

    if expected_size != len(content):
        raise ValueError("verified_size_mismatch")

    actual_hash = hashlib.sha256(content).hexdigest()

    if actual_hash != expected_hash:
        raise ValueError("verified_hash_mismatch")

    temp_path = Path(temp_path)

    if temp_path.exists() or temp_path.is_symlink():
        raise ValueError("temp_path_already_exists")

    fd = os.open(
        str(temp_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o400,
    )

    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        os.fchmod(fd, 0o400)

        written = os.fstat(fd)

        if not stat.S_ISREG(written.st_mode):
            raise ValueError("temp_not_regular")

        if written.st_size != expected_size:
            raise ValueError("written_size_mismatch")

    finally:
        os.close(fd)

    digest = hashlib.sha256()

    read_fd = os.open(
        str(temp_path),
        os.O_RDONLY | os.O_NOFOLLOW,
    )

    try:
        with os.fdopen(read_fd, "rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
    finally:
        pass

    if digest.hexdigest() != expected_hash:
        raise ValueError("written_hash_mismatch")

    return {
        "sha256": expected_hash,
        "size": expected_size,
    }


if __name__ == "__main__":
    raise SystemExit("V4_WRITER_LIBRARY_ONLY")
