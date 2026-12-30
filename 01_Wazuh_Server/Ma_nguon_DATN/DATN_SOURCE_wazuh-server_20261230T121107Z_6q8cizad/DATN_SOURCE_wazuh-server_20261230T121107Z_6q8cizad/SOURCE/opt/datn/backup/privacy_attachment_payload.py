#!/usr/bin/env python3
"""DATN Privacy attachment payload verification."""

import hashlib
import os
import re
import stat
from pathlib import Path

VERSIONS = Path("/var/lib/datn-backup/versions")
MANIFESTS = Path("/var/lib/datn-backup/manifests")

MAX_SIZE = 10 * 1024 * 1024
HASH_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
NAME_RE = re.compile(
    r"KhachHang_[A-Za-z0-9_-]+\.txt",
    re.ASCII,
)


def secure_read(path, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(str(path), flags)

    try:
        before = os.fstat(fd)

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("NOT_REGULAR_FILE")

        if before.st_uid != 0 or before.st_gid != 0:
            raise ValueError("UNTRUSTED_OWNER")

        if stat.S_IMODE(before.st_mode) & 0o022:
            raise ValueError("UNSAFE_PERMISSIONS")

        if before.st_nlink < 1:
            raise ValueError("INVALID_LINK_COUNT")

        if before.st_size > limit:
            raise ValueError("FILE_TOO_LARGE")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break

            total += len(chunk)

            if total > limit:
                raise ValueError("FILE_TOO_LARGE")

            chunks.append(chunk)

        after = os.fstat(fd)

        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or total != before.st_size
        ):
            raise ValueError("FILE_CHANGED_DURING_READ")

        return b"".join(chunks)

    finally:
        os.close(fd)


def prepare_attachment(filename, expected_hash):
    if not isinstance(filename, str):
        raise ValueError("INVALID_FILENAME_TYPE")

    if not NAME_RE.fullmatch(filename):
        raise ValueError("INVALID_BACKUP_FILENAME")

    if not isinstance(expected_hash, str):
        raise ValueError("INVALID_HASH_TYPE")

    if not HASH_RE.fullmatch(expected_hash):
        raise ValueError("INVALID_EXPECTED_HASH")

    backup_path = VERSIONS / filename
    manifest_path = MANIFESTS / (filename + ".sha256")

    data = secure_read(backup_path, MAX_SIZE)
    manifest = secure_read(manifest_path, 4096)

    actual_hash = hashlib.sha256(data).hexdigest()

    if actual_hash != expected_hash:
        raise ValueError("BACKUP_HASH_MISMATCH")

    expected_manifest = (
        f"{expected_hash}  {filename}\n"
    ).encode("utf-8")

    if manifest != expected_manifest:
        raise ValueError("MANIFEST_MISMATCH")

    return data


if __name__ == "__main__":
    print("PAYLOAD_MODULE_READY=YES")
    print("EMAIL_SENT=NO")
