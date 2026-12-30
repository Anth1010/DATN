#!/usr/bin/env python3
"""DATN Privacy V4 signed ZIP payload extractor."""

import hashlib
import json
import re
import stat
import subprocess
import zipfile
import io
import os

from pathlib import Path, PurePosixPath

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
VERIFIER = Path("/opt/datn/backup/datn_evidence_verifier_candidate2.py")

MAX_SIZE = 10 * 1024 * 1024
HASH_RE = re.compile(r"[a-f0-9]{64}")


def secure_read(path, limit, mode):
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        before = os.fstat(fd)

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_gid != 0
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != mode
            or before.st_size > limit
        ):
            raise ValueError("UNTRUSTED_FILE")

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


def prepare_attachment(reference, expected_hash):
    if not isinstance(reference, str):
        raise ValueError("INVALID_REFERENCE")

    if not HASH_RE.fullmatch(expected_hash):
        raise ValueError("INVALID_EXPECTED_HASH")

    parts = reference.split("::", 2)

    if len(parts) != 3 or parts[0] != "PV4":
        raise ValueError("INVALID_PRIVACY_REFERENCE")

    archive_name, member = parts[1], parts[2]

    if (
        not re.fullmatch(
            r"Privacy_[A-Za-z0-9_-]+_20[0-9]{6}T[0-9]{6}Z_[A-Za-z0-9_-]+\.txt",
            archive_name
        )
        or not member
        or PurePosixPath(member).is_absolute()
        or ".." in PurePosixPath(member).parts
        or "\\" in member
    ):
        raise ValueError("UNSAFE_PRIVACY_REFERENCE")

    result = subprocess.run(
        ["/usr/bin/python3", str(VERIFIER), archive_name],
        capture_output=True,
        text=True,
        timeout=30
    )

    if (
        result.returncode != 0
        or "EVIDENCE_INTEGRITY=PASS" not in result.stdout
    ):
        raise ValueError("PRIVACY_ARCHIVE_SIGNATURE_INVALID")

    archive_path = VERSIONS / archive_name
    outer_manifest = secure_read(
        MANIFESTS / (archive_name + ".sha256"),
        4096, 0o400
    )

    expected_outer = re.fullmatch(
        rb"([a-f0-9]{64})  "
        + re.escape(archive_name.encode())
        + rb"\n",
        outer_manifest
    )

    if not expected_outer:
        raise ValueError("OUTER_MANIFEST_INVALID")

    archive_data = secure_read(
        archive_path, MAX_SIZE, 0o400
    )

    if hashlib.sha256(archive_data).hexdigest() != expected_outer.group(1).decode():
        raise ValueError("OUTER_ARCHIVE_HASH_MISMATCH")

    with zipfile.ZipFile(io.BytesIO(archive_data), "r") as z:
        names = z.namelist()

        if len(names) != len(set(names)):
            raise ValueError("DUPLICATE_ZIP_ENTRIES")

        if member not in names or "DATN-MANIFEST.json" not in names:
            raise ValueError("ZIP_MEMBER_NOT_FOUND")

        manifest = json.loads(z.read("DATN-MANIFEST.json"))

        records = [
            x for x in manifest
            if isinstance(x, dict) and x.get("path") == member
        ]

        if len(records) != 1:
            raise ValueError("MEMBER_MANIFEST_NOT_UNIQUE")

        record = records[0]
        info = z.getinfo(member)

        if (
            record.get("sha256") != expected_hash
            or not isinstance(record.get("size"), int)
            or record["size"] != info.file_size
            or info.file_size > MAX_SIZE
            or info.is_dir()
        ):
            raise ValueError("MEMBER_METADATA_MISMATCH")

        mode = (info.external_attr >> 16) & 0o170000

        if mode == stat.S_IFLNK:
            raise ValueError("ZIP_SYMLINK_REJECTED")

        data = z.read(member)

    if (
        len(data) != record["size"]
        or hashlib.sha256(data).hexdigest() != expected_hash
    ):
        raise ValueError("EXTRACTED_FILE_HASH_MISMATCH")

    return data


if __name__ == "__main__":
    print("PRIVACY_PAYLOAD_V2_READY=YES")
    print("EMAIL_SENT=NO")
