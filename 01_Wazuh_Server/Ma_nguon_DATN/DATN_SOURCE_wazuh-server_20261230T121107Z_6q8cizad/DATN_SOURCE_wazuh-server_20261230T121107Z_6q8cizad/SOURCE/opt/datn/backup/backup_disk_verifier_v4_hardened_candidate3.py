#!/usr/bin/env python3
"""DATN V4 hardened, read-only disk verifier candidate."""

import hashlib
import hmac
import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path

HEX64 = re.compile(r"^[a-f0-9]{64}$")
VERSION_RE = re.compile(r"^KhachHang_[A-Za-z0-9_-]+\.txt$")
REMOTE_RE = re.compile(r"^KhachHang_[a-f0-9]{32}\.ready$")

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
PROVENANCE = BASE / "v4-provenance"

MAX_BACKUP_SIZE = 10 * 1024 * 1024
MAX_METADATA_SIZE = 8192
MAX_MANIFEST_SIZE = 1024

FIELDS = (
    "schema_version",
    "agent_id",
    "source_path",
    "remote_name",
    "sha256",
    "size",
    "created_at_utc",
    "hmac_sha256",
)


def validate_directory(path):
    path = Path(path)
    before = path.lstat()

    if (
        not stat.S_ISDIR(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_ARCHIVE_DIRECTORY")

    fd = os.open(
        path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )

    try:
        opened = os.fstat(fd)

        if (
            opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError("ARCHIVE_DIRECTORY_CHANGED")

    finally:
        os.close(fd)

    return path


def open_verified_directory(path):
    """Open and retain the exact directory inode that was verified."""

    path = Path(path)

    before = path.lstat()

    if (
        not stat.S_ISDIR(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_ARCHIVE_DIRECTORY")

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    fd = os.open(path, flags)

    try:
        opened = os.fstat(fd)

        if (
            not stat.S_ISDIR(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError("ARCHIVE_DIRECTORY_CHANGED")

        current = os.stat(
            path,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISDIR(current.st_mode)
            or current.st_dev != opened.st_dev
            or current.st_ino != opened.st_ino
            or current.st_uid != 0
            or current.st_gid != 0
            or stat.S_IMODE(current.st_mode) != 0o700
        ):
            raise ValueError("ARCHIVE_DIRECTORY_REPLACED")

        # Return the already verified descriptor.
        # Never close and reopen the pathname here.
        return fd

    except BaseException:
        os.close(fd)
        raise


def read_regular(path, max_size, expected_mode=0o400):
    """Read one root-owned immutable regular file safely."""

    path = Path(path)

    if expected_mode not in (0o400, 0o600):
        raise ValueError("INVALID_EXPECTED_MODE")

    if (
        not isinstance(max_size, int)
        or max_size < 0
        or max_size > MAX_BACKUP_SIZE
    ):
        raise ValueError("INVALID_MAX_SIZE")

    parent = path.parent
    name = path.name

    if not name or name in (".", ".."):
        raise ValueError("INVALID_FILE_NAME")

    directory_fd = open_verified_directory(parent)
    fd = None

    try:
        before = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != 0
            or before.st_gid != 0
            or stat.S_IMODE(before.st_mode) != expected_mode
            or before.st_size > max_size
        ):
            raise ValueError("UNSAFE_ARCHIVE_FILE")

        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )

        opened = os.fstat(fd)

        identity = (before.st_dev, before.st_ino)

        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != expected_mode
            or (opened.st_dev, opened.st_ino) != identity
        ):
            raise ValueError("ARCHIVE_FILE_CHANGED")

        chunks = []
        total = 0

        while True:
            block = os.read(
                fd,
                min(65536, max_size + 1 - total),
            )

            if not block:
                break

            total += len(block)

            if total > max_size:
                raise ValueError("ARCHIVE_FILE_TOO_LARGE")

            chunks.append(block)

        after = os.fstat(fd)

        current_path = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            (after.st_dev, after.st_ino) != identity
            or (current_path.st_dev, current_path.st_ino)
            != identity
            or after.st_nlink != 1
            or after.st_uid != 0
            or after.st_gid != 0
            or stat.S_IMODE(after.st_mode) != expected_mode
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
            or total != opened.st_size
        ):
            raise ValueError("ARCHIVE_CHANGED_DURING_READ")

        return b"".join(chunks)

    finally:
        if fd is not None:
            os.close(fd)

        os.close(directory_fd)


def no_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")

        result[key] = value

    return result


def reject_json_constant(value):
    raise ValueError("INVALID_JSON_CONSTANT")


def parse_json(data):
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=no_duplicate_keys,
        parse_constant=reject_json_constant,
    )


def validate_timestamp(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
            value,
        )
    ):
        raise ValueError("INVALID_TIMESTAMP")

    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("INVALID_TIMESTAMP") from exc


def verify_archive(version_name, replay_id, key):
    if (
        not isinstance(version_name, str)
        or not VERSION_RE.fullmatch(version_name)
    ):
        raise ValueError("INVALID_VERSION_NAME")

    if (
        not isinstance(replay_id, str)
        or not HEX64.fullmatch(replay_id)
    ):
        raise ValueError("INVALID_REPLAY_ID")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    # Validate all three archive directories.
    validate_directory(VERSIONS)
    validate_directory(MANIFESTS)
    validate_directory(PROVENANCE)

    # 1. Read and hash Version.
    version_bytes = read_regular(
        VERSIONS / version_name,
        MAX_BACKUP_SIZE,
    )

    actual_sha256 = hashlib.sha256(
        version_bytes
    ).hexdigest()

    # 2. Verify exact Manifest content.
    manifest_bytes = read_regular(
        MANIFESTS / (version_name + ".sha256"),
        MAX_MANIFEST_SIZE,
    )

    try:
        manifest = manifest_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("INVALID_MANIFEST_ENCODING") from exc

    expected_manifest = (
        actual_sha256 + "  " + version_name + "\n"
    )

    if manifest != expected_manifest:
        raise ValueError("MANIFEST_MISMATCH")

    # 3. Read and parse Provenance.
    provenance_bytes = read_regular(
        PROVENANCE / (replay_id + ".json"),
        MAX_METADATA_SIZE,
        expected_mode=0o600,
    )

    record = parse_json(provenance_bytes)

    required = {
        "schema_version",
        "replay_id",
        "version_name",
        "version_sha256",
        "metadata",
    }

    if not isinstance(record, dict) or set(record) != required:
        raise ValueError("INVALID_PROVENANCE_STRUCTURE")

    if (
        type(record["schema_version"]) is not int
        or record["schema_version"] != 1
    ):
        raise ValueError("INVALID_PROVENANCE_SCHEMA")

    if record["replay_id"] != replay_id:
        raise ValueError("PROVENANCE_REPLAY_MISMATCH")

    if record["version_name"] != version_name:
        raise ValueError("PROVENANCE_VERSION_MISMATCH")

    if record["version_sha256"] != actual_sha256:
        raise ValueError("PROVENANCE_HASH_MISMATCH")

    # 4. Validate authenticated metadata.
    metadata = record["metadata"]

    if (
        not isinstance(metadata, dict)
        or set(metadata) != set(FIELDS)
    ):
        raise ValueError("INVALID_METADATA_FIELDS")

    if (
        type(metadata["schema_version"]) is not int
        or metadata["schema_version"] != 1
    ):
        raise ValueError("INVALID_METADATA_SCHEMA")

    if (
        type(metadata["size"]) is not int
        or metadata["size"] != len(version_bytes)
    ):
        raise ValueError("METADATA_SIZE_MISMATCH")

    for field in FIELDS:
        if field not in ("schema_version", "size"):
            if not isinstance(metadata[field], str):
                raise ValueError("INVALID_METADATA_TYPE")

    if metadata["agent_id"] != "001":
        raise ValueError("INVALID_AGENT_ID")

    if metadata["source_path"] != (
        r"c:\fim-lab\privacy\khachhang.txt"
    ):
        raise ValueError("INVALID_SOURCE_PATH")

    if not REMOTE_RE.fullmatch(metadata["remote_name"]):
        raise ValueError("INVALID_REMOTE_NAME")

    if not HEX64.fullmatch(metadata["sha256"]):
        raise ValueError("INVALID_METADATA_SHA256")

    if not HEX64.fullmatch(metadata["hmac_sha256"]):
        raise ValueError("INVALID_HMAC_FORMAT")

    validate_timestamp(metadata["created_at_utc"])

    if metadata["sha256"] != actual_sha256:
        raise ValueError("METADATA_HASH_MISMATCH")

    # 5. Verify source metadata HMAC.
    signed_values = [
        str(metadata["schema_version"]),
        metadata["agent_id"],
        metadata["source_path"],
        metadata["remote_name"],
        metadata["sha256"],
        str(metadata["size"]),
        metadata["created_at_utc"],
    ]

    signed_bytes = (
        "\n".join(signed_values) + "\n"
    ).encode("utf-8")

    expected_hmac = hmac.new(
        key,
        signed_bytes,
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(
        expected_hmac,
        metadata["hmac_sha256"],
    ):
        raise ValueError("INVALID_METADATA_HMAC")

    # 6. Recalculate Replay ID.
    canonical = (
        "\n".join(
            str(metadata[field]) for field in FIELDS
        ) + "\n"
    ).encode("utf-8")

    calculated_replay_id = hashlib.sha256(
        b"DATN-V4-REPLAY-ID\n" + canonical
    ).hexdigest()

    if calculated_replay_id != replay_id:
        raise ValueError("REPLAY_ID_MISMATCH")

    return {
        "source_verified": True,
        "version_verified": True,
        "manifest_verified": True,
        "provenance_verified": True,
        "replay_id": replay_id,
        "version_name": version_name,
        "version_sha256": actual_sha256,
        "manifest_sha256": actual_sha256,
        "provenance_sha256": hashlib.sha256(
            provenance_bytes
        ).hexdigest(),
    }


if __name__ == "__main__":
    raise SystemExit(
        "V4_DISK_VERIFIER_HARDENED_CANDIDATE_LIBRARY_ONLY"
    )
