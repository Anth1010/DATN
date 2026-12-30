#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import os
import re
import stat
from pathlib import Path

VERIFIER_PATH = Path(
    "/opt/datn/privacy/backup_metadata_verifier.py"
)

KEY_PATH = Path(
    "/etc/datn/privacy-backup-hmac.key"
)

SAFE_NAME = re.compile(
    r"KhachHang_[a-f0-9]{32}\.ready"
)

MAX_BACKUP_SIZE = 10 * 1024 * 1024
MAX_METADATA_SIZE = 4096


def read_regular_file(path, max_size):
    path = Path(path)

    before = path.lstat()

    if not stat.S_ISREG(before.st_mode):
        raise ValueError("NOT_REGULAR_FILE")

    if before.st_nlink != 1:
        raise ValueError("HARDLINK_NOT_ALLOWED")

    if before.st_size > max_size:
        raise ValueError("FILE_TOO_LARGE")

    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    try:
        opened = os.fstat(fd)

        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("OPENED_FILE_NOT_REGULAR")

        if opened.st_nlink != 1:
            raise ValueError("OPENED_HARDLINK_NOT_ALLOWED")

        if (opened.st_dev, opened.st_ino) != (
            before.st_dev, before.st_ino
        ):
            raise ValueError("FILE_REPLACED")

        if opened.st_size > max_size:
            raise ValueError("OPENED_FILE_TOO_LARGE")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 1024 * 1024)

            if not chunk:
                break

            total += len(chunk)

            if total > max_size:
                raise ValueError("READ_LIMIT_EXCEEDED")

            chunks.append(chunk)

        after = os.fstat(fd)

        identity_fields = (
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )

        if any(
            getattr(opened, field) != getattr(after, field)
            for field in identity_fields
        ):
            raise ValueError("FILE_CHANGED_DURING_READ")

        return b"".join(chunks)

    finally:
        os.close(fd)


def load_hmac_verifier():
    spec = importlib.util.spec_from_file_location(
        "datn_backup_metadata_verifier",
        str(VERIFIER_PATH)
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def verify_backup_pair(snapshot_path, metadata_path):
    snapshot_path = Path(snapshot_path)
    metadata_path = Path(metadata_path)

    if not SAFE_NAME.fullmatch(snapshot_path.name):
        raise ValueError("INVALID_SNAPSHOT_NAME")

    expected_metadata_name = (
        snapshot_path.name[:-6] + ".meta.json"
    )

    if metadata_path.name != expected_metadata_name:
        raise ValueError("METADATA_FILENAME_MISMATCH")

    metadata_bytes = read_regular_file(
        metadata_path,
        MAX_METADATA_SIZE
    )

    def reject_duplicate_keys(pairs):
        record = {}

        for key, value in pairs:
            if key in record:
                raise ValueError("DUPLICATE_METADATA_KEY")
            record[key] = value

        return record

    metadata = json.loads(
        metadata_bytes.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys
    )

    verifier = load_hmac_verifier()

    key = read_regular_file(KEY_PATH, 32)

    if len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY_SIZE")

    if not verifier.verify_metadata(metadata, key):
        raise ValueError("HMAC_SIGNATURE_INVALID")

    if metadata["remote_name"] != snapshot_path.name:
        raise ValueError("REMOTE_NAME_MISMATCH")

    snapshot_bytes = read_regular_file(
        snapshot_path,
        MAX_BACKUP_SIZE
    )

    actual_sha256 = hashlib.sha256(
        snapshot_bytes
    ).hexdigest()

    if metadata["sha256"] != actual_sha256:
        raise ValueError("SNAPSHOT_SHA256_MISMATCH")

    if metadata["size"] != len(snapshot_bytes):
        raise ValueError("SNAPSHOT_SIZE_MISMATCH")

    return {
        "source_verified": True,
        "agent_id": metadata["agent_id"],
        "source_path": metadata["source_path"],
        "remote_name": metadata["remote_name"],
        "sha256": actual_sha256,
        "size": len(snapshot_bytes),
        "verified_bytes": snapshot_bytes,
        "verified_metadata": dict(metadata),
    }
