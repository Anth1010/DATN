#!/usr/bin/env python3
"""DATN V4 authenticated transaction journal library."""

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

JOURNAL_DIR = Path("/var/lib/datn-backup/v4-journal")
ID_RE = re.compile(r"^[0-9a-f]{64}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")

STATUSES = (
    "PREPARED",
    "BACKUP_PUBLISHED",
    "MANIFEST_PUBLISHED",
    "PROVENANCE_PUBLISHED",
    "VERIFIED",
    "COMPLETED",
)

TRANSITIONS = {
    "PREPARED": "BACKUP_PUBLISHED",
    "BACKUP_PUBLISHED": "MANIFEST_PUBLISHED",
    "MANIFEST_PUBLISHED": "PROVENANCE_PUBLISHED",
    "PROVENANCE_PUBLISHED": "VERIFIED",
    "VERIFIED": "COMPLETED",
}

FIELDS = {
    "schema_version",
    "replay_id",
    "version_name",
    "version_sha256",
    "metadata_sha256",
    "status",
    "created_at_utc",
    "updated_at_utc",
    "hmac_sha256",
}


def utc_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def validate_id(value):
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        raise ValueError("INVALID_REPLAY_ID")
    return value


def validate_hash(value):
    if not isinstance(value, str) or HASH_RE.fullmatch(value) is None:
        raise ValueError("INVALID_HASH")
    return value


def journal_path(replay_id, directory=JOURNAL_DIR):
    validate_id(replay_id)
    return Path(directory) / (replay_id + ".json")


def canonical_bytes(record):
    unsigned = {
        key: value
        for key, value in record.items()
        if key != "hmac_sha256"
    }
    return (
        json.dumps(
            unsigned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ) + "\n"
    ).encode("utf-8")


def sign_record(record, key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    result = dict(record)
    result.pop("hmac_sha256", None)

    result["hmac_sha256"] = hmac.new(
        key, canonical_bytes(result), hashlib.sha256
    ).hexdigest()

    return result


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def validate_record(record):
    if not isinstance(record, dict):
        raise ValueError("INVALID_JOURNAL_OBJECT")

    if set(record) != FIELDS:
        raise ValueError("INVALID_JOURNAL_FIELDS")

    if type(record["schema_version"]) is not int:
        raise ValueError("INVALID_SCHEMA_VERSION")

    if record["schema_version"] != 1:
        raise ValueError("UNSUPPORTED_SCHEMA_VERSION")

    validate_id(record["replay_id"])
    validate_hash(record["version_sha256"])
    validate_hash(record["metadata_sha256"])

    name = record["version_name"]
    if (
        not isinstance(name, str)
        or re.fullmatch(r"KhachHang_[A-Za-z0-9_-]+\.txt", name)
        is None
    ):
        raise ValueError("INVALID_VERSION_NAME")

    if record["status"] not in STATUSES:
        raise ValueError("INVALID_JOURNAL_STATUS")

    for field in ("created_at_utc", "updated_at_utc"):
        value = record[field]
        if not isinstance(value, str):
            raise ValueError("INVALID_TIMESTAMP")

        try:
            parsed = datetime.strptime(
                value, "%Y-%m-%dT%H:%M:%SZ"
            )
            if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
                raise ValueError("INVALID_TIMESTAMP")
        except ValueError:
            raise ValueError("INVALID_TIMESTAMP")

    validate_hash(record["hmac_sha256"])
    return True


def verify_record(record, key):
    validate_record(record)

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    expected = hmac.new(
        key, canonical_bytes(record), hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(
        expected, record["hmac_sha256"]
    )


def validate_directory(directory):
    directory = Path(directory)

    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("INVALID_JOURNAL_DIRECTORY")

    return directory


def read_journal(replay_id, key, directory=JOURNAL_DIR):
    path = journal_path(replay_id, directory)
    validate_directory(path.parent)

    before = path.lstat()

    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o600
        or before.st_size > 8192
    ):
        raise ValueError("UNSAFE_JOURNAL_FILE")

    fd = os.open(
        str(path),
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
            raise ValueError("JOURNAL_CHANGED")

        chunks = []
        total = 0

        while True:
            block = os.read(fd, 8193 - total)
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if total > 8192:
                raise ValueError("JOURNAL_TOO_LARGE")

        after = os.fstat(fd)

        if (
            opened.st_dev != after.st_dev
            or opened.st_ino != after.st_ino
            or opened.st_size != after.st_size
            or opened.st_mtime_ns != after.st_mtime_ns
            or opened.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("JOURNAL_CHANGED_DURING_READ")

    finally:
        os.close(fd)

    record = json.loads(
        b"".join(chunks).decode("utf-8"),
        object_pairs_hook=no_duplicate_keys,
    )

    if record.get("replay_id") != replay_id:
        raise ValueError("REPLAY_ID_MISMATCH")

    if not verify_record(record, key):
        raise ValueError("JOURNAL_HMAC_INVALID")

    return record


def write_new_journal(record, key, directory=JOURNAL_DIR):
    validate_directory(directory)

    if not isinstance(record, dict):
        raise ValueError("INVALID_JOURNAL_OBJECT")

    if record.get("status") != "PREPARED":
        raise ValueError("INITIAL_STATUS_MUST_BE_PREPARED")

    signed = sign_record(record, key)
    validate_record(signed)

    path = journal_path(signed["replay_id"], directory)

    payload = (
        json.dumps(
            signed, sort_keys=True, separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    fd = None
    identity = None

    try:
        fd = os.open(
            str(path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )

        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)

        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise ValueError("UNSAFE_CREATED_JOURNAL")

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            count = os.write(fd, payload[offset:])
            if count <= 0:
                raise OSError("SHORT_WRITE")
            offset += count

        os.fsync(fd)

        final = os.fstat(fd)
        if (
            (final.st_dev, final.st_ino) != identity
            or final.st_size != len(payload)
            or final.st_nlink != 1
        ):
            raise ValueError("JOURNAL_WRITE_MISMATCH")

        os.fsync(os.open(
            str(Path(directory)),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        ))

        return signed

    except BaseException:
        if identity is not None:
            try:
                current = path.lstat()
                if (
                    stat.S_ISREG(current.st_mode)
                    and (current.st_dev, current.st_ino) == identity
                ):
                    path.unlink()
            except FileNotFoundError:
                pass
        raise

    finally:
        if fd is not None:
            os.close(fd)


def transition_journal(
    replay_id,
    expected_status,
    new_status,
    key,
    directory=JOURNAL_DIR,
    disk_verified=False,
    completion_verified=False,
):
    if TRANSITIONS.get(expected_status) != new_status:
        raise ValueError("INVALID_STATUS_TRANSITION")

    if new_status == "VERIFIED" and disk_verified is not True:
        raise ValueError("DISK_VERIFICATION_REQUIRED")

    if new_status == "COMPLETED" and completion_verified is not True:
        raise ValueError("COMPLETION_VERIFICATION_REQUIRED")

    current = read_journal(replay_id, key, directory)

    if current["status"] != expected_status:
        raise ValueError("JOURNAL_STATUS_MISMATCH")

    updated = dict(current)
    updated["status"] = new_status
    updated["updated_at_utc"] = utc_now()

    signed = sign_record(updated, key)
    validate_record(signed)

    path = journal_path(replay_id, directory)
    temp = path.parent / (
        ".tmp_" + secrets.token_hex(16)
    )

    payload = (
        json.dumps(
            signed, sort_keys=True, separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    fd = None
    identity = None

    try:
        fd = os.open(
            str(temp),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )

        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            count = os.write(fd, payload[offset:])
            if count <= 0:
                raise OSError("SHORT_WRITE")
            offset += count

        os.fsync(fd)
        os.close(fd)
        fd = None

        # Confirm the original has not changed since it was read.
        current_info = path.lstat()
        if not stat.S_ISREG(current_info.st_mode):
            raise ValueError("ORIGINAL_JOURNAL_UNSAFE")

        os.replace(temp, path)
        dir_fd = os.open(
            str(path.parent),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        return signed

    finally:
        if fd is not None:
            os.close(fd)
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    raise SystemExit("V4_JOURNAL_LIBRARY_ONLY")
