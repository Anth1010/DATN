#!/usr/bin/env python3
"""DATN V4 authenticated backup processor candidate.

Isolated development version.
No automatic processing or production activation.
"""

import hashlib
import importlib.util
import json
import os
import re
import stat
import uuid

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
INCOMING = BASE / "incoming-v4"
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
PROVENANCE = BASE / "v4-provenance"
REPLAY_STATE = BASE / "v4-replay-state"
LOGS = BASE / "logs"

MODULE_DIR = Path("/opt/datn/backup")

PAIR_VERIFIER = MODULE_DIR / "backup_pair_verifier_v4_candidate.py"
SAFE_WRITER = MODULE_DIR / "backup_verified_writer_v4_safe.py"
REPLAY_ID = MODULE_DIR / "backup_replay_id_v4.py"
REPLAY_LOCK = MODULE_DIR / "backup_transaction_lock_v4.py"
REPLAY_STATE_READER = MODULE_DIR / "backup_replay_state_reader_v4.py"
PROVENANCE_BUILDER = MODULE_DIR / "backup_provenance_v4.py"
PROVENANCE_WRITER = MODULE_DIR / "backup_provenance_writer_v4.py"
DISK_VERIFIER = MODULE_DIR / "backup_disk_verifier_v4.py"
REPLAY_COMPLETION = MODULE_DIR / "backup_replay_completion_v4.py"

KEY_PATH = Path("/etc/datn/privacy-backup-hmac.key")

SAFE_SNAPSHOT = re.compile(
    r"KhachHang_[a-f0-9]{32}\.ready"
)

MAX_BACKUP_SIZE = 10 * 1024 * 1024

# Explicitly disabled until isolated integration tests pass.
PROCESSING_ENABLED = False


def utc_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def load_module(name, path):
    path = Path(path)

    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise RuntimeError("UNTRUSTED_MODULE")

    spec = importlib.util.spec_from_file_location(
        name, path
    )

    if spec is None or spec.loader is None:
        raise RuntimeError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def derive_metadata_path(snapshot_path):
    snapshot_path = Path(snapshot_path)

    if not SAFE_SNAPSHOT.fullmatch(snapshot_path.name):
        raise ValueError("INVALID_SNAPSHOT_NAME")

    return snapshot_path.with_name(
        snapshot_path.name[:-6] + ".meta.json"
    )


def derive_version_name(snapshot_name):
    if not SAFE_SNAPSHOT.fullmatch(snapshot_name):
        raise ValueError("INVALID_SNAPSHOT_NAME")

    version_id = (
        datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )
        + "_"
        + uuid.uuid4().hex
    )

    return (
        snapshot_name[:-6]
        + "_"
        + version_id
        + ".txt"
    )



def prepare_transaction(snapshot_path):
    """Authenticate incoming pair; do not publish or reserve."""

    snapshot_path = Path(snapshot_path)

    if snapshot_path.parent != INCOMING:
        raise ValueError("SNAPSHOT_OUTSIDE_INCOMING")

    metadata_path = derive_metadata_path(snapshot_path)

    pair = load_module(
        "datn_v4_candidate_pair",
        PAIR_VERIFIER
    )

    verified = pair.verify_backup_pair(
        snapshot_path,
        metadata_path
    )

    if verified.get("source_verified") is not True:
        raise ValueError("SOURCE_NOT_VERIFIED")

    metadata = verified.get("verified_metadata")

    if not isinstance(metadata, dict):
        raise ValueError("VERIFIED_METADATA_MISSING")

    key = pair.read_regular_file(KEY_PATH, 32)

    if len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY_SIZE")

    provenance_module = load_module(
        "datn_v4_candidate_provenance",
        PROVENANCE_BUILDER
    )

    version_name = derive_version_name(
        snapshot_path.name
    )

    provenance = provenance_module.build_provenance(
        metadata,
        verified,
        version_name,
        key
    )

    replay_module = load_module(
        "datn_v4_candidate_replay_id",
        REPLAY_ID
    )

    replay_id = replay_module.calculate_replay_id(
        metadata
    )

    if provenance["replay_id"] != replay_id:
        raise ValueError("REPLAY_ID_MISMATCH")

    if provenance["version_sha256"] != verified["sha256"]:
        raise ValueError("PROVENANCE_HASH_MISMATCH")

    return {
        "snapshot_path": snapshot_path,
        "metadata_path": metadata_path,
        "verified": verified,
        "metadata": metadata,
        "provenance": provenance,
        "replay_id": replay_id,
        "version_name": version_name,
    }



def sync_directory(directory):
    fd = os.open(
        str(directory),
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_backup_manifest(transaction):
    verified = transaction["verified"]
    version_name = transaction["version_name"]

    if not isinstance(version_name, str):
        raise ValueError("INVALID_VERSION_NAME")

    if not re.fullmatch(
        r"KhachHang_[A-Za-z0-9_-]+\.txt",
        version_name
    ):
        raise ValueError("UNSAFE_VERSION_NAME")

    checksum = verified["sha256"]

    if (
        not isinstance(checksum, str)
        or not re.fullmatch(r"[0-9a-f]{64}", checksum)
    ):
        raise ValueError("INVALID_CHECKSUM")

    writer = load_module(
        "datn_v4_verified_writer",
        SAFE_WRITER
    )

    temp_version = VERSIONS / (
        ".v4_tmp_" + uuid.uuid4().hex
    )
    temp_manifest = MANIFESTS / (
        ".v4_tmp_" + uuid.uuid4().hex
    )

    final_version = VERSIONS / version_name
    final_manifest = MANIFESTS / (
        version_name + ".sha256"
    )

    version_published = False
    manifest_published = False

    try:
        result = writer.write_verified_temp(
            verified,
            temp_version
        )

        if result["sha256"] != checksum:
            raise ValueError("WRITER_CHECKSUM_MISMATCH")

        if result["size"] != verified["size"]:
            raise ValueError("WRITER_SIZE_MISMATCH")

        manifest_content = (
            f"{checksum}  {version_name}\n"
        ).encode("utf-8")

        fd = os.open(
            str(temp_manifest),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o400
        )

        try:
            with os.fdopen(fd, "wb") as f:
                f.write(manifest_content)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            raise

        os.link(
            temp_version,
            final_version,
            follow_symlinks=False
        )
        version_published = True
        sync_directory(VERSIONS)

        os.link(
            temp_manifest,
            final_manifest,
            follow_symlinks=False
        )
        manifest_published = True
        sync_directory(MANIFESTS)

        return {
            "version_name": version_name,
            "version_sha256": checksum,
            "version_published": version_published,
            "manifest_published": manifest_published,
        }

    finally:
        temp_version.unlink(missing_ok=True)
        temp_manifest.unlink(missing_ok=True)




def create_processing_state(replay_id, directory=REPLAY_STATE):
    """Create PROCESSING state without overwriting existing replay data."""
    if not isinstance(replay_id, str) or not re.fullmatch(
        r"[0-9a-f]{64}", replay_id
    ):
        raise ValueError("INVALID_REPLAY_ID")

    directory = Path(directory)
    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_REPLAY_DIRECTORY")

    record = {
        "schema_version": 1,
        "replay_id": replay_id,
        "status": "PROCESSING",
        "created_at_utc": utc_now(),
    }

    payload = (
        json.dumps(record, sort_keys=True, separators=(",", ":")) + '\n'
    ).encode("utf-8")

    path = directory / (replay_id + ".json")
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )

    created_identity = None

    try:
        opened = os.fstat(fd)
        created_identity = (opened.st_dev, opened.st_ino)

        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise ValueError("UNSAFE_CREATED_REPLAY_STATE")

        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)

        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("SHORT_REPLAY_STATE_WRITE")
            offset += written

        os.fsync(fd)

        dir_fd = os.open(
            str(directory),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        return record

    except BaseException:
        if created_identity is not None:
            try:
                current = path.lstat()
                if (
                    stat.S_ISREG(current.st_mode)
                    and (current.st_dev, current.st_ino) == created_identity
                ):
                    path.unlink()
            except FileNotFoundError:
                pass
        raise

    finally:
        os.close(fd)


def create_prepared_journal(
    transaction,
    key,
    directory=None,
):
    """Create authenticated PREPARED journal without overwriting."""
    if directory is None:
        directory = BASE / "v4-journal"

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    metadata = transaction["metadata"]
    replay_id = transaction["replay_id"]
    version_name = transaction["version_name"]
    checksum = transaction["verified"]["sha256"]

    provenance_module = load_module(
        "datn_v4_journal_metadata",
        PROVENANCE_BUILDER,
    )

    canonical = provenance_module.canonical_metadata(metadata)
    metadata_sha256 = hashlib.sha256(canonical).hexdigest()

    now = utc_now()

    record = {
        "schema_version": 1,
        "replay_id": replay_id,
        "version_name": version_name,
        "version_sha256": checksum,
        "metadata_sha256": metadata_sha256,
        "status": "PREPARED",
        "created_at_utc": now,
        "updated_at_utc": now,
        "hmac_sha256": "0" * 64,
    }

    journal_module = load_module(
        "datn_v4_integrated_journal",
        MODULE_DIR / "backup_transaction_journal_v4.py",
    )

    return journal_module.write_new_journal(
        record,
        key,
        directory=directory,
    )


def initialize_transaction(
    transaction,
    key,
    journal_directory=None,
    state_directory=None,
    lock_directory=None,
):
    """Initialize or safely resume a PREPARED transaction."""
    if journal_directory is None:
        journal_directory = BASE / "v4-journal"
    if state_directory is None:
        state_directory = REPLAY_STATE
    if lock_directory is None:
        lock_directory = REPLAY_STATE

    rid = transaction["replay_id"]

    locks = load_module(
        "datn_v4_init_lock",
        REPLAY_LOCK,
    )
    journals = load_module(
        "datn_v4_init_journal",
        MODULE_DIR / "backup_transaction_journal_v4.py",
    )
    states = load_module(
        "datn_v4_init_state_reader",
        REPLAY_STATE_READER,
    )
    provenance = load_module(
        "datn_v4_init_metadata",
        PROVENANCE_BUILDER,
    )

    expected_metadata_hash = hashlib.sha256(
        provenance.canonical_metadata(
            transaction["metadata"]
        )
    ).hexdigest()

    with locks.transaction_lock(rid, lock_directory):
        current_state = states.read_state(
            rid, state_directory
        )

        if current_state["status"] == "COMPLETED":
            raise ValueError("REPLAY_ALREADY_COMPLETED")

        try:
            record = journals.read_journal(
                rid, key, journal_directory
            )
            existing = True
        except FileNotFoundError:
            record = None
            existing = False

        if existing:
            if (
                record["status"] != "PREPARED"
                or record["replay_id"] != rid
                or record["version_sha256"]
                != transaction["verified"]["sha256"]
                or record["metadata_sha256"]
                != expected_metadata_hash
            ):
                raise ValueError("EXISTING_JOURNAL_MISMATCH")
        else:
            if current_state["status"] != "NEW":
                raise ValueError("ORPHAN_REPLAY_STATE")

            record = create_prepared_journal(
                transaction, key, journal_directory
            )

        if current_state["status"] == "NEW":
            create_processing_state(
                rid, state_directory
            )
            state_created = True
        elif current_state["status"] == "PROCESSING":
            state_created = False
        else:
            raise ValueError("UNEXPECTED_REPLAY_STATUS")

        # Resume using the authenticated version name from Journal.
        # Never generate a second version for the same Replay ID.
        return {
            "replay_id": rid,
            "version_name": record["version_name"],
            "journal_status": record["status"],
            "replay_status": "PROCESSING",
            "journal_created": not existing,
            "state_created": state_created,
        }

def process_file(snapshot_path):
    if not PROCESSING_ENABLED:
        raise RuntimeError(
            "V4_CANDIDATE_PROCESSING_DISABLED"
        )

    raise RuntimeError(
        "V4_TRANSACTION_NOT_IMPLEMENTED"
    )


def main():
    raise SystemExit(
        "V4_CANDIDATE_AUTOMATIC_EXECUTION_DISABLED"
    )


if __name__ == "__main__":
    main()
