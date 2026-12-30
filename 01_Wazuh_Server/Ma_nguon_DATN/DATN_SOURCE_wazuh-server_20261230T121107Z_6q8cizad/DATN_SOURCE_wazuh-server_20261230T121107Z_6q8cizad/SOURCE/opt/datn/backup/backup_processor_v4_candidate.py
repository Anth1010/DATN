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
