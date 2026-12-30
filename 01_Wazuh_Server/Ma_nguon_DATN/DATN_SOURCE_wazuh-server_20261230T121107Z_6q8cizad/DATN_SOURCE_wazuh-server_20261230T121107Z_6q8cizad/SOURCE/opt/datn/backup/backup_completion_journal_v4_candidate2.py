#!/usr/bin/env python3
"""DATN Backup V4: read-only completion preflight candidate."""

import importlib.util
import re
import stat
from pathlib import Path

BASE = Path("/opt/datn/backup")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_trusted(name, filename):
    path = BASE / filename
    info = path.lstat()

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("UNTRUSTED_MODULE")

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def preflight_completion(
    replay_id,
    version_name,
    key,
    journal_directory=None,
    state_directory=None,
    lock_directory=None,
    archive_base=None,
):
    if not isinstance(replay_id, str) or not HEX64.fullmatch(replay_id):
        raise ValueError("INVALID_REPLAY_ID")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    locks = load_trusted(
        "v4_preflight_locks",
        "backup_transaction_lock_v4.py"
    )
    journal = load_trusted(
        "v4_preflight_journal",
        "backup_transaction_journal_v4.py"
    )
    reader = load_trusted(
        "v4_preflight_reader",
        "backup_replay_state_reader_v4.py"
    )
    disk = load_trusted(
        "v4_preflight_disk",
        "backup_disk_verifier_v4.py"
    )
    validator = load_trusted(
        "v4_preflight_validator",
        "backup_completion_validator_v4.py"
    )

    journal_directory = (
        journal.JOURNAL_DIR
        if journal_directory is None else Path(journal_directory)
    )
    state_directory = (
        reader.STATE_DIR
        if state_directory is None else Path(state_directory)
    )
    lock_directory = (
        locks.LOCK_DIR
        if lock_directory is None else Path(lock_directory)
    )

    with locks.transaction_lock(replay_id, lock_directory):
        record = journal.read_journal(
            replay_id, key, journal_directory
        )

        if record["status"] != "VERIFIED":
            raise ValueError("JOURNAL_NOT_VERIFIED")

        if record["version_name"] != version_name:
            raise ValueError("VERSION_NAME_MISMATCH")

        state = reader.read_state(
            replay_id, state_directory
        )

        if state["status"] != "PROCESSING":
            raise ValueError("REPLAY_NOT_PROCESSING")

        if archive_base is not None:
            archive_base = Path(archive_base)

            info = archive_base.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0
                or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise ValueError("UNSAFE_ARCHIVE_BASE")

            disk.VERSIONS = archive_base / "versions"
            disk.MANIFESTS = archive_base / "manifests"
            disk.PROVENANCE = archive_base / "v4-provenance"

        evidence = disk.verify_archive(
            version_name, replay_id, key
        )

        validated = validator.validate_completion_evidence(
            evidence
        )

        if (
            validated["replay_id"] != replay_id
            or validated["version_name"] != version_name
            or validated["version_sha256"] != record["version_sha256"]
        ):
            raise ValueError("JOURNAL_EVIDENCE_MISMATCH")

        return {
            "eligible": True,
            "replay_id": replay_id,
            "version_name": version_name,
            "version_sha256": validated["version_sha256"],
            "state_modified": False,
            "journal_modified": False,
        }


if __name__ == "__main__":
    raise SystemExit("V4_COMPLETION_PREFLIGHT_LIBRARY_ONLY")
