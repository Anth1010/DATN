#!/usr/bin/env python3
"""DATN Backup V4 completion coordinator candidate.

Disabled until transaction and recovery tests pass.
"""

from pathlib import Path
import stat
import importlib.util

BASE = Path("/opt/datn/backup")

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

COMPLETION_ENABLED = False


def complete_transaction(
    replay_id,
    version_name,
    key,
    *,
    journal_directory=None,
    state_directory=None,
    lock_directory=None,
    archive_base=None,
):
    """Coordinate verified replay completion.

    No persistent state changes are permitted in this version.
    """
    if COMPLETION_ENABLED is not True:
        raise RuntimeError("V4_COMPLETION_NOT_ENABLED")

    locks = load_trusted(
        "v4_coordinator_locks",
        "backup_transaction_lock_v4_hardened_candidate2.py"
    )
    journal = load_trusted(
        "v4_coordinator_journal",
        "backup_transaction_journal_v4.py"
    )
    reader = load_trusted(
        "v4_coordinator_reader",
        "backup_replay_state_reader_v4.py"
    )
    disk = load_trusted(
        "v4_coordinator_disk",
        "backup_disk_verifier_v4_hardened_candidate3.py"
    )
    validator = load_trusted(
        "v4_coordinator_validator",
        "backup_completion_validator_v4.py"
    )

    journal_directory = (
        journal.JOURNAL_DIR if journal_directory is None
        else Path(journal_directory)
    )
    state_directory = (
        reader.STATE_DIR if state_directory is None
        else Path(state_directory)
    )
    lock_directory = (
        locks.LOCK_DIR if lock_directory is None
        else Path(lock_directory)
    )

    with locks.transaction_lock(replay_id, lock_directory):
        record = journal.read_journal(
            replay_id, key, journal_directory
        )
        if record["status"] != "VERIFIED":
            raise ValueError("JOURNAL_NOT_VERIFIED")
        if record["version_name"] != version_name:
            raise ValueError("VERSION_NAME_MISMATCH")

        state = reader.read_state(replay_id, state_directory)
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

        import hashlib
        import json

        provenance_path = (
            disk.PROVENANCE / (replay_id + ".json")
        )
        provenance_bytes = disk.read_regular(
            provenance_path,
            disk.MAX_METADATA_SIZE,
            expected_mode=0o600,
        )
        provenance_record = disk.parse_json(provenance_bytes)

        if not isinstance(provenance_record, dict):
            raise ValueError("INVALID_PROVENANCE_RECORD")

        provenance_module = load_trusted(
            "v4_coordinator_provenance",
            "backup_provenance_v4.py"
        )
        canonical = provenance_module.canonical_metadata(
            provenance_record["metadata"]
        )
        actual_metadata_sha256 = hashlib.sha256(
            canonical
        ).hexdigest()

        if actual_metadata_sha256 != record["metadata_sha256"]:
            raise ValueError("JOURNAL_METADATA_MISMATCH")

        if (
            validated["replay_id"] != replay_id
            or validated["version_name"] != version_name
            or validated["version_sha256"] != record["version_sha256"]
        ):
            raise ValueError("JOURNAL_EVIDENCE_MISMATCH")

        completion = load_trusted(
            "v4_coordinator_completion",
            "backup_replay_completion_v4_candidate2.py"
        )

        # The completion module loads its own verifier.
        # Redirect that verifier only within this isolated module.
        if archive_base is not None:
            original_loader = completion.load_disk_verifier

            def isolated_loader():
                verifier = original_loader()
                verifier.VERSIONS = archive_base / "versions"
                verifier.MANIFESTS = archive_base / "manifests"
                verifier.PROVENANCE = archive_base / "v4-provenance"
                return verifier

            completion.load_disk_verifier = isolated_loader

        completed = completion.complete_replay(
            replay_id,
            version_name,
            key,
            directory=state_directory,
        )

        if completed["status"] != "COMPLETED":
            raise ValueError("COMPLETION_STATE_INVALID")

        return {
            "eligible": True,
            "replay_id": replay_id,
            "version_name": version_name,
            "version_sha256": validated["version_sha256"],
            "state_modified": True,
            "journal_modified": False,
        }


if __name__ == "__main__":
    raise SystemExit("V4_COMPLETION_COORDINATOR_LIBRARY_ONLY")
