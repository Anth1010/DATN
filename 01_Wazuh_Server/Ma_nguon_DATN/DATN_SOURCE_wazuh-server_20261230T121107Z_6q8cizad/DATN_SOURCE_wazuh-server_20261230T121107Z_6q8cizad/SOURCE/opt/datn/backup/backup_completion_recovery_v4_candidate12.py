#!/usr/bin/env python3
"""DATN V4 crash-recoverable completion coordinator candidate."""

import hashlib
import os
import importlib.util
import re
import stat
import json
from pathlib import Path

BASE = Path("/opt/datn/backup")
DATA = Path("/var/lib/datn-backup")

JOURNAL_DIR = DATA / "v4-journal"
STATE_DIR = DATA / "v4-replay-state"
LOCK_DIR = DATA / "v4-replay-state"

RECOVERY_ENABLED = False

ID_RE = re.compile(r"^[a-f0-9]{64}$")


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
        raise ValueError("UNTRUSTED_MODULE:" + filename)

    spec = importlib.util.spec_from_file_location(name, path)

    if spec is None or spec.loader is None:
        raise ValueError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_state(state, evidence, replay_id, version_name):
    if state["status"] != "COMPLETED":
        raise ValueError("PROCESSING_STATE_NOT_COMPLETED")

    record = state["record"]

    expected = {
        "replay_id": replay_id,
        "status": "COMPLETED",
        "version_name": version_name,
        "version_sha256": evidence["version_sha256"],
        "provenance_sha256": evidence["provenance_sha256"],
    }

    for field, value in expected.items():
        if record.get(field) != value:
            raise ValueError("COMPLETED_STATE_MISMATCH:" + field)

    return True


def verify_transaction(
    replay_id,
    journal_record,
    version_name,
    key,
    disk,
    validator,
    provenance_module,
    reader,
):
    evidence = disk.verify_archive(
        version_name,
        replay_id,
        key,
    )

    validated = validator.validate_completion_evidence(
        evidence
    )

    if (
        validated["replay_id"] != replay_id
        or validated["version_name"] != version_name
        or validated["version_sha256"]
        != journal_record["version_sha256"]
    ):
        raise ValueError("JOURNAL_EVIDENCE_MISMATCH")

    provenance_path = (
        disk.PROVENANCE / (replay_id + ".json")
    )

    provenance_bytes = disk.read_regular(
        provenance_path,
        disk.MAX_METADATA_SIZE,
        expected_mode=0o600,
    )

    # Bind the second read to the exact Provenance
    # bytes authenticated by verify_archive().
    actual_provenance_sha256 = hashlib.sha256(
        provenance_bytes
    ).hexdigest()

    expected_provenance_sha256 = evidence.get(
        "provenance_sha256"
    )

    if (
        not isinstance(expected_provenance_sha256, str)
        or actual_provenance_sha256
        != expected_provenance_sha256
    ):
        raise ValueError(
            "PROVENANCE_CHANGED_AFTER_VERIFICATION"
        )

    provenance_record = disk.parse_json(provenance_bytes)

    if not isinstance(provenance_record, dict):
        raise ValueError("INVALID_PROVENANCE_RECORD")

    if (
        type(provenance_record.get("schema_version")) is not int
        or provenance_record["schema_version"] != 1
    ):
        raise ValueError("INVALID_PROVENANCE_SCHEMA")

    required = {
        "schema_version",
        "replay_id",
        "version_name",
        "version_sha256",
        "metadata",
    }

    if set(provenance_record) != required:
        raise ValueError("INVALID_PROVENANCE_FIELDS")

    if (
        provenance_record["replay_id"] != replay_id
        or provenance_record["version_name"] != version_name
        or provenance_record["version_sha256"]
        != journal_record["version_sha256"]
    ):
        raise ValueError("PROVENANCE_IDENTITY_MISMATCH")

    canonical = provenance_module.canonical_metadata(
        provenance_record["metadata"]
    )

    metadata_hash = hashlib.sha256(canonical).hexdigest()

    if metadata_hash != journal_record["metadata_sha256"]:
        raise ValueError("JOURNAL_METADATA_MISMATCH")

    return validated



def read_journal_under_existing_lock(
    transition,
    replay_id,
    key,
    directory,
    journal,
):
    """Authenticate Journal without acquiring a second transaction lock."""

    directory = Path(directory)
    before = directory.lstat()

    if (
        not stat.S_ISDIR(before.st_mode)
        or before.st_uid != 0
        or before.st_gid != 0
        or stat.S_IMODE(before.st_mode) != 0o700
    ):
        raise ValueError("INVALID_JOURNAL_DIRECTORY")

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    directory_fd = os.open(directory, flags)

    try:
        opened = os.fstat(directory_fd)

        if (
            not stat.S_ISDIR(opened.st_mode)
            or (opened.st_dev, opened.st_ino)
            != (before.st_dev, before.st_ino)
            or opened.st_uid != 0
            or opened.st_gid != 0
            or stat.S_IMODE(opened.st_mode) != 0o700
        ):
            raise ValueError("JOURNAL_DIRECTORY_CHANGED")

        current = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino)
            != (opened.st_dev, opened.st_ino)
        ):
            raise ValueError("JOURNAL_DIRECTORY_REPLACED")

        record = transition.read_journal_at(
            directory_fd,
            replay_id + ".json",
            replay_id,
            key,
            journal,
        )

        final_dir = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISDIR(final_dir.st_mode)
            or (final_dir.st_dev, final_dir.st_ino)
            != (opened.st_dev, opened.st_ino)
            or final_dir.st_uid != 0
            or final_dir.st_gid != 0
            or stat.S_IMODE(final_dir.st_mode) != 0o700
        ):
            raise ValueError("JOURNAL_DIRECTORY_REPLACED")

        return record

    finally:
        import sys

        active_error = sys.exc_info()[1]

        # Close the retained directory FD exactly once.
        fd_to_close = directory_fd
        directory_fd = None

        try:
            os.close(fd_to_close)

        except OSError as cleanup_error:
            # Preserve the original operational exception.
            if active_error is not None:
                active_error.add_note(
                    "DIRECTORY_FD_CLOSE_FAILURE: "
                    + repr(cleanup_error)
                )
            else:
                raise



def sync_and_verify_completed_state(
    reader,
    replay_id,
    directory,
    evidence,
    version_name,
):
    """Confirm State directory durability and verify published State."""

    directory = Path(directory)
    filename = replay_id + ".json"

    before_dir = directory.lstat()

    if (
        not stat.S_ISDIR(before_dir.st_mode)
        or before_dir.st_uid != 0
        or before_dir.st_gid != 0
        or stat.S_IMODE(before_dir.st_mode) != 0o700
    ):
        raise ValueError("INVALID_STATE_DIRECTORY")

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    directory_fd = os.open(directory, flags)

    try:
        opened_dir = os.fstat(directory_fd)

        if (
            not stat.S_ISDIR(opened_dir.st_mode)
            or (opened_dir.st_dev, opened_dir.st_ino)
            != (before_dir.st_dev, before_dir.st_ino)
            or opened_dir.st_uid != 0
            or opened_dir.st_gid != 0
            or stat.S_IMODE(opened_dir.st_mode) != 0o700
        ):
            raise ValueError("STATE_DIRECTORY_CHANGED")

        current_dir = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISDIR(current_dir.st_mode)
            or (current_dir.st_dev, current_dir.st_ino)
            != (opened_dir.st_dev, opened_dir.st_ino)
        ):
            raise ValueError("STATE_DIRECTORY_REPLACED")

        before_state = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(before_state.st_mode)
            or before_state.st_nlink != 1
            or before_state.st_uid != 0
            or before_state.st_gid != 0
            or stat.S_IMODE(before_state.st_mode) != 0o600
            or before_state.st_size == 0
            or before_state.st_size > 8192
        ):
            raise ValueError("UNSAFE_COMPLETED_STATE")

        # Confirm durability of the published directory entry.
        os.fsync(directory_fd)

        # Read through the existing hardened State Reader.
        final_state = reader.read_state(
            replay_id,
            directory,
        )

        validate_state(
            final_state,
            evidence,
            replay_id,
            version_name,
        )

        after_state = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISREG(after_state.st_mode)
            or (after_state.st_dev, after_state.st_ino)
            != (before_state.st_dev, before_state.st_ino)
            or after_state.st_nlink != 1
            or after_state.st_uid != 0
            or after_state.st_gid != 0
            or stat.S_IMODE(after_state.st_mode) != 0o600
            or after_state.st_size != before_state.st_size
            or after_state.st_mtime_ns != before_state.st_mtime_ns
            or after_state.st_ctime_ns != before_state.st_ctime_ns
        ):
            raise ValueError("COMPLETED_STATE_CHANGED")

        final_dir = os.stat(
            directory,
            follow_symlinks=False,
        )

        if (
            not stat.S_ISDIR(final_dir.st_mode)
            or (final_dir.st_dev, final_dir.st_ino)
            != (opened_dir.st_dev, opened_dir.st_ino)
            or final_dir.st_uid != 0
            or final_dir.st_gid != 0
            or stat.S_IMODE(final_dir.st_mode) != 0o700
        ):
            raise ValueError("STATE_DIRECTORY_REPLACED")

        return final_state

    finally:
        import sys

        active_error = sys.exc_info()[1]

        # Close the retained directory FD exactly once.
        fd_to_close = directory_fd
        directory_fd = None

        try:
            os.close(fd_to_close)

        except OSError as cleanup_error:
            # Preserve the original operational exception.
            if active_error is not None:
                active_error.add_note(
                    "DIRECTORY_FD_CLOSE_FAILURE: "
                    + repr(cleanup_error)
                )
            else:
                raise


def complete_transaction(
    replay_id,
    key,
    *,
    journal_directory=None,
    state_directory=None,
    lock_directory=None,
    archive_base=None,
):
    if RECOVERY_ENABLED is not True:
        raise RuntimeError("V4_RECOVERY_NOT_ENABLED")

    if not isinstance(replay_id, str) or not ID_RE.fullmatch(replay_id):
        raise ValueError("INVALID_REPLAY_ID")

    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("INVALID_HMAC_KEY")

    locks = load_trusted(
        "v4_recovery_locks",
        "backup_transaction_lock_v4_lease_candidate6.py",
    )

    journal = load_trusted(
        "v4_recovery_journal",
        "backup_transaction_journal_v4.py",
    )

    reader = load_trusted(
        "v4_recovery_reader",
        "backup_replay_state_reader_v4.py",
    )

    disk = load_trusted(
        "v4_recovery_disk",
        "backup_disk_verifier_v4_hardened_candidate3.py",
    )

    validator = load_trusted(
        "v4_recovery_validator",
        "backup_completion_validator_v4.py",
    )

    provenance_module = load_trusted(
        "v4_recovery_provenance",
        "backup_provenance_v4.py",
    )

    completion = load_trusted(
        "v4_recovery_completion",
        "backup_replay_completion_v4_candidate6.py",
    )

    transition = load_trusted(
        "v4_recovery_transition",
        "backup_transaction_journal_v4_recovery_candidate16.py",
    )

    journal_directory = (
        JOURNAL_DIR if journal_directory is None
        else Path(journal_directory)
    )

    state_directory = (
        STATE_DIR if state_directory is None
        else Path(state_directory)
    )

    lock_directory = (
        LOCK_DIR if lock_directory is None
        else Path(lock_directory)
    )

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

    with locks.transaction_lock(replay_id, lock_directory) as lease:

        # Authenticate Journal while holding the transaction lock.
        record = transition.read_journal_locked(
            replay_id,
            key,
            directory=journal_directory,
            lock_directory=lock_directory,
            lease=lease,
        )

        if record["status"] not in ("VERIFIED", "COMPLETED"):
            raise ValueError("INVALID_JOURNAL_STATUS")

        version_name = record["version_name"]

        # Read and classify State, including COMPLETED.
        state = reader.read_state(
            replay_id,
            state_directory,
        )

        if state["status"] not in ("PROCESSING", "COMPLETED"):
            raise ValueError("INVALID_REPLAY_STATE")

        if (
            record["status"] == "COMPLETED"
            and state["status"] != "COMPLETED"
        ):
            raise ValueError("JOURNAL_STATE_INCONSISTENCY")

        # Revalidate all archived evidence.
        validated = verify_transaction(
            replay_id,
            record,
            version_name,
            key,
            disk,
            validator,
            provenance_module,
            reader,
        )

        # Ensure the same transaction Lease remains valid.
        lease.validate(replay_id, lock_directory)

        state_modified = False

        if state["status"] == "PROCESSING":

            # Preserve and always restore the original verifier Loader.
            original_loader = completion.load_disk_verifier

            if archive_base is not None:

                def isolated_loader():
                    verifier = original_loader()
                    verifier.VERSIONS = archive_base / "versions"
                    verifier.MANIFESTS = archive_base / "manifests"
                    verifier.PROVENANCE = archive_base / "v4-provenance"
                    return verifier

                completion.load_disk_verifier = isolated_loader

            try:
                completed = completion.complete_replay(
                    replay_id,
                    version_name,
                    key,
                    directory=state_directory,
                    lease=lease,
                    lock_directory=lock_directory,
                )
            finally:
                completion.load_disk_verifier = original_loader

            if (
                not isinstance(completed, dict)
                or completed.get("status") != "COMPLETED"
            ):
                raise ValueError("COMPLETION_STATE_INVALID")

            lease.validate(replay_id, lock_directory)

            state_modified = True

        # Reconfirm State directory durability before Journal repair.
        final_state = sync_and_verify_completed_state(
            reader,
            replay_id,
            state_directory,
            validated,
            version_name,
        )

        journal_modified = False

        # Repair only the verified -> completed transition.
        if record["status"] == "VERIFIED":

            lease.validate(replay_id, lock_directory)

            transition.transition_journal_under_lock(
                replay_id,
                "VERIFIED",
                "COMPLETED",
                key,
                directory=journal_directory,
                completion_verified=True,
                lease=lease,
                lock_directory=lock_directory,
            )

            lease.validate(replay_id, lock_directory)

            journal_modified = True

        # Authenticate the final published Journal.
        final_journal = transition.read_journal_locked(
            replay_id,
            key,
            directory=journal_directory,
            lock_directory=lock_directory,
            lease=lease,
        )

        lease.validate(replay_id, lock_directory)

        if (
            final_journal["status"] != "COMPLETED"
            or final_journal["replay_id"] != replay_id
            or final_journal["version_name"] != version_name
            or final_journal["version_sha256"]
            != validated["version_sha256"]
            or final_journal["metadata_sha256"]
            != record["metadata_sha256"]
        ):
            raise ValueError("FINAL_TRANSACTION_MISMATCH")

        return {
            "eligible": True,
            "replay_id": replay_id,
            "version_name": version_name,
            "journal_status": final_journal["status"],
            "replay_status": final_state["status"],
            "state_modified": state_modified,
            "journal_modified": journal_modified,
            "recovery_verified": True,
        }


if __name__ == "__main__":
    raise SystemExit("V4_RECOVERY_LIBRARY_ONLY")
