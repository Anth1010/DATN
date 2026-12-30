#!/usr/bin/env python3
"""DATN Privacy Attachment Worker V7 Candidate 11."""

import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import pwd
import grp
import re
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/lib/datn-privacy-attachment")
QUEUE = BASE / "requests"
PROCESSING = BASE / "processing"
COMPLETED = BASE / "completed"
STATE_DIR = BASE / "state"
STATE_FILE = STATE_DIR / "worker-state.json"
LOCK_FILE = STATE_DIR / "worker.lock"
AUDIT_DIR = BASE / "logs"
AUDIT_FILE = AUDIT_DIR / "worker-audit.jsonl"

MODULE_DIR = Path("/opt/datn/backup")
V4_FILE = MODULE_DIR / "privacy_attachment_worker_v4_candidate2.py"
LOOKUP_FILE = MODULE_DIR / "privacy_attachment_lookup_v4_candidate3.py"
PAYLOAD_FILE = MODULE_DIR / "privacy_attachment_payload_v3_candidate1.py"
SENDER_FILE = MODULE_DIR / "privacy_attachment_sender_v3.py"

EXPECTED_RECIPIENT = "phthuy2508@gmail.com"
ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
REQUEST_RE = re.compile(r"([0-9]+\.[0-9]+)\.json", re.ASCII)


def load_module(name, path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("INVALID_MODULE_FILE")

    info = path.stat()

    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise ValueError("UNTRUSTED_MODULE")

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module



@contextlib.contextmanager
def safe_lock(dry_run):
    flags = os.O_RDONLY if dry_run else os.O_RDWR
    flags |= os.O_NOFOLLOW | os.O_NONBLOCK

    fd = os.open(LOCK_FILE, flags)

    try:
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ValueError("UNTRUSTED_LOCK_FILE")

        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd

    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)



def audit(event, alert_id, details=None):
    allowed = {
        "PREPARED", "SENDING", "SENT",
        "UNKNOWN", "MANUAL_REVIEW"
    }

    transitions = {
        None: {"PREPARED", "MANUAL_REVIEW"},
        "PREPARED": {"SENDING", "UNKNOWN", "MANUAL_REVIEW"},
        "SENDING": {"SENT", "UNKNOWN", "MANUAL_REVIEW"},
        "UNKNOWN": {"MANUAL_REVIEW"},
        "SENT": set(),
        "MANUAL_REVIEW": set(),
    }

    if event not in allowed:
        raise ValueError("INVALID_AUDIT_EVENT")

    if not isinstance(alert_id, str) or not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_AUDIT_ALERT_ID")

    if details is not None and not isinstance(details, dict):
        raise ValueError("INVALID_AUDIT_DETAILS")

    if AUDIT_DIR.is_symlink() or not AUDIT_DIR.is_dir():
        raise ValueError("INVALID_AUDIT_DIRECTORY")

    directory_info = AUDIT_DIR.stat()

    if (
        directory_info.st_uid != 0
        or stat.S_IMODE(directory_info.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_AUDIT_DIRECTORY")

    previous_hash = "0" * 64
    latest_events = {}
    old_identity = None

    if AUDIT_FILE.exists() or AUDIT_FILE.is_symlink():
        fd = os.open(
            AUDIT_FILE,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )

        try:
            info = os.fstat(fd)

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise ValueError("UNTRUSTED_AUDIT_FILE")

            old_identity = (info.st_dev, info.st_ino)

            chunks = []
            total = 0

            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break

                total += len(chunk)

                if total > 50 * 1024 * 1024:
                    raise ValueError("AUDIT_TOO_LARGE")

                chunks.append(chunk)

            raw = b"".join(chunks)

        finally:
            os.close(fd)

        if raw and not raw.endswith(bytes([10])):
            raise ValueError("AUDIT_INCOMPLETE_FINAL_RECORD")

        for number, line in enumerate(raw.splitlines(), 1):
            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError("INVALID_AUDIT_RECORD")

            digest = record.get("hash")

            if (
                not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
            ):
                raise ValueError("INVALID_AUDIT_HASH")

            body = dict(record)
            body.pop("hash")

            expected = hashlib.sha256(
                json.dumps(
                    body,
                    sort_keys=True,
                    separators=(",", ":")
                ).encode()
            ).hexdigest()

            current_id = body.get("alert_id")
            current_event = body.get("event")

            if (
                digest != expected
                or body.get("previous") != previous_hash
                or not isinstance(current_id, str)
                or not ID_RE.fullmatch(current_id)
                or current_event not in allowed
            ):
                raise ValueError(
                    "AUDIT_CHAIN_INVALID_RECORD_" + str(number)
                )

            old_event = latest_events.get(current_id)

            if current_event not in transitions[old_event]:
                raise ValueError(
                    "AUDIT_TRANSITION_INVALID_RECORD_" + str(number)
                )

            latest_events[current_id] = current_event
            previous_hash = digest

    old_event = latest_events.get(alert_id)

    if event not in transitions[old_event]:
        raise ValueError("AUDIT_EVENT_TRANSITION_REJECTED")

    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "alert_id": alert_id,
        "details": details or {},
        "previous": previous_hash,
    }

    data_hash = hashlib.sha256(
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":")
        ).encode()
    ).hexdigest()

    record["hash"] = data_hash

    data = (
        json.dumps(
            record,
            sort_keys=True,
            ensure_ascii=False
        ) + chr(10)
    ).encode("utf-8")

    fd = os.open(
        AUDIT_FILE,
        os.O_RDWR | os.O_APPEND | os.O_CREAT |
        os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600
    )

    try:
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ValueError("UNTRUSTED_AUDIT_FILE")

        if old_identity is not None:
            if (info.st_dev, info.st_ino) != old_identity:
                raise ValueError("AUDIT_FILE_REPLACED")
        elif info.st_size != 0:
            raise ValueError("AUDIT_FILE_CREATED_CONCURRENTLY")

        if info.st_size != 0:
            os.lseek(fd, 0, os.SEEK_END)
            os.lseek(fd, -1, os.SEEK_END)

            if os.read(fd, 1) != bytes([10]):
                raise ValueError("AUDIT_INCOMPLETE_FINAL_RECORD")

            os.lseek(fd, 0, os.SEEK_END)

        view = memoryview(data)

        while view:
            written = os.write(fd, view)

            if written <= 0:
                raise OSError("AUDIT_SHORT_WRITE")

            view = view[written:]

        os.fsync(fd)

    finally:
        os.close(fd)



def claim_requests():
    claimed = []

    uid = pwd.getpwnam("wazuh").pw_uid
    gid = grp.getgrnam("wazuh").gr_gid

    libc = ctypes.CDLL(None, use_errno=True)

    try:
        renameat2 = libc.renameat2
    except AttributeError as exc:
        raise RuntimeError("RENAMEAT2_UNAVAILABLE") from exc

    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int

    for source in sorted(QUEUE.iterdir()):
        if not REQUEST_RE.fullmatch(source.name):
            continue

        target = PROCESSING / source.name

        if target.exists() or target.is_symlink():
            raise ValueError("PROCESSING_COLLISION")

        fd = os.open(
            source,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )

        try:
            before = os.fstat(fd)

            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != uid
                or before.st_gid != gid
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1
                or before.st_size > 1024
            ):
                raise ValueError("UNTRUSTED_REQUEST")

            chunks = []
            total = 0

            while True:
                chunk = os.read(fd, 1025 - total)
                if not chunk:
                    break

                total += len(chunk)

                if total > 1024:
                    raise ValueError("REQUEST_TOO_LARGE")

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
                raise ValueError("REQUEST_CHANGED_DURING_READ")

            payload = json.loads(
                b"".join(chunks).decode("utf-8")
            )

            if (
                not isinstance(payload, dict)
                or set(payload) != {"alert_id"}
            ):
                raise ValueError("INVALID_REQUEST_STRUCTURE")

            alert_id = payload["alert_id"]

            if (
                not isinstance(alert_id, str)
                or not ID_RE.fullmatch(alert_id)
                or source.name != alert_id + ".json"
            ):
                raise ValueError("INVALID_REQUEST_IDENTITY")

            current = source.lstat()

            if (
                current.st_dev != before.st_dev
                or current.st_ino != before.st_ino
            ):
                raise ValueError("REQUEST_REPLACED_BEFORE_CLAIM")

        finally:
            os.close(fd)

        result = renameat2(
            -100,
            os.fsencode(source),
            -100,
            os.fsencode(target),
            1
        )

        if result != 0:
            error = ctypes.get_errno()

            if error == errno.EEXIST:
                raise ValueError("PROCESSING_COLLISION")

            raise OSError(
                error,
                os.strerror(error),
                str(target)
            )

        claimed_info = target.lstat()

        if (
            not stat.S_ISREG(claimed_info.st_mode)
            or claimed_info.st_dev != before.st_dev
            or claimed_info.st_ino != before.st_ino
            or claimed_info.st_uid != uid
            or claimed_info.st_gid != gid
            or stat.S_IMODE(claimed_info.st_mode) != 0o600
            or claimed_info.st_nlink != 1
            or claimed_info.st_size != before.st_size
        ):
            raise ValueError("REQUEST_CHANGED_DURING_CLAIM")

        for directory in (QUEUE, PROCESSING):
            directory_fd = os.open(
                directory,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        claimed.append(target)

    return claimed



def latest_audit_event(alert_id):
    if not isinstance(alert_id, str) or not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_AUDIT_ALERT_ID")

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    try:
        fd = os.open(AUDIT_FILE, flags)
    except FileNotFoundError:
        return None

    try:
        before = os.fstat(fd)

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_gid != 0
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_size > 50 * 1024 * 1024
        ):
            raise ValueError("UNTRUSTED_AUDIT_FILE")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break

            total += len(chunk)
            if total > 50 * 1024 * 1024:
                raise ValueError("AUDIT_TOO_LARGE")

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
            raise ValueError("AUDIT_CHANGED_DURING_READ")

        raw = b"".join(chunks)

    finally:
        os.close(fd)

    if raw and not raw.endswith(bytes([10])):
        raise ValueError("AUDIT_INCOMPLETE_FINAL_RECORD")

    allowed = {
        "PREPARED", "SENDING", "SENT",
        "UNKNOWN", "MANUAL_REVIEW"
    }

    transitions = {
        None: {"PREPARED", "MANUAL_REVIEW"},
        "PREPARED": {"SENDING", "UNKNOWN", "MANUAL_REVIEW"},
        "SENDING": {"SENT", "UNKNOWN", "MANUAL_REVIEW"},
        "UNKNOWN": {"MANUAL_REVIEW"},
        "SENT": set(),
        "MANUAL_REVIEW": set(),
    }

    previous_hash = "0" * 64
    latest_events = {}
    latest = None

    for number, line in enumerate(raw.splitlines(), 1):
        try:
            record = json.loads(line)
        except Exception as exc:
            raise ValueError(
                "AUDIT_INVALID_JSON_RECORD_" + str(number)
            ) from exc

        if not isinstance(record, dict):
            raise ValueError("INVALID_AUDIT_RECORD")

        digest = record.get("hash")

        if (
            not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError("INVALID_AUDIT_HASH")

        body = dict(record)
        body.pop("hash")

        expected_hash = hashlib.sha256(
            json.dumps(
                body,
                sort_keys=True,
                separators=(",", ":")
            ).encode()
        ).hexdigest()

        current_id = body.get("alert_id")
        current_event = body.get("event")

        if (
            digest != expected_hash
            or body.get("previous") != previous_hash
            or not isinstance(current_id, str)
            or not ID_RE.fullmatch(current_id)
            or current_event not in allowed
        ):
            raise ValueError(
                "AUDIT_CHAIN_INVALID_RECORD_" + str(number)
            )

        old_event = latest_events.get(current_id)

        if current_event not in transitions[old_event]:
            raise ValueError(
                "AUDIT_TRANSITION_INVALID_RECORD_" + str(number)
            )

        latest_events[current_id] = current_event
        previous_hash = digest

        if current_id == alert_id:
            latest = body

    return latest



def archive_sent_request(
    path, alert_id, core, journal_event, state_record
):
    """Archive only a durably verified SENT request."""

    if journal_event != "SENT":
        raise ValueError("AUDIT_NOT_SENT")

    if (
        not isinstance(state_record, dict)
        or state_record.get("status") != "SENT"
        or state_record.get("result") != "SMTP_ACCEPTED"
    ):
        raise ValueError("STATE_NOT_DURABLY_SENT")

    if path.parent != PROCESSING:
        raise ValueError("INVALID_ARCHIVE_SOURCE_DIRECTORY")

    if path.name != alert_id + ".json":
        raise ValueError("ARCHIVE_REQUEST_NAME_MISMATCH")

    if core.read_request(path) != alert_id:
        raise ValueError("ARCHIVE_ALERT_ID_MISMATCH")

    source_info = path.lstat()

    wazuh_uid = pwd.getpwnam("wazuh").pw_uid
    wazuh_gid = grp.getgrnam("wazuh").gr_gid

    if (
        not stat.S_ISREG(source_info.st_mode)
        or source_info.st_uid != wazuh_uid
        or source_info.st_gid != wazuh_gid
        or stat.S_IMODE(source_info.st_mode) != 0o600
        or source_info.st_nlink != 1
    ):
        raise ValueError("UNTRUSTED_ARCHIVE_SOURCE")

    if COMPLETED.is_symlink():
        raise ValueError("COMPLETED_DIRECTORY_SYMLINK")

    try:
        os.mkdir(COMPLETED, 0o700)
    except FileExistsError:
        pass

    directory_info = COMPLETED.lstat()

    if (
        not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != 0
        or directory_info.st_gid != 0
        or stat.S_IMODE(directory_info.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_COMPLETED_DIRECTORY")

    destination = COMPLETED / path.name

    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = libc.renameat2

    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int

    # RENAME_NOREPLACE = 1
    result = renameat2(
        -100,
        os.fsencode(path),
        -100,
        os.fsencode(destination),
        1,
    )

    if result != 0:
        error = ctypes.get_errno()

        if error != errno.EEXIST:
            raise OSError(
                error,
                os.strerror(error),
                str(destination),
            )

        # Existing destination: verify both files before
        # removing the duplicate processing request.
        def read_verified_regular(file_path, expected_uid, expected_gid):
            flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | os.O_NONBLOCK
            )

            fd = os.open(file_path, flags)

            try:
                before = os.fstat(fd)

                if (
                    not stat.S_ISREG(before.st_mode)
                    or before.st_uid != expected_uid
                    or before.st_gid != expected_gid
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1
                    or before.st_size > 1024
                ):
                    raise ValueError("UNTRUSTED_DUPLICATE_ARCHIVE_FILE")

                chunks = []
                total = 0

                while True:
                    chunk = os.read(fd, 1025 - total)

                    if not chunk:
                        break

                    total += len(chunk)

                    if total > 1024:
                        raise ValueError("DUPLICATE_REQUEST_TOO_LARGE")

                    chunks.append(chunk)

                after = os.fstat(fd)

                if (
                    before.st_dev != after.st_dev
                    or before.st_ino != after.st_ino
                    or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns
                ):
                    raise ValueError("DUPLICATE_FILE_CHANGED_DURING_READ")

                return b"".join(chunks), before

            finally:
                os.close(fd)

        source_data, verified_source = read_verified_regular(
            path, wazuh_uid, wazuh_gid
        )

        if (
            verified_source.st_dev != source_info.st_dev
            or verified_source.st_ino != source_info.st_ino
        ):
            raise ValueError("DUPLICATE_SOURCE_IDENTITY_CHANGED")

        destination_data, verified_destination = read_verified_regular(
            destination, wazuh_uid, wazuh_gid
        )

        if source_data != destination_data:
            raise ValueError("ARCHIVE_COLLISION_CONTENT_MISMATCH")

        # Verify the request identity in both copies.
        expected_request = (
            '{"alert_id":"' + alert_id + '"}'
        ).encode("utf-8")

        # Accept canonical JSON with either no trailing
        # newline or exactly one LF.
        allowed_request_forms = (
            expected_request,
            expected_request + b"\n",
        )

        if source_data not in allowed_request_forms:
            raise ValueError("DUPLICATE_REQUEST_IDENTITY_MISMATCH")

        # Remove only the verified duplicate source.
        processing_fd = os.open(
            PROCESSING,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )

        try:
            current = os.stat(
                path.name,
                dir_fd=processing_fd,
                follow_symlinks=False
            )

            if (
                not stat.S_ISREG(current.st_mode)
                or current.st_dev != verified_source.st_dev
                or current.st_ino != verified_source.st_ino
            ):
                raise ValueError("DUPLICATE_SOURCE_REPLACED")

            os.unlink(path.name, dir_fd=processing_fd)
            os.fsync(processing_fd)

        finally:
            os.close(processing_fd)

        for directory in (BASE, COMPLETED):
            fd = os.open(
                directory,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

        print("IDEMPOTENT_ARCHIVE=PASS")
        print("EXISTING_ARCHIVE_PRESERVED=YES")
        print("CONTENT_MATCH=PASS")
        print("SOURCE_DUPLICATE_REMOVED=YES")
        print("EMAIL_SENT=NO")
        return

    archived_info = destination.lstat()

    if (
        not stat.S_ISREG(archived_info.st_mode)
        or archived_info.st_dev != source_info.st_dev
        or archived_info.st_ino != source_info.st_ino
        or archived_info.st_uid != wazuh_uid
        or archived_info.st_gid != wazuh_gid
        or stat.S_IMODE(archived_info.st_mode) != 0o600
        or archived_info.st_nlink != 1
    ):
        raise ValueError("ARCHIVED_FILE_IDENTITY_MISMATCH")

    for directory in (BASE, PROCESSING, COMPLETED):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    print("REQUEST_ARCHIVED=YES")
    print("ARCHIVE_FILE=", destination.name)
    print("ARCHIVE_INODE_VERIFIED=PASS")
    print("ARCHIVE_DIRECTORY_SYNC=PASS")


def process(path, core, lookup, payload, sender, config, state, dry_run):
    alert_id = core.read_request(path)

    previous_state = state.get(alert_id, {})

    if not isinstance(previous_state, dict):
        raise ValueError("INVALID_STATE_RECORD_MANUAL_REVIEW")

    status = previous_state.get("status")

    journal = latest_audit_event(alert_id)
    journal_event = journal.get("event") if journal else None

    allowed_events = {
        "PREPARED", "SENDING", "SENT",
        "UNKNOWN", "MANUAL_REVIEW"
    }

    if journal_event is not None and journal_event not in allowed_events:
        raise ValueError("INVALID_AUDIT_EVENT_MANUAL_REVIEW")

    # A verified durable SENT record prevents duplicate delivery.
    if journal_event == "SENT":
        if (
            status != "SENT"
            or previous_state.get("result") != "SMTP_ACCEPTED"
        ):
            if not dry_run:
                state[alert_id] = {
                    **previous_state,
                    "status": "SENT",
                    "result": "SMTP_ACCEPTED",
                    "reason": None,
                }
                core.save_state(state)

        if not dry_run:
            archive_sent_request(
                path,
                alert_id,
                core,
                journal_event,
                state.get(alert_id),
            )
        else:
            print("DRY_RUN_ARCHIVE=WOULD_ARCHIVE")

        print("DUPLICATE_SENT=SKIPPED")
        print("STATE_RECONCILED=YES")
        print("EMAIL_SENT=NO")
        return

    # An interrupted SMTP operation is ambiguous.
    if journal_event == "SENDING":
        if not dry_run:
            audit("UNKNOWN", alert_id, {
                "reason": "RECOVERED_AFTER_INTERRUPTED_SEND"
            })

            state[alert_id] = {
                **previous_state,
                "status": "UNKNOWN",
                "reason": "RECOVERED_AFTER_INTERRUPTED_SEND",
            }
            core.save_state(state)

        print("SEND_STATUS_UNKNOWN=MANUAL_REVIEW_REQUIRED")
        print("EMAIL_SENT=NO")
        raise RuntimeError("MANUAL_REVIEW_REQUIRED_AFTER_SENDING")

    # UNKNOWN and MANUAL_REVIEW are terminal for automatic processing.
    if journal_event in ("UNKNOWN", "MANUAL_REVIEW"):
        if status != journal_event and not dry_run:
            state[alert_id] = {
                **previous_state,
                "status": journal_event,
                "reason": previous_state.get(
                    "reason", "AUDIT_REQUIRES_MANUAL_REVIEW"
                ),
            }
            core.save_state(state)

        print("SEND_STATUS_UNKNOWN=MANUAL_REVIEW_REQUIRED")
        print("EMAIL_SENT=NO")
        raise RuntimeError("MANUAL_REVIEW_REQUIRED")

    # PREPARED is resumable only when state is absent or also PREPARED.
    if journal_event == "PREPARED":
        if status not in (None, "PREPARED"):
            print("STATE_AUDIT_MISMATCH=MANUAL_REVIEW")
            print("EMAIL_SENT=NO")
            raise RuntimeError("PREPARED_STATE_MISMATCH")

    # State without a corresponding audit record is never sufficient
    # evidence to authorize another email.
    if journal is None and status is not None:
        print("STATE_WITHOUT_AUDIT=MANUAL_REVIEW")
        print("EMAIL_SENT=NO")
        raise RuntimeError("STATE_WITHOUT_AUDIT_MANUAL_REVIEW")

    try:
        rule, old_hash, alert_time = lookup.find_alert(alert_id)

        created, backup_path, size = lookup.find_version(
            old_hash, alert_time
        )

        data = payload.prepare_attachment(
            backup_path.name, old_hash
        )

        if len(data) != size:
            raise ValueError("ATTACHMENT_SIZE_MISMATCH")

        reference_parts = backup_path.name.split("::", 2)

        if (
            len(reference_parts) != 3
            or reference_parts[0] != "PV4"
        ):
            raise ValueError("INVALID_PV4_BACKUP_REFERENCE")

        source_relative_path = reference_parts[2]

        msg = sender.build_message(
            config,
            alert_id,
            rule,
            old_hash,
            data,
            source_relative_path=source_relative_path,
        )

    except Exception as exc:
        error_type = type(exc).__name__

        # A dry-run must never modify audit or state.
        if dry_run:
            print("DRY_RUN_VALIDATION=FAIL")
            print("DRY_RUN_REASON=PRE_SEND_VALIDATION_FAILED")
            print("EMAIL_SENT=NO")

            raise RuntimeError(
                "DRY_RUN_PRE_SEND_VALIDATION_FAILED"
            ) from exc

        # Persist the audit before changing state.
        # If audit fails, fail closed and never reach SMTP.
        audit("MANUAL_REVIEW", alert_id, {
            "reason": "PRE_SEND_VALIDATION_FAILED",
            "error_type": error_type,
        })

        state[alert_id] = {
            **previous_state,
            "status": "MANUAL_REVIEW",
            "reason": "PRE_SEND_VALIDATION_FAILED",
            "error_type": error_type,
        }

        core.save_state(state)

        print("SEND_STATUS=MANUAL_REVIEW")
        print("MANUAL_REVIEW_REASON=PRE_SEND_VALIDATION_FAILED")
        print("EMAIL_SENT=NO")

        raise RuntimeError(
            "MANUAL_REVIEW_REQUIRED_PRE_SEND_VALIDATION"
        ) from exc

    print("ALERT_ID=", alert_id)
    print("RULE_ID=", rule)
    print("BACKUP_FILE=", backup_path.name)
    print("ATTACHMENT_SIZE=", len(data))
    print("SHA256_VERIFIED=PASS")
    print("MANIFEST_VERIFIED=PASS")
    print("RECIPIENT=", config["SMTP_TO"])

    if dry_run:
        print("DRY_RUN=PASS")
        print("EMAIL_SENT=NO")
        return

    # Write PREPARED to the durable journal before updating state.
    if journal_event != "PREPARED":
        audit("PREPARED", alert_id, {
            "sha256": old_hash,
            "size": size,
            "rule_id": rule,
        })

    state[alert_id] = {
        "status": "PREPARED",
        "rule_id": rule,
        "sha256": old_hash,
        "filename": backup_path.name,
        "size": size,
        "recipient": config["SMTP_TO"],
    }

    core.save_state(state)

    # Journal SENDING must be durable before SMTP is called.
    audit("SENDING", alert_id)

    state[alert_id]["status"] = "SENDING"
    core.save_state(state)

    try:
        sender.send_message(config, msg)

    except Exception:
        # If this audit write fails, the previous SENDING record
        # still prevents an automatic retry on the next execution.
        audit("UNKNOWN", alert_id, {
            "reason": "SMTP_RESULT_UNCERTAIN"
        })

        state[alert_id]["status"] = "UNKNOWN"
        state[alert_id]["reason"] = "SMTP_RESULT_UNCERTAIN"
        core.save_state(state)

        raise

    # Journal SENT first. If state persistence fails, V6 can
    # reconstruct SENT from the verified audit chain.
    audit("SENT", alert_id, {
        "sha256": old_hash,
        "size": size,
        "recipient": config["SMTP_TO"],
    })

    state[alert_id]["status"] = "SENT"
    state[alert_id]["result"] = "SMTP_ACCEPTED"
    core.save_state(state)

    print("SMTP_ACCEPTED=PASS")
    print("EMAIL_SENT=YES")
    print("STATE=SENT")
    print("TRANSACTION_JOURNAL=PASS")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--send", action="store_true")
    mode.add_argument("--claim-only", action="store_true")
    mode.add_argument("--archive-sent-only", metavar="ALERT_ID")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise ValueError("ROOT_REQUIRED")

    for directory in (BASE, QUEUE, PROCESSING, STATE_DIR, AUDIT_DIR):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("INVALID_PRIVATE_DIRECTORY")

    if (
        STATE_DIR.stat().st_uid != 0
        or stat.S_IMODE(STATE_DIR.stat().st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_STATE_DIRECTORY")

    if (
        PROCESSING.stat().st_uid != 0
        or stat.S_IMODE(PROCESSING.stat().st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_PROCESSING_DIRECTORY")

    core = load_module("privacy_worker_core", V4_FILE)

    if args.archive_sent_only is not None:
        alert_id = args.archive_sent_only

        if not ID_RE.fullmatch(alert_id):
            raise ValueError("INVALID_ARCHIVE_ALERT_ID")

        with safe_lock(False):
            state = core.load_state()

            journal = latest_audit_event(alert_id)
            journal_event = journal.get("event") if journal else None

            if journal_event != "SENT":
                raise ValueError("AUDIT_NOT_SENT")

            state_record = state.get(alert_id)

            if (
                not isinstance(state_record, dict)
                or state_record.get("status") != "SENT"
                or state_record.get("result") != "SMTP_ACCEPTED"
            ):
                raise ValueError("STATE_NOT_DURABLY_SENT")

            request = PROCESSING / (alert_id + ".json")

            if not request.exists() or request.is_symlink():
                raise ValueError("ARCHIVE_REQUEST_NOT_FOUND")

            archive_sent_request(
                request,
                alert_id,
                core,
                journal_event,
                state_record,
            )

            print("ARCHIVE_ONLY=PASS")
            print("AUDIT_VERIFIED=YES")
            print("STATE_VERIFIED=YES")
            print("SMTP_CONNECTION=NO")
            print("EMAIL_SENT=NO")
            return

    lookup = load_module("privacy_lookup_v5", LOOKUP_FILE)
    payload = load_module("privacy_payload_v5", PAYLOAD_FILE)
    sender = load_module("privacy_sender_v5", SENDER_FILE)

    config = core.load_config()

    if config["SMTP_TO"].lower() != EXPECTED_RECIPIENT:
        raise ValueError("UNEXPECTED_RECIPIENT")

    with safe_lock(args.dry_run):

        state = core.load_state()

        if args.claim_only:
            claimed = claim_requests()
            print("CLAIMED_REQUESTS=", len(claimed))
            for item in claimed:
                print("CLAIMED_FILE=", item.name)
            print("ATOMIC_CLAIM_ONLY=PASS")
            print("EMAIL_SENT=NO")
            return

        if args.send:
            claim_requests()

        paths = sorted(
            p for p in PROCESSING.iterdir()
            if REQUEST_RE.fullmatch(p.name)
        )

        if args.dry_run:
            paths += sorted(
                p for p in QUEUE.iterdir()
                if REQUEST_RE.fullmatch(p.name)
            )

        if not paths:
            raise ValueError("NO_REQUESTS_FOUND")

        failures = 0

        for path in paths:
            try:
                process(
                    path, core, lookup, payload,
                    sender, config, state, args.dry_run
                )
            except Exception as exc:
                failures += 1
                print(
                    f"REQUEST_FAILED={path.name}: "
                    f"{type(exc).__name__}: {exc}",
                    file=sys.stderr
                )

        print("REQUESTS_FOUND=", len(paths))
        print("REQUESTS_FAILED=", failures)

        if failures:
            raise ValueError("WORKER_PROCESSING_FAILED")

        print(
            "PRIVACY_WORKER_V7_DRY_RUN=PASS"
            if args.dry_run
            else "PRIVACY_WORKER_V7_SEND=PASS"
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_WORKER_V7_ERROR: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr
        )
        sys.exit(1)
