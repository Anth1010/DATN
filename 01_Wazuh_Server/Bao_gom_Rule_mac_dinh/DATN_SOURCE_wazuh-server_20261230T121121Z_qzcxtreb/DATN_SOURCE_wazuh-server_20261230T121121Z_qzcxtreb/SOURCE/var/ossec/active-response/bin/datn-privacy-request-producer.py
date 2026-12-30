#!/usr/bin/env python3
"""DATN Privacy Request Producer V1 Candidate 1."""

import json
import os
import pwd
import grp
import fcntl
import re
import stat
import sys
from pathlib import Path

BASE = Path("/var/lib/datn-privacy-attachment")
QUEUE = BASE / "requests"
PROCESSING = BASE / "processing"
COMPLETED = BASE / "completed"
STATE_DIR = BASE / "state"
LOCK_NAME = "worker.lock"

EXPECTED_AGENT = "001"
EXPECTED_ROOT = r"c:\fim-lab\privacy"

RULE_EVENTS = {
    "100420": "modified",
    "100421": "deleted",
}

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
MAX_INPUT = 1024 * 1024


def is_privacy_path(normalized):
    if not isinstance(normalized, str):
        return False

    prefix = EXPECTED_ROOT + "\\"

    if not normalized.startswith(prefix):
        return False

    relative = normalized[len(prefix):]

    if not relative:
        return False

    parts = relative.split("\\")

    invalid_chars = '<>:"|?*'

    for part in parts:
        if part in ("", ".", ".."):
            return False

        # Windows strips trailing dots and spaces.
        if part != part.rstrip(" ."):
            return False

        # Reject invalid Windows filename characters.
        if any(
            ord(ch) < 32 or ch in invalid_chars
            for ch in part
        ):
            return False

    return True


def normalize_windows_path(value):
    if not isinstance(value, str):
        raise ValueError("INVALID_PATH_TYPE")

    return value.replace("/", "\\").casefold()


def read_input():
    data = sys.stdin.buffer.readline(MAX_INPUT + 1)

    if not data:
        raise ValueError("EMPTY_ACTIVE_RESPONSE_INPUT")

    if len(data) > MAX_INPUT:
        raise ValueError("ACTIVE_RESPONSE_INPUT_TOO_LARGE")

    return json.loads(data.decode("utf-8"))


def open_checked_directory(path, expected_uid, expected_gid, mode):
    info = path.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != expected_uid
        or info.st_gid != expected_gid
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise ValueError("UNTRUSTED_DIRECTORY: " + str(path))

    fd = os.open(
        path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    actual = os.fstat(fd)

    if (
        actual.st_dev != info.st_dev
        or actual.st_ino != info.st_ino
    ):
        os.close(fd)
        raise ValueError("DIRECTORY_CHANGED_DURING_OPEN")

    return fd



def acquire_worker_lock():
    """Acquire the same exclusive lock used by Worker V7."""

    info = STATE_DIR.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_STATE_DIRECTORY")

    state_fd = os.open(
        STATE_DIR,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    lock_fd = None

    try:
        actual = os.fstat(state_fd)

        if (
            actual.st_dev != info.st_dev
            or actual.st_ino != info.st_ino
            or actual.st_uid != 0
            or actual.st_gid != 0
            or stat.S_IMODE(actual.st_mode) != 0o700
        ):
            raise ValueError("STATE_DIRECTORY_CHANGED")

        lock_fd = os.open(
            LOCK_NAME,
            os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=state_fd
        )

        lock_info = os.fstat(lock_fd)

        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != 0
            or stat.S_IMODE(lock_info.st_mode) != 0o600
            or lock_info.st_nlink != 1
        ):
            raise ValueError("UNTRUSTED_WORKER_LOCK")

        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        print("SHARED_WORKER_LOCK=ACQUIRED")
        return state_fd, lock_fd

    except Exception:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(state_fd)
        raise


def release_worker_lock(state_fd, lock_fd):
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        try:
            os.close(lock_fd)
        finally:
            os.close(state_fd)



def should_skip_metadata_only(rule_id, syscheck):
    if rule_id != "100420" or not isinstance(syscheck, dict):
        return False
    if syscheck.get("changed_attributes") != ["mtime"]:
        return False
    if syscheck.get("sha256_before") not in (None, ""):
        return False
    after = syscheck.get("sha256_after")
    return isinstance(after, str) and bool(
        re.fullmatch(r"[0-9a-fA-F]{64}", after)
    )


def process(message):
    if os.geteuid() != 0:
        raise ValueError("PRODUCER_MUST_RUN_AS_ROOT")

    if not isinstance(message, dict):
        raise ValueError("INVALID_MESSAGE_STRUCTURE")

    command = message.get("command")

    if command != "add":
        print("IGNORED_COMMAND=", command)
        return

    parameters = message.get("parameters")

    if not isinstance(parameters, dict):
        raise ValueError("INVALID_PARAMETERS")

    alert = parameters.get("alert")

    if not isinstance(alert, dict):
        raise ValueError("INVALID_ALERT")

    agent = alert.get("agent")
    rule = alert.get("rule")
    syscheck = alert.get("syscheck")

    if not all(isinstance(x, dict) for x in (agent, rule, syscheck)):
        raise ValueError("INVALID_ALERT_FIELDS")

    agent_id = str(agent.get("id", ""))
    rule_id = str(rule.get("id", ""))

    if agent_id != EXPECTED_AGENT:
        print("IGNORED_AGENT")
        return

    expected_event = RULE_EVENTS.get(rule_id)

    if expected_event is None:
        print("IGNORED_RULE")
        return

    event = syscheck.get("event")

    if event != expected_event:
        raise ValueError("RULE_EVENT_MISMATCH")

    actual_path = normalize_windows_path(syscheck.get("path"))

    if not is_privacy_path(actual_path):
        print("IGNORED_PATH")
        return

    alert_id = alert.get("id")

    if not isinstance(alert_id, str) or not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    if should_skip_metadata_only(rule_id, syscheck):
        print("IGNORED_METADATA_ONLY_MTIME=YES")
        print("ALERT_ID=", alert_id)
        print("REQUEST_CREATED=NO")
        return

    filename = alert_id + ".json"

    wazuh_uid = pwd.getpwnam("wazuh").pw_uid
    wazuh_gid = grp.getgrnam("wazuh").gr_gid

    state_fd, lock_fd = acquire_worker_lock()
    try:
        base_fd = open_checked_directory(BASE, 0, wazuh_gid, 0o710)

        try:
            queue_fd = open_checked_directory(
                QUEUE, 0, wazuh_gid, 0o1770
            )
            processing_fd = open_checked_directory(
                PROCESSING, 0, 0, 0o700
            )
            completed_fd = open_checked_directory(
                COMPLETED, 0, 0, 0o700
            )

            try:
                # Prevent duplicate requests across all transaction stages.
                for directory_fd in (
                    queue_fd, processing_fd, completed_fd
                ):
                    try:
                        os.stat(
                            filename,
                            dir_fd=directory_fd,
                            follow_symlinks=False
                        )
                    except FileNotFoundError:
                        continue
                    else:
                        print("DUPLICATE_REQUEST=SKIPPED")
                        return

                payload = (
                    json.dumps(
                        {"alert_id": alert_id},
                        separators=(",", ":")
                    ) + "\n"
                ).encode("utf-8")

                fd = os.open(
                    filename,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=queue_fd
                )

                try:
                    os.fchown(fd, wazuh_uid, wazuh_gid)
                    os.fchmod(fd, 0o600)

                    with os.fdopen(fd, "wb", closefd=False) as stream:
                        stream.write(payload)
                        stream.flush()
                        os.fsync(stream.fileno())

                    info = os.fstat(fd)

                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != wazuh_uid
                        or info.st_gid != wazuh_gid
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_nlink != 1
                        or info.st_size != len(payload)
                    ):
                        raise ValueError("REQUEST_METADATA_MISMATCH")

                except Exception:
                    try:
                        os.unlink(filename, dir_fd=queue_fd)
                        os.fsync(queue_fd)
                    except OSError:
                        pass
                    raise
                finally:
                    os.close(fd)

                os.fsync(queue_fd)

                print("REQUEST_CREATED=YES")
                print("ALERT_ID=", alert_id)
                print("RULE_ID=", rule_id)
                print("EVENT=", event)
                print("REQUEST_OWNER=wazuh:wazuh")
                print("REQUEST_MODE=600")
                print("REQUEST_DURABILITY=PASS")

            finally:
                os.close(queue_fd)
                os.close(processing_fd)
                os.close(completed_fd)

        finally:
            os.close(base_fd)
    finally:
        release_worker_lock(state_fd, lock_fd)


def main():
    message = read_input()
    process(message)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            "PRIVACY_PRODUCER_ERROR:",
            type(exc).__name__,
            str(exc),
            file=sys.stderr
        )
        sys.exit(1)
