#!/usr/bin/env python3
"""DATN Privacy Attachment Worker V3."""

import argparse
import fcntl
import grp
import importlib.util
import json
import os
import pwd
import re
import stat
import sys
import uuid
from pathlib import Path

BASE = Path("/var/lib/datn-privacy-attachment")
QUEUE = BASE / "requests"
STATE_DIR = BASE / "state"
STATE_FILE = STATE_DIR / "worker-state.json"
LOCK_FILE = STATE_DIR / "worker.lock"

MODULE_DIR = Path("/opt/datn/backup")
LOOKUP_FILE = MODULE_DIR / "privacy_attachment_lookup_v2.py"
PAYLOAD_FILE = MODULE_DIR / "privacy_attachment_payload.py"
SENDER_FILE = MODULE_DIR / "privacy_attachment_sender.py"
CONFIG_FILE = Path("/etc/datn/gmail.env")

EXPECTED_RECIPIENT = "phthuy2508@gmail.com"
ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
REQUEST_RE = re.compile(r"([0-9]+\.[0-9]+)\.json", re.ASCII)


def load_module(name, path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("INVALID_MODULE_FILE")

    info = path.stat()

    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise ValueError("UNTRUSTED_MODULE_PERMISSIONS")

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_config():
    if CONFIG_FILE.is_symlink():
        raise ValueError("CONFIG_SYMLINK_REJECTED")

    info = CONFIG_FILE.stat()

    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o027:
        raise ValueError("UNSAFE_SMTP_CONFIG_PERMISSIONS")

    config = {}

    for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        config[key.strip()] = value.strip().strip('"').strip("'")

    required = {
        "SMTP_HOST", "SMTP_PORT", "SMTP_USER",
        "SMTP_TO", "SMTP_APP_PASSWORD"
    }

    if not required.issubset(config):
        raise ValueError("INCOMPLETE_SMTP_CONFIGURATION")

    if config["SMTP_PORT"] not in ("465", "587"):
        raise ValueError("UNSUPPORTED_SMTP_PORT")

    if config["SMTP_TO"].lower() != EXPECTED_RECIPIENT:
        raise ValueError("UNEXPECTED_RECIPIENT")

    return config


def read_request(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)

    try:
        before = os.fstat(fd)
        wazuh_uid = pwd.getpwnam("wazuh").pw_uid
        wazuh_gid = grp.getgrnam("wazuh").gr_gid

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("INVALID_REQUEST_TYPE")

        if before.st_uid != wazuh_uid or before.st_gid != wazuh_gid:
            raise ValueError("UNTRUSTED_REQUEST_OWNER")

        if stat.S_IMODE(before.st_mode) != 0o600:
            raise ValueError("UNSAFE_REQUEST_MODE")

        if before.st_nlink != 1 or before.st_size > 1024:
            raise ValueError("INVALID_REQUEST_METADATA")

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
        ):
            raise ValueError("REQUEST_CHANGED_DURING_READ")

        payload = json.loads(b"".join(chunks).decode("utf-8"))

        if not isinstance(payload, dict) or set(payload) != {"alert_id"}:
            raise ValueError("INVALID_REQUEST_STRUCTURE")

        alert_id = payload["alert_id"]

        if not isinstance(alert_id, str) or not ID_RE.fullmatch(alert_id):
            raise ValueError("INVALID_ALERT_ID")

        if path.name != alert_id + ".json":
            raise ValueError("REQUEST_FILENAME_MISMATCH")

        return alert_id

    finally:
        os.close(fd)


def load_state():
    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
    )

    try:
        fd = os.open(STATE_FILE, flags)
    except FileNotFoundError:
        return {}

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
            raise ValueError("UNTRUSTED_STATE_FILE")

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 65536)

            if not chunk:
                break

            total += len(chunk)

            if total > 50 * 1024 * 1024:
                raise ValueError("STATE_TOO_LARGE")

            chunks.append(chunk)

        after = os.fstat(fd)

        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("STATE_CHANGED_DURING_READ")

        state = json.loads(
            b"".join(chunks).decode("utf-8")
        )

        if not isinstance(state, dict):
            raise ValueError("INVALID_STATE_STRUCTURE")

        return state

    finally:
        os.close(fd)

def save_state(state):
    data = json.dumps(
        state, ensure_ascii=False, indent=2
    ).encode("utf-8")

    temp = STATE_DIR / (".worker-" + uuid.uuid4().hex + ".tmp")
    fd = os.open(
        temp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temp, STATE_FILE)

        dir_fd = os.open(STATE_DIR, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    finally:
        temp.unlink(missing_ok=True)


def process(path, lookup, payload, sender, config, state, dry_run):
    alert_id = read_request(path)
    previous = state.get(alert_id, {})
    status = previous.get("status") if isinstance(previous, dict) else None

    if status == "SENT":
        print("DUPLICATE_SENT=SKIPPED")
        return

    if status in ("SENDING", "UNKNOWN"):
        if status == "SENDING":
            previous["status"] = "UNKNOWN"
            previous["reason"] = "INTERRUPTED_DURING_SEND"
            save_state(state)

        print("SEND_STATUS_UNKNOWN=MANUAL_REVIEW_REQUIRED")
        return

    rule, old_hash, alert_time = lookup.find_alert(alert_id)
    created, backup_path, size = lookup.find_version(old_hash, alert_time)

    data = payload.prepare_attachment(backup_path.name, old_hash)

    if len(data) != size:
        raise ValueError("ATTACHMENT_SIZE_MISMATCH")

    msg = sender.build_message(
        config, alert_id, rule, old_hash, data
    )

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

    state[alert_id] = {
        "status": "SENDING",
        "rule_id": rule,
        "sha256": old_hash,
        "filename": backup_path.name,
        "recipient": config["SMTP_TO"],
    }
    save_state(state)

    try:
        sender.send_message(config, msg)
    except Exception:
        state[alert_id]["status"] = "UNKNOWN"
        state[alert_id]["reason"] = "SMTP_RESULT_UNCERTAIN"
        save_state(state)
        raise

    state[alert_id]["status"] = "SENT"
    state[alert_id]["result"] = "SMTP_ACCEPTED"
    save_state(state)

    print("SMTP_ACCEPTED=PASS")
    print("EMAIL_SENT=YES")
    print("STATE=SENT")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--send", action="store_true")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise ValueError("ROOT_REQUIRED")

    for directory in (BASE, QUEUE, STATE_DIR):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("INVALID_PRIVATE_DIRECTORY")

    if STATE_DIR.stat().st_uid != 0 or stat.S_IMODE(STATE_DIR.stat().st_mode) != 0o700:
        raise ValueError("UNSAFE_STATE_DIRECTORY")

    lookup = load_module("privacy_lookup_v2", LOOKUP_FILE)
    payload = load_module("privacy_payload", PAYLOAD_FILE)
    sender = load_module("privacy_sender", SENDER_FILE)
    config = load_config()

    with LOCK_FILE.open("a+") as lock:
        os.chmod(LOCK_FILE, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        state = load_state()
        requests = sorted(QUEUE.iterdir())

        selected = [
            p for p in requests
            if REQUEST_RE.fullmatch(p.name)
        ]

        if not selected:
            raise ValueError("NO_REQUESTS_FOUND")

        failures = 0

        for path in selected:
            try:
                process(
                    path, lookup, payload, sender,
                    config, state, args.dry_run
                )
            except Exception as exc:
                failures += 1
                print(
                    f"REQUEST_FAILED={path.name}: {type(exc).__name__}: {exc}",
                    file=sys.stderr
                )

        print("REQUESTS_FOUND=", len(selected))
        print("REQUESTS_FAILED=", failures)

        if failures:
            raise ValueError("WORKER_PROCESSING_FAILED")

        print(
            "PRIVACY_WORKER_V3_DRY_RUN=PASS"
            if args.dry_run
            else "PRIVACY_WORKER_V3_SEND=PASS"
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_WORKER_V3_ERROR: {type(exc).__name__}: {exc}",
            file=sys.stderr
        )
        sys.exit(1)
