#!/usr/bin/env python3
"""DATN Privacy Attachment Worker V5 - transactional candidate."""

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/lib/datn-privacy-attachment")
QUEUE = BASE / "requests"
PROCESSING = BASE / "processing"
STATE_DIR = BASE / "state"
STATE_FILE = STATE_DIR / "worker-state.json"
LOCK_FILE = STATE_DIR / "worker.lock"
AUDIT_DIR = BASE / "logs"
AUDIT_FILE = AUDIT_DIR / "worker-audit.jsonl"

MODULE_DIR = Path("/opt/datn/backup")
V4_FILE = MODULE_DIR / "privacy_attachment_worker_v4.py"
LOOKUP_FILE = MODULE_DIR / "privacy_attachment_lookup_v2.py"
PAYLOAD_FILE = MODULE_DIR / "privacy_attachment_payload.py"
SENDER_FILE = MODULE_DIR / "privacy_attachment_sender.py"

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


def audit(event, alert_id, details=None):
    if AUDIT_DIR.is_symlink() or not AUDIT_DIR.is_dir():
        raise ValueError("INVALID_AUDIT_DIRECTORY")

    info = AUDIT_DIR.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("UNSAFE_AUDIT_DIRECTORY")

    previous = "0" * 64

    if AUDIT_FILE.exists() or AUDIT_FILE.is_symlink():
        if AUDIT_FILE.is_symlink():
            raise ValueError("AUDIT_SYMLINK_REJECTED")

        fd = os.open(
            AUDIT_FILE,
            os.O_RDONLY | os.O_NOFOLLOW
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != 0
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
            ):
                raise ValueError("UNTRUSTED_AUDIT_FILE")

            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > 50 * 1024 * 1024:
                    raise ValueError("AUDIT_TOO_LARGE")
        finally:
            os.close(fd)

        for line in raw.splitlines():
            record = json.loads(line)
            digest = record.pop("hash")
            expected = hashlib.sha256(
                json.dumps(
                    record,
                    sort_keys=True,
                    separators=(",", ":")
                ).encode()
            ).hexdigest()

            if digest != expected or record.get("previous") != previous:
                raise ValueError("AUDIT_CHAIN_BROKEN")

            previous = digest

    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "alert_id": alert_id,
        "details": details or {},
        "previous": previous,
    }

    digest = hashlib.sha256(
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":")
        ).encode()
    ).hexdigest()

    record["hash"] = digest
    data = (
        json.dumps(record, sort_keys=True, ensure_ascii=False)
        + "\n"
    ).encode()

    fd = os.open(
        AUDIT_FILE,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
        0o600
    )

    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
            raise ValueError("UNSAFE_AUDIT_FILE")

        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def claim_requests():
    claimed = []

    for source in sorted(QUEUE.iterdir()):
        if not REQUEST_RE.fullmatch(source.name):
            continue

        target = PROCESSING / source.name

        if target.exists() or target.is_symlink():
            raise ValueError("PROCESSING_COLLISION")

        os.rename(source, target)

        directory_fd = os.open(
            QUEUE, os.O_RDONLY | os.O_DIRECTORY
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

        directory_fd = os.open(
            PROCESSING, os.O_RDONLY | os.O_DIRECTORY
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

        claimed.append(target)

    return claimed



def latest_audit_event(alert_id):
    """Read and verify the complete audit chain."""

    if AUDIT_FILE.is_symlink():
        raise ValueError("AUDIT_SYMLINK_REJECTED")

    if not AUDIT_FILE.exists():
        return None

    fd = os.open(
        AUDIT_FILE,
        os.O_RDONLY | os.O_NOFOLLOW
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

        raw = b""

        while True:
            chunk = os.read(fd, 65536)

            if not chunk:
                break

            raw += chunk

            if len(raw) > 50 * 1024 * 1024:
                raise ValueError("AUDIT_TOO_LARGE")

    finally:
        os.close(fd)

    if raw and not raw.endswith(b"\n"):
        raise ValueError("AUDIT_INCOMPLETE_FINAL_RECORD")

    previous_hash = "0" * 64
    latest = None

    for line in raw.splitlines():
        record = json.loads(line)

        if not isinstance(record, dict):
            raise ValueError("INVALID_AUDIT_RECORD")

        digest = record.get("hash")

        if not isinstance(digest, str):
            raise ValueError("AUDIT_HASH_MISSING")

        body = dict(record)
        body.pop("hash")

        expected = hashlib.sha256(
            json.dumps(
                body,
                sort_keys=True,
                separators=(",", ":")
            ).encode()
        ).hexdigest()

        if (
            digest != expected
            or body.get("previous") != previous_hash
        ):
            raise ValueError("AUDIT_CHAIN_BROKEN")

        previous_hash = digest

        if body.get("alert_id") == alert_id:
            latest = body

    return latest


def process(path, core, lookup, payload, sender, config, state, dry_run):
    alert_id = core.read_request(path)

    previous_state = state.get(alert_id, {})
    status = (
        previous_state.get("status")
        if isinstance(previous_state, dict)
        else None
    )

    journal = latest_audit_event(alert_id)
    journal_event = journal.get("event") if journal else None

    # A durable SENT event takes precedence over a stale state file.
    if journal_event == "SENT":
        if status != "SENT":
            state[alert_id] = {
                **previous_state,
                "status": "SENT",
                "result": "SMTP_ACCEPTED",
            }
            core.save_state(state)

        print("DUPLICATE_SENT=SKIPPED")
        print("STATE_RECONCILED=YES")
        print("EMAIL_SENT=NO")
        return

    # An interrupted SMTP operation must never be retried blindly.
    if journal_event in ("SENDING", "UNKNOWN"):
        if journal_event == "SENDING":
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
        return

    # Legacy SENDING state without a matching journal record is
    # treated conservatively as ambiguous.
    if status in ("SENDING", "UNKNOWN"):
        if status == "SENDING":
            audit("UNKNOWN", alert_id, {
                "reason": "LEGACY_STATE_REQUIRES_REVIEW"
            })

            state[alert_id]["status"] = "UNKNOWN"
            state[alert_id]["reason"] = "LEGACY_STATE_REQUIRES_REVIEW"
            core.save_state(state)

        print("SEND_STATUS_UNKNOWN=MANUAL_REVIEW_REQUIRED")
        print("EMAIL_SENT=NO")
        return

    if status == "SENT":
        print("LEGACY_SENT_STATE=SKIPPED")
        print("EMAIL_SENT=NO")
        return

    rule, old_hash, alert_time = lookup.find_alert(alert_id)

    created, backup_path, size = lookup.find_version(
        old_hash, alert_time
    )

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
    lookup = load_module("privacy_lookup_v5", LOOKUP_FILE)
    payload = load_module("privacy_payload_v5", PAYLOAD_FILE)
    sender = load_module("privacy_sender_v5", SENDER_FILE)

    config = core.load_config()

    if config["SMTP_TO"].lower() != EXPECTED_RECIPIENT:
        raise ValueError("UNEXPECTED_RECIPIENT")

    with LOCK_FILE.open("a+") as lock:
        os.chmod(LOCK_FILE, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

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
            "PRIVACY_WORKER_V5_DRY_RUN=PASS"
            if args.dry_run
            else "PRIVACY_WORKER_V5_SEND=PASS"
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"PRIVACY_WORKER_V5_ERROR: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr
        )
        sys.exit(1)
