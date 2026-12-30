#!/usr/bin/env python3
"""DATN FIM Privacy Queue Guard Candidate 3.

Quarantine only terminal MANUAL_REVIEW or UNKNOWN processing requests
when root-owned state and hash-chained Worker16 audit independently agree.
Never modifies the Worker16 audit, state, or backup repository; never sends mail.
"""
import argparse
import ctypes
import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import sys
from pathlib import Path
from datetime import datetime, timezone

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
NAME_RE = re.compile(r"([0-9]+\.[0-9]+)\.json", re.ASCII)
ALLOWED = {"PREPARED", "SENDING", "SENT", "UNKNOWN", "MANUAL_REVIEW"}
TRANSITIONS = {
    None: {"PREPARED", "MANUAL_REVIEW"},
    "PREPARED": {"SENDING", "UNKNOWN", "MANUAL_REVIEW"},
    "SENDING": {"SENT", "UNKNOWN", "MANUAL_REVIEW"},
    "UNKNOWN": {"MANUAL_REVIEW"},
    "SENT": set(),
    "MANUAL_REVIEW": set(),
}
TERMINAL = {"UNKNOWN", "MANUAL_REVIEW"}


def fail(msg):
    raise RuntimeError(msg)


def check_dir(path, expected_gid=0, expected_mode=0o700):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0 or info.st_gid != expected_gid
            or stat.S_IMODE(info.st_mode) != expected_mode):
        fail("UNTRUSTED_DIRECTORY:" + str(path))


def read_secure(path, uid, gid, mode, max_bytes, missing_ok=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    try:
        a = os.fstat(fd)
        if (not stat.S_ISREG(a.st_mode) or a.st_uid != uid or a.st_gid != gid
                or stat.S_IMODE(a.st_mode) != mode or a.st_nlink != 1
                or a.st_size > max_bytes):
            fail("UNTRUSTED_FILE:" + str(path))
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > max_bytes:
                fail("FILE_TOO_LARGE:" + str(path))
        b = os.fstat(fd)
        if (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) != (
                b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns):
            fail("FILE_CHANGED_DURING_READ:" + str(path))
        return b"".join(chunks)
    finally:
        os.close(fd)


def parse_worker_audit(raw):
    if raw and not raw.endswith(b"\n"):
        fail("INCOMPLETE_WORKER_AUDIT")
    previous = "0" * 64
    latest = {}
    for number, line in enumerate(raw.splitlines(), 1):
        try:
            record = json.loads(line)
        except (ValueError, UnicodeError):
            fail("INVALID_AUDIT_JSON:" + str(number))
        if not isinstance(record, dict):
            fail("INVALID_AUDIT_RECORD:" + str(number))
        digest = record.get("hash")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            fail("INVALID_AUDIT_HASH:" + str(number))
        body = dict(record)
        body.pop("hash")
        expect = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        aid, event = body.get("alert_id"), body.get("event")
        if (digest != expect or body.get("previous") != previous
                or not isinstance(aid, str) or not ID_RE.fullmatch(aid)
                or event not in ALLOWED):
            fail("AUDIT_CHAIN_INVALID:" + str(number))
        if event not in TRANSITIONS[latest.get(aid)]:
            fail("AUDIT_TRANSITION_INVALID:" + str(number))
        previous = digest
        latest[aid] = event
    return latest


def parse_guard_log(raw):
    """Validate the *whole* separate guard chain and return unresolved intents.

    The MOVED record closes a MOVE_INTENT. No event can re-open a transaction;
    a duplicate intent or a moved-without-intent is a hard stop.
    """
    if raw and not raw.endswith(b"\n"):
        fail("INCOMPLETE_GUARD_LOG")
    prev = "0" * 64
    pending = {}
    resolved = set()
    for n, line in enumerate(raw.splitlines(), 1):
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            fail("INVALID_GUARD_LOG:" + str(n))
        if not isinstance(row, dict):
            fail("INVALID_GUARD_RECORD:" + str(n))
        h = row.get("hash")
        body = dict(row)
        body.pop("hash", None)
        expected = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if (not isinstance(h, str) or h != expected
                or body.get("previous") != prev):
            fail("GUARD_LOG_CHAIN_INVALID:" + str(n))
        aid, event, digest = body.get("alert_id"), body.get("event"), body.get("request_sha256")
        if (not isinstance(aid, str) or not ID_RE.fullmatch(aid)
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or event not in ("MOVE_INTENT", "MOVED")):
            fail("INVALID_GUARD_LOG_EVENT:" + str(n))
        if event == "MOVE_INTENT":
            if aid in pending or aid in resolved:
                fail("DUPLICATE_GUARD_INTENT:" + aid)
            pending[aid] = digest
        else:
            if pending.get(aid) != digest:
                fail("ORPHAN_GUARD_MOVED:" + aid)
            del pending[aid]
            resolved.add(aid)
        prev = h
    return prev, pending, resolved


def check_guard_log(raw):
    return parse_guard_log(raw)[0]


def request_data(path, aid, uid, gid):
    raw = read_secure(path, uid, gid, 0o600, 1024)
    expected = (f'{{"alert_id":"{aid}"}}').encode()
    if raw not in (expected, expected + b"\n"):
        fail("INVALID_REQUEST_CONTENT:" + aid)
    return raw


def terminal_match(aid, states, latest):
    item = states.get(aid)
    status = item.get("status") if isinstance(item, dict) else None
    event = latest.get(aid)
    return status == event and status in TERMINAL, status, event


def recover_pending(pending, process_dir, quarantine_dir, uid, gid,
                    states, latest, log_path, apply):
    """Reconcile a crash after MOVE_INTENT, under the same worker flock.

    - source-only: on apply, complete the originally intended move
    - target-only: on apply, record the durable move already accomplished
    - ambiguous placements, bad state/audit, or altered data: fail closed
    """
    for aid, digest in sorted(pending.items()):
        verified, status, event = terminal_match(aid, states, latest)
        if not verified:
            fail("RECOVERY_STATE_AUDIT_MISMATCH:" + aid)
        source = process_dir / (aid + ".json")
        target = quarantine_dir / (aid + ".json")
        source_present = source.exists() or source.is_symlink()
        target_present = target.exists() or target.is_symlink()
        if source_present == target_present:
            fail("RECOVERY_AMBIGUOUS_PLACEMENT:" + aid)
        current = source if source_present else target
        raw = request_data(current, aid, uid, gid)
        if hashlib.sha256(raw).hexdigest() != digest:
            fail("RECOVERY_SHA256_MISMATCH:" + aid)
        if source_present:
            print(f"RECOVERY_PENDING_MOVE={aid} status={status}")
            if apply:
                atomic_no_replace(source, target)
                request_data(target, aid, uid, gid)
                guard_log(log_path, "MOVED", aid, digest)
                print("RECOVERY_MOVED=" + aid)
        else:
            print(f"RECOVERY_PENDING_LOG={aid} status={status}")
            if apply:
                guard_log(log_path, "MOVED", aid, digest)
                print("RECOVERY_LOG_COMPLETED=" + aid)


def guard_log(log_path, event, aid, request_hash):
    old = read_secure(log_path, 0, 0, 0o600, 50 * 1024 * 1024, missing_ok=True)
    prev = check_guard_log(old or b"")
    record = {"time_utc": datetime.now(timezone.utc).isoformat(), "event": event, "alert_id": aid, "request_sha256": request_hash, "previous": prev}
    record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    output = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            fail("UNTRUSTED_GUARD_LOG")
        if old is not None and st.st_size != len(old):
            fail("GUARD_LOG_CHANGED")
        count = os.write(fd, output)
        if count != len(output):
            fail("GUARD_LOG_SHORT_WRITE")
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = os.open(log_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_no_replace(source, target):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "renameat2", None)
    if fn is None:
        fail("RENAMEAT2_UNAVAILABLE")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    ret = fn(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    if ret != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), str(target))
    for directory in (source.parent, target.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def run(base, apply):
    if os.geteuid() != 0:
        fail("ROOT_REQUIRED")
    base = Path(base)
    if base.is_symlink() or not base.is_dir():
        fail("INVALID_BASE")
    wazuh_gid = grp.getgrnam("wazuh").gr_gid
    check_dir(base, expected_gid=wazuh_gid, expected_mode=0o710)
    state_dir = base / "state"
    logs_dir = base / "logs"
    process_dir = base / "processing"
    quarantine_dir = base / "quarantine"
    for directory in (state_dir, logs_dir, process_dir, quarantine_dir):
        check_dir(directory)
    wazuh_uid = pwd.getpwnam("wazuh").pw_uid
    wazuh_gid = grp.getgrnam("wazuh").gr_gid
    lock = state_dir / "worker.lock"
    fd = os.open(lock, (os.O_RDWR if apply else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            fail("UNTRUSTED_WORKER_LOCK")
        fcntl.flock(fd, fcntl.LOCK_EX)
        state_raw = read_secure(state_dir / "worker-state.json", 0, 0, 0o600, 50 * 1024 * 1024)
        states = json.loads(state_raw)
        if not isinstance(states, dict):
            fail("INVALID_STATE")
        audit_raw = read_secure(logs_dir / "worker-audit.jsonl", 0, 0, 0o600, 50 * 1024 * 1024)
        latest = parse_worker_audit(audit_raw)
        guard_path = logs_dir / "queue-guard-audit.jsonl"
        old_guard = read_secure(guard_path, 0, 0, 0o600, 50 * 1024 * 1024, missing_ok=True)
        _, pending, resolved = parse_guard_log(old_guard or b"")
        recover_pending(pending, process_dir, quarantine_dir,
                        wazuh_uid, wazuh_gid, states, latest, guard_path, apply)
        if pending and not apply:
            print("PENDING_RECOVERY=", len(pending))
            print("MODE= CHECK_ONLY")
            print("REQUESTS_QUARANTINED= 0")
            print("EMAIL_SENT=NO")
            return
        inspected = 0
        moved = 0
        for source in sorted(process_dir.iterdir()):
            match = NAME_RE.fullmatch(source.name)
            if not match:
                continue
            inspected += 1
            aid = match.group(1)
            raw = request_data(source, aid, wazuh_uid, wazuh_gid)
            verified, state_status, event = terminal_match(aid, states, latest)
            if not verified:
                print(f"SKIP_NOT_VERIFIED_TERMINAL={aid} state={state_status} audit={event}")
                continue
            if aid in resolved:
                fail("RESOLVED_GUARD_REQUEST_REAPPEARED:" + aid)
            target = quarantine_dir / source.name
            if target.exists() or target.is_symlink():
                fail("QUARANTINE_COLLISION:" + aid)
            print(f"ELIGIBLE={aid} status={state_status} request_sha256={hashlib.sha256(raw).hexdigest()}")
            if apply:
                # Log durable intent before move; never change Worker16 state/audit.
                digest = hashlib.sha256(raw).hexdigest()
                guard_log(guard_path, "MOVE_INTENT", aid, digest)
                current = source.lstat()
                if not stat.S_ISREG(current.st_mode) or current.st_uid != wazuh_uid or current.st_gid != wazuh_gid or current.st_nlink != 1 or stat.S_IMODE(current.st_mode) != 0o600:
                    fail("REQUEST_REPLACED_BEFORE_MOVE:" + aid)
                atomic_no_replace(source, target)
                if hashlib.sha256(request_data(target, aid, wazuh_uid, wazuh_gid)).hexdigest() != digest:
                    fail("MOVED_REQUEST_HASH_MISMATCH:" + aid)
                moved += 1
                guard_log(guard_path, "MOVED", aid, digest)
                print("QUARANTINED=" + aid)
        print("REQUESTS_INSPECTED=", inspected)
        print("REQUESTS_QUARANTINED=", moved)
        print("MODE=", "APPLY" if apply else "CHECK_ONLY")
        print("WORKER_STATE_MODIFIED=NO")
        print("WORKER_AUDIT_MODIFIED=NO")
        print("EMAIL_SENT=NO")
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Move verified terminal requests")
    parser.add_argument("--base", default="/var/lib/datn-privacy-attachment")
    args = parser.parse_args()
    run(args.base, args.apply)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"QUEUE_GUARD_ERROR={type(exc).__name__}:{exc}", file=sys.stderr)
        sys.exit(1)
