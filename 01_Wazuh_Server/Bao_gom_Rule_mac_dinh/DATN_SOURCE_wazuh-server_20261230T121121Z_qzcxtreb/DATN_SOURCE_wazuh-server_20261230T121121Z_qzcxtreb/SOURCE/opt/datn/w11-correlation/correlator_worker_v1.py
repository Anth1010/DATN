#!/usr/bin/env python3
"""W11 incremental Windows tri-source correlation worker.

Depends on SHA-256 pinned Candidate 2/3. Processes a bounded batch per run.
Emits only normalized evidence metadata, never PowerShell command-line text.
A source gap fails closed and is surfaced via systemd journal/status.
"""
import fcntl
import hashlib
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

APP = Path('/opt/datn/w11-correlation')
C3 = APP / 'correlator_candidate3.py'
C3_SHA256 = '9ac4c599fa091a28717be1e46ac927d86f0a7d06e070cd219c1affbfc89eb8a9'
STATE_DIR = Path('/var/lib/datn-w11-correlation')
STATE = STATE_DIR / 'state.json'
LOCK = STATE_DIR / 'worker.lock'
OUTPUT = Path('/var/log/datn-w11-correlation/correlation.jsonl')
SOURCE = Path('/var/ossec/logs/archives/archives.json')
MAX_BYTES = 32 * 1024 * 1024
MAX_STATE_BYTES = 25 * 1024 * 1024


def pinned_c3():
    if not C3.is_file() or C3.is_symlink():
        raise RuntimeError('PINNED_CANDIDATE3_MISSING_OR_SYMLINK')
    actual = hashlib.sha256(C3.read_bytes()).hexdigest()
    if actual != C3_SHA256:
        raise RuntimeError('PINNED_CANDIDATE3_SHA256_MISMATCH')
    spec = importlib.util.spec_from_file_location('datn_w11_c3', C3)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def secure_file(path, mode, required=True):
    if path.is_symlink():
        raise RuntimeError('SYMLINK_REFUSED:' + str(path))
    if not path.exists():
        if required:
            raise RuntimeError('FILE_MISSING:' + str(path))
        return
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError('NOT_REGULAR_FILE:' + str(path))
    if st.st_uid != 0 or (st.st_mode & 0o022):
        raise RuntimeError('UNSAFE_FILE_OWNER_OR_WRITE_MODE:' + str(path))
    if (st.st_mode & 0o777) != mode:
        raise RuntimeError('UNEXPECTED_FILE_MODE:' + str(path))


def main():
    os.umask(0o077)
    if os.geteuid() != 0:
        raise RuntimeError('ROOT_REQUIRED')
    for directory in (STATE_DIR, OUTPUT.parent):
        if directory.is_symlink() or not directory.is_dir():
            raise RuntimeError('PRODUCTION_DIRECTORY_UNAVAILABLE:' + str(directory))
    secure_file(OUTPUT, 0o640)
    secure_file(STATE, 0o600, required=False)
    if STATE.exists() and STATE.stat().st_size > MAX_STATE_BYTES:
        raise RuntimeError('STATE_SIZE_LIMIT_EXCEEDED')

    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        lockstat = os.fstat(fd)
        if not stat.S_ISREG(lockstat.st_mode) or lockstat.st_uid != 0:
            raise RuntimeError('UNSAFE_LOCK_FILE')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('W11_STATUS=ALREADY_RUNNING', flush=True)
            return 0

        c3 = pinned_c3()
        c2 = c3.load_c2()
        state, metrics = c3.transaction(c2, SOURCE, STATE, OUTPUT, MAX_BYTES)

        # Only prune after the outbox has been durably delivered. C3 keeps
        # stable delivery IDs, while the transient event cache is bounded.
        if state.get('outbox'):
            raise RuntimeError('OUTBOX_NOT_DRAINED')
        if state.get('correlator'):
            corr = c2.Correlator(state['correlator'])
            corr.prune(minutes=20)
            corr.seen.clear()  # delivered IDs prevent duplicate emission
            state['correlator'] = corr.export()
            c3.atomic_json(STATE, state)

        if STATE.stat().st_size > MAX_STATE_BYTES:
            raise RuntimeError('STATE_SIZE_LIMIT_EXCEEDED_AFTER_COMMIT')
        current_source = SOURCE.stat()
        checkpoint = state.get('source') or {}
        print('W11_STATUS=OK', flush=True)
        print('READ_LINES=' + str(metrics['lines']), flush=True)
        print('READ_BYTES=' + str(metrics['bytes']), flush=True)
        print('EMITTED=' + str(metrics['emitted']), flush=True)
        print('SOURCE_OFFSET=' + str(checkpoint.get('offset', 0)), flush=True)
        print('SOURCE_SIZE_AT_CHECK=' + str(current_source.st_size), flush=True)
        print('PENDING_COUNTS=' + json.dumps({
            k: len(v) for k, v in (state.get('correlator') or {}).get('pending', {}).items()
        }, sort_keys=True), flush=True)
        return 0
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        # No full event records or sensitive commands are exposed.
        print('W11_STATUS=FAIL_CLOSED', flush=True)
        print('ERROR_TYPE=' + type(exc).__name__, flush=True)
        print('ERROR_CODE=' + str(exc)[:160], flush=True)
        sys.exit(3)
