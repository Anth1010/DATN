#!/usr/bin/env python3
"""DATN AI Health verified-report notification, no report attachment."""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import time
from email.message import EmailMessage
from pathlib import Path

BRIDGE = Path('/opt/datn/ai-health/datn_soc_gemini_health_bridge_v4.py')
BRIDGE_SHA = 'd312d16ea59f31b796d4873257a25903dbaae80d2e9ed7432ae40e73f0b8297b'
SMTP_LIB = Path('/opt/datn/windows-malware/datn_windows_soc_mailer_v1.py')
SMTP_SHA = '6d6597f273165040d39eb0120513d34f9069557f4bca694f5c34f71d1b27ac43'
ROOT = Path('/var/lib/datn-ai-health/reports')
STATE_DIR = Path('/var/lib/datn-ai-health/mail-notify')
REPORT_RE = re.compile(r'^soc_health_\d{8}T\d{12}Z_[0-9a-f]{10}\.json$')
MAX_FILE = 8 * 1024 * 1024


def fail(code):
    raise RuntimeError(code)


def read_regular(path, expected_sha=None, private=False):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        fail('UNSAFE_FILE')
    if private and st.st_mode & 0o077:
        fail('FILE_NOT_PRIVATE')
    if st.st_size > MAX_FILE:
        fail('FILE_TOO_LARGE')
    data = path.read_bytes()
    if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
        fail('SHA256_MISMATCH')
    return data


def select_report(explicit, freshness_minutes):
    if explicit is not None:
        p = Path(explicit)
        if not p.is_absolute() or p.parent != ROOT or not REPORT_RE.fullmatch(p.name):
            fail('INVALID_REPORT_PATH')
        return p
    candidates = [p for p in ROOT.iterdir() if REPORT_RE.fullmatch(p.name)]
    if not candidates:
        fail('NO_REPORT')
    p = max(candidates, key=lambda x: x.lstat().st_mtime_ns)
    age = time.time() - p.lstat().st_mtime
    if not (-60 <= age <= freshness_minutes * 60):
        fail('NO_FRESH_REPORT')
    return p


def verify_report(path):
    if not ROOT.is_dir() or ROOT.is_symlink():
        fail('INVALID_REPORT_DIRECTORY')
    read_regular(BRIDGE, BRIDGE_SHA)
    read_regular(SMTP_LIB, SMTP_SHA)
    content = read_regular(path, private=True)
    digest = hashlib.sha256(content).hexdigest()
    verified = subprocess.run(
        ['/usr/bin/python3', '-I', '-B', str(BRIDGE), '--verify', str(path)],
        capture_output=True, text=True, timeout=90, check=False,
    )
    lines = set(verified.stdout.splitlines())
    if (verified.returncode != 0 or 'BRIDGE_VERIFY=PASS' not in lines
            or 'MANIFEST_VERIFY=PASS' not in lines):
        fail('OFFICIAL_VERIFY_FAILED')
    if hashlib.sha256(read_regular(path, private=True)).hexdigest() != digest:
        fail('REPORT_CHANGED_DURING_VERIFY')
    return digest


def load_smtp():
    spec = importlib.util.spec_from_file_location('datn_existing_smtp_lib', SMTP_LIB)
    if spec is None or spec.loader is None:
        fail('SMTP_LIBRARY_UNAVAILABLE')
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    cfg = mod.smtp_config()
    if not isinstance(cfg, (tuple, list)) or len(cfg) != 5:
        fail('SMTP_CONFIG_CONTRACT_MISMATCH')
    return mod.smtp_send, cfg


def open_state():
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    st = STATE_DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        fail('UNSAFE_STATE_DIRECTORY')
    flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(STATE_DIR / 'lock'), flags, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    ledger = STATE_DIR / 'ledger.json'
    if ledger.exists() or ledger.is_symlink():
        db = json.loads(read_regular(ledger, private=True))
        if not isinstance(db, dict) or db.get('schema') != 'DATN_AI_HEALTH_MAIL_LEDGER_V1':
            fail('INVALID_LEDGER')
    else:
        db = {'schema': 'DATN_AI_HEALTH_MAIL_LEDGER_V1', 'entries': {}}
    if not isinstance(db.get('entries'), dict) or len(db['entries']) > 10000:
        fail('INVALID_LEDGER_ENTRIES')
    return fd, ledger, db


def persist_ledger(path, db):
    content = (json.dumps(db, sort_keys=True, separators=(',', ':')) + '\n').encode()
    tmp = STATE_DIR / ('ledger.tmp.' + str(os.getpid()))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(str(STATE_DIR), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp.exists():
            tmp.unlink()


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--dry-run', action='store_true')
    group.add_argument('--smtp-preflight', action='store_true')
    group.add_argument('--send', action='store_true')
    parser.add_argument('--report')
    parser.add_argument('--fresh-minutes', type=int, default=15)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != 'wazuh-server':
        fail('WRONG_HOST_OR_USER')
    if args.send and args.report is not None:
        fail('SEND_MUST_USE_FRESH_REPORT')
    if not 1 <= args.fresh_minutes <= 30:
        fail('INVALID_FRESHNESS')
    p = select_report(args.report, args.fresh_minutes)
    digest = verify_report(p)
    print('REPORT_VERIFICATION=PASS')
    print('REPORT_SHA256=' + digest)
    if args.dry_run:
        print('MAILER_DRY_RUN=PASS')
        print('SMTP_CONFIG_READ=NO')
        print('EMAIL_SENT=NO')
        print('STATE_MODIFIED=NO')
        return 0

    # A pre-send durable reservation prevents repeat sends after uncertain SMTP results.
    smtp_send, (host, port, sender, password, recipients) = load_smtp()
    if (not isinstance(host, str) or not isinstance(port, int)
            or not isinstance(sender, str) or not isinstance(password, str)
            or not isinstance(recipients, (list, tuple)) or not recipients
            or not all(isinstance(x, str) and x for x in recipients)):
        fail('INVALID_SMTP_CONFIG')
    if args.smtp_preflight:
        print('SMTP_CONFIG=PASS')
        print('EMAIL_SENT=NO')
        print('STATE_MODIFIED=NO')
        return 0
    lock_fd, ledger, db = open_state()
    try:
        status = db['entries'].get(digest)
        if status == 'SENT':
            print('EMAIL_STATUS=SKIPPED_DUPLICATE')
            return 0
        if status is not None:
            fail('EMAIL_DELIVERY_UNCERTAIN_MANUAL_REVIEW')
        msg = EmailMessage()
        msg['From'] = sender
        msg['To'] = ', '.join(recipients)
        msg['Subject'] = '[DATN AI Health] Báo cáo 24 giờ cần kiểm duyệt'
        msg.set_content(
            'DATN Mini-SOC đã tạo và xác minh báo cáo AI Health.\n'
            'Trạng thái: CHỜ QUẢN TRỊ VIÊN KIỂM DUYỆT.\n'
            'Không đính kèm báo cáo AI hoặc dữ liệu cảnh báo.\n'
            'Tệp nội bộ: ' + p.name + '\n'
            'SHA-256: ' + digest + '\n'
            'Lưu ý: Thông báo này không khẳng định dữ liệu cảnh báo đã đầy đủ.\n'
        )
        db['entries'][digest] = 'SENDING'
        persist_ledger(ledger, db)
        try:
            smtp_send(host, port, sender, password, recipients, msg)
        except Exception as exc:
            print('EMAIL_STATUS=DELIVERY_UNCERTAIN_MANUAL_REVIEW')
            print('SMTP_ERROR_TYPE=' + type(exc).__name__)
            return 2
        db['entries'][digest] = 'SENT'
        persist_ledger(ledger, db)
        print('EMAIL_STATUS=SMTP_ACCEPTED')
        return 0
    finally:
        os.close(lock_fd)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        code = str(exc) if re.fullmatch(r'[A-Z][A-Z0-9_]{2,90}', str(exc)) else 'UNCLASSIFIED_FAILURE'
        print('MAILER_STATUS=FAIL')
        print('ERROR_CODE=' + code)
        print('ERROR_TYPE=' + type(exc).__name__)
        sys.exit(1)
