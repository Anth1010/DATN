#!/usr/bin/python3 -I
"""DATN live SOC incident correlation; V2 algorithm is SHA256-pinned."""
import argparse
import hashlib
import importlib.util
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

V2 = Path('/opt/datn/soc-correlation/datn-soc-correlator-v2.py')
V2_SHA = '8c7cff0d12482457b66b335e27b8826a3fe2ea72498ce552b74e2eb920491337'
ALERTS = Path('/var/ossec/logs/alerts/alerts.json')
OUTPUT = Path('/var/ossec/datn-incidents/auto')
ACTIVATION = Path('/var/lib/datn-soc-correlation/activated-at-utc.txt')
LOOKBACK_SECONDS = 900
MAX_TAIL_BYTES = 32 * 1024 * 1024


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def load_v2():
    if V2.is_symlink() or not V2.is_file() or sha(V2.read_bytes()) != V2_SHA:
        raise RuntimeError('V2_INTEGRITY_FAILED')
    if V2.stat().st_uid != 0 or (V2.stat().st_mode & 0o022):
        raise RuntimeError('V2_PERMISSIONS_UNSAFE')
    spec = importlib.util.spec_from_file_location('datn_pinned_v2', V2)
    if spec is None or spec.loader is None:
        raise RuntimeError('V2_LOAD_FAILED')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked_read(path, limit=1024 * 1024):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('UNSAFE_INPUT:' + str(path))
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise RuntimeError('INVALID_INPUT_SIZE')
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def trusted_output():
    if OUTPUT.is_symlink() or not OUTPUT.is_dir():
        raise RuntimeError('OUTPUT_NOT_READY')
    info = OUTPUT.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        raise RuntimeError('OUTPUT_PERMISSIONS_UNSAFE')


def live_events(v2, activated, now):
    if ALERTS.is_symlink() or not ALERTS.is_file():
        raise RuntimeError('ALERT_STREAM_UNSAFE')
    with ALERTS.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        skip = max(0, size - MAX_TAIL_BYTES)
        stream.seek(skip)
        content = stream.read(size - skip)
    lines = content.splitlines(keepends=True)
    if skip and lines:
        lines = lines[1:]
    if lines and not lines[-1].endswith(b'\n'):
        lines.pop()
    events = []
    lower = max(activated, now - timedelta(seconds=LOOKBACK_SECONDS))
    for raw in lines:
        if b'100201' not in raw and b'100300' not in raw:
            continue
        try:
            event = v2.parse_alert(json.loads(raw))
        except (ValueError, UnicodeError, TypeError):
            continue
        if (event is not None and event['agent'] == '002'
                and lower <= event['time'] <= now + timedelta(seconds=30)):
            events.append(event)
    return events


def incident_record(scan, ssh, links, now):
    key = '|'.join((scan['agent'], scan['ip'], scan['id'], ssh['id']))
    identifier = ('DATN_AUTO_' + scan['time'].strftime('%Y%m%dT%H%M%SZ')
                  + '_' + sha(key.encode())[:16])
    return {
        'schema_version': 'datn-soc-auto-v3',
        'incident_id': identifier,
        'creation_mode': 'rule_based_live_correlator',
        'created_at_utc': now.isoformat(),
        'correlation': {
            'method': 'ordered_suricata_100201_then_ssh_100300',
            'source_ip': scan['ip'], 'agent_id': scan['agent'],
            'max_window_seconds': 180,
            'delta_seconds': round((ssh['time'] - scan['time']).total_seconds(), 3),
        },
        'alerts': [
            {'alert_id': e['id'], 'rule_id': e['rule'], 'timestamp': e['time'].isoformat()}
            for e in (scan, ssh)
        ],
        'evidence_links': links,
        'limitations': [
            'Only agent 002 and the ordered Suricata/SSH rule pair are supported.',
            'Incident output is not automatically signed by existing Windows Anchor V2.',
        ],
    }


def write_once(record):
    trusted_output()
    target = OUTPUT / (record['incident_id'] + '.json')
    if target.exists() or target.is_symlink():
        if target.is_symlink():
            raise RuntimeError('EXISTING_INCIDENT_SYMLINK')
        old = json.loads(checked_read(target))
        if (old.get('incident_id'), old.get('alerts'), old.get('evidence_links')) != (
            record['incident_id'], record['alerts'], record['evidence_links']):
            raise RuntimeError('INCIDENT_ID_COLLISION')
        return 'ALREADY_EXISTS'
    data = (json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode()
    temp = OUTPUT / ('.' + record['incident_id'] + '.' + str(os.getpid()) + '.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(temp, target, follow_symlinks=False)
        except FileExistsError:
            raise RuntimeError('CONCURRENT_CREATION_RETRY')
        dirfd = os.open(OUTPUT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        temp.unlink(missing_ok=True)
    return 'CREATED'


def check_self_test(v2):
    v2.self_test()
    scan_time = datetime.fromisoformat('2026-11-22T04:00:50.649+00:00')
    scan = {'id': '1795320050.25301485', 'rule': '100201',
            'agent': '002', 'ip': '192.168.56.10', 'time': scan_time}
    ssh = dict(scan, id='1795320149.25527001', rule='100300',
               time=scan_time + timedelta(seconds=98.745))
    record = incident_record(scan, ssh, [], datetime.now(timezone.utc))
    good = record['incident_id'] == 'DATN_AUTO_20261122T040050Z_269bab0502b5254a'
    print('V2_INCIDENT_ID_COMPATIBLE=' + str(good))
    if not good:
        raise RuntimeError('V2_ID_COMPATIBILITY_FAILED')
    print('T39_13_SELF_TEST=PASS')


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test', action='store_true')
    group.add_argument('--replay', action='store_true')
    group.add_argument('--live-dry-run', action='store_true')
    group.add_argument('--run', action='store_true')
    args = parser.parse_args()
    v2 = load_v2()
    print('PINNED_V2_INTEGRITY=PASS')
    if args.self_test:
        check_self_test(v2)
        return
    if args.replay:
        print('MODE=OFFLINE_ARCHIVE_REPLAY')
        v2.replay()
        print('T39_13_REPLAY=PASS')
        return
    if os.geteuid() != 0:
        raise RuntimeError('RUN_REQUIRES_ROOT')
    trusted_output()
    activated = datetime.fromisoformat(checked_read(ACTIVATION, 200).decode().strip())
    if activated.tzinfo is None:
        raise RuntimeError('ACTIVATION_TIME_NO_TZ')
    activated = activated.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    if activated > now:
        raise RuntimeError('ACTIVATION_IN_FUTURE')
    events = live_events(v2, activated, now)
    pairs = v2.correlate(events)
    print('MODE=' + ('LIVE_DRY_RUN' if args.live_dry_run else 'LIVE_RUN'))
    print('RECENT_ELIGIBLE_ALERTS=' + str(len(events)))
    print('MATCHED_PAIRS=' + str(len(pairs)))
    new = existing = pending = 0
    for scan, ssh in pairs:
        try:
            links = [v2.evidence_link(scan), v2.evidence_link(ssh)]
        except ValueError as err:
            if str(err).startswith('EVIDENCE_CASE_COUNT_0:'):
                pending += 1
                continue
            raise
        record = incident_record(scan, ssh, links, now)
        if args.live_dry_run:
            print('WOULD_CREATE=' + record['incident_id'])
        else:
            result = write_once(record)
            print('INCIDENT=' + record['incident_id'] + ' STATUS=' + result)
            new += (result == 'CREATED')
            existing += (result == 'ALREADY_EXISTS')
    print('NEW_INCIDENTS=' + str(new))
    print('EXISTING_INCIDENTS=' + str(existing))
    print('PENDING_EVIDENCE=' + str(pending))
    print('RUN=PASS')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('RUN=CHECK_REQUIRED')
        print('ERROR=' + type(exc).__name__ + ':' + str(exc))
        raise SystemExit(3)
