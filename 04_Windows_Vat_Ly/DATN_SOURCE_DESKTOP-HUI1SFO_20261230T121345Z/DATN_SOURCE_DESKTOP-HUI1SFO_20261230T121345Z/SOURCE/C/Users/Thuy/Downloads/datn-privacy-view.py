#!/usr/bin/env python3
"""Read-only Privacy V4 archive and Wazuh alert inspector.

Usage:
  python3 datn-privacy-view.py list --limit 10
  python3 datn-privacy-view.py find --name DATN_PRIVACY_FIM_TEST.txt
  python3 datn-privacy-view.py show --name DATN_PRIVACY_FIM_TEST.txt --sha256 <64-hex> --confirm-sensitive
  python3 datn-privacy-view.py alerts --id 1797665425.18643299
  python3 datn-privacy-view.py alerts --rule 100420 --limit 10
"""
import argparse
import datetime
import gzip
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path('/var/lib/datn-backup/versions')
ALERTS = Path('/var/ossec/logs/alerts')
MAX_ENTRY = 1024 * 1024


def archives():
    if not ROOT.is_dir():
        raise RuntimeError('Backup directory not found: ' + str(ROOT))
    return sorted((p for p in ROOT.glob('Privacy_*') if p.is_file() and not p.is_symlink()),
                  key=lambda p: p.stat().st_mtime_ns, reverse=True)


def entries_for(name=None):
    target = name.lower() if name else None
    for archive in archives():
        try:
            if not zipfile.is_zipfile(archive):
                continue
            with zipfile.ZipFile(archive) as z:
                for info in z.infolist():
                    if info.is_dir() or info.file_size > MAX_ENTRY or info.file_size < 0:
                        continue
                    basename = info.filename.replace('\\', '/').rsplit('/', 1)[-1]
                    if target is not None and basename.lower() != target:
                        continue
                    if not name and basename.lower() == 'datn-manifest.json':
                        continue
                    yield archive, info.filename, info.file_size, z.read(info)
        except (OSError, zipfile.BadZipFile, RuntimeError, EOFError, ValueError) as exc:
            print('SKIP_ARCHIVE={} REASON={}'.format(archive.name, type(exc).__name__), file=sys.stderr)


def cmd_list(args):
    for i, p in enumerate(archives()):
        if i >= args.limit:
            break
        try:
            print('ARCHIVE={} BYTES={} UTC={}'.format(p.name, p.stat().st_size,
                datetime.datetime.fromtimestamp(p.stat().st_mtime, datetime.timezone.utc).isoformat()))
        except OSError:
            continue


def cmd_find(args):
    count = 0
    for archive, entry, size, data in entries_for(args.name):
        print('VERSION={} ARCHIVE={} ENTRY={} BYTES={} SHA256={}'.format(
            count + 1, archive.name, entry, size, hashlib.sha256(data).hexdigest()))
        count += 1
        if count >= args.limit:
            break
    print('MATCHES_SHOWN={}'.format(count))


def cmd_show(args):
    if not args.confirm_sensitive:
        raise RuntimeError('To display contents, add --confirm-sensitive (only for non-secret test files)')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', args.sha256):
        raise RuntimeError('Invalid SHA-256')
    matches = []
    for archive, entry, size, data in entries_for(args.name):
        if hashlib.sha256(data).hexdigest().lower() == args.sha256.lower():
            matches.append((archive, entry, size, data))
            if len(matches) > 1:
                break
    if not matches:
        print('RESULT=NOT_FOUND')
        return
    if len(matches) > 1:
        print('RESULT=AMBIGUOUS (same file hash found in multiple archives)')
        for archive, entry, size, _ in matches:
            print('ARCHIVE={} ENTRY={} BYTES={}'.format(archive.name, entry, size))
        return
    archive, entry, size, data = matches[0]
    print('ARCHIVE={}\nENTRY={}\nBYTES={}\nSHA256={}\nRESULT=PASS'.format(
        archive.name, entry, size, hashlib.sha256(data).hexdigest()))
    print('CONTENT_BEGIN')
    sys.stdout.write(data.decode('utf-8-sig', errors='replace'))
    if not data.endswith(b'\n'):
        print()
    print('CONTENT_END')


def alert_paths():
    patterns = ['alerts.json', '*/ossec-alerts-*.json', '*/ossec-alerts-*.json.gz',
                '*/alerts-*.json', '*/alerts-*.json.gz', 'archives/archives.json',
                'archives/*/ossec-archive-*.json.gz', 'archives/*/ossec-archive-*.json']
    paths = []
    for pattern in patterns:
        paths.extend(ALERTS.glob(pattern))
    return sorted(set(p for p in paths if p.is_file() and not p.is_symlink()),
                  key=lambda p: p.stat().st_mtime_ns, reverse=True)


def cmd_alerts(args):
    count = 0
    for path in alert_paths():
        try:
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rt', encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    if args.id and args.id not in line:
                        continue
                    if args.rule and args.rule not in line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if args.id and str(obj.get('id')) != args.id:
                        continue
                    rule = obj.get('rule') or {}
                    if args.rule and str(rule.get('id')) != args.rule:
                        continue
                    syscheck = obj.get('syscheck') or {}
                    agent = obj.get('agent') or {}
                    print('ALERT_ID={} TIME={} RULE={} AGENT={} EVENT={} FILE={} OLD_SHA256={} NEW_SHA256={} SOURCE={}'.format(
                        obj.get('id'), obj.get('timestamp'), rule.get('id'), agent.get('name'),
                        syscheck.get('event'), syscheck.get('path'), syscheck.get('sha256_before'),
                        syscheck.get('sha256_after'), path))
                    count += 1
                    if count >= args.limit:
                        print('MATCHES_SHOWN={}'.format(count))
                        return
        except (OSError, EOFError, ValueError) as exc:
            print('SKIP_LOG={} REASON={}'.format(path, type(exc).__name__), file=sys.stderr)
    print('MATCHES_SHOWN={}'.format(count))


def main():
    parser = argparse.ArgumentParser(description='Read-only Privacy V4 and Wazuh alert viewer')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('list', help='List newest Privacy backup packages')
    p.add_argument('--limit', type=int, default=10)
    p.set_defaults(func=cmd_list)
    p = sub.add_parser('find', help='Find backed-up file versions by exact basename')
    p.add_argument('--name', required=True)
    p.add_argument('--limit', type=int, default=20)
    p.set_defaults(func=cmd_find)
    p = sub.add_parser('show', help='Display contents of an exact file version by SHA-256')
    p.add_argument('--name', required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--confirm-sensitive', action='store_true')
    p.set_defaults(func=cmd_show)
    p = sub.add_parser('alerts', help='Search Wazuh JSON alert logs')
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--id')
    group.add_argument('--rule')
    p.add_argument('--limit', type=int, default=20)
    p.set_defaults(func=cmd_alerts)
    args = parser.parse_args()
    if hasattr(args, 'limit') and not (1 <= args.limit <= 100):
        parser.error('--limit must be between 1 and 100')
    print('READ_ONLY=YES')
    try:
        args.func(args)
    except (RuntimeError, OSError) as exc:
        parser.exit(2, 'ERROR: {}\n'.format(exc))


if __name__ == '__main__':
    main()
