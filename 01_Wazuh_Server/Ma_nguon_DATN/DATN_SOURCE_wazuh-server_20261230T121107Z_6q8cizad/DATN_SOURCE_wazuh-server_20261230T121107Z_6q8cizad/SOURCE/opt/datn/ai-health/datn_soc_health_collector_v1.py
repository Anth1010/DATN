#!/usr/bin/env python3
"""DATN SOC Health Collector V1: read-only, no external network calls."""
import argparse
import calendar
import gzip
import json
import re
import socket
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ALERT_ROOT = Path('/var/ossec/logs/alerts')
EVIDENCE = Path('/var/log/datn-evidence/verification-history.jsonl')
PRIVACY = Path('/var/lib/datn-privacy-attachment/logs/worker-audit.jsonl')


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except (ValueError, OverflowError):
        return None


def safe_number(value):
    value = str(value)
    return value if value.isdecimal() and len(value) <= 12 else 'unknown'


def selected_alert_files(start, end):
    files = []
    current = ALERT_ROOT / 'alerts.json'
    d = start.date()
    while d <= end.date():
        folder = ALERT_ROOT / str(d.year) / calendar.month_abbr[d.month]
        stem = 'ossec-alerts-%02d.json' % d.day
        for p in (folder / (stem + '.gz'), folder / stem):
            if not p.is_file():
                continue
            try:
                if current.is_file() and p.samefile(current):
                    continue
            except OSError:
                pass
            files.append(p)
        d += timedelta(days=1)
    if current.is_file():
        files.append(current)
    return files


def alerts_summary(start, end):
    counts_agent = Counter()
    counts_level = Counter()
    counts_rule = Counter()
    seen = set()
    stamps = []
    summaries = []
    duplicates = invalid = total = in_window = 0
    errors = []
    for path in selected_alert_files(start, end):
        file_rows = file_in_window = 0
        file_first = file_last = None
        try:
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rt', encoding='utf-8', errors='replace') as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    total += 1
                    file_rows += 1
                    try:
                        record = json.loads(line)
                        if not isinstance(record, dict):
                            raise ValueError('not_object')
                        stamp = parse_time(record.get('timestamp'))
                        if stamp is None:
                            raise ValueError('invalid_timestamp')
                    except (TypeError, ValueError):
                        invalid += 1
                        continue
                    file_first = stamp if file_first is None else min(file_first, stamp)
                    file_last = stamp if file_last is None else max(file_last, stamp)
                    if not start <= stamp <= end:
                        continue
                    in_window += 1
                    file_in_window += 1
                    agent = record.get('agent')
                    agent = agent if isinstance(agent, dict) else {}
                    rule = record.get('rule')
                    rule = rule if isinstance(rule, dict) else {}
                    aid = safe_number(agent.get('id', 'unknown'))
                    rid = safe_number(rule.get('id', 'unknown'))
                    eventid = record.get('id')
                    if isinstance(eventid, (str, int)) and str(eventid):
                        key = ('id', str(eventid), record['timestamp'], aid)
                    else:
                        # Do not print raw content; identity only for deduplication.
                        import hashlib
                        key = ('sha256', hashlib.sha256(line.encode('utf-8')).hexdigest())
                    if key in seen:
                        duplicates += 1
                        continue
                    seen.add(key)
                    stamps.append(stamp)
                    counts_agent[aid] += 1
                    counts_rule[rid] += 1
                    try:
                        level = int(rule.get('level', -1))
                    except (TypeError, ValueError):
                        level = -1
                    if level >= 12:
                        counts_level['12_plus'] += 1
                    elif level >= 8:
                        counts_level['8_to_11'] += 1
                    elif level >= 0:
                        counts_level['0_to_7'] += 1
                    else:
                        counts_level['unknown'] += 1
            summaries.append({
                'file': path.name,
                'rows': file_rows,
                'rows_in_window': file_in_window,
                'first_event_utc': file_first.isoformat() if file_first else None,
                'last_event_utc': file_last.isoformat() if file_last else None,
            })
        except (OSError, EOFError, UnicodeError) as exc:
            errors.append({'file': path.name, 'error_type': type(exc).__name__})
    stamps.sort()
    gap = max(((b-a).total_seconds() for a, b in zip(stamps, stamps[1:])), default=0)
    return {
        'status': 'PASS' if summaries and not errors and invalid == 0 else 'PARTIAL_OR_UNAVAILABLE',
        'selected_sources': summaries,
        'read_errors': errors,
        'rows_read_all_dates': total,
        'rows_in_window_before_dedup': in_window,
        'duplicates': duplicates,
        'invalid_rows': invalid,
        'unique_alert_rows': len(seen),
        'by_agent_id': dict(sorted(counts_agent.items())),
        'by_rule_level': dict(sorted(counts_level.items())),
        'top_rule_ids': dict(counts_rule.most_common(12)),
        'largest_observed_event_gap_minutes': round(gap / 60, 2),
        'coverage_status': 'UNVERIFIED',
        'coverage_note': 'No alert in an interval does not prove downtime or complete coverage.',
    }


def jsonl_summary(path, field, start, end, is_evidence):
    result = {
        'status': 'UNAVAILABLE', 'path_exists': path.is_file(),
        'rows_read': 0, 'rows_in_window': 0, 'invalid_rows': 0,
        'latest_record_utc': None,
    }
    if not path.is_file():
        return result
    values = Counter()
    last_case = {}
    last_seen = None
    try:
        with path.open('rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                if not line.strip():
                    continue
                result['rows_read'] += 1
                try:
                    rec = json.loads(line)
                    if not isinstance(rec, dict):
                        raise ValueError('not_object')
                    stamp = parse_time(rec.get(field))
                    if stamp is None:
                        raise ValueError('invalid_time')
                except (ValueError, TypeError):
                    result['invalid_rows'] += 1
                    continue
                last_seen = stamp if last_seen is None else max(last_seen, stamp)
                if is_evidence:
                    case = rec.get('case_id')
                    verdict = str(rec.get('result', 'UNKNOWN')).upper()
                    if isinstance(case, str) and case:
                        prior = last_case.get(case)
                        if prior is None or stamp >= prior[0]:
                            last_case[case] = (stamp, verdict)
                if not start <= stamp <= end:
                    continue
                result['rows_in_window'] += 1
                if is_evidence:
                    values[verdict if verdict in ('PASS', 'FAIL', 'ERROR', 'UNKNOWN') else 'OTHER'] += 1
                else:
                    event = str(rec.get('event', 'UNKNOWN')).upper()
                    values[event if re.fullmatch(r'[A-Z0-9_\-]{1,50}', event) else 'OTHER'] += 1
        result['status'] = 'PASS' if result['invalid_rows'] == 0 else 'PARTIAL'
        result['latest_record_utc'] = last_seen.isoformat() if last_seen else None
        if is_evidence:
            latest = Counter(verdict for _, verdict in last_case.values())
            result['checks_in_window'] = dict(values)
            result['unique_cases_in_history'] = len(last_case)
            result['latest_case_status_counts'] = dict(latest)
            result['note'] = 'Repeated FAIL checks are not separate incidents.'
        else:
            result['event_types_in_window'] = dict(values.most_common(15))
            result['note'] = 'No privacy audit events is not proof of service failure.'
    except (OSError, UnicodeError) as exc:
        result['status'] = 'PARTIAL'
        result['read_error_type'] = type(exc).__name__
    return result


def service_status(unit):
    try:
        r = subprocess.run(['systemctl', 'is-active', unit],
                           capture_output=True, text=True, timeout=10)
        return (r.stdout.strip() or 'unknown')[:40]
    except (OSError, subprocess.TimeoutExpired):
        return 'check_error'


def agent_status():
    exe = Path('/var/ossec/bin/agent_control')
    if not exe.is_file():
        return {'001': 'unavailable', '002': 'unavailable'}
    try:
        r = subprocess.run([str(exe), '-l'], capture_output=True,
                           text=True, timeout=12)
        values = {}
        for aid in ('001', '002'):
            line = next((s for s in r.stdout.splitlines()
                         if re.search(r'\bID:\s*' + aid + r'\b', s)), '')
            if re.search(r'\bActive\b', line):
                values[aid] = 'Active'
            elif re.search(r'\bDisconnected\b', line):
                values[aid] = 'Disconnected'
            else:
                values[aid] = 'unavailable_or_other'
        return values
    except (OSError, subprocess.TimeoutExpired):
        return {'001': 'check_error', '002': 'check_error'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hours', type=int, default=24)
    args = parser.parse_args()
    if not 1 <= args.hours <= 168:
        parser.error('--hours must be between 1 and 168')
    if socket.gethostname().split('.')[0] != 'wazuh-server':
        raise SystemExit('ABORT=WRONG_MACHINE')
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=args.hours)
    report = {
        'schema': 'DATN_SOC_HEALTH_COLLECTOR_V1',
        'generated_utc': now.isoformat(),
        'window_start_utc': start.isoformat(),
        'window_end_utc': now.isoformat(),
        'mode': 'READ_ONLY_DRY_RUN',
        'services_point_in_time': {
            k: service_status(k) for k in (
                'wazuh-manager', 'wazuh-indexer', 'wazuh-dashboard',
                'datn-evidence-verify.timer', 'datn-privacy-attachment.timer')
        },
        'agents_point_in_time': agent_status(),
        'alerts': alerts_summary(start, now),
        'evidence': jsonl_summary(EVIDENCE, 'verified_at_utc', start, now, True),
        'privacy': jsonl_summary(PRIVACY, 'time', start, now, False),
        'limitations': [
            'Alert log completeness cannot be inferred from event timestamps alone.',
            'Agent and service status are point-in-time observations.',
            'Alert counts are not unique incident counts.',
            'No AI API calls, email or firewall actions in this collector.'
        ]
    }
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    print('COLLECTOR_DRY_RUN_COMPLETED=YES')
    print('PRODUCTION_COMPONENTS_MODIFIED=NO')
    print('GEMINI_API_CALLED=NO')
    print('EMAIL_SENT=NO')


if __name__ == '__main__':
    main()
