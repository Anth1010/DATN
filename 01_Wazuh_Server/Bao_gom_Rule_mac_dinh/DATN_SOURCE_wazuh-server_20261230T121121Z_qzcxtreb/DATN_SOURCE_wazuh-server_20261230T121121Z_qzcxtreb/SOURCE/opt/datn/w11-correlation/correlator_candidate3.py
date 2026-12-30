#!/usr/bin/env python3
"""W11 candidate 3: isolated incremental cursor/outbox integration validation.
No production files or Wazuh services are changed.
"""
import hashlib
import importlib.util
import json
import os
import stat
import tempfile
from pathlib import Path

C2_PATH = Path('/opt/datn/w11-correlation/correlator_candidate2.py')
C2_SHA256 = 'ab3c2e84f45ee93b76babf234f7580621dfe902bde8ca8a6cde7d5cdc16b7dcf'
ARCHIVES = Path('/var/ossec/logs/archives/archives.json')
EXPECTED_MARKER = 'datn_w11_6e7614dc8324'
EXPECTED_ID = 'bf9eab8a38f07e0d59b1613f1a49d59855af5ffd14832c20b186202193d69b44'
CHUNK = 32 * 1024 * 1024


def load_c2():
    if not C2_PATH.is_file() or C2_PATH.is_symlink():
        raise RuntimeError('CANDIDATE2_MISSING_OR_SYMLINK')
    digest = hashlib.sha256(C2_PATH.read_bytes()).hexdigest()
    if digest != C2_SHA256:
        raise RuntimeError('CANDIDATE2_SHA256_MISMATCH')
    spec = importlib.util.spec_from_file_location('datn_w11_candidate2_pinned', C2_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fresh_state():
    return {'version': 1, 'source': None, 'correlator': None, 'outbox': [], 'delivered': []}


def atomic_json(path, obj):
    if path.is_symlink():
        raise RuntimeError('STATE_SYMLINK_REFUSED')
    data = (json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix='.w11state-', dir=str(path.parent))
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
        dfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if tmp is not None and os.path.exists(tmp):
            os.unlink(tmp)


def state_load(path):
    if not path.exists():
        return fresh_state()
    if path.is_symlink():
        raise RuntimeError('STATE_SYMLINK_REFUSED')
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict) or value.get('version') != 1:
        raise RuntimeError('STATE_SCHEMA_MISMATCH')
    if not isinstance(value.get('outbox'), list) or not isinstance(value.get('delivered'), list):
        raise RuntimeError('STATE_SCHEMA_MISMATCH')
    return value


def ingest(mod, source_path, state, max_bytes, stop_at=None):
    if source_path.is_symlink():
        raise RuntimeError('SOURCE_SYMLINK_REFUSED')
    if not source_path.is_file():
        raise RuntimeError('SOURCE_MISSING')
    pending = mod.Correlator(state.get('correlator'))
    source_before = state.get('source')
    offset = source_before['offset'] if source_before else 0
    parsed = 0
    consumed = 0
    with source_path.open('rb') as f:
        st = os.fstat(f.fileno())
        lst = source_path.stat()
        if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
            raise RuntimeError('SOURCE_CHANGED_AT_OPEN')
        if source_before:
            status = mod.cursor_status(source_before, st)
            if status != 'SAME_FILE':
                raise RuntimeError(status)
        if st.st_size < offset:
            raise RuntimeError('SOURCE_TRUNCATED_GAP_POSSIBLE')
        # A copytruncate followed by rapid regrowth may preserve the inode
        # and surpass the previous offset. Witness the last checkpoint bytes.
        if source_before and source_before.get('tail_sha256'):
            tail_len = int(source_before.get('tail_len', 0))
            if tail_len < 0 or tail_len > min(offset, 4096):
                raise RuntimeError('SOURCE_WITNESS_INVALID')
            f.seek(offset - tail_len)
            current_tail = f.read(tail_len)
            if hashlib.sha256(current_tail).hexdigest() != source_before['tail_sha256']:
                raise RuntimeError('SOURCE_CONTENT_REPLACED_GAP_POSSIBLE')
        if stop_at is not None:
            stop_at = min(stop_at, st.st_size)
        else:
            stop_at = st.st_size
        f.seek(offset)
        while f.tell() < stop_at and consumed < max_bytes:
            pos = f.tell()
            line = f.readline()
            if not line or not line.endswith(b'\n'):
                f.seek(pos)
                break
            if f.tell() > stop_at:
                f.seek(pos)
                break
            try:
                event = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                raise RuntimeError('MALFORMED_JSON_REFUSE_TO_SKIP_AT_'+str(pos))
            if not isinstance(event, dict):
                raise RuntimeError('NON_OBJECT_JSON_REFUSE_TO_SKIP_AT_'+str(pos))
            pending.feed(
                event,
                source_line_sha256=hashlib.sha256(line).hexdigest()
            )
            parsed += 1
            consumed += len(line)
        next_offset = f.tell()
        tail_len = min(next_offset, 4096)
        f.seek(next_offset - tail_len)
        tail_hash = hashlib.sha256(f.read(tail_len)).hexdigest()
        now = os.fstat(f.fileno())
    # Fail-closed if the file was replaced during reading.
    path_now = source_path.stat()
    if (now.st_dev, now.st_ino) != (path_now.st_dev, path_now.st_ino):
        raise RuntimeError('SOURCE_ROTATED_DURING_READ')
    if now.st_size < next_offset:
        raise RuntimeError('SOURCE_TRUNCATED_DURING_READ')
    records = pending.evaluate()
    already = {x['datn_w11_evidence_id'] for x in state['outbox']}
    already.update(state['delivered'])
    new_records = [x for x in records if x['datn_w11_evidence_id'] not in already]
    updated = dict(state)
    updated['source'] = {'device': st.st_dev, 'inode': st.st_ino, 'offset': next_offset, 'tail_len': tail_len, 'tail_sha256': tail_hash}
    updated['correlator'] = pending.export()
    updated['outbox'] = state['outbox'] + new_records
    return updated, {'lines': parsed, 'bytes': consumed, 'new': len(new_records), 'offset': next_offset}


def emitted_ids(path):
    if not path.exists():
        return set()
    if path.is_symlink():
        raise RuntimeError('OUTPUT_SYMLINK_REFUSED')
    seen = set()
    with path.open('rb') as f:
        for line in f:
            if not line.endswith(b'\n'):
                raise RuntimeError('OUTPUT_PARTIAL_LINE_REFUSED')
            try:
                obj = json.loads(line)
                eid = obj['datn_w11_evidence_id']
                if not isinstance(eid, str) or len(eid) != 64:
                    raise ValueError('bad evidence ID')
            except (ValueError, KeyError, TypeError):
                raise RuntimeError('OUTPUT_CORRUPTED_REFUSED')
            seen.add(eid)
    return seen


def drain(state_path, output_path, state):
    exists = emitted_ids(output_path)
    to_write = [e for e in state['outbox'] if e['datn_w11_evidence_id'] not in exists]
    if to_write:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(str(output_path), flags, 0o640)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise RuntimeError('OUTPUT_NOT_REGULAR_FILE')
            with os.fdopen(fd, 'ab', buffering=0, closefd=False) as f:
                for event in to_write:
                    row = (json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n').encode()
                    view = memoryview(row)
                    while view:
                        written = f.write(view)
                        if not written:
                            raise RuntimeError('OUTPUT_SHORT_WRITE')
                        view = view[written:]
                os.fsync(fd)
        finally:
            os.close(fd)
        exists.update(e['datn_w11_evidence_id'] for e in to_write)
    delivered = set(state['delivered'])
    delivered.update(e['datn_w11_evidence_id'] for e in state['outbox'] if e['datn_w11_evidence_id'] in exists)
    updated = dict(state)
    updated['outbox'] = [e for e in state['outbox'] if e['datn_w11_evidence_id'] not in exists]
    updated['delivered'] = sorted(delivered)
    atomic_json(state_path, updated)
    return updated, len(to_write)


def transaction(mod, source, state_path, output_path, max_bytes, stop_at=None):
    state = state_load(state_path)
    # Complete any previous durable outbox before consuming additional input.
    if state['outbox']:
        state, _ = drain(state_path, output_path, state)
    updated, metrics = ingest(mod, source, state, max_bytes, stop_at=stop_at)
    atomic_json(state_path, updated)
    updated, emitted = drain(state_path, output_path, updated)
    metrics['emitted'] = emitted
    return updated, metrics


def fake_event(eid, time, pid, guid, rule=None, target=None):
    system = {'eventID': str(eid), 'systemTime': time, 'providerName': 'Microsoft-Windows-Security-Auditing'}
    d = {}
    if eid == 1:
        d = {'utcTime': time, 'processGuid': guid, 'processId': str(pid), 'image': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 'commandLine': 'powershell.exe -enc QQ=='}
    elif eid == 13:
        d = {'utcTime': time, 'processGuid': guid, 'processId': str(pid), 'eventType': 'SetValue', 'targetObject': target}
    elif eid == 4688:
        d = {'newProcessId': hex(pid), 'newProcessName': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
    return {'agent': {'id':'001'}, 'id': f'{eid}-{time}', 'data': {'win': {'system':system, 'eventdata':d}}, 'rule': {'id': str(rule or '')}}


def synthetic_test(mod):
    guid = '{22222222-1111-4444-8888-123456789abc}'
    t0 = '2026-11-09T04:52:32.191Z'
    t1 = '2026-11-09T04:52:32.691Z'
    tsec = '2026-11-09T04:52:32.192Z'
    p = fake_event(1,t0,5536,guid,rule=92057)
    r = fake_event(13,t1,5536,guid,rule=100601,target=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DATN_W11_6e7614dc8324')
    s = fake_event(4688,tsec,5536,guid)
    with tempfile.TemporaryDirectory(prefix='datn-w11c3-') as tmp:
        base = Path(tmp)
        src, state_path, out = base/'src.jsonl',base/'state.json',base/'out.jsonl'
        row = lambda e: (json.dumps(e, separators=(',',':'))+'\n').encode()
        src.write_bytes(row(p)+row(r))
        state, m = transaction(mod,src,state_path,out,1024*1024)
        a = m['emitted']==0 and state['source']['offset']==src.stat().st_size
        with src.open('ab') as f: f.write(row(s))
        state, m = transaction(mod,src,state_path,out,1024*1024)
        b = m['emitted']==1 and len(emitted_ids(out))==1
        state, m = transaction(mod,src,state_path,out,1024*1024)
        c = m['emitted']==0 and not state['outbox']
        # Simulate crash after log append but before state update.
        saved = state_load(state_path)
        rec = json.loads(out.read_text())
        saved['outbox']=[rec]
        saved['delivered']=[]
        atomic_json(state_path,saved)
        after, emitted = drain(state_path,out,state_load(state_path))
        d = emitted==0 and len(out.read_text().splitlines())==1 and not after['outbox']
        old = src.stat()
        src.rename(base/'src-old.jsonl')
        src.write_bytes(row(p))
        try:
            ingest(mod,src,state_load(state_path),1024)
            e = False
        except RuntimeError as exc:
            e = 'ROTATED_OR_REPLACED_GAP_POSSIBLE' in str(exc)
        # Detect copytruncate followed by regrowth on an unchanged inode.
        witness = base/'witness.jsonl'
        witness.write_bytes(row(p)+row(r))
        snap,_ = ingest(mod,witness,fresh_state(),1024*1024)
        witness.write_bytes(row(s) * 10)
        try:
            ingest(mod,witness,snap,1024*1024)
            g=False
        except RuntimeError as exc:
            g='SOURCE_CONTENT_REPLACED_GAP_POSSIBLE' in str(exc)
        # Check partial final line stays at previous checkpoint.
        partial = base/'partial.jsonl'
        partial.write_bytes(row(p) + row(r)[:-5])
        x, metric = ingest(mod,partial,fresh_state(),1024*1024)
        f = metric['lines']==1 and x['source']['offset']==len(row(p))
        results = {'DELAYED_THIRD_SOURCE':a and b,'NO_DUP_ON_RESCAN':c,'CRASH_AFTER_APPEND_RECOVERED':d,'ROTATION_FAIL_CLOSED':e,'INCOMPLETE_LINE_NOT_ADVANCED':f,'COPYTRUNCATE_REGROW_DETECTED':g}
        for name,passed in results.items(): print(f'TEST_{name}={passed}')
        return all(results.values())


def real_archive_test(mod):
    if not ARCHIVES.is_file() or ARCHIVES.is_symlink():
        print('REAL_ARCHIVES_UNAVAILABLE')
        return False
    snapshot = ARCHIVES.stat()
    if snapshot.st_size > 1024*1024*1024:
        print('ABORT_ARCHIVES_TOO_LARGE_FOR_STAGING_TEST')
        return False
    # Snapshot only through the final complete JSONL record. The live
    # archive may be observed during a concurrent append.
    with ARCHIVES.open('rb') as fd:
        read_bytes = min(snapshot.st_size, 65536)
        fd.seek(snapshot.st_size - read_bytes)
        tail = fd.read(read_bytes)
        last_newline = tail.rfind(b'\n')
        if last_newline < 0:
            raise RuntimeError('ARCHIVES_SNAPSHOT_HAS_NO_COMPLETE_TAIL_LINE')
        stop_at = snapshot.st_size - read_bytes + last_newline + 1
    with tempfile.TemporaryDirectory(prefix='datn-w11-real-') as tmp:
        base = Path(tmp)
        state_path, out = base/'state.json', base/'out.jsonl'
        total_lines=0
        iterations=0
        state = fresh_state()
        while True:
            state, metrics = transaction(mod,ARCHIVES,state_path,out,CHUNK,stop_at=stop_at)
            total_lines += metrics['lines']
            iterations += 1
            if state['source']['offset'] == stop_at:
                break
            if metrics['bytes']==0 or iterations>100:
                raise RuntimeError('STAGING_READER_STALLED_OR_INCOMPLETE_TAIL')
        events=[]
        if out.exists():
            events=[json.loads(line) for line in out.read_text().splitlines()]
        expected = [x for x in events if x.get('datn_w11_marker','').lower()==EXPECTED_MARKER]
        marker_ok = len(expected)==1 and expected[0]['datn_w11_evidence_id']==EXPECTED_ID
        state2, replay = transaction(mod, ARCHIVES, state_path, out, CHUNK, stop_at=stop_at)
        replay_ok = replay['emitted']==0 and len(events)==len(emitted_ids(out))
        print('SOURCE_SNAPSHOT_BYTES=',stop_at)
        print('INCREMENTAL_BATCHES=',iterations)
        print('JSON_LINES_READ=',total_lines)
        print('CORRELATED_OUTPUT_RECORDS=',len(events))
        print('EXPECTED_MARKER_MATCH=',marker_ok)
        print('STATE_RESTART_NO_DUPLICATE=',replay_ok)
        print('PRODUCTION_OUTPUT_WRITTEN=NO')
        return marker_ok and replay_ok

if __name__=='__main__':
    print('========== 1. PINNED CANDIDATE2 ==========')
    m=load_c2()
    print('CANDIDATE2_SHA256_VERIFIED=YES')
    print('========== 2. SYNTHETIC TRANSACTION TESTS ==========')
    if not synthetic_test(m):
        raise SystemExit('SYNTHETIC_TEST_FAILED')
    print('========== 3. REAL ARCHIVE INCREMENTAL DRY RUN ==========')
    outcome=real_archive_test(m)
    print('CANDIDATE3_STAGING_PASS=',outcome)
    print('SYSTEMD_TIMER_ENABLED=NO')
    print('WAZUH_RULE_INSTALLED=NO')
    print('PRODUCTION_STATE_WRITTEN=NO')
    print('SERVICES_RESTARTED=NO')
    if not outcome:
        raise SystemExit(3)
