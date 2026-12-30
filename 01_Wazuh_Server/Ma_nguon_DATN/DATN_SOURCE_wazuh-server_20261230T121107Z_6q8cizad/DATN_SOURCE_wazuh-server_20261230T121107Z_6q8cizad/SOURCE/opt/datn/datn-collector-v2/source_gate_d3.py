#!/usr/bin/env python3
"""FWD09G-D3 staging-only source gate and durable review queue.
No HMAC sealing, signing, production publishing or event injection.
"""
import argparse
import fcntl
import gzip
import hashlib
import io
import json
import os
import pwd
import re
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOGROOT = Path('/var/ossec/logs/alerts')
ROOT = Path('/var/ossec/datn-evidence')
STAGE = Path('/var/tmp/datn-collector-v2-stage')
COLLECTOR = Path('/var/ossec/active-response/bin/datn-evidence-collector.py')
SYN = Path('/opt/datn/syn-ai-incident/datn_syn_ai_incident_worker_v3.py')
HMAC_MODULE = Path('/opt/datn/datn-evidence-hmac/datn_evidence_hmac_v1.py')
PINS = {
    COLLECTOR: 'a5bd02923657638a96ed9d6c30c950c193d37150ab9c941b6585417a1ec32dca',
    SYN: 'f72f85aa20faf3c88f5c997d9fe6aaee08e81c0cdc142185f3e15c9890b4415f',
    HMAC_MODULE: 'f9578f08ea61dd99e7a55713336a991269d401770957aed0c46d1336e8759687',
}
CASES = {
    'KB13_20261219T095035Z_33600b90': 'EXACT',
    'KB13_20261219T110534Z_1fa8fdec': 'EXACT',
    'KB13_20261219T112807Z_c93f247f': 'EXACT',
    'KB13_20261219T130925Z_3f4419e1': 'ID_ONLY_MISMATCH',
}
FILES = ('alert.json','manifest.json','manifest.hmac.json','verification.json')
RULES = {'100201','100300'}
MONTHS = ('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
MAX_LINE = 16*1024*1024
MAX_SCAN = 512*1024*1024
MAX_EVENT = 1024*1024
RETRY_SECONDS = 300
MAX_ATTEMPTS = 10

class Reject(ValueError): pass
def need(ok, reason):
    if not ok: raise Reject(reason)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def utc(): return datetime.now(timezone.utc)
def unique(pairs):
    d = {}
    for k,v in pairs:
        need(k not in d, 'DUPLICATE_JSON_KEY')
        d[k] = v
    return d
def invalid_constant(_): raise Reject('INVALID_JSON_CONSTANT')
def parse(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid_constant)
def canon(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(',',':'), allow_nan=False).encode('utf-8')
def without_id(d): return canon({k:v for k,v in d.items() if k != 'id'})
def timestamp(s):
    t = datetime.fromisoformat(s)
    need(t.utcoffset() is not None,'TIMEZONE_REQUIRED')
    return t.astimezone(timezone.utc)
def validate(alert):
    need(isinstance(alert,dict),'INVALID_ALERT')
    need(type(alert.get('id')) is str and re.fullmatch(r'\d+\.\d+',alert['id']),'INVALID_ALERT_ID')
    need(isinstance(alert.get('agent'),dict) and isinstance(alert.get('rule'),dict),'INVALID_ALERT_SCOPE')
    need(alert['agent'].get('id')=='002' and alert['rule'].get('id') in RULES,'OUTSIDE_SCOPE')
    need(type(alert.get('timestamp')) is str,'INVALID_TIMESTAMP')
    return timestamp(alert['timestamp'])
def fp(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_nlink)
def safe_path(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,'UNSAFE_PATH')
def read_file(p, owners, limit=MAX_LINE):
    safe_path(p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid in owners and a.st_nlink==1 and not a.st_mode&0o022 and 0<a.st_size<=limit,'UNSAFE_FILE')
        raw=f.read(limit+1)
        need(len(raw)==a.st_size and fp(a)==fp(os.fstat(f.fileno()))==fp(p.lstat()),'FILE_CHANGED')
        return raw

def daily(root,t):
    return root / f'{t.year}/{MONTHS[t.month-1]}/ossec-alerts-{t.day:02d}.json'

def sources(root,t):
    files=[]
    for n in (-1,0,1):
        p=daily(root,t+timedelta(days=n))
        options=[q for q in (p,Path(str(p)+'.gz')) if q.exists() or q.is_symlink()]
        # Do not choose one representation if both exist during rotation.
        need(len(options)<=1,'SOURCE_ROTATION_RETRY')
        files.extend(options)
    need(any(p in (daily(root,t),Path(str(daily(root,t))+'.gz')) for p in files),'SOURCE_ARCHIVE_NOT_READY')
    return files

def scan(alert,root,owners):
    t=validate(alert)
    expected=canon(alert)
    expected_without=without_id(alert)
    target=alert['id']
    hits=[]; same_ids=[]; aliases=[]; scanned=0
    files=sources(root,t); seen=set(); snapshots=[]
    for path in files:
        safe_path(path)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno())
            need(stat.S_ISREG(a.st_mode) and a.st_uid in owners and not a.st_mode&0o002 and a.st_size<=MAX_SCAN,'UNSAFE_SOURCE')
            identity=(a.st_dev,a.st_ino)
            # Daily files must be unique; live alerts.json is never scanned.
            need(identity not in seen,'SOURCE_ARCHIVE_ALIAS')
            seen.add(identity)
            compressed=path.suffix=='.gz'
            stream=gzip.GzipFile(fileobj=f,mode='rb') if compressed else f
            digest=hashlib.sha256()
            try:
                number=0
                while True:
                    if not compressed and f.tell()==a.st_size: break
                    limit=MAX_LINE+1 if compressed else min(MAX_LINE+1,a.st_size-f.tell())
                    raw=stream.readline(limit)
                    if not raw:
                        need(compressed,'SOURCE_CHANGED_RETRY')
                        break
                    number+=1; scanned+=len(raw); digest.update(raw)
                    need(len(raw)<=MAX_LINE and scanned<=MAX_SCAN,'SOURCE_SCAN_LIMIT')
                    need(raw.endswith(b'\n'),'SOURCE_RECORD_INCOMPLETE')
                    try: obj=parse(raw)
                    except (ValueError,UnicodeError,RecursionError): raise Reject('SOURCE_INVALID_JSON')
                    need(isinstance(obj,dict),'SOURCE_INVALID_JSON')
                    record={'source_file':str(path.relative_to(root)),'source_line':number,
                            'source_record_sha256':sha(raw),'source_canonical_sha256':sha(canon(obj)),
                            'source_alert_id':obj.get('id')}
                    if obj.get('id')==target:
                        same_ids.append(record)
                        if canon(obj)==expected: hits.append(record)
                    elif without_id(obj)==expected_without:
                        aliases.append(record)
                    need(len(same_ids)<=2 and len(aliases)<=2,'SOURCE_NOT_UNIQUE')
                b=os.fstat(f.fileno()); c=path.lstat()
                if compressed:
                    need(fp(a)==fp(b)==fp(c),'SOURCE_CHANGED_RETRY')
                    snapshots.append((path,fp(a),True))
                else:
                    # Wazuh appends to today's log; verify the exact captured
                    # prefix again rather than requiring a permanently idle log.
                    same_inode=lambda z: (z.st_dev,z.st_ino,z.st_mode,z.st_uid)==(a.st_dev,a.st_ino,a.st_mode,a.st_uid)
                    need(same_inode(b) and same_inode(c) and min(b.st_size,c.st_size)>=a.st_size,'SOURCE_CHANGED_RETRY')
                    f.seek(0); check=hashlib.sha256(); remaining=a.st_size
                    while remaining:
                        block=f.read(min(65536,remaining))
                        need(bool(block),'SOURCE_CHANGED_RETRY')
                        check.update(block); remaining-=len(block)
                    d=os.fstat(f.fileno()); e=path.lstat()
                    need(check.digest()==digest.digest() and same_inode(d) and same_inode(e) and min(d.st_size,e.st_size)>=a.st_size,'SOURCE_CHANGED_RETRY')
                    snapshots.append((path,fp(a),False))
            finally:
                if stream is not f: stream.close()
    need(sources(root,t)==files,'SOURCE_INVENTORY_CHANGED')
    for p,s,compressed in snapshots:
        current=fp(p.lstat())
        need(current==s if compressed else current[:2]==s[:2] and current[2]>=s[2] and current[5:7]==s[5:7],'SOURCE_CHANGED_RETRY')
    result={'evidence_alert_id':target,'evidence_canonical_sha256':sha(expected),
            'same_id_count':len(same_ids),'exact_count':len(hits),'id_only_count':len(aliases),
            'scanned_scope':[str(p.relative_to(root)) for p in files],
            'source_snapshot_bytes':{str(p.relative_to(root)):s[2] for p,s,_ in snapshots}}
    if len(hits)==1 and len(same_ids)==1 and not aliases:
        allowed={str(daily(root,t).relative_to(root)),str(daily(root,t).relative_to(root))+'.gz'}
        need(hits[0]['source_file'] in allowed,'SOURCE_DAY_POLICY')
        result.update(status='EXACT',source=hits[0])
    elif not hits and len(aliases)==1 and len(same_ids)<=1:
        result.update(status='ID_ONLY_MISMATCH',diagnostic_source=aliases[0],conflict=same_ids[0] if same_ids else None)
    elif same_ids or aliases:
        result.update(status='SOURCE_CONFLICT_OR_DUPLICATE')
    else:
        result.update(status='SOURCE_NOT_FOUND')
    return result

def gate(alert,root=LOGROOT,owners=None):
    if owners is None: owners={0,pwd.getpwnam('wazuh').pw_uid}
    return scan(alert,root,owners)

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def private(p):
    try: p.mkdir(mode=0o700)
    except FileExistsError: pass
    safe_path(p); s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'UNSAFE_STAGE')
def atomic(p,raw):
    fd,name=tempfile.mkstemp(prefix='.tmp-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(name,p); syncdir(p.parent)
    finally:
        if os.path.exists(name): os.unlink(name)
def stage_lock(stage):
    private(stage)
    fd=os.open(stage/'queue.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    s=os.fstat(fd)
    try:
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'UNSAFE_LOCK')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd); raise

def enqueue(stage,raw,now):
    need(len(raw)<=MAX_EVENT,'AR_SIZE_LIMIT')
    msg=parse(raw)
    need(isinstance(msg,dict),'INVALID_AR')
    if msg.get('command')!='add': return None
    alert=msg['parameters']['alert']; t=validate(alert)
    need(len(json.dumps(alert,indent=2,ensure_ascii=False).encode('utf-8'))+1<=MAX_EVENT,'EVIDENCE_SIZE_POLICY')
    need(0<=(now-t).total_seconds()<=RETRY_SECONDS,'OUTSIDE_CAPTURE_WINDOW')
    # Deduplicate same alert content, not untrusted envelope formatting.
    key=sha(canon(alert))
    dest=stage/key
    if dest.exists() or dest.is_symlink():
        private(dest)
        stored=parse(read_file(dest/'capture.json',{os.geteuid()}))
        need(stored['alert_sha256']==key and canon(parse(bytes.fromhex(stored['raw_hex']))['parameters']['alert'])==canon(alert),'QUEUE_CONFLICT')
        return dest
    temp=Path(tempfile.mkdtemp(prefix='.capture-',dir=stage))
    # Capture envelope and time in one durable atomic transaction.
    atomic(temp/'capture.json',canon({'schema':'DATN_COLLECTOR_V2_CAPTURE_V1','staging_only':True,
        'received_at_utc':now.isoformat(),'alert_sha256':key,'raw_sha256':sha(raw),'raw_hex':raw.hex()}))
    os.rename(temp,dest); syncdir(stage)
    return dest

def process(dest,root,owners,now):
    private(dest)
    c=parse(read_file(dest/'capture.json',{os.geteuid()}))
    raw=bytes.fromhex(c['raw_hex']); need(sha(raw)==c['raw_sha256'],'CAPTURE_HASH')
    alert=parse(raw)['parameters']['alert']
    need(sha(canon(alert))==c['alert_sha256']==dest.name,'CAPTURE_BINDING')
    received=timestamp(c['received_at_utc'])
    p=dest/'status.json'
    old=parse(read_file(p,{os.geteuid()})) if p.exists() or p.is_symlink() else {}
    if old:
        need(old['capture_sha256']==sha(raw),'STATUS_BINDING')
        if old['status'] in ('EXACT','REVIEW'): return old
    attempt=old.get('attempt',0)+1
    age=(now-received).total_seconds()
    if age<0 or age>RETRY_SECONDS or attempt>MAX_ATTEMPTS:
        result={'status':'REVIEW','reason':'RETRY_EXPIRED'}
    else:
        try:
            result=gate(alert,root,owners)
            if result['status']=='SOURCE_NOT_FOUND':
                result.update(status='PENDING',reason='SOURCE_NOT_FOUND')
            elif result['status']!='EXACT':
                result.update(reason=result['status'],status='REVIEW')
        except (Reject,OSError,EOFError,ValueError) as exc:
            reason=str(exc) if isinstance(exc,Reject) else type(exc).__name__
            transient=reason in {'SOURCE_ARCHIVE_NOT_READY','SOURCE_ROTATION_RETRY','SOURCE_CHANGED_RETRY','SOURCE_RECORD_INCOMPLETE','SOURCE_INVENTORY_CHANGED'} or isinstance(exc,FileNotFoundError)
            result={'status':'PENDING' if transient else 'REVIEW','reason':reason}
    result.update(schema='DATN_COLLECTOR_V2_STATUS_V1',staging_only=True,attempt=attempt,
                  capture_sha256=sha(raw),checked_at_utc=now.isoformat(),hmac_created=False,signing_allowed=False)
    atomic(p,canon(result))
    return result

def pin_check():
    for p,h in PINS.items():
        need(sha(read_file(p,{0}))==h,'PIN_MISMATCH '+str(p))
    print('R6_CODE_PINS=3/3')

def snapshot(case):
    p=ROOT/case; safe_path(p); s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'UNSAFE_CASE')
    return {n:read_file(p/n,{0}) for n in FILES}

def real_gate(alert):
    import time
    for attempt in range(5):
        try: return gate(alert)
        except (Reject,FileNotFoundError) as exc:
            if str(exc) not in ('SOURCE_CHANGED_RETRY','SOURCE_ROTATION_RETRY','SOURCE_RECORD_INCOMPLETE','SOURCE_INVENTORY_CHANGED','SOURCE_ARCHIVE_NOT_READY') and not isinstance(exc,FileNotFoundError): raise
            if attempt==4: raise
            time.sleep(2)

def real_audit():
    pin_check()
    for case,expected in CASES.items():
        before=snapshot(case)
        alert=parse(before['alert.json']); m=parse(before['manifest.json'])
        h=parse(before['manifest.hmac.json'])
        need(m['case_id']==case and m['alert_id']==alert['id'] and m['agent_id']==alert['agent']['id'] and m['rule_id']==alert['rule']['id'],'MANIFEST_IDENTITY')
        need(m['evidence']['sha256']==sha(before['alert.json']) and m['evidence']['size_bytes']==len(before['alert.json']),'MANIFEST_EVIDENCE')
        need(h['manifest_sha256']==sha(before['manifest.json']),'SIDECAR_MANIFEST_PIN')
        # Do not open key or assert a fresh HMAC verification.
        result=real_gate(alert)
        need(result['status']==expected,'REAL_EXPECTATION '+case+' '+result['status'])
        need(snapshot(case)==before,'EVIDENCE_CHANGED')
        print(json.dumps({'case_id':case,**result,'files_unchanged':4},ensure_ascii=False))
    pin_check()
    print('REAL_SOURCE_TESTS=4/4\nHISTORICAL_FILES_UNCHANGED=16/16\nHMAC_RESEALED=NO\nSECRET_KEY_OPENED=NO')

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('mode',choices=['audit','capture','retry'])
    args=ap.parse_args()
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='wazuh-server','WRONG_HOST')
    os.umask(0o077)
    if args.mode=='audit': real_audit()
    else:
        pin_check()
        lock=stage_lock(STAGE)
        try:
            if args.mode=='capture':
                dest=enqueue(STAGE,sys.stdin.buffer.readline(MAX_EVENT+1),utc())
                if dest: print(json.dumps(process(dest,LOGROOT,{0,pwd.getpwnam('wazuh').pw_uid},utc())))
                else: print('IGNORED_NON_ADD=YES')
            else:
                for dest in sorted(STAGE.iterdir()):
                    if re.fullmatch('[0-9a-f]{64}',dest.name):
                        print(json.dumps(process(dest,LOGROOT,{0,pwd.getpwnam('wazuh').pw_uid},utc())))
        finally: os.close(lock)
    print('PRODUCTION_MODIFIED=NO\nNEW_SIGNATURE_CREATED=NO\nFWD09G_D3_COMPLETE=YES')
if __name__=='__main__': main()
