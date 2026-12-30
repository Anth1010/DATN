#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import os, re, ast, json, stat, socket, hashlib, tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter

BASE = Path('/var/lib/datn-privacy-attachment')
WORKER = Path('/opt/datn/backup/privacy_attachment_worker_v7_candidate16.py')
PINS = {
    WORKER: '7bcca5515f9ac2972b1e600037e7c13d5243b49b2c778f487c1ef4b380734f40',
    BASE/'state/worker-state.json': 'b9475e43b5e57c31c11237ec1d9e22ec743bbe6741776ea9cd05e52d488fd302',
    BASE/'logs/worker-audit.jsonl': '2309dab1e8dd56815b9f1e9bc6abcea675422c4198dfc99962108c17dfb8d1a5',
}
ID = re.compile(r'\d+\.\d+\Z')
DIGEST = re.compile(r'[a-f0-9]{64}\Z')

def sha(raw): return hashlib.sha256(raw).hexdigest()
def encode(obj): return (json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def emit(label,obj): print(label+'='+json.dumps(obj,sort_keys=True))
def fp(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def strict(raw):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out: raise ValueError('DUPLICATE_JSON_KEY')
            out[k]=v
        return out
    def bad(v): raise ValueError('INVALID_JSON_CONSTANT')
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=bad)
def stamp(v):
    t=datetime.fromisoformat(v.replace('Z','+00:00'))
    if t.utcoffset() is None: raise ValueError('NO_TIMEZONE')
    return t.astimezone(timezone.utc)
def safe_read(p, maximum=67108864):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_size>maximum: raise ValueError('UNSAFE_FILE')
        raw=f.read(maximum+1)
        if len(raw)!=a.st_size or fp(a)!=fp(os.fstat(f.fileno())) or fp(a)!=fp(p.lstat()): raise ValueError('CHANGED_FILE')
    return raw

def inventory():
    out={}
    for name in ('requests','processing','completed','quarantine'):
        d=BASE/name
        if not stat.S_ISDIR(d.lstat().st_mode): raise ValueError('UNSAFE_QUEUE')
        out[str(d)]=fp(d.lstat())
        for cur,dirs,files in os.walk(d,followlinks=False):
            cur=Path(cur)
            if len(cur.relative_to(d).parts)>5: raise ValueError('DEPTH_LIMIT')
            for n in dirs+files:
                p=cur/n
                out[str(p)]=fp(p.lstat())
                if len(out)>10000: raise ValueError('ITEM_LIMIT')
    return out

# Pure decision function: no filesystem writes and no worker execution.
def decide(raw,name,st,states,rows,now,days,held=False,active=False,approved=False):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600: return 'UNSAFE_REQUEST'
    try:
        obj=strict(raw)
        if type(obj) is not dict or set(obj)!={'alert_id'} or type(obj['alert_id']) is not str: return 'BAD_REQUEST'
        aid=obj['alert_id']
        if not ID.fullmatch(aid) or name!=aid+'.json': return 'BAD_ID'
        if held: return 'HOLD'
        if active: return 'ACTIVE'
        if len(states)!=1 or type(states[0]) is not dict: return 'STATE_NOT_UNIQUE'
        s=states[0]
        if s.get('status')!='SENT': return 'NOT_SENT'
        if [r.get('event') for r in rows]!=['PREPARED','SENDING','SENT']: return 'AUDIT_SEQUENCE'
        if any(r.get('alert_id')!=aid for r in rows): return 'AUDIT_ID'
        times=[stamp(r['time']) for r in rows]
        if not times[0]<=times[1]<=times[2]<=now: return 'AUDIT_TIME'
        detail=rows[-1]['details']
        if type(detail) is not dict or not DIGEST.fullmatch(str(s.get('sha256',''))) or s.get('sha256')!=detail.get('sha256'): return 'HASH_MISMATCH'
        if type(s.get('size')) is not int or type(detail.get('size')) is not int or s['size']<0 or s['size']!=detail['size']: return 'SIZE_MISMATCH'
        if now-times[-1]<timedelta(days=days): return 'TOO_YOUNG'
        if not approved: return 'APPROVAL_REQUIRED'
        return 'ELIGIBLE'
    except (ValueError,TypeError,KeyError,AttributeError): return 'INVALID_METADATA'

# Only a synthetic workspace may be passed here. No production deletion entry point.
def unlink_fixture(root, name, expected_fp, expected_raw):
    if root.parent.parent!=Path('/var/tmp') or not root.parent.name.startswith('datn-p15-s05-') or root.name!='completed': raise ValueError('NOT_TEST_DIRECTORY')
    if not re.fullmatch(r'\d+\.\d+\.json',name): raise ValueError('BAD_NAME')
    dfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        with os.fdopen(f,'rb') as reader:
            st=os.fstat(reader.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or fp(st)!=expected_fp or reader.read(4097)!=expected_raw: raise ValueError('STALE_OR_UNSAFE')
            if fp(os.stat(name,dir_fd=dfd,follow_symlinks=False))!=expected_fp: raise ValueError('STALE_PATH')
            os.unlink(name,dir_fd=dfd)
        os.fsync(dfd)
    finally: os.close(dfd)

def isolated(work):
    now=datetime(2026,12,6,7,36,38,tzinfo=timezone.utc)
    completed=work/'completed'; completed.mkdir(mode=0o700)
    for d in ('requests','processing','quarantine','backup','state','logs'):
        (work/d).mkdir(mode=0o700)
    # Synthetic state/audit and backup sentinels, never real customer data.
    sentinels={work/'state/state.json':b'{"synthetic":true}\n',work/'logs/audit.jsonl':b'{"synthetic":true}\n',work/'backup/fixture.bin':b'SYNTHETIC_BACKUP',work/'quarantine/hold.json':b'SYNTHETIC_HOLD',work/'requests/pending.json':b'SYNTHETIC_PENDING',work/'processing/busy.json':b'SYNTHETIC_PROCESSING'}
    for p,b in sentinels.items(): p.write_bytes(b); p.chmod(0o600)
    tests=[('OLD_SENT','ELIGIBLE'),('EXACT_BOUNDARY','ELIGIBLE'),('ONE_SECOND_YOUNG','TOO_YOUNG'),('NEW_SENT','TOO_YOUNG'),('NO_APPROVAL','APPROVAL_REQUIRED'),('MANUAL_HOLD','HOLD'),('ACTIVE_REQUEST','ACTIVE'),('UNKNOWN','NOT_SENT'),('MANUAL_REVIEW','NOT_SENT'),('MISSING_STATE','STATE_NOT_UNIQUE'),('DUPLICATE_STATE','STATE_NOT_UNIQUE'),('MISSING_SENT','AUDIT_SEQUENCE'),('DUPLICATE_SENT','AUDIT_SEQUENCE'),('WRONG_AUDIT_ID','AUDIT_ID'),('FUTURE_SENT','AUDIT_TIME'),('REVERSED_TIME','AUDIT_TIME'),('HASH_MISMATCH','HASH_MISMATCH'),('SIZE_MISMATCH','SIZE_MISMATCH'),('BAD_SCHEMA','BAD_REQUEST'),('DUPLICATE_JSON_KEY','INVALID_METADATA'),('WRONG_FILENAME','BAD_ID'),('SYMLINK','UNSAFE_REQUEST'),('HARDLINK','UNSAFE_REQUEST'),('WORLD_READABLE','UNSAFE_REQUEST')]
    results=[]; removed=0
    for i,(kind,want) in enumerate(tests,1):
        aid=f'9000000000.{i}'; name=aid+'.json'; raw=encode({'alert_id':aid})
        if kind=='WRONG_FILENAME': name='9000000001.1.json'
        path=completed/name
        h=sha(b'SYNTHETIC_ATTACHMENT'); s={'status':'SENT','sha256':h,'size':20}; states=[s]
        t=now-timedelta(days=31)
        if kind=='EXACT_BOUNDARY': t=now-timedelta(days=30)
        if kind=='ONE_SECOND_YOUNG': t=now-timedelta(days=30)+timedelta(seconds=1)
        if kind=='NEW_SENT': t=now-timedelta(days=1)
        if kind=='FUTURE_SENT': t=now+timedelta(seconds=1)
        rows=[{'alert_id':aid,'event':e,'time':(t-timedelta(seconds=2-j)).isoformat(),'details':{'sha256':h,'size':20}} for j,e in enumerate(('PREPARED','SENDING','SENT'))]
        if kind in ('UNKNOWN','MANUAL_REVIEW'): s['status']=kind
        if kind=='MISSING_STATE': states=[]
        if kind=='DUPLICATE_STATE': states=[s,dict(s)]
        if kind=='MISSING_SENT': rows=rows[:-1]
        if kind=='DUPLICATE_SENT': rows.append(dict(rows[-1]))
        if kind=='WRONG_AUDIT_ID': rows[-1]['alert_id']='1.1'
        if kind=='REVERSED_TIME': rows[1]['time']=(t+timedelta(seconds=1)).isoformat()
        if kind=='HASH_MISMATCH': rows[-1]['details']['sha256']='0'*64
        if kind=='SIZE_MISMATCH': rows[-1]['details']['size']=21
        if kind=='BAD_SCHEMA': raw=encode({'alert_id':aid,'extra':True})
        if kind=='DUPLICATE_JSON_KEY': raw=('{"alert_id":"'+aid+'","alert_id":"'+aid+'"}').encode()
        if kind=='SYMLINK': path.symlink_to(work/'backup/fixture.bin')
        elif kind=='HARDLINK': os.link(work/'backup/fixture.bin',path)
        else: path.write_bytes(raw); path.chmod(0o644 if kind=='WORLD_READABLE' else 0o600)
        before=fp(path.lstat())
        got=decide(raw,name,path.lstat(),states,rows,now,30,held=kind=='MANUAL_HOLD',active=kind=='ACTIVE_REQUEST',approved=kind!='NO_APPROVAL')
        deleted=False
        if got=='ELIGIBLE':
            unlink_fixture(completed,name,before,raw)
            deleted=not os.path.lexists(path); removed+=int(deleted)
        ok=got==want and (deleted if want=='ELIGIBLE' else os.path.lexists(path) and fp(path.lstat())==before)
        result={'case':kind,'expected':want,'actual':got,'deleted':deleted,'pass':ok}; results.append(result); emit('TEST',result)
    # Stale snapshot: modify a synthetic eligible request after capture, then require refusal.
    name='9000000000.999.json'; p=completed/name; raw=encode({'alert_id':'9000000000.999'}); p.write_bytes(raw); p.chmod(0o600); old=fp(p.lstat()); p.write_bytes(raw+b' ')
    try: unlink_fixture(completed,name,old,raw); refused=False
    except ValueError: refused=True
    ok=refused and p.read_bytes()==raw+b' '
    result={'case':'STALE_SNAPSHOT','expected':'REJECT','actual':'REJECT' if refused else 'UNEXPECTED_DELETE','pass':ok}; results.append(result); emit('TEST',result)
    preserved=all(p.read_bytes()==b for p,b in sentinels.items())
    print(f'ISOLATED_TESTS_PASS={sum(r["pass"] for r in results)}/{len(results)}')
    print(f'SYNTHETIC_REQUESTS_DELETED={removed}')
    print(f'SYNTHETIC_PROTECTED_FILES_PRESERVED={preserved}')
    return results,removed,preserved

def main():
    if socket.gethostname().split('.')[0]!='wazuh-server' or os.geteuid()!=0: raise SystemExit('ABORT=WRONG_HOST_OR_PRIVILEGE')
    os.umask(0o077)
    print('========== 1. SAFETY ==========')
    print('MODE=P15_S05_ISOLATED_RETENTION_AND_DELETION_REGRESSION')
    print('UTC_NOW='+datetime.now(timezone.utc).isoformat()); print('READ_ONLY_PRODUCTION=YES')
    before={p:safe_read(p) for p in PINS}
    for p,h in PINS.items():
        if sha(before[p])!=h: raise SystemExit('REVIEW=BASELINE_CHANGED '+p.name)
    print('BASELINE_PINS=3/3'); inv=inventory()
    counts={n:len(list((BASE/n).iterdir())) for n in ('requests','processing','completed','quarantine')}
    emit('QUEUE_COUNTS',counts)
    if counts!={'requests':0,'processing':0,'completed':64,'quarantine':8}: raise SystemExit('REVIEW=QUEUE_CHANGED')
    print('\n========== 2. WORKER STATIC DEPENDENCY REVIEW ==========')
    tree=ast.parse(before[WORKER].decode('utf-8'))
    for n in ast.walk(tree):
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
            keys=sorted({v.id for v in ast.walk(n) if isinstance(v,ast.Name) and any(k in v.id.lower() for k in ('complet','dedup','state','quarantine'))})
            if keys: emit('WORKER_FUNCTION_REFERENCES',{'function':n.name,'line':n.lineno,'identifiers':keys})
    print('WORKER_RUNTIME_AFTER_RETENTION_TESTED=NO')
    print('\n========== 3. SYNTHETIC POLICY AND DELETION TESTS ==========')
    work=Path(tempfile.mkdtemp(prefix='datn-p15-s05-',dir='/var/tmp')); print('STAGING_WORKSPACE='+str(work))
    results,removed,preserved=isolated(work)
    print('\n========== 4. FINAL RECONCILIATION ==========')
    unchanged=all(safe_read(p)==b for p,b in before.items()) and inventory()==inv
    accepted=unchanged and preserved and removed==2 and all(r['pass'] for r in results)
    receipt={'utc':datetime.now(timezone.utc).isoformat(),'policy':'PROPOSED_COMPLETED_RECEIPTS_ONLY','threshold_days_tested':30,'production_policy_approved':False,'production_deletion_authorized':False,'tests':results,'synthetic_deleted':removed,'protected_synthetic_files_preserved':preserved,'production_snapshot_unchanged':unchanged,'acceptance':accepted}
    rp=work/'staging-report.json'; rp.write_bytes(encode(receipt)); rp.chmod(0o600)
    print('STAGING_REPORT='+str(rp)); print('STAGING_REPORT_SHA256='+sha(rp.read_bytes()))
    print(f'PRODUCTION_SNAPSHOT_UNCHANGED={unchanged}'); print(f'STAGING_ACCEPTANCE={accepted}')
    print('PRODUCTION_RETENTION_ENABLED=NO'); print('PRODUCTION_DELETION_AUTHORIZED=NO'); print('WORKER_EXECUTED=NO'); print('EMAIL_SENT_BY_TEST=NO'); print('SECURE_ERASURE_PROVEN=NO'); print('P15_S05_COMPLETE=True')
    if not accepted: raise SystemExit(1)

if __name__=='__main__': main()
PY
