#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, ctypes, errno, grp, pwd, hashlib, json, os, socket, stat, tempfile, traceback, dis, types
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

BASE=Path('/var/lib/datn-privacy-attachment')
WORKER=Path('/opt/datn/backup/privacy_attachment_worker_v7_candidate16.py')
PINS={WORKER:'7bcca5515f9ac2972b1e600037e7c13d5243b49b2c778f487c1ef4b380734f40',
 BASE/'state/worker-state.json':'b9475e43b5e57c31c11237ec1d9e22ec743bbe6741776ea9cd05e52d488fd302',
 BASE/'logs/worker-audit.jsonl':'2309dab1e8dd56815b9f1e9bc6abcea675422c4198dfc99962108c17dfb8d1a5',
 Path('/var/tmp/datn-p15-s05-g_5na6zt/staging-report.json'):'0364ccb8edb3d8bded5cf05c7e87e25ca69de1f1fe8ddd2645af967e998c2b40'}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def require(ok, reason):
    if not ok: raise RuntimeError(reason)
def read(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno()); require(stat.S_ISREG(a.st_mode) and a.st_size<=67108864,'UNSAFE_PIN_FILE')
        raw=f.read(); b=os.fstat(f.fileno()); c=p.lstat()
    def fp(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_gid)
    require(fp(a)==fp(b)==fp(c) and len(raw)==a.st_size,'PIN_CHANGED_DURING_READ')
    return raw
def snapshot():
    out={}
    for n in ('requests','processing','completed','quarantine'):
        root=BASE/n; require(stat.S_ISDIR(root.lstat().st_mode),'INVALID_QUEUE_ROOT')
        for p in [root,*sorted(root.rglob('*'))]:
            s=p.lstat(); require(not stat.S_ISLNK(s.st_mode),'QUEUE_SYMLINK_REVIEW')
            out[str(p)]=(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    return out
require(socket.gethostname().split('.')[0]=='wazuh-server','WRONG_MACHINE')
require(os.geteuid()==0,'ROOT_REQUIRED')
os.umask(0o077)
print('========== 1. SAFETY ==========')
print('MODE=P15_S07_B_R1_PINNED_WORKER_DEDUP_STAGING')
print('UTC_NOW='+datetime.now(timezone.utc).isoformat())
raws={p:read(p) for p in PINS}
require(all(sha(raws[p])==h for p,h in PINS.items()),'BASELINE_PIN_MISMATCH')
print('BASELINE_PINS=4/4')
pre=snapshot()
root=Path(tempfile.mkdtemp(prefix='datn-p15-s07b-r1-',dir='/var/tmp'))
print('STAGING_WORKSPACE='+str(root))
uid=pwd.getpwnam('wazuh').pw_uid; gid=grp.getgrnam('wazuh').gr_gid
print('========== 2. EXTRACT PINNED FUNCTIONS ==========')
tree=ast.parse(raws[WORKER].decode('utf-8'))
names=('process','archive_sent_request')
selected=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
require(len(selected)==2 and {n.name for n in selected}==set(names),'FUNCTION_INVENTORY')
for n in selected:
    require(not n.decorator_list and not n.args.defaults and not any(n.args.kw_defaults),'FUNCTION_DECORATOR_OR_DEFAULT')
    require(not any(isinstance(x,(ast.Import,ast.ImportFrom)) for x in ast.walk(n)),'UNEXPECTED_IMPORT')
    require(not any(isinstance(x,ast.Constant) and isinstance(x.value,str) and x.value.startswith(('/var/','/etc/','/opt/','/home/')) for x in ast.walk(n)),'ABSOLUTE_PRODUCTION_PATH_IN_FUNCTION')
    print('EXTRACTED_FUNCTION='+n.name+' LINES='+str(n.lineno)+'-'+str(n.end_lineno))
code=compile(ast.Module(body=selected,type_ignores=[]),str(WORKER),'exec')
# Explicitly bind only the dependencies of the two extracted functions. No worker import.
allowed={k:getattr(__import__('builtins'),k) for k in ('ValueError','RuntimeError','OSError','FileExistsError','FileNotFoundError','Exception','isinstance','len','print','str','type','int','dict','bytes','bool','set','tuple','list','sorted','min','max','range','getattr','hasattr','enumerate','any','all','sum','open')}
# Never expose a generic open through the isolated builtins.
allowed.pop('open')
class BoundaryReached(BaseException): pass
class ForbiddenCall(BaseException): pass
class Guard:
    def __getattr__(self,name):
        raise ForbiddenCall('UNEXPECTED_EXTERNAL_CALL:'+name)
class LookupGuard:
    def find_alert(self, aid):
        raise BoundaryReached('LOOKUP_BOUNDARY')
AID='9999999999.12345'
REQUEST=json.dumps({'alert_id':AID},separators=(',',':')).encode()+b'\n'
SENT={'status':'SENT','result':'SMTP_ACCEPTED','reason':None}

def write_request(p):
    p.write_bytes(REQUEST); os.chown(p,uid,gid); os.chmod(p,0o600)

def execute_case(name,event,initial,completed,expected,repair=False,after_delete=False):
    ws=root/name; ws.mkdir(mode=0o700)
    processing=ws/'processing'; archive=ws/'completed'
    processing.mkdir(mode=0o700); archive.mkdir(mode=0o700)
    req=processing/(AID+'.json'); dst=archive/req.name
    write_request(req)
    if completed or after_delete: write_request(dst)
    if after_delete: dst.unlink(); require(not dst.exists(),'STAGING_DELETE_FAILED')
    state_path=ws/'state.json'; audit_path=ws/'audit.jsonl'
    state={} if initial is None else {AID:initial.copy() if isinstance(initial,dict) else initial}
    state_path.write_text(json.dumps(state))
    audit_path.write_text('' if event is None else json.dumps({'alert_id':AID,'event':event})+'\n')
    counters=Counter()
    class Core:
        def read_request(self,p):
            require(p in (req,dst),'UNEXPECTED_REQUEST_PATH')
            o=json.loads(p.read_bytes()); require(o=={'alert_id':AID},'REQUEST_SCHEMA'); return AID
        def save_state(self,s):
            counters['save_state']+=1; state_path.write_text(json.dumps(s))
    def latest(aid):
        require(aid==AID,'INVALID_AUDIT_ID')
        rows=[json.loads(r) for r in audit_path.read_text().splitlines()]
        return rows[-1] if rows else None
    def audit(ev,aid,details):
        require(aid==AID and ev=='UNKNOWN','UNEXPECTED_AUDIT_WRITE')
        counters['audit_write']+=1
        with audit_path.open('a') as f: f.write(json.dumps({'event':ev,'alert_id':aid,'details':details})+'\n')
    ns={'__builtins__':allowed,'os':os,'stat':stat,'pwd':pwd,'grp':grp,'ctypes':ctypes,'errno':errno,'hashlib':hashlib,'json':json,'Path':Path,'BASE':ws,'PROCESSING':processing,'COMPLETED':archive,'latest_audit_event':latest,'audit':audit}
    exec(code,ns)
    # Reject unresolved globals before executing any extracted function.
    # BASE must be the per-case staging directory, never production.
    unresolved=set()
    def check_globals(c):
        for i in dis.get_instructions(c):
            if i.opname in ('LOAD_GLOBAL','LOAD_NAME'):
                if i.argval not in ns and i.argval not in allowed: unresolved.add(str(i.argval))
        for v in c.co_consts:
            if isinstance(v,types.CodeType): check_globals(v)
    for fn in names: check_globals(ns[fn].__code__)
    if name=='SENT_AFTER_RETENTION':
        print('UNBOUND_GLOBALS_NOT_PROVIDED='+json.dumps(sorted(unresolved)))
        print('STAGING_BASE='+str(ns['BASE']))
    require(not unresolved,'UNBOUND_GLOBALS_BEFORE_EXECUTION:'+json.dumps(sorted(unresolved)))
    require(ws.parent==root and ws.resolve()==ws and ns['BASE']==ws and ns['BASE']!=BASE and processing.parent==ws and archive.parent==ws,'STAGING_PATH_CONTRACT')
    if name=='SENT_AFTER_RETENTION': print('STAGING_GLOBAL_BINDINGS=PASS')
    outcome='RETURNED'; error=None
    try:
        ns['process'](req,Core(),LookupGuard(),Guard(),Guard(),Guard(),state,False)
    except BoundaryReached:
        outcome='LOOKUP_BOUNDARY'
    except (ValueError,RuntimeError) as exc:
        outcome=str(exc)
    except ForbiddenCall as exc:
        outcome='FORBIDDEN_CALL'; error=str(exc)
    archived=(not req.exists() and dst.is_file() and dst.read_bytes()==REQUEST)
    disk_state=json.loads(state_path.read_text())
    state_ok=disk_state==state
    audit_end=latest(AID)
    audit_event=audit_end.get('event') if audit_end else None
    if expected=='RETURNED':
        passed=(outcome==expected and archived and state_ok and state[AID].get('status')=='SENT' and state[AID].get('result')=='SMTP_ACCEPTED' and audit_event=='SENT' and counters['save_state']==int(repair) and counters['audit_write']==0)
    else:
        passed=(outcome==expected and req.is_file() and not dst.exists() and state_ok)
        if event=='SENDING': passed=passed and audit_event=='UNKNOWN' and state[AID].get('status')=='UNKNOWN' and counters['audit_write']==1 and counters['save_state']==1
        else: passed=passed and audit_event==event and counters['audit_write']==0 and counters['save_state']==int(repair)
    row={'case':name,'expected':expected,'actual':outcome,'archive_created_or_preserved':archived,'synthetic_completed_removed_before_replay':after_delete,'state_persisted':state_ok,'latest_audit_event':audit_event,'save_state_calls':counters['save_state'],'audit_write_calls':counters['audit_write'],'pass':passed}
    if error: row['error']=error
    print('TEST='+json.dumps(row,sort_keys=True)); return row

print('========== 3. DEDUP FUNCTION REGRESSION ==========')
cases=[
 ('SENT_AFTER_RETENTION','SENT',SENT,False,'RETURNED',False,True),
 ('SENT_EXISTING_COMPLETED','SENT',SENT,True,'RETURNED'),
 ('SENT_STATE_MISSING','SENT',None,False,'RETURNED',True),
 ('SENT_STATE_STALE','SENT',{'status':'PREPARED'},False,'RETURNED',True),
 ('INTERRUPTED_SENDING','SENDING',{'status':'SENDING'},False,'MANUAL_REVIEW_REQUIRED_AFTER_SENDING'),
 ('UNKNOWN_HOLD','UNKNOWN',{'status':'UNKNOWN'},False,'MANUAL_REVIEW_REQUIRED'),
 ('MANUAL_REVIEW_HOLD','MANUAL_REVIEW',{'status':'MANUAL_REVIEW'},False,'MANUAL_REVIEW_REQUIRED'),
 ('SENT_WITHOUT_AUDIT',None,SENT,False,'STATE_WITHOUT_AUDIT_MANUAL_REVIEW'),
 ('PREPARED_STATE_MISMATCH','PREPARED',SENT,False,'PREPARED_STATE_MISMATCH'),
 ('INVALID_AUDIT_EVENT','INVALID',None,False,'INVALID_AUDIT_EVENT_MANUAL_REVIEW'),
 ('INVALID_STATE_RECORD','SENT','invalid',False,'INVALID_STATE_RECORD_MANUAL_REVIEW'),
 ('FRESH_REQUEST_CONTROL',None,None,False,'LOOKUP_BOUNDARY'),
]
rows=[]
try:
    for c in cases: rows.append(execute_case(*c))
finally:
    unchanged=all(read(p)==raw for p,raw in raws.items()) and snapshot()==pre
    passed=sum(r['pass'] for r in rows)
    acceptance=unchanged and passed==len(cases) and len(rows)==len(cases)
    report={'mode':'P15_S07_B_R1','tests':rows,'acceptance':acceptance,'production_snapshot_unchanged':unchanged,'worker_main_executed':False,'real_audit_loader_tested':False,'core_test_double':True,'smtp_connected':False}
    rp=root/'dedup-report.json'; rp.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('========== 4. FINAL INTEGRITY ==========')
    print('DEDUP_FUNCTION_TESTS_PASS='+str(passed)+'/'+str(len(cases)))
    print('PRODUCTION_SNAPSHOT_UNCHANGED='+str(unchanged))
    print('WORKER_MAIN_EXECUTED=NO')
    print('REAL_AUDIT_LOADER_TESTED=NO')
    print('CORE_AND_AUDIT_TEST_DOUBLES=YES')
    print('SMTP_CONNECTION=NO')
    print('PRODUCTION_DELETION=NO')
    print('DEDUP_REPORT='+str(rp)); print('DEDUP_REPORT_SHA256='+sha(rp.read_bytes()))
    print('STAGING_ACCEPTANCE='+str(acceptance))
    print('P15_S07_B_R1_COMPLETE='+str(acceptance))
require(acceptance,'STAGING_ACCEPTANCE_FAILED')
PY
