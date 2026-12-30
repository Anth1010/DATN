#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, hashlib, json, os, socket, stat, types, subprocess
from datetime import timedelta
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone

if socket.gethostname().split('.')[0] != 'wazuh-server' or os.geteuid() != 0:
    raise SystemExit('ABORT=WRONG_HOST_OR_UID')
R=Path('/opt/datn/datn-verifier-v3')
RUN=R.parent/'datn-evidence-verifier.py'
E=Path('/var/ossec/datn-evidence')
HISTORY=Path('/var/log/datn-evidence/verification-history.jsonl')
PREP=Path('/var/tmp/datn-p14-forward002-4dux5ybg')
PKG=PREP/'forward-enrollment-002.json'
REPORT=PREP/'preparation-report.json'
EXPORT=Path('/home/wazuh/DATN_P14_forward_PROD_002.json')
CERT=Path('/home/wazuh/DATN_P14_forward002_2fc655beb6154880bb1c1b3ea9997d66.cer')
SIG=Path('/home/wazuh/DATN_P14_forward002_2fc655beb6154880bb1c1b3ea9997d66.sig')
CID='KB13_WINSSH_1796536312_22236225'
HOLD='KB13_20261203T023546Z_c6da4967'
TAMPER='KB13_HT23C_TEST_20261030T070323Z'
HEAD='1851acaa4610f56b2b4a5db96c7e8806c1b21caa3bc389dd74868a7a089a014d'
BASES=['0934a052c1a145937ea1fad60033b8dbaaa4223028185975c2dd2ece18542521','375dfc720043296315a3a9c4076e43128d64b986380d5f67bde20fad5648271b']
COMP={'forward-anchor-loader.py':'9c0ead885d7eda4a25bb9950a5f1431ea1fb1a9fd0b9cbf29ee4d77be8d7a869','verifier-core.py':'6737301dacb1acd316fd318df57fb5225ddbcac6b1aaa681fc91adc1b247a9a9','combined-anchor-loader.py':'ef412d27ff045aaec3bd70b81b2c136f2ca964f0a336a8277fa2129432b37884'}
PP='9d6b7cb48fed5ebecd1d9f273c4cd4323d2444975236c7270432bab33be3f2c9'
PINS={RUN:'70157f65f9743ccbc3024093e6d749f1a1976244a94da5d9c6039bf8a5976189', **{R/n:h for n,h in COMP.items()}, **{R/'registry'/(h+'.bundle'):h for h in BASES}, R/'forward'/(HEAD+'.bundle'):HEAD, E/CID/'alert.json':'2387c69e7596d77c5408bf2f815b6473d3a92b23ab9ffad51a2b81460c303340', E/CID/'manifest.json':'411ec5dab84de76864a7eb78b937765a422fa23b525eaf2fef113d238a449ec8', PKG:PP, EXPORT:PP, REPORT:'7208638db042a1a92d82a15ee1c5097149a944df467ebc2d17f1c204c3e545e4', CERT:'967503a2559165063f34c67332c39d5e1a7a99094639cca1f447c080cc4e4d3d', SIG:'106a0f7b698f2c4e0fe07ad5697e77a08c3e6060be1ff59e49be39b9701c467c', Path('/var/ossec/etc/ossec.conf'):'693cb96e970777ae7b6070863cc999469925a938124451f7bb07c27b44bfa114'}

def sha(b): return hashlib.sha256(b).hexdigest()
def utc(): return datetime.now(timezone.utc).isoformat()
def require(ok,label):
    if not ok: raise SystemExit('ABORT='+label)
def read(p,maximum=16777216):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno()); require(stat.S_ISREG(a.st_mode) and 0<a.st_size<=maximum,'UNSAFE_READ '+str(p))
        raw=f.read(maximum+1); b=os.fstat(f.fileno()); c=p.lstat()
    def fp(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    require(len(raw)==a.st_size and fp(a)==fp(b)==fp(c),'FILE_CHANGED '+str(p))
    return raw

def pins():
    out={}
    for p,h in PINS.items():
        raw=read(p); require(sha(raw)==h,'PIN_MISMATCH '+str(p)); out[p]=raw
    return out

def inventory():
    for d,names in ((R/'registry',{h+'.bundle' for h in BASES}),(R/'forward',{HEAD+'.bundle'})):
        s=d.lstat(); require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'UNSAFE_DIR '+str(d))
        require({p.name for p in d.iterdir()}==names,'PRODUCTION_INVENTORY_CHANGED '+str(d))
        for p in d.iterdir():
            s=p.lstat(); require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'UNSAFE_BUNDLE '+str(p))

def module(raw,path):
    m=types.ModuleType('datn_stage_'+path.stem.replace('-','_')); m.__file__=str(path)
    exec(compile(raw,str(path),'exec'),m.__dict__)
    return m

def prefix(path, length=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno()); require(stat.S_ISREG(st.st_mode),'UNSAFE_PREFIX_FILE')
        n=st.st_size if length is None else length
        require(0<n<=st.st_size,'PREFIX_LENGTH_INVALID')
        h=hashlib.sha256(); left=n
        while left:
            b=f.read(min(left,1048576)); require(bool(b),'PREFIX_SHORT_READ'); h.update(b); left-=len(b)
        now=path.lstat(); require((st.st_dev,st.st_ino)==(now.st_dev,now.st_ino) and now.st_size>=n,'PREFIX_FILE_CHANGED')
        return {'device':st.st_dev,'inode':st.st_ino,'bytes':n,'sha256':h.hexdigest()}


WORK=Path('/var/tmp/datn-p14-r8-forward002-f883ubdc')
STAGE=WORK/'datn-verifier-v3'
RECEIPT=WORK/'staging-receipt.json'
NEW='3516b557eabb0eb662434a06eeda717dbb649157ba3821e412f922e9d706a544'
NEW_RUN='3c6abfd7ff6ba1252b754f9578f79dcd14015e8806cb2ef702d232aa4064a1c2'
RP='53a2b683cb2ae1ba2b0c54e39d61dda693c9b848b339ac89afc1bf62f69b0c7f'
TIMER='datn-evidence-verify.timer'; SERVICE='datn-evidence-verify.service'
DEST=R/'forward'/(NEW+'.bundle')

def cmd(*args):
    p=subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True,timeout=45)
    require(p.returncode==0,'SYSTEMCTL_FAILED '+str(args)+' '+p.stderr.strip()[:300]); return p.stdout.strip()
def state(unit):
    return dict(line.split('=',1) for line in cmd('show',unit,'-p','ActiveState','-p','SubState','-p','Job','-p','Result','-p','ExecMainStatus','-p','FragmentPath','-p','InvocationID').splitlines() if '=' in line)

TX=Path('/opt/datn/.p14-forward-prod002-hwinnsc6')
DEP=TX/'deployment-result.json'
INS=TX/'installed-before-resume.json'
INT=TX/'deployment-intent.json'
DP='51f1f9d5c902ee2a93167e73dcd3d0ec36ae7da92b6aed36f6211fd00e2b5de2'
IP='1712e7d9806401200e8de372e633df57eeb7191cc6c16db879795774f2cf1e57'
TP='ea68b1aef8e43908566812d9a74afb3283b83ccdf80e06b0b10ab9a735cc5d42'
PINS[RUN]=NEW_RUN
PINS.update({DEST:NEW, DEP:DP, INS:IP, INT:TP, RECEIPT:RP, TX/'original-runner.py':'70157f65f9743ccbc3024093e6d749f1a1976244a94da5d9c6039bf8a5976189'})

def dt(s):
    v=datetime.fromisoformat(s.replace('Z','+00:00')); require(v.utcoffset() is not None,'TIMEZONE_REQUIRED'); return v.astimezone(timezone.utc)
def index(rows):
    out={}
    for r in rows:
        k=r['case_id']; require(k not in out,'DUPLICATE_CASE_IN_BATCH'); out[k]={a:b for a,b in r.items() if a!='verified_at_utc'}
    return out

def snapshot_history(proof):
    fd=os.open(HISTORY,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno()); n=proof['bytes']; require(stat.S_ISREG(a.st_mode) and (a.st_dev,a.st_ino)==(proof['device'],proof['inode']) and 0<n<=a.st_size,'HISTORY_IDENTITY')
        h=hashlib.sha256(); left=n
        while left:
            x=f.read(min(left,1048576)); require(bool(x),'SHORT_HISTORY_PREFIX'); h.update(x); left-=len(x)
        require(h.hexdigest()==proof['sha256'],'HISTORY_PREFIX_MISMATCH')
        require(a.st_size-n<=64*1024*1024,'TAIL_TOO_LARGE_REVIEW')
        raw=f.read(a.st_size-n); require(len(raw)==a.st_size-n,'SHORT_HISTORY_TAIL')
        b=HISTORY.lstat(); require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and b.st_size>=a.st_size,'HISTORY_ROTATED')
    partial=bool(raw and not raw.endswith(b'\n')); lines=raw.splitlines();
    if partial: lines=lines[:-1]
    rows=[json.loads(x) for x in lines]
    return rows,partial,{'device':a.st_dev,'inode':a.st_ino,'bytes':a.st_size,'sha256':None}

print('========== 1. SAFETY ==========')
print('MODE=P14_R02_H_R10_PERIODIC_ACCEPTANCE_READ_ONLY'); print('UTC_NOW='+utc())
snap=pins(); print(f'BASELINE_PINS={len(snap)}/{len(PINS)}')
for directory,names in ((R/'registry',{h+'.bundle' for h in BASES}),(R/'forward',{HEAD+'.bundle',NEW+'.bundle'})):
    require({p.name for p in directory.iterdir()}==names,'REGISTRY_INVENTORY_CHANGED')
rec=json.loads(snap[DEP]); ins=json.loads(snap[INS]); intent=json.loads(snap[INT]); stage=json.loads(snap[RECEIPT])
require(rec['status']=='COMMITTED' and rec['forward_head']==NEW and rec['forward_count']==2 and rec['signed_cases']==103 and rec['runner_sha256']==NEW_RUN and rec['case_id']==CID and rec['installed_receipt_sha256']==IP and rec['staging_receipt_sha256']==RP,'DEPLOYMENT_CONTRACT')
require(ins['acceptance'] is True and ins['history_prefix']==rec['history_prefix'] and ins['utc']==rec['installed_at_utc'],'INSTALLED_CONTRACT')
for path,h in intent['unit_pins'].items(): require(sha(read(Path(path)))==h,'UNIT_PIN_CHANGED')
start=dt(rec['installed_at_utc']); print('INSTALLED_AT_UTC='+start.isoformat()); print('COMMIT_RECEIPT_PIN=PASS')
raw=read(WORK/'candidate-results.jsonl'); require(sha(raw)==stage['candidate_results_sha256'],'R8_RESULTS_PIN')
expected=index([json.loads(x) for x in raw.splitlines()]); require(len(expected)==105 and Counter(x['result'] for x in expected.values())=={'PASS':103,'ERROR':1,'FAIL':1},'EXPECTED_INVENTORY')
require(expected[CID]['result']=='PASS' and expected[CID]['reference_policy']=='SIGNED_FORWARD' and expected[CID]['anchor_status']=='MATCH','EXPECTED_TARGET')
print('\n========== 2. LIVE READ-ONLY REGRESSION ==========')
runner=module(snap[RUN],RUN)
require(index(runner.collect(E,R))==expected,'LIVE_EVIDENCE_REGRESSION_CHANGED')
print('LIVE_EVIDENCE_REGRESSION=PASS')
print('\n========== 3. POST-COMMIT HISTORY ==========')
rows,partial,hs=snapshot_history(rec['history_prefix']); print('HISTORY_PREFIX_PRESERVED=True'); print('POST_INSTALL_ROWS='+str(len(rows))); print('PARTIAL_TAIL='+str(partial))
require(all(dt(r['verified_at_utc'])>=start for r in rows),'PRE_INSTALL_ROW_IN_TAIL')
N=len(expected); batches=[]; bad=[]
for i in range(0,len(rows)-len(rows)%N,N):
    batch=rows[i:i+N]; idx=index(batch); good=idx==expected
    item={'batch':i//N+1,'first_utc':batch[0]['verified_at_utc'],'last_utc':batch[-1]['verified_at_utc'],'counts':dict(Counter(r['result'] for r in batch)),'exact_match':good}
    print('HISTORY_BATCH='+json.dumps(item))
    if not good: bad.append(item)
    batches.append(batch)
print('INCOMPLETE_BATCH_ROWS='+str(len(rows)%N)); print('COMPLETE_HISTORY_BATCHES='+str(len(batches)))
print('\n========== 4. JOURNAL INVOCATION CORRELATION ==========')
# Exact service stdout rows must equal each append-only batch; no manual starts.
# Journal linkage proves service invocation, not exclusive timer causality.
since=(start-timedelta(seconds=1)).strftime('%Y-%m-%d %H:%M:%S UTC')
j=subprocess.run(['/usr/bin/journalctl','--no-pager','-u',SERVICE,'--since',since,'-o','json'],capture_output=True,text=True,timeout=45)
require(j.returncode==0,'JOURNAL_QUERY_FAILED')
groups={}
for line in j.stdout.splitlines():
    try:
        row=json.loads(line); msg=row.get('MESSAGE'); inv=row.get('_SYSTEMD_INVOCATION_ID')
        if not isinstance(msg,str) or not isinstance(inv,str) or len(inv)!=32: continue
        if not msg.startswith('{'): continue
        r=json.loads(msg)
        if isinstance(r,dict) and 'case_id' in r and 'verified_at_utc' in r and dt(r['verified_at_utc'])>=start:
            groups.setdefault(inv,[]).append(r)
    except (ValueError,TypeError,KeyError): continue
matched=[]; used=set()
for batch in batches:
    ids=[inv for inv,rr in groups.items() if rr==batch]
    if len(ids)==1 and ids[0] not in used:
        used.add(ids[0]); matched.append(ids[0]); print('MATCHED_INVOCATION='+ids[0])
    else: print('INVOCATION_REVIEW='+json.dumps({'first_utc':batch[0]['verified_at_utc'],'matches':ids}))
print('MATCHED_SERVICE_INVOCATIONS='+str(len(matched)))
print('\n========== 5. SERVICE AND FINAL INTEGRITY ==========')
timer=state(TIMER); service=state(SERVICE); print('TIMER='+json.dumps(timer)); print('SERVICE='+json.dumps(service))
print('TIMER_TRIGGER_METADATA='+cmd('show',TIMER,'-p','LastTriggerUSec','-p','NextElapseUSecRealtime','-p','Triggers').replace('\n',' | '))
healthy=timer['ActiveState']=='active' and timer['SubState']=='waiting' and service['ActiveState']=='inactive' and service['SubState']=='dead' and service['Result']=='success' and service['ExecMainStatus']=='0' and cmd('is-active','wazuh-manager.service')=='active'
require(pins()==snap,'BASELINE_CHANGED_DURING_OBSERVATION')
for path,h in intent['unit_pins'].items(): require(sha(read(Path(path)))==h,'UNIT_PIN_CHANGED_AFTER')
require(prefix(HISTORY,rec['history_prefix']['bytes'])==rec['history_prefix'],'HISTORY_PREFIX_CHANGED_AFTER')
print('BASELINE_UNCHANGED=True'); print('SERVICE_HEALTH_PASS='+str(healthy))
# Do not infer timer causality solely from journal invocation IDs.
print('TIMER_EXCLUSIVE_CAUSALITY_PROVEN=NO')
accepted=len(batches)>=3 and not bad and not partial and len(rows)%N==0 and len(matched)==len(batches) and healthy and service['InvocationID']==matched[-1]
# InvocationID may clear when unit is inactive; latest completed invocation is still journal linked.
if service['InvocationID']=='':
    accepted=len(batches)>=3 and not bad and not partial and len(rows)%N==0 and len(matched)==len(batches) and healthy
print('POST_COMMIT_EXACT_BATCHES='+str(len(batches)-len(bad)))
print('PERIODIC_SERVICE_REGRESSION_PASS='+str(accepted))
print('RESULT='+('SCOPED_PASS' if accepted else 'PENDING_OR_REVIEW'))
print('EVIDENCE_MODIFIED=NO'); print('HISTORY_WRITE_BY_OBSERVER=NO'); print('VERIFIER_SERVICE_MANUALLY_TRIGGERED=NO'); print('SERVICES_RESTARTED=NO'); print('P14_R02_H_R10_COMPLETE=True')

PY
