#!/usr/bin/env bash
set -euo pipefail
if [[ ${1:-} != APPROVE_FORWARD_002_PRODUCTION ]]; then
  echo 'ABORT=EXPLICIT_PRODUCTION_APPROVAL_REQUIRED'; exit 1
fi
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, hashlib, json, os, socket, stat, tempfile, types, subprocess, time, fcntl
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

def write(p,raw):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())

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
def idle():
    s=state(SERVICE)
    return s['ActiveState'] in {'inactive','failed'} and s.get('Job','') in {'','0','0 /'}
def timer_off():
    s=state(TIMER); return s['ActiveState']=='inactive' and s.get('Job','') in {'','0','0 /'}
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def save(p,obj):
    write(p,(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()); syncdir(p.parent)
def secure_dir(p):
    s=p.lstat(); require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'UNSAFE_DIR '+str(p))
def fingerprint(p):
    s=p.lstat(); require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'UNSAFE_RUNNER '+str(p))
    return (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),{k:os.getxattr(p,k,follow_symlinks=False) for k in os.listxattr(p,follow_symlinks=False)})
def staged_runner(p,raw,meta):
    write(p,raw); os.chown(p,meta[0],meta[1]); os.chmod(p,meta[2])
    for k,v in meta[3].items(): os.setxattr(p,k,v,follow_symlinks=False)
    require(fingerprint(p)==meta,'RUNNER_METADATA_MISMATCH')
    with p.open('rb') as f: os.fsync(f.fileno())
def indexed(rows):
    out={}
    for r in rows:
        c=r['case_id']; require(c not in out,'DUPLICATE_CASE'); out[c]={k:v for k,v in r.items() if k!='verified_at_utc'}
    return out
def saved_rows(name,digest):
    raw=read(WORK/name); require(sha(raw)==digest,'RESULT_PIN '+name)
    return indexed([json.loads(x) for x in raw.splitlines()])
def check_prod_new():
    require(read(RUN)==newraw and fingerprint(RUN)==meta,'INSTALLED_RUNNER_MISMATCH')
    require({p.name for p in (R/'forward').iterdir()}=={HEAD+'.bundle',NEW+'.bundle'},'NEW_FORWARD_INVENTORY')
    require(read(DEST)==bundle,'INSTALLED_BUNDLE_MISMATCH')
    for p,raw in snap.items():
        if p!=RUN: require(read(p)==raw,'PRODUCTION_PIN_CHANGED '+str(p))
    require(indexed(newrunner.collect(E,R))==expected_after,'INSTALLED_REGRESSION_MISMATCH')

print('========== 1. SAFETY ==========')
print('MODE=P14_R02_H_R9_CONTROLLED_PRODUCTION_ENROLLMENT'); print('UTC_NOW='+utc())
# Serialize this deployment script, not unrelated privileged writers.
lockfd=os.open('/opt/datn/.p14-forward002-deploy.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
ls=os.fstat(lockfd); require(stat.S_ISREG(ls.st_mode) and ls.st_uid==0 and ls.st_nlink==1 and stat.S_IMODE(ls.st_mode)==0o600,'UNSAFE_LOCK')
fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
secure_dir(R); secure_dir(WORK); secure_dir(STAGE)
snap=pins(); inventory(); print('BASELINE_PINS=15/15')
meta=fingerprint(RUN)
receipt_raw=read(RECEIPT); require(sha(receipt_raw)==RP,'R8_RECEIPT_PIN')
rec=json.loads(receipt_raw)
require(rec['acceptance'] is True and rec['production_modified'] is False and rec['case_id']==CID and rec['old_head']==HEAD and rec['new_head']==NEW and rec['old_count']==1 and rec['new_count']==2 and rec['old_signed_cases']==102 and rec['new_signed_cases']==103 and rec['candidate_runner_sha256']==NEW_RUN and rec['baseline_pins']=={str(p):h for p,h in PINS.items()},'R8_RECEIPT_CONTRACT')
require(len(rec['negative_tests'])==8 and all(x['pass'] is True for x in rec['negative_tests']),'R8_NEGATIVE_TESTS')
expected_files={'datn-evidence-verifier.py':NEW_RUN,'approved.bundle':NEW,**{'datn-verifier-v3/'+n:h for n,h in COMP.items()},**{'datn-verifier-v3/registry/'+h+'.bundle':h for h in BASES},'datn-verifier-v3/forward/'+HEAD+'.bundle':HEAD,'datn-verifier-v3/forward/'+NEW+'.bundle':NEW}
require(rec['staged_files']==expected_files,'R8_STAGED_FILE_CONTRACT')
for name,h in expected_files.items(): require(sha(read(WORK/name))==h,'STAGED_FILE_PIN '+name)
print('STAGING_RECEIPT_AND_FILES=PASS')
oldhist=rec['history_prefix']; require(prefix(HISTORY,oldhist['bytes'])==oldhist,'R8_HISTORY_PREFIX_CHANGED')
source=Path('/var/ossec/logs/alerts/2026/Dec/ossec-alerts-06.json'); sourceproof=rec['source_prefix']; require(prefix(source,sourceproof['bytes'])==sourceproof,'R8_SOURCE_PREFIX_CHANGED')
expected_before=saved_rows('baseline-results.jsonl',rec['baseline_results_sha256']); expected_after=saved_rows('candidate-results.jsonl',rec['candidate_results_sha256'])
require(len(expected_before)==len(expected_after)==105 and Counter(x['result'] for x in expected_before.values())=={'PASS':102,'ERROR':2,'FAIL':1} and Counter(x['result'] for x in expected_after.values())=={'PASS':103,'ERROR':1,'FAIL':1},'R8_RESULT_COUNTS')
require(expected_before[CID]['result']=='ERROR' and expected_after[CID]['result']=='PASS' and expected_after[CID]['reference_policy']=='SIGNED_FORWARD','R8_TARGET_CONTRACT')
newraw=read(WORK/'datn-evidence-verifier.py'); bundle=read(WORK/'approved.bundle')
require(bundle==snap[CERT]+snap[SIG]+snap[PKG] and sha(bundle)==NEW,'BUNDLE_BYTES')
require(snap[RUN].replace(("FORWARD_HEAD = '"+HEAD+"'").encode(),("FORWARD_HEAD = '"+NEW+"'").encode(),1).replace(b'FORWARD_COUNT = 1\n',b'FORWARD_COUNT = 2\n',1)==newraw,'RUNNER_PATCH')
oldrunner=module(snap[RUN],RUN); newrunner=module(newraw,WORK/'datn-evidence-verifier.py')
require(indexed(oldrunner.collect(E,R))==expected_before,'LIVE_BASELINE_REGRESSION_CHANGED')
require(indexed(newrunner.collect(E,STAGE))==expected_after,'LIVE_CANDIDATE_REGRESSION_CHANGED')
print('LIVE_BASELINE_AND_CANDIDATE_REGRESSION=PASS')
initial_timer=state(TIMER); initial_service=state(SERVICE)
require(initial_timer['ActiveState']=='active' and initial_timer['SubState']=='waiting','TIMER_NOT_WAITING')
require(cmd('is-active','wazuh-manager.service')=='active','MANAGER_NOT_ACTIVE')
unitpins={Path(s['FragmentPath']):sha(read(Path(s['FragmentPath']))) for s in (initial_timer,initial_service)}
print('INITIAL_TIMER='+json.dumps(initial_timer)); print('INITIAL_SERVICE='+json.dumps(initial_service))
print('\n========== 2. ROLLBACK PREPARATION ==========')
TX=Path(tempfile.mkdtemp(prefix='.p14-forward-prod002-',dir='/opt/datn'))
print('TRANSACTION='+str(TX),flush=True)
backup=TX/'original-runner.py'; staged_runner(backup,snap[RUN],meta)
write(TX/'approved.bundle',bundle); staged_runner(TX/'candidate-runner.py',newraw,meta)
syncdir(TX); syncdir(TX.parent)
# Runner replacement and bundle publication are separate atomic operations;
# timer stopped and service quiescent during this transaction.
intent={'utc':utc(),'case_id':CID,'old_runner_sha256':PINS[RUN],'new_runner_sha256':NEW_RUN,'old_head':HEAD,'new_head':NEW,'staging_receipt_sha256':RP,'runner_path':str(RUN),'bundle_path':str(DEST),'backup_path':str(backup),'timer_initial':initial_timer,'service_initial':initial_service,'r8_history_prefix':oldhist,'unit_pins':{str(k):v for k,v in unitpins.items()}}
save(TX/'deployment-intent.json',intent)
print('ROLLBACK_RUNNER_SHA256='+sha(read(backup)))
print('INTENT_SHA256='+sha(read(TX/'deployment-intent.json')))
stop_requested=False; publication_started=False; committed=False; resumed=False
try:
    print('\n========== 3. QUIESCE AND FINAL PRECOMMIT ==========')
    stop_requested=True; cmd('stop',TIMER)
    for _ in range(30):
        if idle() and timer_off(): break
        time.sleep(1)
    require(idle() and timer_off(),'VERIFIER_NOT_QUIESCENT')
    require(pins()==snap,'PRECOMMIT_PIN_CHANGED'); inventory()
    require(fingerprint(RUN)==meta and not DEST.exists() and not DEST.is_symlink(),'PRECOMMIT_PATH_CHANGED')
    require(all(sha(read(p))==h for p,h in unitpins.items()),'UNIT_CHANGED')
    require(prefix(HISTORY,oldhist['bytes'])==oldhist and prefix(source,sourceproof['bytes'])==sourceproof,'PRECOMMIT_PREFIX_CHANGED')
    prehist=prefix(HISTORY); require(indexed(oldrunner.collect(E,R))==expected_before,'PRECOMMIT_BASELINE_CHANGED')
    require(idle() and timer_off(),'PRECOMMIT_NOT_QUIESCENT')
    save(TX/'precommit.json',{'utc':utc(),'history_prefix':prehist,'service':state(SERVICE),'timer':state(TIMER)})
    print('PRECOMMIT_GATE=PASS')
    print('\n========== 4. CONTROLLED INSTALLATION ==========')
    publication_started=True
    pending=TX/'publish.bundle'; write(pending,bundle)
    os.link(pending,DEST,follow_symlinks=False); pending.unlink(); syncdir(DEST.parent); syncdir(TX)
    require(read(DEST)==bundle,'PUBLISHED_BUNDLE_MISMATCH')
    require(idle() and timer_off() and read(RUN)==snap[RUN],'RUNNER_PRE_REPLACE_GATE')
    candidate=TX/'candidate-runner.py'; require(read(candidate)==newraw and fingerprint(candidate)==meta,'CANDIDATE_CHANGED')
    os.replace(candidate,RUN); syncdir(RUN.parent); syncdir(TX)
    check_prod_new()
    require(idle() and timer_off(),'POSTINSTALL_NOT_QUIESCENT')
    require(prefix(HISTORY)==prehist,'HISTORY_CHANGED_WHILE_QUIESCENT')
    require(prefix(source,sourceproof['bytes'])==sourceproof,'SOURCE_CHANGED')
    require(all(sha(read(p))==h for p,h in unitpins.items()),'UNIT_CHANGED')
    require(cmd('is-active','wazuh-manager.service')=='active','MANAGER_NOT_ACTIVE')
    installed_utc=utc()
    save(TX/'installed-before-resume.json',{'utc':installed_utc,'history_prefix':prehist,'runner_sha256':NEW_RUN,'forward_head':NEW,'forward_count':2,'signed_cases':103,'smoke_counts':{'PASS':103,'ERROR':1,'FAIL':1},'target_case':CID,'staging_receipt_sha256':RP,'acceptance':True})
    committed=True
    print('INSTALLED_READ_ONLY_REGRESSION=PASS'); print('HISTORY_PREFIX_PRESERVED=True')
    print('INSTALLED_RECEIPT_SHA256='+sha(read(TX/'installed-before-resume.json')))
except BaseException as exc:
    print('DEPLOYMENT_EXCEPTION='+repr(exc),flush=True)
    if publication_started and not committed:
        # Only roll back our own exact bytes, never overwrite an unexpected concurrent change.
        try:
            require(idle() and timer_off(),'ROLLBACK_NOT_QUIESCENT')
            current=read(RUN); require(current in (snap[RUN],newraw),'ROLLBACK_UNKNOWN_RUNNER')
            if DEST.exists() or DEST.is_symlink(): require(read(DEST)==bundle,'ROLLBACK_UNKNOWN_BUNDLE')
            if current==newraw:
                restore=TX/'restore-runner.stage'; staged_runner(restore,read(backup),meta); os.replace(restore,RUN); syncdir(RUN.parent)
            if DEST.exists(): DEST.unlink(); syncdir(DEST.parent)
            require(pins()==snap and fingerprint(RUN)==meta,'ROLLBACK_PIN_FAILED'); inventory()
            require(indexed(oldrunner.collect(E,R))==expected_before,'ROLLBACK_REGRESSION_FAILED')
            print('ROLLBACK_ACCEPTANCE=PASS',flush=True)
        except BaseException as rollback_exc:
            print('ROLLBACK_REVIEW_REQUIRED='+repr(rollback_exc),flush=True)
            print('TIMER_LEFT_STOPPED_FOR_MANUAL_RECONCILIATION=YES',flush=True)
            raise
    if stop_requested and not committed:
        cmd('start',TIMER); print('TIMER_RESTORED_AFTER_ABORT='+str(state(TIMER)['ActiveState']=='active'))
    raise

print('\n========== 5. RESTORE PERIODIC TIMER ==========')
# After the installed receipt, do not auto-rollback: a natural timer run may append history.
try:
    cmd('start',TIMER); resumed=state(TIMER)['ActiveState']=='active'
    require(resumed,'TIMER_NOT_ACTIVE_AFTER_RESUME')
    require(read(RUN)==newraw and read(DEST)==bundle,'FINAL_INSTALL_PIN_MISMATCH')
    require(prefix(HISTORY,prehist['bytes'])==prehist,'HISTORY_PREFIX_CHANGED_AFTER_RESUME')
    result={'status':'COMMITTED','utc':utc(),'installed_at_utc':installed_utc,'case_id':CID,'forward_head':NEW,'forward_count':2,'signed_cases':103,'runner_sha256':NEW_RUN,'history_prefix':prehist,'staging_receipt_sha256':RP,'installed_receipt_sha256':sha(read(TX/'installed-before-resume.json')),'timer':state(TIMER),'service':state(SERVICE),'periodic_acceptance':False}
    save(TX/'deployment-result.json',result)
except BaseException as exc:
    print('COMMITTED_BUT_FINAL_REVIEW_REQUIRED='+repr(exc),flush=True)
    print('DO_NOT_RERUN_DEPLOYMENT_OR_AUTO_ROLLBACK=YES',flush=True)
    raise
print('========== 6. FINAL ACCEPTANCE ==========')
print('DEPLOYMENT_RECEIPT='+str(TX/'deployment-result.json'))
print('DEPLOYMENT_RECEIPT_SHA256='+sha(read(TX/'deployment-result.json')))
print('NEW_FORWARD_HEAD='+NEW); print('NEW_FORWARD_COUNT=2'); print('AUTHENTICATED_SIGNED_CASES=103')
print('TIMER_RESTORED=True'); print('EVIDENCE_MODIFIED=NO'); print('HISTORY_WRITE_BY_DEPLOYMENT=NO'); print('VERIFIER_SERVICE_MANUALLY_TRIGGERED=NO'); print('WAZUH_MANAGER_RESTARTED=NO')
print('PRODUCTION_ENROLLMENT_COMMITTED=True'); print('PERIODIC_ACCEPTANCE_PENDING=True'); print('P14_R02_H_R9_COMPLETE=True')
PY
