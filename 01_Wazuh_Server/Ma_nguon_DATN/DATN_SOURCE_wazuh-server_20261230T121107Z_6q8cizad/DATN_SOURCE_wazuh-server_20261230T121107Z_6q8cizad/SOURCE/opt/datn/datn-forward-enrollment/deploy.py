#!/usr/bin/env python3
"""Production promotion of exactly the already signed FWD09G chain."""
import ast, ctypes, fcntl, hashlib, json, os, runpy, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path
D=Path('/opt/datn')
P=D/'datn-forward-enrollment'
DATA=Path('/var/lib/datn-forward-enrollment')
RELEASE=D/'datn-verifier-v3'
RUNNER=D/'datn-evidence-verifier.py'
V5=D/'datn-evidence-verifier-v5'
SYN=D/'syn-ai-incident'
RUNTIME=V5/'datn_verification_runtime_v1.py'
ROTATION=V5/'datn_verification_rotation_v1.py'
MANIFEST=V5/'release.sha256'
BEHAVIOR=SYN/'p05/datn_syn_behavior_runtime_v1.py'
WORKER=SYN/'datn_syn_ai_incident_worker_v3.py'
ROOT=Path('/var/ossec/datn-evidence')
STATE=Path('/var/lib/datn-evidence-verifier/state.json')
STAGECODE=Path('/var/tmp/datn-fwd09g-code-v1/server_stage.py')
STAGERUNNER=Path('/var/tmp/datn-fwd06c-mkrt5wvr/datn-evidence-verifier-r2.py')
STAGEBASE=Path('/var/tmp/datn-fwd08a-tbht3qh9/import-006-il2_w183/datn-verifier-v3')
STAGEWORKER=Path('/var/tmp/datn-fwd06d-r9kudtfd/datn_forward_enrollment_worker_v1.py')
STAGEIMPORTER=Path('/var/tmp/datn-fwd08a-tbht3qh9/datn_forward_signed_importer_v1.py')
STAGEPOLICY=STAGEWORKER.parent/'enrollment-policy.json'
OLDSTAGE=Path('/var/tmp/datn-fwd09g-stage-v1')
TIMERS=['datn-evidence-verify.timer','datn-syn-ai-incident.timer']
SERVICES=[x.replace('.timer','.service') for x in TIMERS]
OWN_TIMER='datn-forward-enrollment.timer'
OWN_SERVICE='datn-forward-enrollment.service'
HEAD4='62c147b36190a9e9f04b9ae2272c9a051440db1be7a876067fa288cdbebe99e6'
HEAD6='3412f849e8439fa5e70bce13a2cd4555c5f5a3960d815509634c1fc338395773'
OLD={
RUNNER:'96add3c4095d1abed06552c14ede917fa779c45ae8583e711f66cc168471427d',
RUNTIME:'3a0ce64f6d09d5f6c3aaefc129a387e285304937d282f3f1dea76d302f42a923',
ROTATION:'7529912f880e70e3736774d8d6e6bd47765a8adfced6a81beeab84676d0c6af6',
MANIFEST:'6de7f272fc15f154fa8a8982bc0408c128ab10f75d0a3c63dc6b45f174e670b0',
BEHAVIOR:'3fdc6e5819892aa691362eb43c91d9ad3f01135fe3453b1bd01ca23436d4738b',
WORKER:'f72f85aa20faf3c88f5c997d9fe6aaee08e81c0cdc142185f3e15c9890b4415f'}
SRC={
STAGECODE:'0d4b995b44f050ea62cc05324ba91e0a2bf5a9afb0aed5b3b3560a7024376957',
STAGERUNNER:'c233b7f423c3383bf74b93f89e1c9699cd1a24f6ba3e5f98a684b08e97a5a54e',
STAGEWORKER:'53b6f712431a0794d04a2f55b56c988c356ce26a7d405f56abeaface1fdc3034',
STAGEIMPORTER:'89ee97465993d633b2c8827e54e1f7401fd654de6f1803953ff34851f28785dd',
STAGEPOLICY:'f6ec5ff3756e5c3048f619bb6580b85b085877cb9f39c1f3ddf9f5f97d1acdfc'}
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def read(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and not a.st_mode&0o022 and a.st_size<=8*1024*1024,'UNSAFE '+str(p))
        b=f.read(); z=os.fstat(f.fileno())
        need((a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_size,z.st_mtime_ns,z.st_ctime_ns) and len(b)==a.st_size,'CHANGED '+str(p))
        return b
def pin(p,h): need(sha(read(p))==h,'PIN '+str(p))
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY); os.fsync(fd); os.close(fd)
def flush_tree(p):
    for d,dirs,files in os.walk(p,topdown=False):
        for n in files:
            with open(Path(d)/n,'rb') as f: os.fsync(f.fileno())
        sync(d)
def atomic(p,b,metadata=None):
    fd,t=tempfile.mkstemp(dir=p.parent,prefix='.d7-')
    try:
        with os.fdopen(fd,'wb') as f:
            if metadata:
                os.fchown(f.fileno(),metadata.st_uid,metadata.st_gid); os.fchmod(f.fileno(),stat.S_IMODE(metadata.st_mode))
            else: os.fchmod(f.fileno(),0o600)
            f.write(b); f.flush(); os.fsync(f.fileno())
        os.replace(t,p); sync(p.parent)
    finally:
        if os.path.exists(t): os.unlink(t)
def exchange(a,b):
    fn=ctypes.CDLL(None,use_errno=True).renameat2
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    if fn(-100,os.fsencode(a),-100,os.fsencode(b),2)!=0:
        err=ctypes.get_errno(); raise OSError(err,os.strerror(err))
    sync(a.parent); sync(b.parent)
def inventory(p):
    need(p.is_dir() and not p.is_symlink(),'BAD_RELEASE')
    out={}
    for q in p.rglob('*'):
        s=q.lstat()
        need(s.st_uid==0 and not s.st_mode&0o022 and not q.is_symlink(),'BAD_RELEASE_PATH '+str(q))
        if q.is_dir(): continue
        out[str(q.relative_to(p))]=sha(read(q))
    return out
def cmd(*args): return subprocess.check_output(args,text=True).strip()
def active(u): return subprocess.run(['systemctl','is-active','--quiet',u]).returncode==0
def running(): return [t for t in TIMERS if active(t)]
def pause(ts):
    subprocess.run(['systemctl','stop',*ts],check=True) if ts else None
    end=time.monotonic()+90
    while any(cmd('systemctl','show',u,'-p','ActiveState','--value')!='inactive' for u in SERVICES):
        need(time.monotonic()<end,'SERVICE_NOT_QUIESCENT'); time.sleep(1)
    for u in SERVICES: need(cmd('systemctl','show',u,'-p','Result','--value')=='success','SERVICE_FAILED '+u)
    st=json.loads(read(STATE))
    need(not any(v for k,v in st.items() if 'pending' in k.lower()),'PENDING_VERIFIER_TRANSACTION')
def resume(ts):
    if ts: subprocess.run(['systemctl','start',*ts],check=True)
    need(all(active(t) for t in ts),'TIMER_RESTORE')
def patch(raw,old,new):
    # AST targeted literal substitution, including adjacent quoted fragments.
    tree=ast.parse(raw); nodes=[n for n in ast.walk(tree) if isinstance(n,ast.Constant) and n.value==old]
    need(len(nodes)==1,'PIN_LITERAL_NOT_UNIQUE '+old)
    n=nodes[0]; lines=raw.splitlines(keepends=True)
    a=sum(map(len,lines[:n.lineno-1]))+n.col_offset
    b=sum(map(len,lines[:n.end_lineno-1]))+n.end_col_offset
    result=raw[:a]+repr(new).encode()+raw[b:]
    other=ast.parse(result); hits=[x for x in ast.walk(other) if isinstance(x,ast.Constant) and x.value==new]
    need(len(hits)==1,'NEW_PIN_LITERAL'); hits[0].value=old
    need(ast.dump(tree)==ast.dump(other),'AST_CHANGE_SCOPE')
    return result
def normalized(rows):
    need(rows and not any(r['case_id'].startswith('KB13_SYSTEM_') for r in rows),'VERIFIER_SYSTEM_ERROR')
    return {r['case_id']:{k:v for k,v in r.items() if k!='verified_at_utc'} for r in rows}
def compare(a,b,targets):
    need(a.keys()==b.keys(),'INVENTORY_CHANGED_RETRY')
    for k in a:
        if k in targets:
            need(a[k]['result']=='ERROR' and a[k]['reason']=='Trusted reference missing' and b[k]['result']=='PASS' and b[k]['hmac_result']=='PASS' and b[k]['anchor_status']=='MATCH','TARGET '+k)
        else: need(a[k]==b[k],'NON_TARGET_CHANGED '+k)
def load_coordinator():
    return runpy.run_path(str(P/'coordinator.py'),run_name='d7_coordinator')
def prod_promote(v,r):
    """Called BEFORE signer ACK. Atomic release exchange; all generations retained."""
    ns=load_coordinator()
    new,anchors,_,_=ns['state_for'](v,r)
    old,prev,_,_=ns['state_for'](v,RELEASE)
    if old==new:
        need(inventory(RELEASE)==inventory(r),'LIVE_RELEASE_MISMATCH')
        return
    need(new['sequence']==old['sequence']+1 and all(anchors.get(k)==a for k,a in prev.items()),'LIVE_CHAIN_FORK_OR_ROLLBACK')
    for q,h in inventory(RELEASE).items():
        if q!='forward-state.bundle': need(inventory(r).get(q)==h,'LIVE_PREFIX_CHANGED '+q)
    targets=set(anchors)-set(prev)
    ts=running(); need(len(ts)==2,'PRODUCTION_TIMERS_NOT_ACTIVE')
    # Recovery marker is durable; systemd ExecStopPost resumes only after verifying live release.
    atomic(DATA/'resume-timers.json',json.dumps(ts).encode())
    try:
        pause(ts)
        before=normalized(v['collect'](ROOT,RELEASE)); after=normalized(v['collect'](ROOT,r))
        compare(before,after,targets)
        backup=Path(tempfile.mkdtemp(prefix='.d7-generation-',dir=D))/'release'
        shutil.copytree(r,backup); flush_tree(backup)
        need(inventory(backup)==inventory(r),'COPY_MISMATCH')
        exchange(RELEASE,backup)
        need(inventory(RELEASE)==inventory(r),'LIVE_COMMIT_MISMATCH')
        print('PRODUCTION_COMMITTED_SEQUENCE='+str(new['sequence']),flush=True)
        print('PRODUCTION_TRUSTED_REFERENCES='+str(len(anchors)),flush=True)
    finally:
        resume(ts)
        (DATA/'resume-timers.json').unlink(missing_ok=True); sync(DATA)
def resume_interrupted():
    marker=DATA/'resume-timers.json'
    if not marker.exists(): return
    ns=load_coordinator(); v=runpy.run_path(str(RUNNER),run_name='d7_recovery')
    ns['state_for'](v,RELEASE)
    ts=json.loads(read(marker)); need(ts==TIMERS,'BAD_RESUME_MARKER')
    resume(ts); marker.unlink(); sync(DATA)
def build_coordinator():
    raw=read(STAGECODE).decode()
    substitutions={
        str(STAGERUNNER):str(P/'runner.py'),str(STAGEBASE):str(DATA/'bootstrap'),
        str(STAGEWORKER):str(P/'enrollment_worker.py'),str(STAGEIMPORTER):str(P/'signed_importer.py'),
        "POLICY=WORKER.parent/'enrollment-policy.json'":"POLICY=WORKER.parent/'enrollment-policy.json'",
        str(OLDSTAGE):str(DATA/'journal'),
        "worker.update(RELEASE=release,":"worker.update(RUNNER=RUNNER,RELEASE=release,",
        "importer.update(RELEASE=release,":"importer.update(RUNNER=RUNNER,RELEASE=release,",
        "def publish_state(release,gid):":"def publish_state(release,gid):\n    import deploy\n    deploy.prod_promote(runpy.run_path(str(RUNNER),run_name='production_promotion'),release)",
        "print('STAGING_COMMITTED_SEQUENCE='":"print('CANDIDATE_COMMITTED_SEQUENCE='"
    }
    for a,b in substitutions.items():
        need(raw.count(a)==1,'COORDINATOR_PATCH '+a); raw=raw.replace(a,b)
    # Existing transport schema remains candidate/staging protocol; production promotion precedes ACK.
    raw=raw.replace("print('PRODUCTION_MODIFIED=NO')","print('PRODUCTION_PROMOTION_GATE=ENABLED')")
    compile(raw,'coordinator.py','exec')
    return raw.encode()
def deploy():
    for p,h in {**OLD,**SRC}.items(): pin(p,h)
    need(not P.exists() and not DATA.exists(),'D7_ALREADY_EXISTS')
    global stage_lock
    stage_lock=os.open(OLDSTAGE/'cycle.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    fcntl.flock(stage_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(not list(OLDSTAGE.glob('committed-*')) and not (OLDSTAGE/'pending-forward.json').exists(),'STAGING_TRANSACTION_PENDING')
    need(not list(Path('/srv/datn-forward/inbox/fwd09g-stage-v1').glob('ready-*.json')),'STAGING_INBOX_NOT_EMPTY')
    need(all(active(t) for t in TIMERS),'TIMERS_INACTIVE')
    need(active('datn-collector-v2.timer'),'D6_NOT_ACTIVE')
    for u in (OWN_SERVICE,OWN_TIMER): need(not (Path('/etc/systemd/system')/u).exists(),'UNIT_EXISTS')
    # Validate pinned bootstrap and all existing anchors against original installation.
    ns=runpy.run_path(str(STAGECODE),run_name='d7_precheck')
    v=runpy.run_path(str(STAGERUNNER),run_name='d7_new')
    oldv=runpy.run_path(str(RUNNER),run_name='d7_old')
    oldf,_,oldl=oldv['load_components'](RELEASE)
    prior=oldf.load_chain(RELEASE/'forward',HEAD4,4,oldl.load_combined_registry(RELEASE/'registry'),oldl)
    new,anchors,_,_=ns['state_for'](v,STAGEBASE)
    pin(STAGEBASE/'forward-state.bundle',ns['BOOT'])
    need(new['sequence']==6 and new['head_sha256']==HEAD6 and len(anchors)==121 and len(prior)==119 and all(anchors.get(k)==x for k,x in prior.items()),'BOOTSTRAP_CHAIN')
    a=inventory(RELEASE); b=inventory(STAGEBASE)
    for name,h in a.items():
        if name!='forward-anchor-loader.py': need(b.get(name)==h,'HISTORICAL_RELEASE_CHANGED '+name)
    need(b['forward-anchor-loader.py']=='443a6893bb638b4501fba315aa9d432c93fd5eba1989da9bea022883615ce50b','LOADER_PIN')
    targets=set(anchors)-set(prior)
    need(targets=={'KB13_20261219T110534Z_1fa8fdec','KB13_20261219T112807Z_c93f247f'},'BOOTSTRAP_TARGETS')
    changes={RUNNER:read(STAGERUNNER)}
    changes[RUNTIME]=patch(read(RUNTIME),OLD[RUNNER],sha(changes[RUNNER]))
    changes[ROTATION]=patch(read(ROTATION),OLD[RUNTIME],sha(changes[RUNTIME]))
    changes[BEHAVIOR]=patch(read(BEHAVIOR),OLD[RUNNER],sha(changes[RUNNER]))
    changes[WORKER]=patch(read(WORKER),OLD[BEHAVIOR],sha(changes[BEHAVIOR]))
    manifest=read(MANIFEST)
    for q in (RUNTIME,ROTATION):
        old=OLD[q].encode(); need(manifest.count(old)==1,'RELEASE_MANIFEST_PIN')
        manifest=manifest.replace(old,sha(changes[q]).encode())
    changes[MANIFEST]=manifest
    for q in changes:
        if q.suffix=='.py': compile(changes[q],str(q),'exec')
    coord=build_coordinator()
    print('PRECHECK=PASS; EXISTING_ANCHORS=119; PROJECTED_ANCHORS=121; PIN_ADAPTATIONS=6',flush=True)
    with open('/dev/tty','r') as tty:
        print('Type COMMIT-D7-FORWARD-006: ',end='',file=sys.stderr,flush=True)
        need(tty.readline().strip()=='COMMIT-D7-FORWARD-006','NOT_APPROVED')
    backup=Path(tempfile.mkdtemp(prefix='.d7-migration-',dir=D))
    for q in changes: shutil.copy2(q,backup/q.name)
    candidate=backup/'release'; shutil.copytree(STAGEBASE,candidate); flush_tree(backup)
    print('ROLLBACK_DIRECTORY='+str(backup),flush=True)
    ts=running(); swapped=False; updated=[]; committed=False
    try:
        pause(ts)
        for q,h in OLD.items(): pin(q,h)
        before=normalized(oldv['collect'](ROOT,RELEASE)); after=normalized(v['collect'](ROOT,candidate))
        compare(before,after,targets)
        P.mkdir(mode=0o700); DATA.mkdir(mode=0o700)
        shutil.copytree(STAGEBASE,DATA/'bootstrap'); (DATA/'journal').mkdir(mode=0o700)
        for src,dest in [(STAGERUNNER,'runner.py'),(STAGEWORKER,'enrollment_worker.py'),(STAGEIMPORTER,'signed_importer.py'),(STAGEPOLICY,'enrollment-policy.json')]:
            atomic(P/dest,read(src))
        atomic(P/'coordinator.py',coord); atomic(P/'deploy.py',Path(__file__).read_bytes())
        pins={str(q):sha(raw) for q,raw in changes.items()}
        pins.update({str(q):sha(read(q)) for q in P.iterdir() if q.is_file()})
        atomic(DATA/'code-pins.json',json.dumps(pins,sort_keys=True).encode())
        flush_tree(P); flush_tree(DATA)
        for q,raw in changes.items():
            updated.append(q); atomic(q,raw,q.stat())
        exchange(RELEASE,candidate); swapped=True
        for q,raw in changes.items(): pin(q,sha(raw))
        subprocess.run(['sha256sum','-c','release.sha256'],cwd=V5,check=True)
        live=runpy.run_path(str(RUNNER),run_name='d7_live')
        need(normalized(live['collect'](ROOT,RELEASE))==after,'PRODUCTION_REGRESSION')
        # Durable explicit record: no rollback to sequence 4 after success.
        atomic(backup/'committed.json',json.dumps({'sequence':6,'targets':sorted(targets),'pins':{str(q):sha(raw) for q,raw in changes.items()}}).encode())
        committed=True
        print('PRODUCTION_FORWARD_SEQUENCE=6; TRUSTED_REFERENCES=121',flush=True)
    except BaseException:
        if not committed:
            if swapped: exchange(RELEASE,candidate)
            for q in reversed(updated): atomic(q,read(backup/q.name),(backup/q.name).stat())
            print('INITIAL_MIGRATION_ROLLED_BACK=YES',flush=True)
        raise
    finally: resume(ts)
    # Disable obsolete manual entrypoint without deleting the validated original.
    os.rename(STAGECODE,STAGECODE.with_name('server_stage.py.retired-d7')); sync(STAGECODE.parent)
    # Do not acknowledge/auto-sign until production dependencies have run successfully.
    subprocess.run(['systemctl','start',SERVICES[0]],check=True)
    for u in SERVICES: need(cmd('systemctl','show',u,'-p','Result','--value')=='success','POST_COMMIT_SERVICE '+u)
    unit='''[Unit]
Description=DATN forward enrollment candidate and production promotion
[Service]
Type=oneshot
User=root
UMask=0077
WorkingDirectory=/opt/datn/datn-forward-enrollment
ExecStart=/usr/bin/python3 -B /opt/datn/datn-forward-enrollment/deploy.py cycle
ExecStopPost=/usr/bin/python3 -B /opt/datn/datn-forward-enrollment/deploy.py resume
TimeoutStartSec=300
'''
    timer='''[Unit]
Description=DATN forward enrollment every 20 seconds
[Timer]
OnActiveSec=10s
OnUnitInactiveSec=20s
AccuracySec=1s
Unit=datn-forward-enrollment.service
[Install]
WantedBy=timers.target
'''
    for name,raw in ((OWN_SERVICE,unit),(OWN_TIMER,timer)):
        atomic(Path('/etc/systemd/system')/name,raw.encode())
        os.chmod(Path('/etc/systemd/system')/name,0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now',OWN_TIMER],check=True)
    print('D7_PRODUCTION_BASELINE=PASS; ENROLLMENT_TIMER=ACTIVE',flush=True)
def cycle():
    # Avoid production drift and reject any modification to installed runtime code.
    for q,h in json.loads(read(DATA/'code-pins.json')).items(): pin(Path(q),h)
    ns=load_coordinator(); ns['cycle']('cycle')
    print('D7_CYCLE_COMPLETE=YES',flush=True)
def recover_initial(backup):
    need(backup.parent==D and backup.name.startswith('.d7-migration-') and backup.is_dir() and not backup.is_symlink(),'INVALID_BACKUP')
    need(not (backup/'committed.json').exists(),'SIGNED_COMMIT_EXISTS_DO_NOT_ROLL_BACK')
    need(not active(OWN_TIMER) and not active(OWN_SERVICE),'ENROLLMENT_ACTIVE')
    for q,h in OLD.items(): pin(backup/q.name,h)
    v=runpy.run_path(str(STAGERUNNER),run_name='d7_recovery')
    ns=runpy.run_path(str(STAGECODE),run_name='d7_recovery_coordinator')
    # no new signature or ACK is possible before committed marker.
    old_release=backup/'release'
    if (RELEASE/'forward-state.bundle').exists():
        new,_,_,_=ns['state_for'](v,RELEASE)
        need(new['sequence']==6 and new['head_sha256']==HEAD6,'UNEXPECTED_LIVE_STATE')
        need(not (old_release/'forward-state.bundle').exists(),'BACKUP_NOT_004')
        need(sorted(q.name for q in (old_release/'forward').glob('*.bundle'))==sorted([HEAD4+'.bundle','1851acaa4610f56b2b4a5db96c7e8806c1b21caa3bc389dd74868a7a089a014d.bundle','3516b557eabb0eb662434a06eeda717dbb649157ba3821e412f922e9d706a544.bundle','f5e672f9857a376d9ffde0b04d52272ec504e0615943a14886963e804bc93296.bundle']),'BACKUP_CHAIN')
        for q in (old_release/'forward').glob('*.bundle'): pin(q,q.stem)
        swapped=True
    else: swapped=False
    with open('/dev/tty','r') as tty:
        print('Type RECOVER-D7-UNCOMMITTED: ',end='',file=sys.stderr,flush=True)
        need(tty.readline().strip()=='RECOVER-D7-UNCOMMITTED','NOT_APPROVED')
    pause(running())
    if swapped: exchange(RELEASE,old_release)
    for q in OLD: atomic(q,read(backup/q.name),(backup/q.name).stat())
    for q,h in OLD.items(): pin(q,h)
    resume(TIMERS)
    print('INITIAL_RECOVERY=PASS; ARTIFACTS_RETAINED=YES')
def main():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='wazuh-server','WRONG_HOST')
    os.umask(0o077)
    mode=sys.argv[1]
    if mode=='deploy': deploy()
    elif mode=='cycle': cycle()
    elif mode=='resume': resume_interrupted()
    elif mode=='recover-initial': recover_initial(Path(sys.argv[2]))
    else: raise RuntimeError('MODE')
if __name__=='__main__': main()
