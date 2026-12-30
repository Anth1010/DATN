#!/usr/bin/env python3
"""Staging-only forward enrollment coordinator. No production installation."""
import argparse, fcntl, gzip, hashlib, json, os, pwd, re, runpy, stat, tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta

RUNNER=Path('/opt/datn/datn-forward-enrollment/runner.py')
BASE=Path('/var/lib/datn-forward-enrollment/bootstrap')
WORKER=Path('/opt/datn/datn-forward-enrollment/enrollment_worker.py')
IMPORTER=Path('/opt/datn/datn-forward-enrollment/signed_importer.py')
POLICY=WORKER.parent/'enrollment-policy.json'
PINS={RUNNER:'c233b7f423c3383bf74b93f89e1c9699cd1a24f6ba3e5f98a684b08e97a5a54e',
      WORKER:'53b6f712431a0794d04a2f55b56c988c356ce26a7d405f56abeaface1fdc3034',
      IMPORTER:'89ee97465993d633b2c8827e54e1f7401fd654de6f1803953ff34851f28785dd',
      POLICY:'f6ec5ff3756e5c3048f619bb6580b85b085877cb9f39c1f3ddf9f5f97d1acdfc'}
BOOT='fd8cf2454dff95161162a0e5546b6c3c2cee233786599cea96fe3ab13f63d765'
HEAD='3412f849e8439fa5e70bce13a2cd4555c5f5a3960d815509634c1fc338395773'
ROOT=Path('/var/ossec/datn-evidence')
STAGE=Path('/var/lib/datn-forward-enrollment/journal')
OUT=Path('/srv/datn-forward/outbox/fwd09g-stage-v1')
IN=Path('/srv/datn-forward/inbox/fwd09g-stage-v1')
ALERTS=Path('/var/ossec/logs/alerts')
ACTIVATION='2026-12-19T11:25:37.604104+00:00'
RULES={'100201','100300'}

def need(ok, msg):
    if not ok: raise RuntimeError(msg)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def read(path, owner=0, limit=2*1024*1024):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid==owner and a.st_nlink==1 and not a.st_mode&0o022 and 0<a.st_size<=limit,'UNSAFE_INPUT '+str(path))
        raw=f.read(limit+1); b=os.fstat(f.fileno()); c=path.lstat()
        def fp(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(raw)==a.st_size and fp(a)==fp(b)==fp(c),'INPUT_CHANGED')
        return raw
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def atomic(path,raw,mode=0o600,gid=0):
    fd,name=tempfile.mkstemp(prefix='.fwd09g-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),0,gid)
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(name,path); syncdir(path.parent)
    finally:
        if os.path.exists(name): os.unlink(name)
def directory(p,uid,gid,mode):
    try: p.mkdir(mode=mode)
    except FileExistsError: pass
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode),'UNSAFE_DIRECTORY')
    if s.st_uid==0 and s.st_gid==0 and mode==0o700 and uid==0:
        pass
    else:
        need(s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==mode,'DIRECTORY_PERMISSIONS '+str(p))
    need(s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==mode,'DIRECTORY_PERMISSIONS '+str(p))
def jsonraw(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def pinned_code(path):
    raw=read(path)
    need(sha(raw)==PINS[path],'CODE_PIN '+str(path))
    return raw
def patched(path, patches):
    source=pinned_code(path).decode()
    for a,b in patches:
        need(source.count(a)==1,'SOURCE_PATCH_MISMATCH '+a[:60])
        source=source.replace(a,b)
    ns={'__file__':str(path),'__name__':'fwd09g_component'}
    exec(compile(source,str(path),'exec'),ns)
    return ns
def state_for(v, release):
    forward,core,loader=v['load_components'](release)
    state=v['load_signed_forward_state'](release,loader)
    base=loader.load_combined_registry(release/'registry')
    anchors=forward.load_chain(release/'forward',state['head_sha256'],state['sequence'],base,loader)
    need(len(anchors)==state['trusted_reference_count'],'ANCHOR_COUNT')
    return state,anchors,forward,loader
def validate_extension(old, new, prev_state_raw, new_state_raw, signed_forward, parse):
    need(new['sequence']==old['sequence']+1,'SEQUENCE')
    need(new['head_sha256']==sha(signed_forward),'HEAD')
    need(new['bundle_inventory']==sorted(old['bundle_inventory']+[new['head_sha256']+'.bundle']),'INVENTORY')
    batch=parse(signed_forward[1457:])
    need(batch['previous_bundle_sha256']==old['head_sha256'] and batch['sequence']==new['sequence'],'PREVIOUS_HEAD')
    need(new['trusted_reference_count']==old['trusted_reference_count']+batch['entry_count'],'COUNT')
    need(sha(prev_state_raw)!=sha(new_state_raw),'STATE_REPLAY')
def source_rows(alert_time):
    """Read daily archive scope without following symlinks or accepting a changing file."""
    months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
    files=[]
    for offset in (-1,0,1):
        day=alert_time+timedelta(days=offset)
        rel=f'{day.year}/{months[day.month-1]}/ossec-alerts-{day.day:02d}.json'
        for suffix in ('','.gz'):
            path=ALERTS/(rel+suffix)
            if path.exists() or path.is_symlink(): files.append(path)
    need(files,'SOURCE_ARCHIVE_NOT_READY')
    scanned=0
    owners={0,pwd.getpwnam('wazuh').pw_uid}
    for path in files:
        need(path.resolve(strict=True)==path.absolute(),'SOURCE_SYMLINK')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as rawfile:
            a=os.fstat(rawfile.fileno())
            need(stat.S_ISREG(a.st_mode) and a.st_uid in owners and not a.st_mode&0o002,'UNSAFE_SOURCE')
            stream=gzip.GzipFile(fileobj=rawfile,mode='rb') if path.suffix=='.gz' else rawfile
            try:
                line=0
                while True:
                    raw=stream.readline(16*1024*1024+1)
                    if not raw: break
                    line+=1; scanned+=len(raw)
                    need(len(raw)<=16*1024*1024 and scanned<=512*1024*1024,'SOURCE_SCAN_LIMIT')
                    need(raw.endswith(b'\n'),'SOURCE_RECORD_INCOMPLETE')
                    if raw.strip(): yield str(path.relative_to(ALERTS)),line,raw
                b=os.fstat(rawfile.fileno()); c=path.lstat()
                def fp(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid)
                need(fp(a)==fp(b)==fp(c),'SOURCE_CHANGED_RETRY')
            finally:
                if stream is not rawfile: stream.close()

def entry_policy(entry):
    need(entry['agent_id']=='002' and entry['rule_id'] in RULES and entry['enrollment_type']=='FORWARD_AUTO','AGENT_RULE_POLICY')
    need(type(entry['evidence_size']) is int and 0<entry['evidence_size']<=1048576,'EVIDENCE_SIZE_POLICY')
    need(re.fullmatch(r'KB13_\d{8}T\d{6}Z_[a-f0-9]{8}',entry['case_id']),'CASE_FORMAT')
    t=datetime.fromisoformat(entry['alert_timestamp']).astimezone(timezone.utc)
    case_time=datetime.strptime(entry['case_id'][5:21],'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    need(abs((case_time-t).total_seconds())<=300 and case_time>=datetime.fromisoformat(ACTIVATION),'CASE_TIME_POLICY')
    months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
    daily=f'{t.year}/{months[t.month-1]}/ossec-alerts-{t.day:02d}.json'
    need(entry['source_file'] in (daily,daily+'.gz'),'SOURCE_DAY_POLICY')

def revalidate(v,worker,release,pending):
    state,anchors,forward,loader=state_for(v,release)
    batch=forward.parse(pending)
    parsed=forward.parse_batch(pending,state['head_sha256'],state['sequence']+1,anchors)
    entries={e['case_id']:e for e in batch['entries']}
    need(set(parsed)==set(entries) and len(entries)==len(batch['entries']),'ENTRY_BINDING')
    need(batch['signing_policy']=='AUTOMATED_POLICY_VALIDATED' and batch['historical_integrity_claim'] is False and 1<=len(entries)<=20,'POLICY')
    hm=v['load_hmac_module'](); legacy=v['load_legacy_policy'](hm)
    for case,entry in entries.items():
        need(case not in legacy and case not in (forward.HOLD,forward.TAMPER),'HELD_OR_LEGACY')
        entry_policy(entry)
        d=ROOT/case; snap=worker['snapshot'](d)
        alert=forward.parse(snap['alert.json']); t=worker['timestamp'](alert['timestamp'])
        need(worker['timestamp'](ACTIVATION)<=t<=datetime.now(timezone.utc),'ACTIVATION')
        checked=hm.verify_case(d,case,v['HMAC_KEY_PATH'])
        need(checked['result']=='PASS' and checked['hmac_status']=='MATCH' and checked['evidence_status']=='MATCH' and checked['actual_sha256']==sha(snap['alert.json']) and checked['manifest_sha256']==sha(snap['manifest.json']) and checked['actual_size']==len(snap['alert.json']),'HMAC_REVALIDATION')
        fresh=forward.prepare_entry(case,snap['manifest.json'],snap['alert.json'],source_rows(t),anchors)
        fresh['enrollment_type']='FORWARD_AUTO'
        need(fresh==entry and worker['snapshot'](d)==snap,'SOURCE_OR_EVIDENCE_CHANGED')
    return entries
def current(v):
    base_state,base_anchors,_,_=state_for(v,BASE)
    base_raw=read(BASE/'forward-state.bundle')
    need(sha(base_raw)==BOOT and base_state['sequence']==6 and base_state['head_sha256']==HEAD and len(base_anchors)==121,'BOOTSTRAP')
    release=BASE; old=base_state; old_anchors=base_anchors
    dirs=sorted(STAGE.glob('committed-*'))
    for d in dirs:
        need(d.name==f'committed-{old["sequence"]+1:06d}' and not d.is_symlink(),'LOCAL_SEQUENCE_GAP')
        nxt=d/'datn-verifier-v3'; new,anchors,forward,_=state_for(v,nxt)
        validate_extension(old,new,read(release/'forward-state.bundle'),read(nxt/'forward-state.bundle'),read(nxt/'forward'/(new['head_sha256']+'.bundle')),forward.parse)
        need(all(anchors.get(k)==a for k,a in old_anchors.items()),'PRIOR_ANCHOR_CHANGED')
        release,old,old_anchors=nxt,new,anchors
    return release,old
def publish_state(release,gid):
    import deploy
    deploy.prod_promote(runpy.run_path(str(RUNNER),run_name='production_promotion'),release)
    atomic(OUT/'current-state.bundle',read(release/'forward-state.bundle'),0o640,gid)
def publish_status(state,pending,gid):
    status={'schema':'DATN_FWD09G_STAGE_STATUS_V1','sequence':state['sequence'],
            'head_sha256':state['head_sha256'],'pending_sha256':sha(pending) if pending else None,
            'staging_only':True}
    atomic(OUT/'pending-status.json',jsonraw(status),0o640,gid)
def setup():
    account=pwd.getpwnam('datn-forward')
    # Separate staging subdirectories, never existing production transport files.
    directory(STAGE,0,0,0o700)
    for p,uid,gid,mode in ((OUT,0,account.pw_gid,0o750),(IN,account.pw_uid,account.pw_gid,0o700)):
        if not p.exists():
            p.mkdir(mode=mode); os.chown(p,uid,gid); os.chmod(p,mode); syncdir(p.parent)
        directory(p,uid,gid,mode)
    return account
def cycle(mode):
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='wazuh-server','WRONG_HOST')
    os.umask(0o077)
    for p in PINS: pinned_code(p)
    account=setup()
    fd=os.open(STAGE/'cycle.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        v=runpy.run_path(str(RUNNER),run_name='fwd09g')
        release,state=current(v)
        seq=state['sequence']+1
        print('CURRENT_SEQUENCE='+str(state['sequence']))
        # Worker V1 reused with an explicit narrow allow-list matching Windows.
        worker=patched(WORKER,[
            ('entry["enrollment_type"] = "FORWARD_AUTO"','entry["enrollment_type"] = "FORWARD_AUTO"\n\n            entry_policy(entry)'),
            ])
        worker.update(RUNNER=RUNNER,RELEASE=release,WORKDIR=STAGE,source_rows=source_rows,entry_policy=entry_policy)
        # Restore the exact pinned policy bytes, never enable production.
        if not (STAGE/'enrollment-policy.json').exists(): atomic(STAGE/'enrollment-policy.json',pinned_code(POLICY))
        need(sha(read(STAGE/'enrollment-policy.json'))==PINS[POLICY],'POLICY_PIN')
        pending=STAGE/'pending-forward.json'
        # Recovery after commit but before pending cleanup.
        if pending.exists():
            raw=read(pending); batch=json.loads(raw)
            if batch['sequence']==state['sequence']:
                signed=read(release/'forward'/(state['head_sha256']+'.bundle'))
                need(signed[1457:]==raw,'STALE_PENDING_CONFLICT')
                target=STAGE/f'archived-{state["sequence"]:06d}.json'
                if target.exists(): need(read(target)==raw,'ARCHIVE_CONFLICT')
                else: atomic(target,raw)
                pending.unlink(); syncdir(STAGE)
            else: need(batch['sequence']==seq and batch['previous_bundle_sha256']==state['head_sha256'],'PENDING_CHAIN_CONFLICT')
        publish_state(release,account.pw_gid)
        if mode=='bootstrap':
            publish_status(state,None,account.pw_gid)
            print('STAGING_BOOTSTRAP_READY=YES'); return
        if not pending.exists():
            # Remove stale published pending before running worker.
            if (OUT/'pending-forward.json').exists():
                (OUT/'pending-forward.json').unlink(); syncdir(OUT)
            worker['cycle']()
        if not pending.exists():
            publish_status(state,None,account.pw_gid)
            print('NO_ELIGIBLE_CASES=YES'); return
        raw=read(pending)
        revalidate(v,worker,release,raw)
        atomic(OUT/'pending-forward.json',raw,0o640,account.pw_gid)
        publish_status(state,raw,account.pw_gid)
        ready=IN/f'ready-{seq:03d}.json'
        if not ready.exists(): print('WAITING_FOR_WINDOWS=YES'); return
        # Original importer verifies signatures, HMAC, chain and all non-target rows.
        # Revalidate sources before and after its candidate evaluation.
        importer=patched(IMPORTER,[('print("IMPORTER_RESULT=STAGING_IMPORT_PASS")','print("IMPORTER_RESULT=STAGING_IMPORT_PASS")\n    return candidate')])
        importer.update(RUNNER=RUNNER,RELEASE=release,WORKDIR=STAGE,INBOX=IN,PENDING=pending)
        candidate=importer['cycle']()
        need(candidate is not None,'IMPORTER_NO_CANDIDATE')
        newrelease=candidate/'datn-verifier-v3'
        new,_,forward,_=state_for(v,newrelease)
        validate_extension(state,new,read(release/'forward-state.bundle'),read(newrelease/'forward-state.bundle'),read(newrelease/'forward'/(new['head_sha256']+'.bundle')),forward.parse)
        revalidate(v,worker,release,raw)
        # Immutable committed generation; no production address is written.
        dest=STAGE/f'committed-{seq:06d}'
        need(not dest.exists(),'COMMITTED_GENERATION_EXISTS')
        for d,_,files in os.walk(candidate,topdown=False):
            for name in files:
                with open(Path(d)/name,'rb') as f: os.fsync(f.fileno())
            syncdir(Path(d))
        os.rename(candidate,dest); syncdir(STAGE)
        publish_state(dest/'datn-verifier-v3',account.pw_gid)
        publish_status(new,None,account.pw_gid)
        print('CANDIDATE_COMMITTED_SEQUENCE='+str(seq))
        print('WINDOWS_ACK_STATE_SHA256='+sha(read(dest/'datn-verifier-v3'/'forward-state.bundle')))
        # Leave pending intact until next cycle; recovery validates it before archive.
    finally: os.close(fd)
def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['bootstrap','cycle']); args=p.parse_args()
    cycle(args.mode)
    print('PRODUCTION_PROMOTION_GATE=ENABLED')
    print('FWD09G_SERVER_CYCLE_COMPLETE=YES')
if __name__=='__main__': main()
