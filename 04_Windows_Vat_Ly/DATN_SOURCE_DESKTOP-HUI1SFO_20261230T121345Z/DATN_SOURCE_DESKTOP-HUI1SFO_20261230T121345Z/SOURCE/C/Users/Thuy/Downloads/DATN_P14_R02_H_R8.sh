#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, hashlib, json, os, socket, stat, tempfile, types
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

print('========== 1. SAFETY ==========')
print('MODE=P14_R02_H_R8_SIGNED_REGISTRY_STAGING')
print('UTC_NOW='+utc()); print('READ_ONLY_PRODUCTION=YES')
snap=pins(); inventory(); print(f'BASELINE_PINS={len(snap)}/{len(PINS)}')
hist=prefix(HISTORY); print('HISTORY_PREFIX='+json.dumps(hist))

print('\n========== 2. AUTHENTICATE PACKAGE AND EXISTING CHAIN ==========')
raw=snap[PKG]; cert=snap[CERT]; sig=snap[SIG]
require(len(raw)==1199 and len(cert)==1073 and len(sig)==384 and raw==snap[EXPORT],'ARTIFACT_SIZE_OR_EXPORT_MISMATCH')
fwd=module(snap[R/'forward-anchor-loader.py'],R/'forward-anchor-loader.py')
loader=module(snap[R/'combined-anchor-loader.py'],R/'combined-anchor-loader.py')
base=loader.load_combined_registry(R/'registry')
old=fwd.load_chain(R/'forward',HEAD,1,base,loader)
require(len(base)==101 and len(old)==102 and CID not in old,'EXISTING_ANCHOR_INVENTORY')
loader.verify_supplement_signature(raw,cert,sig)
print('SERVER_SIGNATURE_VERIFY=PASS')
entry=fwd.parse_batch(raw,HEAD,2,old)
require(set(entry)=={CID},'PACKAGE_TARGET_INVALID')
e=entry[CID]; rep=json.loads(snap[REPORT]); require(rep['package_sha256']==PP and rep['authenticated_existing_cases']==102 and not rep['source_conflicts'],'PREPARATION_REPORT_CONTRACT')
require(e['evidence_sha256']==PINS[E/CID/'alert.json'] and e['manifest_sha256']==PINS[E/CID/'manifest.json'] and e['evidence_size']==len(snap[E/CID/'alert.json']),'EVIDENCE_PIN_MISMATCH')
# Recheck the exact bounded source prefix and source row previously approved.
require(len(rep['source_prefix_proofs'])==1 and len(rep['source_matches'])==1,'SOURCE_PROOF_COUNT')
proof=rep['source_prefix_proofs'][0]; match=rep['source_matches'][0]
require(proof['source_file']==e['source_file']=='2026/Dec/ossec-alerts-06.json' and match['source_file']==e['source_file'] and match['source_line']==e['source_line']==2975 and match['source_record_sha256']==e['source_record_sha256'],'SOURCE_PROOF_IDENTITY')
source=Path('/var/ossec/logs/alerts')/e['source_file']
source_prefix=prefix(source,proof['prefix_bytes'])
require([source_prefix['device'],source_prefix['inode']]==proof['physical_identity'] and source_prefix['sha256']==proof['prefix_sha256'],'SOURCE_PREFIX_PIN')
with source.open('rb') as f:
    for i in range(1,e['source_line']+1):
        line=f.readline(16777217); require(bool(line) and line.endswith(b'\n') and len(line)<=16777216,'SOURCE_ROW_READ')
    require(f.tell()<=proof['prefix_bytes'],'SOURCE_ROW_OUTSIDE_APPROVED_PREFIX')
source_raw=line.rstrip(b'\r\n')
require(sha(source_raw)==e['source_record_sha256'],'SOURCE_RAW_PIN')
require(fwd.prepare_entry(CID,snap[E/CID/'manifest.json'],snap[E/CID/'alert.json'],[(e['source_file'],e['source_line'],source_raw)],old)==e,'SOURCE_REVALIDATION')
require(prefix(source,proof['prefix_bytes'])==source_prefix,'SOURCE_PREFIX_CHANGED')
print('SOURCE_PROVENANCE_REVALIDATION=PASS'); print('AUTHENTICATED_EXISTING_CASES=102')
bundle=cert+sig+raw; head2=sha(bundle)
print('SIGNED_BUNDLE_SHA256='+head2); print('SIGNED_BUNDLE_SIZE='+str(len(bundle)))

print('\n========== 3. CREATE ISOLATED STAGING RELEASE ==========')
work=Path(tempfile.mkdtemp(prefix='datn-p14-r8-forward002-',dir='/var/tmp'))
stage=work/'datn-verifier-v3'; stage.mkdir(mode=0o700)
for sub in ('registry','forward'): (stage/sub).mkdir(mode=0o700)
for n in COMP: write(stage/n,snap[R/n])
for h in BASES: write(stage/'registry'/(h+'.bundle'),snap[R/'registry'/(h+'.bundle')])
write(stage/'forward'/(HEAD+'.bundle'),snap[R/'forward'/(HEAD+'.bundle')])
write(stage/'forward'/(head2+'.bundle'),bundle)
write(work/'approved.bundle',bundle)
oldraw=snap[RUN]
a=b"FORWARD_HEAD = '"+HEAD.encode()+b"'"; b=b"FORWARD_HEAD = '"+head2.encode()+b"'"
require(oldraw.count(a)==1 and oldraw.count(b'FORWARD_COUNT = 1\n')==1,'RUNNER_PATCH_CONTRACT')
newraw=oldraw.replace(a,b,1).replace(b'FORWARD_COUNT = 1\n',b'FORWARD_COUNT = 2\n',1)
require(newraw.replace(b,a,1).replace(b'FORWARD_COUNT = 2\n',b'FORWARD_COUNT = 1\n',1)==oldraw,'RUNNER_PATCH_REVERSIBILITY')
t1=ast.parse(oldraw); t2=ast.parse(newraw)
def normalized(t):
    for n in t.body:
        if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in {'FORWARD_HEAD','FORWARD_COUNT'}: n.value=ast.Constant(value=None)
    return ast.dump(t,include_attributes=False)
require(normalized(t1)==normalized(t2),'RUNNER_AST_CHANGED_OUTSIDE_HEAD_COUNT')
newrun=work/'datn-evidence-verifier.py'; write(newrun,newraw)
print('STAGING_WORKSPACE='+str(work)); print('CANDIDATE_RUNNER_SHA256='+sha(newraw)); print('RUNNER_PATCH_ONLY_HEAD_COUNT=PASS')
newbase=loader.load_combined_registry(stage/'registry'); new=fwd.load_chain(stage/'forward',head2,2,newbase,loader)
require(newbase==base and new=={**old,**entry},'STAGED_ANCHORS_NOT_EXACT_EXTENSION')
print('AUTHENTICATED_STAGED_CASES=103'); print('PRIOR_ANCHORS_UNCHANGED=102/102')

print('\n========== 4. ISOLATED NEGATIVE REGRESSION ==========')
negative=[]
def rejects(label,func,expected):
    try: func()
    except ValueError as exc:
        ok=str(exc)==expected
        negative.append({'test':label,'pass':ok,'reason':str(exc)})
        require(ok,'UNEXPECTED_REJECTION '+label)
    else: require(False,'UNEXPECTED_ACCEPTANCE '+label)
    print('NEGATIVE='+json.dumps(negative[-1]))
rejects('TAMPERED_PACKAGE',lambda:loader.verify_supplement_signature(raw+b' ',cert,sig),'SIGNATURE_INVALID')
rejects('TAMPERED_SIGNATURE',lambda:loader.verify_supplement_signature(raw,cert,bytes([sig[0]^1])+sig[1:]),'SIGNATURE_INVALID')
rejects('WRONG_CERTIFICATE',lambda:loader.verify_supplement_signature(raw,bytes([cert[0]^1])+cert[1:],sig),'CERTIFICATE_PIN_MISMATCH')
rejects('WRONG_HEAD',lambda:fwd.load_chain(stage/'forward',HEAD,2,newbase,loader),'FORWARD_HEAD_MISMATCH')
rejects('WRONG_COUNT',lambda:fwd.load_chain(stage/'forward',head2,1,newbase,loader),'FORWARD_INVENTORY')
rejects('DUPLICATE_ENROLLMENT',lambda:fwd.parse_batch(raw,HEAD,2,new),'CASE_ALREADY_ENROLLED')
rejects('WRONG_PREVIOUS',lambda:fwd.parse_batch(raw,'0'*64,2,old),'BATCH_CHAIN')
rejects('WRONG_SEQUENCE',lambda:fwd.parse_batch(raw,HEAD,3,old),'BATCH_CHAIN')
print(f'NEGATIVE_REGRESSION={len(negative)}/8')

print('\n========== 5. READ-ONLY EVIDENCE REGRESSION ==========')
# Import only pinned runner and staged candidate. __name__ is not __main__.
# collect() performs signature/evidence verification; execute()/main() are NOT called.
old_runner=module(oldraw,RUN); new_runner=module(newraw,newrun)
old_rows=old_runner.collect(E,R); new_rows=new_runner.collect(E,stage)
def indexed(rows):
    out={}
    for row in rows:
        case=row['case_id']; require(case not in out,'DUPLICATE_VERIFIER_ROW'); out[case]=row
    return out
before=indexed(old_rows); after=indexed(new_rows)
print('BEFORE_COUNTS='+json.dumps(Counter(r['result'] for r in old_rows),sort_keys=True)); print('AFTER_COUNTS='+json.dumps(Counter(r['result'] for r in new_rows),sort_keys=True))
expected_before=set(old)|{CID,HOLD,TAMPER}
require(set(before)==expected_before and set(after)==expected_before,'UNEXPECTED_EVIDENCE_INVENTORY '+json.dumps({'before_extra':sorted(set(before)-expected_before),'after_extra':sorted(set(after)-expected_before),'before_missing':sorted(expected_before-set(before)),'after_missing':sorted(expected_before-set(after))}))
def stable_fields(r): return {k:v for k,v in r.items() if k!='verified_at_utc'}
changes=[c for c in before if c!=CID and stable_fields(before[c])!=stable_fields(after[c])]
require(not changes,'UNEXPECTED_NON_TARGET_CHANGES '+json.dumps(changes))
require(all(before[c]['result']=='PASS' and after[c]['result']=='PASS' and after[c]['anchor_status']=='MATCH' for c in old),'PRIOR_SIGNED_CASES_NOT_ALL_PASS')
require(before[HOLD]['result']==after[HOLD]['result']=='ERROR' and before[HOLD]['reason']==after[HOLD]['reason']=='Trusted reference missing','HOLD_POLICY_CHANGED')
require(before[TAMPER]['result']==after[TAMPER]['result']=='FAIL','TAMPER_POLICY_CHANGED')
t0=before[CID]; t=after[CID]
print('TARGET_BEFORE='+json.dumps(t0)); print('TARGET_AFTER='+json.dumps(t))
require(t0['result']=='ERROR' and t0['reason']=='Trusted reference missing' and t0['anchor_status']=='MISSING','TARGET_BASELINE_NOT_MISSING')
require(t['result']=='PASS' and t['anchor_status']=='MATCH' and t['reference_policy']=='SIGNED_FORWARD' and t['manifest_sha256']==t['anchor_manifest_sha256']==e['manifest_sha256'] and t['expected_sha256']==t['actual_sha256']==e['evidence_sha256'] and t['expected_size']==t['actual_size']==e['evidence_size'],'TARGET_NOT_VERIFIED')
print('PRIOR_SIGNED_CASES_PASS=102/102'); print('HOLD_AND_TAMPER_PRESERVED=True'); print('NON_TARGET_ROWS_UNCHANGED=104/104'); print('TARGET_ERROR_TO_PASS=PASS')

print('\n========== 6. FINAL INTEGRITY AND STAGING RECEIPT ==========')
require(pins()==snap,'PRODUCTION_OR_INPUT_CHANGED'); inventory()
require(prefix(HISTORY,hist['bytes'])==hist,'HISTORY_PREFIX_CHANGED')
require(prefix(source,proof['prefix_bytes'])==source_prefix,'SOURCE_PREFIX_CHANGED_FINAL')
files={str(p.relative_to(work)):sha(read(p)) for p in [newrun,work/'approved.bundle',*[stage/n for n in COMP],*[stage/'registry'/(h+'.bundle') for h in BASES],stage/'forward'/(HEAD+'.bundle'),stage/'forward'/(head2+'.bundle')]}
expected_files={'datn-evidence-verifier.py':sha(newraw),'approved.bundle':head2,**{'datn-verifier-v3/'+n:h for n,h in COMP.items()},**{'datn-verifier-v3/registry/'+h+'.bundle':h for h in BASES},'datn-verifier-v3/forward/'+HEAD+'.bundle':HEAD,'datn-verifier-v3/forward/'+head2+'.bundle':head2}
require(files==expected_files,'STAGING_FILES_CHANGED')
for name,rows in [('baseline-results.jsonl',old_rows),('candidate-results.jsonl',new_rows)]: write(work/name,(''.join(json.dumps(x,sort_keys=True,allow_nan=False)+'\n' for x in rows)).encode())
receipt={'mode':'P14_R02_H_R8_SIGNED_REGISTRY_STAGING','utc':utc(),'case_id':CID,'old_head':HEAD,'new_head':head2,'old_count':1,'new_count':2,'old_signed_cases':102,'new_signed_cases':103,'package_sha256':PP,'certificate_sha256':PINS[CERT],'signature_sha256':PINS[SIG],'candidate_runner_sha256':sha(newraw),'baseline_pins':{str(p):h for p,h in PINS.items()},'staged_files':files,'source_prefix':source_prefix,'history_prefix':hist,'baseline_results_sha256':sha(read(work/'baseline-results.jsonl')),'candidate_results_sha256':sha(read(work/'candidate-results.jsonl')),'negative_tests':negative,'target_before':t0,'target_after':t,'before_counts':dict(Counter(r['result'] for r in old_rows)),'after_counts':dict(Counter(r['result'] for r in new_rows)),'acceptance':True,'production_modified':False}
receipt_path=work/'staging-receipt.json'; write(receipt_path,(json.dumps(receipt,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
print('STAGING_RECEIPT='+str(receipt_path)); print('STAGING_RECEIPT_SHA256='+sha(read(receipt_path)))
print('NEW_FORWARD_HEAD='+head2); print('NEW_FORWARD_COUNT=2'); print('STAGING_ACCEPTANCE=True')
print('PRODUCTION_MODIFIED=NO\nPRODUCTION_REGISTRY_MODIFIED=NO\nEVIDENCE_MODIFIED=NO\nHISTORY_WRITE_BY_TEST=NO\nHISTORY_PREFIX_PRESERVED=True\nSERVICES_RESTARTED=NO\nVERIFIER_SERVICE_MANUALLY_TRIGGERED=NO\nP14_R02_H_R8_COMPLETE=True')
PY
