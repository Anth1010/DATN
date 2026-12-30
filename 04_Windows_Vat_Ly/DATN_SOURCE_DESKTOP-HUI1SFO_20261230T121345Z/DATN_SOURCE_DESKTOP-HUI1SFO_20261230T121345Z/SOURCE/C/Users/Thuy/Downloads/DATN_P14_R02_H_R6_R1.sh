#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, gzip, hashlib, json, os, re, socket, stat, tempfile, types
from pathlib import Path
from datetime import datetime, timezone

if socket.gethostname().split('.')[0] != 'wazuh-server' or os.geteuid() != 0:
    raise SystemExit('ABORT=WRONG_HOST_OR_UID')
R = Path('/opt/datn/datn-verifier-v3')
RUN = R.parent / 'datn-evidence-verifier.py'
A = Path('/var/ossec/logs/alerts')
E = Path('/var/ossec/datn-evidence')
CID = 'KB13_WINSSH_1796536312_22236225'
AID = '1796536312.22236225'
HEAD = '1851acaa4610f56b2b4a5db96c7e8806c1b21caa3bc389dd74868a7a089a014d'
RAW = '9be9e7b551f903ee3031e148592fa06c4eb6de36fc8acef984d97deb40811352'
PREV = Path('/var/tmp/datn-p16-s07c-c1-hehqnpwh/forward-enrollment-001.json')
BASES = ['0934a052c1a145937ea1fad60033b8dbaaa4223028185975c2dd2ece18542521','375dfc720043296315a3a9c4076e43128d64b986380d5f67bde20fad5648271b']
pins = {
    RUN: '70157f65f9743ccbc3024093e6d749f1a1976244a94da5d9c6039bf8a5976189',
    R/'forward-anchor-loader.py': '9c0ead885d7eda4a25bb9950a5f1431ea1fb1a9fd0b9cbf29ee4d77be8d7a869',
    R/'verifier-core.py': '6737301dacb1acd316fd318df57fb5225ddbcac6b1aaa681fc91adc1b247a9a9',
    R/'combined-anchor-loader.py': 'ef412d27ff045aaec3bd70b81b2c136f2ca964f0a336a8277fa2129432b37884',
    R/'forward'/f'{HEAD}.bundle': HEAD,
    **{R/'registry'/f'{h}.bundle': h for h in BASES},
    PREV: '484cb54713cb0905bc0d5ec31230a9cecc4a3a7e1ed20db7e96755fa8fcb2d18',
    E/CID/'alert.json': '2387c69e7596d77c5408bf2f815b6473d3a92b23ab9ffad51a2b81460c303340',
    E/CID/'manifest.json': '411ec5dab84de76864a7eb78b937765a422fa23b525eaf2fef113d238a449ec8',
}
def sha(b): return hashlib.sha256(b).hexdigest()
def utc(): return datetime.now(timezone.utc).isoformat()
def abort(s): raise SystemExit('ABORT='+s)
def read(p):
    if not p.is_file() or p.is_symlink(): abort('UNSAFE_FILE '+str(p))
    return p.read_bytes()
def verify_pins():
    out = {}
    for p,h in pins.items():
        b = read(p)
        if sha(b) != h: abort('PIN_MISMATCH '+str(p))
        out[p] = b
    return out
def inventory():
    for d, expected in [(R/'registry',set(BASES)),(R/'forward',{HEAD})]:
        s=d.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or stat.S_IMODE(s.st_mode)!=0o700: abort('UNSAFE_REGISTRY_DIRECTORY '+str(d))
        actual={p.name for p in d.iterdir()}
        if actual != {h+'.bundle' for h in expected}: abort('REGISTRY_INVENTORY_CHANGED '+str(d))
        for p in d.iterdir():
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600: abort('UNSAFE_BUNDLE '+str(p))
    print('REGISTRY_INVENTORY=2_BASE_BUNDLES_PLUS_1_FORWARD')

print('========== 1. SAFETY ==========')
print('MODE=P14_R02_H_R6_R1_PHYSICAL_SOURCE_RECONCILIATION')
print('UTC_NOW='+utc())
print('READ_ONLY_PRODUCTION=YES')
snap=verify_pins()
print(f'BASELINE_PINS={len(snap)}/{len(pins)}')
inventory()
print('\n========== 2. AUTHENTICATED REGISTRY (READ ONLY) ==========')
# These exact pinned loader sources were reviewed in R6. They verify signatures
# using temporary files, but do not write to production registry/history.
modules={}
for name in ('forward-anchor-loader.py','combined-anchor-loader.py'):
    path=R/name
    m=types.ModuleType(name.replace('.py',''))
    m.__file__=str(path)
    exec(compile(snap[path],str(path),'exec'),m.__dict__)
    modules[name]=m
forward=modules['forward-anchor-loader.py']; loader=modules['combined-anchor-loader.py']
base=loader.load_combined_registry(R/'registry')
anchors=forward.load_chain(R/'forward',HEAD,1,base,loader)
if len(base)!=101 or len(anchors)!=102 or CID in anchors: abort('ANCHOR_INVENTORY_OR_TARGET_CHANGED')
print('AUTHENTICATED_BASE_CASES=101')
print('AUTHENTICATED_TOTAL_CASES=102')
print('TARGET_ALREADY_ENROLLED=False')
previous=forward.parse(snap[PREV]); old=previous['entries'][0]
if anchors.get(old['case_id'])!=old: abort('PREVIOUS_ANCHOR_MISMATCH')
oldbytes=read(E/old['case_id']/'alert.json')
if sha(oldbytes)!=old['evidence_sha256'] or sha(forward.canonical(forward.parse(oldbytes)))!=old['source_canonical_sha256']: abort('PREVIOUS_CANONICAL_MISMATCH')
print('CANONICAL_COMPATIBILITY=PASS')

print('\n========== 3. PHYSICAL SOURCE INVENTORY ==========')
alert=forward.parse(snap[E/CID/'alert.json'])
manifest=forward.parse(snap[E/CID/'manifest.json'])
if not (str(alert['id'])==AID and str(alert['agent']['id'])=='001' and str(alert['rule']['id'])=='100103' and alert['data']['srcip']=='192.168.56.10' and datetime.fromisoformat(alert['timestamp']).astimezone(timezone.utc)==datetime.fromisoformat('2026-12-06T05:51:52.715+00:00')): abort('ALERT_IDENTITY_MISMATCH')
paths=[A/'alerts.json']
for p in (A/'2026/Dec/ossec-alerts-06.json',A/'2026/Dec/ossec-alerts-06.json.gz'):
    if p.exists() or p.is_symlink(): paths.append(p)
groups={}; initial={}
for p in paths:
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode): abort('UNSAFE_SOURCE '+str(p))
    key=(st.st_dev,st.st_ino)
    initial[p]=st
    groups.setdefault(key,[]).append(p)
    print('SOURCE_STAT='+json.dumps({'path':str(p.relative_to(A)),'device':st.st_dev,'inode':st.st_ino,'links':st.st_nlink,'size':st.st_size}))
print(f'PATH_COUNT={len(paths)} PHYSICAL_FILE_COUNT={len(groups)}')
found=[]; conflicts=[]; total=0; alias_groups=[]; scan_proofs=[]; source_rows=[]

def prefix_digest(file,size):
    file.seek(0); remaining=size; h=hashlib.sha256()
    while remaining:
        chunk=file.read(min(1048576,remaining))
        if not chunk: abort('PREFIX_SHORT_READ')
        h.update(chunk); remaining-=len(chunk)
    return h.hexdigest()

for key,aliases in groups.items():
    # Prefer the dated path, not the mutable alerts.json alias.
    p=sorted(aliases,key=lambda p:(p.name=='alerts.json',str(p)))[0]
    if len({x.suffix=='.gz' for x in aliases})!=1: abort('INCONSISTENT_ALIAS_FORMAT')
    alias_groups.append({'device':key[0],'inode':key[1],'canonical_path':str(p.relative_to(A)),'paths':[str(x.relative_to(A)) for x in aliases]})
    print('PHYSICAL_GROUP='+json.dumps(alias_groups[-1]))
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as rawf:
        before=os.fstat(rawf.fileno())
        if (before.st_dev,before.st_ino)!=key or not stat.S_ISREG(before.st_mode): abort('SOURCE_REPLACED')
        limit=before.st_size
        if not 0<limit<=536870912: abort('SOURCE_SIZE_OUTSIDE_BOUND')
        initial_digest=prefix_digest(rawf,limit); rawf.seek(0)
        f=gzip.GzipFile(fileobj=rawf) if p.suffix=='.gz' else rawf
        scanned=0; expanded=0
        try:
            while True:
                if f is rawf:
                    remaining=limit-f.tell()
                    if remaining<=0: break
                    line=f.readline(min(remaining,16777217))
                else: line=f.readline(16777217)
                if not line: break
                if len(line)>16777216 or not line.endswith(b'\n'): abort('PARTIAL_OR_OVERSIZE_SOURCE_ROW '+str(p))
                expanded+=len(line)
                if expanded>1073741824: abort('SOURCE_EXPANSION_LIMIT')
                scanned+=1; total+=1
                row=forward.parse(line)
                if type(row) is not dict: abort('NON_OBJECT_SOURCE_ROW')
                if str(row.get('id'))!=AID: continue
                raw=line.rstrip(b'\r\n'); digest=sha(raw)
                item={'source_file':str(p.relative_to(A)),'source_line':scanned,'source_record_sha256':digest}
                if row==alert and digest==RAW:
                    found.append(item); source_rows.append((item['source_file'],scanned,raw))
                else: conflicts.append(item)
            if f is rawf and f.tell()!=limit: abort('INCOMPLETE_SOURCE_SCAN')
        finally:
            if f is not rawf: f.close()
        if prefix_digest(rawf,limit)!=initial_digest: abort('SOURCE_PREFIX_CHANGED')
        after=os.fstat(rawf.fileno())
        if (after.st_dev,after.st_ino)!=key or after.st_size<limit or (p.suffix=='.gz' and (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns)): abort('SOURCE_CHANGED')
        for alias in aliases:
            st=alias.lstat()
            if (st.st_dev,st.st_ino)!=key or not stat.S_ISREG(st.st_mode) or st.st_size<limit: abort('ALIAS_CHANGED '+str(alias))
        scan_proofs.append({'source_file':str(p.relative_to(A)),'prefix_bytes':limit,'prefix_sha256':initial_digest,'lines':scanned,'physical_identity':list(key)})
    print(f'SCANNED={p.relative_to(A)} LINES={scanned} PREFIX_SHA256={initial_digest}')
# Abort if log rotation changed the path inventory during the scan.
now=[A/'alerts.json']+[p for p in (A/'2026/Dec/ossec-alerts-06.json',A/'2026/Dec/ossec-alerts-06.json.gz') if p.exists() or p.is_symlink()]
if now!=paths: abort('SOURCE_PATH_INVENTORY_CHANGED')
for p,st in initial.items():
    current=p.lstat()
    if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino): abort('SOURCE_ALIAS_ROTATED')
print('EXACT_PHYSICAL_MATCHES='+json.dumps(found))
print('CONFLICTS='+json.dumps(conflicts))
print(f'TOTAL_PHYSICAL_ROWS_SCANNED={total}')
if len(found)!=1 or conflicts: abort('SOURCE_NOT_UNIQUE_AFTER_PHYSICAL_DEDUP')
print('SOURCE_PHYSICAL_UNIQUENESS=PASS')

print('\n========== 4. VALIDATE UNSIGNED PACKAGE ==========' )
entry=forward.prepare_entry(CID,snap[E/CID/'manifest.json'],snap[E/CID/'alert.json'],source_rows,anchors)
if entry['source_record_sha256']!=RAW: abort('SOURCE_RAW_PIN_MISMATCH')
package={'created_at_utc':utc(),'entries':[entry],'entry_count':1,'historical_integrity_claim':False,'previous_bundle_sha256':HEAD,'schema':'DATN_EVIDENCE_FORWARD_V1','scope':'PRODUCTION_FORWARD_ENROLLMENT','sequence':2,'signing_policy':'MANUAL_APPROVAL_REQUIRED'}
raw=(json.dumps(package,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode('utf-8')
if forward.parse_batch(raw,HEAD,2,anchors)!={CID:entry}: abort('PACKAGE_LOADER_VALIDATION_FAILED')
print('PACKAGE_LOADER_VALIDATION=PASS')
if verify_pins()!=snap: abort('BASELINE_CHANGED')
inventory()
print('\n========== 5. UNSIGNED PACKAGE STAGING ==========')
work=Path(tempfile.mkdtemp(prefix='datn-p14-forward002-',dir='/var/tmp'))
raw=(json.dumps(package,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode('utf-8')
for name,data in [('forward-enrollment-002.json',raw),('preparation-report.json',(json.dumps({'utc':utc(),'package_sha256':sha(raw),'source_matches':found,'source_conflicts':conflicts,'total_scanned':total,'physical_alias_groups':alias_groups,'source_prefix_proofs':scan_proofs,'authenticated_existing_cases':len(anchors),'baseline_pins':{str(p):h for p,h in pins.items()},'signed':False},sort_keys=True,indent=2)+'\n').encode())]:
    fd=os.open(work/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
print('WORKSPACE='+str(work))
print('PACKAGE_PATH='+str(work/'forward-enrollment-002.json'))
print('PACKAGE_SHA256='+sha(raw))
print('PREPARATION_REPORT_SHA256='+sha(read(work/'preparation-report.json')))
print('PACKAGE='+raw.decode())
if verify_pins()!=snap: abort('FINAL_BASELINE_CHANGED')
inventory()
print('UNSIGNED_PACKAGE_PREPARED=True')
print('SIGNATURE_CREATED=NO\nREGISTRY_MODIFIED=NO\nEVIDENCE_MODIFIED=NO\nPRODUCTION_MODIFIED=NO\nVERIFIER_RUNNER_EXECUTED=NO\nP14_R02_H_R6_R1_COMPLETE=True')
PY
