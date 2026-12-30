#!/usr/bin/env bash
set -euo pipefail
sudo /usr/bin/python3 -I -B - <<'PY'
import ast, gzip, hashlib, json, os, re, socket, stat, tempfile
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
print('MODE=P14_R02_H_R6_PREPARE_UNSIGNED_FORWARD_002')
print('UTC_NOW='+utc())
print('READ_ONLY_PRODUCTION=YES')
snap=verify_pins()
print(f'BASELINE_PINS={len(snap)}/{len(pins)}')
inventory()
print('\n========== 2. LOADER CONTRACT (STATIC ONLY) ==========')
for name in ('forward-anchor-loader.py','combined-anchor-loader.py'):
    src=snap[R/name].decode('utf-8')
    ast.parse(src)
    print('SOURCE='+name)
    for n,line in enumerate(src.splitlines(),1): print(f'{n:04d}: {line}')

print('\n========== 3. SOURCE PROVENANCE ==========')
alert=json.loads(snap[E/CID/'alert.json'])
manifest=json.loads(snap[E/CID/'manifest.json'])
assert (str(alert['id'])==AID and str(alert['agent']['id'])=='001' and str(alert['rule']['id'])=='100103' and alert['data']['srcip']=='192.168.56.10' and datetime.fromisoformat(alert['timestamp']).astimezone(timezone.utc)==datetime.fromisoformat('2026-12-06T05:51:52.715+00:00'))
assert manifest['case_id']==CID and str(manifest['alert_id'])==AID and str(manifest['agent_id'])=='001' and str(manifest['rule_id'])=='100103' and manifest['hash_algorithm']=='SHA-256'
assert manifest['evidence']['filename']=='alert.json' and manifest['evidence']['sha256']==pins[E/CID/'alert.json'] and manifest['evidence']['size_bytes']==len(snap[E/CID/'alert.json'])
paths=[A/'alerts.json']
for p in (A/'2026/Dec/ossec-alerts-06.json',A/'2026/Dec/ossec-alerts-06.json.gz'):
    if p.exists() or p.is_symlink(): paths.append(p)
found=[]; conflicts=[]; total=0
for p in paths:
    if not p.is_file() or p.is_symlink(): abort('UNSAFE_SOURCE '+str(p))
    before=p.stat(); scanned=0
    with p.open('rb') as rawf:
        f=gzip.GzipFile(fileobj=rawf) if p.suffix=='.gz' else rawf
        try:
            while True:
                if f is rawf:
                    remaining=before.st_size-f.tell()
                    if remaining<=0: break
                    line=f.readline(remaining)
                else: line=f.readline()
                if not line: break
                if not line.endswith(b'\n'): abort('PARTIAL_SOURCE_TAIL '+str(p))
                scanned+=1; total+=1
                try: row=json.loads(line)
                except (ValueError,UnicodeError): abort('SOURCE_PARSE_ERROR '+str(p)+':'+str(scanned))
                if not isinstance(row,dict): abort('NON_OBJECT_SOURCE_ROW')
                if str(row.get('id'))!=AID: continue
                digest=sha(line.rstrip(b'\r\n'))
                item={'source_file':str(p.relative_to(A)), 'source_line':scanned, 'source_record_sha256':digest}
                if row==alert and digest==RAW: found.append(item)
                else: conflicts.append(item)
        finally:
            if f is not rawf: f.close()
    after=p.stat()
    if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino) or after.st_size<before.st_size or (p.suffix=='.gz' and (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns)): abort('SOURCE_CHANGED '+str(p))
    print(f'SCANNED={p.relative_to(A)} LINES={scanned}')
print('EXACT_MATCHES='+json.dumps(found))
print('CONFLICTS='+json.dumps(conflicts))
print(f'TOTAL_SCANNED={total}')
if len(found)!=1 or conflicts: abort('SOURCE_NOT_UNIQUE_IN_SCANNED_SCOPE')

print('\n========== 4. CANONICAL HASH COMPATIBILITY ==========')
previous=json.loads(snap[PREV])
old=previous['entries'][0]
oldbytes=read(E/old['case_id']/'alert.json')
if sha(oldbytes)!=old['evidence_sha256']: abort('OLD_EVIDENCE_PIN_MISMATCH')
oldalert=json.loads(oldbytes)
variants=[]
for ascii_only in (True,False):
    for compact in (True,False):
        kwargs={'sort_keys':True,'ensure_ascii':ascii_only,'allow_nan':False}
        if compact: kwargs['separators']=(',',':')
        def canon(o): return json.dumps(o,**kwargs).encode('utf-8')
        if sha(canon(oldalert))==old['source_canonical_sha256']:
            variants.append(sha(canon(alert)))
if not variants or len(set(variants))!=1: abort('CANONICAL_CONTRACT_UNRESOLVED')
print('CANONICAL_COMPATIBILITY=PASS')
entry={'agent_id':'001','alert_id':AID,'alert_timestamp':alert['timestamp'],'case_id':CID,'enrollment_type':'FORWARD_MANUAL','evidence_sha256':pins[E/CID/'alert.json'],'evidence_size':len(snap[E/CID/'alert.json']),'manifest_sha256':pins[E/CID/'manifest.json'],'rule_id':'100103','source_canonical_sha256':variants[0],**found[0],'source_match':'EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE'}
package={'created_at_utc':utc(),'entries':[entry],'entry_count':1,'historical_integrity_claim':False,'previous_bundle_sha256':HEAD,'schema':'DATN_EVIDENCE_FORWARD_V1','scope':'PRODUCTION_FORWARD_ENROLLMENT','sequence':2,'signing_policy':'MANUAL_APPROVAL_REQUIRED'}
if set(package)!=set(previous) or set(entry)!=set(old): abort('PACKAGE_SCHEMA_DRIFT')
if verify_pins()!=snap: abort('BASELINE_CHANGED')
inventory()
print('\n========== 5. UNSIGNED PACKAGE STAGING ==========')
work=Path(tempfile.mkdtemp(prefix='datn-p14-forward002-',dir='/var/tmp'))
raw=(json.dumps(package,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode('utf-8')
for name,data in [('forward-enrollment-002.json',raw),('preparation-report.json',(json.dumps({'utc':utc(),'package_sha256':sha(raw),'source_matches':found,'source_conflicts':conflicts,'total_scanned':total,'baseline_pins':{str(p):h for p,h in pins.items()},'signed':False},sort_keys=True,indent=2)+'\n').encode())]:
    fd=os.open(work/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
print('WORKSPACE='+str(work))
print('PACKAGE_PATH='+str(work/'forward-enrollment-002.json'))
print('PACKAGE_SHA256='+sha(raw))
print('PREPARATION_REPORT_SHA256='+sha(read(work/'preparation-report.json')))
print('PACKAGE='+raw.decode())
print('UNSIGNED_PACKAGE_PREPARED=True')
print('SIGNATURE_CREATED=NO\nREGISTRY_MODIFIED=NO\nEVIDENCE_MODIFIED=NO\nPRODUCTION_MODIFIED=NO\nVERIFIER_EXECUTED=NO\nP14_R02_H_R6_COMPLETE=True')
PY
