#!/usr/bin/env python3
"""D6 production adapter: exact source gate and durable queue."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import sys
import types
from pathlib import Path
import source_gate_d3 as g

GATE_SHA='7ed33bb9261536b9c7c2ae8f20fd80fe5a1feca1e873a8b11e6061e2f0d95ebc'
MODULE_SHA=g.PINS[g.HMAC_MODULE]
MAX_RECORD=3*g.MAX_EVENT
CASE_RE=r'KB13_\d{8}T\d{6}Z_[a-f0-9]{8}'
PROD_ROOT=Path('/var/ossec/datn-collector-v2')
PROD_KEY=Path('/etc/datn-evidence-hmac/key-k01.bin')
need=g.need

def read(p,limit=MAX_RECORD):
    return g.read_file(p,{os.geteuid()},limit)

def stable_json(obj):
    return (json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode()

def root_check(root):
    need(root==PROD_ROOT and root.exists() and not root.is_symlink(),'PRODUCTION_ROOT')
    g.private(root)
    g.safe_path(g.ROOT)
    st=g.ROOT.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'UNSAFE_EVIDENCE_ROOT')
    need(root.stat().st_dev==g.ROOT.stat().st_dev,'CROSS_FILESYSTEM_PUBLICATION')

def load_real():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='wazuh-server','WRONG_HOST')
    raw=g.read_file(g.HMAC_MODULE,{0},1048576)
    need(g.sha(raw)==MODULE_SHA,'HMAC_MODULE_PIN')
    hm=types.ModuleType('datn_hmac_d5')
    hm.__file__=str(g.HMAC_MODULE)
    exec(compile(raw,str(g.HMAC_MODULE),'exec'),hm.__dict__)
    return hm

class Collector:
    def __init__(self,root,hm):
        root_check(root)
        self.root=root
        self.hm=hm
        self.now=g.utc
        self.key=PROD_KEY
        # The pinned HMAC module alone reads/validates the production key.
        for name in ('queue','building','ready','quarantine'):
            g.private(root/name)
        self.queue=root/'queue'
        self.logs=g.LOGROOT
        self.published=g.ROOT

    def hit(self,name):
        pass

    def historical_id(self,alert):
        # V1 case IDs cannot be recreated. Both manifest and alert identity are
        # checked; a known unreadable legacy artifact is not repaired.
        for d in self.published.iterdir():
            if not d.name.startswith('KB13_'): continue
            if d.is_symlink() or not d.is_dir(): continue
            for n,k in (('manifest.json','alert_id'),('alert.json','id')):
                try:
                    obj=g.parse(g.read_file(d/n,{0},g.MAX_LINE))
                    if isinstance(obj,dict) and obj.get(k)==alert['id']: return d.name
                except (OSError,ValueError,TypeError): continue
        return None

    def lock(self):
        fd=os.open(self.root/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            s=os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'UNSAFE_LOCK')
            fcntl.flock(fd,fcntl.LOCK_EX)
            return fd
        except BaseException:
            os.close(fd); raise

    def capture(self,raw):
        need(len(raw)<=g.MAX_EVENT,'AR_SIZE_LIMIT')
        envelope=g.parse(raw)
        need(isinstance(envelope,dict),'INVALID_ENVELOPE')
        if envelope.get('command')!='add': return {'status':'IGNORED'}
        alert=envelope['parameters']['alert']; at=g.validate(alert)
        need('datn_d5_fixture' not in alert,'TEST_FIXTURE_REJECTED')
        need(len(stable_json(alert))<=g.MAX_EVENT,'EVIDENCE_SIZE_POLICY')
        identity=g.sha(alert['id'].encode())
        path=self.queue/identity
        ah=g.sha(g.canon(alert))
        if path.exists() or path.is_symlink():
            g.private(path)
            old,_=self.load_capture(path)
            if old['alert_sha256']!=ah:
                # Keep existing capture immutable. Preserve conflicting input separately.
                conflict=self.root/'quarantine'/('conflict-'+identity+'-'+g.sha(raw))
                if conflict.exists() or conflict.is_symlink():
                    need(read(conflict)==raw,'CONFLICT_RECORD_CHANGED')
                else: g.atomic(conflict,raw)
                return {'status':'REVIEW','reason':'SAME_ID_DIFFERENT_CONTENT'}
            return {'status':'CAPTURE_EXISTS','case_id':old['case_id']}
        prior=self.historical_id(alert)
        if prior:
            hold=self.root/'quarantine'/('historical-'+identity+'-'+g.sha(raw))
            if not hold.exists(): g.atomic(hold,raw)
            return {'status':'REVIEW','reason':'HISTORICAL_ID_EXISTS','case_id':prior}
        now=self.now()
        need(0<=(now-at).total_seconds()<=g.RETRY_SECONDS,'OUTSIDE_CAPTURE_WINDOW')
        rec={'schema':'DATN_COLLECTOR_D6_CAPTURE_V1','staging_only':False,'case_id':now.strftime('KB13_%Y%m%dT%H%M%SZ')+'_'+secrets.token_hex(4),
             'received_at_utc':now.isoformat(),'raw_hex':raw.hex(),'raw_sha256':g.sha(raw),'alert_sha256':ah,'alert_id':alert['id']}
        # One atomic durable capture; partial hidden temp is not executable.
        import tempfile
        temp=Path(tempfile.mkdtemp(prefix='.capture-',dir=self.queue))
        g.atomic(temp/'capture.json',g.canon(rec))
        os.rename(temp,path); g.syncdir(self.queue)
        self.hit('CAPTURE_DURABLE')
        return {'status':'CAPTURED','case_id':rec['case_id']}

    def load_capture(self,path):
        g.private(path)
        rec=g.parse(read(path/'capture.json'))
        raw=bytes.fromhex(rec['raw_hex'])
        need(rec['schema']=='DATN_COLLECTOR_D6_CAPTURE_V1' and rec['staging_only'] is False and len(raw)<=g.MAX_EVENT and g.sha(raw)==rec['raw_sha256'],'CAPTURE_HASH')
        alert=g.parse(raw)['parameters']['alert']; t=g.validate(alert)
        received=g.timestamp(rec['received_at_utc'])
        need('datn_d5_fixture' not in alert and rec['alert_id']==alert['id'] and path.name==g.sha(alert['id'].encode()) and rec['alert_sha256']==g.sha(g.canon(alert)),'CAPTURE_BINDING')
        need(re.fullmatch(CASE_RE,rec['case_id']) and rec['case_id'][5:21]==received.strftime('%Y%m%dT%H%M%SZ') and 0<=(received-t).total_seconds()<=g.RETRY_SECONDS,'CASE_TIME_BINDING')
        return rec,alert

    def status(self,path,rec,status,attempt,**extra):
        out={'schema':'DATN_COLLECTOR_D6_STATUS_V1','capture_sha256':rec['raw_sha256'],'case_id':rec['case_id'],'status':status,'attempt':attempt,'staging_only':False,**extra}
        g.atomic(path/'status.json',g.canon(out))
        return out

    def content(self,rec,alert):
        raw=stable_json(alert)
        digest=g.sha(raw)
        m={'case_id':rec['case_id'],'collected_at_utc':rec['received_at_utc'],
           'agent_id':alert['agent']['id'],'rule_id':alert['rule']['id'],'alert_id':alert['id'],
           'source':'Wazuh Active Response','evidence':{'filename':'alert.json','sha256':digest,'size_bytes':len(raw)},'hash_algorithm':'SHA-256'}
        v={'verified_at_utc':rec['received_at_utc'],'expected_sha256':digest,'actual_sha256':digest,'result':'PASS'}
        return {'alert.json':raw,'manifest.json':stable_json(m),'verification.json':stable_json(v)}

    def verify(self,directory,rec,expected):
        g.private(directory)
        need(set(p.name for p in directory.iterdir())==set(g.FILES),'CASE_FILE_INVENTORY')
        for n,raw in expected.items(): need(read(directory/n)==raw,'CASE_CONTENT_BINDING')
        result=self.hm.verify_case(directory,rec['case_id'],self.key)
        need(result.get('result')=='PASS' and result.get('hmac_status')=='MATCH' and result.get('evidence_status')=='MATCH'
             and result.get('manifest_sha256')==g.sha(expected['manifest.json'])
             and result.get('actual_sha256')==g.sha(expected['alert.json'])
             and result.get('actual_size')==len(expected['alert.json']),'HMAC_VERIFY_FAILED')
        return {n:g.sha(read(directory/n)) for n in g.FILES}

    def source(self,alert):
        return g.gate(alert,self.logs)

    def gate_result(self,path,rec,alert,attempt):
        try: r=self.source(alert)
        except (g.Reject,OSError,EOFError,ValueError) as exc:
            reason=str(exc) if isinstance(exc,g.Reject) else type(exc).__name__
            transient=reason in {'SOURCE_ARCHIVE_NOT_READY','SOURCE_ROTATION_RETRY','SOURCE_CHANGED_RETRY','SOURCE_RECORD_INCOMPLETE','SOURCE_INVENTORY_CHANGED'} or isinstance(exc,FileNotFoundError)
            return self.status(path,rec,'PENDING' if transient else 'REVIEW',attempt,reason=reason),None
        if r['status']!='EXACT':
            return self.status(path,rec,'PENDING' if r['status']=='SOURCE_NOT_FOUND' else 'REVIEW',attempt,reason=r['status'],source=r),None
        return None,r

    def process(self,path):
        rec,alert=self.load_capture(path); case=rec['case_id']
        expected=self.content(rec,alert)
        final=self.published/case; build=self.root/'building'/case; ready=self.root/'ready'/case
        sp=path/'status.json'
        old=g.parse(read(sp)) if sp.exists() or sp.is_symlink() else {}
        if old: need(old.get('capture_sha256')==rec['raw_sha256'] and old.get('case_id')==case and old.get('status') in ('PENDING','BUILDING','REVIEW','PUBLISHED'),'STATUS_BINDING')
        attempt=old.get('attempt',0)
        if final.exists() or final.is_symlink():
            need(old.get('status') in ('BUILDING','PUBLISHED') and not ready.exists() and not build.exists(),'UNEXPECTED_FINAL')
            pins=self.verify(final,rec,expected)
            if old.get('status')=='PUBLISHED':
                need(old.get('files')==pins,'PUBLISHED_PINS_CHANGED')
                return old
            # Rename occurred before status was durable; finish commit, never re-seal.
            g.syncdir(self.published); g.syncdir(self.root/'ready')
            return self.status(path,rec,'PUBLISHED',attempt,files=pins,recovered=True,source=old['source'])
        need(old.get('status')!='PUBLISHED','PUBLISHED_CASE_MISSING')
        if old.get('status')=='REVIEW': return old
        attempt+=1
        age=(self.now()-g.timestamp(rec['received_at_utc'])).total_seconds()
        if age<0 or age>g.RETRY_SECONDS or attempt>g.MAX_ATTEMPTS:
            return self.status(path,rec,'REVIEW',attempt,reason='RETRY_EXPIRED')
        blocked,source=self.gate_result(path,rec,alert,attempt)
        if blocked: return blocked
        # Capture durable gate decision before any sealing.
        self.status(path,rec,'BUILDING',attempt,source=source)
        need(not (ready.exists() and build.exists()),'TWO_UNPUBLISHED_COPIES')
        if not ready.exists():
            if build.exists() or build.is_symlink():
                # Incomplete or untrusted unpublished work is retained, not overwritten.
                # Only the immutable capture can generate a new candidate.
                g.private(build)
                try: self.verify(build,rec,expected)
                except (ValueError,OSError,RuntimeError):
                    target=self.root/'quarantine'/(case+'-'+secrets.token_hex(8))
                    os.rename(build,target); g.syncdir(target.parent); g.syncdir(build.parent)
            if not build.exists():
                g.private(build); g.syncdir(build.parent)
                for name,raw in expected.items():
                    g.atomic(build/name,raw)
                    if name=='alert.json': self.hit('ALERT_DURABLE')
                self.hit('PRESEAL')
                self.hm.seal_case(build,case,self.key)
                self.hit('SEALED')
            self.verify(build,rec,expected)
            for name in g.FILES:
                fd=os.open(build/name,os.O_RDONLY|os.O_NOFOLLOW)
                try: os.fsync(fd)
                finally: os.close(fd)
            g.syncdir(build)
            os.rename(build,ready); g.syncdir(build.parent); g.syncdir(ready.parent)
            self.hit('READY_DURABLE')
        pins=self.verify(ready,rec,expected)
        blocked,fresh=self.gate_result(path,rec,alert,attempt)
        if blocked: return blocked
        self.status(path,rec,'BUILDING',attempt,source=fresh)
        need(not final.exists() and not final.is_symlink(),'CASE_ALREADY_EXISTS')
        os.rename(ready,final)
        self.hit('RENAMED')
        g.syncdir(final.parent); g.syncdir(ready.parent)
        out=self.status(path,rec,'PUBLISHED',attempt,files=pins,recovered=False,source=fresh)
        self.hit('PUBLISHED_STATUS')
        return out

    def run(self,mode,raw=None):
        fd=self.lock()
        try:
            if mode=='capture': return self.capture(raw)
            results=[]; errors=[]
            for p in sorted(self.queue.iterdir(),key=lambda x:x.lstat().st_mtime_ns):
                if not re.fullmatch('[a-f0-9]{64}',p.name): continue
                try:
                    g.private(p)
                    status=p/'status.json'
                    if status.exists() or status.is_symlink():
                        old=g.parse(read(status))
                        if old.get('status') in ('PUBLISHED','REVIEW'): continue
                    results.append(self.process(p))
                except Exception as exc:
                    errors.append({'capture':p.name,'error':str(exc)[:200]})
                if len(results)+len(errors)>=8: break
            if errors:
                print(json.dumps({'errors':errors}),file=sys.stderr)
                raise RuntimeError('RETRY_CASE_ERRORS')
            return results
        finally: os.close(fd)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=['capture','retry'])
    a=p.parse_args()
    os.umask(0o077);root_check(PROD_ROOT)
    need(g.sha(Path(g.__file__).read_bytes())==GATE_SHA,'SOURCE_GATE_PIN')
    c=Collector(PROD_ROOT,load_real())
    print(json.dumps(c.run(a.mode,sys.stdin.buffer.readline(g.MAX_EVENT+1) if a.mode=='capture' else None),ensure_ascii=False))
if __name__=='__main__':main()
