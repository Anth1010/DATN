import os, re, json, stat, hashlib
from pathlib import Path
from datetime import datetime

GENESIS = "0934a052c1a145937ea1fad60033b8dbaaa4223028185975c2dd2ece18542521"
HOLD = "KB13_20261203T023546Z_c6da4967"
TAMPER = "KB13_HT23C_TEST_20261030T070323Z"
MAX = 1048576

def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def pairs(p):
    d={}
    for k,v in p:
        if k in d: raise ValueError('DUPLICATE_JSON_KEY')
        d[k]=v
    return d

def invalid(v): raise ValueError('INVALID_JSON_CONSTANT')
def parse(b): return json.loads(b.decode('utf-8'),object_pairs_hook=pairs,parse_constant=invalid)
def digest(s): return type(s) is str and re.fullmatch('[a-f0-9]{64}',s) is not None

def validate_entry(e):
    fields={'case_id','agent_id','rule_id','alert_id','alert_timestamp','manifest_sha256','evidence_sha256','evidence_size','source_canonical_sha256','source_record_sha256','source_file','source_line','source_match','enrollment_type'}
    if type(e) is not dict or set(e)!=fields: raise ValueError('ENTRY_SCHEMA')
    case=e['case_id']
    if type(case) is not str or not re.fullmatch('KB13_[A-Za-z0-9_]{1,160}',case) or case in (HOLD,TAMPER): raise ValueError('ENTRY_ID')
    if case.startswith('KB13_P16_FORWARD_'): raise ValueError('TEST_CASE_FORBIDDEN')
    if not ((e['agent_id']=='001' and e['rule_id']=='100103') or (e['agent_id']=='002' and e['rule_id'] in ('100201','100300'))): raise ValueError('ENTRY_AGENT_RULE')
    if type(e['alert_id']) is not str or not re.fullmatch(r'\d+\.\d+',e['alert_id']): raise ValueError('ENTRY_ALERT_ID')
    if type(e['alert_timestamp']) is not str or datetime.fromisoformat(e['alert_timestamp']).utcoffset() is None: raise ValueError('ENTRY_TIME')
    if not all(digest(e[k]) for k in ('manifest_sha256','evidence_sha256','source_canonical_sha256','source_record_sha256')): raise ValueError('ENTRY_HASH')
    if type(e['evidence_size']) is not int or not 0<e['evidence_size']<=16777216 or type(e['source_line']) is not int or e['source_line']<1: raise ValueError('ENTRY_SIZE_LINE')
    if type(e['source_file']) is not str or not re.fullmatch(r'(alerts\.json|\d{4}/[A-Za-z]{3}/ossec-alerts-\d{2}\.json(?:\.gz)?)',e['source_file']): raise ValueError('ENTRY_SOURCE')
    if e['source_match']!='EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE' or e['enrollment_type'] not in ('FORWARD_MANUAL','FORWARD_AUTO'): raise ValueError('ENTRY_POLICY')
    return case

def parse_batch(raw, previous, sequence, existing):
    o=parse(raw)
    if type(o) is not dict or set(o)!={'schema','scope','created_at_utc','signing_policy','historical_integrity_claim','previous_bundle_sha256','sequence','entry_count','entries'}: raise ValueError('BATCH_SCHEMA')
    if o['schema']!='DATN_EVIDENCE_FORWARD_V1' or o['scope']!='PRODUCTION_FORWARD_ENROLLMENT' or o['signing_policy'] not in ('MANUAL_APPROVAL_REQUIRED','AUTOMATED_POLICY_VALIDATED') or o['historical_integrity_claim'] is not False: raise ValueError('BATCH_POLICY')
    if o['previous_bundle_sha256']!=previous or type(o['sequence']) is not int or o['sequence']!=sequence: raise ValueError('BATCH_CHAIN')
    if type(o['created_at_utc']) is not str or datetime.fromisoformat(o['created_at_utc']).utcoffset() is None: raise ValueError('BATCH_TIME')
    if type(o['entries']) is not list or type(o['entry_count']) is not int or not 1<=o['entry_count']==len(o['entries'])<=1000: raise ValueError('BATCH_COUNT')
    if sequence <= 5 and o['signing_policy'] != 'MANUAL_APPROVAL_REQUIRED':
        raise ValueError('HISTORICAL_POLICY_CHANGE')
    out={}
    for e in o['entries']:
        case=validate_entry(e)
        required_type = (
            'FORWARD_MANUAL'
            if o['signing_policy']=='MANUAL_APPROVAL_REQUIRED'
            else 'FORWARD_AUTO'
        )
        if e['enrollment_type'] != required_type:
            raise ValueError('BATCH_ENTRY_POLICY_MISMATCH')
        if case in existing or case in out: raise ValueError('CASE_ALREADY_ENROLLED')
        out[case]=e
    return out

def load_chain(directory, head, count, existing, loader):
    # Head and count are trusted release pins, never learned from disk contents.
    loader.check_directory(directory)
    if not digest(head) or type(count) is not int or not 0<=count<=1000: raise ValueError('HEAD_POLICY')
    paths=list(directory.iterdir())
    if len(paths)!=count or any(not re.fullmatch('[a-f0-9]{64}\\.bundle',p.name) for p in paths): raise ValueError('FORWARD_INVENTORY')
    by_previous={}
    for p in paths:
        b=loader.read_private(p,MAX+loader.CERT_SIZE+loader.SIG_SIZE)
        if sha(b)+'.bundle'!=p.name: raise ValueError('FORWARD_DIGEST')
        if sha(b)=='4e82eb617026fe12037bc36b1c068ff3720cd047d155599c26ae2543e99640b5': raise ValueError('TEST_BUNDLE_FORBIDDEN')
        c,s,r=b[:loader.CERT_SIZE],b[loader.CERT_SIZE:loader.CERT_SIZE+loader.SIG_SIZE],b[loader.CERT_SIZE+loader.SIG_SIZE:]
        loader.verify_supplement_signature(r,c,s)
        o=parse(r)
        prev=o.get('previous_bundle_sha256')
        if not digest(prev) or prev in by_previous: raise ValueError('FORWARD_FORK')
        by_previous[prev]=(sha(b),r)
    all_entries=dict(existing); previous=GENESIS
    for seq in range(1,count+1):
        if previous not in by_previous: raise ValueError('FORWARD_GAP')
        next_hash,raw=by_previous.pop(previous)
        all_entries.update(parse_batch(raw,previous,seq,all_entries))
        previous=next_hash
    if by_previous or previous!=head: raise ValueError('FORWARD_HEAD_MISMATCH')
    return all_entries

def prepare_entry(case_id, manifest_raw, evidence_raw, source_rows, existing):
    # Source rows must come from an explicitly bounded scan by the caller.
    # Compare complete canonical JSON; reject same composite identity with different content.
    if case_id in existing or case_id in (HOLD,TAMPER): raise ValueError('CASE_ALREADY_ENROLLED_OR_HELD')
    m,e=parse(manifest_raw),parse(evidence_raw)
    def identity(x): return (str(x.get('id','')),str(x.get('timestamp','')),str(x.get('agent',{}).get('id','')),str(x.get('rule',{}).get('id','')))
    i=identity(e)
    if m.get('case_id')!=case_id or str(m.get('alert_id'))!=i[0] or str(m.get('agent_id'))!=i[2] or str(m.get('rule_id'))!=i[3] or m.get('hash_algorithm')!='SHA-256': raise ValueError('MANIFEST_IDENTITY')
    meta=m.get('evidence',{})
    if meta.get('filename')!='alert.json' or meta.get('sha256')!=sha(evidence_raw) or type(meta.get('size_bytes')) is not int or meta['size_bytes']!=len(evidence_raw): raise ValueError('INTERNAL_INTEGRITY')
    matches=[]; ec=canonical(e)
    for path,line,raw in source_rows:
        o=parse(raw)
        if identity(o)==i:
            if canonical(o)!=ec: raise ValueError('SOURCE_COMPOSITE_CONFLICT')
            matches.append((path,line,raw))
    if len(matches)!=1: raise ValueError('SOURCE_NOT_UNIQUE')
    path,line,raw=matches[0]
    entry={'case_id':case_id,'agent_id':i[2],'rule_id':i[3],'alert_id':i[0],'alert_timestamp':i[1],'manifest_sha256':sha(manifest_raw),'evidence_sha256':sha(evidence_raw),'evidence_size':len(evidence_raw),'source_canonical_sha256':sha(ec),'source_record_sha256':sha(raw),'source_file':path,'source_line':line,'source_match':'EXACT_COMPOSITE_UNIQUE_IN_SCANNED_SCOPE','enrollment_type':'FORWARD_MANUAL'}
    validate_entry(entry)
    return entry
