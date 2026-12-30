import os
import re
import json
import stat
import hashlib
import tempfile
import subprocess
from datetime import datetime
from pathlib import Path

CERT_PIN = '967503a2559165063f34c67332c39d5e1a7a99094639cca1f447c080cc4e4d3d'
MAX_PACKAGE = 1024 * 1024
CERT_SIZE = 1073
SIG_SIZE = 384


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError('INVALID_JSON_CONSTANT')


def read_private(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_uid != 0 or stat.S_IMODE(a.st_mode) != 0o600 or a.st_nlink != 1 or not 0 < a.st_size <= maximum:
            raise ValueError('UNSAFE_PRIVATE_FILE')
        with os.fdopen(os.dup(fd), 'rb') as f:
            raw = f.read(maximum + 1)
        b = os.fstat(fd)
        c = Path(path).lstat()
        def fp(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if len(raw) != a.st_size or fp(a) != fp(b) or fp(b) != fp(c):
            raise ValueError('FILE_CHANGED_DURING_READ')
        return raw
    finally:
        os.close(fd)


def check_directory(path):
    s = Path(path).lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError('UNSAFE_REGISTRY_DIRECTORY')


def openssl(args):
    return subprocess.run(['/usr/bin/openssl', *args], capture_output=True, timeout=10, check=False)


def load_enrollment(raw, cert, sig):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PACKAGE:
        raise ValueError('PACKAGE_MISSING_OR_INVALID_SIZE')
    if type(cert) is not bytes or len(cert) != CERT_SIZE or sha(cert) != CERT_PIN:
        raise ValueError('CERTIFICATE_PIN_MISMATCH')
    if type(sig) is not bytes or len(sig) != SIG_SIZE:
        raise ValueError('SIGNATURE_MISSING_OR_INVALID_SIZE')
    with tempfile.TemporaryDirectory(prefix='datn-p16-production-verify-') as tmp:
        d = Path(tmp)
        (d/'cert.der').write_bytes(cert)
        (d/'signature.bin').write_bytes(sig)
        (d/'package.json').write_bytes(raw)
        pub = openssl(['x509','-inform','DER','-in',str(d/'cert.der'),'-pubkey','-noout'])
        if pub.returncode != 0:
            raise ValueError('CERTIFICATE_PARSE_ERROR')
        (d/'pub.pem').write_bytes(pub.stdout)
        verified = openssl(['dgst','-sha256','-verify',str(d/'pub.pem'),'-signature',str(d/'signature.bin'),str(d/'package.json')])
        if verified.returncode != 0 or verified.stdout.strip() != b'Verified OK':
            raise ValueError('SIGNATURE_INVALID')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
    keys = {'schema','scope','created_at_utc','signing_policy','historical_integrity_claim','entry_count','entries'}
    if type(obj) is not dict or set(obj) != keys or obj['schema'] != 'DATN_EVIDENCE_ENROLLMENT_V1' or obj['scope'] != 'PRODUCTION_RETROSPECTIVE_ENROLLMENT' or obj['signing_policy'] != 'MANUAL_APPROVAL_REQUIRED' or obj['historical_integrity_claim'] is not False:
        raise ValueError('PACKAGE_SCOPE_OR_SCHEMA_INVALID')
    if type(obj['entry_count']) is not int or type(obj['entries']) is not list or not 1 <= obj['entry_count'] == len(obj['entries']) <= 1000:
        raise ValueError('ENTRY_COUNT_INVALID')
    if type(obj['created_at_utc']) is not str or datetime.fromisoformat(obj['created_at_utc']).utcoffset() is None:
        raise ValueError('PACKAGE_TIMESTAMP_INVALID')
    entries = {}
    fields = {'case_id','agent_id','rule_id','alert_id','alert_timestamp','manifest_sha256','evidence_sha256','source_canonical_sha256','evidence_size','source_file','source_line','source_record_sha256','source_match','enrollment_type'}
    for e in obj['entries']:
        if type(e) is not dict or set(e) != fields:
            raise ValueError('ENTRY_SCHEMA_INVALID')
        case = e['case_id']
        if type(case) is not str or not re.fullmatch(r'KB13_[A-Za-z0-9_]{1,160}',case) or case in entries:
            raise ValueError('ENTRY_ID_INVALID_OR_DUPLICATE')
        if not ((e['agent_id']=='001' and e['rule_id']=='100103') or (e['agent_id']=='002' and e['rule_id'] in ('100201','100300'))):
            raise ValueError('ENTRY_AGENT_RULE_INVALID')
        if e['source_match'] != 'EXACT_UNIQUE' or e['enrollment_type'] != 'RETROSPECTIVE':
            raise ValueError('ENTRY_POLICY_INVALID')
        for key in ('manifest_sha256','evidence_sha256','source_canonical_sha256','source_record_sha256'):
            if type(e[key]) is not str or not re.fullmatch(r'[0-9a-f]{64}',e[key]):
                raise ValueError('ENTRY_DIGEST_INVALID')
        if type(e['alert_id']) is not str or not re.fullmatch(r'\d+\.\d+',e['alert_id']):
            raise ValueError('ALERT_ID_INVALID')
        if type(e['alert_timestamp']) is not str or datetime.fromisoformat(e['alert_timestamp']).utcoffset() is None:
            raise ValueError('ALERT_TIMESTAMP_INVALID')
        if type(e['evidence_size']) is not int or not 1 <= e['evidence_size'] <= 16777216 or type(e['source_line']) is not int or e['source_line'] <= 0:
            raise ValueError('ENTRY_SIZE_OR_LINE_INVALID')
        if type(e['source_file']) is not str or not re.fullmatch(r'(alerts\.json|\d{4}/[A-Za-z]{3}/ossec-alerts-\d{2}\.json(?:\.gz)?)',e['source_file']):
            raise ValueError('SOURCE_PATH_INVALID')
        entries[case] = e
    return entries


def merge_entries(existing, incoming):
    # Distinct batches may not re-enroll an already registered case.
    if set(existing).intersection(incoming):
        raise ValueError('CASE_ALREADY_ENROLLED')
    return {**existing, **incoming}


def decode_bundle(bundle):
    if not CERT_SIZE + SIG_SIZE < len(bundle) <= CERT_SIZE + SIG_SIZE + MAX_PACKAGE:
        raise ValueError('BUNDLE_SIZE_INVALID')
    return load_enrollment(bundle[CERT_SIZE+SIG_SIZE:], bundle[:CERT_SIZE], bundle[CERT_SIZE:CERT_SIZE+SIG_SIZE])


def load_registry(directory):
    directory = Path(directory)
    check_directory(directory)
    entries = {}
    for path in sorted(directory.iterdir()):
        if not re.fullmatch(r'[a-f0-9]{64}\.bundle',path.name):
            raise ValueError('UNEXPECTED_REGISTRY_ENTRY')
        bundle = read_private(path, MAX_PACKAGE + CERT_SIZE + SIG_SIZE)
        if sha(bundle) + '.bundle' != path.name:
            raise ValueError('REGISTRY_FILENAME_DIGEST_MISMATCH')
        entries = merge_entries(entries, decode_bundle(bundle))
    return entries


def store_bundle(directory, raw, cert, sig):
    # Caller must serialize writers. Test harness uses a new private directory.
    directory = Path(directory)
    check_directory(directory)
    incoming = load_enrollment(raw, cert, sig)
    bundle = cert + sig + raw
    dest = directory / (sha(bundle) + '.bundle')
    existing = load_registry(directory)
    if dest.exists():
        if read_private(dest, MAX_PACKAGE + CERT_SIZE + SIG_SIZE) != bundle:
            raise ValueError('REGISTRY_CONTENT_MISMATCH')
        return 'ALREADY_PRESENT', dest
    merge_entries(existing, incoming)
    fd, name = tempfile.mkstemp(prefix='.datn-pending-', dir=directory.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(bundle)
            f.flush()
            os.fsync(f.fileno())
        # Hard link creates the final filename only if it is absent.
        os.link(tmp, dest, follow_symlinks=False)
        tmp.unlink()
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if tmp.exists():
            tmp.unlink()
    return 'REGISTERED', dest

def verify_supplement_signature(raw, cert, sig):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PACKAGE:
        raise ValueError('PACKAGE_MISSING_OR_INVALID_SIZE')
    if type(cert) is not bytes or len(cert) != CERT_SIZE or sha(cert) != CERT_PIN:
        raise ValueError('CERTIFICATE_PIN_MISMATCH')
    if type(sig) is not bytes or len(sig) != SIG_SIZE:
        raise ValueError('SIGNATURE_MISSING_OR_INVALID_SIZE')
    with tempfile.TemporaryDirectory(prefix='datn-p16-production-verify-') as tmp:
        d = Path(tmp)
        (d/'cert.der').write_bytes(cert)
        (d/'signature.bin').write_bytes(sig)
        (d/'package.json').write_bytes(raw)
        pub = openssl(['x509','-inform','DER','-in',str(d/'cert.der'),'-pubkey','-noout'])
        if pub.returncode != 0:
            raise ValueError('CERTIFICATE_PARSE_ERROR')
        (d/'pub.pem').write_bytes(pub.stdout)
        verified = openssl(['dgst','-sha256','-verify',str(d/'pub.pem'),'-signature',str(d/'signature.bin'),str(d/'package.json')])
        if verified.returncode != 0 or verified.stdout.strip() != b'Verified OK':
            raise ValueError('SIGNATURE_INVALID')


BASE_BUNDLE = '375dfc720043296315a3a9c4076e43128d64b986380d5f67bde20fad5648271b'
SUPPLEMENT_PIN = '34b26493410fb0066ade05208ec8b86c29eb3ad0b21d8b2f2850255d40e8f3b3'
REPORT_PIN = '49ff17188e825f33dde464be289f50e88e250c741c3f586cf680adef15da4259'
SIG_PIN = '22b5f6079e93d780d56cbc79c9ec12911d69e7c3537dae88580fb81044ddc1a7'
HOLD = 'KB13_20261203T023546Z_c6da4967'
TAMPER = 'KB13_HT23C_TEST_20261030T070323Z'
CROSS = 'KB13_CROSS_20261124T053606Z_924d0dd9'
ARCHIVE = {'KB13_20261118T120200Z_91f0ae38','KB13_20261123T235704Z_7ed31fbe','KB13_20261124T040236Z_760b3c7c','KB13_20261128T110556Z_4efd56bb'}

def load_supplement(raw, cert, sig):
    verify_supplement_signature(raw,cert,sig)
    obj=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=invalid_constant)
    keys={'schema','scope','created_at_utc','signing_policy','historical_integrity_claim','previous_registry_bundle_sha256','reconciliation_report_sha256','prior_live_scan_error_retained','entry_count','entries','excluded'}
    if type(obj) is not dict or set(obj)!=keys or obj['schema']!='DATN_EVIDENCE_SUPPLEMENTAL_V1' or obj['scope']!='PRODUCTION_RETROSPECTIVE_SUPPLEMENTAL':
        raise ValueError('SUPPLEMENT_SCHEMA_INVALID')
    if obj['previous_registry_bundle_sha256']!=BASE_BUNDLE or obj['reconciliation_report_sha256']!=REPORT_PIN:
        raise ValueError('SUPPLEMENT_CHAIN_INVALID')
    if sha(raw)!=SUPPLEMENT_PIN or sha(sig)!=SIG_PIN:
        raise ValueError('SUPPLEMENT_NOT_APPROVED')
    if obj['signing_policy']!='MANUAL_APPROVAL_REQUIRED' or obj['historical_integrity_claim'] is not False or obj['prior_live_scan_error_retained'] is not True or datetime.fromisoformat(obj['created_at_utc']).utcoffset() is None:
        raise ValueError('SUPPLEMENT_POLICY_INVALID')
    if type(obj['entry_count']) is not int or obj['entry_count']!=5 or type(obj['entries']) is not list or len(obj['entries'])!=5:
        raise ValueError('SUPPLEMENT_COUNT_INVALID')
    if obj['excluded']!=[{'case_id':HOLD,'policy':'HOLD_ID_DISCREPANCY'},{'case_id':TAMPER,'policy':'PRESERVE_KNOWN_TAMPER_FAIL'}]:
        raise ValueError('SUPPLEMENT_EXCLUSION_INVALID')
    entries={}
    fields={'case_id','agent_id','rule_id','manifest_sha256','evidence_sha256','evidence_size','classification','proof','enrollment_type'}
    for e in obj['entries']:
        if type(e) is not dict or set(e)!=fields:
            raise ValueError('SUPPLEMENT_ENTRY_SCHEMA_INVALID')
        case=e['case_id']
        if case not in ARCHIVE|{CROSS} or case in entries or e['enrollment_type']!='RETROSPECTIVE_SUPPLEMENTAL':
            raise ValueError('SUPPLEMENT_ENTRY_ID_INVALID')
        if any(type(e[k]) is not str or not re.fullmatch('[0-9a-f]{64}',e[k]) for k in ('manifest_sha256','evidence_sha256')) or type(e['evidence_size']) is not int or not 0<e['evidence_size']<=16777216:
            raise ValueError('SUPPLEMENT_ENTRY_DIGEST_INVALID')
        proof=e['proof']
        if case in ARCHIVE:
            if e['classification']!='ARCHIVE_EXACT_WITH_ID_COLLISION' or e['agent_id']!='002' or e['rule_id'] not in ('100201','100300') or proof['alert_id_uniqueness_claim'] is not False:
                raise ValueError('ARCHIVE_POLICY_INVALID')
            if set(proof)!={'archive_exact','alerts_equivalent_except_id','alerts_id_collision','alert_id_uniqueness_claim'}:
                raise ValueError('ARCHIVE_PROOF_INVALID')
        else:
            if e['classification']!='CROSS_COMPONENTS_EXACT_SNAPSHOT' or e['agent_id']!='001' or proof['derived_correlation_independently_validated'] is not False or set(proof['components'])!={'fim','yara','clamav'}:
                raise ValueError('CROSS_POLICY_INVALID')
        entries[case]=e
    if set(entries)!=ARCHIVE|{CROSS}:
        raise ValueError('SUPPLEMENT_INVENTORY_INVALID')
    return entries

def load_combined_registry(directory):
    directory=Path(directory); check_directory(directory)
    names={p.name for p in directory.iterdir()}
    if len(names)!=2 or BASE_BUNDLE+'.bundle' not in names or any(not re.fullmatch(r'[0-9a-f]{64}\.bundle',n) for n in names):
        raise ValueError('REQUIRED_REGISTRY_BUNDLES_MISSING_OR_EXTRA')
    base=read_private(directory/(BASE_BUNDLE+'.bundle'),MAX_PACKAGE+CERT_SIZE+SIG_SIZE)
    if sha(base)!=BASE_BUNDLE: raise ValueError('BASE_BUNDLE_DIGEST_MISMATCH')
    name=(names-{BASE_BUNDLE+'.bundle'}).pop()
    supplement=read_private(directory/name,MAX_PACKAGE+CERT_SIZE+SIG_SIZE)
    if sha(supplement)+'.bundle'!=name: raise ValueError('SUPPLEMENT_BUNDLE_DIGEST_MISMATCH')
    old=decode_bundle(base)
    new=load_supplement(supplement[CERT_SIZE+SIG_SIZE:],supplement[:CERT_SIZE],supplement[CERT_SIZE:CERT_SIZE+SIG_SIZE])
    merged=merge_entries(old,new)
    if len(old)!=96 or len(new)!=5 or len(merged)!=101 or {HOLD,TAMPER}&set(merged):
        raise ValueError('COMBINED_INVENTORY_INVALID')
    return merged
