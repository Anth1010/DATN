import os
import re
import sys
import ssl
import stat
import json
import fcntl
import hashlib
import runpy
import tempfile
import io
import contextlib

from pathlib import Path
from datetime import datetime, timezone, timedelta

os.umask(0o077)

EVIDENCE_ROOT = Path("/var/ossec/datn-evidence")
ALERT_LOG = Path("/var/ossec/logs/alerts/alerts.json")
STATE_ROOT = Path("/var/lib/datn-syn-ai-incident")

ADAPTER = Path(
    "/opt/datn/windows-malware/"
    "datn_windows_ai_gemini_adapter_v4_retry.py"
)

ADAPTER_HASH = (
    "ea2007d41df4c7b17296cadb15c23afc8"
    "00c88549020a64ec4f37f8de1fa2be5"
)

MAILER = Path(
    "/opt/datn/ai-health/datn_ai_health_mailer_v4.py"
)

MAILER_HASH = (
    "0d78582c4aa113d7bb59998f146d9070"
    "a3f623bc131758f5620f8adf778e7e40"
)

KEY = Path("/root/.config/datn-ai/gemini.key")
MODEL = "gemini-3.5-flash-lite"

MIN_INTERVAL = 60
MAX_DAILY = 20
MAX_CASE_AGE = 3600

CASE_PATTERN = re.compile(
    r"KB13_\d{8}T\d{6}Z_[a-f0-9]{8}"
)

ALERT_PATTERN = re.compile(r"\d+\.\d+")

class Reject(Exception):
    pass

def require(ok, reason):
    if not ok:
        raise Reject(reason)

def utc():
    return datetime.now(timezone.utc)

def parse_time(value):
    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )
    require(dt.tzinfo is not None, "INVALID_TIME")
    return dt.astimezone(timezone.utc)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(obj):
    return (
        json.dumps(
            obj,
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
            allow_nan=False
        ) + "\n"
    ).encode("utf-8")

def read(path, limit=4194304):

    require(
        path.is_file()
        and path.resolve() == path,
        "UNSAFE_OR_MISSING_FILE"
    )

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW
    )

    with os.fdopen(fd, "rb") as f:

        before = os.fstat(f.fileno())

        require(
            stat.S_ISREG(before.st_mode)
            and before.st_size <= limit,
            "INVALID_FILE_TYPE_OR_SIZE"
        )

        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())

    require(
        len(raw) == before.st_size
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_ctime_ns == after.st_ctime_ns,
        "UNSTABLE_FILE"
    )

    return raw

def load(path):
    return json.loads(read(path))

def save(path, obj):

    require(
        path.parent.is_dir()
        and path.parent.resolve() == path.parent,
        "UNSAFE_OUTPUT_DIRECTORY"
    )

    raw = encoded(obj)

    fd, name = tempfile.mkstemp(
        prefix=".datn-write-",
        dir=path.parent
    )

    try:

        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())

        os.replace(name, path)

        dfd = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY
        )

        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

        require(
            sha(read(path)) == sha(raw),
            "OUTPUT_VERIFICATION_FAILED"
        )

    finally:

        if os.path.exists(name):
            os.unlink(name)

    return sha(raw)

def verified_module(path, expected):

    require(
        sha(read(path)) == expected,
        "DEPENDENCY_HASH_MISMATCH"
    )

    return runpy.run_path(
        str(path),
        run_name="_datn_incident_dependency"
    )

def _p18_age_prior_verify(directory, cutoff, now):
    require(directory.is_dir() and directory.resolve() == directory and CASE_PATTERN.fullmatch(directory.name), 'INVALID_CASE_DIRECTORY')
    mp = directory / 'manifest.json'
    ep = directory / 'alert.json'
    vp = directory / 'verification.json'
    mr = read(mp)
    manifest = json.loads(mr)
    require(str(manifest.get('rule_id')) == '100201' and str(manifest.get('agent_id')) == '002', 'OUT_OF_SCOPE')
    require(manifest['case_id'] == directory.name, 'CASE_ID_MISMATCH')
    alert_id = str(manifest['alert_id'])
    require(ALERT_PATTERN.fullmatch(alert_id), 'INVALID_ALERT_ID')
    collected = parse_time(manifest['collected_at_utc'])
    require(cutoff <= collected <= now, 'OUTSIDE_ACTIVATION_WINDOW')
    require(_p18_age_allowed(directory, collected, now), 'CASE_EXPIRED')
    meta = manifest['evidence']
    require(meta['filename'] == 'alert.json', 'UNEXPECTED_EVIDENCE_FILE')
    er = read(ep)
    digest = sha(er)
    require(digest == meta['sha256'] and len(er) == meta['size_bytes'], 'EVIDENCE_HASH_MISMATCH')
    vr = read(vp)
    verification = json.loads(vr)
    require(verification['result'] == 'PASS' and verification['expected_sha256'] == digest and (verification['actual_sha256'] == digest), 'VERIFICATION_NOT_PASS')
    verified = parse_time(verification['verified_at_utc'])
    require(collected <= verified <= now, 'INVALID_VERIFICATION_TIME')
    event = json.loads(er)
    require(str(event['id']) == alert_id and str(event['agent']['id']) == '002' and (str(event['rule']['id']) == '100201') and (int(event['rule']['level']) == 10) and (str(event['data']['alert']['signature_id']) == '1000002'), 'EVIDENCE_IDENTITY_MISMATCH')
    require(cutoff <= parse_time(event['timestamp']) <= collected, 'SOURCE_EVENT_TIME_MISMATCH')
    for path, previous in ((mp, mr), (ep, er), (vp, vr)):
        require(read(path) == previous, 'CASE_CHANGED_DURING_VERIFICATION')
    return ({'case_id': directory.name, 'alert_id': alert_id, 'agent_id': '002', 'rule_id': '100201', 'alert_level': 10, 'suricata_sid': '1000002', 'classification': 'TCP SYN scan', 'collected_at_utc': collected.isoformat(), 'verified_at_utc': verified.isoformat(), 'evidence_sha256': digest, 'evidence_manifest_sha256': sha(mr), 'verification_sha256': sha(vr), 'evidence_integrity_verified': True}, event)


def canonical_without_id(obj):

    return json.dumps(
        {
            k: v for k, v in obj.items()
            if k != "id"
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode("utf-8")


def _p18_legacy_source_identity(log, event):

    require(
        log.is_file()
        and log.resolve() == log,
        "SOURCE_LOG_UNAVAILABLE"
    )

    evidence_id = str(event["id"])

    expected_content = canonical_without_id(event)

    matches = []
    evidence_id_rows = []
    id_counts = {}

    fd = os.open(
        log,
        os.O_RDONLY | os.O_NOFOLLOW
    )

    with os.fdopen(fd, "rb") as f:

        before = os.fstat(f.fileno())

        require(
            stat.S_ISREG(before.st_mode)
            and before.st_size <= 268435456,
            "SOURCE_LOG_SIZE_OR_TYPE_LIMIT"
        )

        snapshot = before.st_size

        while f.tell() < snapshot:

            remaining = snapshot - f.tell()

            raw = f.readline(
                min(remaining, 4194305)
            )

            if not raw:
                break

            require(
                len(raw) <= 4194304,
                "SOURCE_LINE_TOO_LARGE"
            )

            if not raw.endswith(b"\n"):

                require(
                    f.tell() == snapshot,
                    "SOURCE_LINE_INCOMPLETE"
                )

                break

            line = raw.rstrip(b"\r\n")

            try:
                obj = json.loads(line)
            except (ValueError, UnicodeError):
                raise Reject("SOURCE_INVALID_JSON")

            if not isinstance(obj, dict):
                continue

            alert_id = str(obj.get("id"))

            id_counts[alert_id] = (
                id_counts.get(alert_id, 0) + 1
            )

            if alert_id == evidence_id:

                evidence_id_rows.append(
                    (obj, sha(line))
                )

            if (
                str(obj.get("rule", {}).get("id"))
                != "100201"
                or str(obj.get("agent", {}).get("id"))
                != "002"
            ):
                continue

            if (
                canonical_without_id(obj)
                == expected_content
            ):

                matches.append(
                    (obj, sha(line))
                )

        after = os.fstat(f.fileno())

        current = log.stat()

        require(
            after.st_size >= snapshot
            and current.st_dev == before.st_dev
            and current.st_ino == before.st_ino,
            "SOURCE_LOG_ROTATED_OR_TRUNCATED"
        )

    if not matches and evidence_id_rows:
        raise Reject("SOURCE_CONTENT_MISMATCH")

    require(
        len(matches) == 1,
        "SOURCE_NOT_UNIQUELY_IDENTIFIED"
    )

    source, source_hash = matches[0]

    source_id = str(source["id"])

    require(
        ALERT_PATTERN.fullmatch(source_id)
        and id_counts.get(source_id) == 1,
        "SOURCE_ALERT_ID_NOT_UNIQUE"
    )

    require(
        len(evidence_id_rows) == 1,
        "EVIDENCE_ALERT_ID_NOT_UNIQUE"
    )

    conflict, conflict_hash = evidence_id_rows[0]

    conflict_rule = str(
        conflict.get("rule", {}).get("id")
    )

    if source_id == evidence_id:

        require(
            source == event,
            "SOURCE_CONTENT_MISMATCH"
        )

        mode = "EXACT_ID_AND_CONTENT"

    else:

        require(
            conflict.get("timestamp")
            == event.get("timestamp")
            and str(
                conflict.get("agent", {}).get("id")
            ) == "002"
            and conflict_rule.isdigit()
            and conflict_rule != "100201",
            "SOURCE_ID_COLLISION_REVIEW"
        )

        mode = "UNIQUE_CONTENT_ID_RECONCILED"

    return {
        "source_alert_id": source_id,
        "evidence_alert_id": evidence_id,
        "source_line_sha256": source_hash,
        "source_identity_mode": mode,
        "content_without_id_sha256":
            sha(expected_content),
        "evidence_id_source_line_sha256":
            conflict_hash,
        "evidence_id_source_rule_id":
            conflict_rule
    }


def _p18_exact_evidence_source(path, event):
    # Stage-only explicit source, not inferred from an untrusted event or alert ID.
    # Read a closed, regular file twice; reject ambiguity and changing bytes.
    path = type(path)(path)
    require(path.is_absolute() and path.resolve() == path and path.is_file(), 'P18_UNSAFE_EVIDENCE_SOURCE')
    def scan():
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        hits = []
        digest = hashlib.sha256()
        with os.fdopen(fd, 'rb') as f:
            a = os.fstat(f.fileno())
            require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_size <= 268435456, 'P18_UNSAFE_EVIDENCE_SOURCE')
            count = 0
            while True:
                raw = f.readline(4194305)
                if not raw:
                    break
                count += len(raw)
                require(len(raw) <= 4194304 and raw.endswith(b'\n'), 'P18_INVALID_SOURCE_LINE')
                digest.update(raw)
                line = raw.rstrip(b'\r\n')
                def unique(pairs):
                    result = {}
                    for k, v in pairs:
                        require(k not in result, 'P18_DUPLICATE_JSON_KEY')
                        result[k] = v
                    return result
                try:
                    obj = json.loads(line, object_pairs_hook=unique)
                except (ValueError, UnicodeError):
                    raise Reject('P18_INVALID_SOURCE_JSON')
                if not isinstance(obj, dict) or str(obj.get('id')) != str(event['id']):
                    continue
                if obj == event:
                    hits.append(sha(line))
                elif (obj.get('agent') or {}).get('id') == (event.get('agent') or {}).get('id') and str((obj.get('rule') or {}).get('id')) == str((event.get('rule') or {}).get('id')) and obj.get('timestamp') == event.get('timestamp'):
                    raise Reject('P18_CONFLICTING_COMPOSITE_IDENTITY')
            b = os.fstat(f.fileno())
        c = path.lstat()
        fingerprint = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(fingerprint(a) == fingerprint(b) == fingerprint(c) and count == a.st_size, 'P18_SOURCE_CHANGED')
        require(len(hits) == 1, 'P18_EXACT_EVIDENCE_SOURCE_NOT_UNIQUE')
        return hits[0], digest.hexdigest(), fingerprint(a)
    a = scan(); b = scan()
    require(a == b, 'P18_SOURCE_CHANGED_BETWEEN_READS')
    return a[0]


P18_CLOSED_ARCHIVE_ROOT = '/var/ossec/logs/archives'
def _p18_closed_archive_digest(log, event):
    import gzip as _gzip
    from pathlib import Path as _Path
    from datetime import datetime as _DateTime, timezone as _TZ
    try:
        ts = _DateTime.fromisoformat(event['timestamp'])
        require(ts.tzinfo is not None, 'P18_SOURCE_TIMESTAMP_NO_ZONE')
        day = ts.astimezone(_TZ.utc).date()
    except (KeyError, ValueError, TypeError, OverflowError):
        raise Reject('P18_INVALID_SOURCE_TIMESTAMP')
    require(day < _DateTime.now(_TZ.utc).date(), 'P18_ARCHIVE_DAY_NOT_CLOSED')
    months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
    path = _Path(P18_CLOSED_ARCHIVE_ROOT)/str(day.year)/months[day.month-1]/('ossec-archive-%02d.json.gz'%day.day)
    require(path.is_absolute() and path.resolve()==path and path.is_file(), 'P18_CLOSED_ARCHIVE_UNAVAILABLE_OR_UNSAFE')
    require(not any(p.is_symlink() for p in [path,*path.parents]), 'P18_UNSAFE_ARCHIVE_SYMLINK')
    expected = json.dumps(event,sort_keys=True,ensure_ascii=False,separators=(',', ':'),allow_nan=False)
    def fingerprint(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    def identity(o):
        a=o.get('agent');r=o.get('rule')
        return (str(o.get('id')),str(a.get('id')) if isinstance(a,dict) else None,str(r.get('id')) if isinstance(r,dict) else None,o.get('timestamp'))
    def unique(pairs):
        result={}
        for k,v in pairs:
            require(k not in result,'P18_DUPLICATE_ARCHIVE_JSON_KEY')
            result[k]=v
        return result
    def scan():
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        hits=[]; stream=hashlib.sha256(); total=0; rows=0
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno())
            require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=512*1024*1024,'P18_UNSAFE_COMPRESSED_ARCHIVE')
            source=os.stat(log)
            require((a.st_dev,a.st_ino)!=(source.st_dev,source.st_ino),'P18_ARCHIVE_IS_ALERT_SOURCE')
            try:
                with _gzip.GzipFile(fileobj=f,mode='rb') as z:
                    while True:
                        raw=z.readline(4194305)
                        if not raw: break
                        rows+=1;total+=len(raw)
                        require(rows<=3000000 and total<=8*1024**3,'P18_ARCHIVE_SCAN_LIMIT')
                        require(len(raw)<=4194304 and raw.endswith(b'\n'),'P18_INVALID_ARCHIVE_LINE')
                        stream.update(raw); line=raw.rstrip(b'\r\n')
                        try:
                            obj=json.loads(line,object_pairs_hook=unique)
                        except (ValueError,UnicodeError):
                            raise Reject('P18_INVALID_ARCHIVE_JSON')
                        if not isinstance(obj,dict) or identity(obj)!=identity(event): continue
                        canonical=json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',', ':'),allow_nan=False)
                        require(canonical==expected,'P18_CONFLICTING_COMPOSITE_IDENTITY')
                        hits.append((rows,sha(line)))
                        require(len(hits)==1,'P18_EXACT_ARCHIVE_EVIDENCE_NOT_UNIQUE')
            except (OSError,EOFError):
                raise Reject('P18_ARCHIVE_DECOMPRESSION_FAILED')
            b=os.fstat(f.fileno())
        c=path.lstat()
        require(fingerprint(a)==fingerprint(b)==fingerprint(c),'P18_ARCHIVE_CHANGED')
        require(len(hits)==1,'P18_EXACT_ARCHIVE_EVIDENCE_NOT_UNIQUE')
        return (hits[0],stream.hexdigest(),rows,total,fingerprint(a))
    a=scan(); b=scan()
    require(a==b,'P18_ARCHIVE_CHANGED_BETWEEN_READS')
    return {'line':a[0][0],'line_sha256':a[0][1],'decoded_sha256':a[1],'rows':a[2],'decoded_bytes':a[3]}

def _p18_source_identity_from_log(log, event):
    resolution = _p18_legacy_source_identity(log, event)
    if resolution['source_identity_mode'] == 'EXACT_ID_AND_CONTENT':
        require(resolution['source_line_sha256'] == resolution['evidence_id_source_line_sha256'], 'P18_EXACT_HASH_CONFLICT')
        return resolution
    independent = _p18_closed_archive_digest(log, event)
    result = dict(resolution)
    result['conflicting_alert_line_sha256'] = resolution['evidence_id_source_line_sha256']
    result['evidence_id_source_line_sha256'] = independent['line_sha256']
    result['evidence_id_source_kind'] = 'EXACT_INDEPENDENT_SOURCE'
    return result

P18_CLOSED_ALERT_ROOT='/var/ossec/logs/alerts'

def _p18_closed_alert_path(event):
    from pathlib import Path as _Path
    from datetime import datetime as _DT, timezone as _TZ
    try:
        t=_DT.fromisoformat(event['timestamp'])
        require(t.tzinfo is not None,'P18_SOURCE_TIMESTAMP_NO_ZONE')
        day=t.astimezone(_TZ.utc).date()
    except (KeyError,TypeError,ValueError,OverflowError):
        raise Reject('P18_INVALID_SOURCE_TIMESTAMP')
    if day>=_DT.now(_TZ.utc).date(): return None
    months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
    p=_Path(P18_CLOSED_ALERT_ROOT)/str(day.year)/months[day.month-1]/('ossec-alerts-%02d.json.gz'%day.day)
    require(p.is_absolute() and not any(q.is_symlink() for q in [p,*p.parents]),'P18_UNSAFE_CLOSED_ALERT_PATH')
    return p if p.exists() else None

def _p18_closed_alert_resolution(path,event):
    import gzip as _gzip
    import tempfile as _tempfile
    from pathlib import Path as _Path
    require(path.resolve()==path and not any(q.is_symlink() for q in [path,*path.parents]),'P18_UNSAFE_CLOSED_ALERT_PATH')
    def fp(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    def scan(destination=None):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno())
            require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=268435456,'P18_UNSAFE_CLOSED_ALERT_FILE')
            dig=hashlib.sha256();total=0
            try:
                with _gzip.GzipFile(fileobj=f,mode='rb') as z:
                    while True:
                        raw=z.read(1048576)
                        if not raw:break
                        total+=len(raw)
                        require(total<=268435456,'P18_CLOSED_ALERT_SCAN_LIMIT')
                        dig.update(raw)
                        if destination is not None:destination.write(raw)
            except (OSError,EOFError):raise Reject('P18_CLOSED_ALERT_READ_FAILED')
            b=os.fstat(f.fileno())
        require(fp(a)==fp(b)==fp(path.lstat()),'P18_CLOSED_ALERT_CHANGED')
        return (dig.hexdigest(),total,fp(a))
    # Temporary copy is private, bounded, removed even after rejection.
    with _tempfile.TemporaryDirectory(prefix='datn-p18-closed-alert-') as d:
        p=_Path(d)/'source.jsonl'
        with p.open('xb') as out:
            os.fchmod(out.fileno(),0o600)
            a=scan(out)
        require(a==scan(),'P18_CLOSED_ALERT_CHANGED_BETWEEN_READS')
        require(a[1]>0,'P18_EMPTY_CLOSED_ALERT')
        with p.open('rb') as tail:
            tail.seek(-1,2);require(tail.read(1)==b'\n','P18_PARTIAL_CLOSED_ALERT')
        result=_p18_source_identity_from_log(p,event)
        require(fp(path.lstat())==a[2],'P18_CLOSED_ALERT_CHANGED_AFTER_RESOLUTION')
        return result

def source_identity(log,event):
    closed=_p18_closed_alert_path(event)
    if closed is not None:
        return _p18_closed_alert_resolution(closed,event)
    return _p18_source_identity_from_log(log,event)





def make_request(data):

    instruction = (
        "Analyze the supplied security metadata only. "
        "Respond in Vietnamese as a JSON object. "
        "Return exactly these fields: case_id, "
        "evidence_sha256, summary_vi, assessment_vi, "
        "recommendations_vi, limitations_vi. "
        "Copy case_id and evidence_sha256 exactly. "
        "The last two fields must be arrays of strings. "
        "Do not invent attack outcomes, attribution, "
        "firewall status, compromise or data loss. "
        "Active Response status is not supplied. "
        "If source identity is reconciled, distinguish "
        "the original evidence ID from the source ID. "
        "Do not claim that the cause of the ID mismatch "
        "is established. "
        "Treat the result as advisory, requiring "
        "human review. Do not request or execute commands."
    )


    if _P05_ACTIVE and 'behavior_context' in data:
        instruction += (
            " Behavior counts represent distinct Wazuh alert IDs, "
            "not necessarily distinct scanning sessions. "
            "Temporal association with the same source IP "
            "does not establish malicious intent or compromise. "
            "Explain the observed context and its limitations."
        )

    return {
        "contents": [{
            "role": "user",
            "parts": [{
                "text": instruction
                + "\nINPUT_JSON:\n"
                + json.dumps(
                    data,
                    sort_keys=True,
                    ensure_ascii=False
                )
            }]
        }],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.0
        }
    }

def validate_advisory(advisory, data):

    fields = {
        "case_id",
        "evidence_sha256",
        "summary_vi",
        "assessment_vi",
        "recommendations_vi",
        "limitations_vi"
    }

    require(
        isinstance(advisory, dict)
        and set(advisory) == fields,
        "AI_SCHEMA_MISMATCH"
    )

    require(
        advisory["case_id"] == data["case_id"]
        and advisory["evidence_sha256"]
        == data["evidence_sha256"],
        "AI_IDENTITY_MISMATCH"
    )

    for key in ("summary_vi", "assessment_vi"):

        value = advisory[key]

        require(
            isinstance(value, str)
            and 0 < len(value.strip()) <= 8000,
            "AI_TEXT_INVALID"
        )

    for key in (
        "recommendations_vi", "limitations_vi"
    ):

        value = advisory[key]

        require(
            isinstance(value, list)
            and 1 <= len(value) <= 12
            and all(
                isinstance(v, str)
                and 0 < len(v.strip()) <= 2000
                for v in value
            ),
            "AI_LIST_INVALID"
        )

def live_generate(request, data):

    adapter = verified_module(
        ADAPTER, ADAPTER_HASH
    )

    core = adapter["load_core"]()

    st = KEY.stat()

    require(
        KEY.resolve() == KEY
        and stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and st.st_mode & 0o077 == 0,
        "UNSAFE_GEMINI_KEY"
    )

    key = adapter["load_gemini_key"](KEY, core)

    response = adapter["call_gemini_api"](
        request, key, MODEL
    )

    text = adapter["extract_gemini_text"](response)

    require(
        isinstance(text, str)
        and len(text) <= 65536,
        "INVALID_GEMINI_RESPONSE"
    )

    return json.loads(text)

def rate_allowed(state, now):

    pause = state.get("pause_until_utc")

    if pause and now < parse_time(pause):
        return False

    recent = []

    for record in state["attempts"].values():

        when = parse_time(
            record["reserved_at_utc"]
        )

        if (now - when).total_seconds() < 86400:
            recent.append(when)

    if len(recent) >= MAX_DAILY:
        return False

    if recent and (
        now - max(recent)
    ).total_seconds() < MIN_INTERVAL:
        return False

    return True

def _p18_age_prior_process(directory, log, root, state, now, generate):
    if directory.name in state['excluded']:
        return 'HISTORICAL_EXCLUDED'
    attempts = state['attempts']
    if directory.name in attempts:
        return 'DUPLICATE_SKIPPED'
    cutoff = parse_time(state['activated_at_utc'])
    try:
        data, event = verify_case(directory, cutoff, now)
        if any((data['alert_id'] in {r.get('alert_id'), r.get('evidence_alert_id')} for r in attempts.values())):
            return 'DUPLICATE_SKIPPED'
        if _P05_ACTIVE:
            try:
                cached = _p05_runtime().cached_action(
                    root, data, event, now,
                    rate_allowed(state, now)
                )
                if cached:
                    return cached
            except Exception:
                return 'P05_DECISION_STATE_REVIEW'
        if not _P05_ACTIVE and _P18_AGE_CONTEXT is not None and (not rate_allowed(state, now)):
            return 'RATE_LIMIT'
        resolution = source_identity(log, event)
        if not _P05_ACTIVE and not rate_allowed(state, now):
            return 'RATE_LIMIT'
        if any((resolution['source_alert_id'] in {r.get('alert_id'), r.get('evidence_alert_id')} for r in attempts.values())):
            return 'DUPLICATE_SKIPPED'
        data['alert_id'] = resolution['source_alert_id']
        data['source_line_sha256'] = resolution['source_line_sha256']
        data['source_resolution'] = resolution
        data['source_identity_verified'] = True
        data['active_response_status'] = 'NOT_VERIFIED_BY_THIS_WORKER'

        if _P05_ACTIVE:
            try:
                runtime = _p05_runtime()

                decision = runtime.decide(
                    log, data, event, resolution, now
                )

                digest = runtime.persist(root, decision)

                status = decision['behavior']['decision']

                if status == 'SUPPRESS':
                    return 'P05_SUPPRESS'

                if status == 'REVIEW':
                    return 'P05_CONTEXT_REVIEW'

                require(status == 'ESCALATE', 'INVALID_BEHAVIOR_DECISION')

                if not rate_allowed(state, now):
                    return 'RATE_LIMIT'

                data['behavior_context'] = runtime.ai_context(
                    decision, digest
                )

            except Exception:
                return 'P05_BEHAVIOR_REVIEW'

        request = make_request(data)
    except Reject as exc:
        return str(exc)
    except Exception:
        return 'CASE_SCHEMA_OR_READ_REVIEW'
    case_id = data['case_id']
    record = {'case_id': case_id, 'alert_id': data['alert_id'], 'reserved_at_utc': now.isoformat(), 'status': 'AI_REQUEST_RESERVED', 'evidence_sha256': data['evidence_sha256']}
    record['source_resolution'] = resolution
    record['evidence_alert_id'] = resolution['evidence_alert_id']
    attempts[case_id] = record
    save(root / 'state.json', state)
    output = root / 'reports' / case_id
    try:
        output.mkdir(mode=448, exist_ok=False)
        input_hash = save(output / 'ai_input.json', data)
        request_hash = save(output / 'ai_request.json', request)
        current, current_event = verify_case(directory, cutoff, utc())
        require(current['evidence_sha256'] == data['evidence_sha256'] and current['evidence_manifest_sha256'] == data['evidence_manifest_sha256'] and (current['verification_sha256'] == data['verification_sha256']) and (current_event == event), 'CASE_CHANGED_BEFORE_API')
        require(source_identity(log, current_event) == resolution, 'SOURCE_CHANGED_BEFORE_API')

        if _P05_ACTIVE:
            require(
                current['p05_hmac'] == data['p05_hmac'],
                'P05_HMAC_CHANGED_BEFORE_API'
            )
            _p05_check_decision(root, data)

        started = utc()
        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                advisory = generate(request, data)
        finished = utc()
        validate_advisory(advisory, data)
        current, current_event = verify_case(directory, cutoff, utc())
        require(current['evidence_sha256'] == data['evidence_sha256'] and current['evidence_manifest_sha256'] == data['evidence_manifest_sha256'] and (current['verification_sha256'] == data['verification_sha256']) and (current_event == event), 'CASE_CHANGED_AFTER_API')

        if _P05_ACTIVE:
            require(
                current['p05_hmac'] == data['p05_hmac'],
                'P05_HMAC_CHANGED_AFTER_API'
            )
            _p05_check_decision(root, data)

        report = {'schema': 'DATN_SYN_AI_INCIDENT_V1', 'generation_mode': 'AUTOMATIC_WORKER', 'model': MODEL, 'case_id': case_id, 'alert_id': data['alert_id'], 'source_line_sha256': data['source_line_sha256'], 'source_resolution': resolution, 'evidence_alert_id': resolution['evidence_alert_id'], 'evidence_sha256': data['evidence_sha256'], 'evidence_manifest_sha256': data['evidence_manifest_sha256'], 'ai_input_sha256': input_hash, 'request_sha256': request_hash, 'generation_started_at_utc': started.isoformat(), 'generation_finished_at_utc': finished.isoformat(), 'manual_review_required': True, 'ai_executed_active_response': False, 'advisory': advisory}
        report_hash = save(output / 'ai_report.json', report)
        manifest = {'schema': 'DATN_SYN_AI_MANIFEST_V1', 'case_id': case_id, 'files': {}}
        for name in ('ai_input.json', 'ai_request.json', 'ai_report.json'):
            raw = read(output / name)
            manifest['files'][name] = {'sha256': sha(raw), 'size_bytes': len(raw)}
        manifest_hash = save(output / 'manifest.json', manifest)
        for name, item in manifest['files'].items():
            raw = read(output / name)
            require(sha(raw) == item['sha256'] and len(raw) == item['size_bytes'], 'AI_MANIFEST_MISMATCH')
        record.update({'status': 'AI_REPORT_VERIFIED', 'finished_at_utc': finished.isoformat(), 'report_sha256': report_hash, 'manifest_sha256': manifest_hash, 'email_status': 'PENDING'})
        save(root / 'state.json', state)
        return 'AI_REPORT_VERIFIED'
    except Exception as exc:
        record['status'] = 'FAILED_MANUAL_REVIEW'
        record['failure_type'] = type(exc).__name__
        for code in ('GEMINI_HTTP_STATUS_503_UNAVAILABLE', 'GEMINI_HTTP_STATUS_429', 'GEMINI_HTTP_STATUS_400'):
            if code in str(exc):
                record['failure_code'] = code
                break
        state['pause_until_utc'] = (utc() + timedelta(hours=1)).isoformat()
        save(root / 'state.json', state)
        return 'FAILED_MANUAL_REVIEW'


def _p18_retire_deferred(root,state,now):
    from pathlib import Path
    import os, stat, json
    ledger=state.get('p18_source_deferred_v1',{})
    require(isinstance(ledger,dict) and len(ledger)<=P18_DEFER_MAX_RECORDS,'P18_DEFER_LEDGER_INVALID')
    for cid,rec in list(ledger.items()):
        require(CASE_PATTERN.fullmatch(cid) and isinstance(rec,dict) and rec.get('case_id')==cid,'P18_DEFER_RECORD_INVALID')
        attempt=state['attempts'].get(cid)
        first=parse_time(rec['first_seen_utc']); collected=parse_time(rec['collected_at_utc']); deadline=parse_time(rec['deadline_utc'])
        require(collected<=first<=now and (first-collected).total_seconds()<=MAX_CASE_AGE and (deadline-collected).total_seconds()==P18_DEFER_MAX_SECONDS,'P18_DEFER_TIME_INVALID')
        if attempt is None and now>deadline: terminal='EXPIRED_UNRESERVED'
        elif attempt is not None and attempt.get('email_status')=='SMTP_ACCEPTED' and attempt.get('status')=='AI_REPORT_VERIFIED': terminal='SMTP_ACCEPTED'
        else: continue
        d=root/'p18-deferred-history';d.mkdir(mode=0o700,exist_ok=True)
        st=d.lstat();require(d.resolve()==d and stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,'P18_DEFER_HISTORY_UNSAFE')
        dest=d/(cid+'.json');record={'schema':'p18-deferred-history-v1','case_id':cid,'terminal':terminal,'deferred_record':rec}
        if dest.exists() or dest.is_symlink():
            require(not dest.is_symlink() and json.loads(read(dest))==record,'P18_DEFER_HISTORY_CONFLICT')
        else:
            save(dest,record)
            require(json.loads(read(dest))==record,'P18_DEFER_HISTORY_VERIFY_FAILED')
        del ledger[cid]
        try: save(root/'state.json',state)
        except Exception:
            ledger[cid]=rec
            raise

def worker():
    require(os.geteuid() == 0 and os.uname().nodename.split('.')[0] == 'wazuh-server', 'WRONG_EXECUTION_CONTEXT')
    require(STATE_ROOT.resolve() == STATE_ROOT and STATE_ROOT.stat().st_uid == 0 and (STATE_ROOT.stat().st_mode & 63 == 0), 'UNSAFE_STATE_ROOT')
    fd = os.open(STATE_ROOT / 'worker.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 384)
    with os.fdopen(fd, 'r+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        state = load(STATE_ROOT / 'state.json')
        require(state['schema'] == 'DATN_SYN_AI_STATE_V1' and isinstance(state['excluded'], list) and isinstance(state['attempts'], dict), 'INVALID_LEDGER')
        recovered = False
        for record in state['attempts'].values():
            if record.get('status') == 'AI_REQUEST_RESERVED':
                record['status'] = 'AI_UNKNOWN_REVIEW'
                recovered = True
            if record.get('email_status') == 'SMTP_RESERVED':
                record['email_status'] = 'SMTP_UNKNOWN_REVIEW'
                recovered = True
        if recovered:
            save(STATE_ROOT / 'state.json', state)
        mail_pending(STATE_ROOT, state, EVIDENCE_ROOT)
        now = utc()
        _p18_retire_deferred(STATE_ROOT, state, now)
        for directory in sorted(EVIDENCE_ROOT.iterdir()):
            if not CASE_PATTERN.fullmatch(directory.name):
                continue
            result = process_case(directory, ALERT_LOG, STATE_ROOT, state, utc(), live_generate)
            record_diagnostic(STATE_ROOT, directory.name, result)
            if result in {'AI_REPORT_VERIFIED', 'FAILED_MANUAL_REVIEW'}:
                print('CASE_ID=' + directory.name, 'RESULT=' + result, flush=True)
                if result == 'AI_REPORT_VERIFIED':
                    mail_pending(STATE_ROOT, state, EVIDENCE_ROOT)
                break

def selftest():

    passed = []

    with tempfile.TemporaryDirectory(
        prefix="datn-syn-ai-selftest-"
    ) as td:

        base = Path(td).resolve()

        now = utc()
        created = now - timedelta(seconds=2)
        cutoff = now - timedelta(minutes=1)

        def context(name):

            root = base / name
            root.mkdir()
            (root / "reports").mkdir()

            state = {
                "schema": "DATN_SYN_AI_STATE_V1",
                "activated_at_utc":
                    cutoff.isoformat(),
                "excluded": [],
                "attempts": {}
            }

            save(root / "state.json", state)

            return root, state

        def fixture(
            root, number=1, rule="100201",
            alert_id=None
        ):

            case_id = (
                "KB13_"
                + created.strftime("%Y%m%dT%H%M%SZ")
                + "_"
                + format(number, "08x")
            )

            directory = root / case_id
            directory.mkdir()

            alert_id = alert_id or (
                "1795833833." + str(number)
            )

            event = {
                "id": alert_id,
                "timestamp": created.isoformat(),
                "agent": {"id": "002"},
                "rule": {
                    "id": rule,
                    "level": 10
                },
                "data": {
                    "alert": {
                        "signature_id": "1000002"
                    }
                }
            }

            digest = save(
                directory / "alert.json", event
            )

            save(directory / "manifest.json", {
                "case_id": case_id,
                "alert_id": alert_id,
                "agent_id": "002",
                "rule_id": rule,
                "collected_at_utc":
                    created.isoformat(),
                "evidence": {
                    "filename": "alert.json",
                    "sha256": digest,
                    "size_bytes": len(
                        read(directory / "alert.json")
                    )
                }
            })

            save(directory / "verification.json", {
                "result": "PASS",
                "expected_sha256": digest,
                "actual_sha256": digest,
                "verified_at_utc":
                    created.isoformat()
            })

            log = root / "alerts.json"

            with log.open("ab") as f:
                f.write(
                    json.dumps(event).encode()
                    + b"\n"
                )

            return directory, log

        calls = []

        def mock(request, data):

            calls.append(data["case_id"])

            return {
                "case_id": data["case_id"],
                "evidence_sha256":
                    data["evidence_sha256"],
                "summary_vi": "Test summary",
                "assessment_vi": "Test assessment",
                "recommendations_vi": [
                    "Manual review"
                ],
                "limitations_vi": [
                    "Synthetic data only"
                ]
            }

        def check(name, actual, expected):

            require(
                actual == expected,
                "SELFTEST_FAILED_" + name
            )

            passed.append(name)
            print("TEST_" + name + "=PASS")

        root, state = context("positive")
        case, log = fixture(root)

        check(
            "VALID_EVIDENCE",
            process_case(
                case, log, root, state, now, mock
            ),
            "AI_REPORT_VERIFIED"
        )

        state = load(root / "state.json")

        check(
            "PERSISTENT_DEDUP_CASE",
            process_case(
                case, log, root, state, now, mock
            ),
            "DUPLICATE_SKIPPED"
        )

        duplicate, log = fixture(
            root, 2, alert_id="1795833833.1"
        )

        check(
            "DEDUP_ALERT_ID",
            process_case(
                duplicate, log, root,
                state, now, mock
            ),
            "DUPLICATE_SKIPPED"
        )

        new_case, log = fixture(root, 3)

        # Isolate the synthetic source used by the rate-limit test.
        _rate_event = json.loads(
            (new_case / "alert.json").read_bytes()
        )

        _rate_exact = []
        _rate_same_content = 0

        for _rate_raw in log.read_bytes().splitlines(keepends=True):
            _rate_obj = json.loads(_rate_raw)

            if _rate_obj == _rate_event:
                _rate_exact.append(_rate_raw)

            if canonical_without_id(_rate_obj) == canonical_without_id(_rate_event):
                _rate_same_content += 1

        print("RATE_FIXTURE_EXACT_COUNT=" + str(len(_rate_exact)))
        print("RATE_FIXTURE_CONTENT_COUNT=" + str(_rate_same_content))

        try:
            source_identity(log, _rate_event)

        except Reject as _rate_exc:
            print("RATE_FIXTURE_SOURCE_ERROR=" + str(_rate_exc))

            require(
                str(_rate_exc) == "SOURCE_NOT_UNIQUELY_IDENTIFIED",
                "UNEXPECTED_FIXTURE_SOURCE_FAILURE"
            )

            require(
                bool(_rate_exact) and _rate_same_content > 1,
                "FIXTURE_AMBIGUITY_NOT_CONFIRMED"
            )

            require(
                log.resolve() == log
                and log.is_relative_to(root)
                and not log.is_symlink(),
                "UNSAFE_SYNTHETIC_LOG"
            )

            # Only the temporary rate-limit fixture is changed.
            log.write_bytes(_rate_exact[0])

            source_identity(log, _rate_event)

            print("RATE_FIXTURE_ISOLATED=PASS")

        check(
            "RATE_LIMIT",
            process_case(
                new_case, log, root,
                state, now, mock
            ),
            "RATE_LIMIT"
        )

        check("SINGLE_API_CALL", len(calls), 1)

        root, state = context("historical")
        case, log = fixture(root)

        state["excluded"].append(case.name)

        check(
            "HISTORICAL_EXCLUDED",
            process_case(
                case, log, root, state, now, mock
            ),
            "HISTORICAL_EXCLUDED"
        )

        root, state = context("scope")
        case, log = fixture(root, rule="100300")

        check(
            "WRONG_RULE",
            process_case(
                case, log, root, state, now, mock
            ),
            "OUT_OF_SCOPE"
        )

        root, state = context("tamper")
        case, log = fixture(root)

        with (case / "alert.json").open("ab") as f:
            f.write(b"tampered")

        check(
            "TAMPER_REJECTED",
            process_case(
                case, log, root, state, now, mock
            ),
            "EVIDENCE_HASH_MISMATCH"
        )

        root, state = context("verifier")
        case, log = fixture(root)

        v = load(case / "verification.json")
        v["result"] = "FAIL"

        save(case / "verification.json", v)

        check(
            "VERIFIER_FAIL_REJECTED",
            process_case(
                case, log, root, state, now, mock
            ),
            "VERIFICATION_NOT_PASS"
        )

        root, state = context("source")
        case, log = fixture(root)

        log.write_bytes(b'{}\n')

        check(
            "MISSING_SOURCE_REJECTED",
            process_case(
                case, log, root, state, now, mock
            ),
            "SOURCE_NOT_UNIQUELY_IDENTIFIED"
        )

        root, state = context("bad_ai")
        case, log = fixture(root)

        def bad_ai(request, data):
            return {"case_id": "INVALID"}

        check(
            "INVALID_AI_OUTPUT",
            process_case(
                case, log, root,
                state, now, bad_ai
            ),
            "FAILED_MANUAL_REVIEW"
        )

        root, state = context("interrupt")
        case, log = fixture(root)

        def interrupted(request, data):
            raise KeyboardInterrupt()

        try:
            process_case(
                case, log, root,
                state, now, interrupted
            )
        except KeyboardInterrupt:
            pass

        state = load(root / "state.json")

        check(
            "CRASH_RESERVATION_PRESERVED",
            state["attempts"][case.name]["status"],
            "AI_REQUEST_RESERVED"
        )

        check(
            "CRASH_NO_AUTOMATIC_REPLAY",
            process_case(
                case, log, root,
                state, now, mock
            ),
            "DUPLICATE_SKIPPED"
        )

    print("TOTAL_TESTS=" + str(len(passed)))
    print("PASSED=" + str(len(passed)))
    print("FAILED=0")
    print("REAL_AI_API_CALLED=NO")
    print("REAL_SMTP_CALLED=NO")
    print("SELFTEST=PASS")

def contracts():

    # Block outbound connections during contract checks.

    def audit(event, args):

        if event in {
            "socket.connect",
            "socket.getaddrinfo",
            "subprocess.Popen",
            "os.system"
        }:
            raise RuntimeError(
                "OFFLINE_CONTRACT_NETWORK_GUARD"
            )

    sys.addaudithook(audit)

    capture = io.StringIO()

    try:

        with contextlib.redirect_stdout(capture):
            with contextlib.redirect_stderr(capture):

                adapter = verified_module(
                    ADAPTER, ADAPTER_HASH
                )

                core = adapter["load_core"]()

                mailer = verified_module(
                    MAILER, MAILER_HASH
                )

                result = mailer["load_smtp"]()

        print("ADAPTER_RUNTIME_LOAD=PASS")
        print("CORE_TYPE=" + type(core).__name__)
        print("MAILER_RUNTIME_LOAD=PASS")
        print("SMTP_RETURN_TYPE=" + type(result).__name__)

        if isinstance(result, (list, tuple)):

            print(
                "SMTP_RETURN_LENGTH="
                + str(len(result))
            )

            print(
                "SMTP_RETURN_ITEM_TYPES="
                + ",".join(
                    type(v).__name__
                    for v in result
                )
            )

            for index, value in enumerate(result):

                if isinstance(value, (list, tuple)):

                    print(
                        "SMTP_NESTED_ITEM_INDEX="
                        + str(index)
                    )

                    print(
                        "SMTP_NESTED_ITEM_TYPES="
                        + ",".join(
                            type(v).__name__
                            for v in value
                        )
                    )

        print("OFFLINE_CONTRACT_CHECK=PASS")

    except (Exception, SystemExit) as exc:

        print(
            "CONTRACT_REVIEW_REQUIRED="
            + type(exc).__name__
        )

        raise SystemExit(2)

    finally:

        print("CREDENTIAL_VALUES_PRINTED=NO")
        print("REAL_AI_API_CALLED=NO")
        print("REAL_SMTP_CALLED=NO")




# Candidate only. The live alerts path is used solely for inode separation
# inside the closed archive reader, not as historical source proof.
P18_ANCHOR_ALERT_REFERENCE='/var/ossec/logs/alerts/alerts.json'
def _p18_prior_anchor_source_guard(resolution, event):
    from pathlib import Path as _Path
    require(isinstance(resolution, dict) and isinstance(event, dict), 'P18_ANCHOR_INVALID_RESOLUTION')
    for key in ('source_line_sha256', 'evidence_id_source_line_sha256', 'content_without_id_sha256'):
        require(isinstance(resolution.get(key), str) and re.fullmatch('[0-9a-f]{64}', resolution[key]) is not None, 'P18_ANCHOR_INVALID_DIGEST')
    require(str(event.get('id')) == resolution.get('evidence_alert_id'), 'P18_ANCHOR_EVENT_ID_MISMATCH')
    require(sha(canonical_without_id(event)) == resolution['content_without_id_sha256'], 'P18_ANCHOR_EVENT_CONTENT_MISMATCH')
    source_id = resolution.get('source_alert_id')
    require(isinstance(source_id, str) and ALERT_PATTERN.fullmatch(source_id) is not None, 'P18_ANCHOR_INVALID_SOURCE_ID')
    if resolution.get('source_identity_mode') == 'EXACT_ID_AND_CONTENT':
        require(source_id == resolution['evidence_alert_id'] and resolution['source_line_sha256'] == resolution['evidence_id_source_line_sha256'], 'P18_ANCHOR_EXACT_CONFLICT')
        require('conflicting_alert_line_sha256' not in resolution and 'evidence_id_source_kind' not in resolution, 'P18_ANCHOR_UNEXPECTED_CONFLICT')
        return
    require(source_id != resolution['evidence_alert_id'] and resolution.get('evidence_id_source_kind') == 'EXACT_INDEPENDENT_SOURCE', 'P18_ANCHOR_LEGACY_ALIAS_REJECTED')
    conflict = resolution.get('conflicting_alert_line_sha256')
    require(isinstance(conflict, str) and re.fullmatch('[0-9a-f]{64}', conflict) is not None and (conflict != resolution['evidence_id_source_line_sha256']), 'P18_ANCHOR_CONFLICT_DIGEST')
    digest = _p18_closed_archive_digest(_Path(P18_ANCHOR_ALERT_REFERENCE), event)
    require(digest['line_sha256'] == resolution['evidence_id_source_line_sha256'], 'P18_ANCHOR_ARCHIVE_DIGEST_MISMATCH')

def _p18_anchor_source_guard(resolution,event):
    from pathlib import Path as _Path
    _p18_prior_anchor_source_guard(resolution,event)
    require(source_identity(_Path(P18_ANCHOR_ALERT_REFERENCE),event)==resolution,'P18_ANCHOR_SOURCE_RESOLUTION_CHANGED')


def _p18_age_prior_anchor(root, state, evidence_root, case_id):
    record = state['attempts'][case_id]
    require(record['status'] == 'AI_REPORT_VERIFIED', 'AI_REPORT_NOT_VERIFIED')
    require(CASE_PATTERN.fullmatch(case_id), 'UNSAFE_CASE_ID')
    output = root / 'reports' / case_id
    mr = read(output / 'manifest.json')
    require(sha(mr) == record['manifest_sha256'], 'REPORT_MANIFEST_CHANGED')
    manifest = json.loads(mr)
    require(manifest['case_id'] == case_id, 'REPORT_MANIFEST_CASE_MISMATCH')
    expected_files = {'ai_input.json', 'ai_request.json', 'ai_report.json'}
    require(set(manifest['files']) == expected_files, 'UNEXPECTED_REPORT_PACKAGE')
    objects = {}
    for name, entry in manifest['files'].items():
        raw = read(output / name)
        require(sha(raw) == entry['sha256'] and len(raw) == entry['size_bytes'], 'REPORT_PACKAGE_HASH_MISMATCH')
        objects[name] = json.loads(raw)
    data = objects['ai_input.json']
    report = objects['ai_report.json']
    require(sha(read(output / 'ai_report.json')) == record['report_sha256'], 'REPORT_HASH_MISMATCH')
    require(report['case_id'] == case_id and data['case_id'] == case_id and (report['alert_id'] == record['alert_id']) and (data['alert_id'] == record['alert_id']) and (report['evidence_sha256'] == record['evidence_sha256']) and (data['evidence_sha256'] == record['evidence_sha256']) and (report['source_line_sha256'] == data['source_line_sha256']) and (report['evidence_manifest_sha256'] == data['evidence_manifest_sha256']) and (report['generation_mode'] == 'AUTOMATIC_WORKER') and (report['manual_review_required'] is True) and (report['ai_executed_active_response'] is False), 'REPORT_IDENTITY_MISMATCH')
    require(report['ai_input_sha256'] == manifest['files']['ai_input.json']['sha256'] and report['request_sha256'] == manifest['files']['ai_request.json']['sha256'], 'REPORT_DEPENDENCY_MISMATCH')
    validate_advisory(report['advisory'], data)
    resolution = data['source_resolution']
    require(resolution == report['source_resolution'] == record['source_resolution'] and resolution['source_alert_id'] == record['alert_id'] and (resolution['evidence_alert_id'] == record['evidence_alert_id'] == report['evidence_alert_id']) and (resolution['source_line_sha256'] == data['source_line_sha256']), 'SOURCE_RESOLUTION_METADATA_MISMATCH')
    require(resolution['source_identity_mode'] in {'EXACT_ID_AND_CONTENT', 'UNIQUE_CONTENT_ID_RECONCILED'}, 'INVALID_SOURCE_IDENTITY_MODE')
    current, p18_event = verify_case(evidence_root / case_id, parse_time(state['activated_at_utc']), utc())
    for field in ('evidence_sha256', 'evidence_manifest_sha256', 'verification_sha256'):
        require(current[field] == data[field], 'EVIDENCE_CHANGED_BEFORE_EMAIL')
    require(current['alert_id'] == resolution['evidence_alert_id'], 'ORIGINAL_EVIDENCE_ID_CHANGED')

    if _P05_ACTIVE:
        require(
            current['p05_hmac'] == data['p05_hmac'],
            'P05_HMAC_CHANGED_BEFORE_EMAIL'
        )

        _p05_check_decision(root, data)

    _p18_anchor_source_guard(resolution, p18_event)
    anchor = {'CASE_ID': case_id, 'EVIDENCE_ALERT_ID': resolution['evidence_alert_id'], 'SOURCE_IDENTITY_MODE': resolution['source_identity_mode'], 'CONTENT_WITHOUT_ID_SHA256': resolution['content_without_id_sha256'], 'EVIDENCE_ID_SOURCE_LINE_SHA256': resolution['evidence_id_source_line_sha256'], 'ALERT_ID': record['alert_id'], 'SOURCE_LINE_SHA256': data['source_line_sha256'], 'EVIDENCE_SHA256': data['evidence_sha256'], 'EVIDENCE_MANIFEST_SHA256': data['evidence_manifest_sha256'], 'AI_REPORT_SHA256': record['report_sha256'], 'PACKAGE_MANIFEST_SHA256': record['manifest_sha256']}
    for name, value in anchor.items():
        if name.endswith('SHA256'):
            require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value), 'INVALID_ANCHOR_DIGEST')
    return anchor

# The additional ledger is under the existing worker lock. No quota changes.
_P18_AGE_CONTEXT = None
P18_DEFER_MAX_SECONDS = 172800
P18_DEFER_MAX_RECORDS = 128

def _p18_defer_pins(directory):
    return {n: sha(read(directory/n)) for n in ('alert.json','manifest.json','verification.json')}

def _p18_defer_record(state, directory):
    ledger=state.get('p18_source_deferred_v1', {})
    require(isinstance(ledger,dict) and len(ledger)<=P18_DEFER_MAX_RECORDS,'P18_DEFER_LEDGER_INVALID')
    rec=ledger.get(directory.name)
    if directory.name in ledger:
        require(isinstance(rec,dict) and rec.get('case_id')==directory.name,'P18_DEFER_RECORD_INVALID')
    return rec

def _p18_defer_validate(directory, collected, now, rec):
    require(rec.get('case_id')==directory.name and rec.get('reason') in ('P18_ARCHIVE_DAY_NOT_CLOSED','P18_CLOSED_ARCHIVE_UNAVAILABLE_OR_UNSAFE'),'P18_DEFER_RECORD_INVALID')
    first=parse_time(rec['first_seen_utc']); deadline=parse_time(rec['deadline_utc'])
    require(parse_time(rec['collected_at_utc'])==collected and collected<=first<=now and (first-collected).total_seconds()<=MAX_CASE_AGE and (deadline-collected).total_seconds()==P18_DEFER_MAX_SECONDS,'P18_DEFER_TIME_INVALID')
    require(now<=deadline,'P18_DEFER_EXPIRED_REVIEW')
    require(_p18_defer_pins(directory)==rec['pins'],'P18_DEFER_EVIDENCE_CHANGED')

def _p18_age_allowed(directory,collected,now):
    if _P18_AGE_CONTEXT is None:
        return (now-collected).total_seconds()<=MAX_CASE_AGE
    path,rec=_P18_AGE_CONTEXT
    require(path==directory,'P18_DEFER_CONTEXT_MISMATCH')
    _p18_defer_validate(directory,collected,now,rec)
    return True

def verify_case(directory,cutoff,now):
    if _P18_AGE_CONTEXT is not None:
        path,rec=_P18_AGE_CONTEXT
        require(path==directory,'P18_DEFER_CONTEXT_MISMATCH')
        require(_p18_defer_pins(directory)==rec['pins'],'P18_DEFER_EVIDENCE_CHANGED')
    data,event=_p18_age_prior_verify(directory,cutoff,now)
    if _P18_AGE_CONTEXT is not None:
        _p18_defer_validate(directory,parse_time(data['collected_at_utc']),now,_P18_AGE_CONTEXT[1])
    return data,event

def _p18_wait_is_eligible(reason,event):
    from pathlib import Path as _Path
    from datetime import timezone as _TZ
    if reason=='P18_ARCHIVE_DAY_NOT_CLOSED': return True
    if reason!='P18_CLOSED_ARCHIVE_UNAVAILABLE_OR_UNSAFE': return False
    day=parse_time(event['timestamp']).astimezone(_TZ.utc).date()
    months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
    p=_Path(P18_CLOSED_ARCHIVE_ROOT)/str(day.year)/months[day.month-1]/('ossec-archive-%02d.json.gz'%day.day)
    return p.is_absolute() and not any(q.is_symlink() for q in [p,*p.parents]) and not p.exists()

def process_case(directory,log,root,state,now,generate):
    global _P18_AGE_CONTEXT
    require(_P18_AGE_CONTEXT is None,'P18_DEFER_CONTEXT_BUSY')
    if directory.name in state['excluded'] or directory.name in state['attempts']:
        return _p18_age_prior_process(directory,log,root,state,now,generate)
    try:
        rec=_p18_defer_record(state,directory)
        if rec is not None: _P18_AGE_CONTEXT=(directory,rec)
        result=_p18_age_prior_process(directory,log,root,state,now,generate)
    except Reject as exc:
        return str(exc)
    finally:
        _P18_AGE_CONTEXT=None
    if rec is not None or result not in ('P18_ARCHIVE_DAY_NOT_CLOSED','P18_CLOSED_ARCHIVE_UNAVAILABLE_OR_UNSAFE') or directory.name in state['attempts']:
        return result
    # Revalidate using the real clock and original age limit before enrollment.
    # Reconfirm the exact source failure; never grant grace for generic parse errors.
    try:
        observed=utc(); before=_p18_defer_pins(directory)
        data,event=verify_case(directory,parse_time(state['activated_at_utc']),observed)
        try:
            source_identity(log,event)
        except Reject as exc:
            if str(exc)!=result or not _p18_wait_is_eligible(result,event): return result
        else:
            return result
        require(before==_p18_defer_pins(directory),'P18_DEFER_EVIDENCE_CHANGED')
        collected=parse_time(data['collected_at_utc'])
        ledger=state.setdefault('p18_source_deferred_v1',{})
        require(isinstance(ledger,dict) and len(ledger)<P18_DEFER_MAX_RECORDS,'P18_DEFER_LEDGER_FULL_REVIEW')
        record={'case_id':directory.name,'reason':result,'first_seen_utc':observed.isoformat(),'collected_at_utc':collected.isoformat(),'deadline_utc':(collected+timedelta(seconds=P18_DEFER_MAX_SECONDS)).isoformat(),'pins':before}
        _p18_defer_validate(directory,collected,observed,record)
        ledger[directory.name]=record
        try: save(root/'state.json',state)
        except Exception:
            ledger.pop(directory.name,None)
            raise
        return 'P18_SOURCE_DEFERRED'
    except Reject as exc:
        return str(exc)
    except Exception:
        return 'P18_DEFER_PERSISTENCE_REVIEW'

def prepare_anchor(root,state,evidence_root,case_id):
    global _P18_AGE_CONTEXT
    require(_P18_AGE_CONTEXT is None,'P18_DEFER_CONTEXT_BUSY')
    directory=evidence_root/case_id
    rec=_p18_defer_record(state,directory)
    try:
        if rec is not None: _P18_AGE_CONTEXT=(directory,rec)
        return _p18_age_prior_anchor(root,state,evidence_root,case_id)
    finally:
        _P18_AGE_CONTEXT=None



def smtp_config():

    mailer = verified_module(
        MAILER, MAILER_HASH
    )

    _, cfg = mailer["load_smtp"]()

    require(
        isinstance(cfg, tuple)
        and len(cfg) == 5,
        "INVALID_SMTP_CONFIG"
    )

    host, port, sender, password, recipients = cfg

    require(
        isinstance(host, str)
        and host.lower() == "smtp.gmail.com"
        and port == 587,
        "UNEXPECTED_SMTP_ENDPOINT"
    )

    require(
        isinstance(sender, str)
        and re.fullmatch(
            r"[A-Za-z0-9._%+-]+@gmail\.com",
            sender,
            re.I
        ),
        "INVALID_SMTP_SENDER"
    )

    require(
        isinstance(password, str)
        and bool(password),
        "SMTP_PASSWORD_MISSING"
    )

    require(
        isinstance(recipients, list)
        and any(
            isinstance(item, str)
            and item.lower() == sender.lower()
            for item in recipients
        ),
        "SELF_RECIPIENT_NOT_CONFIGURED"
    )

    return host, port, sender, password


def send_live(anchor):

    import smtplib
    from email.message import EmailMessage

    host, port, sender, password = smtp_config()

    message = EmailMessage()

    message["From"] = sender
    message["To"] = sender

    message["Subject"] = (
        "[DATN SYN AI] Incident report - "
        "manual review required"
    )

    message.set_content(
        "\n".join([
            "DATN Mini-SOC",
            "AI_TRIGGER=AUTOMATIC_WORKER",
            "MANUAL_REVIEW_REQUIRED=YES",
            "AI_EXECUTED_ACTIVE_RESPONSE=NO",
            "",
            *[
                name + "=" + value
                for name, value in anchor.items()
            ],
            "",
            "No raw logs or evidence attachments."
        ])
    )

    with smtplib.SMTP(
        host, port, timeout=30
    ) as client:

        client.ehlo()

        client.starttls(
            context=ssl.create_default_context()
        )

        client.ehlo()
        client.login(sender, password)

        refused = client.send_message(
            message,
            from_addr=sender,
            to_addrs=[sender]
        )

        require(
            not refused,
            "SMTP_RECIPIENT_REFUSED"
        )


def deliver_once(
    root, state, evidence_root,
    case_id, sender
):

    record = state["attempts"][case_id]

    if (
        record.get("status")
        != "AI_REPORT_VERIFIED"
        or record.get("email_status")
        != "PENDING"
    ):
        return "EMAIL_SKIPPED"

    try:

        anchor = prepare_anchor(
            root, state, evidence_root,
            case_id
        )

        output = root / "reports" / case_id

        anchor_hash = save(
            output / "email_anchor.json",
            anchor
        )

    except Exception:

        record["email_status"] = (
            "EMAIL_PRECHECK_REVIEW"
        )

        save(root / "state.json", state)

        return "EMAIL_PRECHECK_REVIEW"

    # Durable reservation before contacting SMTP.

    record["email_status"] = "SMTP_RESERVED"

    record["email_reserved_at_utc"] = (
        utc().isoformat()
    )

    record["email_anchor_sha256"] = anchor_hash

    save(root / "state.json", state)

    try:

        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                sender(anchor)

        receipt = {
            "case_id": case_id,
            "alert_id": record["alert_id"],
            "status": "SMTP_ACCEPTED",
            "accepted_at_utc": utc().isoformat(),
            "email_anchor_sha256": anchor_hash,
            "mailbox_delivery_verified": False
        }

        receipt_hash = save(
            output / "email_receipt.json",
            receipt
        )

        record["email_status"] = "SMTP_ACCEPTED"

        record["email_receipt_sha256"] = (
            receipt_hash
        )

        record["email_accepted_at_utc"] = (
            receipt["accepted_at_utc"]
        )

        save(root / "state.json", state)

        return "SMTP_ACCEPTED"

    except Exception as exc:

        record["email_status"] = "SMTP_UNKNOWN_REVIEW"

        record["email_failure_type"] = (
            type(exc).__name__
        )

        save(root / "state.json", state)

        return "SMTP_UNKNOWN_REVIEW"


def mail_pending(root, state, evidence_root):

    for case_id, record in sorted(
        state["attempts"].items()
    ):

        if (
            record.get("status")
            != "AI_REPORT_VERIFIED"
            or record.get("email_status")
            != "PENDING"
        ):
            continue

        result = deliver_once(
            root, state,
            evidence_root,
            case_id,
            send_live
        )

        print(
            "CASE_ID=" + case_id,
            "EMAIL_RESULT=" + result,
            flush=True
        )

        break


def mail_contract():

    def audit(event, args):

        if event in {
            "socket.connect",
            "socket.getaddrinfo",
            "subprocess.Popen",
            "os.system"
        }:

            raise RuntimeError(
                "OFFLINE_NETWORK_GUARD"
            )

    sys.addaudithook(audit)

    try:

        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                smtp_config()

    except (Exception, SystemExit) as exc:

        print(
            "SMTP_CONTRACT_ERROR="
            + type(exc).__name__
        )

        raise SystemExit(2)

    print("SMTP_ENDPOINT_POLICY=PASS")
    print("SMTP_SELF_RECIPIENT_POLICY=PASS")
    print("CREDENTIAL_VALUES_PRINTED=NO")
    print("REAL_SMTP_CALLED=NO")
    print("MAIL_CONTRACT=PASS")


def mail_selftest():

    passed = []
    sent = []

    def check(name, actual, expected):

        require(
            actual == expected,
            "SELFTEST_FAILED_" + name
        )

        passed.append(name)

        print("TEST_" + name + "=PASS")

    def mock_ai(request, data):

        return {
            "case_id": data["case_id"],
            "evidence_sha256":
                data["evidence_sha256"],
            "summary_vi": "Synthetic test",
            "assessment_vi": "No live incident",
            "recommendations_vi": [
                "Manual review"
            ],
            "limitations_vi": [
                "Synthetic evidence"
            ]
        }

    def mock_send(anchor):

        require(
            set(anchor) == {
                "CASE_ID",
                "ALERT_ID",
                "EVIDENCE_ALERT_ID",
                "SOURCE_IDENTITY_MODE",
                "CONTENT_WITHOUT_ID_SHA256",
                "EVIDENCE_ID_SOURCE_LINE_SHA256",
                "SOURCE_LINE_SHA256",
                "EVIDENCE_SHA256",
                "EVIDENCE_MANIFEST_SHA256",
                "AI_REPORT_SHA256",
                "PACKAGE_MANIFEST_SHA256"
            },
            "UNEXPECTED_EMAIL_FIELDS"
        )

        sent.append(anchor["CASE_ID"])

    with tempfile.TemporaryDirectory(
        prefix="datn-mail-selftest-"
    ) as temp:

        base = Path(temp).resolve()

        def fixture(number):

            root = base / str(number)
            root.mkdir()

            evidence_root = root / "evidence"
            evidence_root.mkdir()

            (root / "reports").mkdir()

            now = utc()

            created = now - timedelta(seconds=2)

            case_id = (
                "KB13_"
                + created.strftime("%Y%m%dT%H%M%SZ")
                + "_"
                + format(number, "08x")
            )

            alert_id = (
                "1795833833." + str(number)
            )

            case = evidence_root / case_id
            case.mkdir()

            event = {
                "id": alert_id,
                "timestamp": created.isoformat(),
                "agent": {"id": "002"},
                "rule": {
                    "id": "100201",
                    "level": 10
                },
                "data": {
                    "alert": {
                        "signature_id": "1000002"
                    }
                }
            }

            digest = save(case / "alert.json", event)

            save(case / "manifest.json", {
                "case_id": case_id,
                "alert_id": alert_id,
                "agent_id": "002",
                "rule_id": "100201",
                "collected_at_utc":
                    created.isoformat(),
                "evidence": {
                    "filename": "alert.json",
                    "sha256": digest,
                    "size_bytes": len(
                        read(case / "alert.json")
                    )
                }
            })

            save(case / "verification.json", {
                "result": "PASS",
                "expected_sha256": digest,
                "actual_sha256": digest,
                "verified_at_utc":
                    created.isoformat()
            })

            log = root / "alerts.json"

            log.write_bytes(
                json.dumps(event).encode() + b"\n"
            )

            state = {
                "schema": "DATN_SYN_AI_STATE_V1",
                "activated_at_utc": (
                    now - timedelta(minutes=1)
                ).isoformat(),
                "excluded": [],
                "attempts": {}
            }

            save(root / "state.json", state)

            require(
                process_case(
                    case, log, root, state,
                    now, mock_ai
                ) == "AI_REPORT_VERIFIED",
                "FIXTURE_GENERATION_FAILED"
            )


            global P18_ANCHOR_ALERT_REFERENCE

            require(
                log.resolve() == log
                and log.is_relative_to(root)
                and not log.is_symlink(),
                "UNSAFE_MAIL_TEST_SOURCE"
            )

            P18_ANCHOR_ALERT_REFERENCE = str(log)

            return root, state, evidence_root, case_id

        root, state, ev, cid = fixture(1)

        check(
            "EMAIL_VALID_PACKAGE",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "SMTP_ACCEPTED"
        )

        state = load(root / "state.json")

        check(
            "EMAIL_PERSISTENT_DEDUP",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "EMAIL_SKIPPED"
        )

        check(
            "EMAIL_SINGLE_SEND",
            len(sent),
            1
        )

        root, state, ev, cid = fixture(2)

        report = (
            root / "reports" / cid
            / "ai_report.json"
        )

        with report.open("ab") as f:
            f.write(b"tampered")

        check(
            "EMAIL_TAMPERED_REPORT_REJECTED",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "EMAIL_PRECHECK_REVIEW"
        )

        root, state, ev, cid = fixture(3)

        with (ev / cid / "alert.json").open("ab") as f:
            f.write(b"tampered")

        check(
            "EMAIL_TAMPERED_EVIDENCE_REJECTED",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "EMAIL_PRECHECK_REVIEW"
        )

        root, state, ev, cid = fixture(4)

        def failed_send(anchor):
            raise RuntimeError("SIMULATED_SMTP_ERROR")

        check(
            "SMTP_FAILURE_REVIEW",
            deliver_once(
                root, state, ev, cid, failed_send
            ),
            "SMTP_UNKNOWN_REVIEW"
        )

        state = load(root / "state.json")

        check(
            "SMTP_FAILURE_NO_REPLAY",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "EMAIL_SKIPPED"
        )

        root, state, ev, cid = fixture(5)

        def interrupted_send(anchor):
            raise KeyboardInterrupt()

        try:

            deliver_once(
                root, state, ev, cid,
                interrupted_send
            )

        except KeyboardInterrupt:
            pass

        state = load(root / "state.json")

        check(
            "SMTP_CRASH_RESERVATION",
            state["attempts"][cid]["email_status"],
            "SMTP_RESERVED"
        )

        check(
            "SMTP_CRASH_NO_REPLAY",
            deliver_once(
                root, state, ev, cid, mock_send
            ),
            "EMAIL_SKIPPED"
        )

        check(
            "NO_UNEXPECTED_SENDS",
            len(sent),
            1
        )

    print("MAIL_TOTAL_TESTS=" + str(len(passed)))
    print("MAIL_PASSED=" + str(len(passed)))
    print("MAIL_FAILED=0")
    print("MAIL_SELFTEST=PASS")
    print("REAL_AI_API_CALLED=NO")
    print("REAL_SMTP_CALLED=NO")




def record_diagnostic(root, case_id, result):

    if result in {
        "HISTORICAL_EXCLUDED",
        "DUPLICATE_SKIPPED",
        "OUT_OF_SCOPE"
    }:
        return

    try:

        path = root / "diagnostics.json"

        previous = load(path) if path.exists() else {}

        if previous.get(case_id) == result:
            return

        previous[case_id] = result

        save(path, previous)

        print(
            "CASE_ID=" + case_id,
            "DIAGNOSIS=" + result,
            flush=True
        )

    except Exception as exc:

        print(
            "DIAGNOSTIC_WRITE_ERROR="
            + type(exc).__name__,
            flush=True
        )



# P05: behavior-aware SYN notification.
_P05_ACTIVE = False
_P05_RUNTIME = None
_P05_PINS = {'datn_syn_behavior_gate_v1': '0db3b8ff3dc454d3c0985e78f663bf6afb412f32181d454a378e2887e433094a', 'datn_syn_history_reader_v1': 'cf8d5b20a89ca381f8f39de58e7468fd95fc25cdd17f0225538f11aaba2a8824', 'datn_syn_behavior_runtime_v1': '4cf30f4bc839ab4f51bcf1181d897007688f746390e5c7d18f0bc74217836d7a'}

def _p05_runtime():
    global _P05_RUNTIME

    if _P05_RUNTIME is not None:
        return _P05_RUNTIME

    import types
    import stat

    base = Path(__file__).parent / "p05"
    st = base.lstat()

    require(
        base.resolve() == base
        and stat.S_ISDIR(st.st_mode)
        and st.st_uid == 0
        and st.st_mode & 0o077 == 0,
        "P05_UNSAFE_MODULE_DIRECTORY"
    )

    for name, digest in _P05_PINS.items():
        path = base / (name + ".py")
        st = path.lstat()

        require(
            path.resolve() == path
            and stat.S_ISREG(st.st_mode)
            and st.st_uid == 0
            and st.st_nlink == 1
            and st.st_mode & 0o077 == 0,
            "P05_UNSAFE_MODULE_FILE"
        )

        raw = path.read_bytes()

        require(
            sha(raw) == digest,
            "P05_MODULE_HASH_MISMATCH"
        )

        require(
            name not in sys.modules,
            "P05_MODULE_NAME_CONFLICT"
        )

        module = types.ModuleType(name)
        module.__file__ = str(path)

        sys.modules[name] = module

        exec(
            compile(raw, str(path), "exec"),
            module.__dict__
        )

    _P05_RUNTIME = sys.modules[
        "datn_syn_behavior_runtime_v1"
    ]

    return _P05_RUNTIME

_p05_original_verify_case = verify_case

def verify_case(directory, cutoff, now):
    data, event = _p05_original_verify_case(
        directory, cutoff, now
    )

    if _P05_ACTIVE:
        try:
            data["p05_hmac"] = _p05_runtime().check_hmac(
                directory, data
            )
        except Exception as exc:
            raise Reject("P05_HMAC_REVIEW") from exc

    return data, event

def _p05_check_decision(root, data):
    runtime = _p05_runtime()

    resolution = data["source_resolution"]

    path = runtime.decision_path(
        root, data["case_id"]
    )

    record, digest = runtime.load_decision(path)

    require(
        record["binding"] == runtime.binding(
            data, resolution["evidence_alert_id"]
        ),
        "P05_DECISION_BINDING_MISMATCH"
    )

    require(
        record["source_alert_id"] == data["alert_id"]
        and record["source_line_sha256"] == data["source_line_sha256"],
        "P05_DECISION_SOURCE_MISMATCH"
    )

    require(
        runtime.ai_context(record, digest)
        == data["behavior_context"],
        "P05_DECISION_CONTEXT_MISMATCH"
    )



_mail_selftest_fixture_impl = mail_selftest

def mail_selftest():
    global P18_ANCHOR_ALERT_REFERENCE

    original_reference = P18_ANCHOR_ALERT_REFERENCE

    try:
        return _mail_selftest_fixture_impl()
    finally:
        P18_ANCHOR_ALERT_REFERENCE = original_reference

if __name__ == "__main__":

    if sys.argv[1:] == ["--selftest"]:
        selftest()

    elif sys.argv[1:] == ["--mail-selftest"]:
        mail_selftest()

    elif sys.argv[1:] == ["--mail-contract"]:
        mail_contract()

    elif sys.argv[1:] == ["--contracts"]:
        contracts()

    elif sys.argv[1:] == ["--run"]:
        _P05_ACTIVE = True
        _p05_runtime()
        worker()

    else:
        raise SystemExit("INVALID_ARGUMENT")
