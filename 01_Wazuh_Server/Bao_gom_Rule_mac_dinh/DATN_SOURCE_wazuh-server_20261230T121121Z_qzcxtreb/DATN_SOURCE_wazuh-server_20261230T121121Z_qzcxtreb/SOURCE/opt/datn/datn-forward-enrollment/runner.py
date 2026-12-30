import os
import re
import json
import stat
import types
import fcntl
import hashlib
from pathlib import Path
from datetime import datetime, timezone

RELEASE = Path(__file__).absolute().parent / 'datn-verifier-v3'
ROOT = Path('/var/ossec/datn-evidence')
HISTORY = Path('/var/log/datn-evidence/verification-history.jsonl')
COMPONENTS = {
    'forward-anchor-loader.py': '443a6893bb638b4501fba315aa9d432c93fd5eba1989da9bea022883615ce50b',
    'verifier-core.py': '6737301dacb1acd316fd318df57fb5225ddbcac6b1aaa681fc91adc1b247a9a9',
    'combined-anchor-loader.py': 'ef412d27ff045aaec3bd70b81b2c136f2ca964f0a336a8277fa2129432b37884',
}
FORWARD_HEAD = '62c147b36190a9e9f04b9ae2272c9a051440db1be7a876067fa288cdbebe99e6'
FORWARD_COUNT = 4
VERSION = 'DATN_EVIDENCE_VERIFIER_V4_HMAC'

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def utc():
    return datetime.now(timezone.utc).isoformat()

def private_directory(p):
    s = Path(p).lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError('UNSAFE_RELEASE_DIRECTORY')

def load_components(release):
    private_directory(release)
    modules = []
    for name, digest in COMPONENTS.items():
        path = release / name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o600 or not 0 < s.st_size <= 1048576:
                raise ValueError('UNSAFE_COMPONENT')
            raw = f.read(1048577)
        if sha(raw) != digest:
            raise ValueError('COMPONENT_HASH_MISMATCH')
        m = types.ModuleType(name.replace('.py',''))
        m.__file__ = str(path)
        exec(compile(raw, str(path), 'exec'), m.__dict__)
        modules.append(m)
    return tuple(modules)

def error_record(case, reason, path=None, status='NOT_VERIFIED'):
    return {'verified_at_utc': utc(), 'case_id': case, 'evidence_path': str(path) if path is not None else None,
            'expected_sha256': None, 'actual_sha256': None, 'expected_size': None, 'actual_size': None,
            'manifest_sha256': None, 'anchor_manifest_sha256': None, 'anchor_status': status,
            'verifier_version': VERSION, 'result': 'ERROR', 'reason': reason}

def safe_exception(e):
    name = type(e).__name__
    return name if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', name) else 'RuntimeError'

def evaluate_v3(root, core, anchors):
    s = root.lstat()
    if not stat.S_ISDIR(s.st_mode):
        raise ValueError('UNSAFE_EVIDENCE_ROOT')
    found = {p.name for p in root.glob('KB13_*')}
    # Include signed cases even if their directory was removed.
    cases = sorted(found | set(anchors))
    if not cases:
        raise ValueError('EMPTY_EVIDENCE_INVENTORY')
    rows = []
    for case in cases:
        path = root / case
        anchor = anchors.get(case)
        if not re.fullmatch(r'KB13_[A-Za-z0-9_]{1,160}', case):
            rows.append(error_record('KB13_SYSTEM_INVENTORY', 'CASE_DIRECTORY: ValueError'))
            continue
        try:
            r = core.verify_case(path, anchor)
            if r['case_id'] != case or r['result'] not in {'PASS','FAIL','ERROR'}:
                raise ValueError('INVALID_CORE_RESULT')
            if r['result'] == 'PASS':
                if anchor is None or r['anchor_status'] != 'MATCH':
                    r = error_record(case, 'Trusted reference missing', path / 'alert.json', 'MISSING')
                elif r['manifest_sha256'] != anchor['manifest_sha256']:
                    r.update(result='FAIL', reason='Trusted manifest hash mismatch', anchor_status='MISMATCH')
                elif r['actual_sha256'] != anchor['evidence_sha256']:
                    r.update(result='FAIL', reason='SHA-256 mismatch', anchor_status='MISMATCH')
                elif r['actual_size'] != anchor['evidence_size']:
                    r.update(result='FAIL', reason='File size mismatch', anchor_status='MISMATCH')
            r['reference_policy'] = ('SIGNED_FORWARD' if anchor is not None and anchor.get('enrollment_type') in ('FORWARD_MANUAL','FORWARD_AUTO') else 'SIGNED_RETROSPECTIVE' if anchor is not None else 'UNENROLLED')
            if case == 'KB13_20261203T023546Z_c6da4967':
                r['reference_policy'] = 'HOLD_ID_DISCREPANCY'
            rows.append(r)
        except Exception as e:
            rows.append(error_record(case, 'Verification error: '+safe_exception(e), path/'alert.json'))
    return rows


HMAC_MODULE_PATH = Path(
    "/opt/datn/datn-evidence-hmac/datn_evidence_hmac_v1.py"
)

HMAC_MODULE_SHA256 = "f9578f08ea61dd99e7a55713336a991269d401770957aed0c46d1336e8759687"

HMAC_KEY_PATH = Path(
    "/etc/datn-evidence-hmac/key-k01.bin"
)

LEGACY_POLICY_PATH = Path(
    "/etc/datn-evidence-hmac/legacy-cases.json"
)

LEGACY_POLICY_SHA256 = "35beae82be19915ee9843343670bd7828b9465cc2c89df9a5ef3348dd73c871f"

def read_private_blob(path, limit):
    private_directory(path.parent)

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or stat.S_IMODE(s.st_mode) != 0o600
            or not 0 < s.st_size <= limit
        ):
            raise ValueError("UNSAFE_HMAC_COMPONENT")

        return f.read(limit + 1)

def load_hmac_module():
    raw = read_private_blob(
        HMAC_MODULE_PATH, 1048576
    )

    if sha(raw) != HMAC_MODULE_SHA256:
        raise ValueError("HMAC_MODULE_HASH_MISMATCH")

    m = types.ModuleType("datn_evidence_hmac")
    m.__file__ = str(HMAC_MODULE_PATH)

    exec(
        compile(raw, str(HMAC_MODULE_PATH), "exec"),
        m.__dict__
    )

    return m

def load_legacy_policy(hmac_module):
    raw = read_private_blob(
        LEGACY_POLICY_PATH, 4 * 1024 * 1024
    )

    if sha(raw) != LEGACY_POLICY_SHA256:
        raise ValueError("LEGACY_POLICY_HASH_MISMATCH")

    d = hmac_module.strict_load(raw)

    if (
        not isinstance(d, dict)
        or set(d) != {"schema", "created_at_utc", "case_ids"}
        or d["schema"] != "datn-evidence-legacy-v1"
        or not isinstance(d["created_at_utc"], str)
        or not isinstance(d["case_ids"], list)
    ):
        raise ValueError("INVALID_LEGACY_POLICY")

    cases = d["case_ids"]

    if any(
        not isinstance(case, str)
        or not re.fullmatch(
            r"KB13_[A-Za-z0-9_]{1,160}", case
        )
        for case in cases
    ):
        raise ValueError("INVALID_LEGACY_CASE_ID")

    if len(cases) != len(set(cases)):
        raise ValueError("DUPLICATE_LEGACY_CASE")

    return set(cases)

def evaluate(root, core, anchors):
    try:
        hm = load_hmac_module()
        legacy = load_legacy_policy(hm)

    except Exception as exc:
        row = error_record(
            "KB13_SYSTEM_HMAC_POLICY",
            "HMAC policy error: " + safe_exception(exc)
        )

        row.update({
            "hmac_policy": "SYSTEM_ERROR",
            "hmac_status": "NOT_VERIFIED",
            "hmac_result": "ERROR",
            "hmac_reason_code": "POLICY_OR_MODULE_INVALID"
        })

        return [row]

    rows = evaluate_v3(root, core, anchors)

    for r in rows:
        case = r["case_id"]

        r["anchor_verification_result"] = r["result"]
        r["anchor_verification_reason"] = r.get("reason")
        r["verifier_version"] = VERSION

        if case == "KB13_SYSTEM_INVENTORY":
            r["hmac_status"] = "NOT_VERIFIED"
            continue

        path = root / case
        sidecar = path / "manifest.hmac.json"

        r["hmac_policy"] = (
            "LEGACY" if case in legacy
            else "REQUIRED_NEW"
        )

        if (
            case in legacy
            and not sidecar.exists()
            and not sidecar.is_symlink()
        ):
            r.update({
                "hmac_status": "LEGACY_NOT_REQUIRED",
                "hmac_result": None,
                "hmac_reason_code": "LEGACY_CASE",
                "hmac_manifest_sha256": None,
                "hmac_evidence_status": "NOT_VERIFIED",
                "hmac_actual_sha256": None,
                "hmac_actual_size": None
            })

            continue

        result = hm.verify_case(
            path, case, HMAC_KEY_PATH
        )

        r.update({
            "hmac_status": result["hmac_status"],
            "hmac_result": result["result"],
            "hmac_reason_code": result["reason_code"],
            "hmac_manifest_sha256": result["manifest_sha256"],
            "hmac_evidence_status": result["evidence_status"],
            "hmac_actual_sha256": result["actual_sha256"],
            "hmac_actual_size": result["actual_size"]
        })

        if result["result"] == "FAIL":
            r["result"] = "FAIL"
            r["reason"] = (
                "HMAC verification failed: "
                + result["reason_code"]
            )

        elif result["result"] == "ERROR":
            if r["result"] != "FAIL":
                r["result"] = "ERROR"

                r["reason"] = (
                    "HMAC verification error: "
                    + result["reason_code"]
                )

        else:
            for field in (
                "manifest_sha256",
                "actual_sha256",
                "actual_size"
            ):
                old = r.get(field)
                new = result.get(field)

                if (
                    (old is not None and old != new)
                    or (
                        r["result"] == "PASS"
                        and old is None
                    )
                ):
                    r["result"] = "FAIL"
                    r["reason"] = "HMAC/core snapshot mismatch"
                    break

    return rows



def load_signed_forward_state(release, loader):
    import re

    path = release / "forward-state.bundle"

    raw = loader.read_private(
        path,
        loader.MAX_PACKAGE + loader.CERT_SIZE + loader.SIG_SIZE
    )

    offset = loader.CERT_SIZE + loader.SIG_SIZE

    if len(raw) <= offset:
        raise ValueError("SIGNED_STATE_SIZE")

    cert = raw[:loader.CERT_SIZE]
    sig = raw[loader.CERT_SIZE:offset]
    payload = raw[offset:]

    loader.verify_supplement_signature(
        payload, cert, sig
    )

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("STATE_DUPLICATE_KEY")
            result[key] = value
        return result

    state = json.loads(
        payload,
        object_pairs_hook=unique_pairs
    )

    fields = {
        "schema",
        "sequence",
        "head_sha256",
        "trusted_reference_count",
        "bundle_inventory",
        "created_at_utc"
    }

    if type(state) is not dict or set(state) != fields:
        raise ValueError("SIGNED_STATE_SCHEMA")

    if state["schema"] != "DATN_FORWARD_STATE_V1":
        raise ValueError("SIGNED_STATE_SCHEMA")

    created = state["created_at_utc"]
    if type(created) is not str or datetime.fromisoformat(created).utcoffset() is None:
        raise ValueError("SIGNED_STATE_TIME")

    count = state["sequence"]
    head = state["head_sha256"]

    if type(count) is not int or not 4 <= count <= 1000:
        raise ValueError("SIGNED_STATE_SEQUENCE")

    if type(head) is not str or not re.fullmatch(
        "[a-f0-9]{64}", head
    ):
        raise ValueError("SIGNED_STATE_HEAD")

    if count == 4 and head != FORWARD_HEAD:
        raise ValueError("SIGNED_STATE_BASELINE_HEAD")

    names = state["bundle_inventory"]

    if type(names) is not list or len(names) != count:
        raise ValueError("SIGNED_STATE_INVENTORY")

    if any(
        type(n) is not str or not re.fullmatch(
            "[a-f0-9]{64}\\.bundle", n
        )
        for n in names
    ):
        raise ValueError("SIGNED_STATE_INVENTORY")

    if names != sorted(names):
        raise ValueError("SIGNED_STATE_INVENTORY_ORDER")

    if len(set(names)) != count:
        raise ValueError("SIGNED_STATE_DUPLICATE_BUNDLE")

    actual = sorted(
        p.name for p in (release / "forward").iterdir()
    )

    if sorted(names) != actual:
        raise ValueError("SIGNED_STATE_INVENTORY_MISMATCH")

    total = state["trusted_reference_count"]

    if type(total) is not int or total < 119:
        raise ValueError("SIGNED_STATE_REFERENCE_COUNT")

    return state


def collect(root, release):
    try:
        forward, core, loader = load_components(release)
        anchors = loader.load_combined_registry(release/'registry')
        if len(anchors) != 101:
            raise ValueError('REGISTRY_COUNT_INVALID')
        state = load_signed_forward_state(release, loader)
        floor_dir = release/'forward'
        floor_head = FORWARD_HEAD
        if floor_head + '.bundle' not in state['bundle_inventory']:
            raise ValueError('SIGNED_STATE_BASELINE_MISSING')
        floor_raw = loader.read_private(
            floor_dir / (floor_head + '.bundle'),
            loader.MAX_PACKAGE + loader.CERT_SIZE + loader.SIG_SIZE
        )
        if sha(floor_raw) != floor_head:
            raise ValueError('SIGNED_STATE_BASELINE_DIGEST')
        floor_payload = floor_raw[loader.CERT_SIZE + loader.SIG_SIZE:]
        floor_batch = forward.parse(floor_payload)
        if floor_batch.get('sequence') != FORWARD_COUNT:
            raise ValueError('SIGNED_STATE_BASELINE_SEQUENCE')
        anchors = forward.load_chain(floor_dir, state['head_sha256'], state['sequence'], anchors, loader)
        if len(anchors) != state['trusted_reference_count']:
            raise ValueError('SIGNED_STATE_REFERENCE_COUNT')
    except Exception as e:
        return [error_record('KB13_SYSTEM_REGISTRY', 'ANCHOR: '+safe_exception(e))]
    try:
        return evaluate(root, core, anchors)
    except Exception as e:
        return [error_record('KB13_SYSTEM_INVENTORY', 'CASE_DIRECTORY: '+safe_exception(e))]

def append_history(path, rows):
    # Existing log is required; do not create, rotate, truncate or chmod it.
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o002:
        raise ValueError('UNSAFE_HISTORY_DIRECTORY')
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_mode & 0o002:
            raise ValueError('UNSAFE_HISTORY_FILE')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = path.lstat()
        if (s.st_dev,s.st_ino) != (current.st_dev,current.st_ino):
            raise ValueError('HISTORY_REPLACED')
        payload = ''.join(json.dumps(r, ensure_ascii=True, allow_nan=False)+'\n' for r in rows).encode('utf-8')
        view = memoryview(payload)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError('SHORT_HISTORY_WRITE')
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)

def execute(root, release, history):
    rows = collect(root, release)
    append_history(history, rows)
    return rows, int(any(r['result']=='ERROR' and not (r['case_id']=='KB13_20261203T023546Z_c6da4967' and r['reason']=='Trusted reference missing') for r in rows))

def main():
    if os.geteuid() != 0:
        raise SystemExit('ROOT_REQUIRED')
    try:
        rows, rc = execute(ROOT, RELEASE, HISTORY)
        for r in rows:
            print(json.dumps(r, ensure_ascii=True), flush=True)
        return rc
    except Exception as e:
        # If history cannot be written, signal failure via service stderr/exit.
        print('DATN_VERIFIER_RUNTIME_ERROR='+safe_exception(e), file=__import__('sys').stderr, flush=True)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
