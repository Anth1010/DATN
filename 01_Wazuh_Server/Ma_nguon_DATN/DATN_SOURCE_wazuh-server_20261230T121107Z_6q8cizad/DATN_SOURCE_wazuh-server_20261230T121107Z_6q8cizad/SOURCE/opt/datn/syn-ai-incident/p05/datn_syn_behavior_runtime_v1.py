
import os
import re
import json
import stat
import copy
import types
import hashlib
import tempfile
from pathlib import Path
from functools import lru_cache
from datetime import timedelta

from datn_syn_history_reader_v1 import read_history, unique_keys
from datn_syn_behavior_gate_v1 import evaluate, parse_time

VERIFIER = Path("/opt/datn/datn-evidence-verifier.py")

VERIFIER_SHA256 = (
    'c233b7f423c3383bf74b93f89e1c9699cd1a24f6ba3e5f98a684b08e97a5a54e'
)

SCHEMA = "DATN_SYN_BEHAVIOR_DECISION_V1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

@lru_cache(maxsize=1)
def hmac_context():
    st = VERIFIER.lstat()

    require(
        VERIFIER.resolve() == VERIFIER
        and stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and st.st_mode & 0o077 == 0,
        "UNSAFE_VERIFIER_FILE"
    )

    raw = VERIFIER.read_bytes()

    require(
        sha(raw) == VERIFIER_SHA256,
        "VERIFIER_INTEGRITY_MISMATCH"
    )

    v = types.ModuleType("p05_pinned_verifier")
    v.__file__ = str(VERIFIER)

    exec(compile(raw, str(VERIFIER), "exec"), v.__dict__)

    hm = v.load_hmac_module()

    return hm, v.load_legacy_policy(hm), v.HMAC_KEY_PATH

def check_hmac(directory, data, context=None):
    hm, legacy, key = context or hmac_context()

    sidecar = directory / "manifest.hmac.json"

    if (
        directory.name in legacy
        and not sidecar.exists()
        and not sidecar.is_symlink()
    ):
        return {
            "policy": "LEGACY",
            "status": "LEGACY_NOT_REQUIRED",
            "result": None
        }

    result = hm.verify_case(
        directory, directory.name, key
    )

    require(
        result["result"] == "PASS"
        and result["hmac_status"] == "MATCH"
        and result["evidence_status"] == "MATCH",
        "P05_HMAC_NOT_PASS"
    )

    require(
        result["manifest_sha256"]
        == data["evidence_manifest_sha256"]
        and result["actual_sha256"]
        == data["evidence_sha256"],
        "P05_HMAC_SNAPSHOT_MISMATCH"
    )

    return {
        "policy": (
            "LEGACY" if directory.name in legacy
            else "REQUIRED_NEW"
        ),
        "status": "MATCH",
        "result": "PASS",
        "manifest_sha256": result["manifest_sha256"]
    }

def binding(data, evidence_id):
    return {
        "case_id": data["case_id"],
        "evidence_alert_id": evidence_id,
        "evidence_sha256": data["evidence_sha256"],
        "manifest_sha256": data["evidence_manifest_sha256"],
        "verification_sha256": data["verification_sha256"],
        "hmac": data["p05_hmac"]
    }

def safe_directory(path):
    st = path.lstat()

    require(
        path.resolve() == path
        and stat.S_ISDIR(st.st_mode)
        and st.st_uid == 0
        and st.st_mode & 0o077 == 0,
        "UNSAFE_DECISION_DIRECTORY"
    )

def decision_path(root, case_id, create=False):
    require(
        re.fullmatch(r"KB13_[A-Za-z0-9_]{1,160}", case_id),
        "INVALID_CASE_ID"
    )

    safe_directory(root)

    folder = root / "behavior-decisions"

    if create:
        folder.mkdir(mode=0o700, exist_ok=True)

    if folder.exists() or folder.is_symlink():
        safe_directory(folder)

    return folder / (case_id + ".json")

def load_decision(path):
    st = path.lstat()

    require(
        stat.S_ISREG(st.st_mode)
        and not path.is_symlink()
        and st.st_uid == 0
        and st.st_nlink == 1
        and st.st_mode & 0o077 == 0
        and st.st_size <= 1024 * 1024,
        "UNSAFE_DECISION_FILE"
    )

    raw = path.read_bytes()
    obj = json.loads(raw, object_pairs_hook=unique_keys)

    require(
        obj["schema"] == SCHEMA,
        "INVALID_DECISION_SCHEMA"
    )

    return obj, sha(raw)

def cached_action(root, data, event, now, rate_ok):
    path = decision_path(root, data["case_id"])

    if not path.exists() and not path.is_symlink():
        return None

    obj, _ = load_decision(path)

    require(
        obj["binding"] == binding(data, event["id"]),
        "DECISION_EVIDENCE_CHANGED"
    )

    observed = parse_time(obj["observed_at_utc"])

    require(observed <= now, "DECISION_TIME_INVALID")

    status = obj["behavior"]["decision"]

    if status == "SUPPRESS":
        return "P05_SUPPRESS"

    if status == "REVIEW":
        if now < observed + timedelta(seconds=60):
            return "P05_REVIEW_WAIT"
        return None

    if status == "ESCALATE":
        return None if rate_ok else "RATE_LIMIT"

    raise ValueError("UNKNOWN_DECISION")

def decide(log, data, evidence, resolution, now):
    current = copy.deepcopy(evidence)
    current["id"] = resolution["source_alert_id"]

    rows, refs, meta = read_history(current, log, now)

    expected = resolution["source_line_sha256"]

    exact = [
        ref for row, ref in zip(rows, refs)
        if row == current and ref["line_sha256"] == expected
    ]

    conflicts = any(
        row.get("id") == current["id"] and row != current
        for row in rows
    )

    source_verified = (
        bool(exact)
        and meta["current_found"]
        and not meta["current_conflict"]
        and not conflicts
    )

    result = evaluate(
        current, rows,
        meta["history_complete"],
        exclude_ids=(resolution["evidence_alert_id"],)
    )

    if not source_verified:
        result["decision"] = "REVIEW"
        result["reason_code"] = "CURRENT_SOURCE_NOT_CONFIRMED"

    selected_ids = {
        ref["alert_id"]
        for ref in (
            result["syn_references"] + result["ssh_references"]
        )
    }

    selected = {}

    for ref in refs:
        aid = ref["alert_id"]

        if aid in selected_ids and aid not in selected:
            selected[aid] = ref

    return {
        "schema": SCHEMA,
        "observed_at_utc": now.isoformat(),
        "binding": binding(data, evidence["id"]),
        "source_alert_id": current["id"],
        "source_line_sha256": expected,
        "current_source_verified": source_verified,
        "behavior": result,
        "history_sources": meta["sources"],
        "history_issues": meta["issues"],
        "context_references": list(selected.values())
    }

def persist(root, record):
    path = decision_path(
        root, record["binding"]["case_id"], create=True
    )

    if path.exists() or path.is_symlink():
        previous, digest = load_decision(path)

        require(
            previous["binding"] == record["binding"],
            "DECISION_BINDING_CONFLICT"
        )

        if previous["behavior"]["decision"] == "SUPPRESS":
            require(previous == record, "TERMINAL_DECISION_CONFLICT")
            return digest

    raw = (
        json.dumps(
            record, sort_keys=True,
            ensure_ascii=True, allow_nan=False
        ) + "\n"
    ).encode()

    fd, name = tempfile.mkstemp(
        prefix=".decision-", dir=path.parent
    )

    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())

        os.replace(name, path)

        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)

        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    finally:
        if os.path.exists(name):
            os.unlink(name)

    saved, digest = load_decision(path)

    require(saved == record, "DECISION_WRITE_MISMATCH")

    return digest

def ai_context(record, digest):
    behavior = record["behavior"]

    require(
        behavior["decision"] == "ESCALATE"
        and record["current_source_verified"],
        "AI_NOT_AUTHORIZED"
    )

    return {
        "decision": "ESCALATE",
        "decision_sha256": digest,
        "reason_code": behavior["reason_code"],
        "window_seconds": behavior["window_seconds"],
        "previous_syn_count": behavior["previous_syn_count"],
        "previous_ssh_count": behavior["previous_ssh_count"],
        "history_complete": behavior["history_complete"],
        "syn_references": behavior["syn_references"],
        "ssh_references": behavior["ssh_references"]
    }
