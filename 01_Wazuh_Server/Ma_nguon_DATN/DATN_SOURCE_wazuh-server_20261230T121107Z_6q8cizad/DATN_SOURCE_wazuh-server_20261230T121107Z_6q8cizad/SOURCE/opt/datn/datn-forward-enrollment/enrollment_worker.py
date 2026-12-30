
import os
import re
import json
import gzip
import fcntl
import stat
import runpy
import hashlib
from pathlib import Path
from datetime import datetime, timezone, timedelta

ROOT = Path("/var/ossec/datn-evidence")
ALERTS = Path("/var/ossec/logs/alerts")

RUNNER = Path(
    "/var/tmp/datn-fwd06c-mkrt5wvr/"
    "datn-evidence-verifier-r2.py"
)

RELEASE = RUNNER.parent / "datn-verifier-v3"

RUNNER_SHA = (
    "c233b7f423c3383bf74b93f89e1c9699"
    "cd1a24f6ba3e5f98a684b08e97a5a54e"
)

WORKDIR = Path(__file__).absolute().parent

MAX_SCAN_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024 * 1024
MAX_CASES_PER_BATCH = 20

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def utc():
    return datetime.now(timezone.utc)

def timestamp(value):
    t = datetime.fromisoformat(value)
    need(t.utcoffset() is not None, "TIMEZONE_REQUIRED")
    return t.astimezone(timezone.utc)

def read_evidence(path, limit):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())

        need(
            stat.S_ISREG(s.st_mode)
            and s.st_uid == 0
            and s.st_nlink == 1
            and not s.st_mode & 0o022
            and 0 < s.st_size <= limit,
            "UNSAFE_EVIDENCE_FILE"
        )

        raw = f.read(limit + 1)

        need(len(raw) <= limit, "EVIDENCE_SIZE_LIMIT")
        return raw

def snapshot(directory):
    s = directory.lstat()

    need(
        stat.S_ISDIR(s.st_mode)
        and s.st_uid == 0
        and not s.st_mode & 0o022,
        "UNSAFE_CASE_DIRECTORY"
    )

    return {
        name: read_evidence(directory / name, limit)
        for name, limit in {
            "alert.json": 16777216,
            "manifest.json": 1048576,
            "manifest.hmac.json": 1048576
        }.items()
    }

def source_rows(alert_time):

    # Scan daily archives only, including adjacent dates.
    # Do not count duplicate copies from live alerts.json.

    months = (
        "Jan", "Feb", "Mar", "Apr",
        "May", "Jun", "Jul", "Aug",
        "Sep", "Oct", "Nov", "Dec"
    )

    scanned = 0
    files = []

    for offset in (-1, 0, 1):
        day = alert_time + timedelta(days=offset)

        rel = (
            f"{day.year}/{months[day.month-1]}/"
            f"ossec-alerts-{day.day:02d}.json"
        )

        for suffix in ("", ".gz"):
            path = ALERTS / (rel + suffix)

            if path.exists():
                files.append(path)

    need(files, "SOURCE_ARCHIVE_NOT_READY")

    for path in files:

        need(
            not path.is_symlink()
            and path.is_file(),
            "UNSAFE_SOURCE_ARCHIVE"
        )

        opener = gzip.open if path.suffix == ".gz" else open

        with opener(path, "rb") as f:
            line_no = 0

            while True:
                raw = f.readline(MAX_LINE_BYTES + 1)

                if not raw:
                    break

                line_no += 1
                scanned += len(raw)

                need(
                    len(raw) <= MAX_LINE_BYTES,
                    "SOURCE_LINE_LIMIT"
                )

                need(
                    scanned <= MAX_SCAN_BYTES,
                    "SOURCE_SCAN_LIMIT"
                )

                # A partially written final record is retried
                # on a later cycle rather than enrolled.
                need(
                    raw.endswith(b"\n"),
                    "SOURCE_RECORD_INCOMPLETE"
                )

                if raw.strip():
                    yield (
                        str(path.relative_to(ALERTS)),
                        line_no,
                        raw
                    )

def write_pending(path, raw):

    temp = path.with_suffix(".tmp")

    with temp.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

    # Publish without overwriting an existing pending batch.
    os.link(temp, path)
    temp.unlink()

    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)

    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def cycle():

    need(os.geteuid() == 0, "ROOT_REQUIRED")

    need(
        sha(RUNNER.read_bytes()) == RUNNER_SHA,
        "RUNNER_PIN_MISMATCH"
    )

    v = runpy.run_path(
        str(RUNNER),
        run_name="enrollment_worker"
    )

    forward, core, loader = v["load_components"](RELEASE)

    state = v["load_signed_forward_state"](
        RELEASE, loader
    )

    base = loader.load_combined_registry(
        RELEASE / "registry"
    )

    anchors = forward.load_chain(
        RELEASE / "forward",
        state["head_sha256"],
        state["sequence"],
        base,
        loader
    )

    need(
        len(anchors) == state["trusted_reference_count"],
        "REFERENCE_COUNT_MISMATCH"
    )

    rows = v["collect"](ROOT, RELEASE)

    need(
        not any(
            r["case_id"].startswith("KB13_SYSTEM_")
            for r in rows
        ),
        "VERIFIER_SYSTEM_ERROR"
    )

    policy = json.loads(
        (WORKDIR / "enrollment-policy.json").read_bytes()
    )

    cutoff = timestamp(policy["activation_utc"])

    pending = WORKDIR / "pending-forward.json"

    print("CURRENT_SEQUENCE=" + str(state["sequence"]))
    print("TRUSTED_REFERENCES=" + str(len(anchors)))
    print("ACTIVATION_UTC=" + cutoff.isoformat())

    if pending.exists() or pending.is_symlink():
        print("WORKER_RESULT=PENDING_BATCH_EXISTS")
        print("NEW_BATCH_CREATED=NO")
        return

    hm = v["load_hmac_module"]()
    legacy = v["load_legacy_policy"](hm)

    entries = []
    skipped = []
    inspected = 0

    for row in rows:

        case = row["case_id"]

        if case in anchors:
            continue

        inspected += 1

        try:

            need(
                case not in legacy
                and case not in (forward.HOLD, forward.TAMPER),
                "LEGACY_OR_HELD"
            )

            need(
                re.fullmatch(
                    r"KB13_[A-Za-z0-9_]{1,160}",
                    case
                ) is not None,
                "INVALID_CASE_ID"
            )

            need(
                row.get("result") == "ERROR"
                and row.get("reference_policy") == "UNENROLLED"
                and row.get("anchor_status") == "MISSING"
                and row.get("hmac_policy") == "REQUIRED_NEW"
                and row.get("hmac_result") == "PASS"
                and row.get("hmac_status") == "MATCH"
                and row.get("hmac_evidence_status") == "MATCH",
                "NOT_ELIGIBLE"
            )

            directory = ROOT / case

            first = snapshot(directory)

            alert = forward.parse(first["alert.json"])

            alert_time = timestamp(alert["timestamp"])

            need(
                cutoff <= alert_time <= utc(),
                "OUTSIDE_ENROLLMENT_WINDOW"
            )

            verified = hm.verify_case(
                directory,
                case,
                v["HMAC_KEY_PATH"]
            )

            need(
                verified["result"] == "PASS"
                and verified["hmac_status"] == "MATCH"
                and verified["evidence_status"] == "MATCH"
                and verified["manifest_sha256"]
                    == sha(first["manifest.json"])
                and verified["actual_sha256"]
                    == sha(first["alert.json"])
                and verified["actual_size"]
                    == len(first["alert.json"]),
                "HMAC_SNAPSHOT_MISMATCH"
            )

            entry = forward.prepare_entry(
                case,
                first["manifest.json"],
                first["alert.json"],
                source_rows(alert_time),
                anchors
            )

            need(
                snapshot(directory) == first,
                "EVIDENCE_CHANGED_DURING_SCAN"
            )

            entry["enrollment_type"] = "FORWARD_AUTO"

            forward.validate_entry(entry)

            entries.append(entry)

            print("ELIGIBLE_CASE=" + case)

            if len(entries) >= MAX_CASES_PER_BATCH:
                break

        except Exception as exc:

            skipped.append({
                "case_id": case,
                "reason": str(exc)[:200]
            })

    print("UNENROLLED_INSPECTED=" + str(inspected))
    print("ELIGIBLE_CASES=" + str(len(entries)))

    for item in skipped:
        print("SKIPPED=" + json.dumps(item))

    if not entries:
        print("WORKER_RESULT=NO_ELIGIBLE_CASES")
        print("NEW_BATCH_CREATED=NO")
        return

    batch = {
        "schema": "DATN_EVIDENCE_FORWARD_V1",
        "scope": "PRODUCTION_FORWARD_ENROLLMENT",
        "created_at_utc": utc().isoformat(),
        "signing_policy": "AUTOMATED_POLICY_VALIDATED",
        "historical_integrity_claim": False,
        "previous_bundle_sha256": state["head_sha256"],
        "sequence": state["sequence"] + 1,
        "entry_count": len(entries),
        "entries": entries
    }

    raw = forward.canonical(batch)

    need(
        len(raw) <= forward.MAX,
        "PACKAGE_SIZE_LIMIT"
    )

    forward.parse_batch(
        raw,
        state["head_sha256"],
        state["sequence"] + 1,
        anchors
    )

    write_pending(pending, raw)

    print("PENDING_PATH=" + str(pending))
    print("PENDING_SHA256=" + sha(raw))
    print("PENDING_ENTRIES=" + str(len(entries)))
    print("WORKER_RESULT=WAITING_FOR_SIGNATURE")
    print("NEW_BATCH_CREATED=YES")

def main():

    os.umask(0o077)

    lock = WORKDIR / "worker.lock"

    fd = os.open(
        lock,
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
        0o600
    )

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cycle()
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()
