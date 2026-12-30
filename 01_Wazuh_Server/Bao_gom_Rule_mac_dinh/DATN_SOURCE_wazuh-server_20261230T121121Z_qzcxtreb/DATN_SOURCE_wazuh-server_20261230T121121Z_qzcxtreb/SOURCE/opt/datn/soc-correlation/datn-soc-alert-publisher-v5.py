
import fcntl
import grp
import hashlib
import json
import multiprocessing as mp
import os
import runpy
import socket
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path("/opt/datn/soc-correlation")
V4 = BASE / "datn-soc-alert-publisher-v4.py"

INCIDENTS = Path("/var/ossec/datn-incidents/auto")
EVIDENCE = Path("/var/ossec/datn-evidence")
LOG = Path("/var/ossec/logs/datn-multistage-correlation.jsonl")

CONF = Path("/var/ossec/etc/ossec.conf")
RULE = Path("/var/ossec/etc/rules/datn_multistage_correlation.xml")

V4_SHA = "f359d5a3db058ad27f8396290432c11cb6537c16d5dcbca36ae9384dfd1161de"
CONF_SHA = "693cb96e970777ae7b6070863cc999469925a938124451f7bb07c27b44bfa114"
RULE_SHA = "584e52fa8aca127e1aee665807394241573b36a39932f053c30124b38110af4d"

MAX_LOG = 1048576
MAX_FILES = 128

def fail(reason):
    raise RuntimeError(reason)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def check_source(path, expected):
    if path.is_symlink() or not path.is_file():
        fail("INVALID_COMPONENT:" + str(path))

    if digest(path.read_bytes()) != expected:
        fail("INTEGRITY_MISMATCH:" + str(path))

def load_v4():
    check_source(V4, V4_SHA)

    library = runpy.run_path(
        str(V4),
        run_name="datn_v4_library"
    )

    return (
        library["validate_incident"],
        library["safe_read"],
        library["decide"]
    )

def verify_binding(incident_path, evidence_root, safe_read):
    incident = json.loads(safe_read(incident_path))

    for link in incident["evidence_links"]:
        case = evidence_root / link["case_id"]

        if case.is_symlink() or not case.is_dir():
            fail("UNSAFE_CASE_DIRECTORY")

        raw = safe_read(case / "alert.json")
        verification = json.loads(
            safe_read(case / "verification.json")
        )

        alert_sha = digest(raw)

        if (
            not isinstance(verification, dict)
            or verification.get("result") != "PASS"
            or verification.get("expected_sha256") != alert_sha
            or verification.get("actual_sha256") != alert_sha
            or link.get("alert_sha256") != alert_sha
        ):
            fail("VERIFIER_ALERT_HASH_MISMATCH")

def parse_records(raw):
    if raw and not raw.endswith(b"\n"):
        fail("INCOMPLETE_JSONL")

    records = {}

    for line in raw.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            fail("CORRUPTED_JSONL")

        if not isinstance(item, dict):
            fail("INVALID_LOG_OBJECT")

        incident_id = item.get("datn_soc_incident_id")
        content_hash = item.get("datn_soc_incident_sha256")
        record_type = item.get("datn_soc_record_type")

        if (
            not isinstance(incident_id, str)
            or not incident_id.startswith("DATN_AUTO_")
            or not isinstance(content_hash, str)
            or len(content_hash) != 64
            or any(
                c not in "0123456789abcdef"
                for c in content_hash
            )
            or record_type not in (
                "HISTORICAL_BACKFILL",
                "LIVE_CORRELATED"
            )
        ):
            fail("INVALID_LOG_IDENTITY")

        if incident_id in records:
            fail("DUPLICATE_PUBLISHED_INCIDENT")

        records[incident_id] = content_hash

    return records

def check_directory(path):
    if path.is_symlink() or not path.is_dir():
        fail("UNSAFE_DIRECTORY:" + str(path))

def scan_locked(
    log_path,
    incident_root,
    evidence_root,
    now,
    publish=False,
    strict=True
):
    validate, safe_read, decide = load_v4()

    check_directory(incident_root)
    check_directory(evidence_root)

    if log_path.is_symlink() or not log_path.is_file():
        fail("INVALID_LOG_FILE")

    flags = (
        os.O_RDWR
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
    )

    fd = os.open(log_path, flags)

    counts = {
        "CREATED": 0,
        "ALREADY_PUBLISHED": 0,
        "NOT_ELIGIBLE_FOR_LIVE": 0,
        "READY_LIVE": 0
    }

    with os.fdopen(fd, "r+b", buffering=0) as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

        info = os.fstat(f.fileno())
        current = log_path.lstat()

        expected_mode = 0o640 if strict else 0o600

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != expected_mode
            or info.st_ino != current.st_ino
            or info.st_dev != current.st_dev
            or info.st_size > MAX_LOG
        ):
            fail("UNSAFE_LOG_METADATA")

        if strict:
            wazuh_gid = grp.getgrnam("wazuh").gr_gid

            if info.st_gid != wazuh_gid:
                fail("INVALID_LOG_GROUP")

        f.seek(0)
        raw = f.read(MAX_LOG + 1)

        if len(raw) > MAX_LOG:
            fail("LOG_SIZE_LIMIT")

        published = parse_records(raw)

        paths = sorted(
            incident_root.glob("DATN_AUTO_*.json")
        )

        if len(paths) > MAX_FILES:
            fail("TOO_MANY_INCIDENTS")

        for path in paths:
            event, last = validate(
                path, evidence_root
            )

            verify_binding(
                path, evidence_root, safe_read
            )

            action = decide(
                event, last, published, now
            )

            if action == "READY_LIVE" and publish:
                payload = json.dumps(
                    event,
                    separators=(",", ":"),
                    ensure_ascii=False
                ).encode("utf-8") + b"\n"

                if (
                    len(payload) > 4096
                    or payload.count(b"\n") != 1
                ):
                    fail("INVALID_PAYLOAD")

                if len(raw) + len(payload) > MAX_LOG:
                    fail("LOG_CAPACITY_EXCEEDED")

                written = f.write(payload)

                if written != len(payload):
                    fail("INCOMPLETE_LOG_WRITE")

                os.fsync(f.fileno())

                raw += payload

                published[
                    event["datn_soc_incident_id"]
                ] = event["datn_soc_incident_sha256"]

                action = "CREATED"

            counts[action] += 1

        if publish:
            if f.seek(0, os.SEEK_END) != len(raw):
                fail("POST_WRITE_SIZE_MISMATCH")

        counts["SCANNED"] = len(paths)

    return counts

def concurrent_worker(log_path, now, queue):
    try:
        result = scan_locked(
            Path(log_path),
            INCIDENTS,
            EVIDENCE,
            now,
            publish=True,
            strict=False
        )

        queue.put(("OK", result))

    except Exception as exc:
        queue.put(("ERROR", str(exc)))

def self_test():
    validate, safe_read, decide = load_v4()

    check_directory(INCIDENTS)
    check_directory(EVIDENCE)

    published = parse_records(safe_read(LOG))

    files = sorted(
        INCIDENTS.glob("DATN_AUTO_*.json")
    )

    if len(files) != 1:
        fail("REFERENCE_INCIDENT_COUNT_CHANGED")

    incident = files[0]

    event, last = validate(
        incident, EVIDENCE
    )

    verify_binding(
        incident, EVIDENCE, safe_read
    )

    decision = decide(
        event,
        last,
        published,
        datetime.now(timezone.utc)
    )

    if decision != "ALREADY_PUBLISHED":
        fail("HISTORICAL_DUPLICATE_NOT_REJECTED")

    print("PRODUCTION_INCIDENT_ALREADY_PUBLISHED=PASS")
    print("VERIFIER_ALERT_BINDING=PASS")

    source = json.loads(safe_read(incident))

    with tempfile.TemporaryDirectory(
        prefix="datn-v5-isolated-"
    ) as temporary:
        folder = Path(temporary)

        test_log = folder / "test.jsonl"

        fd = os.open(
            test_log,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )
        os.close(fd)

        simulated_now = last + timedelta(
            seconds=120
        )

        queue = mp.Queue()

        workers = [
            mp.Process(
                target=concurrent_worker,
                args=(str(test_log), simulated_now, queue)
            )
            for _ in range(2)
        ]

        for worker in workers:
            worker.start()

        for worker in workers:
            worker.join(timeout=30)

            if worker.is_alive():
                worker.terminate()
                worker.join()
                fail("CONCURRENT_WORKER_TIMEOUT")

            if worker.exitcode != 0:
                fail("CONCURRENT_WORKER_FAILED")

        outcomes = [
            queue.get(timeout=5)
            for _ in workers
        ]

        if any(
            kind != "OK"
            for kind, _ in outcomes
        ):
            fail("CONCURRENT_TEST_ERROR:" + repr(outcomes))

        created = sum(
            result["CREATED"]
            for _, result in outcomes
        )

        duplicates = sum(
            result["ALREADY_PUBLISHED"]
            for _, result in outcomes
        )

        records = parse_records(
            test_log.read_bytes()
        )

        if (
            created != 1
            or duplicates != 1
            or len(records) != 1
        ):
            fail("CONCURRENT_DEDUPLICATION_FAILED")

        print("CONCURRENT_WRITERS=2")
        print("ISOLATED_CREATED=1")
        print("ISOLATED_ALREADY_PUBLISHED=1")
        print("CONCURRENT_DEDUPLICATION=PASS")

        old_log = folder / "old.jsonl"

        fd = os.open(
            old_log,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )
        os.close(fd)

        old_result = scan_locked(
            old_log,
            INCIDENTS,
            EVIDENCE,
            last + timedelta(seconds=1200),
            publish=True,
            strict=False
        )

        if (
            old_result["NOT_ELIGIBLE_FOR_LIVE"] != 1
            or old_log.stat().st_size != 0
        ):
            fail("STALE_INCIDENT_WAS_PUBLISHED")

        print("STALE_INCIDENT_SUPPRESSED=PASS")

        # Verify that a false PASS cannot bypass
        # the binding to the actual alert.json hash.
        import shutil

        test_incidents = folder / "incidents"
        test_evidence = folder / "evidence"

        test_incidents.mkdir()
        test_evidence.mkdir()

        incident_copy = test_incidents / incident.name

        shutil.copyfile(
            incident, incident_copy
        )

        for link in source["evidence_links"]:
            case = test_evidence / link["case_id"]
            case.mkdir()

            for filename in (
                "manifest.json",
                "alert.json",
                "verification.json"
            ):
                shutil.copyfile(
                    EVIDENCE / link["case_id"] / filename,
                    case / filename
                )

        first_case = source["evidence_links"][0]["case_id"]

        verifier = (
            test_evidence
            / first_case
            / "verification.json"
        )

        altered = json.loads(
            verifier.read_bytes()
        )

        altered["expected_sha256"] = "0" * 64
        altered["actual_sha256"] = "0" * 64

        verifier.write_text(
            json.dumps(altered),
            encoding="utf-8"
        )

        try:
            verify_binding(
                incident_copy,
                test_evidence,
                safe_read
            )
        except RuntimeError as exc:
            rejected = (
                str(exc)
                == "VERIFIER_ALERT_HASH_MISMATCH"
            )
        else:
            rejected = False

        if not rejected:
            fail("FALSE_PASS_VERIFIER_ACCEPTED")

        print("FALSE_PASS_VERIFIER_REJECTED=PASS")

    print("PUBLISHER_V5_SELF_TEST=PASS")
    print("TEMP_TEST_FILES_REMOVED=YES")
    print("PRODUCTION_LOG_MODIFIED=NO")

def main():
    if socket.gethostname().split(".")[0] != "wazuh-server":
        fail("WRONG_MACHINE")

    if os.geteuid() != 0:
        fail("ROOT_REQUIRED")

    check_source(CONF, CONF_SHA)
    check_source(RULE, RULE_SHA)

    if sys.argv[1:] == ["--self-test"]:
        print("MODE=ISOLATED_SELF_TEST")

        before = digest(LOG.read_bytes())

        self_test()

        if digest(LOG.read_bytes()) != before:
            fail("PRODUCTION_LOG_CHANGED_DURING_TEST")

    elif sys.argv[1:] == ["--run"]:
        print("MODE=AUTOMATIC_LIVE_PUBLISH")

        manager = subprocess.run(
            ["systemctl", "is-active", "wazuh-manager"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if (
            manager.returncode != 0
            or manager.stdout.strip() != "active"
        ):
            fail("MANAGER_NOT_ACTIVE")

        result = scan_locked(
            LOG,
            INCIDENTS,
            EVIDENCE,
            datetime.now(timezone.utc),
            publish=True,
            strict=True
        )

        for key, value in result.items():
            print(key + "=" + str(value))

    else:
        fail("INVALID_MODE")

if __name__ == "__main__":
    main()
