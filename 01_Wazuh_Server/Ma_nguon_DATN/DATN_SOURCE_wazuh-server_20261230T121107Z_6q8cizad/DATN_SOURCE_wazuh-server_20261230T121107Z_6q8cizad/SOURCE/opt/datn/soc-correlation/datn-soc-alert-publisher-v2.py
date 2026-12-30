
import fcntl
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

V1 = Path(
    "/opt/datn/soc-correlation/datn-soc-alert-publisher-v1.py"
)

EXPECTED_V1 = (
    "d5dd86629219667cce659cc9f21a856456d11f1b0b248bebd7b919e270d0fd9b"
)

INCIDENT_ID = (
    "DATN_AUTO_20261123T190117Z_b593454be184ef83"
)

INCIDENT_SHA = (
    "20b2c765a08eaf2d13e5feef9649ca2200d78a983641f9cf1dd6732ff8cb8980"
)

MAX_LOG_BYTES = 1024 * 1024

def abort(reason):
    raise RuntimeError(reason)

def validated_payload():
    if V1.is_symlink() or not V1.is_file():
        abort("INVALID_V1")

    actual = hashlib.sha256(V1.read_bytes()).hexdigest()

    if actual != EXPECTED_V1:
        abort("V1_INTEGRITY_MISMATCH")

    result = subprocess.run(
        [
            sys.executable,
            "-B",
            str(V1),
            INCIDENT_ID,
            INCIDENT_SHA,
        ],
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )

    if result.returncode != 0:
        abort("V1_VALIDATION_FAILED")

    required = (
        "INCIDENT_INTEGRITY=PASS",
        "MANIFESTS_VERIFIED=2",
        "ALERT_FILES_VERIFIED=2",
        "CORRELATION_VERIFIED=PASS",
        "VALIDATED_RECORD=YES",
        "PRODUCTION_ALERT_EMITTED=NO",
    )

    lines = result.stdout.splitlines()

    if not all(value in lines for value in required):
        abort("INCOMPLETE_V1_VALIDATION")

    previews = [
        line[len("EVENT_PREVIEW="):]
        for line in lines
        if line.startswith("EVENT_PREVIEW=")
    ]

    if len(previews) != 1:
        abort("INVALID_PREVIEW_COUNT")

    event = json.loads(previews[0])

    if not isinstance(event, dict):
        abort("INVALID_EVENT")

    expected = {
        "datn_soc_schema": "v1",
        "datn_soc_event": "CORRELATED",
        "datn_soc_record_type": "HISTORICAL_BACKFILL",
        "datn_soc_incident_id": INCIDENT_ID,
        "datn_soc_agent": "002",
        "datn_soc_source_ip": "192.168.56.10",
        "datn_soc_scan_rule": "100201",
        "datn_soc_ssh_rule": "100300",
        "datn_soc_window_seconds": 180,
        "datn_soc_evidence_count": 2,
        "datn_soc_incident_sha256": INCIDENT_SHA,
    }

    if set(event) != set(expected) | {"datn_soc_delta_seconds"}:
        abort("UNEXPECTED_EVENT_FIELDS")

    for key, value in expected.items():
        if event.get(key) != value:
            abort("EVENT_FIELD_MISMATCH:" + key)

    if (
        type(event.get("datn_soc_delta_seconds")) not in (int, float)
        or abs(event["datn_soc_delta_seconds"] - 107.888) > 0.001
    ):
        abort("INVALID_CORRELATION_DELTA")

    payload = json.dumps(
        event,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8") + b"\n"

    if len(payload) > 4096 or payload.count(b"\n") != 1:
        abort("INVALID_PAYLOAD_FORMAT")

    return payload

def append_once(path, payload):
    if path.is_symlink():
        abort("SYMLINK_REJECTED")

    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
    )

    fd = os.open(path, flags, 0o600)

    with os.fdopen(fd, "r+b", buffering=0) as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

        info = os.fstat(f.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or info.st_size > MAX_LOG_BYTES
        ):
            abort("UNSAFE_LOG_FILE")

        f.seek(0)
        existing = f.read(MAX_LOG_BYTES + 1)

        if len(existing) > MAX_LOG_BYTES:
            abort("LOG_SIZE_LIMIT")

        if existing and not existing.endswith(b"\n"):
            abort("INCOMPLETE_EXISTING_LOG")

        expected = json.loads(payload)

        for line in existing.splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                abort("CORRUPTED_LOG")

            if not isinstance(record, dict):
                abort("INVALID_LOG_RECORD")

            if (
                record.get("datn_soc_incident_id")
                == expected["datn_soc_incident_id"]
                and record.get("datn_soc_record_type")
                == expected["datn_soc_record_type"]
            ):
                if line + b"\n" != payload:
                    abort("DUPLICATE_CONTENT_MISMATCH")

                return "ALREADY_EXISTS"

        if len(existing) + len(payload) > MAX_LOG_BYTES:
            abort("LOG_CAPACITY_EXCEEDED")

        f.write(payload)
        os.fsync(f.fileno())

        return "CREATED"

def main():
    if socket.gethostname().split(".")[0] != "wazuh-server":
        abort("WRONG_MACHINE")

    if sys.argv[1:] != ["--self-test"]:
        abort("ONLY_SELF_TEST_SUPPORTED")

    if os.geteuid() != 0:
        abort("ROOT_REQUIRED")

    print("MODE=ISOLATED_SELF_TEST")

    payload = validated_payload()

    print("V1_VALIDATION=PASS")
    print("PAYLOAD_BYTES=" + str(len(payload)))

    with tempfile.TemporaryDirectory(
        prefix="datn-soc-publisher-test-"
    ) as directory:
        folder = Path(directory)
        logfile = folder / "test.jsonl"

        first = append_once(logfile, payload)
        second = append_once(logfile, payload)

        print("FIRST_WRITE=" + first)
        print("SECOND_WRITE=" + second)

        if first != "CREATED" or second != "ALREADY_EXISTS":
            abort("DEDUPLICATION_FAILED")

        raw = logfile.read_bytes()

        if raw != payload:
            abort("LOG_CONTENT_MISMATCH")

        print("LOG_RECORD_COUNT=1")
        print("LOG_CONTENT_INTEGRITY=PASS")

        bad_event = json.loads(payload)
        bad_event["datn_soc_evidence_count"] = 1

        bad_payload = json.dumps(
            bad_event, separators=(",", ":")
        ).encode() + b"\n"

        try:
            append_once(logfile, bad_payload)
        except RuntimeError as exc:
            collision_rejected = (
                str(exc) == "DUPLICATE_CONTENT_MISMATCH"
            )
        else:
            collision_rejected = False

        print(
            "CONFLICTING_DUPLICATE_REJECTED=" +
            str(collision_rejected)
        )

        if not collision_rejected:
            abort("CONFLICT_REJECTION_FAILED")

        symlink = folder / "unsafe.jsonl"
        symlink.symlink_to(logfile)

        try:
            append_once(symlink, payload)
        except (RuntimeError, OSError):
            symlink_rejected = True
        else:
            symlink_rejected = False

        print("SYMLINK_REJECTED=" + str(symlink_rejected))

        if not symlink_rejected:
            abort("SYMLINK_TEST_FAILED")

    print("SELF_TEST=PASS")
    print("TEMP_TEST_FILES_REMOVED=YES")
    print("PRODUCTION_LOG_WRITTEN=NO")
    print("PRODUCTION_ALERT_EMITTED=NO")

if __name__ == "__main__":
    main()
