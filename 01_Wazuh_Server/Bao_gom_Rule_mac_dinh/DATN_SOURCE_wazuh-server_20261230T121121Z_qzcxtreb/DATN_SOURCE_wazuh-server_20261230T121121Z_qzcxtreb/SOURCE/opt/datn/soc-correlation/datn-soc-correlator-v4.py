#!/usr/bin/python3 -I
"""DATN SOC correlation V4: deterministic records and strict checks."""

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import stat
import tempfile

from datetime import datetime, timedelta, timezone
from pathlib import Path

V3 = Path(
    "/opt/datn/soc-correlation/datn-soc-correlator-v3.py"
)

V3_SHA = (
    "7935d3ed7de498eda7235b8103db1ce9dc3bf7429a5214e69ac3a99906151b58"
)

OUTPUT = Path("/var/ossec/datn-incidents/auto")
ACTIVATION = Path(
    "/var/lib/datn-soc-correlation/activated-at-utc.txt"
)

MAX_BYTES = 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_v3():
    if (
        V3.is_symlink()
        or not V3.is_file()
        or sha(V3.read_bytes()) != V3_SHA
    ):
        raise RuntimeError("V3_INTEGRITY_FAILED")

    st = V3.stat()

    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022:
        raise RuntimeError("V3_PERMISSIONS_UNSAFE")

    spec = importlib.util.spec_from_file_location(
        "datn_v3_pinned", V3
    )

    if spec is None or spec.loader is None:
        raise RuntimeError("V3_IMPORT_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def build_record(v3, scan, ssh, links):
    # Loai bo thoi gian tao phu thuoc vao dong ho.
    # Hai lan xu ly cung mot su co phai tao ra cung noi dung.

    record = v3.incident_record(
        scan, ssh, links, ssh["time"]
    )

    record.pop("created_at_utc", None)

    record["schema_version"] = "datn-soc-auto-v4"

    record["incident_last_alert_at_utc"] = (
        ssh["time"].isoformat()
    )

    return record


def canonical(record):
    return (
        json.dumps(
            record,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")


def check_output(folder):
    if folder.is_symlink() or not folder.is_dir():
        raise RuntimeError("OUTPUT_DIRECTORY_UNSAFE")

    st = folder.stat()

    if (
        st.st_uid != 0
        or stat.S_IMODE(st.st_mode) != 0o700
    ):
        raise RuntimeError(
            "OUTPUT_DIRECTORY_PERMISSIONS_UNSAFE"
        )


def read_existing(path):
    if path.is_symlink():
        raise RuntimeError("EXISTING_INCIDENT_SYMLINK")

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    )

    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())

        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != 0
            or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_size > MAX_BYTES
        ):
            raise RuntimeError(
                "EXISTING_INCIDENT_METADATA_UNSAFE"
            )

        raw = stream.read(MAX_BYTES + 1)

        if len(raw) > MAX_BYTES:
            raise RuntimeError("EXISTING_INCIDENT_TOO_LARGE")

        return raw


def write_once(record, folder):
    check_output(folder)

    identifier = record.get("incident_id", "")

    if (
        not isinstance(identifier, str)
        or not re.fullmatch(
            r"DATN_AUTO_[A-Za-z0-9_-]{1,100}",
            identifier
        )
    ):
        raise RuntimeError("INVALID_INCIDENT_ID")

    raw = canonical(record)

    if len(raw) > MAX_BYTES:
        raise RuntimeError("INCIDENT_TOO_LARGE")

    target = folder / (identifier + ".json")

    def compare_existing():
        existing = read_existing(target)

        if existing != raw:
            raise RuntimeError(
                "EXISTING_INCIDENT_CONTENT_MISMATCH"
            )

        return "ALREADY_EXISTS"

    try:
        return compare_existing()
    except FileNotFoundError:
        pass

    fd, name = tempfile.mkstemp(
        prefix="." + identifier + ".",
        suffix=".tmp",
        dir=str(folder)
    )

    temporary = Path(name)

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

        try:
            os.link(
                temporary,
                target,
                follow_symlinks=False
            )

        except FileExistsError:
            return compare_existing()

        directory_fd = os.open(
            folder,
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
        )

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

        return "CREATED"

    finally:
        temporary.unlink(missing_ok=True)


def self_test(v3):
    t = datetime.fromisoformat(
        "2026-11-22T04:00:50.649+00:00"
    )

    scan = {
        "id": "SYNTHETIC_SCAN_001",
        "rule": "100201",
        "agent": "002",
        "ip": "192.0.2.10",
        "time": t
    }

    ssh = dict(
        scan,
        id="SYNTHETIC_SSH_001",
        rule="100300",
        time=t + timedelta(seconds=90)
    )

    links = [
        {
            "alert_id": scan["id"],
            "alert_sha256": "a" * 64
        },
        {
            "alert_id": ssh["id"],
            "alert_sha256": "b" * 64
        }
    ]

    record = build_record(v3, scan, ssh, links)

    identical = (
        canonical(record)
        == canonical(build_record(v3, scan, ssh, links))
    )

    print("DETERMINISTIC_SERIALIZATION=" + str(identical))

    with tempfile.TemporaryDirectory(
        prefix="datn-t39-16-",
        dir="/tmp"
    ) as name:

        test_dir = Path(name)
        check_output(test_dir)

        first = write_once(record, test_dir)

        again = write_once(
            build_record(v3, scan, ssh, links),
            test_dir
        )

        target = test_dir / (
            record["incident_id"] + ".json"
        )

        print(
            "CREATE_NEW_RECORD="
            + str(first == "CREATED")
        )

        print(
            "IDEMPOTENT_RECHECK="
            + str(again == "ALREADY_EXISTS")
        )

        # Thay doi truong khong nam trong khoa dinh danh.
        changed = copy.deepcopy(record)

        changed["correlation"][
            "max_window_seconds"
        ] = 9999

        target.write_bytes(canonical(changed))

        tamper_rejected = False

        try:
            write_once(record, test_dir)

        except RuntimeError as exc:
            tamper_rejected = (
                str(exc)
                == "EXISTING_INCIDENT_CONTENT_MISMATCH"
            )

        print(
            "NONKEY_FIELD_TAMPER_REJECTED="
            + str(tamper_rejected)
        )

        link_record = copy.deepcopy(record)
        link_record["incident_id"] = (
            "DATN_AUTO_SYNTHETIC_SYMLINK"
        )

        link_path = test_dir / (
            link_record["incident_id"] + ".json"
        )

        link_path.symlink_to(target)

        symlink_rejected = False

        try:
            write_once(link_record, test_dir)

        except RuntimeError as exc:
            symlink_rejected = (
                str(exc) == "EXISTING_INCIDENT_SYMLINK"
            )

        print(
            "SYMLINK_REJECTED="
            + str(symlink_rejected)
        )

    if not all((
        identical,
        first == "CREATED",
        again == "ALREADY_EXISTS",
        tamper_rejected,
        symlink_rejected
    )):
        raise RuntimeError("SELF_TEST_FAILED")

    print("PRIVATE_TEST_FILES_CLEANED=YES")
    print("T39_16_SELF_TEST=PASS")


def live(v3, dry_run):
    if os.geteuid() != 0:
        raise RuntimeError("ROOT_REQUIRED")

    check_output(OUTPUT)

    if ACTIVATION.is_symlink() or not ACTIVATION.is_file():
        raise RuntimeError("ACTIVATION_UNSAFE")

    st = ACTIVATION.stat()

    if (
        st.st_uid != 0
        or stat.S_IMODE(st.st_mode) != 0o600
    ):
        raise RuntimeError("ACTIVATION_PERMISSIONS_UNSAFE")

    activated = datetime.fromisoformat(
        v3.checked_read(
            ACTIVATION, 200
        ).decode().strip()
    )

    if activated.tzinfo is None:
        raise RuntimeError("ACTIVATION_WITHOUT_TIMEZONE")

    activated = activated.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)

    if activated > now:
        raise RuntimeError("ACTIVATION_IN_FUTURE")

    v2 = v3.load_v2()

    events = v3.live_events(v2, activated, now)
    pairs = v2.correlate(events)

    print(
        "MODE="
        + ("LIVE_DRY_RUN" if dry_run else "LIVE_RUN")
    )

    print("RECENT_ELIGIBLE_ALERTS=" + str(len(events)))
    print("MATCHED_PAIRS=" + str(len(pairs)))

    created = 0
    existing = 0
    pending = 0

    for scan, ssh in pairs:
        try:
            links = [
                v2.evidence_link(scan),
                v2.evidence_link(ssh)
            ]

        except ValueError as exc:
            if str(exc).startswith(
                "EVIDENCE_CASE_COUNT_0:"
            ):
                pending += 1
                continue

            raise

        record = build_record(v3, scan, ssh, links)

        if dry_run:
            print(
                "WOULD_CREATE=" + record["incident_id"]
            )

        else:
            result = write_once(record, OUTPUT)

            print(
                "INCIDENT=" + record["incident_id"]
                + " STATUS=" + result
            )

            print(
                "INCIDENT_EXPECTED_SHA256="
                + sha(canonical(record))
            )

            created += result == "CREATED"
            existing += result == "ALREADY_EXISTS"

    print("NEW_INCIDENTS=" + str(created))
    print("EXISTING_INCIDENTS=" + str(existing))
    print("PENDING_EVIDENCE=" + str(pending))
    print("T39_16_LIVE_CHECK=PASS")


def main():
    parser = argparse.ArgumentParser()

    modes = parser.add_mutually_exclusive_group(
        required=True
    )

    modes.add_argument(
        "--self-test", action="store_true"
    )

    modes.add_argument(
        "--live-dry-run", action="store_true"
    )

    modes.add_argument(
        "--run", action="store_true"
    )

    args = parser.parse_args()

    v3 = load_v3()
    print("PINNED_V3_INTEGRITY=PASS")

    if args.self_test:
        self_test(v3)
    else:
        live(v3, dry_run=args.live_dry_run)


if __name__ == "__main__":
    try:
        main()

    except Exception as exc:
        print("T39_16=CHECK_REQUIRED")
        print(
            "ERROR="
            + type(exc).__name__
            + ":"
            + str(exc)
        )
        raise SystemExit(3)
