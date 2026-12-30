
import grp
import hashlib
import json
import os
import re
import runpy
import socket
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

V2 = Path(
    "/opt/datn/soc-correlation/datn-soc-alert-publisher-v2.py"
)
RULE = Path(
    "/var/ossec/etc/rules/datn_multistage_correlation.xml"
)
CONF = Path("/var/ossec/etc/ossec.conf")
LOG = Path(
    "/var/ossec/logs/datn-multistage-correlation.jsonl"
)

EXPECTED_V2 = (
    "8f97af4f820d15da033fd7e551097bb4f2f31efad96c96543550be0e87be4776"
)
EXPECTED_RULE = (
    "584e52fa8aca127e1aee665807394241573b36a39932f053c30124b38110af4d"
)

def abort(reason):
    raise RuntimeError(reason)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def load_v2():
    if V2.is_symlink() or not V2.is_file():
        abort("INVALID_V2")

    if sha(V2) != EXPECTED_V2:
        abort("V2_INTEGRITY_MISMATCH")

    namespace = runpy.run_path(
        str(V2),
        run_name="datn_v2_library"
    )

    return (
        namespace["validated_payload"],
        namespace["append_once"],
    )

def verify_payload(payload):
    if not isinstance(payload, bytes):
        abort("INVALID_PAYLOAD_TYPE")

    if len(payload) > 4096 or not payload.endswith(b"\n"):
        abort("INVALID_PAYLOAD_FORMAT")

    if payload.count(b"\n") != 1:
        abort("INVALID_PAYLOAD_LINES")

    event = json.loads(payload)

    if not isinstance(event, dict):
        abort("INVALID_EVENT_STRUCTURE")

    if event.get("datn_soc_record_type") != "HISTORICAL_BACKFILL":
        abort("UNEXPECTED_RECORD_TYPE")

    if event.get("datn_soc_event") != "CORRELATED":
        abort("INVALID_EVENT_TYPE")

    return event

def check_production_readiness():
    if RULE.is_symlink() or not RULE.is_file():
        abort("INVALID_RULE_FILE")

    if sha(RULE) != EXPECTED_RULE:
        abort("RULE_INTEGRITY_MISMATCH")

    if CONF.is_symlink() or not CONF.is_file():
        abort("INVALID_CONFIGURATION")

    content = CONF.read_text(
        encoding="utf-8", errors="strict"
    )

    content = re.sub(
        r"^\s*<\?xml\b[^>]*\?>",
        "",
        content,
        count=1
    )

    root = ET.fromstring(
        "<datn_audit_root>" +
        content +
        "</datn_audit_root>"
    )

    sources = []

    for node in root.iter("localfile"):
        location = (
            node.findtext("location") or ""
        ).strip()
        fmt = (
            node.findtext("log_format") or ""
        ).strip()

        if location == str(LOG):
            sources.append(fmt)

    if sources != ["json"]:
        abort("LOGCOLLECTOR_NOT_CONFIGURED")

    state = subprocess.run(
        ["systemctl", "is-active", "wazuh-manager"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False
    )

    if state.returncode != 0 or state.stdout.strip() != "active":
        abort("MANAGER_NOT_ACTIVE")

    if LOG.is_symlink() or not LOG.is_file():
        abort("PRODUCTION_LOG_NOT_PREPARED")

    info = LOG.lstat()
    wazuh_gid = grp.getgrnam("wazuh").gr_gid

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != 0
        or info.st_gid != wazuh_gid
        or stat.S_IMODE(info.st_mode) != 0o640
    ):
        abort("PRODUCTION_LOG_PERMISSIONS_UNSAFE")

    if LOG.stat().st_size > 1024 * 1024:
        abort("PRODUCTION_LOG_TOO_LARGE")

def self_test():
    print("MODE=ISOLATED_SELF_TEST")

    validate, append_once = load_v2()
    payload = validate()
    event = verify_payload(payload)

    print("V2_INTEGRITY=PASS")
    print("V1_EVIDENCE_VALIDATION=PASS")
    print("PAYLOAD_VALIDATION=PASS")
    print("RECORD_TYPE=" + event["datn_soc_record_type"])
    print("PAYLOAD_BYTES=" + str(len(payload)))

    with tempfile.TemporaryDirectory(
        prefix="datn-soc-v3-test-"
    ) as directory:

        folder = Path(directory)
        logfile = folder / "test.jsonl"

        first = append_once(logfile, payload)
        second = append_once(logfile, payload)

        if first != "CREATED":
            abort("FIRST_WRITE_FAILED")

        if second != "ALREADY_EXISTS":
            abort("DUPLICATE_NOT_REJECTED")

        raw = logfile.read_bytes()

        if raw != payload:
            abort("LOG_CONTENT_MISMATCH")

        print("FIRST_WRITE=" + first)
        print("SECOND_WRITE=" + second)
        print("LOG_RECORD_COUNT=1")

        altered = dict(event)
        altered["datn_soc_evidence_count"] = 1

        bad = json.dumps(
            altered,
            separators=(",", ":")
        ).encode() + b"\n"

        try:
            append_once(logfile, bad)
        except RuntimeError as exc:
            rejected = (
                str(exc) == "DUPLICATE_CONTENT_MISMATCH"
            )
        else:
            rejected = False

        if not rejected:
            abort("CONFLICTING_DUPLICATE_ACCEPTED")

        print("CONFLICTING_DUPLICATE_REJECTED=True")

        unsafe = folder / "symlink.jsonl"
        unsafe.symlink_to(logfile)

        try:
            append_once(unsafe, payload)
        except (RuntimeError, OSError):
            symlink_rejected = True
        else:
            symlink_rejected = False

        if not symlink_rejected:
            abort("SYMLINK_ACCEPTED")

        print("SYMLINK_REJECTED=True")

    print("SELF_TEST=PASS")
    print("TEMP_TEST_FILES_REMOVED=YES")
    print("PRODUCTION_LOG_WRITTEN=NO")
    print("PRODUCTION_ALERT_EMITTED=NO")

def publish():
    print("MODE=CONTROLLED_HISTORICAL_BACKFILL")

    # Validate all evidence before changing the output log.
    validate, append_once = load_v2()
    payload = validate()
    event = verify_payload(payload)

    check_production_readiness()

    print("EVIDENCE_VALIDATION=PASS")
    print("PRODUCTION_READINESS=PASS")

    result = append_once(LOG, payload)

    print("PUBLISH_RESULT=" + result)
    print("INCIDENT_ID=" + event["datn_soc_incident_id"])

    if result == "CREATED":
        print("JSONL_RECORD_WRITTEN=YES")
    elif result == "ALREADY_EXISTS":
        print("DUPLICATE_PREVENTED=YES")
    else:
        abort("UNEXPECTED_WRITE_RESULT")

    print("WAZUH_ALERT_VERIFIED=NOT_YET")
    print("DASHBOARD_VERIFIED=NOT_YET")

def main():
    if socket.gethostname().split(".")[0] != "wazuh-server":
        abort("WRONG_MACHINE")

    if os.geteuid() != 0:
        abort("ROOT_REQUIRED")

    if sys.argv[1:] == ["--self-test"]:
        self_test()

    elif sys.argv[1:] == [
        "--publish-backfill",
        "--acknowledge-production-write"
    ]:
        publish()

    else:
        abort("INVALID_MODE_OR_MISSING_ACKNOWLEDGEMENT")

if __name__ == "__main__":
    main()
