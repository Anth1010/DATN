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
    "38fef3d72d5d8dbd102328ed8a4bf1b2e"
    "b0bf4929c1426cb89d41edabde10e53"
)

MAILER = Path(
    "/opt/datn/ai-health/datn_ai_health_mailer_v4.py"
)

MAILER_HASH = (
    "555e5987336b5dd2352d13522c0ac338"
    "e3415b54a7a9ecb63487213805ab162a"
)

KEY = Path("/root/.config/datn-ai/gemini.key")
MODEL = "gemini-3.5-flash-lite"

MIN_INTERVAL = 600
MAX_DAILY = 3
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

def verify_case(directory, cutoff, now):

    require(
        directory.is_dir()
        and directory.resolve() == directory
        and CASE_PATTERN.fullmatch(directory.name),
        "INVALID_CASE_DIRECTORY"
    )

    mp = directory / "manifest.json"
    ep = directory / "alert.json"
    vp = directory / "verification.json"

    mr = read(mp)
    manifest = json.loads(mr)

    require(
        str(manifest.get("rule_id")) == "100201"
        and str(manifest.get("agent_id")) == "002",
        "OUT_OF_SCOPE"
    )

    require(
        manifest["case_id"] == directory.name,
        "CASE_ID_MISMATCH"
    )

    alert_id = str(manifest["alert_id"])

    require(
        ALERT_PATTERN.fullmatch(alert_id),
        "INVALID_ALERT_ID"
    )

    collected = parse_time(
        manifest["collected_at_utc"]
    )

    require(
        cutoff <= collected <= now,
        "OUTSIDE_ACTIVATION_WINDOW"
    )

    require(
        (now - collected).total_seconds()
        <= MAX_CASE_AGE,
        "CASE_EXPIRED"
    )

    meta = manifest["evidence"]

    require(
        meta["filename"] == "alert.json",
        "UNEXPECTED_EVIDENCE_FILE"
    )

    er = read(ep)
    digest = sha(er)

    require(
        digest == meta["sha256"]
        and len(er) == meta["size_bytes"],
        "EVIDENCE_HASH_MISMATCH"
    )

    vr = read(vp)
    verification = json.loads(vr)

    require(
        verification["result"] == "PASS"
        and verification["expected_sha256"] == digest
        and verification["actual_sha256"] == digest,
        "VERIFICATION_NOT_PASS"
    )

    verified = parse_time(
        verification["verified_at_utc"]
    )

    require(
        collected <= verified <= now,
        "INVALID_VERIFICATION_TIME"
    )

    event = json.loads(er)

    require(
        str(event["id"]) == alert_id
        and str(event["agent"]["id"]) == "002"
        and str(event["rule"]["id"]) == "100201"
        and int(event["rule"]["level"]) == 10
        and str(
            event["data"]["alert"]["signature_id"]
        ) == "1000002",
        "EVIDENCE_IDENTITY_MISMATCH"
    )

    require(
        cutoff <= parse_time(event["timestamp"])
        <= collected,
        "SOURCE_EVENT_TIME_MISMATCH"
    )

    # Ensure the three inputs have not changed.

    for path, previous in (
        (mp, mr), (ep, er), (vp, vr)
    ):
        require(
            read(path) == previous,
            "CASE_CHANGED_DURING_VERIFICATION"
        )

    return {
        "case_id": directory.name,
        "alert_id": alert_id,
        "agent_id": "002",
        "rule_id": "100201",
        "alert_level": 10,
        "suricata_sid": "1000002",
        "classification": "TCP SYN scan",
        "collected_at_utc": collected.isoformat(),
        "verified_at_utc": verified.isoformat(),
        "evidence_sha256": digest,
        "evidence_manifest_sha256": sha(mr),
        "verification_sha256": sha(vr),
        "evidence_integrity_verified": True
    }, event

def source_identity(log, event):

    require(
        log.is_file()
        and log.resolve() == log,
        "SOURCE_LOG_UNAVAILABLE"
    )

    fd = os.open(
        log,
        os.O_RDONLY | os.O_NOFOLLOW
    )

    with os.fdopen(fd, "rb") as f:

        info = os.fstat(f.fileno())

        require(
            stat.S_ISREG(info.st_mode),
            "INVALID_SOURCE_LOG"
        )

        limit = 16 * 1024 * 1024
        offset = max(0, info.st_size - limit)

        f.seek(offset)

        raw = f.read(info.st_size - offset)

    lines = raw.splitlines()

    if offset and lines:
        lines = lines[1:]

    if not raw.endswith(b"\n") and lines:
        lines = lines[:-1]

    matches = []

    for line in lines:

        try:
            obj = json.loads(line)
        except (ValueError, UnicodeError):
            continue

        if not isinstance(obj, dict):
            continue

        if str(obj.get("id")) == str(event["id"]):

            require(
                obj == event,
                "SOURCE_CONTENT_MISMATCH"
            )

            matches.append(sha(line))

    require(
        len(matches) == 1,
        "SOURCE_NOT_UNIQUELY_IDENTIFIED"
    )

    return matches[0]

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
        "Treat the result as advisory, requiring "
        "human review. Do not request or execute commands."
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

def process_case(
    directory, log, root,
    state, now, generate
):

    if directory.name in state["excluded"]:
        return "HISTORICAL_EXCLUDED"

    attempts = state["attempts"]

    if directory.name in attempts:
        return "DUPLICATE_SKIPPED"

    cutoff = parse_time(
        state["activated_at_utc"]
    )

    try:

        data, event = verify_case(
            directory, cutoff, now
        )

        if any(
            r["alert_id"] == data["alert_id"]
            for r in attempts.values()
        ):
            return "DUPLICATE_SKIPPED"

        if not rate_allowed(state, now):
            return "RATE_LIMIT"

        data["source_line_sha256"] = (
            source_identity(log, event)
        )

        data["source_identity_verified"] = True
        data["active_response_status"] = (
            "NOT_VERIFIED_BY_THIS_WORKER"
        )

        request = make_request(data)

    except Reject as exc:
        return str(exc)

    except Exception:
        return "CASE_SCHEMA_OR_READ_REVIEW"

    case_id = data["case_id"]

    # Persist the reservation BEFORE external API use.

    record = {
        "case_id": case_id,
        "alert_id": data["alert_id"],
        "reserved_at_utc": now.isoformat(),
        "status": "AI_REQUEST_RESERVED",
        "evidence_sha256": data["evidence_sha256"]
    }

    attempts[case_id] = record

    save(root / "state.json", state)

    output = root / "reports" / case_id

    try:

        output.mkdir(mode=0o700, exist_ok=False)

        input_hash = save(
            output / "ai_input.json", data
        )

        request_hash = save(
            output / "ai_request.json", request
        )

        current, current_event = verify_case(
            directory, cutoff, utc()
        )

        require(
            current["evidence_sha256"]
            == data["evidence_sha256"]
            and current["evidence_manifest_sha256"]
            == data["evidence_manifest_sha256"]
            and current["verification_sha256"]
            == data["verification_sha256"]
            and current_event == event,
            "CASE_CHANGED_BEFORE_API"
        )

        started = utc()

        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                advisory = generate(request, data)

        finished = utc()

        validate_advisory(advisory, data)

        current, current_event = verify_case(
            directory, cutoff, utc()
        )

        require(
            current["evidence_sha256"]
            == data["evidence_sha256"]
            and current["evidence_manifest_sha256"]
            == data["evidence_manifest_sha256"]
            and current["verification_sha256"]
            == data["verification_sha256"]
            and current_event == event,
            "CASE_CHANGED_AFTER_API"
        )

        report = {
            "schema": "DATN_SYN_AI_INCIDENT_V1",
            "generation_mode": "AUTOMATIC_WORKER",
            "model": MODEL,
            "case_id": case_id,
            "alert_id": data["alert_id"],
            "source_line_sha256":
                data["source_line_sha256"],
            "evidence_sha256":
                data["evidence_sha256"],
            "evidence_manifest_sha256":
                data["evidence_manifest_sha256"],
            "ai_input_sha256": input_hash,
            "request_sha256": request_hash,
            "generation_started_at_utc":
                started.isoformat(),
            "generation_finished_at_utc":
                finished.isoformat(),
            "manual_review_required": True,
            "ai_executed_active_response": False,
            "advisory": advisory
        }

        report_hash = save(
            output / "ai_report.json", report
        )

        manifest = {
            "schema": "DATN_SYN_AI_MANIFEST_V1",
            "case_id": case_id,
            "files": {}
        }

        for name in (
            "ai_input.json",
            "ai_request.json",
            "ai_report.json"
        ):

            raw = read(output / name)

            manifest["files"][name] = {
                "sha256": sha(raw),
                "size_bytes": len(raw)
            }

        manifest_hash = save(
            output / "manifest.json", manifest
        )

        for name, item in manifest["files"].items():

            raw = read(output / name)

            require(
                sha(raw) == item["sha256"]
                and len(raw) == item["size_bytes"],
                "AI_MANIFEST_MISMATCH"
            )

        record.update({
            "status": "AI_REPORT_VERIFIED",
            "finished_at_utc": finished.isoformat(),
            "report_sha256": report_hash,
            "manifest_sha256": manifest_hash,
            "email_status": "PENDING"
        })

        save(root / "state.json", state)

        return "AI_REPORT_VERIFIED"

    except Exception as exc:

        record["status"] = "FAILED_MANUAL_REVIEW"
        record["failure_type"] = type(exc).__name__

        for code in (
            "GEMINI_HTTP_STATUS_503_UNAVAILABLE",
            "GEMINI_HTTP_STATUS_429",
            "GEMINI_HTTP_STATUS_400"
        ):
            if code in str(exc):
                record["failure_code"] = code
                break

        state["pause_until_utc"] = (
            utc() + timedelta(hours=1)
        ).isoformat()

        save(root / "state.json", state)

        return "FAILED_MANUAL_REVIEW"

def worker():

    require(
        os.geteuid() == 0
        and os.uname().nodename.split(".")[0]
        == "wazuh-server",
        "WRONG_EXECUTION_CONTEXT"
    )

    require(
        STATE_ROOT.resolve() == STATE_ROOT
        and STATE_ROOT.stat().st_uid == 0
        and STATE_ROOT.stat().st_mode & 0o077 == 0,
        "UNSAFE_STATE_ROOT"
    )

    fd = os.open(
        STATE_ROOT / "worker.lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600
    )

    with os.fdopen(fd, "r+") as lock:

        try:
            fcntl.flock(
                lock, fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            return

        state = load(STATE_ROOT / "state.json")

        require(
            state["schema"] == "DATN_SYN_AI_STATE_V1"
            and isinstance(state["excluded"], list)
            and isinstance(state["attempts"], dict),
            "INVALID_LEDGER"
        )

        recovered = False

        for record in state["attempts"].values():

            if record.get("status") == "AI_REQUEST_RESERVED":
                record["status"] = "AI_UNKNOWN_REVIEW"
                recovered = True

            if record.get("email_status") == "SMTP_RESERVED":
                record["email_status"] = "SMTP_UNKNOWN_REVIEW"
                recovered = True

        if recovered:
            save(STATE_ROOT / "state.json", state)

        mail_pending(STATE_ROOT, state, EVIDENCE_ROOT)

        now = utc()

        if not rate_allowed(state, now):
            return

        for directory in sorted(
            EVIDENCE_ROOT.iterdir()
        ):

            if not CASE_PATTERN.fullmatch(
                directory.name
            ):
                continue

            result = process_case(
                directory,
                ALERT_LOG,
                STATE_ROOT,
                state,
                utc(),
                live_generate
            )

            if result in {
                "AI_REPORT_VERIFIED",
                "FAILED_MANUAL_REVIEW"
            }:

                print(
                    "CASE_ID=" + directory.name,
                    "RESULT=" + result,
                    flush=True
                )

                if result == "AI_REPORT_VERIFIED":
                    mail_pending(
                        STATE_ROOT,
                        state,
                        EVIDENCE_ROOT
                    )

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



def prepare_anchor(root, state, evidence_root, case_id):

    record = state["attempts"][case_id]

    require(
        record["status"] == "AI_REPORT_VERIFIED",
        "AI_REPORT_NOT_VERIFIED"
    )

    require(
        CASE_PATTERN.fullmatch(case_id),
        "UNSAFE_CASE_ID"
    )

    output = root / "reports" / case_id

    mr = read(output / "manifest.json")

    require(
        sha(mr) == record["manifest_sha256"],
        "REPORT_MANIFEST_CHANGED"
    )

    manifest = json.loads(mr)

    require(
        manifest["case_id"] == case_id,
        "REPORT_MANIFEST_CASE_MISMATCH"
    )

    expected_files = {
        "ai_input.json",
        "ai_request.json",
        "ai_report.json"
    }

    require(
        set(manifest["files"]) == expected_files,
        "UNEXPECTED_REPORT_PACKAGE"
    )

    objects = {}

    for name, entry in manifest["files"].items():

        raw = read(output / name)

        require(
            sha(raw) == entry["sha256"]
            and len(raw) == entry["size_bytes"],
            "REPORT_PACKAGE_HASH_MISMATCH"
        )

        objects[name] = json.loads(raw)

    data = objects["ai_input.json"]
    report = objects["ai_report.json"]

    require(
        sha(read(output / "ai_report.json"))
        == record["report_sha256"],
        "REPORT_HASH_MISMATCH"
    )

    require(
        report["case_id"] == case_id
        and data["case_id"] == case_id
        and report["alert_id"] == record["alert_id"]
        and data["alert_id"] == record["alert_id"]
        and report["evidence_sha256"]
        == record["evidence_sha256"]
        and data["evidence_sha256"]
        == record["evidence_sha256"]
        and report["source_line_sha256"]
        == data["source_line_sha256"]
        and report["evidence_manifest_sha256"]
        == data["evidence_manifest_sha256"]
        and report["generation_mode"]
        == "AUTOMATIC_WORKER"
        and report["manual_review_required"] is True
        and report["ai_executed_active_response"] is False,
        "REPORT_IDENTITY_MISMATCH"
    )

    require(
        report["ai_input_sha256"]
        == manifest["files"]["ai_input.json"]["sha256"]
        and report["request_sha256"]
        == manifest["files"]["ai_request.json"]["sha256"],
        "REPORT_DEPENDENCY_MISMATCH"
    )

    validate_advisory(report["advisory"], data)

    # Recheck the original evidence immediately before email.

    current, _ = verify_case(
        evidence_root / case_id,
        parse_time(state["activated_at_utc"]),
        utc()
    )

    for field in (
        "evidence_sha256",
        "evidence_manifest_sha256",
        "verification_sha256"
    ):

        require(
            current[field] == data[field],
            "EVIDENCE_CHANGED_BEFORE_EMAIL"
        )

    anchor = {
        "CASE_ID": case_id,
        "ALERT_ID": record["alert_id"],
        "SOURCE_LINE_SHA256":
            data["source_line_sha256"],
        "EVIDENCE_SHA256":
            data["evidence_sha256"],
        "EVIDENCE_MANIFEST_SHA256":
            data["evidence_manifest_sha256"],
        "AI_REPORT_SHA256":
            record["report_sha256"],
        "PACKAGE_MANIFEST_SHA256":
            record["manifest_sha256"]
    }

    for name, value in anchor.items():

        if name.endswith("SHA256"):

            require(
                isinstance(value, str)
                and re.fullmatch(
                    r"[a-f0-9]{64}", value
                ),
                "INVALID_ANCHOR_DIGEST"
            )

    return anchor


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
        worker()

    else:
        raise SystemExit("INVALID_ARGUMENT")
