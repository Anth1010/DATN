#!/usr/bin/env python3
import hashlib
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ARCHIVES = Path("/var/ossec/logs/archives/archives.json")
AGENT = "001"
MAX_READ = 512 * 1024 * 1024
MARKER = "DATN_W11_6e7614dc8324"

RUN = re.compile(
    r"\\Software\\Microsoft\\Windows\\CurrentVersion"
    r"\\Run(?:Once)?\\[^\\]+$", re.I
)
ENC = re.compile(
    r"(?:^|\s)-(?:enc|encodedcommand)(?=\s|$)", re.I
)

def parse_time(value):
    try:
        t = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        if t.tzinfo is None:
            return t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None

def parse_pid(value):
    try:
        s = str(value).strip().lower()
        return int(s, 16 if s.startswith("0x") else 10)
    except (ValueError, TypeError):
        return None

def basename(value):
    return str(value or "").replace(
        "/", "\\"
    ).split("\\")[-1].lower()

def normal(value):
    s = str(value or "").replace("/", "\\")
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s

def candidate(event):
    if str(
        (event.get("agent") or {}).get("id")
    ) != AGENT:
        return None

    win = (event.get("data") or {}).get("win") or {}
    system = win.get("system") or {}
    d = win.get("eventdata") or {}

    eid = str(system.get("eventID") or "")
    rule = str(
        (event.get("rule") or {}).get("id") or ""
    )
    ref = str(event.get("id") or "")

    if not ref:
        return None

    value = (
        d.get("utcTime")
        if eid in ("1", "13")
        else system.get("systemTime")
    )
    t = parse_time(value)

    if not t:
        return None

    common = {
        "agent": AGENT,
        "time": t.isoformat(),
        "ref": ref
    }

    if eid == "1" and rule in ("92057", "100600"):
        if basename(d.get("image")) != "powershell.exe":
            return None

        if not ENC.search(
            str(d.get("commandLine") or "")
        ):
            return None

        guid = str(
            d.get("processGuid") or ""
        ).lower()
        pid = parse_pid(d.get("processId"))

        if not guid or pid is None:
            return None

        return "p", {
            **common,
            "guid": guid,
            "pid": pid,
            "image": "powershell.exe",
            "rule": rule
        }

    if eid == "13" and rule in ("100601", "100602"):
        target = normal(d.get("targetObject"))

        if (
            str(d.get("eventType") or "").lower()
            != "setvalue"
            or not RUN.search(target)
        ):
            return None

        guid = str(
            d.get("processGuid") or ""
        ).lower()
        pid = parse_pid(d.get("processId"))

        if not guid or pid is None:
            return None

        return "r", {
            **common,
            "guid": guid,
            "pid": pid,
            "target": target,
            "rule": rule
        }

    if eid == "4688":
        if str(
            system.get("providerName") or ""
        ).lower() != "microsoft-windows-security-auditing":
            return None

        pid = parse_pid(d.get("newProcessId"))

        if (
            pid is None
            or basename(d.get("newProcessName"))
            != "powershell.exe"
        ):
            return None

        return "s", {
            **common,
            "pid": pid,
            "image": "powershell.exe"
        }

    return None

def valid(process, registry, security):
    p, r, s = process, registry, security

    if not (
        p["agent"] == r["agent"] == s["agent"] == AGENT
    ):
        return False

    if not p["guid"] or p["guid"] != r["guid"]:
        return False

    if (
        p["pid"] is None
        or p["pid"] != r["pid"]
        or p["pid"] != s["pid"]
    ):
        return False

    if (
        p["image"] != "powershell.exe"
        or s["image"] != p["image"]
    ):
        return False

    pt, rt, st = (
        parse_time(x["time"]) for x in (p, r, s)
    )

    if not (pt and rt and st):
        return False

    return (
        0 <= (rt - pt).total_seconds() <= 180
        and abs((st - pt).total_seconds()) <= 5
    )

class Correlator:
    def __init__(self, state=None):
        self.pending = {
            "p": [], "r": [], "s": []
        }
        self.seen = set()
        self.latest = None

        if state:
            self.pending = state["pending"]
            self.seen = set(state["seen"])
            self.latest = parse_time(
                state.get("latest")
            )

    def feed(self, event, source_line_sha256=None):
        result = candidate(event)

        if result is None:
            return

        kind, item = result
        if source_line_sha256 is not None:
            if (
                not isinstance(source_line_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", source_line_sha256)
            ):
                raise ValueError("INVALID_SOURCE_LINE_HASH")
            item["source_line_sha256"] = source_line_sha256
        self.pending[kind].append(item)

        t = parse_time(item["time"])

        if self.latest is None or t > self.latest:
            self.latest = t

    def evaluate(self):
        by_guid = defaultdict(list)
        by_pid = defaultdict(list)

        for p in self.pending["p"]:
            by_guid[p["guid"]].append(p)

        for s in self.pending["s"]:
            by_pid[s["pid"]].append(s)

        found = []

        for r in self.pending["r"]:
            for p in by_guid.get(r["guid"], []):
                candidates = [
                    s for s in by_pid.get(p["pid"], [])
                    if valid(p, r, s)
                ]

                if not candidates:
                    continue

                candidates.sort(
                    key=lambda s: (
                        abs((
                            parse_time(s["time"])
                            - parse_time(p["time"])
                        ).total_seconds()),
                        s["ref"]
                    )
                )

                s = candidates[0]

                evidence_id = hashlib.sha256(
                    "|".join((
                        AGENT,
                        p["guid"],
                        p["ref"],
                        r["ref"],
                        s["ref"]
                    )).encode()
                ).hexdigest()

                if evidence_id in self.seen:
                    continue

                self.seen.add(evidence_id)

                gap = round((
                    parse_time(r["time"])
                    - parse_time(p["time"])
                ).total_seconds() * 1000)

                marker_match = re.search(
                    r"DATN_W11_[0-9a-f]{12}",
                    r["target"],
                    re.I
                )

                found.append({
                    "datn_w11_schema": "v1",
                    "datn_w11_event": "CORRELATED",
                    "datn_w11_sources":
                        "SECURITY4688_SYSMON1_SYSMON13",
                    "datn_w11_agent": AGENT,
                    "datn_w11_guid": p["guid"],
                    "datn_w11_marker": (
                        marker_match.group(0)
                        if marker_match else "-"
                    ),
                    "datn_w11_gap_ms": gap,
                    "datn_w11_evidence_id": evidence_id,
                    "datn_w11_process_ref": p["ref"],
                    "datn_w11_registry_ref": r["ref"],
                    "datn_w11_security_ref": s["ref"]
                })

                hashes = [
                    x.get("source_line_sha256")
                    for x in (p, r, s)
                ]
                if all(
                    isinstance(h, str)
                    and re.fullmatch(r"[0-9a-f]{64}", h)
                    for h in hashes
                ):
                    found[-1].update({
                        "datn_w11_source_binding": "JSONL_LINE_SHA256_V1",
                        "datn_w11_process_line_sha256": hashes[0],
                        "datn_w11_registry_line_sha256": hashes[1],
                        "datn_w11_security_line_sha256": hashes[2]
                    })
                else:
                    found[-1]["datn_w11_source_binding"] = "LEGACY_UNBOUND"

        return found

    def prune(self, minutes=20):
        if self.latest is None:
            return

        cutoff = self.latest - timedelta(
            minutes=minutes
        )

        for key in self.pending:
            self.pending[key] = [
                x for x in self.pending[key]
                if parse_time(x["time"]) >= cutoff
            ]

    def export(self):
        return {
            "pending": self.pending,
            "seen": sorted(self.seen),
            "latest": (
                self.latest.isoformat()
                if self.latest else None
            )
        }

def save_atomic(path, state):
    payload = (
        json.dumps(
            state, sort_keys=True,
            separators=(",", ":")
        ) + "\n"
    ).encode()

    if path.is_symlink():
        raise RuntimeError("REFUSE_SYMLINK_STATE")

    temp_name = None

    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=".state-",
            dir=str(path.parent)
        )

        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_name, path)
        temp_name = None

        directory_fd = os.open(
            str(path.parent),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)

def cursor_status(saved, stat):
    if (
        saved["device"] != stat.st_dev
        or saved["inode"] != stat.st_ino
    ):
        return "ROTATED_OR_REPLACED_GAP_POSSIBLE"

    if stat.st_size < saved["offset"]:
        return "TRUNCATED_GAP_POSSIBLE"

    return "SAME_FILE"

def self_test():
    t = datetime(
        2026, 11, 9, 4, 52, 32,
        tzinfo=timezone.utc
    )

    def iso(seconds):
        return (
            t + timedelta(seconds=seconds)
        ).isoformat()

    p = {
        "agent": AGENT,
        "guid": "{test-guid}",
        "pid": 5536,
        "image": "powershell.exe",
        "rule": "92057",
        "time": iso(0),
        "ref": "p"
    }

    r = {
        "agent": AGENT,
        "guid": "{test-guid}",
        "pid": 5536,
        "target": (
            r"HKCU\Software\Microsoft\Windows"
            r"\CurrentVersion\Run\TEST"
        ),
        "rule": "100601",
        "time": iso(0.5),
        "ref": "r"
    }

    s = {
        "agent": AGENT,
        "pid": 5536,
        "image": "powershell.exe",
        "time": iso(0.001),
        "ref": "s"
    }

    cases = {
        "POSITIVE": (p, r, s, True),
        "DIFFERENT_GUID": (
            p, {**r, "guid": "{other}"}, s, False
        ),
        "DIFFERENT_AGENT": (
            p, {**r, "agent": "002"}, s, False
        ),
        "DIFFERENT_PID": (
            p, r, {**s, "pid": 9999}, False
        ),
        "REVERSED": (
            p, {**r, "time": iso(-1)}, s, False
        ),
        "OUTSIDE_TIMEFRAME": (
            p, {**r, "time": iso(181)}, s, False
        ),
        "SECURITY_TOO_LATE": (
            p, r, {**s, "time": iso(6)}, False
        ),
        "SECURITY_WRONG_IMAGE": (
            p, r, {**s, "image": "cmd.exe"}, False
        )
    }

    passed = True

    for name, (a, b, c, expected) in cases.items():
        ok = valid(a, b, c) == expected
        print("SELF_TEST=", name, "PASS=", ok)
        passed = passed and ok

    c = Correlator()
    c.pending = {
        "p": [p], "r": [r], "s": [s]
    }

    first = c.evaluate()
    second = c.evaluate()

    restored = Correlator(
        json.loads(json.dumps(c.export()))
    )
    third = restored.evaluate()

    dedup_ok = (
        len(first) == 1
        and not second
        and not third
    )
    print("DEDUP_REPLAY_TEST_PASS=", dedup_ok)

    with tempfile.TemporaryDirectory(
        prefix="datn-w11c2-"
    ) as tmp:
        directory = Path(tmp)
        state_file = directory / "state.json"

        save_atomic(state_file, c.export())

        loaded = json.loads(
            state_file.read_text(encoding="utf-8")
        )

        recovered = Correlator(loaded)

        persistent_ok = (
            not recovered.evaluate()
            and state_file.stat().st_mode & 0o777 == 0o600
        )

        print(
            "ATOMIC_STATE_RESTART_TEST_PASS=",
            persistent_ok
        )

        source = directory / "cursor-test.jsonl"
        source.write_text("a\n", encoding="utf-8")

        st = source.stat()
        cursor = {
            "device": st.st_dev,
            "inode": st.st_ino,
            "offset": st.st_size
        }

        same = (
            cursor_status(cursor, source.stat())
            == "SAME_FILE"
        )

        source.write_text("", encoding="utf-8")

        truncated = (
            cursor_status(cursor, source.stat())
            == "TRUNCATED_GAP_POSSIBLE"
        )

        source.rename(
            directory / "cursor-test-old.jsonl"
        )
        source.write_text("b\n", encoding="utf-8")

        rotated = (
            cursor_status(cursor, source.stat())
            == "ROTATED_OR_REPLACED_GAP_POSSIBLE"
        )

        rotation_ok = same and truncated and rotated

        print(
            "ROTATION_DETECTION_TEST_PASS=",
            rotation_ok
        )

    return (
        passed
        and dedup_ok
        and persistent_ok
        and rotation_ok
    )

def real_archive_test():
    if (
        not ARCHIVES.is_file()
        or ARCHIVES.is_symlink()
    ):
        print("ABORT_ARCHIVES_UNAVAILABLE")
        return False

    size = ARCHIVES.stat().st_size
    offset = max(0, size - MAX_READ)

    c = Correlator()
    counts = Counter()
    records = []

    with ARCHIVES.open("rb") as f:
        f.seek(offset)

        if offset:
            f.readline()

        while True:
            raw = f.readline()

            if not raw:
                break

            if not raw.endswith(b"\n"):
                counts["incomplete_tail"] += 1
                break

            try:
                event = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                counts["malformed"] += 1
                continue

            c.feed(event)
            counts["valid_lines"] += 1

            if counts["valid_lines"] % 2000 == 0:
                records.extend(c.evaluate())
                c.prune()

        records.extend(c.evaluate())

    matches = [
        x for x in records
        if x["datn_w11_marker"].lower()
        == MARKER.lower()
    ]

    print("ARCHIVE_BYTES=", size)
    print("FULL_SCAN=", offset == 0)
    print(
        "JSON_LINES_READ=",
        counts["valid_lines"]
    )
    print(
        "MALFORMED_LINES=",
        counts["malformed"]
    )
    print(
        "INCOMPLETE_TAIL_LINES=",
        counts["incomplete_tail"]
    )
    print("CORRELATED_RECORDS=", len(records))
    print("EXPECTED_MARKER_FOUND=", bool(matches))

    for record in matches[:2]:
        print(
            "MATCH_EVIDENCE_ID=",
            record["datn_w11_evidence_id"]
        )
        print(
            "MATCH_GAP_MS=",
            record["datn_w11_gap_ms"]
        )

    replay = c.evaluate()

    restored = Correlator(
        json.loads(json.dumps(c.export()))
    )
    replay_restored = restored.evaluate()

    print(
        "IN_MEMORY_REPLAY_NO_DUPLICATES=",
        not replay
    )
    print(
        "STATE_ROUNDTRIP_NO_DUPLICATES=",
        not replay_restored
    )
    print("STATE_SAVED_TO_DISK=NO")
    print("WAZUH_LOG_WRITTEN=NO")

    return (
        bool(matches)
        and not replay
        and not replay_restored
    )

if __name__ == "__main__":
    print("========== 1. SELF TEST ==========")

    if not self_test():
        raise SystemExit("SELF_TEST_FAILED")

    print("========== 2. REAL ARCHIVE TEST ==========")

    result = real_archive_test()

    print("========== 3. FINAL ==========")
    print("CANDIDATE2_READ_ONLY_PASS=", result)

    if not result:
        raise SystemExit(3)
